//! Packet identity and verification primitives shared by parsing, policy and merging.
use pgp::packet::{PublicKey, Signature, Subpacket, SubpacketData, UserAttribute};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, S2kParams, SecretParams, StringToKey};

/// Compare cryptographic key material independently of packet header framing.
pub(crate) fn key_material_matches(a: &impl KeyDetails, b: &impl KeyDetails) -> bool {
    a.version() == b.version()
        && a.algorithm() == b.algorithm()
        && a.created_at() == b.created_at()
        && a.legacy_v3_expiration_days() == b.legacy_v3_expiration_days()
        && a.public_params() == b.public_params()
        && a.fingerprint() == b.fingerprint()
}

/// True when a secret key packet is a GNU dummy stub (S2K type 101 with the
/// `"GNU"` extension marker — either `[hash_alg, b'G', b'N', b'U', ..]` as
/// emitted by GnuPG's `gpg --export-secret-subkeys` / card stubs, or
/// `[b'G', b'N', b'U', ..]`).
fn is_secret_stub(params: &SecretParams) -> bool {
    match params {
        SecretParams::Plain(_) => false,
        SecretParams::Encrypted(enc) => {
            let s2k = match enc.string_to_key_params() {
                S2kParams::Aead { s2k, .. }
                | S2kParams::Cfb { s2k, .. }
                | S2kParams::MalleableCfb { s2k, .. } => Some(s2k),
                S2kParams::Unprotected | S2kParams::LegacyCfb { .. } => None,
            };
            matches!(
                s2k,
                Some(StringToKey::Private { typ: 101, unknown })
                    if unknown.starts_with(b"GNU")
                        || (unknown.len() >= 4 && &unknown[1..4] == b"GNU")
            )
        }
    }
}

/// True when a secret key packet carries actual secret key material rather
/// than a GNU dummy stub or an empty encrypted payload.
pub(crate) fn has_usable_secret_material(params: &SecretParams) -> bool {
    match params {
        SecretParams::Plain(_) => true,
        SecretParams::Encrypted(enc) => !is_secret_stub(params) && !enc.data().is_empty(),
    }
}

/// Rebuild a known-version [`Signature`] with canonical new-format fixed-length
/// packet framing and `unhashed` as its unhashed subpacket list.
///
/// `rpgp`'s `unhashed_subpacket_remove` / `unhashed_subpacket_push` reject
/// non-fixed packet lengths (such as old-format indeterminate length on a
/// final signature packet) and do not update `OldPacketHeader::length_type` on
/// old-format fixed-length headers. Rebuilding via [`Signature::from_config`]
/// emits a canonical `PacketHeader::New { Fixed }` header while keeping signed
/// content byte-for-byte identical.
pub(crate) fn rebuild_signature_with_unhashed(
    sig: &Signature,
    unhashed: Vec<Subpacket>,
) -> Option<Signature> {
    let mut config = sig.config()?.clone();
    let signed_hash_value = sig.signed_hash_value()?;
    let signature = sig.signature()?.clone();
    config.unhashed_subpackets = unhashed;
    Signature::from_config(config, signed_hash_value, signature).ok()
}

#[cfg(test)]
pub(crate) fn strip_all_unhashed(sig: &Signature) -> Signature {
    rebuild_signature_with_unhashed(sig, Vec::new()).unwrap_or_else(|| sig.clone())
}

/// A malformed signature cannot be verified with attacker-controlled issuer
/// hints left in place.
pub(crate) fn strip_all_unhashed_checked(sig: &Signature) -> Option<Signature> {
    rebuild_signature_with_unhashed(sig, Vec::new())
}

/// True when `sig` carries at least one *unhashed* `IssuerFingerprint` or
/// `IssuerKeyId` subpacket that does not match `primary`.
///
/// On V4 signatures with no hashed issuer subpacket (standard for older V4
/// keys), an attacker can mutate an unhashed issuer subpacket on an otherwise
/// valid self-signature or revocation. Because rPGP's `verify_key` and
/// `verify_certification` run `match_identity()` across both hashed and
/// unhashed subpackets, a mismatched unhashed issuer makes verification fail
/// even when the cryptographic signature over the hashed payload is valid.
pub(crate) fn has_non_matching_unhashed_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    config.unhashed_subpackets.iter().any(|sp| match &sp.data {
        SubpacketData::IssuerFingerprint(fp) => *fp != primary_fp,
        SubpacketData::IssuerKeyId(kid) => *kid != primary_kid,
        _ => false,
    })
}

/// Adapter feeding `pgp::ser::Serialize::to_writer` bytes directly into a
/// `Sha256` hasher without intermediate heap allocations.
struct Sha256Writer<'a>(&'a mut sha2::Sha256);

impl std::io::Write for Sha256Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compute a 256-bit digest covering every field compared by
/// [`same_signed_content`] (ignoring packet framing and unhashed subpackets).
///
/// Used as a hash-table bucket key in [`SignedContentIndex`] so grouping and
/// deduplicating `N` distinct incoming signatures runs in O(N) time instead of
/// O(N^2), while every bucket lookup is still confirmed with
/// [`same_signed_content`] for exact structural equality.
pub(crate) fn signed_content_digest(sig: &Signature) -> [u8; 32] {
    use pgp::packet::SignatureVersionSpecific;
    use pgp::types::SignatureBytes;
    use sha2::Digest;

    let mut hasher = sha2::Sha256::new();
    let Some(config) = sig.config() else {
        hasher.update([0u8]);
        let _ = sig.to_writer(&mut Sha256Writer(&mut hasher));
        return hasher.finalize().into();
    };

    hasher.update([1u8]);
    if let Some(hash_prefix) = sig.signed_hash_value() {
        hasher.update([1u8]);
        hasher.update(hash_prefix);
    } else {
        hasher.update([0u8]);
    }

    match sig.signature() {
        Some(SignatureBytes::Mpis(mpis)) => {
            hasher.update([1u8]);
            hasher.update((mpis.len() as u64).to_be_bytes());
            for mpi in mpis {
                hasher.update((mpi.write_len() as u64).to_be_bytes());
                let _ = mpi.to_writer(&mut Sha256Writer(&mut hasher));
            }
        }
        Some(SignatureBytes::Native(bytes)) => {
            hasher.update([2u8]);
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }
        None => {
            hasher.update([0u8]);
        }
    }

    hasher.update([
        u8::from(config.typ),
        u8::from(config.pub_alg),
        u8::from(config.hash_alg),
    ]);

    match &config.version_specific {
        SignatureVersionSpecific::V2 {
            created,
            issuer_key_id,
        } => {
            hasher.update([2u8]);
            hasher.update(created.as_secs().to_be_bytes());
            hasher.update(issuer_key_id.as_ref());
        }
        SignatureVersionSpecific::V3 {
            created,
            issuer_key_id,
        } => {
            hasher.update([3u8]);
            hasher.update(created.as_secs().to_be_bytes());
            hasher.update(issuer_key_id.as_ref());
        }
        SignatureVersionSpecific::V4 => {
            hasher.update([4u8]);
        }
        SignatureVersionSpecific::V6 { salt } => {
            hasher.update([6u8]);
            hasher.update((salt.len() as u64).to_be_bytes());
            hasher.update(salt);
        }
    }

    hasher.update((config.hashed_subpackets.len() as u64).to_be_bytes());
    for sp in &config.hashed_subpackets {
        hasher.update((sp.write_len() as u64).to_be_bytes());
        let _ = sp.to_writer(&mut Sha256Writer(&mut hasher));
    }

    hasher.finalize().into()
}

/// Compute a 256-bit SHA-256 digest of a [`UserAttribute`]'s serialized wire
/// content without intermediate heap allocations.
///
/// Used by the attribute index to group and match incoming User Attributes
/// (including large JPEG image payloads) in O(N) time instead of O(N²)
/// pairwise payload comparisons, while always confirming exact `PartialEq`
/// equality on bucket hits.
pub(crate) fn user_attribute_digest(attr: &UserAttribute) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    let _ = attr.to_writer(&mut Sha256Writer(&mut hasher));
    hasher.finalize().into()
}

/// Compute a 256-bit SHA-256 digest of a [`Subpacket`]'s wire encoding for
/// O(1) membership lookups when an untrusted base signature carries more than
/// the merge cap unhashed subpackets.
pub(crate) fn subpacket_digest(sp: &Subpacket) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update([u8::from(sp.is_critical)]);
    let _ = sp.to_writer(&mut Sha256Writer(&mut hasher));
    hasher.finalize().into()
}

/// Compare everything used for verification, ignoring packet framing and
/// unhashed subpackets. The signature value alone can also appear on a
/// damaged copy whose signed metadata no longer verifies.
pub(crate) fn same_signed_content(a: &Signature, b: &Signature) -> bool {
    let (Some(left), Some(right)) = (a.config(), b.config()) else {
        return a == b;
    };
    a.signed_hash_value() == b.signed_hash_value()
        && a.signature() == b.signature()
        && left.typ == right.typ
        && left.pub_alg == right.pub_alg
        && left.hash_alg == right.hash_alg
        && left.version_specific == right.version_specific
        && left.hashed_subpackets == right.hashed_subpackets
}
