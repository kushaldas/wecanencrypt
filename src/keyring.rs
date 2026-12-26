//! OpenPGP keyring file operations.
//!
//! These helpers read and write concatenated OpenPGP certificate streams such
//! as `pubring.gpg` style files. Each parsed key is returned with both its
//! [`KeyInfo`] summary and its serialized key bytes, which lets applications
//! inspect the keyring and then import or store selected entries unchanged.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::path::Path;

use pgp::composed::{
    Deserializable, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
};
use pgp::packet::{
    PacketTrait, PublicKey, PublicSubkey, Signature, SignatureType, SignatureVersion, Subpacket,
    SubpacketData, UserAttribute,
};
use pgp::ser::Serialize;
use pgp::types::{
    KeyDetails, KeyVersion, PacketLength, S2kParams, SecretParams, SignedUser, SignedUserAttribute,
    StringToKey, Tag,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::internal::{
    binding_hash_allowed, fingerprint_to_hex, parse_key, parse_public_key, parse_secret_key,
    public_key_to_armored, secret_key_to_bytes, subkey_binding_embedded_signatures,
};
use crate::parse::parse_key_bytes;
use crate::types::KeyInfo;

/// Upper bounds enforced on *incoming* components and signatures during key
/// merges to prevent certificate-flooding and quadratic CPU amplification.
///
/// Verified self-revocations (`KeyRevocation`, `SubkeyRevocation`,
/// `CertRevocation`) are always admitted regardless of these caps so that
/// third-party certification floods can never crowd out a genuine revocation
/// (see ADR 0008 and ADR 0009).
const MAX_UIDS_PER_KEY: usize = 256;
const MAX_USER_ATTRIBUTES_PER_KEY: usize = 64;
const MAX_SUBKEYS_PER_KEY: usize = 256;
const MAX_SELF_SIGNATURES_PER_COMPONENT: usize = 512;
/// Maximum incoming third-party certifications per UID or User Attribute.
/// Sized at 4,096 so heavily cross-signed keys (such as Linux kernel
/// developers, distribution maintainers, and large keysigning-party
/// certificates carrying >1,000 third-party certifications) preserve their
/// Web-of-Trust signatures while still bounding certificate-flooding DoS.
const MAX_THIRD_PARTY_CERTS_PER_COMPONENT: usize = 4_096;
/// Maximum number of *non-revocation* incoming signature verification attempts
/// per component (direct-key signatures, UID/User Attribute certifications, or
/// subkey bindings + embedded back-signatures) in a single merge. Decoupled
/// from [`MAX_THIRD_PARTY_CERTS_PER_COMPONENT`] because third-party
/// certifications with hashed non-primary issuers bypass primary verification
/// in O(1), while preventing a flood on one component from starving sibling
/// legitimate components and leaving revocations (`KeyRevocation`,
/// `SubkeyRevocation`, `CertRevocation`) completely uncapped.
const MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT: usize = 1_024;
/// Maximum total *non-revocation* cryptographic verification attempts across an
/// entire merge call (shared across direct-key signatures, UID/User Attribute
/// certifications, subkey bindings, and embedded back-signatures).
///
/// Component count caps (`MAX_UIDS_PER_KEY`, `MAX_USER_ATTRIBUTES_PER_KEY`,
/// `MAX_SUBKEYS_PER_KEY`) count only *admitted* components; without this
/// merge-wide ceiling, an update carrying arbitrarily many distinct forged
/// components would get a fresh per-component verification budget for every
/// rejected component. Verified revocations remain completely independent of
/// this budget.
const MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE: usize =
    4 * MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT;
const MAX_UNHASHED_SUBPACKETS_PER_SIG: usize = 32;
const MAX_UNHASHED_SUBPACKET_BYTES: usize = 16 * 1024;
/// Maximum distinct unhashed issuer hints of each kind (`IssuerFingerprint`,
/// `IssuerKeyId`) retained on a legacy third-party certification that has no
/// hashed issuer subpackets to disambiguate the true signer.
///
/// Retaining a small bounded set of distinct non-primary hints ensures that a
/// damaged duplicate carrying a wrong non-primary unhashed issuer ahead of the
/// genuine signer's copy cannot prevent `rpgp`'s `match_identity()` from
/// matching the real signer, while still leaving ample room within
/// [`MAX_UNHASHED_SUBPACKETS_PER_SIG`] for optional metadata.
const MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND: usize = 8;
/// Exact maximum serialized byte length of a V4 signature's unhashed subpacket
/// area (RFC 4880 §5.2.3 / RFC 9580 §5.2.3 encode this length as a `u16`).
/// Exceeding `u16::MAX` causes `rpgp` serialization to fail.
const MAX_V4_UNHASHED_AREA_BYTES: usize = u16::MAX as usize;
/// Cumulative serialized byte ceiling for a V6 signature's unhashed subpacket
/// area. V6 encodes the unhashed area length as a `u32`, so 512 KiB leaves
/// ample headroom for large post-quantum back-signatures (e.g. SLH-DSA) plus
/// optional metadata while bounding worst-case memory growth.
const MAX_V6_UNHASHED_AREA_BYTES: usize =
    MAX_UNHASHED_SUBPACKETS_PER_SIG * MAX_UNHASHED_SUBPACKET_BYTES;

/// Parse a keyring file containing multiple keys.
///
/// # Arguments
/// * `path` - Path to the keyring file
///
/// # Returns
/// A list of (KeyInfo, raw_bytes) for each key in the keyring.
///
/// # Example
/// ```no_run
/// use wecanencrypt::parse_keyring_file;
///
/// let keys = parse_keyring_file("pubring.gpg").unwrap();
/// for (info, _bytes) in keys {
///     if let Some(uid) = info.user_ids.first() {
///         println!("{} {}", info.fingerprint, uid.value);
///     }
/// }
/// ```
pub fn parse_keyring_file(path: impl AsRef<Path>) -> Result<Vec<(KeyInfo, Vec<u8>)>> {
    let keyring_data = std::fs::read(path.as_ref())?;
    parse_keyring_bytes(&keyring_data)
}

/// Parse keyring data containing multiple keys.
///
/// # Arguments
/// * `data` - Keyring data (armored or binary)
///
/// # Returns
/// A list of (KeyInfo, raw_bytes) for each key.
///
/// # Example
/// ```no_run
/// use wecanencrypt::parse_keyring_bytes;
///
/// let keyring = std::fs::read("pubring.gpg").unwrap();
/// let keys = parse_keyring_bytes(&keyring).unwrap();
/// println!("parsed {} keys", keys.len());
/// ```
pub fn parse_keyring_bytes(data: &[u8]) -> Result<Vec<(KeyInfo, Vec<u8>)>> {
    let mut results = Vec::new();

    // Try to parse as multiple public keys
    let cursor = Cursor::new(data);
    let (keys_iter, _headers) =
        SignedPublicKey::from_reader_many(cursor).map_err(|e| Error::Parse(e.to_string()))?;

    for key_result in keys_iter {
        match key_result {
            Ok(mut key) => {
                crate::internal::fold_public_subkeys(&mut key);
                let bytes = key.to_bytes().map_err(|e| Error::Crypto(e.to_string()))?;
                let info = parse_key_bytes(&bytes, true)?;
                results.push((info, bytes));
            }
            Err(e) => {
                log::warn!("failed to parse key in keyring: {}", e);
            }
        }
    }

    Ok(results)
}

/// Export multiple keys to a keyring file.
///
/// # Arguments
/// * `keys` - Slice of key data
/// * `output` - Path to write the keyring file
///
/// # Example
/// ```no_run
/// use wecanencrypt::export_keyring_file;
///
/// let key1 = std::fs::read("alice.asc").unwrap();
/// let key2 = std::fs::read("bob.asc").unwrap();
/// export_keyring_file(&[&key1, &key2], "combined.gpg").unwrap();
/// ```
pub fn export_keyring_file(keys: &[&[u8]], output: impl AsRef<Path>) -> Result<()> {
    let mut keyring_data = Vec::new();

    for key_data in keys {
        let (public_key, _is_secret) = parse_key(key_data)?;
        let bytes = public_key
            .to_bytes()
            .map_err(|e| Error::Crypto(e.to_string()))?;
        keyring_data.extend_from_slice(&bytes);
    }

    std::fs::write(output.as_ref(), keyring_data)?;
    Ok(())
}

/// Export multiple keys to an armored keyring.
///
/// # Arguments
/// * `keys` - Slice of key data
///
/// # Returns
/// ASCII-armored keyring containing all keys.
///
/// # Example
/// ```no_run
/// use wecanencrypt::export_keyring_armored;
///
/// let alice = std::fs::read("alice.asc").unwrap();
/// let bob = std::fs::read("bob.asc").unwrap();
/// let armored = export_keyring_armored(&[&alice, &bob]).unwrap();
/// std::fs::write("contacts.asc", armored).unwrap();
/// ```
pub fn export_keyring_armored(keys: &[&[u8]]) -> Result<String> {
    let mut all_armored = String::new();

    for key_data in keys {
        let (public_key, _is_secret) = parse_key(key_data)?;
        let armored = public_key_to_armored(&public_key)?;
        all_armored.push_str(&armored);
        all_armored.push('\n');
    }

    Ok(all_armored)
}

/// Single-pass parsed OpenPGP certificate preserving whether secret packets
/// were present without parsing secret keys twice.
enum ParsedKey {
    Public(Box<SignedPublicKey>),
    Secret(Box<SignedSecretKey>),
}

impl ParsedKey {
    fn primary_public_key(&self) -> &PublicKey {
        match self {
            ParsedKey::Public(pk) => &pk.primary_key,
            ParsedKey::Secret(sk) => sk.primary_key.public_key(),
        }
    }
}

/// Parse OpenPGP certificate bytes once while preserving whether secret key
/// packets were present.
fn parse_key_preserving_secret(data: &[u8]) -> Result<ParsedKey> {
    if let Ok(secret) = parse_secret_key(data) {
        return Ok(ParsedKey::Secret(Box::new(secret)));
    }
    let public = parse_public_key(data)?;
    Ok(ParsedKey::Public(Box::new(public)))
}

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

/// Merge two OpenPGP keys with the same primary key, preserving secret key
/// material from either side while cryptographically verifying incoming
/// components and signatures.
///
/// Merges new verified information (self-signatures, third-party
/// certifications on verified User IDs, verified subkeys, and revocations)
/// from `update_data` into `key_data`. Follows the same overall approach as
/// Sequoia's `Cert::merge_public_and_secret` and `rpgpie`'s
/// `Certificate::merge` / `Tsk::merge`, hardened per ADR 0002, ADR 0008,
/// ADR 0009, and ADR 0010:
///
/// # Merge Pipeline
///
/// 1. **Single-pass parse & primary identity check:** Parses both inputs into
///    `Public` or `Secret` without parsing secret keys twice. Rejects OpenPGP
///    key version mismatches ([`Error::KeyVersionMismatch`]), primary
///    fingerprint mismatches ([`Error::InvalidInput`]), and differing primary
///    public-key parameters ([`Error::InvalidInput`]).
/// 2. **Dispatch across all 4 `(orig, update)` combinations:**
///    - `(Public, Public)` merges via `merge_public_key` and returns public
///      bytes.
///    - `(Secret, Public)` and `(Secret, Secret)` merge via
///      `merge_secret_key`, upgrading GNU dummy stubs when real secret
///      material arrives and preserving existing secret packets otherwise.
///    - `(Public, Secret)` keeps `orig`'s canonicalized details and public
///      subkeys as the base, routes all of `update`'s components through
///      `merge_secret_key` (identical verification trust boundary), and
///      refuses the public-to-secret upgrade if no usable secret material
///      survives on either the primary key or any verified secret subkey.
/// 3. **Uncapped canonicalization of `orig`:** Collapses duplicate UIDs, User
///    Attributes, public subkeys, and secret subkeys (folding any public
///    subkey already in `secret_subkeys` into the secret entry) and
///    deduplicates within-component duplicate signatures (matching
///    `rpgpie::util::canonicalize`) without dropping already-stored bindings
///    past the incoming signature cap. Uses a separate verification budget so
///    stored duplicates cannot consume the budget for incoming updates.
/// 4. **Key details & V4 unhashed-issuer resilience:** Deduplicates incoming
///    components and signatures by full signed content (`same_signed_content`,
///    per ADR 0008) before verification. Verifies primary self-signatures and
///    revocations ignoring tampered *unhashed* issuer subpackets (never
///    altering hashed subpackets), repairing damaged stored copies and
///    preventing a mutated unhashed `IssuerKeyId` from hiding a valid V4
///    signature. Preserves third-party certifications on verified UIDs / User
///    Attributes.
/// 5. **Unified incoming subkey grouping & admission:** Groups incoming
///    `public_subkeys` and `secret_subkeys` by fingerprint before verifying
///    bindings and revocations so split updates (e.g. a verified
///    `SubkeyRevocation` on one packet and a verified `SubkeyBinding` on
///    another) never lose the revocation. Enforces version parity
///    (RFC 9580 §10.1.1), RFC 9980 §7.2 hash rules, and signing-subkey
///    back-signatures (type 0x19). Promotes public subkeys to secret while
///    preserving all stored `prior_sigs` before capping incoming additions,
///    and writes back filtered signature updates (including verified
///    `SubkeyRevocation`s) to an existing public subkey even when secret
///    promotion is rejected.
/// 6. **Two-pass append-only unhashed sanitization & merging:** Strips
///    disallowed or bogus unhashed subpackets and uses two-pass priority
///    (essential verified, inner-sanitized `EmbeddedSignature` — exempting
///    only raw cryptographic signature material for PQC — and valid missing
///    issuer first, evicting trailing optional metadata when needed to stay
///    within both the 32-subpacket count cap and the version-specific
///    cumulative byte limit of `u16::MAX` for V4 / 512 KiB for V6; allowlisted
///    benign metadata up to 16 KiB second).
/// 7. **Resource bounds with uncapped revocations:** Caps incoming UIDs, User
///    Attributes (indexed in O(N) by serialized-content digest), subkeys,
///    self-signatures, third-party certifications, unhashed subpackets, and
///    total non-revocation verification attempts (per component and across the
///    entire merge, with cached back-signature verification) while always
///    admitting verified `KeyRevocation`, `SubkeyRevocation`, and
///    `CertRevocation` signatures independently of those budgets.
///
/// # Note on Bare Revocation Certificates
///
/// Unlike `rpgpie`'s `CertificateInfo::Revocation`, `merge_keys` merges two
/// transferable OpenPGP keys (TPK/TSK) and does not parse standalone bare
/// revocation signature packets (such as `gpg --gen-revoke` output).
///
/// # Security Note on Passphrase-Locked Secret Upgrades
///
/// Because OpenPGP encrypts secret key packets under a passphrase not known
/// to `merge_keys`, this function cannot verify possession of an encrypted
/// incoming secret primary key. Callers merging updates fetched from
/// untrusted remote sources (such as keyservers or email headers) where a
/// public key should never upgrade to secret must strip secret packets before
/// calling `merge_keys`.
///
/// # Arguments
/// * `key_data` - The original key (armored or binary)
/// * `update_data` - The key with new data to merge (armored or binary)
///
/// # Returns
/// Merged key bytes wrapped in `Zeroizing` so any secret material is
/// scrubbed on drop. When both inputs are public only (or an incoming TSK
/// carries no usable secret material), the result is still wrapped in
/// `Zeroizing` and contains public-only bytes.
///
/// # Errors
/// * [`Error::KeyVersionMismatch`] if the two keys have different OpenPGP
///   key versions.
/// * [`Error::InvalidInput`] if the two keys have different primary
///   fingerprints or differing primary public-key parameters.
///
/// # Example
/// ```no_run
/// use wecanencrypt::merge_keys;
///
/// let stored = std::fs::read("alice-old.asc").unwrap();
/// let update = std::fs::read("alice-new.asc").unwrap();
/// let merged = merge_keys(&stored, &update).unwrap();
/// std::fs::write("alice-merged.pgp", &*merged).unwrap();
/// ```
pub fn merge_keys(key_data: &[u8], update_data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let orig = parse_key_preserving_secret(key_data)?;
    let update = parse_key_preserving_secret(update_data)?;

    let orig_primary = orig.primary_public_key();
    let update_primary = update.primary_public_key();

    // RFC 9580 §10.1.1: every subkey of a V6 primary must be V6 and vice versa.
    // A V4 and V6 pair can never represent the same logical certificate, so
    // reject the mismatch before the fingerprint compare to give the caller a
    // precise error instead of a vague "fingerprints differ".
    let orig_version: KeyVersion = orig_primary.version();
    let update_version: KeyVersion = update_primary.version();
    if orig_version != update_version {
        return Err(Error::KeyVersionMismatch {
            existing: orig_version,
            incoming: update_version,
        });
    }

    let fp1 = fingerprint_to_hex(orig_primary);
    let fp2 = fingerprint_to_hex(update_primary);
    if fp1 != fp2 {
        return Err(Error::InvalidInput(format!(
            "Key fingerprints do not match: {} vs {}",
            fp1, fp2
        )));
    }

    if !key_material_matches(orig_primary, update_primary) {
        return Err(Error::InvalidInput(
            "Primary key parameters do not match despite identical fingerprint".to_string(),
        ));
    }

    match (orig, update) {
        (ParsedKey::Public(mut orig_pub), ParsedKey::Public(update_pub)) => {
            merge_public_key(&mut orig_pub, *update_pub);
            orig_pub
                .to_bytes()
                .map(Zeroizing::new)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
        (ParsedKey::Secret(mut orig_sec), ParsedKey::Public(update_pub)) => {
            merge_secret_key(&mut orig_sec, SecretMergeSource::Public(update_pub));
            secret_key_to_bytes(&orig_sec)
        }
        (ParsedKey::Public(orig_pub), ParsedKey::Secret(update_sec)) => {
            // Upgrade: keep `orig_pub`'s existing components as the base and
            // route ALL of `update_sec`'s details, public subkeys, and secret
            // subkeys through `merge_secret_key` (which canonicalizes `orig`
            // under its own bounded budget and verifies all incoming data
            // under a separate merge-wide budget, identical to secret + secret).
            let mut merged = SignedSecretKey::new(
                update_sec.primary_key.clone(),
                orig_pub.details,
                orig_pub.public_subkeys,
                Vec::new(),
            );
            merge_secret_key(&mut merged, SecretMergeSource::Secret(update_sec));

            // Do not flip a public certificate to secret if the incoming TSK
            // carried no usable secret material at all (e.g., stub-only or
            // empty encrypted payloads with no surviving real secret subkeys).
            let any_real_secret = has_usable_secret_material(merged.primary_key.secret_params())
                || merged
                    .secret_subkeys
                    .iter()
                    .any(|sk| has_usable_secret_material(sk.key.secret_params()));
            if !any_real_secret {
                log::warn!(
                    "refusing public-to-secret upgrade for {}: incoming TSK contains no usable secret material",
                    fp1
                );
                return merged
                    .to_public_key()
                    .to_bytes()
                    .map(Zeroizing::new)
                    .map_err(|e| Error::Crypto(e.to_string()));
            }
            secret_key_to_bytes(&merged)
        }
        (ParsedKey::Secret(mut orig_sec), ParsedKey::Secret(update_sec)) => {
            merge_secret_key(&mut orig_sec, SecretMergeSource::Secret(update_sec));
            secret_key_to_bytes(&orig_sec)
        }
    }
}

/// Source of a merge into a `SignedSecretKey`. Either another secret
/// key (we can take its verified `secret_subkeys` too) or a public key (we
/// merge verified signatures/components while leaving our secret material
/// untouched).
enum SecretMergeSource {
    Secret(Box<SignedSecretKey>),
    Public(Box<SignedPublicKey>),
}

/// Merge a public update in place.
///
/// Guards that both primary keys share identical cryptographic material
/// (version, algorithm, creation timestamp, public parameters, and
/// fingerprint) before modifying `orig`, mirroring `rpgpie`'s
/// `Certificate::merge_cert` guard while also defending against V4 SHA-1
/// fingerprint collisions.
///
/// Pipeline:
/// 1. Canonicalize `orig` (uncapped): collapse duplicate UIDs, User
///    Attributes, and subkeys, and deduplicate within-component duplicate
///    signatures while merging safe unhashed metadata.
/// 2. Merge key details (`direct_signatures`, `revocation_signatures`,
///    `users`, `user_attributes`) via [`merge_details`], cryptographically
///    verifying incoming self-signatures/revocations (resilient to tampered
///    V4 unhashed issuers) and preserving third-party certifications on
///    verified components.
/// 3. Merge `public_subkeys` via [`merge_public_subkeys`], grouping duplicate
///    incoming subkey packets and signatures before verifying bindings,
///    back-signatures, RFC 9980 hash constraints, and revocations.
pub(crate) fn merge_public_key(orig: &mut SignedPublicKey, update: SignedPublicKey) {
    if !key_material_matches(&orig.primary_key, &update.primary_key) {
        log::warn!(
            "refusing to merge public key {} into {}: primary key material mismatch",
            fingerprint_to_hex(&update.primary_key),
            fingerprint_to_hex(&orig.primary_key),
        );
        return;
    }
    let mut canonical_budget = MergeVerifyBudget::new();
    canonicalize_public_key(orig, &mut canonical_budget);
    let mut budget = MergeVerifyBudget::new();
    let primary = orig.primary_key.clone();
    merge_details(&mut orig.details, update.details, &primary, &mut budget);
    merge_public_subkeys(
        &mut orig.public_subkeys,
        update.public_subkeys,
        &primary,
        &mut budget,
    );
}

/// Aggregated incoming view of a single subkey fingerprint across both
/// `public_subkeys` and `secret_subkeys` in an update certificate.
///
/// Grouping all incoming packets for a fingerprint before admission ensures
/// that a split update — e.g. a verified `SubkeyRevocation` attached to one
/// packet (or in `public_subkeys`) and a verified `SubkeyBinding` attached to
/// another packet (or in `secret_subkeys`) — is evaluated as a single logical
/// subkey so verified revocations are never dropped before the binding arrives.
struct GroupedIncomingSubkey {
    public_key: PublicSubkey,
    secret_key: Option<pgp::packet::SecretSubkey>,
    signatures: Vec<Signature>,
}

/// Merge an update into an existing secret key in place, preserving and
/// upgrading usable secret key material while verifying all incoming packets.
///
/// Pipeline (extending `rpgpie`'s `Tsk::merge` to all secret/public
/// combinations with merge-time cryptographic verification per ADR 0002,
/// ADR 0008, ADR 0009, and ADR 0010):
/// 1. Canonicalize `orig` (uncapped): collapse duplicate components, fold
///    any `public_subkeys` entry already present in `secret_subkeys` into the
///    secret entry, prefer usable secret material over GNU dummy stubs, and
///    deduplicate within-component duplicate signatures.
/// 2. Upgrade `orig.primary_key` if it is a GNU dummy stub (or empty encrypted
///    payload) and the incoming secret primary carries usable secret material
///    for identical public key parameters.
/// 3. Merge `details` via [`merge_details`].
/// 4. Group all incoming `public_subkeys` and `secret_subkeys` by fingerprint
///    into [`GroupedIncomingSubkey`], rejecting version or public-parameter
///    mismatches and preferring usable secret material over stubs.
/// 5. For each grouped subkey, verify incoming signatures once per distinct
///    signed payload via [`filter_verified_subkey_signature_groups`] and either:
///    - merge into the matching `orig.secret_subkeys` entry (upgrading a stub
///      if real secret material arrived),
///    - promote from `orig.public_subkeys` to `orig.secret_subkeys` (retaining
///      all stored `prior_sigs` before capping new incoming bindings),
///    - merge into the matching `orig.public_subkeys` entry, or
///    - admit as a new subkey only if at least one verified `SubkeyBinding`
///      survives filtering and the subkey count cap is not exceeded.
fn merge_secret_key(orig: &mut SignedSecretKey, source: SecretMergeSource) {
    // Give stored-data canonicalization its own bounded verification budget so
    // duplicate signatures already present in `orig` can never starve incoming
    // update verification, while remaining bounded against malformed stored keys.
    let mut canonical_budget = MergeVerifyBudget::new();
    canonicalize_secret_key(orig, &mut canonical_budget);
    let mut budget = MergeVerifyBudget::new();
    let budget = &mut budget;
    let primary_pub = orig.primary_key.public_key().clone();

    let (src_primary, src_details, src_pub_subkeys, src_sec_subkeys) = match source {
        SecretMergeSource::Secret(sec) => {
            let sec = *sec;
            (
                Some(sec.primary_key),
                sec.details,
                sec.public_subkeys,
                Some(sec.secret_subkeys),
            )
        }
        SecretMergeSource::Public(pubk) => {
            let pubk = *pubk;
            (None, pubk.details, pubk.public_subkeys, None)
        }
    };

    // If `orig`'s primary is a GNU dummy stub (or empty encrypted payload)
    // and `src` carries real secret material for the exact same primary key,
    // upgrade the primary secret packet.
    if let Some(incoming_primary) = src_primary {
        if !has_usable_secret_material(orig.primary_key.secret_params())
            && has_usable_secret_material(incoming_primary.secret_params())
            && key_material_matches(orig.primary_key.public_key(), incoming_primary.public_key())
        {
            orig.primary_key = incoming_primary;
        }
    }

    merge_details(&mut orig.details, src_details, &primary_pub, budget);

    // Group incoming public and secret subkey packets by fingerprint in O(N)
    // before filtering signatures so split revocation + binding packets are
    // always evaluated together and usable secret material wins over GNU stubs.
    let mut grouped: Vec<GroupedIncomingSubkey> = Vec::new();
    let mut grouped_positions: HashMap<pgp::types::Fingerprint, usize> = HashMap::new();

    for sk_update in src_pub_subkeys {
        if sk_update.key.version() != primary_pub.version() {
            log::warn!(
                "dropping public subkey {} with mismatched key version {:?}",
                fingerprint_to_hex(&sk_update.key),
                sk_update.key.version()
            );
            continue;
        }
        let upd_fp = sk_update.fingerprint();
        if let Some(&idx) = grouped_positions.get(&upd_fp) {
            let entry = &mut grouped[idx];
            if !key_material_matches(&entry.public_key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            entry.signatures.extend(sk_update.signatures);
        } else {
            let idx = grouped.len();
            grouped_positions.insert(upd_fp, idx);
            grouped.push(GroupedIncomingSubkey {
                public_key: sk_update.key,
                secret_key: None,
                signatures: sk_update.signatures,
            });
        }
    }

    if let Some(src_sec) = src_sec_subkeys {
        for sk_update in src_sec {
            let upd_fp = sk_update.key.fingerprint();
            if sk_update.key.version() != primary_pub.version() {
                log::warn!(
                    "dropping secret subkey {} with mismatched key version {:?}",
                    hex::encode_upper(upd_fp.as_bytes()),
                    sk_update.key.version()
                );
                continue;
            }
            let subkey_pub = sk_update.key.public_key().clone();
            if let Some(&idx) = grouped_positions.get(&upd_fp) {
                let entry = &mut grouped[idx];
                if !key_material_matches(&entry.public_key, &subkey_pub) {
                    log::warn!(
                        "dropping secret subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let should_take_secret = match &entry.secret_key {
                    None => true,
                    Some(existing_sec) => {
                        !has_usable_secret_material(existing_sec.secret_params())
                            && has_usable_secret_material(sk_update.key.secret_params())
                    }
                };
                if should_take_secret {
                    entry.secret_key = Some(sk_update.key);
                }
                entry.signatures.extend(sk_update.signatures);
            } else {
                let idx = grouped.len();
                grouped_positions.insert(upd_fp, idx);
                grouped.push(GroupedIncomingSubkey {
                    public_key: subkey_pub,
                    secret_key: Some(sk_update.key),
                    signatures: sk_update.signatures,
                });
            }
        }
    }

    // Index already-stored secret and public subkeys by fingerprint so every
    // incoming subkey lookup runs in O(1) instead of scanning linearly.
    let mut sec_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(orig.secret_subkeys.len());
    for (idx, sk) in orig.secret_subkeys.iter().enumerate() {
        sec_positions.insert(sk.key.fingerprint(), idx);
    }
    let mut pub_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(orig.public_subkeys.len());
    for (idx, sk) in orig.public_subkeys.iter().enumerate() {
        pub_positions.insert(sk.fingerprint(), idx);
    }
    let mut promoted_pub: Vec<bool> = vec![false; orig.public_subkeys.len()];
    let mut active_pub_count = orig.public_subkeys.len();

    for entry in grouped {
        budget.begin_component();
        let upd_fp = entry.public_key.fingerprint();

        if let Some(incoming_sec_key) = entry.secret_key {
            if let Some(&sec_idx) = sec_positions.get(&upd_fp) {
                let existing = &mut orig.secret_subkeys[sec_idx];
                if !key_material_matches(existing.key.public_key(), &entry.public_key) {
                    log::warn!(
                        "dropping secret subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(incoming_sec_key.secret_params())
                {
                    existing.key = incoming_sec_key;
                }
                let existing_pub = existing.key.public_key().clone();
                merge_into_existing_subkey(
                    &mut existing.signatures,
                    entry.signatures,
                    &primary_pub,
                    &existing_pub,
                    budget,
                );
            } else {
                // Collect any already-known signatures from `orig.public_subkeys`
                // for this fingerprint (revocations, historical bindings).
                let prior_pub_idx = pub_positions.get(&upd_fp).copied();
                if let Some(idx) = prior_pub_idx {
                    if !key_material_matches(&orig.public_subkeys[idx].key, &entry.public_key) {
                        log::warn!(
                            "dropping secret subkey promotion {} with mismatched public parameters",
                            hex::encode_upper(upd_fp.as_bytes())
                        );
                        continue;
                    }
                } else if active_pub_count + orig.secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY {
                    log::warn!(
                        "dropping new secret subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                } else if !budget.has_non_revocation_budget() {
                    // A brand-new subkey cannot be admitted without verifying a
                    // `SubkeyBinding`, so skip immediately once the merge-wide
                    // non-revocation verification budget is exhausted.
                    continue;
                }

                // Preserve all already-stored public-side signatures (including
                // revocations and newer bindings) BEFORE applying the signature
                // cap to incoming additions, skipping outer re-verification on
                // already-stored bindings.
                let mut combined_sigs: Vec<Signature> = prior_pub_idx
                    .map(|idx| orig.public_subkeys[idx].signatures.clone())
                    .unwrap_or_default();
                let added_verified_binding = merge_into_existing_subkey(
                    &mut combined_sigs,
                    entry.signatures,
                    &primary_pub,
                    &entry.public_key,
                    budget,
                );

                // Require a verified binding signature before admitting or
                // promoting a secret subkey. When promoting from
                // `public_subkeys` without a newly verified incoming binding,
                // verify lazily that at least one stored prior binding is valid.
                let has_verified_binding = added_verified_binding
                    || (prior_pub_idx.is_some()
                        && has_any_verified_stored_subkey_binding(
                            &primary_pub,
                            &entry.public_key,
                            &combined_sigs,
                            budget,
                        ));
                if !has_verified_binding {
                    // Even when promotion to `secret_subkeys` is rejected
                    // (for example, an existing signing public subkey lacks a
                    // valid back-signature), preserve any filtered signature
                    // changes (such as a verified `SubkeyRevocation`) on the
                    // existing public subkey entry so revocations are never lost.
                    if let Some(idx) = prior_pub_idx {
                        orig.public_subkeys[idx].signatures = combined_sigs;
                    }
                    log::warn!(
                        "dropping secret subkey {} with no valid binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }

                if let Some(idx) = prior_pub_idx {
                    promoted_pub[idx] = true;
                    pub_positions.remove(&upd_fp);
                    active_pub_count -= 1;
                }
                let new_sec_idx = orig.secret_subkeys.len();
                sec_positions.insert(upd_fp, new_sec_idx);
                orig.secret_subkeys
                    .push(pgp::composed::SignedSecretSubKey::new(
                        incoming_sec_key,
                        combined_sigs,
                    ));
            }
        } else {
            // Public-only incoming subkey: route signatures into an existing
            // secret or public subkey (skipping outer re-verification on
            // already-stored bindings), or admit as a new public subkey if it
            // carries a verified binding and respects the subkey cap.
            if let Some(&sec_idx) = sec_positions.get(&upd_fp) {
                let existing_sec = &mut orig.secret_subkeys[sec_idx];
                if !key_material_matches(existing_sec.key.public_key(), &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let existing_pub = existing_sec.key.public_key().clone();
                merge_into_existing_subkey(
                    &mut existing_sec.signatures,
                    entry.signatures,
                    &primary_pub,
                    &existing_pub,
                    budget,
                );
            } else if let Some(&pub_idx) = pub_positions.get(&upd_fp) {
                let existing_pub = &mut orig.public_subkeys[pub_idx];
                if !key_material_matches(&existing_pub.key, &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                merge_into_existing_subkey(
                    &mut existing_pub.signatures,
                    entry.signatures,
                    &primary_pub,
                    &existing_pub.key,
                    budget,
                );
            } else {
                if active_pub_count + orig.secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY {
                    log::warn!(
                        "dropping new public subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                }
                if !budget.has_non_revocation_budget() {
                    continue;
                }
                let groups = group_by_signed_content(entry.signatures);
                let verified_sigs = filter_verified_subkey_signature_groups(
                    &primary_pub,
                    &entry.public_key,
                    groups,
                    0,
                    budget,
                );
                if !has_subkey_binding(&verified_sigs) {
                    log::warn!(
                        "dropping new public subkey {} without a verified binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let new_pub_idx = orig.public_subkeys.len();
                pub_positions.insert(upd_fp, new_pub_idx);
                promoted_pub.push(false);
                active_pub_count += 1;
                orig.public_subkeys
                    .push(SignedPublicSubKey::new(entry.public_key, verified_sigs));
            }
        }
    }

    if promoted_pub.iter().any(|&p| p) {
        let mut idx = 0usize;
        orig.public_subkeys.retain(|_| {
            let keep = !promoted_pub[idx];
            idx += 1;
            keep
        });
    }
}

/// Collapse duplicate UIDs, user attributes, public subkeys, and
/// within-component duplicate signatures in `key` without applying incoming
/// signature caps (already-stored signatures are never dropped).
fn canonicalize_public_key(key: &mut SignedPublicKey, budget: &mut MergeVerifyBudget) {
    let primary = key.primary_key.clone();
    canonicalize_details(&mut key.details, &primary, budget);
    canonicalize_public_subkeys(&mut key.public_subkeys, &primary, budget);
}

/// Collapse duplicate UIDs, user attributes, public subkeys, secret subkeys,
/// and within-component duplicate signatures in `key`, folding any public
/// subkey entry whose fingerprint is already in `secret_subkeys` into the
/// secret subkey entry. Never applies incoming signature caps to already-stored
/// signatures.
fn canonicalize_secret_key(key: &mut SignedSecretKey, budget: &mut MergeVerifyBudget) {
    let primary = key.primary_key.public_key().clone();
    canonicalize_details(&mut key.details, &primary, budget);

    // Collapse duplicate secret subkeys by fingerprint using an O(1) position
    // index, preferring usable secret material over GNU dummy stubs and keeping
    // all stored signatures.
    let mut dedup_sec: Vec<pgp::composed::SignedSecretSubKey> =
        Vec::with_capacity(key.secret_subkeys.len());
    let mut sec_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(key.secret_subkeys.len());
    for sk in std::mem::take(&mut key.secret_subkeys) {
        let fp = sk.key.fingerprint();
        if let Some(&idx) = sec_positions.get(&fp) {
            let existing = &mut dedup_sec[idx];
            if key_material_matches(existing.key.public_key(), sk.key.public_key()) {
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(sk.key.secret_params())
                {
                    existing.key = sk.key;
                }
                existing.signatures.extend(sk.signatures);
            }
        } else {
            let idx = dedup_sec.len();
            sec_positions.insert(fp, idx);
            dedup_sec.push(sk);
        }
    }
    key.secret_subkeys = dedup_sec;

    // Collapse duplicate public subkeys using fingerprint indexes, folding any
    // entry that already exists in `secret_subkeys` into that secret subkey
    // without capping already-stored bindings.
    let mut dedup_pub: Vec<SignedPublicSubKey> = Vec::with_capacity(key.public_subkeys.len());
    let mut pub_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(key.public_subkeys.len());
    for sk in std::mem::take(&mut key.public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(&sec_idx) = sec_positions.get(&fp) {
            let existing_sec = &mut key.secret_subkeys[sec_idx];
            if key_material_matches(existing_sec.key.public_key(), &sk.key) {
                existing_sec.signatures.extend(sk.signatures);
            }
        } else if let Some(&pub_idx) = pub_positions.get(&fp) {
            let existing_pub = &mut dedup_pub[pub_idx];
            if key_material_matches(&existing_pub.key, &sk.key) {
                existing_pub.signatures.extend(sk.signatures);
            }
        } else {
            let idx = dedup_pub.len();
            pub_positions.insert(fp, idx);
            dedup_pub.push(sk);
        }
    }
    key.public_subkeys = dedup_pub;

    // Deduplicate within-component duplicate signatures (matching
    // `rpgpie::util::canonicalize`), uncapped so stored bindings survive.
    for sk in &mut key.secret_subkeys {
        let subkey_pub = sk.key.public_key().clone();
        dedup_subkey_signatures(&mut sk.signatures, &primary, &subkey_pub, budget);
    }
    for sk in &mut key.public_subkeys {
        dedup_subkey_signatures(&mut sk.signatures, &primary, &sk.key, budget);
    }
}

/// Deduplicate identical-signed-content signatures already present inside a
/// key-level signature vector (`direct_signatures` or `revocation_signatures`)
/// in O(N) time without applying incoming caps.
///
/// Caches each retained signature's self-signature classification so repeated
/// duplicates of the same stored signature verify at most once.
fn dedup_key_signatures(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    budget.begin_component();
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut verified_self: Vec<Option<bool>> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            let existing = &mut dedup[pos];
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary));
            if needs_merge {
                // Reuse any cached classification for this signed content;
                // merging unhashed subpackets never alters cryptographic validity.
                // If the non-revocation budget is exhausted before `existing`
                // can be classified, leave the stored signature completely
                // untouched rather than treating exhaustion as a negative
                // verification result.
                let is_primary_self = match verified_self[pos] {
                    Some(v) => Some(v),
                    None => {
                        let is_revocation = existing.typ() == Some(SignatureType::KeyRevocation);
                        if is_revocation || budget.try_consume_non_revocation() {
                            let ok = verify_key_self_sig(existing, primary);
                            verified_self[pos] = Some(ok);
                            Some(ok)
                        } else {
                            None
                        }
                    }
                };
                if let Some(is_primary_self) = is_primary_self {
                    let ctx = if is_primary_self {
                        UnhashedMergeContext::PrimarySelf(primary)
                    } else {
                        UnhashedMergeContext::ThirdParty(primary)
                    };
                    merge_unhashed(existing, &sig, ctx, budget);
                }
            }
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            verified_self.push(None);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present inside a
/// UID or User Attribute signature vector in O(N) time without applying
/// incoming caps and without running cryptographic verification when no
/// duplicates exist.
///
/// Caches each retained signature's self-certification classification so
/// repeated duplicates of the same stored signature verify at most once.
fn dedup_component_signatures<C>(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    budget: &mut MergeVerifyBudget,
) where
    C: Serialize + std::fmt::Debug,
{
    budget.begin_component();
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut verified_self: Vec<Option<bool>> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            let existing = &mut dedup[pos];
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary))
                || (has_hashed_non_primary_issuer(existing, primary)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary))
                || (unhashed_subpackets_differ(existing, &sig)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary));
            if needs_merge {
                // Reuse any cached classification for this signed content;
                // merging unhashed subpackets never alters cryptographic validity.
                // If the non-revocation budget is exhausted before `existing`
                // can be classified, leave the stored signature completely
                // untouched so a stored legacy V4 self-certification is never
                // misclassified as `ThirdParty` and stripped of its valid issuer.
                let is_primary_self = match verified_self[pos] {
                    Some(v) => Some(v),
                    None => {
                        let is_revocation = existing.typ() == Some(SignatureType::CertRevocation);
                        if !is_revocation && has_hashed_non_primary_issuer(existing, primary) {
                            verified_self[pos] = Some(false);
                            Some(false)
                        } else if is_revocation || budget.try_consume_non_revocation() {
                            let ok =
                                verify_component_certification(existing, primary, tag, component);
                            verified_self[pos] = Some(ok);
                            Some(ok)
                        } else {
                            None
                        }
                    }
                };
                if let Some(is_primary_self) = is_primary_self {
                    let ctx = if is_primary_self {
                        UnhashedMergeContext::PrimarySelf(primary)
                    } else {
                        UnhashedMergeContext::ThirdParty(primary)
                    };
                    merge_unhashed(existing, &sig, ctx, budget);
                }
            }
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            verified_self.push(None);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present on a subkey
/// in O(N) time without applying incoming caps, merging safe unhashed
/// subpackets (such as a valid back-signature on a duplicate copy) in `Subkey`
/// context.
fn dedup_subkey_signatures(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) {
    budget.begin_component();
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            merge_unhashed(&mut dedup[pos], &sig, ctx, budget);
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Canonicalize `details` in place: deduplicate key-level signatures, fold
/// duplicate UID and User Attribute packets in O(M) time, and deduplicate
/// within-component duplicate signatures (uncapped, matching
/// `rpgpie::util::canonicalize`).
fn canonicalize_details(
    details: &mut SignedKeyDetails,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    dedup_key_signatures(&mut details.direct_signatures, primary, budget);
    dedup_key_signatures(&mut details.revocation_signatures, primary, budget);

    let mut dedup_users: Vec<SignedUser> = Vec::with_capacity(details.users.len());
    let mut user_positions: HashMap<Vec<u8>, usize> = HashMap::with_capacity(details.users.len());
    for user in std::mem::take(&mut details.users) {
        if let Some(&pos) = user_positions.get(user.id.id()) {
            dedup_users[pos].signatures.extend(user.signatures);
        } else {
            let pos = dedup_users.len();
            user_positions.insert(user.id.id().to_vec(), pos);
            dedup_users.push(user);
        }
    }
    for user in &mut dedup_users {
        dedup_component_signatures(&mut user.signatures, primary, Tag::UserId, &user.id, budget);
    }
    details.users = dedup_users;

    // Index User Attributes by serialized-content digest so collapsing
    // duplicate stored attributes runs in O(M) rather than O(M²).
    let mut dedup_attrs: Vec<SignedUserAttribute> =
        Vec::with_capacity(details.user_attributes.len());
    let mut attr_index = UserAttributeIndex::with_capacity(details.user_attributes.len());
    for attr in std::mem::take(&mut details.user_attributes) {
        let digest = user_attribute_digest(&attr.attr);
        if let Some(pos) = attr_index.find_in_slice(&dedup_attrs, &attr.attr, digest) {
            dedup_attrs[pos].signatures.extend(attr.signatures);
        } else {
            let pos = dedup_attrs.len();
            dedup_attrs.push(attr);
            attr_index.insert_digest(digest, pos);
        }
    }
    for attr in &mut dedup_attrs {
        dedup_component_signatures(
            &mut attr.signatures,
            primary,
            Tag::UserAttribute,
            &attr.attr,
            budget,
        );
    }
    details.user_attributes = dedup_attrs;
}

/// Canonicalize already-stored `public_subkeys`: fold duplicate entries by
/// fingerprint and deduplicate within-subkey duplicate signatures without
/// enforcing the incoming binding cap.
fn canonicalize_public_subkeys(
    public_subkeys: &mut Vec<SignedPublicSubKey>,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    let mut dedup: Vec<SignedPublicSubKey> = Vec::with_capacity(public_subkeys.len());
    let mut positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(public_subkeys.len());
    for sk in std::mem::take(public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(&idx) = positions.get(&fp) {
            let existing = &mut dedup[idx];
            if key_material_matches(&existing.key, &sk.key) {
                existing.signatures.extend(sk.signatures);
            }
        } else {
            let idx = dedup.len();
            positions.insert(fp, idx);
            dedup.push(sk);
        }
    }
    for sk in &mut dedup {
        dedup_subkey_signatures(&mut sk.signatures, primary, &sk.key, budget);
    }
    *public_subkeys = dedup;
}

/// True when `sig` is a User ID or User Attribute certification signature
/// (`0x10..=0x13`).
fn is_certification_type(sig: &Signature) -> bool {
    matches!(
        sig.typ(),
        Some(
            SignatureType::CertGeneric
                | SignatureType::CertPersona
                | SignatureType::CertCasual
                | SignatureType::CertPositive
        )
    )
}

/// True when any `IssuerFingerprint` or `IssuerKeyId` on `sig` (hashed,
/// unhashed, or V2/V3 fixed-header) matches `primary`.
///
/// Mirrors `rpgp`'s `Signature::match_identity()` check across both issuer
/// subpacket types.
fn claims_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    sig.issuer_fingerprint().iter().any(|fp| **fp == primary_fp)
        || sig.issuer_key_id().iter().any(|kid| **kid == primary_kid)
}

/// True when `sig` carries at least one `IssuerFingerprint` or `IssuerKeyId`
/// subpacket (or V2/V3 fixed-header issuer key ID).
fn has_any_issuer(sig: &Signature) -> bool {
    !sig.issuer_fingerprint().is_empty() || !sig.issuer_key_id().is_empty()
}

/// True when `sig` carries at least one `IssuerFingerprint` or `IssuerKeyId`
/// (hashed, unhashed, or V2/V3 fixed-header) that does not match `primary`.
fn has_non_primary_issuer_hint(sig: &Signature, primary: &PublicKey) -> bool {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    sig.issuer_fingerprint().iter().any(|fp| **fp != primary_fp)
        || sig.issuer_key_id().iter().any(|kid| **kid != primary_kid)
}

/// True when a duplicate-signature group `(rep, extras)` sharing identical
/// signed content may represent a third-party certification.
///
/// Rejects any signature whose authenticated (hashed or V2/V3 fixed-header)
/// issuer claims `primary` (those are forged self-certifications if primary
/// verification fails). Otherwise inspects issuer hints across `rep` and every
/// duplicate in `extras` so a damaged copy carrying `primary`'s unhashed
/// issuer (or no issuer) ahead of the clean copy cannot suppress a valid
/// legacy V4 third-party certification.
fn group_has_third_party_issuer_hint(
    rep: &Signature,
    extras: &[Signature],
    primary: &PublicKey,
) -> bool {
    if has_hashed_primary_issuer(rep, primary) {
        return false;
    }
    std::iter::once(rep)
        .chain(extras.iter())
        .any(|sig| has_non_primary_issuer_hint(sig, primary))
}

/// True when an already-stored certification clearly identifies a non-primary
/// signer without cryptographic verification: either it declares an
/// authenticated non-primary issuer, or (for legacy V4 unhashed-only
/// certifications) it carries at least one issuer hint and none of its issuer
/// hints claim `primary`.
///
/// Used when partitioning already-stored certifications so heavily cross-signed
/// legacy V4 keys (e.g., 1 self-certification plus >1,000 unhashed-issuer
/// Web-of-Trust certifications) do not exhaust the verification budget just to
/// admit a self-signature update such as an expiry renewal.
fn is_stored_non_primary_cert(sig: &Signature, primary: &PublicKey) -> bool {
    has_hashed_non_primary_issuer(sig, primary)
        || (has_any_issuer(sig) && !claims_primary_issuer(sig, primary))
}

#[cfg(test)]
std::thread_local! {
    static VERIFY_CERT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_KEY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_SUBKEY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_BACKSIG_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SUBPACKET_INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Outcome of checking an embedded primary-key binding back-signature (0x19).
///
/// Separating [`BacksigCheck::BudgetExhausted`] from [`BacksigCheck::Invalid`]
/// keeps incoming admission fail-closed while ensuring cleanup of already-stored
/// unhashed subpackets never removes a valid stored back-signature simply
/// because an update exhausted the merge-wide verification budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BacksigCheck {
    Valid,
    Invalid,
    BudgetExhausted,
}

/// Cache key identifying an embedded back-signature verification context:
/// the signing subkey's fingerprint paired with the back-signature's
/// signed-content SHA-256 digest.
type BacksigCacheKey = (pgp::types::Fingerprint, [u8; 32]);

/// Cached embedded back-signature verification outcomes keyed by
/// [`BacksigCacheKey`], storing unhashed-stripped signatures for exact
/// [`same_signed_content`] confirmation on bucket hits.
type BacksigCache = HashMap<BacksigCacheKey, Vec<(Signature, bool)>>;

/// Per-merge verification budget and embedded back-signature result cache.
///
/// Enforces two nested ceilings on *non-revocation* cryptographic verifications:
/// - [`MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT`] (reset on each
///   component via [`Self::begin_component`]) so a flood on one component cannot
///   starve sibling legitimate components.
/// - [`MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE`] (monotonic for the entire
///   merge) so arbitrarily many rejected forged UIDs, User Attributes, or
///   subkeys cannot bypass CPU limits.
///
/// Embedded back-signature verification outcomes are cached by
/// `(subkey_fingerprint, signed_content)` so repeated checks across
/// sanitization, duplicate unhashed merging, invalid-backsig stripping, and
/// signing-subkey validation verify each distinct back-signature payload at
/// most once.
///
/// Verified revocations (`KeyRevocation`, `SubkeyRevocation`, `CertRevocation`)
/// never consult this budget so floods can never suppress a revocation.
struct MergeVerifyBudget {
    merge_attempts: usize,
    component_attempts: usize,
    backsig_cache: BacksigCache,
    /// Subkey fingerprints that have at least one cached back-signature
    /// outcome in `backsig_cache`. Lets `verify_backsig` short-circuit in O(1)
    /// when the budget is exhausted and no cached entry exists for a subkey,
    /// without hashing uncached attacker-controlled back-signatures.
    cached_backsig_subkeys: HashSet<pgp::types::Fingerprint>,
}

impl MergeVerifyBudget {
    fn new() -> Self {
        Self {
            merge_attempts: 0,
            component_attempts: 0,
            backsig_cache: HashMap::new(),
            cached_backsig_subkeys: HashSet::new(),
        }
    }

    /// Start accounting for a new logical component (direct-key signatures,
    /// one UID, one User Attribute, or one subkey), resetting only the
    /// per-component counter while preserving the merge-wide counter.
    fn begin_component(&mut self) {
        self.component_attempts = 0;
    }

    /// True while both the current component and the overall merge still have
    /// non-revocation verification budget remaining.
    fn has_non_revocation_budget(&self) -> bool {
        self.component_attempts < MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
            && self.merge_attempts < MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
    }

    /// Consume one non-revocation verification attempt if within both the
    /// per-component and merge-wide ceilings.
    fn try_consume_non_revocation(&mut self) -> bool {
        if !self.has_non_revocation_budget() {
            return false;
        }
        self.component_attempts += 1;
        self.merge_attempts += 1;
        true
    }

    /// Verify an embedded primary-key binding back-signature (0x19) from
    /// `subkey` over `primary`, serving cache hits in O(1) without consuming
    /// budget (even after budget exhaustion) and bounding cache misses against
    /// the shared non-revocation verification budget.
    fn verify_backsig(
        &mut self,
        primary: &PublicKey,
        subkey: &PublicSubkey,
        backsig: &Signature,
    ) -> BacksigCheck {
        let subkey_fp = subkey.fingerprint();
        if !self.has_non_revocation_budget() && !self.cached_backsig_subkeys.contains(&subkey_fp) {
            return BacksigCheck::BudgetExhausted;
        }

        let key = (subkey_fp.clone(), signed_content_digest(backsig));
        if let Some(entries) = self.backsig_cache.get(&key) {
            if let Some((_, ok)) = entries
                .iter()
                .find(|(cached, _)| same_signed_content(cached, backsig))
            {
                return if *ok {
                    BacksigCheck::Valid
                } else {
                    BacksigCheck::Invalid
                };
            }
        }

        if !self.try_consume_non_revocation() {
            return BacksigCheck::BudgetExhausted;
        }

        #[cfg(test)]
        VERIFY_BACKSIG_CALLS.with(|c| c.set(c.get() + 1));

        let Some(normalized) = strip_all_unhashed_checked(backsig) else {
            return BacksigCheck::Invalid;
        };
        let ok = normalized
            .verify_primary_key_binding(subkey, primary)
            .is_ok();
        self.cached_backsig_subkeys.insert(subkey_fp);
        self.backsig_cache
            .entry(key)
            .or_default()
            .push((normalized, ok));

        if ok {
            BacksigCheck::Valid
        } else {
            BacksigCheck::Invalid
        }
    }
}

/// True when `sig` uses a new-format fixed-length OpenPGP packet header
/// (`PacketHeader::New { length: PacketLength::Fixed(_), .. }`).
///
/// `rpgp`'s unhashed mutation APIs (`unhashed_subpacket_remove` /
/// `unhashed_subpacket_push`) reject non-fixed lengths (`Indeterminate` /
/// `Partial`), AND on `PacketHeader::Old { header, length: Fixed(len) }`
/// mutating `len` does not update `header.length_type()` — so crossing the
/// 256-byte or 65,536-byte boundary corrupts the serialized packet header.
/// Requiring `PacketHeader::New { Fixed }` ensures any old-format or non-fixed
/// signature is normalized cleanly via [`Signature::from_config`].
fn is_mutable_new_fixed_signature(sig: &Signature) -> bool {
    matches!(
        sig.packet_header(),
        pgp::packet::PacketHeader::New {
            length: PacketLength::Fixed(_),
            ..
        }
    )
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
fn rebuild_signature_with_unhashed(sig: &Signature, unhashed: Vec<Subpacket>) -> Option<Signature> {
    let mut config = sig.config()?.clone();
    let signed_hash_value = sig.signed_hash_value()?;
    let signature = sig.signature()?.clone();
    config.unhashed_subpackets = unhashed;
    Signature::from_config(config, signed_hash_value, signature).ok()
}

/// Normalize `sig` to canonical new-format fixed-length packet framing
/// (`PacketHeader::New { Fixed }`) if it arrived with an old-format or
/// non-fixed packet header (e.g., old-format fixed/indeterminate or partial
/// length).
///
/// Returns `true` if `sig` is already new-format fixed-length (with a known
/// config) or was successfully re-framed; returns `false` if `sig` is an
/// unknown/unsupported format whose framing cannot be normalized.
#[must_use]
fn normalize_signature_framing(sig: &mut Signature) -> bool {
    if is_mutable_new_fixed_signature(sig) {
        return sig.config().is_some();
    }
    let Some(unhashed) = sig.config().map(|c| c.unhashed_subpackets.clone()) else {
        return false;
    };
    let Some(normalized) = rebuild_signature_with_unhashed(sig, unhashed) else {
        return false;
    };
    *sig = normalized;
    true
}

/// Replace `sig`'s unhashed subpacket list in O(N) time, normalizing old-format
/// or non-fixed packet framing when necessary so attacker-reframed signatures
/// cannot silently bypass sanitization/repair or corrupt old-format length
/// headers.
///
/// Returns `true` on success and `false` if the signature format cannot be
/// mutated or re-framed.
#[must_use]
fn replace_unhashed_subpackets(sig: &mut Signature, rebuilt: Vec<Subpacket>) -> bool {
    if !is_mutable_new_fixed_signature(sig) {
        let Some(normalized) = rebuild_signature_with_unhashed(sig, rebuilt) else {
            return false;
        };
        *sig = normalized;
        return true;
    }

    let orig_len = sig.config().map_or(0, |c| c.unhashed_subpackets.len());
    for idx in (0..orig_len).rev() {
        if sig.unhashed_subpacket_remove(idx).is_err() {
            return false;
        }
    }
    for sp in rebuilt {
        if sig.unhashed_subpacket_push(sp).is_err() {
            return false;
        }
    }
    true
}

/// Append `to_push` to `sig`'s unhashed subpacket list, normalizing old-format
/// or non-fixed packet framing first so duplicate repair works cleanly and
/// never corrupts old-format length headers.
///
/// Returns `true` on success and `false` if the signature cannot be normalized
/// or mutated.
#[must_use]
fn append_unhashed_subpackets(sig: &mut Signature, to_push: Vec<Subpacket>) -> bool {
    if to_push.is_empty() {
        return true;
    }
    if !is_mutable_new_fixed_signature(sig) {
        let Some(mut unhashed) = sig.config().map(|c| c.unhashed_subpackets.clone()) else {
            return false;
        };
        unhashed.extend(to_push);
        let Some(normalized) = rebuild_signature_with_unhashed(sig, unhashed) else {
            return false;
        };
        *sig = normalized;
        return true;
    }

    for sp in to_push {
        if sig.unhashed_subpacket_push(sp).is_err() {
            return false;
        }
    }
    true
}

/// Return a clone of `sig` with all unhashed subpackets removed for compact
/// storage in [`MergeVerifyBudget::backsig_cache`]. Because
/// [`same_signed_content`] ignores unhashed subpackets, stripping them
/// preserves exact signed-content identity without retaining attacker-stuffed
/// inner unhashed payloads in memory.
#[cfg(test)]
pub(crate) fn strip_all_unhashed(sig: &Signature) -> Signature {
    rebuild_signature_with_unhashed(sig, Vec::new()).unwrap_or_else(|| sig.clone())
}

/// A malformed signature cannot be verified with attacker-controlled issuer
/// hints left in place.
pub(crate) fn strip_all_unhashed_checked(sig: &Signature) -> Option<Signature> {
    rebuild_signature_with_unhashed(sig, Vec::new())
}

/// Maximum cumulative serialized byte length permitted for a signature's
/// unhashed subpacket area, keyed by [`SignatureVersion`].
///
/// - V4 encodes the unhashed area length as a `u16` (`<= 65,535` bytes);
///   exceeding this causes `rpgp` serialization to fail.
/// - V6 encodes the unhashed area length as a `u32`; we cap cumulative bytes at
///   [`MAX_V6_UNHASHED_AREA_BYTES`] (512 KiB) so large PQC back-signatures
///   (e.g. SLH-DSA) fit alongside optional metadata without unbounded growth.
/// - Legacy V2/V3 signatures have no subpacket areas (`0`).
fn max_unhashed_area_bytes(version: SignatureVersion) -> usize {
    match version {
        SignatureVersion::V4 => MAX_V4_UNHASHED_AREA_BYTES,
        SignatureVersion::V6 => MAX_V6_UNHASHED_AREA_BYTES,
        _ => 0,
    }
}

/// True when `sig` declares at least one *authenticated* (hashed subpacket or
/// V2/V3 fixed-header) issuer matching `primary`.
///
/// Because authenticated issuer fields are covered by the signature digest, a
/// failing certification with an authenticated primary issuer is a forged
/// self-certification and must never be reclassified as a third-party
/// certification even if a duplicate carries a non-primary unhashed issuer.
fn has_hashed_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    if let pgp::packet::SignatureVersionSpecific::V2 { issuer_key_id, .. }
    | pgp::packet::SignatureVersionSpecific::V3 { issuer_key_id, .. } = &config.version_specific
    {
        return *issuer_key_id == primary_kid;
    }
    config.hashed_subpackets.iter().any(|sp| match &sp.data {
        SubpacketData::IssuerFingerprint(fp) => *fp == primary_fp,
        SubpacketData::IssuerKeyId(kid) => *kid == primary_kid,
        _ => false,
    })
}

/// True when `sig` declares at least one *authenticated* (hashed subpacket or
/// V2/V3 fixed-header) issuer and none of its authenticated issuers match
/// `primary`.
///
/// Such a signature can never cryptographically verify as a primary
/// self-signature because rPGP's `match_identity()` inspects authenticated
/// issuers unconditionally. Detecting this cheaply lets third-party
/// certifications with hashed issuers bypass wasted primary verification work.
fn has_hashed_non_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    if let pgp::packet::SignatureVersionSpecific::V2 { issuer_key_id, .. }
    | pgp::packet::SignatureVersionSpecific::V3 { issuer_key_id, .. } = &config.version_specific
    {
        return *issuer_key_id != primary_kid;
    }
    let mut saw_hashed_issuer = false;
    for sp in &config.hashed_subpackets {
        match &sp.data {
            SubpacketData::IssuerFingerprint(fp) => {
                saw_hashed_issuer = true;
                if *fp == primary_fp {
                    return false;
                }
            }
            SubpacketData::IssuerKeyId(kid) => {
                saw_hashed_issuer = true;
                if *kid == primary_kid {
                    return false;
                }
            }
            _ => {}
        }
    }
    saw_hashed_issuer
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

/// True when `kid` is consistent with `fp` per RFC 4880 / RFC 9580 (last 8
/// bytes for V4 fingerprints, first 8 bytes for V5/V6 fingerprints).
fn key_id_matches_fingerprint(kid: &pgp::types::KeyId, fp: &pgp::types::Fingerprint) -> bool {
    use pgp::types::Fingerprint;
    match fp {
        Fingerprint::V4(bytes) => kid.as_ref() == &bytes[12..20],
        Fingerprint::V5(bytes) | Fingerprint::V6(bytes) => kid.as_ref() == &bytes[..8],
        Fingerprint::V2(_) | Fingerprint::V3(_) | Fingerprint::Unknown(_) => false,
    }
}

/// True when an unhashed `IssuerFingerprint` is permissible on a third-party
/// certification: it must not claim `primary` and must be consistent with any
/// hashed `IssuerKeyId` subpackets on the signature.
fn third_party_unhashed_fp_allowed(
    fp: &pgp::types::Fingerprint,
    primary: &PublicKey,
    hashed_kids: &[pgp::types::KeyId],
) -> bool {
    *fp != primary.fingerprint()
        && (hashed_kids.is_empty()
            || hashed_kids
                .iter()
                .any(|kid| key_id_matches_fingerprint(kid, fp)))
}

/// True when an unhashed `IssuerKeyId` is permissible on a third-party
/// certification: it must not claim `primary` and must be consistent with any
/// hashed `IssuerFingerprint` subpackets on the signature.
fn third_party_unhashed_kid_allowed(
    kid: &pgp::types::KeyId,
    primary: &PublicKey,
    hashed_fps: &[pgp::types::Fingerprint],
) -> bool {
    *kid != primary.legacy_key_id()
        && (hashed_fps.is_empty()
            || hashed_fps
                .iter()
                .any(|fp| key_id_matches_fingerprint(kid, fp)))
}

/// True when a third-party signature carries any unhashed `IssuerFingerprint`
/// or `IssuerKeyId` that claims `primary`, duplicates an already-hashed issuer
/// kind, or conflicts with its hashed issuer subpackets.
fn has_conflicting_third_party_unhashed_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let hashed_fps: Vec<pgp::types::Fingerprint> = config
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
            _ => None,
        })
        .collect();
    let hashed_kids: Vec<pgp::types::KeyId> = config
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerKeyId(kid) => Some(*kid),
            _ => None,
        })
        .collect();

    config.unhashed_subpackets.iter().any(|sp| match &sp.data {
        SubpacketData::IssuerFingerprint(fp) => {
            !hashed_fps.is_empty() || !third_party_unhashed_fp_allowed(fp, primary, &hashed_kids)
        }
        SubpacketData::IssuerKeyId(kid) => {
            !hashed_kids.is_empty() || !third_party_unhashed_kid_allowed(kid, primary, &hashed_fps)
        }
        _ => false,
    })
}

/// Strip any unhashed `IssuerFingerprint` or `IssuerKeyId` subpackets on a
/// third-party certification that claim `primary`, duplicate an already-hashed
/// issuer kind, conflict with the signature's hashed issuer subpackets, or
/// repeat an already-retained unhashed issuer hint (capped at
/// [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct hints per kind),
/// in O(N) time without interior vector removals.
fn strip_conflicting_third_party_unhashed_issuers(sig: &mut Signature, primary: &PublicKey) {
    let retained: Option<Vec<Subpacket>> = sig.config().and_then(|c| {
        if c.unhashed_subpackets.is_empty() {
            return None;
        }
        let hashed_fps: Vec<pgp::types::Fingerprint> = c
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
                _ => None,
            })
            .collect();
        let hashed_kids: Vec<pgp::types::KeyId> = c
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerKeyId(kid) => Some(*kid),
                _ => None,
            })
            .collect();

        let mut seen_fps: Vec<pgp::types::Fingerprint> = Vec::new();
        let mut seen_kids: Vec<pgp::types::KeyId> = Vec::new();
        let mut kept: Vec<Subpacket> = Vec::with_capacity(c.unhashed_subpackets.len());
        let mut removed_any = false;

        for sp in &c.unhashed_subpackets {
            let keep = match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => {
                    if !hashed_fps.is_empty()
                        || !third_party_unhashed_fp_allowed(fp, primary, &hashed_kids)
                        || seen_fps.len() >= MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
                        || seen_fps.contains(fp)
                    {
                        false
                    } else {
                        seen_fps.push(fp.clone());
                        true
                    }
                }
                SubpacketData::IssuerKeyId(kid) => {
                    if !hashed_kids.is_empty()
                        || !third_party_unhashed_kid_allowed(kid, primary, &hashed_fps)
                        || seen_kids.len() >= MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
                        || seen_kids.contains(kid)
                    {
                        false
                    } else {
                        seen_kids.push(*kid);
                        true
                    }
                }
                _ => true,
            };
            if keep {
                kept.push(sp.clone());
            } else {
                removed_any = true;
            }
        }

        removed_any.then_some(kept)
    });

    if let Some(rebuilt) = retained {
        if !replace_unhashed_subpackets(sig, rebuilt) {
            log::warn!("failed to normalize or rewrite third-party unhashed issuer subpackets");
        }
    }
}

/// Remove any *unhashed* `IssuerFingerprint` or `IssuerKeyId` subpackets from
/// `sig` that do not match `primary`, duplicate an already-retained matching
/// unhashed issuer of the same kind, or duplicate a matching hashed issuer of
/// the same kind, in O(N) time without interior vector removals.
///
/// Deduplicating repeated matching target issuers prevents a poisoned stored
/// signing binding stuffed with 32 identical copies of the primary's
/// `IssuerKeyId` from exhausting the essential-slot budget and blocking repair
/// from a clean duplicate. Hashed subpackets and stored `EmbeddedSignature`
/// subpackets (including any whose verification budget is exhausted) are never
/// touched here.
fn strip_non_matching_unhashed_issuers(sig: &mut Signature, primary: &PublicKey) {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    let retained: Option<Vec<Subpacket>> = sig.config().and_then(|c| {
        if c.unhashed_subpackets.is_empty() {
            return None;
        }
        let has_hashed_primary_fp = c.hashed_subpackets().any(|sp| {
            matches!(
                &sp.data,
                SubpacketData::IssuerFingerprint(fp) if *fp == primary_fp
            )
        });
        let has_hashed_primary_kid = c.hashed_subpackets().any(|sp| {
            matches!(
                &sp.data,
                SubpacketData::IssuerKeyId(kid) if *kid == primary_kid
            )
        });

        let mut seen_matching_fp = false;
        let mut seen_matching_kid = false;
        let mut kept: Vec<Subpacket> = Vec::with_capacity(c.unhashed_subpackets.len());
        let mut removed_any = false;

        for sp in &c.unhashed_subpackets {
            let keep = match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => {
                    if *fp == primary_fp && !has_hashed_primary_fp && !seen_matching_fp {
                        seen_matching_fp = true;
                        true
                    } else {
                        false
                    }
                }
                SubpacketData::IssuerKeyId(kid) => {
                    if *kid == primary_kid && !has_hashed_primary_kid && !seen_matching_kid {
                        seen_matching_kid = true;
                        true
                    } else {
                        false
                    }
                }
                _ => true,
            };
            if keep {
                kept.push(sp.clone());
            } else {
                removed_any = true;
            }
        }

        removed_any.then_some(kept)
    });

    if let Some(rebuilt) = retained {
        if !replace_unhashed_subpackets(sig, rebuilt) {
            log::warn!("failed to normalize or rewrite primary unhashed issuer subpackets");
        }
    }
}

/// Verify a direct-key signature (0x1F) or key revocation (0x20) against
/// `primary`, ignoring any tampered *unhashed* issuer subpackets.
///
/// Hashed issuer subpackets remain intact and the full cryptographic signature
/// over the primary key and hashed area is still verified against `primary`.
fn verify_key_self_sig(sig: &Signature, primary: &PublicKey) -> bool {
    #[cfg(test)]
    VERIFY_KEY_CALLS.with(|c| c.set(c.get() + 1));
    if !has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_key(primary).is_ok();
    }
    let mut cleaned = sig.clone();
    strip_non_matching_unhashed_issuers(&mut cleaned, primary);
    cleaned.verify_key(primary).is_ok()
}

/// Verify a subkey binding (0x18) or subkey revocation (0x28) against
/// `primary`, recording test instrumentation counters.
fn verify_subkey_sig(sig: &Signature, primary: &PublicKey, subkey_pub: &PublicSubkey) -> bool {
    #[cfg(test)]
    VERIFY_SUBKEY_CALLS.with(|c| c.set(c.get() + 1));
    sig.verify_subkey_binding(primary, subkey_pub).is_ok()
}

/// Verify a User ID / User Attribute certification or revocation against
/// `primary`, ignoring any tampered *unhashed* issuer subpackets so a forged
/// unhashed `IssuerKeyId` on a V4 self-signature cannot hide a valid
/// self-certification or revocation.
fn verify_component_certification<C>(
    sig: &Signature,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) -> bool
where
    C: Serialize + std::fmt::Debug,
{
    #[cfg(test)]
    VERIFY_CERT_CALLS.with(|c| c.set(c.get() + 1));
    if !has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_certification(primary, tag, component).is_ok();
    }
    let mut cleaned = sig.clone();
    strip_non_matching_unhashed_issuers(&mut cleaned, primary);
    cleaned
        .verify_certification(primary, tag, component)
        .is_ok()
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

/// Hash-indexed lookup table mapping [`signed_content_digest`] to indices in a
/// signature slice or group vector, confirming bucket hits with
/// [`same_signed_content`] for exact equality in O(1) amortized time.
struct SignedContentIndex {
    buckets: HashMap<[u8; 32], Vec<usize>>,
}

impl SignedContentIndex {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buckets: HashMap::with_capacity(cap),
        }
    }

    fn from_signatures(sigs: &[Signature]) -> Self {
        let mut index = Self::with_capacity(sigs.len());
        for (idx, sig) in sigs.iter().enumerate() {
            index.insert_digest(signed_content_digest(sig), idx);
        }
        index
    }

    fn find_in_slice(
        &self,
        sigs: &[Signature],
        needle: &Signature,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| same_signed_content(&sigs[idx], needle))
        })
    }

    fn find_in_groups(
        &self,
        groups: &[(Signature, Vec<Signature>)],
        needle: &Signature,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| same_signed_content(&groups[idx].0, needle))
        })
    }

    fn insert_digest(&mut self, digest: [u8; 32], idx: usize) {
        self.buckets.entry(digest).or_default().push(idx);
    }
}

/// Compute a 256-bit SHA-256 digest of a [`UserAttribute`]'s serialized wire
/// content without intermediate heap allocations.
///
/// Used by [`UserAttributeIndex`] to group and match incoming User Attributes
/// (including large JPEG image payloads) in O(N) time instead of O(N²)
/// pairwise payload comparisons, while always confirming exact `PartialEq`
/// equality on bucket hits.
pub(crate) fn user_attribute_digest(attr: &UserAttribute) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    let _ = attr.to_writer(&mut Sha256Writer(&mut hasher));
    hasher.finalize().into()
}

/// Hash-indexed lookup table mapping [`user_attribute_digest`] to indices in a
/// [`SignedUserAttribute`] slice, confirming exact `PartialEq` equality on
/// bucket hits for O(1) amortized attribute grouping and lookup.
struct UserAttributeIndex {
    buckets: HashMap<[u8; 32], Vec<usize>>,
}

impl UserAttributeIndex {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buckets: HashMap::with_capacity(cap),
        }
    }

    fn from_attributes(attrs: &[SignedUserAttribute]) -> Self {
        let mut index = Self::with_capacity(attrs.len());
        for (idx, attr) in attrs.iter().enumerate() {
            index.insert_digest(user_attribute_digest(&attr.attr), idx);
        }
        index
    }

    fn find_in_slice(
        &self,
        attrs: &[SignedUserAttribute],
        needle: &UserAttribute,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| attrs[idx].attr == *needle)
        })
    }

    fn insert_digest(&mut self, digest: [u8; 32], idx: usize) {
        self.buckets.entry(digest).or_default().push(idx);
    }
}

/// Group incoming signatures sharing identical signed content in O(N) time so
/// each distinct signed payload is cryptographically verified at most once.
fn group_by_signed_content(signatures: Vec<Signature>) -> Vec<(Signature, Vec<Signature>)> {
    let mut groups: Vec<(Signature, Vec<Signature>)> = Vec::new();
    let mut index = SignedContentIndex::with_capacity(signatures.len());
    for sig in signatures {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_groups(&groups, &sig, digest) {
            if sig
                .config()
                .is_some_and(|c| !c.unhashed_subpackets.is_empty())
            {
                groups[pos].1.push(sig);
            }
        } else {
            let pos = groups.len();
            groups.push((sig, Vec::new()));
            index.insert_digest(digest, pos);
        }
    }
    groups
}

/// Compute a 256-bit SHA-256 digest of a [`Subpacket`]'s wire encoding for
/// O(1) membership lookups when an untrusted base signature carries more than
/// [`MAX_UNHASHED_SUBPACKETS_PER_SIG`] unhashed subpackets.
fn subpacket_digest(sp: &Subpacket) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update([u8::from(sp.is_critical)]);
    let _ = sp.to_writer(&mut Sha256Writer(&mut hasher));
    hasher.finalize().into()
}

/// Index for exact `Subpacket` membership checks in O(1) amortized time when
/// `slice.len() > MAX_UNHASHED_SUBPACKETS_PER_SIG`, falling back to direct
/// slice scanning for normal small unhashed lists with zero hashing overhead.
enum SubpacketSet<'a> {
    Small(&'a [Subpacket]),
    Indexed {
        slice: &'a [Subpacket],
        buckets: HashMap<[u8; 32], Vec<usize>>,
    },
}

impl<'a> SubpacketSet<'a> {
    fn from_slice(slice: &'a [Subpacket]) -> Self {
        if slice.len() <= MAX_UNHASHED_SUBPACKETS_PER_SIG {
            return Self::Small(slice);
        }
        #[cfg(test)]
        SUBPACKET_INDEX_BUILDS.with(|c| c.set(c.get() + 1));
        let mut buckets: HashMap<[u8; 32], Vec<usize>> = HashMap::with_capacity(slice.len());
        for (idx, sp) in slice.iter().enumerate() {
            buckets.entry(subpacket_digest(sp)).or_default().push(idx);
        }
        Self::Indexed { slice, buckets }
    }

    fn contains(&self, needle: &Subpacket) -> bool {
        match self {
            Self::Small(slice) => slice.contains(needle),
            Self::Indexed { slice, buckets } => buckets
                .get(&subpacket_digest(needle))
                .is_some_and(|indices| indices.iter().any(|&idx| slice[idx] == *needle)),
        }
    }
}

/// True when `source` carries at least one unhashed subpacket not already
/// present on `target`. Avoids redundant signature classification when an
/// incoming duplicate repeats an already-stored signature unchanged, in
/// O(M + N) time even on oversized untrusted base signatures.
fn has_new_unhashed_subpackets(target: &Signature, source: &Signature) -> bool {
    let (Some(c1), Some(c2)) = (target.config(), source.config()) else {
        return false;
    };
    let existing = SubpacketSet::from_slice(&c1.unhashed_subpackets);
    has_new_unhashed_with_index(&existing, c2)
}

fn has_new_unhashed_with_index(
    existing: &SubpacketSet<'_>,
    source: &pgp::packet::SignatureConfig,
) -> bool {
    source
        .unhashed_subpackets
        .iter()
        .any(|sp| !existing.contains(sp))
}

/// Incoming UID / User Attribute signatures partitioned by role after
/// duplicate grouping, verification, and unhashed sanitization.
struct ClassifiedCertSigs {
    /// Cryptographically verified self-certifications (`0x10..=0x13`) issued
    /// by the primary key.
    verified_self_certs: Vec<Signature>,
    /// Cryptographically verified self-revocations (`0x30`, never subject to
    /// admission caps or non-revocation verification budgets).
    verified_revocations: Vec<Signature>,
    /// Third-party certifications (`0x10..=0x13`) carrying a non-primary
    /// issuer hint (preserved for Web-of-Trust verification by callers).
    third_party_certs: Vec<Signature>,
}

/// Classify deduplicated incoming UID or User Attribute signature groups into
/// verified self-certifications, verified self-revocations, and third-party
/// certifications while enforcing `budget` and per-bucket admission caps.
///
/// Classification runs in priority tiers so:
/// 1. Verified `CertRevocation` (0x30) signatures are always admitted without
///    consuming `budget` or respecting admission caps.
/// 2. Certifications with authenticated non-primary issuers bypass primary
///    verification in O(1) and are sanitized in `ThirdParty` context.
/// 3. Groups with any copy claiming `primary` or lacking an issuer are
///    verified ahead of legacy V4 unhashed-only non-primary groups, ensuring
///    self-signature updates (such as expiry renewals) are not starved by
///    >1,024 legacy third-party certifications in the same update.
/// 4. Rejection of a failing or budget-exhausted legacy V4 group inspects
///    issuer hints across `rep` and every duplicate in `extras` so admission
///    never depends on duplicate ordering.
fn classify_grouped_component_signatures<C>(
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    groups: Vec<(Signature, Vec<Signature>)>,
    budget: &mut MergeVerifyBudget,
) -> ClassifiedCertSigs
where
    C: Serialize + std::fmt::Debug,
{
    let mut verified_self_certs = Vec::new();
    let mut verified_revocations = Vec::new();
    let mut third_party_certs = Vec::new();

    // Separate primary-candidate groups from purely non-primary legacy V4
    // groups so primary renewals always run before legacy WoT certifications
    // within the component's verification budget.
    let mut primary_candidate_groups = Vec::new();
    let mut legacy_non_primary_groups = Vec::new();

    for (mut rep, extras) in groups {
        if rep.typ() == Some(SignatureType::CertRevocation) {
            // Revocations are NEVER subject to the non-revocation verification
            // budget or admission cap so floods can never hide a revocation.
            if verify_component_certification(&rep, primary, tag, component) {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    verified_revocations.push(rep);
                }
            }
        } else if is_certification_type(&rep) {
            // Fast path: a certification with a hashed (or V2/V3 fixed-header)
            // issuer that does not match `primary` is authoritatively a
            // third-party certification. Ignore any conflicting unhashed
            // issuer claiming `primary` and let `ThirdParty` sanitization
            // strip it.
            if has_hashed_non_primary_issuer(&rep, primary) {
                if third_party_certs.len() < MAX_THIRD_PARTY_CERTS_PER_COMPONENT {
                    let ctx = UnhashedMergeContext::ThirdParty(primary);
                    if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                        for extra in extras {
                            merge_unhashed(&mut rep, &extra, ctx, budget);
                        }
                        if has_any_issuer(&rep) {
                            third_party_certs.push(rep);
                        }
                    }
                }
            } else {
                let any_claims_primary_or_missing = std::iter::once(&rep)
                    .chain(extras.iter())
                    .any(|sig| claims_primary_issuer(sig, primary) || !has_any_issuer(sig));
                if any_claims_primary_or_missing {
                    primary_candidate_groups.push((rep, extras));
                } else {
                    legacy_non_primary_groups.push((rep, extras));
                }
            }
        }
    }

    for (mut rep, extras) in primary_candidate_groups
        .into_iter()
        .chain(legacy_non_primary_groups)
    {
        let self_full = verified_self_certs.len() >= MAX_SELF_SIGNATURES_PER_COMPONENT;
        let third_party_full = third_party_certs.len() >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
        if self_full && third_party_full {
            break;
        }

        if !budget.try_consume_non_revocation() {
            // When the primary-verification budget is exhausted, still
            // preserve legacy V4 third-party certifications whenever any copy
            // in the group carries a non-primary issuer hint (and no hashed
            // issuer claims `primary`), with 0 crypto verification cost up to
            // `MAX_THIRD_PARTY_CERTS_PER_COMPONENT` so heavily signed legacy
            // keys (e.g. kernel developers) keep their WoT certs regardless of
            // duplicate ordering.
            if !third_party_full && group_has_third_party_issuer_hint(&rep, &extras, primary) {
                let ctx = UnhashedMergeContext::ThirdParty(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    if has_any_issuer(&rep) {
                        third_party_certs.push(rep);
                    }
                }
            }
            continue;
        }

        if verify_component_certification(&rep, primary, tag, component) {
            if !self_full {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    verified_self_certs.push(rep);
                }
            }
        } else if !third_party_full && group_has_third_party_issuer_hint(&rep, &extras, primary) {
            let ctx = UnhashedMergeContext::ThirdParty(primary);
            if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                if has_any_issuer(&rep) {
                    third_party_certs.push(rep);
                }
            }
        }
    }

    ClassifiedCertSigs {
        verified_self_certs,
        verified_revocations,
        third_party_certs,
    }
}

/// Count already-stored self-certifications and third-party certifications on
/// a component while accounting every `verify_component_certification` call
/// against `budget`.
///
/// Stored certifications that clearly identify a non-primary signer
/// ([`is_stored_non_primary_cert`]) are counted directly as third-party
/// certifications without consuming `budget`. Verification stops early as soon
/// as every needed bucket (`need_self` / `need_third_party`) has reached its
/// admission cap.
///
/// Returns `None` if `budget` is exhausted before counting finishes so the
/// caller can fail closed only on buckets whose cap could not be verified,
/// without exceeding `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE` (while
/// preserving all stored signatures and already-admitted verified revocations).
fn count_existing_component_sigs<C>(
    existing: &[Signature],
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    need_self: bool,
    need_third_party: bool,
    budget: &mut MergeVerifyBudget,
) -> Option<(usize, usize)>
where
    C: Serialize + std::fmt::Debug,
{
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;
    for sig in existing {
        if !is_certification_type(sig) {
            continue;
        }
        if is_stored_non_primary_cert(sig, primary) {
            third_party_count += 1;
        } else {
            // Stop early once every needed bucket is already at its admission
            // cap so we do not spend merge-wide budget unnecessarily.
            let self_done = !need_self || self_count >= MAX_SELF_SIGNATURES_PER_COMPONENT;
            let third_party_done =
                !need_third_party || third_party_count >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
            if self_done && third_party_done {
                break;
            }
            if !budget.try_consume_non_revocation() {
                return None;
            }
            if verify_component_certification(sig, primary, tag, component) {
                self_count += 1;
            } else {
                third_party_count += 1;
            }
        }
    }
    Some((self_count, third_party_count))
}

/// Merge grouped incoming signatures into an already-present UID or User
/// Attribute in O(M + N) time without re-verifying already-stored signatures
/// or re-counting existing classifications across duplicate incoming packets.
fn merge_into_existing_component<C>(
    target: &mut Vec<Signature>,
    incoming: Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    budget: &mut MergeVerifyBudget,
) where
    C: Serialize + std::fmt::Debug,
{
    budget.begin_component();
    let target_index = SignedContentIndex::from_signatures(target);
    let mut unseen_groups = Vec::new();

    for (rep, extras) in group_by_signed_content(incoming) {
        let digest = signed_content_digest(&rep);
        if let Some(pos) = target_index.find_in_slice(target, &rep, digest) {
            let existing = &target[pos];
            let membership = existing
                .config()
                .map(|config| SubpacketSet::from_slice(&config.unhashed_subpackets));
            let has_new = |candidate: &Signature| {
                membership.as_ref().is_some_and(|set| {
                    candidate
                        .config()
                        .is_some_and(|config| has_new_unhashed_with_index(set, config))
                })
            };
            let needs_merge = has_new(&rep)
                || extras.iter().any(&has_new)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && (!has_non_matching_unhashed_issuer(&rep, primary)
                        || extras
                            .iter()
                            .any(|extra| !has_non_matching_unhashed_issuer(extra, primary))))
                || (has_hashed_non_primary_issuer(existing, primary)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary))
                || ((unhashed_subpackets_differ(existing, &rep)
                    || extras
                        .iter()
                        .any(|extra| unhashed_subpackets_differ(existing, extra)))
                    && has_conflicting_third_party_unhashed_issuer(existing, primary));
            if needs_merge {
                let existing = &mut target[pos];
                // Revocation repairs remain independent of the non-revocation
                // budget; non-revocation classification is bounded by `budget`.
                // If budget is exhausted before `existing` can be classified,
                // leave the stored signature completely untouched rather than
                // misclassifying a stored legacy V4 self-certification as
                // `ThirdParty` and stripping its valid issuer hint.
                let ctx = if existing.typ() == Some(SignatureType::CertRevocation) {
                    if verify_component_certification(existing, primary, tag, component) {
                        Some(UnhashedMergeContext::PrimarySelf(primary))
                    } else {
                        Some(UnhashedMergeContext::ThirdParty(primary))
                    }
                } else if has_hashed_non_primary_issuer(existing, primary) {
                    Some(UnhashedMergeContext::ThirdParty(primary))
                } else if budget.try_consume_non_revocation() {
                    if verify_component_certification(existing, primary, tag, component) {
                        Some(UnhashedMergeContext::PrimarySelf(primary))
                    } else {
                        Some(UnhashedMergeContext::ThirdParty(primary))
                    }
                } else {
                    None
                };
                if let Some(ctx) = ctx {
                    merge_unhashed_sources(
                        existing,
                        std::iter::once(&rep).chain(extras.iter()),
                        ctx,
                        budget,
                    );
                }
            }
        } else {
            unseen_groups.push((rep, extras));
        }
    }

    if unseen_groups.is_empty() {
        return;
    }

    let classified =
        classify_grouped_component_signatures(primary, tag, component, unseen_groups, budget);

    // Always admit verified self-revocations (uncapped) so third-party
    // certification floods can never suppress a revocation.
    merge_signatures_with_context(
        target,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
        budget,
    );

    // Only count existing stored certifications when there is at least one
    // genuinely new self-cert or third-party cert to add.
    if classified.verified_self_certs.is_empty() && classified.third_party_certs.is_empty() {
        return;
    }

    // Partition already-stored certifications in O(M) without crypto calls:
    // - `stored_non_primary_certs`: stored certifications whose issuer
    //   subpackets identify a non-primary signer (hashed non-primary issuer or
    //   legacy V4 unhashed-only non-primary issuer).
    // - `stored_candidate_self_certs`: stored certifications claiming `primary`
    //   or carrying no issuer subpackets.
    //
    // This gives tight O(M) bounds for both buckets without spending
    // verification budget on legacy V4 third-party certifications:
    // - Self-signature updates (such as expiry renewals on heavily cross-signed
    //   legacy V4 keys) are admitted with 0 recount verifications whenever
    //   `stored_candidate_self_certs + new_self <= MAX_SELF_SIGNATURES_PER_COMPONENT`.
    // - Third-party certifications skip recounting when guaranteed to fit
    //   (`total_stored_certs + new_third_party <= MAX_THIRD_PARTY_CERTS_PER_COMPONENT`)
    //   or when `stored_non_primary_certs` already fills the cap.
    let mut stored_non_primary_certs = 0usize;
    let mut stored_candidate_self_certs = 0usize;
    for sig in target.iter() {
        if is_certification_type(sig) {
            if is_stored_non_primary_cert(sig, primary) {
                stored_non_primary_certs += 1;
            } else {
                stored_candidate_self_certs += 1;
            }
        }
    }
    let total_stored_certs = stored_non_primary_certs + stored_candidate_self_certs;

    let need_self_count = !classified.verified_self_certs.is_empty()
        && stored_candidate_self_certs.saturating_add(classified.verified_self_certs.len())
            > MAX_SELF_SIGNATURES_PER_COMPONENT;
    let third_party_already_full = stored_non_primary_certs >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
    let need_third_party_count = !classified.third_party_certs.is_empty()
        && !third_party_already_full
        && total_stored_certs.saturating_add(classified.third_party_certs.len())
            > MAX_THIRD_PARTY_CERTS_PER_COMPONENT;

    if !need_self_count && !need_third_party_count {
        let mut self_count = stored_candidate_self_certs;
        merge_signatures_bounded(
            target,
            classified.verified_self_certs,
            UnhashedMergeContext::PrimarySelf(primary),
            &mut self_count,
            MAX_SELF_SIGNATURES_PER_COMPONENT,
            budget,
        );
        if !third_party_already_full {
            let mut third_party_count = total_stored_certs;
            merge_signatures_bounded(
                target,
                classified.third_party_certs,
                UnhashedMergeContext::ThirdParty(primary),
                &mut third_party_count,
                MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                budget,
            );
        }
        return;
    }

    match count_existing_component_sigs(
        target,
        primary,
        tag,
        component,
        need_self_count,
        need_third_party_count,
        budget,
    ) {
        Some((mut self_count, mut third_party_count)) => {
            if !need_self_count {
                self_count = stored_candidate_self_certs;
            }
            merge_signatures_bounded(
                target,
                classified.verified_self_certs,
                UnhashedMergeContext::PrimarySelf(primary),
                &mut self_count,
                MAX_SELF_SIGNATURES_PER_COMPONENT,
                budget,
            );
            if !third_party_already_full {
                if !need_third_party_count {
                    third_party_count = total_stored_certs;
                }
                merge_signatures_bounded(
                    target,
                    classified.third_party_certs,
                    UnhashedMergeContext::ThirdParty(primary),
                    &mut third_party_count,
                    MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                    budget,
                );
            }
        }
        None => {
            // Budget was exhausted before stored candidate self-certifications
            // could be recounted: decline any bucket whose cap could not be
            // verified, while still admitting any bucket guaranteed to fit via
            // its O(M) fast bound (all stored signatures and verified
            // revocations remain intact).
            if !need_self_count {
                let mut self_count = stored_candidate_self_certs;
                merge_signatures_bounded(
                    target,
                    classified.verified_self_certs,
                    UnhashedMergeContext::PrimarySelf(primary),
                    &mut self_count,
                    MAX_SELF_SIGNATURES_PER_COMPONENT,
                    budget,
                );
            }
            if !need_third_party_count && !third_party_already_full {
                let mut third_party_count = total_stored_certs;
                merge_signatures_bounded(
                    target,
                    classified.third_party_certs,
                    UnhashedMergeContext::ThirdParty(primary),
                    &mut third_party_count,
                    MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                    budget,
                );
            }
        }
    }
}

/// Assemble the initial signature list for a newly admitted UID or User
/// Attribute: verified self-revocations are always retained uncapped, while
/// verified self-certifications and third-party certifications respect their
/// independent per-component caps.
fn build_new_component_sigs(
    classified: ClassifiedCertSigs,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) -> Vec<Signature> {
    let mut sigs = Vec::new();
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;

    merge_signatures_with_context(
        &mut sigs,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
        budget,
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.verified_self_certs,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut self_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
        budget,
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.third_party_certs,
        UnhashedMergeContext::ThirdParty(primary),
        &mut third_party_count,
        MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
        budget,
    );
    sigs
}

/// Merge the signature-bearing fields of `src` into `dst`:
/// direct-key sigs, revocation sigs, UID + sigs, user-attr + sigs.
/// All incoming self-signatures, revocations, and new UIDs / User Attributes
/// are cryptographically verified against `primary` before admission, with
/// non-revocation verification work bounded by `budget`.
fn merge_details(
    dst: &mut SignedKeyDetails,
    src: SignedKeyDetails,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    let primary_ctx = UnhashedMergeContext::PrimarySelf(primary);

    // Direct-key signatures (0x1F): deduplicate incoming packets in O(N)
    // before verifying, merge safe unhashed metadata (and repair bogus
    // unhashed issuers) on already-present matches, and admit only verified
    // self-signatures up to both the admission cap and the shared
    // non-revocation verification budget.
    budget.begin_component();
    let mut direct_index = SignedContentIndex::from_signatures(&dst.direct_signatures);
    let mut direct_count = dst.direct_signatures.len();
    for (mut rep, extras) in group_by_signed_content(src.direct_signatures) {
        if rep.typ() != Some(SignatureType::Key) {
            continue;
        }
        let digest = signed_content_digest(&rep);
        if let Some(pos) = direct_index.find_in_slice(&dst.direct_signatures, &rep, digest) {
            let existing = &mut dst.direct_signatures[pos];
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && budget.try_consume_non_revocation()
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx, budget);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx, budget);
                }
            }
        } else if direct_count < MAX_SELF_SIGNATURES_PER_COMPONENT
            && budget.try_consume_non_revocation()
            && verify_key_self_sig(&rep, primary)
            && sanitize_incoming_unhashed(&mut rep, primary_ctx, budget)
        {
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx, budget);
            }
            let pos = dst.direct_signatures.len();
            dst.direct_signatures.push(rep);
            direct_index.insert_digest(digest, pos);
            direct_count += 1;
        }
    }

    // Primary-key revocations (0x20): deduplicate incoming packets in O(N),
    // admit only verified self-revocations (resilient to tampered V4 unhashed
    // issuers), uncapped and never subject to the non-revocation budget so
    // valid revocations are never dropped.
    let mut rev_index = SignedContentIndex::from_signatures(&dst.revocation_signatures);
    for (mut rep, extras) in group_by_signed_content(src.revocation_signatures) {
        if rep.typ() != Some(SignatureType::KeyRevocation) {
            continue;
        }
        let digest = signed_content_digest(&rep);
        if let Some(pos) = rev_index.find_in_slice(&dst.revocation_signatures, &rep, digest) {
            let existing = &mut dst.revocation_signatures[pos];
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx, budget);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx, budget);
                }
            }
        } else if verify_key_self_sig(&rep, primary)
            && sanitize_incoming_unhashed(&mut rep, primary_ctx, budget)
        {
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx, budget);
            }
            let pos = dst.revocation_signatures.len();
            dst.revocation_signatures.push(rep);
            rev_index.insert_digest(digest, pos);
        }
    }

    // Index existing UIDs in O(M) and collapse duplicate incoming UID packets
    // in O(N) before verification. When `dst.users` is already at
    // `MAX_UIDS_PER_KEY`, skip brand-new incoming UIDs immediately rather than
    // grouping them only to drop them later.
    let mut dst_user_positions: HashMap<Vec<u8>, usize> = HashMap::with_capacity(dst.users.len());
    for (idx, u) in dst.users.iter().enumerate() {
        dst_user_positions.insert(u.id.id().to_vec(), idx);
    }
    let dst_users_full = dst.users.len() >= MAX_UIDS_PER_KEY;
    let mut grouped_users: Vec<SignedUser> = Vec::new();
    let mut user_positions: HashMap<Vec<u8>, usize> = HashMap::new();
    for uid_update in src.users {
        if dst_users_full && !dst_user_positions.contains_key(uid_update.id.id()) {
            continue;
        }
        if let Some(&idx) = user_positions.get(uid_update.id.id()) {
            grouped_users[idx].signatures.extend(uid_update.signatures);
        } else {
            let idx = grouped_users.len();
            user_positions.insert(uid_update.id.id().to_vec(), idx);
            grouped_users.push(uid_update);
        }
    }

    // User IDs: merge classified signatures into existing UIDs, and admit new
    // UIDs only when the cap allows and they carry at least one verified
    // self-certification.
    for uid_update in grouped_users {
        if let Some(&dst_idx) = dst_user_positions.get(uid_update.id.id()) {
            let existing = &mut dst.users[dst_idx];
            merge_into_existing_component(
                &mut existing.signatures,
                uid_update.signatures,
                primary,
                Tag::UserId,
                &existing.id,
                budget,
            );
        } else {
            if dst.users.len() >= MAX_UIDS_PER_KEY {
                log::warn!(
                    "dropping incoming UID '{}': reached max UIDs ({})",
                    String::from_utf8_lossy(uid_update.id.id()),
                    MAX_UIDS_PER_KEY
                );
                continue;
            }
            budget.begin_component();
            if !budget.has_non_revocation_budget() {
                // A brand-new UID requires at least one verified self-cert;
                // once the merge-wide non-revocation budget is exhausted, none
                // can be verified so skip grouping/classification work.
                continue;
            }
            let grouped_sigs = group_by_signed_content(uid_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserId,
                &uid_update.id,
                grouped_sigs,
                budget,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!(
                    "dropping incoming UID '{}' with no verified self-certification",
                    String::from_utf8_lossy(uid_update.id.id())
                );
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary, budget);
            let new_idx = dst.users.len();
            dst_user_positions.insert(uid_update.id.id().to_vec(), new_idx);
            dst.users.push(SignedUser::new(uid_update.id, sigs));
        }
    }

    // Index existing User Attributes by serialized-content digest in O(M) and
    // collapse duplicate incoming User Attributes in O(N) (confirming exact
    // `PartialEq` on bucket hits), avoiding O(N²) pairwise image comparisons.
    // When `dst.user_attributes` is already full, skip brand-new attributes
    // immediately without inserting them into `grouped_attrs`.
    let mut dst_attr_index = UserAttributeIndex::from_attributes(&dst.user_attributes);
    let dst_attrs_full = dst.user_attributes.len() >= MAX_USER_ATTRIBUTES_PER_KEY;
    let mut grouped_attrs: Vec<(SignedUserAttribute, [u8; 32])> = Vec::new();
    let mut grouped_attr_index = UserAttributeIndex::with_capacity(src.user_attributes.len());
    for attr_update in src.user_attributes {
        let digest = user_attribute_digest(&attr_update.attr);
        if dst_attrs_full
            && dst_attr_index
                .find_in_slice(&dst.user_attributes, &attr_update.attr, digest)
                .is_none()
        {
            continue;
        }
        let existing_grouped_pos = grouped_attr_index.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| grouped_attrs[idx].0.attr == attr_update.attr)
        });
        if let Some(pos) = existing_grouped_pos {
            grouped_attrs[pos]
                .0
                .signatures
                .extend(attr_update.signatures);
        } else {
            let pos = grouped_attrs.len();
            grouped_attrs.push((attr_update, digest));
            grouped_attr_index.insert_digest(digest, pos);
        }
    }

    // User Attributes: same rules as User IDs.
    for (attr_update, digest) in grouped_attrs {
        if let Some(dst_idx) =
            dst_attr_index.find_in_slice(&dst.user_attributes, &attr_update.attr, digest)
        {
            let existing = &mut dst.user_attributes[dst_idx];
            merge_into_existing_component(
                &mut existing.signatures,
                attr_update.signatures,
                primary,
                Tag::UserAttribute,
                &existing.attr,
                budget,
            );
        } else {
            if dst.user_attributes.len() >= MAX_USER_ATTRIBUTES_PER_KEY {
                log::warn!(
                    "dropping incoming User Attribute: reached max User Attributes ({})",
                    MAX_USER_ATTRIBUTES_PER_KEY
                );
                continue;
            }
            budget.begin_component();
            if !budget.has_non_revocation_budget() {
                continue;
            }
            let grouped_sigs = group_by_signed_content(attr_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserAttribute,
                &attr_update.attr,
                grouped_sigs,
                budget,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!("dropping incoming User Attribute with no verified self-certification");
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary, budget);
            let new_idx = dst.user_attributes.len();
            dst.user_attributes
                .push(SignedUserAttribute::new(attr_update.attr, sigs));
            dst_attr_index.insert_digest(digest, new_idx);
        }
    }
}

/// True when `sigs` contains at least one `SubkeyBinding` (0x18) signature.
fn has_subkey_binding(sigs: &[Signature]) -> bool {
    sigs.iter()
        .any(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
}

/// Check whether a `SubkeyBinding` carries at least one cryptographically
/// verified primary-key binding back-signature (0x19) across all hashed and
/// unhashed `EmbeddedSignature` subpackets, using `budget` for signed-content
/// result caching and CPU budgeting.
///
/// Continues scanning after a [`BacksigCheck::BudgetExhausted`] cache miss so
/// a later entry whose signed content is already cached as valid is still
/// accepted without performing any additional cryptographic verifications.
///
/// Downstream consumers (`renew_subkey_binding` in `src/key.rs` and
/// `has_verified_lookup_binding` in `src/network.rs`) scan the exact same
/// `subkey_binding_embedded_signatures` iterator so bindings admitted here
/// with an invalid earlier hashed `EmbeddedSignature` followed by a valid
/// back-signature are accepted consistently across the crate.
fn subkey_binding_has_valid_backsig_budgeted(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    binding: &Signature,
    budget: &mut MergeVerifyBudget,
) -> bool {
    for backsig in subkey_binding_embedded_signatures(binding) {
        match budget.verify_backsig(primary, subkey_pub, backsig) {
            BacksigCheck::Valid => return true,
            BacksigCheck::Invalid | BacksigCheck::BudgetExhausted => {}
        }
    }
    false
}

/// Remove invalid unhashed `EmbeddedSignature` subpackets from `sig` so they
/// cannot shadow a valid back-signature, deduplicate repeated identical
/// back-signatures by [`same_signed_content`], and sanitize any retained
/// verified back-signature's own unhashed area in O(N) time.
///
/// Uses `budget` for cached, bounded verification: if the verification budget
/// is exhausted on an uncached stored back-signature, that stored entry is
/// left intact rather than mistakenly deleted, while later cached-valid or
/// cached-invalid entries still consult the cache with zero crypto calls.
fn strip_invalid_and_sanitize_unhashed_embedded_sigs(
    sig: &mut Signature,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) {
    enum StoredAction {
        KeepOriginal,
        Replace(Subpacket),
        Remove,
    }

    let (actions, any_change) = {
        let Some(config) = sig.config() else {
            return;
        };
        let n = config.unhashed_subpackets.len();
        if n == 0 {
            return;
        }

        let mut actions: Vec<StoredAction> = Vec::with_capacity(n);
        let mut seen_valid_backsigs: Vec<&Signature> = Vec::new();
        let mut seen_exhausted_backsigs: HashMap<[u8; 32], Vec<&Subpacket>> = HashMap::new();
        let mut any_change = false;

        for sp in &config.unhashed_subpackets {
            match &sp.data {
                SubpacketData::EmbeddedSignature(backsig) => {
                    if seen_valid_backsigs
                        .iter()
                        .any(|prev| same_signed_content(prev, backsig))
                    {
                        actions.push(StoredAction::Remove);
                        any_change = true;
                        continue;
                    }
                    match budget.verify_backsig(primary, subkey_pub, backsig) {
                        BacksigCheck::Valid => {
                            if let Some(sanitized_sp) = sanitize_embedded_backsig(
                                backsig,
                                subkey_pub,
                                sp.is_critical,
                                usize::MAX,
                            ) {
                                seen_valid_backsigs.push(backsig);
                                if sanitized_sp == *sp {
                                    actions.push(StoredAction::KeepOriginal);
                                } else {
                                    actions.push(StoredAction::Replace(sanitized_sp));
                                    any_change = true;
                                }
                            } else {
                                actions.push(StoredAction::Remove);
                                any_change = true;
                            }
                        }
                        BacksigCheck::Invalid => {
                            actions.push(StoredAction::Remove);
                            any_change = true;
                        }
                        BacksigCheck::BudgetExhausted => {
                            // Fail safe for already-stored data: preserve the
                            // first copy of each unverified stored back-signature
                            // when the merge budget runs out, while collapsing
                            // exact duplicates in O(1) amortized time so repeated
                            // copies cannot exhaust essential slots.
                            let bucket = seen_exhausted_backsigs
                                .entry(subpacket_digest(sp))
                                .or_default();
                            if bucket.contains(&sp) {
                                actions.push(StoredAction::Remove);
                                any_change = true;
                            } else {
                                bucket.push(sp);
                                actions.push(StoredAction::KeepOriginal);
                            }
                        }
                    }
                }
                _ => actions.push(StoredAction::KeepOriginal),
            }
        }
        (actions, any_change)
    };

    if !any_change {
        return;
    }

    let rebuilt: Vec<Subpacket> = {
        let Some(config) = sig.config() else {
            return;
        };
        actions
            .into_iter()
            .enumerate()
            .filter_map(|(idx, action)| match action {
                StoredAction::KeepOriginal => Some(config.unhashed_subpackets[idx].clone()),
                StoredAction::Replace(sp) => Some(sp),
                StoredAction::Remove => None,
            })
            .collect()
    };
    if !replace_unhashed_subpackets(sig, rebuilt) {
        log::warn!("failed to normalize or rewrite stored embedded back-signature subpackets");
    }
}

/// Filter grouped incoming subkey signatures against `primary`, applying both
/// the binding admission cap and the shared non-revocation verification budget
/// while keeping `SubkeyRevocation` (0x28) completely uncapped and unbudgeted.
///
/// Grouping before checking [`subkey_binding_has_valid_backsig_budgeted`]
/// ensures that:
/// - Each distinct signed payload is cryptographically verified at most once.
/// - If one incoming copy of a signing-subkey binding carries optional
///   metadata and another duplicate copy carries the valid unhashed
///   back-signature, both are combined before back-signature enforcement.
///
/// Keeps only:
/// - `SubkeyBinding` (0x18) signatures that pass `binding_hash_allowed`
///   (RFC 9980 §7.2), cryptographically verify against `primary`, and (if the
///   signing flag is set) carry a verified primary-key binding back-signature
///   (0x19).
/// - `SubkeyRevocation` (0x28) signatures that cryptographically verify
///   against `primary`.
fn filter_verified_subkey_signature_groups(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    groups: Vec<(Signature, Vec<Signature>)>,
    existing_binding_count: usize,
    budget: &mut MergeVerifyBudget,
) -> Vec<Signature> {
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut verified = Vec::new();
    let mut binding_count = existing_binding_count;

    for (mut rep, extras) in groups {
        match rep.typ() {
            Some(SignatureType::SubkeyBinding) => {
                if binding_count >= MAX_SELF_SIGNATURES_PER_COMPONENT {
                    continue;
                }
                if !binding_hash_allowed(&rep, subkey_pub) {
                    log::warn!(
                        "dropping subkey {} binding with disallowed hash {:?}",
                        fingerprint_to_hex(subkey_pub),
                        rep.hash_alg()
                    );
                    continue;
                }
                if !budget.try_consume_non_revocation() {
                    continue;
                }
                if !verify_subkey_sig(&rep, primary, subkey_pub) {
                    continue;
                }
                if !sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    continue;
                }
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                if rep.key_flags().sign()
                    && !subkey_binding_has_valid_backsig_budgeted(primary, subkey_pub, &rep, budget)
                {
                    log::warn!(
                        "dropping signing subkey {} binding without valid back-signature",
                        fingerprint_to_hex(subkey_pub)
                    );
                    continue;
                }
                verified.push(rep);
                binding_count += 1;
            }
            // Subkey revocations bypass both the binding cap and the
            // non-revocation verification budget.
            Some(SignatureType::SubkeyRevocation)
                if verify_subkey_sig(&rep, primary, subkey_pub)
                    && sanitize_incoming_unhashed(&mut rep, ctx, budget) =>
            {
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                verified.push(rep);
            }
            _ => {}
        }
    }
    verified
}

/// Lazily check whether an already-stored signature list contains at least one
/// cryptographically verified `SubkeyBinding` (used when promoting an existing
/// public subkey to `secret_subkeys` without a newly admitted incoming binding).
fn has_any_verified_stored_subkey_binding(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    stored_sigs: &[Signature],
    budget: &mut MergeVerifyBudget,
) -> bool {
    for sig in stored_sigs {
        if sig.typ() != Some(SignatureType::SubkeyBinding) || !binding_hash_allowed(sig, subkey_pub)
        {
            continue;
        }
        if !budget.try_consume_non_revocation() {
            return false;
        }
        if verify_subkey_sig(sig, primary, subkey_pub)
            && (!sig.key_flags().sign()
                || subkey_binding_has_valid_backsig_budgeted(primary, subkey_pub, sig, budget))
        {
            return true;
        }
    }
    false
}

/// True when `target` and `source` have different unhashed subpacket lists
/// (for example when `target` holds a poisoned `[bad_backsig, valid_backsig]`
/// list and `source` carries only `[valid_backsig]`).
fn unhashed_subpackets_differ(target: &Signature, source: &Signature) -> bool {
    match (target.config(), source.config()) {
        (Some(c1), Some(c2)) => c1.unhashed_subpackets != c2.unhashed_subpackets,
        _ => false,
    }
}

/// True when `sig` carries more than one unhashed `EmbeddedSignature`
/// subpacket (which can indicate a forged back-signature shadowing a valid
/// one).
fn has_multiple_unhashed_embedded_sigs(sig: &Signature) -> bool {
    sig.config().is_some_and(|c| {
        c.unhashed_subpackets
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .count()
            > 1
    })
}

/// Merge incoming signatures into an already-present subkey in O(M + N) time:
/// - Matches incoming groups against `target` via [`SignedContentIndex`] first,
///   skipping outer `verify_subkey_binding` calls on already-stored bindings
///   while still merging safe unhashed subpackets (and cryptographically
///   verifying any incoming `EmbeddedSignature` back-signatures through
///   `budget`).
/// - Verifies only genuinely unseen incoming groups via
///   [`filter_verified_subkey_signature_groups`], bounding non-revocation
///   binding verifications while keeping `SubkeyRevocation` uncapped.
///
/// Returns `true` if at least one newly verified `SubkeyBinding` was admitted.
fn merge_into_existing_subkey(
    target: &mut Vec<Signature>,
    incoming: Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) -> bool {
    budget.begin_component();
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut target_index = SignedContentIndex::from_signatures(target);
    let mut unseen_groups = Vec::new();

    for (rep, extras) in group_by_signed_content(incoming) {
        let digest = signed_content_digest(&rep);
        if let Some(pos) = target_index.find_in_slice(target, &rep, digest) {
            let existing = &target[pos];
            let membership = existing
                .config()
                .map(|config| SubpacketSet::from_slice(&config.unhashed_subpackets));
            let has_new = |candidate: &Signature| {
                membership.as_ref().is_some_and(|set| {
                    candidate
                        .config()
                        .is_some_and(|config| has_new_unhashed_with_index(set, config))
                })
            };
            let needs_merge = has_new(&rep)
                || extras.iter().any(&has_new)
                || has_non_matching_unhashed_issuer(existing, primary)
                || (existing.typ() == Some(SignatureType::SubkeyBinding)
                    && (unhashed_subpackets_differ(existing, &rep)
                        || has_multiple_unhashed_embedded_sigs(existing)));
            if needs_merge {
                let existing = &mut target[pos];
                merge_unhashed_sources(
                    existing,
                    std::iter::once(&rep).chain(extras.iter()),
                    ctx,
                    budget,
                );
            }
        } else {
            unseen_groups.push((rep, extras));
        }
    }

    if unseen_groups.is_empty() {
        return false;
    }

    let existing_binding_count = target
        .iter()
        .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding))
        .count();
    let verified_new = filter_verified_subkey_signature_groups(
        primary,
        subkey_pub,
        unseen_groups,
        existing_binding_count,
        budget,
    );
    let added_binding = has_subkey_binding(&verified_new);
    for sig in verified_new {
        let digest = signed_content_digest(&sig);
        let pos = target.len();
        target.push(sig);
        target_index.insert_digest(digest, pos);
    }
    added_binding
}

/// Merge `src` public subkeys into `dst`: first collapse duplicate incoming
/// subkey packets by fingerprint in O(N) (so split revocation + binding
/// packets are evaluated together), skip outer re-verification on already-
/// stored bindings for existing subkeys, and append new subkeys only when they
/// carry a verified `SubkeyBinding` (respecting version parity, caps, and the
/// shared verification budget).
fn merge_public_subkeys(
    dst: &mut Vec<SignedPublicSubKey>,
    src: Vec<SignedPublicSubKey>,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    let mut grouped_src: Vec<SignedPublicSubKey> = Vec::new();
    let mut grouped_positions: HashMap<pgp::types::Fingerprint, usize> = HashMap::new();
    for sk_update in src {
        if sk_update.key.version() != primary.version() {
            log::warn!(
                "dropping public subkey {} with mismatched key version {:?}",
                fingerprint_to_hex(&sk_update.key),
                sk_update.key.version()
            );
            continue;
        }
        let upd_fp = sk_update.fingerprint();
        if let Some(&idx) = grouped_positions.get(&upd_fp) {
            let existing = &mut grouped_src[idx];
            if !key_material_matches(&existing.key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            existing.signatures.extend(sk_update.signatures);
        } else {
            let idx = grouped_src.len();
            grouped_positions.insert(upd_fp, idx);
            grouped_src.push(sk_update);
        }
    }

    let mut dst_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(dst.len());
    for (idx, sk) in dst.iter().enumerate() {
        dst_positions.insert(sk.fingerprint(), idx);
    }

    for sk_update in grouped_src {
        let upd_fp = sk_update.fingerprint();
        if let Some(&dst_idx) = dst_positions.get(&upd_fp) {
            let existing = &mut dst[dst_idx];
            if !key_material_matches(&existing.key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            merge_into_existing_subkey(
                &mut existing.signatures,
                sk_update.signatures,
                primary,
                &existing.key,
                budget,
            );
        } else {
            if dst.len() >= MAX_SUBKEYS_PER_KEY {
                log::warn!(
                    "dropping new public subkey {}: reached max subkeys ({})",
                    hex::encode_upper(upd_fp.as_bytes()),
                    MAX_SUBKEYS_PER_KEY
                );
                continue;
            }
            budget.begin_component();
            if !budget.has_non_revocation_budget() {
                continue;
            }
            let groups = group_by_signed_content(sk_update.signatures);
            let verified_sigs =
                filter_verified_subkey_signature_groups(primary, &sk_update.key, groups, 0, budget);
            if !has_subkey_binding(&verified_sigs) {
                log::warn!(
                    "dropping new public subkey {} without a verified binding signature",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            let new_idx = dst.len();
            dst_positions.insert(upd_fp, new_idx);
            dst.push(SignedPublicSubKey::new(sk_update.key, verified_sigs));
        }
    }
}

/// Context controlling which unhashed subpackets are safe to retain or absorb
/// during signature sanitization and duplicate-signature merging.
#[derive(Clone, Copy)]
enum UnhashedMergeContext<'a> {
    /// Verified self-signature issued by `primary`.
    PrimarySelf(&'a PublicKey),
    /// Verified subkey binding or subkey revocation issued by `primary`.
    Subkey {
        primary: &'a PublicKey,
        subkey: &'a PublicSubkey,
    },
    /// Verified embedded primary-key binding back-signature (0x19) issued by
    /// `subkey`. Never admits nested `EmbeddedSignature` subpackets.
    EmbeddedBackSig(&'a PublicSubkey),
    /// Third-party certification (issuer is not `primary`). Carries `primary`
    /// so conflicting unhashed issuers claiming `primary` are stripped.
    ThirdParty(&'a PublicKey),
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

/// Keep distinct signatures and combine allowed unhashed subpackets on
/// duplicates in O(M + N) time without an entry cap (used for revocations).
fn merge_signatures_with_context(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    let mut index = SignedContentIndex::from_signatures(target);
    for mut upd in updates {
        let digest = signed_content_digest(&upd);
        if let Some(pos) = index.find_in_slice(target, &upd, digest) {
            merge_unhashed(&mut target[pos], &upd, ctx, budget);
        } else if sanitize_incoming_unhashed(&mut upd, ctx, budget) {
            let pos = target.len();
            target.push(upd);
            index.insert_digest(digest, pos);
        }
    }
}

/// Keep distinct signatures up to `max_entries` in O(M + N) time (still
/// merging safe unhashed metadata into already-present signatures).
fn merge_signatures_bounded(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
    current_count: &mut usize,
    max_entries: usize,
    budget: &mut MergeVerifyBudget,
) {
    let mut index = SignedContentIndex::from_signatures(target);
    for mut upd in updates {
        let digest = signed_content_digest(&upd);
        if let Some(pos) = index.find_in_slice(target, &upd, digest) {
            merge_unhashed(&mut target[pos], &upd, ctx, budget);
        } else if *current_count < max_entries && sanitize_incoming_unhashed(&mut upd, ctx, budget)
        {
            let pos = target.len();
            target.push(upd);
            index.insert_digest(digest, pos);
            *current_count += 1;
        }
    }
}

/// Return the serialized byte length of `sig`'s raw cryptographic signature
/// material (MPIs or native signature bytes), excluding headers and subpackets.
fn signature_material_bytes(sig: &Signature) -> usize {
    use pgp::types::SignatureBytes;
    match sig.signature() {
        Some(SignatureBytes::Mpis(mpis)) => mpis.write_len(),
        Some(SignatureBytes::Native(bytes)) => bytes.len(),
        None => 0,
    }
}

/// Sanitize an already-verified embedded primary-key binding back-signature
/// (type 0x19) and re-wrap it as a freshly length-encoded [`Subpacket`].
///
/// An embedded back-signature carries its own *unauthenticated* unhashed
/// subpacket area; without sanitization, an attacker can stuff hundreds of
/// inner `PolicyURI`s or oversized metadata into a verified back-signature
/// without invalidating either the back-signature or the outer `SubkeyBinding`.
///
/// This helper:
/// 1. Sanitizes `backsig`'s inner unhashed subpackets in
///    [`UnhashedMergeContext::EmbeddedBackSig`] context (keeping valid `subkey`
///    issuers first, then allowlisted optional metadata, never nested
///    `EmbeddedSignature` subpackets).
/// 2. Caps `backsig`'s inner unhashed area by both `backsig`'s own version
///    limit (e.g. `u16::MAX` for V4) and the remaining non-signature-material
///    portion of [`MAX_UNHASHED_SUBPACKET_BYTES`] (16 KiB).
/// 3. Re-encodes the outer `Subpacket` length so it matches the sanitized
///    back-signature, and verifies that ONLY the cryptographic signature
///    material (`backsig.signature()`, needed for large PQC algorithms such as
///    SLH-DSA) is exempt from the 16-KiB per-subpacket metadata cap.
///    `max_outer_bytes` also limits the space used when a renewal moves the
///    embedded signature into an already-large V4 hashed area.
fn sanitize_embedded_backsig(
    backsig: &Signature,
    subkey: &PublicSubkey,
    is_critical: bool,
    max_outer_bytes: usize,
) -> Option<Subpacket> {
    let mut sanitized = backsig.clone();
    let sig_material_bytes = signature_material_bytes(&sanitized);
    let current_unhashed_len = sanitized
        .config()
        .map_or(0, |c| c.unhashed_subpackets.write_len());

    // Reserve 6 bytes for worst-case outer Subpacket framing (5-byte length +
    // 1-byte subpacket type) so the full non-signature-material footprint of
    // the re-encoded `EmbeddedSignature` subpacket stays within 16 KiB.
    let base_non_sig_bytes = sanitized
        .write_len()
        .saturating_sub(current_unhashed_len)
        .saturating_sub(sig_material_bytes)
        .saturating_add(6);
    let inner_version_max = max_unhashed_area_bytes(sanitized.version());
    let base_outer_bytes = base_non_sig_bytes.saturating_add(sig_material_bytes);
    let inner_max_bytes = inner_version_max
        .min(MAX_UNHASHED_SUBPACKET_BYTES.saturating_sub(base_non_sig_bytes))
        .min(max_outer_bytes.saturating_sub(base_outer_bytes));

    if !sanitize_unhashed_with_limit(
        &mut sanitized,
        UnhashedMergeContext::EmbeddedBackSig(subkey),
        inner_max_bytes,
        None,
    ) {
        return None;
    }

    let data = SubpacketData::EmbeddedSignature(Box::new(sanitized));
    let sp = if is_critical {
        Subpacket::critical(data).ok()?
    } else {
        Subpacket::regular(data).ok()?
    };

    // Exempt ONLY the cryptographic signature material from the 16-KiB
    // per-subpacket ceiling so PQC back-signatures survive while bloated
    // metadata is rejected.
    if sp.write_len().saturating_sub(sig_material_bytes) > MAX_UNHASHED_SUBPACKET_BYTES
        || sp.write_len() > max_outer_bytes
    {
        return None;
    }

    Some(sp)
}

/// Bound the unauthenticated inner metadata before a verified back-signature
/// becomes part of a newly signed software or card renewal binding.
pub(crate) fn sanitize_renewal_backsig(
    backsig: &Signature,
    subkey: &PublicSubkey,
    max_outer_bytes: usize,
) -> Option<Signature> {
    let wrapped = sanitize_embedded_backsig(backsig, subkey, false, max_outer_bytes)?;
    match wrapped.data {
        SubpacketData::EmbeddedSignature(sig) => Some(*sig),
        _ => None,
    }
}

/// Sanitize a first-seen incoming signature's unhashed subpackets in place
/// using the same allowlist, issuer rules, budgeted/cached back-signature
/// verification, embedded back-signature sanitization, count cap, per-subpacket
/// size limit, and version-specific cumulative byte ceiling as
/// [`merge_unhashed`].
///
/// Also normalizes non-fixed packet framing (e.g., old-format indeterminate
/// length) to `PacketLength::Fixed`. Returns `false` if normalization or
/// mutation fails so callers reject admission rather than retaining unsanitized
/// metadata.
#[must_use]
fn sanitize_incoming_unhashed(
    sig: &mut Signature,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) -> bool {
    let max_bytes = max_unhashed_area_bytes(sig.version());
    sanitize_unhashed_with_limit(sig, ctx, max_bytes, Some(budget))
}

/// Core two-pass unhashed subpacket sanitizer enforcing count, per-subpacket,
/// and cumulative byte (`max_bytes`) bounds.
///
/// - **Pass 1 (essential):** admits verified, inner-sanitized
///   `EmbeddedSignature` back-signatures (on `SubkeyBinding` in `Subkey`
///   context only, deduplicated by [`same_signed_content`]) and valid missing
///   `IssuerFingerprint` / `IssuerKeyId` subpackets (up to
///   [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct non-primary
///   hints per kind on unhashed-only legacy third-party certifications where
///   no hashed issuer disambiguates the true signer, or at most 1 per kind
///   otherwise).
/// - **Pass 2 (optional):** admits allowlisted benign metadata (`PolicyURI`,
///   `PreferredKeyServer`, `Notation`, `SignersUserID`, each `<= 16 KiB`) only
///   while both total count and cumulative serialized byte length stay within
///   budget.
///
/// Returns `true` when the signature has fixed-length framing and all required
/// mutations succeeded, or `false` if normalization/mutation failed.
#[must_use]
fn sanitize_unhashed_with_limit(
    sig: &mut Signature,
    ctx: UnhashedMergeContext<'_>,
    max_bytes: usize,
    mut budget: Option<&mut MergeVerifyBudget>,
) -> bool {
    enum KeptAction {
        KeepOriginal,
        Replace(Subpacket),
    }

    let (actions, any_change) = {
        let Some(config) = sig.config() else {
            return false;
        };
        let n = config.unhashed_subpackets.len();
        if n == 0 {
            return normalize_signature_framing(sig);
        }

        let mut actions: Vec<Option<KeptAction>> = (0..n).map(|_| None).collect();
        let mut kept_count = 0usize;
        let mut kept_bytes = 0usize;

        let hashed_issuer_fps: Vec<pgp::types::Fingerprint> = config
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
                _ => None,
            })
            .collect();
        let hashed_issuer_kids: Vec<pgp::types::KeyId> = config
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerKeyId(kid) => Some(*kid),
                _ => None,
            })
            .collect();
        // When a legacy V4 third-party certification has NO hashed issuer
        // subpackets, no authenticated field disambiguates the true signer.
        // Keep up to `MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND` distinct
        // non-primary unhashed issuer hints per kind so a poisoned hint ahead
        // of the genuine signer's hint cannot break `rpgp`'s `match_identity`.
        let allow_multiple_third_party_issuers = matches!(ctx, UnhashedMergeContext::ThirdParty(_))
            && hashed_issuer_fps.is_empty()
            && hashed_issuer_kids.is_empty();
        let max_unhashed_fps = if !hashed_issuer_fps.is_empty() {
            0
        } else if allow_multiple_third_party_issuers {
            MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
        } else {
            1
        };
        let max_unhashed_kids = if !hashed_issuer_kids.is_empty() {
            0
        } else if allow_multiple_third_party_issuers {
            MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
        } else {
            1
        };
        let mut seen_unhashed_fps: Vec<pgp::types::Fingerprint> = Vec::new();
        let mut seen_unhashed_kids: Vec<pgp::types::KeyId> = Vec::new();
        let is_binding = sig.typ() == Some(SignatureType::SubkeyBinding);

        let mut kept_embedded_sigs: Vec<&Signature> = Vec::new();
        let mut kept_optional_indices: Vec<usize> = Vec::new();

        // Pass 1: essential subpackets (verified & sanitized back-signatures +
        // valid missing issuers). Keep consulting `budget.verify_backsig` even
        // after budget exhaustion so cached-valid back-signatures are still
        // retained without performing any further cryptographic verifications.
        for (idx, sub) in config.unhashed_subpackets.iter().enumerate() {
            if kept_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            match &sub.data {
                SubpacketData::EmbeddedSignature(backsig) => {
                    let UnhashedMergeContext::Subkey { primary, subkey } = ctx else {
                        continue;
                    };
                    if !is_binding {
                        continue;
                    }
                    if kept_embedded_sigs
                        .iter()
                        .any(|prev| same_signed_content(prev, backsig))
                    {
                        continue;
                    }
                    let check = match budget.as_deref_mut() {
                        Some(b) => b.verify_backsig(primary, subkey, backsig),
                        None => continue,
                    };
                    match check {
                        BacksigCheck::Valid => {
                            let Some(sanitized_sp) = sanitize_embedded_backsig(
                                backsig,
                                subkey,
                                sub.is_critical,
                                usize::MAX,
                            ) else {
                                continue;
                            };
                            let sp_len = sanitized_sp.write_len();
                            if kept_bytes.saturating_add(sp_len) > max_bytes {
                                continue;
                            }
                            kept_embedded_sigs.push(backsig);
                            if sanitized_sp == *sub {
                                actions[idx] = Some(KeptAction::KeepOriginal);
                            } else {
                                actions[idx] = Some(KeptAction::Replace(sanitized_sp));
                            }
                            kept_count += 1;
                            kept_bytes += sp_len;
                        }
                        BacksigCheck::Invalid | BacksigCheck::BudgetExhausted => {}
                    }
                }
                SubpacketData::IssuerFingerprint(fp)
                    if seen_unhashed_fps.len() < max_unhashed_fps
                        && !seen_unhashed_fps.contains(fp) =>
                {
                    let sub_len = sub.write_len();
                    if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                        || kept_bytes.saturating_add(sub_len) > max_bytes
                    {
                        continue;
                    }
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *fp == primary.fingerprint()
                        }
                        UnhashedMergeContext::EmbeddedBackSig(subkey) => {
                            *fp == subkey.fingerprint()
                        }
                        UnhashedMergeContext::ThirdParty(primary) => {
                            third_party_unhashed_fp_allowed(fp, primary, &hashed_issuer_kids)
                        }
                    };
                    if ok {
                        seen_unhashed_fps.push(fp.clone());
                        actions[idx] = Some(KeptAction::KeepOriginal);
                        kept_count += 1;
                        kept_bytes += sub_len;
                    }
                }
                SubpacketData::IssuerKeyId(kid)
                    if seen_unhashed_kids.len() < max_unhashed_kids
                        && !seen_unhashed_kids.contains(kid) =>
                {
                    let sub_len = sub.write_len();
                    if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                        || kept_bytes.saturating_add(sub_len) > max_bytes
                    {
                        continue;
                    }
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *kid == primary.legacy_key_id()
                        }
                        UnhashedMergeContext::EmbeddedBackSig(subkey) => {
                            *kid == subkey.legacy_key_id()
                        }
                        UnhashedMergeContext::ThirdParty(primary) => {
                            third_party_unhashed_kid_allowed(kid, primary, &hashed_issuer_fps)
                        }
                    };
                    if ok {
                        seen_unhashed_kids.push(*kid);
                        actions[idx] = Some(KeptAction::KeepOriginal);
                        kept_count += 1;
                        kept_bytes += sub_len;
                    }
                }
                _ => {}
            }
        }

        // Pass 2: optional allowlisted metadata up to the remaining count and
        // cumulative byte budget.
        for (idx, sub) in config.unhashed_subpackets.iter().enumerate() {
            if kept_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if actions[idx].is_some() {
                continue;
            }
            let sub_len = sub.write_len();
            if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                || kept_bytes.saturating_add(sub_len) > max_bytes
            {
                continue;
            }
            if kept_optional_indices
                .iter()
                .any(|&prev_idx| config.unhashed_subpackets[prev_idx] == *sub)
            {
                continue;
            }
            if matches!(
                sub.data,
                SubpacketData::PolicyURI(_)
                    | SubpacketData::PreferredKeyServer(_)
                    | SubpacketData::Notation(_)
                    | SubpacketData::SignersUserID(_)
            ) {
                actions[idx] = Some(KeptAction::KeepOriginal);
                kept_optional_indices.push(idx);
                kept_count += 1;
                kept_bytes += sub_len;
            }
        }

        let any_change = actions
            .iter()
            .any(|action| !matches!(action, Some(KeptAction::KeepOriginal)));
        (actions, any_change)
    };

    if !any_change {
        return normalize_signature_framing(sig);
    }

    let rebuilt: Vec<Subpacket> = {
        let Some(config) = sig.config() else {
            return false;
        };
        actions
            .into_iter()
            .enumerate()
            .filter_map(|(idx, action)| match action {
                Some(KeptAction::KeepOriginal) => Some(config.unhashed_subpackets[idx].clone()),
                Some(KeptAction::Replace(sp)) => Some(sp),
                None => None,
            })
            .collect()
    };
    replace_unhashed_subpackets(sig, rebuilt)
}

/// True when an unhashed subpacket is essential to signature verification or
/// issuer identification (`EmbeddedSignature`, `IssuerFingerprint`,
/// `IssuerKeyId`) and therefore must not be evicted to make room for optional
/// metadata.
fn is_essential_unhashed_subpacket(sp: &Subpacket) -> bool {
    matches!(
        sp.data,
        SubpacketData::EmbeddedSignature(_)
            | SubpacketData::IssuerFingerprint(_)
            | SubpacketData::IssuerKeyId(_)
    )
}

/// Merge safe, allowlisted unhashed subpackets from `source` into `target`
/// using two-pass priority and append-only insertion (`unhashed_subpacket_push`),
/// enforcing both the 32-subpacket count cap and the version-specific
/// cumulative byte budget (`u16::MAX` for V4, 512 KiB for V6).
///
/// Security and correctness properties:
/// - Never inserts at attacker-chosen indices (prevents shadowing earlier
///   subpackets and avoids silent `Index > len` insertion failures that exist
///   in positional `unhashed_subpacket_insert`).
/// - Strips invalid unhashed `EmbeddedSignature`s (using `budget` without
///   deleting stored back-signatures if budget is exhausted), sanitizes any
///   bloated stored `EmbeddedSignature`, and strips non-matching unhashed
///   issuers on verified primary self-signatures/subkey signatures before
///   merging, so a damaged stored copy can be repaired by a valid incoming copy.
/// - **Pass 1 (essential subpackets):** admits verified, inner-sanitized
///   `EmbeddedSignature` back-signatures on `SubkeyBinding` (deduplicated by
///   [`same_signed_content`] and verified through `budget`, skipping checks
///   immediately when `target` already holds 32 essential subpackets) and valid
///   `IssuerFingerprint` / `IssuerKeyId` hints (at most 1 per missing kind on
///   self-signatures, subkey signatures, back-signatures, and hashed-issuer
///   third-party certifications; up to
///   [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct non-primary
///   hints per kind on unhashed-only legacy V4 third-party certifications so a
///   wrong non-primary hint on an earlier duplicate cannot block restoring the
///   genuine signer's issuer). If `target`'s unhashed area would exceed either
///   [`MAX_UNHASHED_SUBPACKETS_PER_SIG`] or the version-specific cumulative
///   byte ceiling, trailing non-essential subpackets on `target` are evicted
///   first so optional metadata can never block a required back-signature or
///   valid issuer, nor trigger V4 `u16` serialization overflow.
/// - **Pass 2 (optional metadata):** admits allowlisted benign metadata
///   (`PolicyURI`, `PreferredKeyServer`, `Notation`, `SignersUserID`, each
///   `<= 16 KiB`) only while both total subpacket count and cumulative
///   serialized byte length stay within budget.
/// - Rejects security-critical subpackets (e.g. `KeyFlags`,
///   `KeyExpirationTime`, `SignatureCreationTime`, `IsPrimary`,
///   `RevocationKey`) from being injected into the unhashed area.
fn merge_unhashed(
    target: &mut Signature,
    source: &Signature,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    merge_unhashed_sources(target, std::iter::once(source), ctx, budget);
}

/// Merge every duplicate's metadata in one pass so unadmittable extras cannot
/// rebuild indexes over an oversized stored signature one copy at a time.
fn merge_unhashed_sources<'a>(
    target: &mut Signature,
    sources: impl Iterator<Item = &'a Signature>,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    let source_subpackets: Vec<&Subpacket> = sources
        .filter_map(Signature::config)
        .flat_map(|config| config.unhashed_subpackets.iter())
        .collect();

    // Normalize non-fixed packet framing (e.g., old-format indeterminate length)
    // before mutating `target` so duplicate repair and cleanup never silently
    // fail on `rpgp`'s fixed-length requirement.
    if !normalize_signature_framing(target) {
        return;
    }

    let target_is_binding = target.typ() == Some(SignatureType::SubkeyBinding);
    let max_bytes = max_unhashed_area_bytes(target.version());

    // Repair damaged unhashed issuer or embedded back-signature subpackets on
    // `target` before computing existing issuer presence or slot/byte budgets.
    match ctx {
        UnhashedMergeContext::PrimarySelf(primary) => {
            strip_non_matching_unhashed_issuers(target, primary);
        }
        UnhashedMergeContext::Subkey { primary, subkey } => {
            strip_non_matching_unhashed_issuers(target, primary);
            if target_is_binding {
                strip_invalid_and_sanitize_unhashed_embedded_sigs(target, primary, subkey, budget);
            }
        }
        UnhashedMergeContext::ThirdParty(primary) => {
            strip_conflicting_third_party_unhashed_issuers(target, primary);
        }
        UnhashedMergeContext::EmbeddedBackSig(_) => {}
    }

    // Pass 1: collect essential subpackets from `source` (verified & sanitized
    // back-signatures and valid missing issuer subpackets).
    let mut essential_to_push: Vec<Subpacket> = Vec::new();
    if let Some(c1) = target.config() {
        let hashed_issuer_fps: Vec<pgp::types::Fingerprint> = c1
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
                _ => None,
            })
            .collect();
        let hashed_issuer_kids: Vec<pgp::types::KeyId> = c1
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerKeyId(kid) => Some(*kid),
                _ => None,
            })
            .collect();
        // When a legacy V4 third-party certification has NO hashed issuer
        // subpackets, allow up to
        // `MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND` distinct unhashed
        // issuer hints per kind so a duplicate with a wrong non-primary key ID
        // or fingerprint ahead of the clean copy cannot block restoring the
        // actual signer's issuer hint.
        let allow_multiple_third_party_issuers = matches!(ctx, UnhashedMergeContext::ThirdParty(_))
            && hashed_issuer_fps.is_empty()
            && hashed_issuer_kids.is_empty();
        let max_unhashed_fps = if !hashed_issuer_fps.is_empty() {
            0
        } else if allow_multiple_third_party_issuers {
            MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
        } else {
            1
        };
        let max_unhashed_kids = if !hashed_issuer_kids.is_empty() {
            0
        } else if allow_multiple_third_party_issuers {
            MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
        } else {
            1
        };
        let mut seen_unhashed_fps: Vec<pgp::types::Fingerprint> = Vec::new();
        let mut seen_unhashed_kids: Vec<pgp::types::KeyId> = Vec::new();
        for sp in c1.unhashed_subpackets() {
            match &sp.data {
                SubpacketData::IssuerFingerprint(fp) if !seen_unhashed_fps.contains(fp) => {
                    seen_unhashed_fps.push(fp.clone());
                }
                SubpacketData::IssuerKeyId(kid) if !seen_unhashed_kids.contains(kid) => {
                    seen_unhashed_kids.push(*kid);
                }
                _ => {}
            }
        }

        // Count already-essential subpackets on `target` (which cannot be
        // evicted). When 32 essential subpackets are already present, no new
        // essential subpacket can fit, avoiding wasted back-signature checks.
        let mut planned_essential_count = c1
            .unhashed_subpackets
            .iter()
            .filter(|sp| is_essential_unhashed_subpacket(sp))
            .count();
        let mut planned_essential_bytes: usize = c1
            .unhashed_subpackets
            .iter()
            .filter(|sp| is_essential_unhashed_subpacket(sp))
            .map(|sp| sp.write_len())
            .sum();

        let existing_unhashed = SubpacketSet::from_slice(&c1.unhashed_subpackets);

        for &sub in &source_subpackets {
            if planned_essential_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if existing_unhashed.contains(sub) || essential_to_push.contains(sub) {
                continue;
            }
            match &sub.data {
                SubpacketData::EmbeddedSignature(backsig) => {
                    let UnhashedMergeContext::Subkey { primary, subkey } = ctx else {
                        continue;
                    };
                    if !target_is_binding {
                        continue;
                    }
                    // Skip duplicate copies of an already-present or queued
                    // back-signature whose signed content is identical (e.g.
                    // differing only in inner unhashed subpackets).
                    let already_has_same_backsig = c1
                        .unhashed_subpackets
                        .iter()
                        .chain(essential_to_push.iter())
                        .any(|sp| {
                            matches!(
                                &sp.data,
                                SubpacketData::EmbeddedSignature(existing_bs)
                                    if same_signed_content(existing_bs, backsig)
                            )
                        });
                    if already_has_same_backsig {
                        continue;
                    }
                    // Continue consulting `budget.verify_backsig` even after
                    // budget exhaustion so cached-valid back-signatures are
                    // still merged without additional crypto verifications.
                    match budget.verify_backsig(primary, subkey, backsig) {
                        BacksigCheck::Valid => {
                            let Some(sanitized_sp) = sanitize_embedded_backsig(
                                backsig,
                                subkey,
                                sub.is_critical,
                                usize::MAX,
                            ) else {
                                continue;
                            };
                            let sp_len = sanitized_sp.write_len();
                            if existing_unhashed.contains(&sanitized_sp)
                                || essential_to_push.contains(&sanitized_sp)
                                || planned_essential_bytes.saturating_add(sp_len) > max_bytes
                            {
                                continue;
                            }
                            essential_to_push.push(sanitized_sp);
                            planned_essential_count += 1;
                            planned_essential_bytes += sp_len;
                        }
                        BacksigCheck::Invalid | BacksigCheck::BudgetExhausted => {}
                    }
                }
                SubpacketData::IssuerFingerprint(fp)
                    if seen_unhashed_fps.len() < max_unhashed_fps
                        && !seen_unhashed_fps.contains(fp) =>
                {
                    let sub_len = sub.write_len();
                    if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                        || planned_essential_bytes.saturating_add(sub_len) > max_bytes
                    {
                        continue;
                    }
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *fp == primary.fingerprint()
                        }
                        UnhashedMergeContext::EmbeddedBackSig(subkey) => {
                            *fp == subkey.fingerprint()
                        }
                        UnhashedMergeContext::ThirdParty(primary) => {
                            third_party_unhashed_fp_allowed(fp, primary, &hashed_issuer_kids)
                        }
                    };
                    if ok {
                        seen_unhashed_fps.push(fp.clone());
                        essential_to_push.push(sub.clone());
                        planned_essential_count += 1;
                        planned_essential_bytes += sub_len;
                    }
                }
                SubpacketData::IssuerKeyId(kid)
                    if seen_unhashed_kids.len() < max_unhashed_kids
                        && !seen_unhashed_kids.contains(kid) =>
                {
                    let sub_len = sub.write_len();
                    if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                        || planned_essential_bytes.saturating_add(sub_len) > max_bytes
                    {
                        continue;
                    }
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *kid == primary.legacy_key_id()
                        }
                        UnhashedMergeContext::EmbeddedBackSig(subkey) => {
                            *kid == subkey.legacy_key_id()
                        }
                        UnhashedMergeContext::ThirdParty(primary) => {
                            third_party_unhashed_kid_allowed(kid, primary, &hashed_issuer_fps)
                        }
                    };
                    if ok {
                        seen_unhashed_kids.push(*kid);
                        essential_to_push.push(sub.clone());
                        planned_essential_count += 1;
                        planned_essential_bytes += sub_len;
                    }
                }
                _ => {}
            }
        }
    }

    if !essential_to_push.is_empty() {
        // Compute trailing non-essential evictions in a single O(N) backward
        // scan so even an untrusted stored signature with many non-essential
        // subpackets never triggers quadratic interior removals.
        let mut plan: Option<(Vec<bool>, Vec<Subpacket>, bool)> = target.config().map(|c| {
            let n = c.unhashed_subpackets.len();
            let mut kept = vec![true; n];
            let mut cur_count = n;
            let mut cur_bytes = c.unhashed_subpackets.write_len();
            let mut evict_cursor = n;
            let mut any_evicted = false;
            let mut admitted = Vec::with_capacity(essential_to_push.len());

            for sp in essential_to_push {
                let sp_len = sp.write_len();
                while cur_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG
                    || cur_bytes.saturating_add(sp_len) > max_bytes
                {
                    let mut evicted_one = false;
                    while evict_cursor > 0 {
                        evict_cursor -= 1;
                        if kept[evict_cursor]
                            && !is_essential_unhashed_subpacket(
                                &c.unhashed_subpackets[evict_cursor],
                            )
                        {
                            kept[evict_cursor] = false;
                            cur_count -= 1;
                            cur_bytes = cur_bytes
                                .saturating_sub(c.unhashed_subpackets[evict_cursor].write_len());
                            any_evicted = true;
                            evicted_one = true;
                            break;
                        }
                    }
                    if !evicted_one {
                        break;
                    }
                }
                if cur_count < MAX_UNHASHED_SUBPACKETS_PER_SIG
                    && cur_bytes.saturating_add(sp_len) <= max_bytes
                {
                    cur_count += 1;
                    cur_bytes += sp_len;
                    admitted.push(sp);
                }
            }
            (kept, admitted, any_evicted)
        });

        if let Some((kept, admitted, any_evicted)) = plan.take() {
            if any_evicted {
                let mut rebuilt: Vec<Subpacket> = target
                    .config()
                    .map(|c| {
                        c.unhashed_subpackets
                            .iter()
                            .enumerate()
                            .filter(|&(idx, _)| kept[idx])
                            .map(|(_, sp)| sp.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                rebuilt.extend(admitted);
                if !replace_unhashed_subpackets(target, rebuilt) {
                    log::warn!("failed to rewrite target unhashed subpackets during eviction");
                    return;
                }
            } else if !append_unhashed_subpackets(target, admitted) {
                log::warn!("failed to append essential unhashed subpackets during merge");
                return;
            }
        }
    }

    // Pass 2: append optional allowlisted metadata up to both the remaining
    // count cap and the remaining version-specific cumulative byte budget.
    let mut optional_to_push = Vec::new();
    if let Some(c1) = target.config() {
        let existing_unhashed = SubpacketSet::from_slice(&c1.unhashed_subpackets);
        let mut planned_count = c1.unhashed_subpackets.len();
        let mut planned_bytes = c1.unhashed_subpackets.write_len();

        for &sub in &source_subpackets {
            if planned_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            let sub_len = sub.write_len();
            if existing_unhashed.contains(sub)
                || optional_to_push.contains(sub)
                || sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                || planned_bytes.saturating_add(sub_len) > max_bytes
            {
                continue;
            }
            if matches!(
                sub.data,
                SubpacketData::PolicyURI(_)
                    | SubpacketData::PreferredKeyServer(_)
                    | SubpacketData::Notation(_)
                    | SubpacketData::SignersUserID(_)
            ) {
                optional_to_push.push(sub.clone());
                planned_count += 1;
                planned_bytes += sub_len;
            }
        }
    }

    if !append_unhashed_subpackets(target, optional_to_push) {
        log::warn!("failed to append optional unhashed subpackets during merge");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::packet::{Subpacket, SubpacketData};

    #[test]
    fn duplicate_component_reuses_oversized_unhashed_membership_index() {
        let generated = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let key = crate::internal::parse_public_key(generated.public_key.as_bytes()).unwrap();
        let original = key.details.users[0].signatures[0].clone();
        let policy = Subpacket::regular(SubpacketData::PolicyURI("same".into())).unwrap();
        let mut stored = original.clone();
        stored.unhashed_subpacket_push(policy.clone()).unwrap();
        for i in 0..128 {
            stored
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!("stored/{i}"))).unwrap(),
                )
                .unwrap();
        }
        let mut duplicate = original.clone();
        duplicate.unhashed_subpacket_push(policy).unwrap();
        let mut target = vec![stored.clone()];
        let mut budget = MergeVerifyBudget::new();
        SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
        merge_into_existing_component(
            &mut target,
            vec![duplicate; 256],
            &key.primary_key,
            Tag::UserId,
            &key.details.users[0].id,
            &mut budget,
        );
        assert_eq!(target, vec![stored.clone()]);
        assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);

        // A new but forbidden unhashed KeyFlags subpacket must not make each
        // duplicate rebuild indexes over the oversized stored signature.
        let mut forbidden = original;
        forbidden
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::KeyFlags(pgp::packet::KeyFlags::default()))
                    .unwrap(),
            )
            .unwrap();
        let mut target = vec![stored.clone()];
        SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
        merge_into_existing_component(
            &mut target,
            vec![forbidden; 256],
            &key.primary_key,
            Tag::UserId,
            &key.details.users[0].id,
            &mut budget,
        );
        assert_eq!(target, vec![stored]);
        assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);

        let subkey = key
            .public_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|sig| !sig.key_flags().sign()))
            .unwrap();
        let original_binding = subkey.signatures[0].clone();
        let mut stored_binding = original_binding.clone();
        for i in 0..128 {
            stored_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!("stored/{i}"))).unwrap(),
                )
                .unwrap();
        }
        let mut forbidden_binding = original_binding;
        forbidden_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::KeyFlags(pgp::packet::KeyFlags::default()))
                    .unwrap(),
            )
            .unwrap();
        let mut target = vec![stored_binding.clone()];
        SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
        assert!(!merge_into_existing_subkey(
            &mut target,
            vec![forbidden_binding; 256],
            &key.primary_key,
            &subkey.key,
            &mut budget,
        ));
        assert_eq!(target, vec![stored_binding]);
        assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);
    }

    #[test]
    fn merge_combines_unhashed_metadata_but_preserves_distinct_digest_prefixes() {
        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let key = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
        let sig = &key.details.users[0].signatures[0];
        let mut annotated = sig.clone();
        let policy = Subpacket::regular(SubpacketData::PolicyURI(
            "https://example.org/policy".into(),
        ))
        .unwrap();
        annotated.unhashed_subpacket_push(policy).unwrap();

        let mut merged = vec![sig.clone()];
        let mut budget = MergeVerifyBudget::new();
        merge_signatures_with_context(
            &mut merged,
            vec![annotated.clone()],
            UnhashedMergeContext::PrimarySelf(&key.primary_key),
            &mut budget,
        );
        assert_eq!(merged, [annotated]);

        let mut prefix = sig.signed_hash_value().unwrap();
        prefix[0] ^= 1;
        let different = Signature::from_config(
            sig.config().unwrap().clone(),
            prefix,
            sig.signature().unwrap().clone(),
        )
        .unwrap();
        merge_signatures_with_context(
            &mut merged,
            vec![different],
            UnhashedMergeContext::PrimarySelf(&key.primary_key),
            &mut budget,
        );
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn duplicate_uid_packets_do_not_reverify_existing_certifications() {
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let uid = &secret.details.users[0].id;
        let base_ts = Timestamp::now().as_secs();

        let make_cert = |offset: u32| {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &secret.primary_key,
                SignatureType::CertPositive,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - offset,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    secret.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            cfg.sign_certification(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                uid,
            )
            .unwrap()
        };

        let stored_certs: Vec<Signature> = (1..=60u32).map(make_cert).collect();
        let mut orig = secret.to_public_key();
        orig.details.users[0].signatures = stored_certs.clone();

        // Update repeats 20 duplicate UID packets containing only already-stored certs.
        let mut repeat_update = orig.clone();
        repeat_update.details.users = (0..20)
            .map(|_| SignedUser::new(uid.clone(), stored_certs.clone()))
            .collect();

        VERIFY_CERT_CALLS.with(|c| c.set(0));
        let mut merged = orig.clone();
        merge_public_key(&mut merged, repeat_update);
        let repeat_calls = VERIFY_CERT_CALLS.with(|c| c.get());
        assert_eq!(
            repeat_calls, 0,
            "repeating already-stored certifications across 20 duplicate UID packets \
             must perform 0 redundant verify_certification calls, got {repeat_calls}"
        );
        assert_eq!(merged.details.users[0].signatures.len(), 60);

        // Now repeat 1 genuinely new cert across 20 duplicate UID packets alongside the
        // 60 stored certs. The new cert must be verified once and existing certs counted once.
        let new_cert = make_cert(1000);
        let mut sigs_with_new = stored_certs;
        sigs_with_new.push(new_cert);
        let mut add_update = orig.clone();
        add_update.details.users = (0..20)
            .map(|_| SignedUser::new(uid.clone(), sigs_with_new.clone()))
            .collect();

        VERIFY_CERT_CALLS.with(|c| c.set(0));
        let mut merged_add = orig;
        merge_public_key(&mut merged_add, add_update);
        let add_calls = VERIFY_CERT_CALLS.with(|c| c.get());
        assert_eq!(merged_add.details.users[0].signatures.len(), 61);
        assert!(
            add_calls <= 62,
            "expected at most 1 new verification + 1 existing-count pass (<= 62), got {add_calls}"
        );
    }

    #[test]
    fn merge_public_key_ignores_mismatched_primary_key() {
        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let bob = crate::create_key_simple("", &["bob@example.org"]).unwrap();

        let alice_pub = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
        let bob_pub = crate::internal::parse_public_key(bob.public_key.as_bytes()).unwrap();

        let mut merged = alice_pub.clone();
        merge_public_key(&mut merged, bob_pub);
        assert_eq!(
            merged, alice_pub,
            "merge_public_key must ignore an update with a different primary key"
        );
    }

    #[test]
    fn repeated_subkey_bindings_do_not_reverify_stored_or_duplicate_incoming_bindings() {
        use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let enc_idx = secret
            .secret_subkeys
            .iter()
            .position(|sk| {
                sk.signatures
                    .iter()
                    .any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
            })
            .expect("alice has encryption subkey");
        let enc_sk = &secret.secret_subkeys[enc_idx];
        let enc_pub = enc_sk.key.public_key().clone();
        let base_ts = Timestamp::now().as_secs();

        let make_binding = |offset: u32| {
            let mut flags = KeyFlags::default();
            flags.set_encrypt_comms(true);
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &secret.primary_key,
                SignatureType::SubkeyBinding,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - offset,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    secret.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            ];
            cfg.sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                &enc_pub,
            )
            .unwrap()
        };

        let stored_bindings: Vec<Signature> = (1..=60u32).map(make_binding).collect();
        let mut orig_pub = secret.to_public_key();
        orig_pub.public_subkeys[enc_idx].signatures = stored_bindings.clone();

        // Update repeats all 60 stored bindings across 20 duplicate subkey packets (1,200 sigs).
        let mut repeat_update = orig_pub.clone();
        repeat_update.public_subkeys = (0..20)
            .map(|_| SignedPublicSubKey::new(enc_pub.clone(), stored_bindings.clone()))
            .collect();

        VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
        let mut merged_pub = orig_pub.clone();
        merge_public_key(&mut merged_pub, repeat_update.clone());
        let repeat_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
        assert_eq!(
            repeat_calls, 0,
            "repeating already-stored subkey bindings across 20 duplicate subkey packets \
             must perform 0 verify_subkey_binding calls, got {repeat_calls}"
        );
        assert_eq!(merged_pub.public_subkeys[enc_idx].signatures.len(), 60);

        // Also check secret + public path with the same repeated update.
        let mut orig_sec = secret.clone();
        orig_sec.secret_subkeys[enc_idx].signatures = stored_bindings.clone();
        VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
        merge_secret_key(
            &mut orig_sec,
            SecretMergeSource::Public(Box::new(repeat_update)),
        );
        let sec_repeat_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
        assert_eq!(
            sec_repeat_calls, 0,
            "secret + public merge repeating stored subkey bindings must perform 0 \
             verify_subkey_binding calls, got {sec_repeat_calls}"
        );

        // Adding 1 genuinely new binding repeated across 20 duplicate subkey packets
        // alongside the 60 stored bindings must verify the new binding exactly once.
        let new_binding = make_binding(1000);
        let mut sigs_with_new = stored_bindings;
        sigs_with_new.push(new_binding);
        let mut add_update = orig_pub.clone();
        add_update.public_subkeys = (0..20)
            .map(|_| SignedPublicSubKey::new(enc_pub.clone(), sigs_with_new.clone()))
            .collect();

        VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
        let mut merged_add = orig_pub;
        merge_public_key(&mut merged_add, add_update);
        let add_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
        assert_eq!(
            add_calls, 1,
            "adding 1 new binding repeated 20 times must verify it once, got {add_calls}"
        );
        assert_eq!(merged_add.public_subkeys[enc_idx].signatures.len(), 61);
    }

    #[test]
    fn forged_non_revocation_flood_is_budgeted_and_preserves_trailing_revocations() {
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let orig = secret.to_public_key();
        let primary = &secret.primary_key;
        let subkey_pub = &orig.public_subkeys[0].key;
        let base_ts = Timestamp::now().as_secs();

        // Build one template signature of each type, then mutate its hashed
        // creation time + signed_hash_value to generate 2,000 distinct forged
        // packets per component without needing 6,000 signing operations.
        let template_direct =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::Key)
                .unwrap()
                .sign_key(primary, &Password::empty(), primary.public_key())
                .unwrap();
        let template_cert = orig.details.users[0].signatures[0].clone();
        let template_binding = orig.public_subkeys[0].signatures[0].clone();

        let make_forged_variant = |template: &Signature, i: u32| {
            let mut cfg = template.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(100 + i),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                    .unwrap(),
            ];
            let mut prefix = template.signed_hash_value().unwrap();
            prefix[0] ^= (i & 0xff) as u8;
            prefix[1] ^= ((i >> 8) & 0xff) as u8;
            Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
        };

        let mut update = orig.clone();
        for i in 1..=2_000u32 {
            update
                .details
                .direct_signatures
                .push(make_forged_variant(&template_direct, i));
            update.details.users[0]
                .signatures
                .push(make_forged_variant(&template_cert, i));
            update.public_subkeys[0]
                .signatures
                .push(make_forged_variant(&template_binding, i));
        }

        // Append genuine revocations AFTER all 2,000 forged packets on every component.
        let key_rev =
            crate::internal::parse_secret_key(&crate::revoke_key(&alice.secret_key, "").unwrap())
                .unwrap()
                .details
                .revocation_signatures
                .remove(0);
        let uid_rev = crate::internal::parse_secret_key(
            &crate::revoke_uid(&alice.secret_key, "alice@example.org", "").unwrap(),
        )
        .unwrap()
        .details
        .users[0]
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::CertRevocation))
            .unwrap()
            .clone();
        let mut sub_rev_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
                .unwrap();
        sub_rev_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let sub_rev = sub_rev_cfg
            .sign_subkey_binding(
                primary,
                primary.public_key(),
                &Password::empty(),
                subkey_pub,
            )
            .unwrap();

        update.details.revocation_signatures.push(key_rev);
        update.details.users[0].signatures.push(uid_rev);
        update.public_subkeys[0].signatures.push(sub_rev);

        VERIFY_KEY_CALLS.with(|c| c.set(0));
        VERIFY_CERT_CALLS.with(|c| c.set(0));
        VERIFY_SUBKEY_CALLS.with(|c| c.set(0));

        let mut merged = orig.clone();
        merge_public_key(&mut merged, update);

        let key_calls = VERIFY_KEY_CALLS.with(|c| c.get());
        let cert_calls = VERIFY_CERT_CALLS.with(|c| c.get());
        let subkey_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());

        assert!(
            key_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
            "direct-key verification must stay within budget + 1 revocation, got {key_calls}"
        );
        assert!(
            cert_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
            "UID certification verification must stay within budget + 1 revocation, got {cert_calls}"
        );
        assert!(
            subkey_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
            "subkey binding verification must stay within budget + 1 revocation, got {subkey_calls}"
        );

        assert_eq!(
            merged.details.revocation_signatures.len(),
            1,
            "genuine KeyRevocation must survive a 2,000-packet forged direct-sig flood"
        );
        assert!(
            merged.details.users[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "genuine CertRevocation must survive a 2,000-packet forged cert flood"
        );
        assert!(
            merged.public_subkeys[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
            "genuine SubkeyRevocation must survive a 2,000-packet forged binding flood"
        );
        assert_eq!(
            merged.details.direct_signatures.len(),
            orig.details.direct_signatures.len(),
            "no forged direct-key signatures may be admitted"
        );
        assert_eq!(
            merged.details.users[0].signatures.len(),
            orig.details.users[0].signatures.len() + 1,
            "only the genuine CertRevocation may be added to the UID"
        );
        assert_eq!(
            merged.public_subkeys[0].signatures.len(),
            orig.public_subkeys[0].signatures.len() + 1,
            "only the genuine SubkeyRevocation may be added to the subkey"
        );
    }

    #[test]
    fn rejected_component_flood_respects_merge_wide_budget_and_preserves_revocations() {
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData, UserId};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let orig = secret.to_public_key();
        let primary = &secret.primary_key;
        let base_ts = Timestamp::now().as_secs();

        let template_cert = orig.details.users[0].signatures[0].clone();
        let template_binding = orig.public_subkeys[0].signatures[0].clone();
        let make_forged_variant = |template: &Signature, salt: u32| {
            let mut cfg = template.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(500 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                    .unwrap(),
            ];
            let mut prefix = template.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
        };

        // Flood with 20 distinct forged UIDs (300 forged certs each = 6,000)
        // plus 20 distinct forged subkeys (300 forged bindings each = 6,000).
        // None will be admitted, so component caps never trigger; only the
        // merge-wide non-revocation budget bounds CPU work.
        let mut update = orig.clone();
        for comp in 0..20u32 {
            let forged_uid =
                UserId::from_str(Default::default(), format!("forged-{comp}@evil.example"))
                    .unwrap();
            let forged_sigs: Vec<Signature> = (0..300u32)
                .map(|j| make_forged_variant(&template_cert, comp * 1000 + j + 1))
                .collect();
            update
                .details
                .users
                .push(SignedUser::new(forged_uid, forged_sigs));
        }

        // Generate 20 distinct subkey packets by reusing distinct generated keys'
        // subkeys so every fingerprint is distinct and all bindings fail.
        for comp in 0..20u32 {
            let foreign =
                crate::create_key_simple("", &[&format!("f-{comp}@example.org")]).unwrap();
            let foreign_pub =
                crate::internal::parse_public_key(foreign.public_key.as_bytes()).unwrap();
            let forged_sk = foreign_pub.public_subkeys[0].key.clone();
            let forged_sigs: Vec<Signature> = (0..300u32)
                .map(|j| make_forged_variant(&template_binding, comp * 1000 + j + 1))
                .collect();
            update
                .public_subkeys
                .push(SignedPublicSubKey::new(forged_sk, forged_sigs));
        }

        // Append genuine revocations AFTER all forged components.
        let key_rev =
            crate::internal::parse_secret_key(&crate::revoke_key(&alice.secret_key, "").unwrap())
                .unwrap()
                .details
                .revocation_signatures
                .remove(0);
        let uid_rev = crate::internal::parse_secret_key(
            &crate::revoke_uid(&alice.secret_key, "alice@example.org", "").unwrap(),
        )
        .unwrap()
        .details
        .users[0]
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::CertRevocation))
            .unwrap()
            .clone();
        let mut sub_rev_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
                .unwrap();
        sub_rev_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let sub_rev = sub_rev_cfg
            .sign_subkey_binding(
                primary,
                primary.public_key(),
                &Password::empty(),
                &orig.public_subkeys[0].key,
            )
            .unwrap();

        update.details.revocation_signatures.push(key_rev);
        update.details.users[0].signatures.push(uid_rev);
        update.public_subkeys[0].signatures.push(sub_rev);

        VERIFY_KEY_CALLS.with(|c| c.set(0));
        VERIFY_CERT_CALLS.with(|c| c.set(0));
        VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));

        let mut merged = orig.clone();
        merge_public_key(&mut merged, update);

        let total_calls = VERIFY_KEY_CALLS.with(|c| c.get())
            + VERIFY_CERT_CALLS.with(|c| c.get())
            + VERIFY_SUBKEY_CALLS.with(|c| c.get())
            + VERIFY_BACKSIG_CALLS.with(|c| c.get());

        // Total calls must stay within the merge-wide non-revocation budget
        // plus the 3 genuine revocations (far below the 12,000 forged packets).
        assert!(
            total_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 3,
            "rejected-component flood must respect merge-wide budget ({} + 3), got {total_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
        );
        assert_eq!(merged.details.users.len(), orig.details.users.len());
        assert_eq!(merged.public_subkeys.len(), orig.public_subkeys.len());
        assert_eq!(
            merged.details.revocation_signatures.len(),
            1,
            "genuine KeyRevocation must survive a rejected-component flood"
        );
        assert!(
            merged.details.users[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "genuine CertRevocation must survive a rejected-component flood"
        );
        assert!(
            merged.public_subkeys[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
            "genuine SubkeyRevocation must survive a rejected-component flood"
        );
    }

    #[test]
    fn incoming_user_attributes_group_linearly_and_preserve_revocations_when_full() {
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let primary = &secret.primary_key;

        let make_attr = |id: u32| {
            // Distinct 4 KiB JPEG-shaped UserAttribute payloads so quadratic
            // pairwise comparison would scan gigabytes while digest indexing is O(N).
            let mut img = vec![0xAAu8; 4096];
            img[..4].copy_from_slice(&id.to_be_bytes());
            UserAttribute::new_image(img.into()).unwrap()
        };

        // Pre-populate `orig` with `MAX_USER_ATTRIBUTES_PER_KEY` (64) attributes.
        let mut orig = secret.to_public_key();
        let first_attr = make_attr(0);
        let mut cert_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive)
                .unwrap();
        cert_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let first_cert = cert_cfg
            .sign_certification(
                primary,
                primary.public_key(),
                &Password::empty(),
                Tag::UserAttribute,
                &first_attr,
            )
            .unwrap();
        orig.details.user_attributes.push(SignedUserAttribute::new(
            first_attr.clone(),
            vec![first_cert],
        ));
        for i in 1..MAX_USER_ATTRIBUTES_PER_KEY as u32 {
            orig.details
                .user_attributes
                .push(SignedUserAttribute::new(make_attr(i), Vec::new()));
        }

        // Build an update carrying 1,000 distinct brand-new 4 KiB attributes
        // PLUS a verified CertRevocation on `first_attr`.
        let mut rev_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertRevocation)
                .unwrap();
        rev_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let attr_rev = rev_cfg
            .sign_certification(
                primary,
                primary.public_key(),
                &Password::empty(),
                Tag::UserAttribute,
                &first_attr,
            )
            .unwrap();

        let mut update = secret.to_public_key();
        for i in 10_000..11_000u32 {
            update
                .details
                .user_attributes
                .push(SignedUserAttribute::new(make_attr(i), Vec::new()));
        }
        update
            .details
            .user_attributes
            .push(SignedUserAttribute::new(first_attr, vec![attr_rev]));

        let mut merged = orig.clone();
        merge_public_key(&mut merged, update);

        assert_eq!(
            merged.details.user_attributes.len(),
            MAX_USER_ATTRIBUTES_PER_KEY,
            "destination cap must prevent admitting any of the 1,000 extra attributes"
        );
        assert!(
            merged.details.user_attributes[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "verified CertRevocation on an existing attribute must still be admitted when full"
        );
    }

    #[test]
    fn embedded_backsig_checks_are_cached_and_budgeted_without_blocking_revocations() {
        use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let primary = &secret.primary_key;
        let sign_idx = secret
            .secret_subkeys
            .iter()
            .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("alice has signing subkey");
        let sign_sk = &secret.secret_subkeys[sign_idx];
        let sign_pub = sign_sk.key.public_key().clone();
        let base_ts = Timestamp::now().as_secs();

        // Build one valid primary-key binding back-signature.
        let mut bs_cfg =
            SignatureConfig::from_key(&mut rand::rng(), &sign_sk.key, SignatureType::KeyBinding)
                .unwrap();
        bs_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 10,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
        ];
        let valid_backsig = bs_cfg
            .sign_primary_key_binding(
                &sign_sk.key,
                &sign_pub,
                &Password::empty(),
                primary.public_key(),
            )
            .unwrap();

        // Build a signing SubkeyBinding whose back-signature lives in the unhashed area.
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut bind_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding)
                .unwrap();
        bind_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 5,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let bare_binding = bind_cfg
            .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
            .unwrap();

        let make_forged_backsig = |salt: u32| {
            let mut cfg = valid_backsig.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(200 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint()))
                    .unwrap(),
            ];
            let mut prefix = valid_backsig.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            Signature::from_config(cfg, prefix, valid_backsig.signature().unwrap().clone()).unwrap()
        };

        // Case A: 50 copies of the same forged back-sig and 50 copies of the same
        // valid back-sig differing only in inner unhashed PolicyURI must verify
        // each distinct signed content at most once (<= 2 backsig crypto calls).
        let base_forged = make_forged_backsig(1);
        let mut dup_update_sigs = Vec::new();
        for i in 0..50u32 {
            let mut f = base_forged.clone();
            f.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://evil.example/f/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
            let mut v = valid_backsig.clone();
            v.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://good.example/v/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
            let mut copy = bare_binding.clone();
            copy.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(f))).unwrap(),
            )
            .unwrap();
            copy.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(v))).unwrap(),
            )
            .unwrap();
            dup_update_sigs.push(copy);
        }

        let mut orig_a = secret.to_public_key();
        orig_a.public_subkeys[sign_idx].signatures = vec![bare_binding.clone()];
        let mut update_a = orig_a.clone();
        update_a.public_subkeys[sign_idx].signatures = dup_update_sigs;

        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_a, update_a);
        let cache_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
        assert!(
            cache_calls <= 2,
            "caching by signed content must verify 100 unhashed variants in <= 2 calls, got {cache_calls}"
        );
        let embedded_count = orig_a.public_subkeys[sign_idx].signatures[0]
            .config()
            .unwrap()
            .unhashed_subpackets
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .count();
        assert_eq!(
            embedded_count, 1,
            "duplicate copies of the same valid back-signature must collapse to 1"
        );

        // Case B: 1,500 distinct forged back-signatures on duplicate copies of an
        // existing binding (which already carries `valid_backsig`) plus a trailing
        // genuine SubkeyRevocation: backsig verification must stay within the
        // per-component budget, preserve the already-stored valid back-signature,
        // and admit the genuine SubkeyRevocation.
        let mut stored_with_valid = bare_binding.clone();
        stored_with_valid
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    valid_backsig.clone(),
                )))
                .unwrap(),
            )
            .unwrap();
        let mut orig_b = secret.to_public_key();
        orig_b.public_subkeys[sign_idx].signatures = vec![stored_with_valid];

        let mut flood_binding = bare_binding.clone();
        for i in 10..1_510u32 {
            flood_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                        make_forged_backsig(i),
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        let mut sub_rev_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
                .unwrap();
        sub_rev_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let sub_rev = sub_rev_cfg
            .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
            .unwrap();

        let mut update_b = orig_b.clone();
        update_b.public_subkeys[sign_idx].signatures = vec![flood_binding, sub_rev];

        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_b, update_b);
        let flood_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
        assert!(
            flood_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT,
            "forged back-signature flood must stay within per-component budget ({}), got {flood_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
        );
        assert!(
            orig_b.public_subkeys[sign_idx]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
            "genuine SubkeyRevocation must survive a forged back-signature flood"
        );
        assert!(
            orig_b.public_subkeys[sign_idx].signatures[0]
                .embedded_signature()
                .and_then(|bs| bs
                    .verify_primary_key_binding(&sign_pub, primary.public_key())
                    .ok())
                .is_some(),
            "already-stored valid back-signature must be preserved when budget is exhausted"
        );

        // Case C: First-seen sanitization of a new binding carrying 1,500
        // distinct forged back-signatures must also stay within the shared
        // per-component budget rather than verifying all 1,500 candidates.
        let mut first_seen_flags = KeyFlags::default();
        first_seen_flags.set_encrypt_comms(true);
        let mut fs_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding)
                .unwrap();
        fs_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 2,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(first_seen_flags)).unwrap(),
        ];
        let mut first_seen_binding = fs_cfg
            .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
            .unwrap();
        for i in 2_000..3_500u32 {
            first_seen_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                        make_forged_backsig(i),
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        let mut orig_c = secret.to_public_key();
        orig_c.public_subkeys[sign_idx].signatures = vec![bare_binding.clone()];
        let mut update_c = orig_c.clone();
        update_c.public_subkeys[sign_idx].signatures = vec![first_seen_binding];

        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_c, update_c);
        let first_seen_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
        assert!(
            first_seen_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT,
            "first-seen sanitization of forged back-signatures must stay within budget ({}), got {first_seen_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
        );

        // Case D: When `target` already holds 32 essential unhashed subpackets
        // (32 distinct valid back-signatures), merging a duplicate binding with
        // 20 new distinct forged back-signatures must skip checking those
        // incoming candidates once the 32 essential slots are already full.
        let mut full_essential_binding = bare_binding.clone();
        for i in 0..MAX_UNHASHED_SUBPACKETS_PER_SIG as u32 {
            let mut distinct_bs_cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &sign_sk.key,
                SignatureType::KeyBinding,
            )
            .unwrap();
            distinct_bs_cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - 100 - i,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint()))
                    .unwrap(),
            ];
            let distinct_bs = distinct_bs_cfg
                .sign_primary_key_binding(
                    &sign_sk.key,
                    &sign_pub,
                    &Password::empty(),
                    primary.public_key(),
                )
                .unwrap();
            full_essential_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(distinct_bs)))
                        .unwrap(),
                )
                .unwrap();
        }
        let mut extra_forged_copy = bare_binding;
        for i in 4_000..4_020u32 {
            extra_forged_copy
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                        make_forged_backsig(i),
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        let mut orig_d = secret.to_public_key();
        orig_d.public_subkeys[sign_idx].signatures = vec![full_essential_binding];
        let mut update_d = orig_d.clone();
        update_d.public_subkeys[sign_idx].signatures = vec![extra_forged_copy];

        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_d, update_d);
        let full_slot_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
        // Only the 32 already-stored valid back-signatures are verified during
        // stored-target cleanup; all 20 incoming forged candidates are skipped.
        assert_eq!(
            full_slot_calls, MAX_UNHASHED_SUBPACKETS_PER_SIG,
            "incoming forged back-signatures must not be verified when target already holds 32 essential subpackets, got {full_slot_calls}"
        );
    }

    #[test]
    fn stored_duplicate_signatures_cannot_exhaust_incoming_verification_budget() {
        use pgp::types::Timestamp;

        let generated = crate::create_key_simple(
            "",
            &[
                "Alice <u0@example.org>",
                "Alice <u1@example.org>",
                "Alice <u2@example.org>",
                "Alice <u3@example.org>",
                "Alice <u4@example.org>",
                "Alice <work@example.org>",
            ],
        )
        .unwrap();
        let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let primary = &secret.primary_key;
        let update_pub = secret.to_public_key();
        let base_ts = Timestamp::now().as_secs();

        // Part 1: Repeated duplicates of the SAME stored signature with distinct
        // unhashed metadata must verify that stored signature at most once.
        let mut orig_single = update_pub.clone();
        orig_single.details.users.truncate(1);
        let template_sig = orig_single.details.users[0].signatures[0].clone();
        for i in 0..50u32 {
            let mut dup = template_sig.clone();
            dup.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://example.org/repeat/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
            orig_single.details.users[0].signatures.push(dup);
        }
        let mut empty_update = orig_single.clone();
        empty_update.details.users.clear();
        empty_update.public_subkeys.clear();

        VERIFY_CERT_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_single, empty_update);
        assert_eq!(
            VERIFY_CERT_CALLS.with(|c| c.get()),
            1,
            "canonicalizing 50 duplicates of one stored signature must verify it at most once"
        );

        // Part 2: Populate 5 stored UIDs each with `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT`
        // (1,024) *distinct* duplicated signature pairs (5,120 distinct pairs total,
        // exceeding `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE` = 4,096).
        // Canonicalization must stay bounded by its own `canonical_budget` (<= 4,096)
        // AND leave a fresh incoming budget so the 6th UID (`Alice <work@example.org>`)
        // in `update` is still verified and admitted on both public and secret merges.
        let make_distinct_pair = |template: &Signature, salt: u32| {
            let mut cfg = template.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(1_000 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                    .unwrap(),
            ];
            let mut prefix = template.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            let first =
                Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap();
            let mut second = first.clone();
            second
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!(
                        "https://example.org/stored/{salt}"
                    )))
                    .unwrap(),
                )
                .unwrap();
            (first, second)
        };

        let mut orig_pub = update_pub.clone();
        orig_pub.details.users.truncate(5);
        for (uid_idx, user) in orig_pub.details.users.iter_mut().enumerate() {
            let tmpl = user.signatures[0].clone();
            for j in 0..MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT as u32 {
                let salt = (uid_idx as u32) * 2_000 + j + 1;
                let (a, b) = make_distinct_pair(&tmpl, salt);
                user.signatures.push(a);
                user.signatures.push(b);
            }
        }

        // Public + public merge
        let mut orig_pub_clone = orig_pub.clone();
        VERIFY_CERT_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig_pub_clone, update_pub.clone());
        let pub_calls = VERIFY_CERT_CALLS.with(|c| c.get());
        assert!(
            pub_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
            "stored canonicalization must remain bounded at {} (+1 incoming UID), got {pub_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
        );
        assert!(
            orig_pub_clone
                .details
                .users
                .iter()
                .any(|user| user.id.id() == b"Alice <work@example.org>"),
            "stored duplicates must not prevent admission of a verified incoming UID in merge_public_key"
        );

        // Secret + public merge
        let mut orig_sec = secret.clone();
        orig_sec.details = orig_pub.details;
        VERIFY_CERT_CALLS.with(|c| c.set(0));
        merge_secret_key(
            &mut orig_sec,
            SecretMergeSource::Public(Box::new(update_pub)),
        );
        let sec_calls = VERIFY_CERT_CALLS.with(|c| c.get());
        assert!(
            sec_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
            "secret-key canonicalization must remain bounded at {} (+1 incoming UID), got {sec_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
        );
        assert!(
            orig_sec
                .details
                .users
                .iter()
                .any(|user| user.id.id() == b"Alice <work@example.org>"),
            "stored duplicates must not prevent admission of a verified incoming UID in merge_secret_key"
        );
    }

    #[test]
    fn recount_across_signature_heavy_uids_respects_merge_wide_budget_and_preserves_revocations() {
        use pgp::packet::SignatureConfig;
        use pgp::types::{Password, Timestamp};

        let uid_labels: Vec<String> = (0..9)
            .map(|i| format!("Alice <heavy-{i}@example.org>"))
            .collect();
        let uid_refs: Vec<&str> = uid_labels.iter().map(String::as_str).collect();
        let alice = crate::create_key_simple("", &uid_refs).unwrap();
        let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

        let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let carol_sec = crate::internal::parse_secret_key(&carol.secret_key).unwrap();
        let primary = &alice_sec.primary_key;
        let carol_fp = carol_sec.primary_key.fingerprint();
        let base_ts = Timestamp::now().as_secs();

        // Helper that creates distinct non-hashed-non-primary stored cert
        // variants (so recounting must call `verify_component_certification`)
        // and distinct hashed-Carol third-party certs (0 verify cost).
        let make_variant = |template: &Signature,
                            issuer_fp: &pgp::types::Fingerprint,
                            salt: u32| {
            let mut cfg = template.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(1_000 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(issuer_fp.clone())).unwrap(),
            ];
            let mut prefix = template.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
        };

        // Populate each of the 9 UIDs with 512 stored primary-issuer certs +
        // 3,600 stored hashed-Carol third-party certs (4,112 > 4,096 cap), so
        // adding 1 new hashed-Carol cert to each UID triggers a recount on
        // every UID (9 * 512 = 4,608 > 4,096 without budget accounting).
        let mut orig = alice_sec.to_public_key();
        let mut update = alice_sec.to_public_key();
        for (uid_idx, (orig_user, upd_user)) in orig
            .details
            .users
            .iter_mut()
            .zip(update.details.users.iter_mut())
            .enumerate()
        {
            let tmpl = orig_user.signatures[0].clone();
            let base_salt = (uid_idx as u32) * 10_000;
            // 511 additional primary-issuer stored certs (512 total with original)
            for j in 1..MAX_SELF_SIGNATURES_PER_COMPONENT as u32 {
                orig_user.signatures.push(make_variant(
                    &tmpl,
                    &primary.fingerprint(),
                    base_salt + j,
                ));
            }
            // 3,600 stored hashed-Carol third-party certs
            for j in 0..3_600u32 {
                orig_user
                    .signatures
                    .push(make_variant(&tmpl, &carol_fp, base_salt + 1_000 + j));
            }
            // Incoming update carries 1 brand-new hashed-Carol third-party cert
            upd_user.signatures = vec![make_variant(&tmpl, &carol_fp, base_salt + 9_999)];
        }

        // Also attach a genuine CertRevocation on the 9th UID (index 8) after
        // the earlier 8 UIDs have exhausted the 4,096 merge-wide recount budget.
        let mut rev_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertRevocation)
                .unwrap();
        rev_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let ninth_uid_rev = rev_cfg
            .sign_certification(
                primary,
                primary.public_key(),
                &Password::empty(),
                Tag::UserId,
                &orig.details.users[8].id,
            )
            .unwrap();
        update.details.users[8].signatures.push(ninth_uid_rev);

        let expected_stored_counts: Vec<usize> = orig
            .details
            .users
            .iter()
            .map(|u| u.signatures.len())
            .collect();

        VERIFY_CERT_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig, update);
        let calls = VERIFY_CERT_CALLS.with(|c| c.get());

        // Must never exceed the 4,096 merge-wide non-revocation budget plus the
        // 1 unbudgeted CertRevocation verification.
        assert!(
            calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
            "stored-cert recount across 9 signature-heavy UIDs must respect merge-wide budget ({} + 1), got {calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
        );
        // All already-stored signatures across all 9 UIDs must remain intact.
        for (idx, (user, expected)) in orig
            .details
            .users
            .iter()
            .zip(expected_stored_counts.iter())
            .enumerate()
        {
            assert!(
                user.signatures.len() >= *expected,
                "UID {idx} lost stored signatures during budgeted recount"
            );
        }
        // The 9th UID's recount could not finish within budget: decline the new
        // third-party cert, while still admitting the verified CertRevocation.
        assert!(
            orig.details.users[8]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "verified CertRevocation on the 9th UID must still be admitted when recount budget is exhausted"
        );
        assert_eq!(
            orig.details.users[8].signatures.len(),
            expected_stored_counts[8] + 1,
            "9th UID must decline uncounted new third-party cert while preserving stored sigs + revocation"
        );
    }

    #[test]
    fn renewal_on_heavily_cross_signed_legacy_v4_uid_avoids_recount_exhaustion() {
        use pgp::packet::SignatureConfig;
        use pgp::types::{ExpirationDuration, Password, Timestamp};

        let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

        let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let carol_sec = crate::internal::parse_secret_key(&carol.secret_key).unwrap();
        let primary = &alice_sec.primary_key;
        let uid = &alice_sec.details.users[0].id;
        let base_ts = Timestamp::now().as_secs();

        // Populate `orig` with 1 self-certification + 1,200 legacy V4
        // third-party certifications whose issuers live ONLY in the unhashed
        // subpacket area (no hashed issuer subpackets).
        let mut orig = alice_sec.to_public_key();
        let mut legacy_cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &carol_sec.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        legacy_cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - 1,
                )))
                .unwrap(),
            ];
        legacy_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            carol_sec.primary_key.legacy_key_id(),
        ))
        .unwrap()];
        let legacy_tmpl = legacy_cfg
            .sign_certification_third_party(
                &carol_sec.primary_key,
                &Password::empty(),
                primary.public_key(),
                Tag::UserId,
                uid,
            )
            .unwrap();
        for salt in 0..1_200u32 {
            let mut cfg = legacy_tmpl.config().unwrap().clone();
            cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(base_ts.saturating_sub(100 + salt)),
            ))
            .unwrap()];
            let mut prefix = legacy_tmpl.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            let sig = Signature::from_config(cfg, prefix, legacy_tmpl.signature().unwrap().clone())
                .unwrap();
            orig.details.users[0].signatures.push(sig);
        }

        // Create 1 valid primary expiry-renewal self-certification.
        let mut renew_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive)
                .unwrap();
        renew_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZero::new(365 * 24 * 3600).unwrap()),
            ))
            .unwrap(),
        ];
        let renewal = renew_cfg
            .sign_certification(
                primary,
                primary.public_key(),
                &Password::empty(),
                Tag::UserId,
                uid,
            )
            .unwrap();

        let mut update = alice_sec.to_public_key();
        update.details.users[0].signatures = vec![renewal];

        VERIFY_CERT_CALLS.with(|c| c.set(0));
        merge_public_key(&mut orig, update);
        let calls = VERIFY_CERT_CALLS.with(|c| c.get());

        assert_eq!(
            calls, 1,
            "admitting 1 renewal on a UID with 1,200 legacy V4 third-party certs must verify only the renewal (0 stored-cert recounts), got {calls}"
        );
        assert_eq!(
            orig.details.users[0].signatures.len(),
            1 + 1_200 + 1,
            "renewal must be admitted alongside all 1,200 legacy V4 third-party certs"
        );
        assert!(
            orig.details.users[0]
                .signatures
                .iter()
                .any(|s| s.key_expiration_time().is_some()),
            "admitted renewal self-certification must be present on the merged UID"
        );
    }

    #[test]
    fn exhausted_classification_budget_preserves_stored_legacy_self_signatures() {
        use pgp::packet::SignatureConfig;
        use pgp::types::{Password, Timestamp};

        let uid_labels: Vec<String> = (0..5)
            .map(|i| format!("Alice <exhaust-{i}@example.org>"))
            .collect();
        let uid_refs: Vec<&str> = uid_labels.iter().map(String::as_str).collect();
        let alice = crate::create_key_simple("", &uid_refs).unwrap();
        let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

        let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let carol_pub = crate::internal::parse_public_key(carol.public_key.as_bytes()).unwrap();
        let primary = &alice_sec.primary_key;
        let primary_pub = primary.public_key();
        let base_ts = Timestamp::now().as_secs();

        // Build a valid legacy V4 self-certification on UID 4 carrying Alice's
        // IssuerKeyId ONLY in the unhashed area (no hashed issuer).
        let uid4 = &alice_sec.details.users[4].id;
        let mut legacy_self_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive)
                .unwrap();
        legacy_self_cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - 5,
                )))
                .unwrap(),
            ];
        legacy_self_cfg.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(primary_pub.legacy_key_id()))
                    .unwrap(),
            ];
        let legacy_self = legacy_self_cfg
            .sign_certification(primary, primary_pub, &Password::empty(), Tag::UserId, uid4)
            .unwrap();
        assert!(
            legacy_self
                .verify_certification(primary_pub, Tag::UserId, uid4)
                .is_ok(),
            "test setup: legacy V4 self-certification must verify"
        );

        // Duplicate carrying a foreign (Carol) unhashed IssuerKeyId instead of Alice's.
        let mut foreign_dup = strip_all_unhashed(&legacy_self);
        foreign_dup
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(
                    carol_pub.primary_key.legacy_key_id(),
                ))
                .unwrap(),
            )
            .unwrap();

        // Part A: In `merge_into_existing_component`, exhaust the 4,096 merge-wide
        // verification budget across UIDs 0..4, then present `foreign_dup` on UID 4.
        let mut orig = alice_sec.to_public_key();
        orig.details.users[4].signatures = vec![legacy_self.clone()];

        let mut update = alice_sec.to_public_key();
        for uid_idx in 0..4usize {
            let tmpl = update.details.users[uid_idx].signatures[0].clone();
            let base_salt = (uid_idx as u32) * 2_000;
            update.details.users[uid_idx].signatures.clear();
            for j in 0..MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT as u32 {
                let salt = base_salt + j + 1;
                let mut cfg = tmpl.config().unwrap().clone();
                cfg.hashed_subpackets = vec![
                    Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                        base_ts.saturating_sub(1_000 + salt),
                    )))
                    .unwrap(),
                    Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint()))
                        .unwrap(),
                ];
                let mut prefix = tmpl.signed_hash_value().unwrap();
                prefix[0] ^= (salt & 0xff) as u8;
                prefix[1] ^= ((salt >> 8) & 0xff) as u8;
                update.details.users[uid_idx].signatures.push(
                    Signature::from_config(cfg, prefix, tmpl.signature().unwrap().clone()).unwrap(),
                );
            }
        }
        update.details.users[4].signatures = vec![foreign_dup.clone()];

        merge_public_key(&mut orig, update);
        assert_eq!(orig.details.users[4].signatures.len(), 1);
        assert_eq!(
            orig.details.users[4].signatures[0], legacy_self,
            "stored legacy V4 self-certification must remain untouched when classification budget is exhausted"
        );
        assert!(
            orig.details.users[4].signatures[0]
                .verify_certification(primary_pub, Tag::UserId, uid4)
                .is_ok(),
            "preserved legacy V4 self-certification must continue to verify"
        );

        // Part B: Direct canonicalization checks (`dedup_component_signatures`
        // and `dedup_key_signatures`) under an exhausted budget must likewise
        // preserve the stored legacy V4 self-signature untouched.
        let mut exhausted = MergeVerifyBudget::new();
        while exhausted.try_consume_non_revocation() {}
        // Make merge-wide budget exhausted so `begin_component()` does not refill it.
        exhausted.merge_attempts = MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE;

        let mut stored_comp = vec![legacy_self.clone(), foreign_dup];
        dedup_component_signatures(
            &mut stored_comp,
            primary_pub,
            Tag::UserId,
            uid4,
            &mut exhausted,
        );
        assert_eq!(stored_comp.len(), 1);
        assert_eq!(
            stored_comp[0], legacy_self,
            "dedup_component_signatures must preserve stored legacy V4 self-cert when budget is exhausted"
        );

        let mut legacy_direct_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::Key).unwrap();
        legacy_direct_cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts - 6,
                )))
                .unwrap(),
            ];
        legacy_direct_cfg.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(primary_pub.legacy_key_id()))
                    .unwrap(),
            ];
        let legacy_direct = legacy_direct_cfg
            .sign_key(primary, &Password::empty(), primary_pub)
            .unwrap();
        let mut foreign_direct_dup = strip_all_unhashed(&legacy_direct);
        foreign_direct_dup
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(
                    carol_pub.primary_key.legacy_key_id(),
                ))
                .unwrap(),
            )
            .unwrap();

        let mut stored_direct = vec![legacy_direct.clone(), foreign_direct_dup];
        dedup_key_signatures(&mut stored_direct, primary_pub, &mut exhausted);
        assert_eq!(stored_direct.len(), 1);
        assert_eq!(
            stored_direct[0], legacy_direct,
            "dedup_key_signatures must preserve stored legacy V4 direct-key sig when budget is exhausted"
        );
        assert!(stored_direct[0].verify_key(primary_pub).is_ok());
    }

    #[test]
    fn interleaved_bogus_issuer_cleanup_preserves_order_in_linear_time() {
        let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();
        let alice_pub = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
        let carol_pub = crate::internal::parse_public_key(carol.public_key.as_bytes()).unwrap();

        let base_sig = strip_all_unhashed(&alice_pub.details.users[0].signatures[0]);
        let count = 2_000usize;

        // Interleave 2,000 bogus foreign IssuerKeyIds with 2,000 benign PolicyURIs.
        let mut self_sig = base_sig.clone();
        for i in 0..count {
            self_sig
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::IssuerKeyId(
                        carol_pub.primary_key.legacy_key_id(),
                    ))
                    .unwrap(),
                )
                .unwrap();
            self_sig
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!(
                        "https://example.org/p/{i}"
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        strip_non_matching_unhashed_issuers(&mut self_sig, &alice_pub.primary_key);
        let kept_self = &self_sig.config().unwrap().unhashed_subpackets;
        assert_eq!(kept_self.len(), count);
        for (i, sp) in kept_self.iter().enumerate() {
            assert_eq!(
                sp.data,
                SubpacketData::PolicyURI(format!("https://example.org/p/{i}")),
                "retained PolicyURI order must be preserved at index {i}"
            );
        }

        // Interleave 2,000 conflicting primary IssuerKeyIds with 2,000 PolicyURIs
        // on a third-party certification (with no hashed issuer).
        let mut tp_cfg = base_sig.config().unwrap().clone();
        tp_cfg.hashed_subpackets.retain(|sp| {
            !matches!(
                sp.data,
                SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)
            )
        });
        let mut tp_sig = Signature::from_config(
            tp_cfg,
            base_sig.signed_hash_value().unwrap(),
            base_sig.signature().unwrap().clone(),
        )
        .unwrap();
        for i in 0..count {
            tp_sig
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::IssuerKeyId(
                        alice_pub.primary_key.legacy_key_id(),
                    ))
                    .unwrap(),
                )
                .unwrap();
            tp_sig
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!(
                        "https://third.example/p/{i}"
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        strip_conflicting_third_party_unhashed_issuers(&mut tp_sig, &alice_pub.primary_key);
        let kept_tp = &tp_sig.config().unwrap().unhashed_subpackets;
        assert_eq!(kept_tp.len(), count);
        for (i, sp) in kept_tp.iter().enumerate() {
            assert_eq!(
                sp.data,
                SubpacketData::PolicyURI(format!("https://third.example/p/{i}")),
                "retained third-party PolicyURI order must be preserved at index {i}"
            );
        }
    }

    #[test]
    fn cached_valid_backsig_survives_exhausted_budget_across_scan_sanitize_and_merge() {
        use pgp::packet::{KeyFlags, SignatureConfig};
        use pgp::types::{Password, Timestamp};

        let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let primary = &secret.primary_key;
        let primary_pub = primary.public_key();
        let sign_idx = secret
            .secret_subkeys
            .iter()
            .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("alice has signing subkey");
        let sign_sk = &secret.secret_subkeys[sign_idx];
        let sign_pub = sign_sk.key.public_key().clone();
        let base_ts = Timestamp::now().as_secs();

        let valid_backsig = sign_sk
            .key
            .sign_primary_key_binding(&mut rand::rng(), primary_pub, &Password::empty())
            .unwrap();
        let mut forged_cfg = valid_backsig.config().unwrap().clone();
        forged_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(500),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
        ];
        let mut forged_prefix = valid_backsig.signed_hash_value().unwrap();
        forged_prefix[0] ^= 0x5A;
        let uncached_forged_backsig = Signature::from_config(
            forged_cfg,
            forged_prefix,
            valid_backsig.signature().unwrap().clone(),
        )
        .unwrap();

        let mut flags = KeyFlags::default();
        flags.set_sign(true);

        // Seed the back-signature cache with `valid_backsig`, then exhaust the
        // budget completely.
        let mut budget = MergeVerifyBudget::new();
        assert_eq!(
            budget.verify_backsig(primary_pub, &sign_pub, &valid_backsig),
            BacksigCheck::Valid
        );
        while budget.try_consume_non_revocation() {}
        assert!(!budget.has_non_revocation_budget());

        VERIFY_BACKSIG_CALLS.with(|c| c.set(0));

        // 1. `subkey_binding_has_valid_backsig_budgeted`: an uncached forged
        // hashed entry before the cached-valid entry must still accept the binding.
        let mut hashed_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding)
                .unwrap();
        hashed_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 10,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint()))
                .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                uncached_forged_backsig.clone(),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        ];
        let hashed_binding = hashed_cfg
            .sign_subkey_binding(primary, primary_pub, &Password::empty(), &sign_pub)
            .unwrap();
        assert!(
            subkey_binding_has_valid_backsig_budgeted(
                primary_pub,
                &sign_pub,
                &hashed_binding,
                &mut budget
            ),
            "scan must keep consulting cache after exhausted-budget miss and accept cached-valid backsig"
        );

        // 2. First-seen sanitization (`sanitize_incoming_unhashed`) must drop
        // the uncached entry while retaining the later cached-valid backsig.
        let mut bare_cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding)
                .unwrap();
        bare_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 5,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint()))
                .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let bare_binding = bare_cfg
            .sign_subkey_binding(primary, primary_pub, &Password::empty(), &sign_pub)
            .unwrap();

        let ctx = UnhashedMergeContext::Subkey {
            primary: primary_pub,
            subkey: &sign_pub,
        };
        let mut first_seen = bare_binding.clone();
        first_seen
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    uncached_forged_backsig.clone(),
                )))
                .unwrap(),
            )
            .unwrap();
        first_seen
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    valid_backsig.clone(),
                )))
                .unwrap(),
            )
            .unwrap();
        assert!(sanitize_incoming_unhashed(
            &mut first_seen,
            ctx,
            &mut budget
        ));
        let first_seen_embedded: Vec<&Signature> = first_seen
            .config()
            .unwrap()
            .unhashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::EmbeddedSignature(bs) => Some(bs.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(first_seen_embedded.len(), 1);
        assert!(
            same_signed_content(first_seen_embedded[0], &valid_backsig),
            "first-seen sanitization must retain later cached-valid backsig after budget exhaustion"
        );

        // 3. Duplicate merging (`merge_unhashed`) must likewise skip the
        // uncached entry and admit the later cached-valid backsig.
        let mut target = bare_binding.clone();
        let mut source = bare_binding;
        source
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    uncached_forged_backsig,
                )))
                .unwrap(),
            )
            .unwrap();
        source
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    valid_backsig.clone(),
                )))
                .unwrap(),
            )
            .unwrap();
        merge_unhashed(&mut target, &source, ctx, &mut budget);
        let merged_embedded: Vec<&Signature> = target
            .config()
            .unwrap()
            .unhashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::EmbeddedSignature(bs) => Some(bs.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(merged_embedded.len(), 1);
        assert!(
            same_signed_content(merged_embedded[0], &valid_backsig),
            "duplicate merging must retain later cached-valid backsig after budget exhaustion"
        );

        assert_eq!(
            VERIFY_BACKSIG_CALLS.with(|c| c.get()),
            0,
            "all three post-exhaustion paths must perform 0 additional crypto verifications"
        );
    }

    #[test]
    fn canonicalize_subkeys_indexed_folds_duplicates_and_upgrades_stubs() {
        use pgp::packet::SecretSubkey;
        use pgp::types::KeyDetails as _;

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let alice_sec = parse_secret_key(&alice.secret_key).unwrap();
        let alice_pub = alice_sec.to_public_key();

        // 1. `canonicalize_public_subkeys`: fold 200 duplicate copies carrying
        //    distinct bindings into one subkey per fingerprint without dropping
        //    any stored signature.
        let mut bloated_pub_subkeys = Vec::new();
        for _ in 0..100 {
            for sk in &alice_pub.public_subkeys {
                bloated_pub_subkeys.push(sk.clone());
            }
        }
        let mut budget = MergeVerifyBudget::new();
        canonicalize_public_subkeys(
            &mut bloated_pub_subkeys,
            &alice_pub.primary_key,
            &mut budget,
        );
        assert_eq!(
            bloated_pub_subkeys.len(),
            alice_pub.public_subkeys.len(),
            "indexed public subkey canonicalization must collapse all duplicates"
        );

        // 2. `canonicalize_secret_key`: upgrade a GNU dummy secret subkey stub
        //    from a later duplicate carrying real secret material, and fold
        //    duplicate public subkeys into the matching secret subkey.
        let real_sk = alice_sec.secret_subkeys[0].clone();
        let dummy_params = SecretParams::Encrypted(pgp::types::EncryptedSecretParams::new(
            Vec::new().into(),
            S2kParams::Cfb {
                sym_alg: pgp::crypto::sym::SymmetricKeyAlgorithm::Plaintext,
                s2k: StringToKey::Private {
                    typ: 101,
                    unknown: b"\x08GNU\x01".to_vec().into(),
                },
                iv: Vec::new().into(),
            },
        ));
        let dummy_key = SecretSubkey::new(real_sk.key.public_key().clone(), dummy_params)
            .expect("construct GNU dummy secret subkey");
        let dummy_sk = pgp::composed::SignedSecretSubKey::new(dummy_key, Vec::new());

        let mut sec_with_dups = alice_sec.clone();
        sec_with_dups.secret_subkeys = vec![dummy_sk, real_sk.clone()];
        sec_with_dups.public_subkeys = vec![
            SignedPublicSubKey::new(real_sk.key.public_key().clone(), real_sk.signatures.clone()),
            alice_pub.public_subkeys[1].clone(),
            alice_pub.public_subkeys[1].clone(),
        ];

        let mut sec_budget = MergeVerifyBudget::new();
        canonicalize_secret_key(&mut sec_with_dups, &mut sec_budget);

        assert_eq!(sec_with_dups.secret_subkeys.len(), 1);
        assert!(
            has_usable_secret_material(sec_with_dups.secret_subkeys[0].key.secret_params()),
            "indexed secret canonicalization must upgrade GNU dummy stub to real secret material"
        );
        assert_eq!(
            sec_with_dups.public_subkeys.len(),
            1,
            "public subkey already in secret_subkeys must fold into secret_subkeys and duplicate public subkeys must collapse"
        );
        assert_eq!(
            sec_with_dups.public_subkeys[0].fingerprint(),
            alice_pub.public_subkeys[1].fingerprint()
        );
    }

    #[test]
    fn deduplicate_matching_target_issuers_preserves_exhausted_budget_stored_backsig() {
        use pgp::packet::{KeyFlags, SignatureConfig};
        use pgp::types::{KeyDetails as _, Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let alice_sec = parse_secret_key(&alice.secret_key).unwrap();
        let primary = &alice_sec.primary_key;

        let sign_sk = alice_sec
            .secret_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("alice has signing subkey");
        let sign_pub = sign_sk.key.public_key().clone();

        let valid_backsig = sign_sk
            .key
            .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
            .unwrap();

        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut cfg =
            SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding)
                .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let mut target = cfg
            .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
            .unwrap();
        let source = target.clone();

        // Poison `target` with 31 duplicate copies of the matching primary
        // IssuerKeyId plus a stored unhashed EmbeddedSignature back-signature.
        for _ in 0..31 {
            target
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id()))
                        .unwrap(),
                )
                .unwrap();
        }
        target
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    valid_backsig.clone(),
                )))
                .unwrap(),
            )
            .unwrap();

        // Exhaust the verification budget BEFORE merging so the stored
        // back-signature cannot be cryptographically verified.
        let mut budget = MergeVerifyBudget::new();
        while budget.try_consume_non_revocation() {}
        assert!(!budget.has_non_revocation_budget());

        let ctx = UnhashedMergeContext::Subkey {
            primary: primary.public_key(),
            subkey: &sign_pub,
        };
        merge_unhashed(&mut target, &source, ctx, &mut budget);

        let unhashed = &target.config().unwrap().unhashed_subpackets;
        let kid_count = unhashed
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)))
            .count();
        let backsig_count = unhashed
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .count();
        assert_eq!(
            kid_count, 1,
            "duplicate matching primary IssuerKeyIds on target must collapse to 1, got {kid_count}"
        );
        assert_eq!(
            backsig_count, 1,
            "stored unhashed back-signature whose verification budget is exhausted must be preserved"
        );
    }
}
