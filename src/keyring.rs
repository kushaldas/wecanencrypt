//! OpenPGP keyring file operations.
//!
//! These helpers read and write concatenated OpenPGP certificate streams such
//! as `pubring.gpg` style files. Each parsed key is returned with both its
//! [`KeyInfo`] summary and its serialized key bytes, which lets applications
//! inspect the keyring and then import or store selected entries unchanged.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;

use pgp::composed::{
    Deserializable, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
};
use pgp::packet::{PublicKey, PublicSubkey, Signature, SignatureType, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{
    KeyDetails, KeyVersion, S2kParams, SecretParams, SignedUser, SignedUserAttribute, StringToKey,
    Tag,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::internal::{
    binding_hash_allowed, fingerprint_to_hex, parse_key, parse_public_key, parse_secret_key,
    public_key_to_armored, secret_key_to_bytes, subkey_binding_has_valid_backsig,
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
const MAX_THIRD_PARTY_CERTS_PER_COMPONENT: usize = 512;
const MAX_UNHASHED_SUBPACKETS_PER_SIG: usize = 32;
const MAX_UNHASHED_SUBPACKET_BYTES: usize = 16 * 1024;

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
            Ok(key) => {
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

fn parse_key_preserving_secret(data: &[u8]) -> Result<ParsedKey> {
    if let Ok(secret) = parse_secret_key(data) {
        return Ok(ParsedKey::Secret(Box::new(secret)));
    }
    let public = parse_public_key(data)?;
    Ok(ParsedKey::Public(Box::new(public)))
}

/// Compare cryptographic key material independently of packet header framing.
fn key_material_matches(a: &impl KeyDetails, b: &impl KeyDetails) -> bool {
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
fn has_usable_secret_material(params: &SecretParams) -> bool {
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
///    - `(Public, Public)` merges via [`merge_public_key`] and returns public
///      bytes.
///    - `(Secret, Public)` and `(Secret, Secret)` merge via
///      [`merge_secret_key`], upgrading GNU dummy stubs when real secret
///      material arrives and preserving existing secret packets otherwise.
///    - `(Public, Secret)` keeps `orig`'s canonicalized details and public
///      subkeys as the base, routes all of `update`'s components through
///      [`merge_secret_key`] (identical verification trust boundary), and
///      refuses the public-to-secret upgrade if no usable secret material
///      survives on either the primary key or any verified secret subkey.
/// 3. **Uncapped canonicalization of `orig`:** Collapses duplicate UIDs, User
///    Attributes, public subkeys, and secret subkeys (folding any public
///    subkey already in `secret_subkeys` into the secret entry) and
///    deduplicates within-component duplicate signatures (matching
///    `rpgpie::util::canonicalize`) without dropping already-stored bindings
///    past the incoming signature cap.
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
///    preserving all stored `prior_sigs` before capping incoming additions.
/// 6. **Two-pass append-only unhashed sanitization & merging:** Strips
///    disallowed or bogus unhashed subpackets and uses two-pass priority
///    (essential verified `EmbeddedSignature` and valid missing issuer first,
///    evicting trailing optional metadata when needed to stay within the
///    32-subpacket cap; allowlisted benign metadata up to 16 KiB second).
/// 7. **Resource bounds with uncapped revocations:** Caps incoming UIDs, User
///    Attributes, subkeys, self-signatures, third-party certifications, and
///    unhashed subpackets while always admitting verified `KeyRevocation`,
///    `SubkeyRevocation`, and `CertRevocation` signatures.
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
        (ParsedKey::Public(mut orig_pub), ParsedKey::Secret(update_sec)) => {
            // Upgrade: keep `orig_pub`'s verified/existing components as the
            // base and route ALL of `update_sec`'s details, public subkeys,
            // and secret subkeys through `merge_secret_key` so every incoming
            // secret subkey undergoes full binding and back-signature
            // verification (same trust boundary as secret + secret).
            canonicalize_public_key(&mut orig_pub);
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
    canonicalize_public_key(orig);
    let primary = orig.primary_key.clone();
    merge_details(&mut orig.details, update.details, &primary);
    merge_public_subkeys(&mut orig.public_subkeys, update.public_subkeys, &primary);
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
///    signed payload via [`filter_verified_subkey_signatures`] and either:
///    - merge into the matching `orig.secret_subkeys` entry (upgrading a stub
///      if real secret material arrived),
///    - promote from `orig.public_subkeys` to `orig.secret_subkeys` (retaining
///      all stored `prior_sigs` before capping new incoming bindings),
///    - merge into the matching `orig.public_subkeys` entry, or
///    - admit as a new subkey only if at least one verified `SubkeyBinding`
///      survives filtering and the subkey count cap is not exceeded.
fn merge_secret_key(orig: &mut SignedSecretKey, source: SecretMergeSource) {
    canonicalize_secret_key(orig);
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

    merge_details(&mut orig.details, src_details, &primary_pub);

    // Group incoming public and secret subkey packets by fingerprint before
    // filtering signatures so split revocation + binding packets are always
    // evaluated together and usable secret material wins over GNU dummy stubs.
    let mut grouped: Vec<GroupedIncomingSubkey> = Vec::new();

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
        if let Some(entry) = grouped
            .iter_mut()
            .find(|e| e.public_key.fingerprint() == upd_fp)
        {
            if !key_material_matches(&entry.public_key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            entry.signatures.extend(sk_update.signatures);
        } else {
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
            if let Some(entry) = grouped
                .iter_mut()
                .find(|e| e.public_key.fingerprint() == upd_fp)
            {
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
                grouped.push(GroupedIncomingSubkey {
                    public_key: subkey_pub,
                    secret_key: Some(sk_update.key),
                    signatures: sk_update.signatures,
                });
            }
        }
    }

    for entry in grouped {
        let upd_fp = entry.public_key.fingerprint();
        let verified_sigs =
            filter_verified_subkey_signatures(&primary_pub, &entry.public_key, entry.signatures);

        if let Some(incoming_sec_key) = entry.secret_key {
            if let Some(existing) = orig
                .secret_subkeys
                .iter_mut()
                .find(|sk| sk.key.fingerprint() == upd_fp)
            {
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
                if !verified_sigs.is_empty() {
                    merge_subkey_signatures(
                        &mut existing.signatures,
                        verified_sigs,
                        &primary_pub,
                        existing.key.public_key(),
                    );
                }
            } else {
                // Collect any already-known signatures from `orig.public_subkeys`
                // for this fingerprint (revocations, historical bindings).
                let prior_pub = orig
                    .public_subkeys
                    .iter()
                    .find(|sk| sk.fingerprint() == upd_fp);
                if let Some(existing_pub) = prior_pub {
                    if !key_material_matches(&existing_pub.key, &entry.public_key) {
                        log::warn!(
                            "dropping secret subkey promotion {} with mismatched public parameters",
                            hex::encode_upper(upd_fp.as_bytes())
                        );
                        continue;
                    }
                }
                let prior_sigs: Vec<Signature> = prior_pub
                    .map(|sk| sk.signatures.clone())
                    .unwrap_or_default();

                // Require a verified binding signature before admitting or
                // promoting a secret subkey. When promoting from
                // `public_subkeys`, a verified binding on either the incoming
                // packet or the verified prior public entry satisfies this
                // requirement while dropping any unverified incoming sigs.
                let has_verified_binding = has_subkey_binding(&verified_sigs)
                    || (prior_pub.is_some()
                        && has_subkey_binding(&filter_verified_subkey_signatures(
                            &primary_pub,
                            &entry.public_key,
                            prior_sigs.clone(),
                        )));
                if !has_verified_binding {
                    log::warn!(
                        "dropping secret subkey {} with no valid binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                if prior_pub.is_none()
                    && orig.public_subkeys.len() + orig.secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY
                {
                    log::warn!(
                        "dropping new secret subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                }

                // Preserve all already-stored public-side signatures (including
                // revocations and newer bindings) BEFORE applying the signature
                // cap to incoming additions, so an older backup with many
                // bindings cannot crowd out the public entry's current expiry
                // or key flags.
                let mut combined_sigs = prior_sigs;
                merge_subkey_signatures(
                    &mut combined_sigs,
                    verified_sigs,
                    &primary_pub,
                    &entry.public_key,
                );
                orig.public_subkeys.retain(|sk| sk.fingerprint() != upd_fp);
                orig.secret_subkeys
                    .push(pgp::composed::SignedSecretSubKey::new(
                        incoming_sec_key,
                        combined_sigs,
                    ));
            }
        } else {
            // Public-only incoming subkey: route signatures into an existing
            // secret or public subkey, or admit as a new public subkey if it
            // carries a verified binding and respects the subkey cap.
            if verified_sigs.is_empty() {
                log::warn!(
                    "dropping public subkey {} with no verified binding or revocation",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }

            if let Some(existing_sec) = orig
                .secret_subkeys
                .iter_mut()
                .find(|sk| sk.key.fingerprint() == upd_fp)
            {
                if !key_material_matches(existing_sec.key.public_key(), &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                merge_subkey_signatures(
                    &mut existing_sec.signatures,
                    verified_sigs,
                    &primary_pub,
                    existing_sec.key.public_key(),
                );
            } else if let Some(existing_pub) = orig
                .public_subkeys
                .iter_mut()
                .find(|sk| sk.fingerprint() == upd_fp)
            {
                if !key_material_matches(&existing_pub.key, &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                merge_subkey_signatures(
                    &mut existing_pub.signatures,
                    verified_sigs,
                    &primary_pub,
                    &existing_pub.key,
                );
            } else {
                if !has_subkey_binding(&verified_sigs) {
                    log::warn!(
                        "dropping new public subkey {} without a verified binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                if orig.public_subkeys.len() + orig.secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY {
                    log::warn!(
                        "dropping new public subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                }
                let mut bounded_sigs = Vec::new();
                merge_subkey_signatures(
                    &mut bounded_sigs,
                    verified_sigs,
                    &primary_pub,
                    &entry.public_key,
                );
                orig.public_subkeys
                    .push(SignedPublicSubKey::new(entry.public_key, bounded_sigs));
            }
        }
    }
}

/// Collapse duplicate UIDs, user attributes, public subkeys, and
/// within-component duplicate signatures in `key` without applying incoming
/// signature caps (already-stored signatures are never dropped).
fn canonicalize_public_key(key: &mut SignedPublicKey) {
    let primary = key.primary_key.clone();
    canonicalize_details(&mut key.details, &primary);
    canonicalize_public_subkeys(&mut key.public_subkeys, &primary);
}

/// Collapse duplicate UIDs, user attributes, public subkeys, secret subkeys,
/// and within-component duplicate signatures in `key`, folding any public
/// subkey entry whose fingerprint is already in `secret_subkeys` into the
/// secret subkey entry. Never applies incoming signature caps to already-stored
/// signatures.
fn canonicalize_secret_key(key: &mut SignedSecretKey) {
    let primary = key.primary_key.public_key().clone();
    canonicalize_details(&mut key.details, &primary);

    // Collapse duplicate secret subkeys by fingerprint, preferring usable
    // secret material over GNU dummy stubs and keeping all stored signatures.
    let mut dedup_sec: Vec<pgp::composed::SignedSecretSubKey> =
        Vec::with_capacity(key.secret_subkeys.len());
    for sk in std::mem::take(&mut key.secret_subkeys) {
        let fp = sk.key.fingerprint();
        if let Some(existing) = dedup_sec.iter_mut().find(|e| e.key.fingerprint() == fp) {
            if key_material_matches(existing.key.public_key(), sk.key.public_key()) {
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(sk.key.secret_params())
                {
                    existing.key = sk.key;
                }
                existing.signatures.extend(sk.signatures);
            }
        } else {
            dedup_sec.push(sk);
        }
    }
    key.secret_subkeys = dedup_sec;

    // Collapse duplicate public subkeys, folding any entry that already
    // exists in `secret_subkeys` into that secret subkey without capping
    // already-stored bindings.
    let mut dedup_pub: Vec<SignedPublicSubKey> = Vec::with_capacity(key.public_subkeys.len());
    for sk in std::mem::take(&mut key.public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(existing_sec) = key
            .secret_subkeys
            .iter_mut()
            .find(|e| e.key.fingerprint() == fp)
        {
            if key_material_matches(existing_sec.key.public_key(), &sk.key) {
                existing_sec.signatures.extend(sk.signatures);
            }
        } else if let Some(existing_pub) = dedup_pub.iter_mut().find(|e| e.fingerprint() == fp) {
            if key_material_matches(&existing_pub.key, &sk.key) {
                existing_pub.signatures.extend(sk.signatures);
            }
        } else {
            dedup_pub.push(sk);
        }
    }
    key.public_subkeys = dedup_pub;

    // Deduplicate within-component duplicate signatures (matching
    // `rpgpie::util::canonicalize`), uncapped so stored bindings survive.
    for sk in &mut key.secret_subkeys {
        let subkey_pub = sk.key.public_key().clone();
        dedup_subkey_signatures(&mut sk.signatures, &primary, &subkey_pub);
    }
    for sk in &mut key.public_subkeys {
        dedup_subkey_signatures(&mut sk.signatures, &primary, &sk.key);
    }
}

/// Deduplicate identical-signed-content signatures already present inside a
/// key-level signature vector (`direct_signatures` or `revocation_signatures`)
/// without applying incoming caps.
fn dedup_key_signatures(sigs: &mut Vec<Signature>, primary: &PublicKey) {
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        if let Some(existing) = dedup.iter_mut().find(|e| same_signed_content(e, &sig)) {
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary));
            if needs_merge {
                let ctx = if verify_key_self_sig(existing, primary) {
                    UnhashedMergeContext::PrimarySelf(primary)
                } else {
                    UnhashedMergeContext::ThirdParty
                };
                merge_unhashed(existing, &sig, ctx);
            }
        } else {
            dedup.push(sig);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present inside a
/// UID or User Attribute signature vector without applying incoming caps and
/// without running cryptographic verification when no duplicates exist.
fn dedup_component_signatures<C>(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) where
    C: Serialize + std::fmt::Debug,
{
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        if let Some(existing) = dedup.iter_mut().find(|e| same_signed_content(e, &sig)) {
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary));
            if needs_merge {
                let ctx = if verify_component_certification(existing, primary, tag, component) {
                    UnhashedMergeContext::PrimarySelf(primary)
                } else {
                    UnhashedMergeContext::ThirdParty
                };
                merge_unhashed(existing, &sig, ctx);
            }
        } else {
            dedup.push(sig);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present on a subkey
/// without applying incoming caps, merging safe unhashed subpackets (such as
/// a valid back-signature on a duplicate copy) in `Subkey` context.
fn dedup_subkey_signatures(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
) {
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        if let Some(existing) = dedup.iter_mut().find(|e| same_signed_content(e, &sig)) {
            merge_unhashed(existing, &sig, ctx);
        } else {
            dedup.push(sig);
        }
    }
    *sigs = dedup;
}

/// Canonicalize `details` in place: deduplicate key-level signatures, fold
/// duplicate UID and User Attribute packets, and deduplicate within-component
/// duplicate signatures (uncapped, matching `rpgpie::util::canonicalize`).
fn canonicalize_details(details: &mut SignedKeyDetails, primary: &PublicKey) {
    dedup_key_signatures(&mut details.direct_signatures, primary);
    dedup_key_signatures(&mut details.revocation_signatures, primary);

    let mut dedup_users: Vec<SignedUser> = Vec::with_capacity(details.users.len());
    for user in std::mem::take(&mut details.users) {
        if let Some(existing) = dedup_users.iter_mut().find(|u| u.id.id() == user.id.id()) {
            existing.signatures.extend(user.signatures);
        } else {
            dedup_users.push(user);
        }
    }
    for user in &mut dedup_users {
        dedup_component_signatures(&mut user.signatures, primary, Tag::UserId, &user.id);
    }
    details.users = dedup_users;

    let mut dedup_attrs: Vec<SignedUserAttribute> =
        Vec::with_capacity(details.user_attributes.len());
    for attr in std::mem::take(&mut details.user_attributes) {
        if let Some(existing) = dedup_attrs.iter_mut().find(|a| a.attr == attr.attr) {
            existing.signatures.extend(attr.signatures);
        } else {
            dedup_attrs.push(attr);
        }
    }
    for attr in &mut dedup_attrs {
        dedup_component_signatures(
            &mut attr.signatures,
            primary,
            Tag::UserAttribute,
            &attr.attr,
        );
    }
    details.user_attributes = dedup_attrs;
}

/// Canonicalize already-stored `public_subkeys`: fold duplicate entries by
/// fingerprint and deduplicate within-subkey duplicate signatures without
/// enforcing the incoming binding cap.
fn canonicalize_public_subkeys(public_subkeys: &mut Vec<SignedPublicSubKey>, primary: &PublicKey) {
    let mut dedup: Vec<SignedPublicSubKey> = Vec::with_capacity(public_subkeys.len());
    for sk in std::mem::take(public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(existing) = dedup.iter_mut().find(|e| e.fingerprint() == fp) {
            if key_material_matches(&existing.key, &sk.key) {
                existing.signatures.extend(sk.signatures);
            }
        } else {
            dedup.push(sk);
        }
    }
    for sk in &mut dedup {
        dedup_subkey_signatures(&mut sk.signatures, primary, &sk.key);
    }
    *public_subkeys = dedup;
}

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

fn claims_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    let fps = sig.issuer_fingerprint();
    if !fps.is_empty() {
        return fps.iter().any(|fp| **fp == primary_fp);
    }
    let kids = sig.issuer_key_id();
    !kids.is_empty() && kids.iter().any(|kid| **kid == primary_kid)
}

fn has_any_issuer(sig: &Signature) -> bool {
    !sig.issuer_fingerprint().is_empty() || !sig.issuer_key_id().is_empty()
}

#[cfg(test)]
std::thread_local! {
    static VERIFY_CERT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
fn has_non_matching_unhashed_issuer(sig: &Signature, primary: &PublicKey) -> bool {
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

/// Remove any *unhashed* `IssuerFingerprint` or `IssuerKeyId` subpackets from
/// `sig` that do not match `primary`. Hashed subpackets are never touched.
fn strip_non_matching_unhashed_issuers(sig: &mut Signature, primary: &PublicKey) {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    let remove_indices: Vec<usize> = sig
        .config()
        .map(|c| {
            c.unhashed_subpackets
                .iter()
                .enumerate()
                .filter_map(|(idx, sp)| match &sp.data {
                    SubpacketData::IssuerFingerprint(fp) if *fp != primary_fp => Some(idx),
                    SubpacketData::IssuerKeyId(kid) if *kid != primary_kid => Some(idx),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for idx in remove_indices.into_iter().rev() {
        let _ = sig.unhashed_subpacket_remove(idx);
    }
}

/// Verify a direct-key signature (0x1F) or key revocation (0x20) against
/// `primary`, ignoring any tampered *unhashed* issuer subpackets.
///
/// Hashed issuer subpackets remain intact and the full cryptographic signature
/// over the primary key and hashed area is still verified against `primary`.
fn verify_key_self_sig(sig: &Signature, primary: &PublicKey) -> bool {
    if !has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_key(primary).is_ok();
    }
    let mut cleaned = sig.clone();
    strip_non_matching_unhashed_issuers(&mut cleaned, primary);
    cleaned.verify_key(primary).is_ok()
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

/// Group incoming signatures sharing identical signed content so each distinct
/// signed payload is cryptographically verified at most once.
fn group_by_signed_content(signatures: Vec<Signature>) -> Vec<(Signature, Vec<Signature>)> {
    let mut groups: Vec<(Signature, Vec<Signature>)> = Vec::new();
    for sig in signatures {
        if let Some((_, extras)) = groups
            .iter_mut()
            .find(|(rep, _)| same_signed_content(rep, &sig))
        {
            if sig
                .config()
                .is_some_and(|c| !c.unhashed_subpackets.is_empty())
            {
                extras.push(sig);
            }
        } else {
            groups.push((sig, Vec::new()));
        }
    }
    groups
}

/// True when `source` carries at least one unhashed subpacket not already
/// present on `target`. Avoids redundant signature classification when an
/// incoming duplicate repeats an already-stored signature unchanged.
fn has_new_unhashed_subpackets(target: &Signature, source: &Signature) -> bool {
    let (Some(c1), Some(c2)) = (target.config(), source.config()) else {
        return false;
    };
    c2.unhashed_subpackets
        .iter()
        .any(|sp| !c1.unhashed_subpackets.contains(sp))
}

struct ClassifiedCertSigs {
    verified_self_certs: Vec<Signature>,
    verified_revocations: Vec<Signature>,
    third_party_certs: Vec<Signature>,
}

fn classify_grouped_component_signatures<C>(
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    groups: Vec<(Signature, Vec<Signature>)>,
) -> ClassifiedCertSigs
where
    C: Serialize + std::fmt::Debug,
{
    let mut verified_self_certs = Vec::new();
    let mut verified_revocations = Vec::new();
    let mut third_party_certs = Vec::new();

    for (mut rep, extras) in groups {
        if rep.typ() == Some(SignatureType::CertRevocation) {
            if verify_component_certification(&rep, primary, tag, component) {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                sanitize_incoming_unhashed(&mut rep, ctx);
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx);
                }
                verified_revocations.push(rep);
            }
        } else if is_certification_type(&rep) {
            if verify_component_certification(&rep, primary, tag, component) {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                sanitize_incoming_unhashed(&mut rep, ctx);
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx);
                }
                verified_self_certs.push(rep);
            } else if has_any_issuer(&rep) && !claims_primary_issuer(&rep, primary) {
                let ctx = UnhashedMergeContext::ThirdParty;
                sanitize_incoming_unhashed(&mut rep, ctx);
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx);
                }
                third_party_certs.push(rep);
            }
        }
    }

    ClassifiedCertSigs {
        verified_self_certs,
        verified_revocations,
        third_party_certs,
    }
}

fn count_existing_component_sigs<C>(
    existing: &[Signature],
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) -> (usize, usize)
where
    C: Serialize + std::fmt::Debug,
{
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;
    for sig in existing {
        if is_certification_type(sig) {
            if verify_component_certification(sig, primary, tag, component) {
                self_count += 1;
            } else {
                third_party_count += 1;
            }
        }
    }
    (self_count, third_party_count)
}

/// Merge grouped incoming signatures into an already-present UID or User
/// Attribute without re-verifying already-stored signatures or re-counting
/// existing classifications across duplicate incoming packets.
fn merge_into_existing_component<C>(
    target: &mut Vec<Signature>,
    incoming: Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) where
    C: Serialize + std::fmt::Debug,
{
    let mut unseen_groups = Vec::new();

    for (rep, extras) in group_by_signed_content(incoming) {
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &rep)) {
            let needs_merge = has_new_unhashed_subpackets(existing, &rep)
                || extras
                    .iter()
                    .any(|extra| has_new_unhashed_subpackets(existing, extra))
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && (!has_non_matching_unhashed_issuer(&rep, primary)
                        || extras
                            .iter()
                            .any(|extra| !has_non_matching_unhashed_issuer(extra, primary))));
            if needs_merge {
                let ctx = if verify_component_certification(existing, primary, tag, component) {
                    UnhashedMergeContext::PrimarySelf(primary)
                } else {
                    UnhashedMergeContext::ThirdParty
                };
                merge_unhashed(existing, &rep, ctx);
                for extra in extras {
                    merge_unhashed(existing, &extra, ctx);
                }
            }
        } else {
            unseen_groups.push((rep, extras));
        }
    }

    if unseen_groups.is_empty() {
        return;
    }

    let classified = classify_grouped_component_signatures(primary, tag, component, unseen_groups);

    // Always admit verified self-revocations (uncapped) so third-party
    // certification floods can never suppress a revocation.
    merge_signatures_with_context(
        target,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
    );

    // Only count existing stored certifications when there is at least one
    // genuinely new self-cert or third-party cert to add.
    if classified.verified_self_certs.is_empty() && classified.third_party_certs.is_empty() {
        return;
    }

    let (mut self_count, mut third_party_count) =
        count_existing_component_sigs(target, primary, tag, component);

    merge_signatures_bounded(
        target,
        classified.verified_self_certs,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut self_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
    );

    merge_signatures_bounded(
        target,
        classified.third_party_certs,
        UnhashedMergeContext::ThirdParty,
        &mut third_party_count,
        MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
    );
}

fn build_new_component_sigs(classified: ClassifiedCertSigs, primary: &PublicKey) -> Vec<Signature> {
    let mut sigs = Vec::new();
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;

    merge_signatures_with_context(
        &mut sigs,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.verified_self_certs,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut self_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.third_party_certs,
        UnhashedMergeContext::ThirdParty,
        &mut third_party_count,
        MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
    );
    sigs
}

/// Merge the signature-bearing fields of `src` into `dst`:
/// direct-key sigs, revocation sigs, UID + sigs, user-attr + sigs.
/// All incoming self-signatures, revocations, and new UIDs / User Attributes
/// are cryptographically verified against `primary` before admission.
fn merge_details(dst: &mut SignedKeyDetails, src: SignedKeyDetails, primary: &PublicKey) {
    let primary_ctx = UnhashedMergeContext::PrimarySelf(primary);

    // Direct-key signatures (0x1F): deduplicate incoming packets before
    // verifying, merge safe unhashed metadata (and repair bogus unhashed
    // issuers) on already-present matches, and admit only verified
    // self-signatures up to the cap.
    let mut direct_count = dst.direct_signatures.len();
    for (mut rep, extras) in group_by_signed_content(src.direct_signatures) {
        if rep.typ() != Some(SignatureType::Key) {
            continue;
        }
        if let Some(existing) = dst
            .direct_signatures
            .iter_mut()
            .find(|s| same_signed_content(s, &rep))
        {
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx);
                }
            }
        } else if direct_count < MAX_SELF_SIGNATURES_PER_COMPONENT
            && verify_key_self_sig(&rep, primary)
        {
            sanitize_incoming_unhashed(&mut rep, primary_ctx);
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx);
            }
            dst.direct_signatures.push(rep);
            direct_count += 1;
        }
    }

    // Primary-key revocations (0x20): deduplicate incoming packets, admit only
    // verified self-revocations (resilient to tampered V4 unhashed issuers),
    // uncapped so valid revocations are never dropped.
    for (mut rep, extras) in group_by_signed_content(src.revocation_signatures) {
        if rep.typ() != Some(SignatureType::KeyRevocation) {
            continue;
        }
        if let Some(existing) = dst
            .revocation_signatures
            .iter_mut()
            .find(|s| same_signed_content(s, &rep))
        {
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx);
                }
            }
        } else if verify_key_self_sig(&rep, primary) {
            sanitize_incoming_unhashed(&mut rep, primary_ctx);
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx);
            }
            dst.revocation_signatures.push(rep);
        }
    }

    // Collapse duplicate incoming UID packets before verification so each
    // distinct UID is classified and counted at most once per merge.
    let mut grouped_users: Vec<SignedUser> = Vec::new();
    let mut user_positions: HashMap<Vec<u8>, usize> = HashMap::new();
    for uid_update in src.users {
        if let Some(&idx) = user_positions.get(uid_update.id.id()) {
            grouped_users[idx].signatures.extend(uid_update.signatures);
        } else {
            let idx = grouped_users.len();
            user_positions.insert(uid_update.id.id().to_vec(), idx);
            grouped_users.push(uid_update);
        }
    }

    // User IDs: merge classified signatures into existing UIDs, and admit new
    // UIDs only when they carry at least one verified self-certification.
    for uid_update in grouped_users {
        if let Some(existing) = dst
            .users
            .iter_mut()
            .find(|u| u.id.id() == uid_update.id.id())
        {
            merge_into_existing_component(
                &mut existing.signatures,
                uid_update.signatures,
                primary,
                Tag::UserId,
                &existing.id,
            );
        } else {
            let grouped_sigs = group_by_signed_content(uid_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserId,
                &uid_update.id,
                grouped_sigs,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!(
                    "dropping incoming UID '{}' with no verified self-certification",
                    String::from_utf8_lossy(uid_update.id.id())
                );
                continue;
            }
            if dst.users.len() >= MAX_UIDS_PER_KEY {
                log::warn!(
                    "dropping incoming UID '{}': reached max UIDs ({})",
                    String::from_utf8_lossy(uid_update.id.id()),
                    MAX_UIDS_PER_KEY
                );
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary);
            dst.users.push(SignedUser::new(uid_update.id, sigs));
        }
    }

    // Collapse duplicate incoming User Attribute packets before verification.
    let mut grouped_attrs: Vec<SignedUserAttribute> = Vec::new();
    for attr_update in src.user_attributes {
        if let Some(existing) = grouped_attrs
            .iter_mut()
            .find(|a| a.attr == attr_update.attr)
        {
            existing.signatures.extend(attr_update.signatures);
        } else {
            grouped_attrs.push(attr_update);
        }
    }

    // User Attributes: same rules as User IDs.
    for attr_update in grouped_attrs {
        if let Some(existing) = dst
            .user_attributes
            .iter_mut()
            .find(|a| a.attr == attr_update.attr)
        {
            merge_into_existing_component(
                &mut existing.signatures,
                attr_update.signatures,
                primary,
                Tag::UserAttribute,
                &existing.attr,
            );
        } else {
            let grouped_sigs = group_by_signed_content(attr_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserAttribute,
                &attr_update.attr,
                grouped_sigs,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!("dropping incoming User Attribute with no verified self-certification");
                continue;
            }
            if dst.user_attributes.len() >= MAX_USER_ATTRIBUTES_PER_KEY {
                log::warn!(
                    "dropping incoming User Attribute: reached max User Attributes ({})",
                    MAX_USER_ATTRIBUTES_PER_KEY
                );
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary);
            dst.user_attributes
                .push(SignedUserAttribute::new(attr_update.attr, sigs));
        }
    }
}

fn has_subkey_binding(sigs: &[Signature]) -> bool {
    sigs.iter()
        .any(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
}

/// Remove any unhashed `EmbeddedSignature` subpackets that fail primary-key
/// binding verification so they cannot shadow a valid back-signature.
fn strip_invalid_unhashed_embedded_sigs(
    sig: &mut Signature,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
) {
    let invalid_indices: Vec<usize> = sig
        .config()
        .map(|c| {
            c.unhashed_subpackets
                .iter()
                .enumerate()
                .filter_map(|(idx, sp)| match &sp.data {
                    SubpacketData::EmbeddedSignature(backsig)
                        if backsig
                            .verify_primary_key_binding(subkey_pub, primary)
                            .is_err() =>
                    {
                        Some(idx)
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for idx in invalid_indices.into_iter().rev() {
        let _ = sig.unhashed_subpacket_remove(idx);
    }
}

/// Group incoming subkey signatures by identical signed content, sanitize and
/// combine safe unhashed subpackets across duplicates, and filter against
/// `primary`.
///
/// Grouping before checking `subkey_binding_has_valid_backsig` ensures that:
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
fn filter_verified_subkey_signatures(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    signatures: Vec<Signature>,
) -> Vec<Signature> {
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut verified = Vec::new();
    for (mut rep, extras) in group_by_signed_content(signatures) {
        match rep.typ() {
            Some(SignatureType::SubkeyBinding) => {
                if !binding_hash_allowed(&rep, subkey_pub) {
                    log::warn!(
                        "dropping subkey {} binding with disallowed hash {:?}",
                        fingerprint_to_hex(subkey_pub),
                        rep.hash_alg()
                    );
                    continue;
                }
                if rep.verify_subkey_binding(primary, subkey_pub).is_err() {
                    continue;
                }
                sanitize_incoming_unhashed(&mut rep, ctx);
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx);
                }
                if rep.key_flags().sign()
                    && !subkey_binding_has_valid_backsig(primary, subkey_pub, &rep)
                {
                    log::warn!(
                        "dropping signing subkey {} binding without valid back-signature",
                        fingerprint_to_hex(subkey_pub)
                    );
                    continue;
                }
                verified.push(rep);
            }
            Some(SignatureType::SubkeyRevocation)
                if rep.verify_subkey_binding(primary, subkey_pub).is_ok() =>
            {
                sanitize_incoming_unhashed(&mut rep, ctx);
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx);
                }
                verified.push(rep);
            }
            _ => {}
        }
    }
    verified
}

/// Merge `src` public subkeys into `dst`: first collapse duplicate incoming
/// subkey packets by fingerprint (so split revocation + binding packets are
/// evaluated together), verify incoming signatures once per distinct signed
/// payload, merge signatures on matches, and append new subkeys only when they
/// carry a verified `SubkeyBinding` (respecting version parity and caps).
fn merge_public_subkeys(
    dst: &mut Vec<SignedPublicSubKey>,
    src: Vec<SignedPublicSubKey>,
    primary: &PublicKey,
) {
    let mut grouped_src: Vec<SignedPublicSubKey> = Vec::new();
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
        if let Some(existing) = grouped_src.iter_mut().find(|sk| sk.fingerprint() == upd_fp) {
            if !key_material_matches(&existing.key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            existing.signatures.extend(sk_update.signatures);
        } else {
            grouped_src.push(sk_update);
        }
    }

    for sk_update in grouped_src {
        let upd_fp = sk_update.fingerprint();
        let verified_sigs =
            filter_verified_subkey_signatures(primary, &sk_update.key, sk_update.signatures);
        if verified_sigs.is_empty() {
            log::warn!(
                "dropping public subkey {} with no verified binding or revocation",
                hex::encode_upper(upd_fp.as_bytes())
            );
            continue;
        }

        if let Some(existing) = dst.iter_mut().find(|sk| sk.fingerprint() == upd_fp) {
            if !key_material_matches(&existing.key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            merge_subkey_signatures(
                &mut existing.signatures,
                verified_sigs,
                primary,
                &existing.key,
            );
        } else {
            if !has_subkey_binding(&verified_sigs) {
                log::warn!(
                    "dropping new public subkey {} without a verified binding signature",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            if dst.len() >= MAX_SUBKEYS_PER_KEY {
                log::warn!(
                    "dropping new public subkey {}: reached max subkeys ({})",
                    hex::encode_upper(upd_fp.as_bytes()),
                    MAX_SUBKEYS_PER_KEY
                );
                continue;
            }
            let mut bounded_sigs = Vec::new();
            merge_subkey_signatures(&mut bounded_sigs, verified_sigs, primary, &sk_update.key);
            dst.push(SignedPublicSubKey::new(sk_update.key, bounded_sigs));
        }
    }
}

/// Merge subkey signatures into `target`, cleaning any invalid unhashed
/// embedded back-signatures on matching bindings and always admitting
/// verified `SubkeyRevocation` signatures regardless of the binding cap.
fn merge_subkey_signatures(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
) {
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut binding_count = target
        .iter()
        .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding))
        .count();

    for mut upd in updates {
        let is_revocation = upd.typ() == Some(SignatureType::SubkeyRevocation);
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            if existing.typ() == Some(SignatureType::SubkeyBinding) {
                strip_invalid_unhashed_embedded_sigs(existing, primary, subkey_pub);
            }
            merge_unhashed(existing, &upd, ctx);
        } else if is_revocation {
            sanitize_incoming_unhashed(&mut upd, ctx);
            target.push(upd);
        } else if binding_count < MAX_SELF_SIGNATURES_PER_COMPONENT {
            sanitize_incoming_unhashed(&mut upd, ctx);
            target.push(upd);
            binding_count += 1;
        }
    }
}

/// Context controlling which unhashed subpackets are safe to absorb during a
/// duplicate-signature merge.
#[derive(Clone, Copy)]
enum UnhashedMergeContext<'a> {
    /// Verified self-signature issued by `primary`.
    PrimarySelf(&'a PublicKey),
    /// Verified subkey binding or subkey revocation.
    Subkey {
        primary: &'a PublicKey,
        subkey: &'a PublicSubkey,
    },
    /// Third-party certification (issuer is not the primary key).
    ThirdParty,
}

/// Compare everything used for verification, ignoring packet framing and
/// unhashed subpackets. The signature value alone can also appear on a
/// damaged copy whose signed metadata no longer verifies.
fn same_signed_content(a: &Signature, b: &Signature) -> bool {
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
/// duplicates without an entry cap (used for revocations and canonicalization).
fn merge_signatures_with_context(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
) {
    for mut upd in updates {
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            merge_unhashed(existing, &upd, ctx);
        } else {
            sanitize_incoming_unhashed(&mut upd, ctx);
            target.push(upd);
        }
    }
}

/// Keep distinct signatures up to `max_entries` (still merging safe unhashed
/// metadata into already-present signatures).
fn merge_signatures_bounded(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
    current_count: &mut usize,
    max_entries: usize,
) {
    for mut upd in updates {
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            merge_unhashed(existing, &upd, ctx);
        } else if *current_count < max_entries {
            sanitize_incoming_unhashed(&mut upd, ctx);
            target.push(upd);
            *current_count += 1;
        }
    }
}

/// Sanitize a first-seen incoming signature's unhashed subpackets in place
/// using the same allowlist, issuer rules, back-signature verification,
/// count cap, and per-subpacket size limit as `merge_unhashed`.
///
/// Two-pass priority selection reserves slots for essential subpackets
/// (verified `EmbeddedSignature` on `SubkeyBinding`, plus valid `IssuerFingerprint`
/// / `IssuerKeyId` when absent from hashed subpackets) before admitting optional
/// allowlisted metadata (`PolicyURI`, `PreferredKeyServer`, `Notation`,
/// `SignersUserID`). Verified `EmbeddedSignature` subpackets are exempt from the
/// 16-KiB optional-metadata byte cap so large post-quantum back-signatures
/// (e.g. SLH-DSA) are preserved.
fn sanitize_incoming_unhashed(sig: &mut Signature, ctx: UnhashedMergeContext<'_>) {
    let remove_indices: Vec<usize> = {
        let Some(config) = sig.config() else {
            return;
        };
        let n = config.unhashed_subpackets.len();
        if n == 0 {
            return;
        }

        let mut keep = vec![false; n];
        let mut kept_count = 0usize;

        let mut has_issuer_fp = config
            .hashed_subpackets()
            .any(|sp| matches!(sp.data, SubpacketData::IssuerFingerprint(_)));
        let mut has_issuer_kid = config
            .hashed_subpackets()
            .any(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)));
        let is_binding = sig.typ() == Some(SignatureType::SubkeyBinding);

        let mut kept_subpackets: Vec<&pgp::packet::Subpacket> = Vec::new();

        // Pass 1: essential subpackets (verified back-signatures + valid issuers).
        for (idx, sub) in config.unhashed_subpackets.iter().enumerate() {
            if kept_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if kept_subpackets.contains(&sub) {
                continue;
            }
            let is_essential = match &sub.data {
                SubpacketData::EmbeddedSignature(backsig) => match ctx {
                    UnhashedMergeContext::Subkey { primary, subkey } if is_binding => {
                        backsig.verify_primary_key_binding(subkey, primary).is_ok()
                    }
                    _ => false,
                },
                SubpacketData::IssuerFingerprint(fp)
                    if !has_issuer_fp && sub.write_len() <= MAX_UNHASHED_SUBPACKET_BYTES =>
                {
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *fp == primary.fingerprint()
                        }
                        UnhashedMergeContext::ThirdParty => true,
                    };
                    if ok {
                        has_issuer_fp = true;
                    }
                    ok
                }
                SubpacketData::IssuerKeyId(kid)
                    if !has_issuer_kid && sub.write_len() <= MAX_UNHASHED_SUBPACKET_BYTES =>
                {
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *kid == primary.legacy_key_id()
                        }
                        UnhashedMergeContext::ThirdParty => true,
                    };
                    if ok {
                        has_issuer_kid = true;
                    }
                    ok
                }
                _ => false,
            };
            if is_essential {
                keep[idx] = true;
                kept_subpackets.push(sub);
                kept_count += 1;
            }
        }

        // Pass 2: optional allowlisted metadata up to remaining budget.
        for (idx, sub) in config.unhashed_subpackets.iter().enumerate() {
            if kept_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if keep[idx]
                || sub.write_len() > MAX_UNHASHED_SUBPACKET_BYTES
                || kept_subpackets.contains(&sub)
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
                keep[idx] = true;
                kept_subpackets.push(sub);
                kept_count += 1;
            }
        }

        keep.into_iter()
            .enumerate()
            .filter_map(|(idx, kept)| (!kept).then_some(idx))
            .collect()
    };

    for idx in remove_indices.into_iter().rev() {
        let _ = sig.unhashed_subpacket_remove(idx);
    }
}

/// True when an unhashed subpacket is essential to signature verification or
/// issuer identification (`EmbeddedSignature`, `IssuerFingerprint`,
/// `IssuerKeyId`) and therefore must not be evicted to make room for optional
/// metadata.
fn is_essential_unhashed_subpacket(sp: &pgp::packet::Subpacket) -> bool {
    matches!(
        sp.data,
        SubpacketData::EmbeddedSignature(_)
            | SubpacketData::IssuerFingerprint(_)
            | SubpacketData::IssuerKeyId(_)
    )
}

/// Merge safe, allowlisted unhashed subpackets from `source` into `target`
/// using two-pass priority and append-only insertion (`unhashed_subpacket_push`).
///
/// Security and correctness properties:
/// - Never inserts at attacker-chosen indices (prevents shadowing earlier
///   subpackets and avoids silent `Index > len` insertion failures that exist
///   in positional `unhashed_subpacket_insert`).
/// - Strips any invalid unhashed `EmbeddedSignature` on `SubkeyBinding` and
///   any non-matching unhashed `IssuerFingerprint` / `IssuerKeyId` on verified
///   primary self-signatures/subkey signatures before merging, so a damaged
///   stored copy can be repaired by a valid incoming copy.
/// - **Pass 1 (essential subpackets):** admits verified `EmbeddedSignature`
///   back-signatures on `SubkeyBinding` (exempt from the 16-KiB optional
///   metadata size limit so large PQC back-signatures survive) and valid
///   `IssuerFingerprint` / `IssuerKeyId` when absent from `target`. If
///   `target`'s unhashed area is already at [`MAX_UNHASHED_SUBPACKETS_PER_SIG`],
///   trailing non-essential subpackets on `target` are evicted so optional
///   metadata can never block a required back-signature or valid issuer.
/// - **Pass 2 (optional metadata):** admits allowlisted benign metadata
///   (`PolicyURI`, `PreferredKeyServer`, `Notation`, `SignersUserID`, each
///   `<= 16 KiB`) only while total unhashed subpackets remain below
///   [`MAX_UNHASHED_SUBPACKETS_PER_SIG`].
/// - Rejects security-critical subpackets (e.g. `KeyFlags`,
///   `KeyExpirationTime`, `SignatureCreationTime`, `IsPrimary`,
///   `RevocationKey`) from being injected into the unhashed area.
fn merge_unhashed(target: &mut Signature, source: &Signature, ctx: UnhashedMergeContext<'_>) {
    let target_is_binding = target.typ() == Some(SignatureType::SubkeyBinding);

    // Repair damaged unhashed issuer or embedded back-signature subpackets on
    // `target` before computing existing issuer presence or slot budget.
    match ctx {
        UnhashedMergeContext::PrimarySelf(primary) => {
            strip_non_matching_unhashed_issuers(target, primary);
        }
        UnhashedMergeContext::Subkey { primary, subkey } => {
            strip_non_matching_unhashed_issuers(target, primary);
            if target_is_binding {
                strip_invalid_unhashed_embedded_sigs(target, primary, subkey);
            }
        }
        UnhashedMergeContext::ThirdParty => {}
    }

    // Pass 1: collect essential subpackets from `source` (verified
    // back-signatures and valid missing issuer subpackets).
    let mut essential_to_push = Vec::new();
    if let (Some(c1), Some(c2)) = (target.config(), source.config()) {
        let mut has_issuer_fp = c1
            .hashed_subpackets()
            .chain(c1.unhashed_subpackets())
            .any(|sp| matches!(sp.data, SubpacketData::IssuerFingerprint(_)));
        let mut has_issuer_kid = c1
            .hashed_subpackets()
            .chain(c1.unhashed_subpackets())
            .any(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)));

        for sub in &c2.unhashed_subpackets {
            if c1.unhashed_subpackets.contains(sub) || essential_to_push.contains(sub) {
                continue;
            }
            let is_essential = match &sub.data {
                SubpacketData::EmbeddedSignature(backsig) => match ctx {
                    UnhashedMergeContext::Subkey { primary, subkey } if target_is_binding => {
                        backsig.verify_primary_key_binding(subkey, primary).is_ok()
                    }
                    _ => false,
                },
                SubpacketData::IssuerFingerprint(fp)
                    if !has_issuer_fp && sub.write_len() <= MAX_UNHASHED_SUBPACKET_BYTES =>
                {
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *fp == primary.fingerprint()
                        }
                        UnhashedMergeContext::ThirdParty => true,
                    };
                    if ok {
                        has_issuer_fp = true;
                    }
                    ok
                }
                SubpacketData::IssuerKeyId(kid)
                    if !has_issuer_kid && sub.write_len() <= MAX_UNHASHED_SUBPACKET_BYTES =>
                {
                    let ok = match ctx {
                        UnhashedMergeContext::PrimarySelf(primary)
                        | UnhashedMergeContext::Subkey { primary, .. } => {
                            *kid == primary.legacy_key_id()
                        }
                        UnhashedMergeContext::ThirdParty => true,
                    };
                    if ok {
                        has_issuer_kid = true;
                    }
                    ok
                }
                _ => false,
            };

            if is_essential {
                essential_to_push.push(sub.clone());
            }
        }
    }

    for sp in essential_to_push {
        // Evict trailing non-essential unhashed subpackets on `target` if the
        // unhashed area is already full, so essential back-signatures or valid
        // issuers always fit within `MAX_UNHASHED_SUBPACKETS_PER_SIG`.
        while target
            .config()
            .map(|c| c.unhashed_subpackets.len())
            .unwrap_or(0)
            >= MAX_UNHASHED_SUBPACKETS_PER_SIG
        {
            let evict_idx = target.config().and_then(|c| {
                c.unhashed_subpackets
                    .iter()
                    .rposition(|existing_sp| !is_essential_unhashed_subpacket(existing_sp))
            });
            match evict_idx {
                Some(idx) => {
                    let _ = target.unhashed_subpacket_remove(idx);
                }
                None => break,
            }
        }
        if target
            .config()
            .map(|c| c.unhashed_subpackets.len())
            .unwrap_or(0)
            < MAX_UNHASHED_SUBPACKETS_PER_SIG
        {
            let _ = target.unhashed_subpacket_push(sp);
        }
    }

    // Pass 2: append optional allowlisted metadata up to the remaining budget.
    let mut optional_to_push = Vec::new();
    if let (Some(c1), Some(c2)) = (target.config(), source.config()) {
        let mut planned_count = c1.unhashed_subpackets.len();

        for sub in &c2.unhashed_subpackets {
            if planned_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if c1.unhashed_subpackets.contains(sub)
                || optional_to_push.contains(sub)
                || sub.write_len() > MAX_UNHASHED_SUBPACKET_BYTES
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
            }
        }
    }

    for sp in optional_to_push {
        let _ = target.unhashed_subpacket_push(sp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::packet::{Subpacket, SubpacketData};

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
        merge_signatures_with_context(
            &mut merged,
            vec![annotated.clone()],
            UnhashedMergeContext::PrimarySelf(&key.primary_key),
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
}
