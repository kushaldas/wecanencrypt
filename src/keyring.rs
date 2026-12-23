//! OpenPGP keyring file operations.
//!
//! These helpers read and write concatenated OpenPGP certificate streams such
//! as `pubring.gpg` style files. Each parsed key is returned with both its
//! [`KeyInfo`] summary and its serialized key bytes, which lets applications
//! inspect the keyring and then import or store selected entries unchanged.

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
/// Sequoia's `Cert::merge_public_and_secret` and rpgpie's `Tsk::merge`,
/// hardened per ADR 0008 and ADR 0009:
///
/// - Rejects primary key version mismatches, fingerprint mismatches, and
///   differing primary public key parameters.
/// - Cryptographically verifies all incoming direct-key signatures, primary
///   and component revocations, new User IDs / User Attributes, and new
///   public or secret subkeys (including RFC 9980 hash rules and signing
///   subkey back-signatures) before admission — in all four dispatch branches.
/// - Refuses to promote a public key to secret when an incoming TSK carries
///   no usable secret material (e.g., stub-only or empty-encrypted packets).
/// - Upgrades GNU dummy secret stubs when real secret material arrives for
///   the same key.
/// - Sanitizes and allowlists merged unhashed subpackets via append-only
///   insertion so forged unhashed subpackets cannot shadow valid
///   back-signatures or spoof issuers.
/// - Enforces per-certificate and per-component bounds while always admitting
///   cryptographically verified revocations.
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

/// Merge a public update in place. Callers must first verify that both
/// primary keys match.
pub(crate) fn merge_public_key(orig: &mut SignedPublicKey, update: SignedPublicKey) {
    canonicalize_public_key(orig);
    let primary = orig.primary_key.clone();
    merge_details(&mut orig.details, update.details, &primary);
    merge_public_subkeys(&mut orig.public_subkeys, update.public_subkeys, &primary);
}

/// Merge an update into an existing secret key in place, preserving and
/// upgrading usable secret key material while verifying all incoming packets.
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

    // Signatures from src's public subkey view may describe a subkey for
    // which we already hold the secret packet in `secret_subkeys`. Filter all
    // incoming signatures cryptographically, route into `secret_subkeys` or
    // `public_subkeys` if already known, or admit as a new public subkey only
    // if it carries a verified binding and respects version parity and caps.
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
        let verified_sigs =
            filter_verified_subkey_signatures(&primary_pub, &sk_update.key, sk_update.signatures);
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
            if !key_material_matches(existing_sec.key.public_key(), &sk_update.key) {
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
            if !key_material_matches(&existing_pub.key, &sk_update.key) {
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
                &sk_update.key,
            );
            orig.public_subkeys
                .push(SignedPublicSubKey::new(sk_update.key, bounded_sigs));
        }
    }

    // If the source also carried secret subkey material, verify its
    // signatures individually rather than all-or-nothing, upgrade GNU dummy
    // stubs when real secret material arrives, and admit new secret subkeys
    // only when they carry at least one verified SubkeyBinding.
    if let Some(src_sec) = src_sec_subkeys {
        for mut sk_update in src_sec {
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
            let verified_sigs =
                filter_verified_subkey_signatures(&primary_pub, &subkey_pub, sk_update.signatures);

            if let Some(existing) = orig
                .secret_subkeys
                .iter_mut()
                .find(|sk| sk.key.fingerprint() == upd_fp)
            {
                if !key_material_matches(existing.key.public_key(), &subkey_pub) {
                    log::warn!(
                        "dropping secret subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(sk_update.key.secret_params())
                {
                    existing.key = sk_update.key;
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
                    if !key_material_matches(&existing_pub.key, &subkey_pub) {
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
                            &subkey_pub,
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

                // Preserve accumulated public-side signatures (including
                // revocations and prior bindings) alongside the verified
                // incoming signatures.
                let mut combined_sigs = Vec::new();
                merge_subkey_signatures(
                    &mut combined_sigs,
                    verified_sigs,
                    &primary_pub,
                    &subkey_pub,
                );
                if !prior_sigs.is_empty() {
                    merge_subkey_signatures(
                        &mut combined_sigs,
                        prior_sigs,
                        &primary_pub,
                        &subkey_pub,
                    );
                }
                sk_update.signatures = combined_sigs;
                orig.public_subkeys.retain(|sk| sk.fingerprint() != upd_fp);
                orig.secret_subkeys.push(sk_update);
            }
        }
    }
}

/// Collapse duplicate UIDs, user attributes, and public subkeys within `key`.
fn canonicalize_public_key(key: &mut SignedPublicKey) {
    let primary = key.primary_key.clone();
    canonicalize_details(&mut key.details);
    canonicalize_public_subkeys(&mut key.public_subkeys, &primary);
}

/// Collapse duplicate UIDs, user attributes, public subkeys, and secret
/// subkeys within `key`, and fold any public subkey entry whose fingerprint
/// is already in `secret_subkeys` into the secret subkey entry.
fn canonicalize_secret_key(key: &mut SignedSecretKey) {
    let primary = key.primary_key.public_key().clone();
    canonicalize_details(&mut key.details);

    // Collapse duplicate secret subkeys by fingerprint, preferring usable
    // secret material over GNU dummy stubs.
    let mut dedup_sec = Vec::with_capacity(key.secret_subkeys.len());
    for sk in std::mem::take(&mut key.secret_subkeys) {
        let fp = sk.key.fingerprint();
        if let Some(existing) = dedup_sec
            .iter_mut()
            .find(|e: &&mut pgp::composed::SignedSecretSubKey| e.key.fingerprint() == fp)
        {
            if key_material_matches(existing.key.public_key(), sk.key.public_key()) {
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(sk.key.secret_params())
                {
                    existing.key = sk.key;
                }
                merge_subkey_signatures(
                    &mut existing.signatures,
                    sk.signatures,
                    &primary,
                    existing.key.public_key(),
                );
            }
        } else {
            dedup_sec.push(sk);
        }
    }
    key.secret_subkeys = dedup_sec;

    // Collapse duplicate public subkeys, folding any entry that already
    // exists in `secret_subkeys` into that secret subkey.
    let mut dedup_pub: Vec<SignedPublicSubKey> = Vec::with_capacity(key.public_subkeys.len());
    for sk in std::mem::take(&mut key.public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(existing_sec) = key
            .secret_subkeys
            .iter_mut()
            .find(|e| e.key.fingerprint() == fp)
        {
            if key_material_matches(existing_sec.key.public_key(), &sk.key) {
                merge_subkey_signatures(
                    &mut existing_sec.signatures,
                    sk.signatures,
                    &primary,
                    existing_sec.key.public_key(),
                );
            }
        } else if let Some(existing_pub) = dedup_pub.iter_mut().find(|e| e.fingerprint() == fp) {
            if key_material_matches(&existing_pub.key, &sk.key) {
                merge_subkey_signatures(
                    &mut existing_pub.signatures,
                    sk.signatures,
                    &primary,
                    &existing_pub.key,
                );
            }
        } else {
            dedup_pub.push(sk);
        }
    }
    key.public_subkeys = dedup_pub;
}

fn canonicalize_details(details: &mut SignedKeyDetails) {
    let mut dedup_users: Vec<SignedUser> = Vec::with_capacity(details.users.len());
    for user in std::mem::take(&mut details.users) {
        if let Some(existing) = dedup_users.iter_mut().find(|u| u.id.id() == user.id.id()) {
            merge_signatures_with_context(
                &mut existing.signatures,
                user.signatures,
                UnhashedMergeContext::ThirdParty,
            );
        } else {
            dedup_users.push(user);
        }
    }
    details.users = dedup_users;

    let mut dedup_attrs: Vec<SignedUserAttribute> =
        Vec::with_capacity(details.user_attributes.len());
    for attr in std::mem::take(&mut details.user_attributes) {
        if let Some(existing) = dedup_attrs.iter_mut().find(|a| a.attr == attr.attr) {
            merge_signatures_with_context(
                &mut existing.signatures,
                attr.signatures,
                UnhashedMergeContext::ThirdParty,
            );
        } else {
            dedup_attrs.push(attr);
        }
    }
    details.user_attributes = dedup_attrs;
}

fn canonicalize_public_subkeys(public_subkeys: &mut Vec<SignedPublicSubKey>, primary: &PublicKey) {
    let mut dedup: Vec<SignedPublicSubKey> = Vec::with_capacity(public_subkeys.len());
    for sk in std::mem::take(public_subkeys) {
        let fp = sk.fingerprint();
        if let Some(existing) = dedup.iter_mut().find(|e| e.fingerprint() == fp) {
            if key_material_matches(&existing.key, &sk.key) {
                merge_subkey_signatures(
                    &mut existing.signatures,
                    sk.signatures,
                    primary,
                    &existing.key,
                );
            }
        } else {
            dedup.push(sk);
        }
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

struct ClassifiedCertSigs {
    verified_self_certs: Vec<Signature>,
    verified_revocations: Vec<Signature>,
    third_party_certs: Vec<Signature>,
}

fn classify_component_signatures<C>(
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    signatures: Vec<Signature>,
) -> ClassifiedCertSigs
where
    C: Serialize + std::fmt::Debug,
{
    let mut verified_self_certs = Vec::new();
    let mut verified_revocations = Vec::new();
    let mut third_party_certs = Vec::new();

    for sig in signatures {
        if sig.typ() == Some(SignatureType::CertRevocation) {
            if sig.verify_certification(primary, tag, component).is_ok() {
                verified_revocations.push(sig);
            }
        } else if is_certification_type(&sig) {
            if sig.verify_certification(primary, tag, component).is_ok() {
                verified_self_certs.push(sig);
            } else if has_any_issuer(&sig) && !claims_primary_issuer(&sig, primary) {
                third_party_certs.push(sig);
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
            if sig.verify_certification(primary, tag, component).is_ok() {
                self_count += 1;
            } else {
                third_party_count += 1;
            }
        }
    }
    (self_count, third_party_count)
}

fn merge_classified_component_sigs<C>(
    target: &mut Vec<Signature>,
    classified: ClassifiedCertSigs,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) where
    C: Serialize + std::fmt::Debug,
{
    let (mut self_count, mut third_party_count) =
        count_existing_component_sigs(target, primary, tag, component);

    // Always admit verified self-revocations (uncapped) so third-party
    // certification floods can never suppress a revocation.
    merge_signatures_with_context(
        target,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
    );

    // Admit verified self-certifications up to the self-signature cap.
    merge_signatures_bounded(
        target,
        classified.verified_self_certs,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut self_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
    );

    // Admit third-party certifications up to their independent cap.
    merge_signatures_bounded(
        target,
        classified.third_party_certs,
        UnhashedMergeContext::ThirdParty,
        &mut third_party_count,
        MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
    );
}

/// Merge the signature-bearing fields of `src` into `dst`:
/// direct-key sigs, revocation sigs, UID + sigs, user-attr + sigs.
/// All incoming self-signatures, revocations, and new UIDs / User Attributes
/// are cryptographically verified against `primary` before admission.
fn merge_details(dst: &mut SignedKeyDetails, src: SignedKeyDetails, primary: &PublicKey) {
    // Direct-key signatures (0x1F): admit only verified self-signatures.
    let verified_direct: Vec<Signature> = src
        .direct_signatures
        .into_iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key) && sig.verify_key(primary).is_ok())
        .collect();
    let mut direct_count = dst.direct_signatures.len();
    merge_signatures_bounded(
        &mut dst.direct_signatures,
        verified_direct,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut direct_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
    );

    // Primary-key revocations (0x20): admit only verified self-revocations,
    // uncapped so valid revocations are never dropped.
    let verified_revocations: Vec<Signature> = src
        .revocation_signatures
        .into_iter()
        .filter(|sig| {
            sig.typ() == Some(SignatureType::KeyRevocation) && sig.verify_key(primary).is_ok()
        })
        .collect();
    merge_signatures_with_context(
        &mut dst.revocation_signatures,
        verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
    );

    // User IDs: merge classified signatures into existing UIDs, and admit new
    // UIDs only when they carry at least one verified self-certification.
    for uid_update in src.users {
        let classified = classify_component_signatures(
            primary,
            Tag::UserId,
            &uid_update.id,
            uid_update.signatures,
        );
        if let Some(existing) = dst
            .users
            .iter_mut()
            .find(|u| u.id.id() == uid_update.id.id())
        {
            merge_classified_component_sigs(
                &mut existing.signatures,
                classified,
                primary,
                Tag::UserId,
                &existing.id,
            );
        } else {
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
            let mut sigs = Vec::new();
            merge_classified_component_sigs(
                &mut sigs,
                classified,
                primary,
                Tag::UserId,
                &uid_update.id,
            );
            dst.users.push(SignedUser::new(uid_update.id, sigs));
        }
    }

    // User Attributes: same rules as User IDs.
    for attr_update in src.user_attributes {
        let classified = classify_component_signatures(
            primary,
            Tag::UserAttribute,
            &attr_update.attr,
            attr_update.signatures,
        );
        if let Some(existing) = dst
            .user_attributes
            .iter_mut()
            .find(|a| a.attr == attr_update.attr)
        {
            merge_classified_component_sigs(
                &mut existing.signatures,
                classified,
                primary,
                Tag::UserAttribute,
                &existing.attr,
            );
        } else {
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
            let mut sigs = Vec::new();
            merge_classified_component_sigs(
                &mut sigs,
                classified,
                primary,
                Tag::UserAttribute,
                &attr_update.attr,
            );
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

/// Sanitize and filter incoming subkey signatures against `primary`.
///
/// Keeps only:
/// - `SubkeyBinding` (0x18) signatures that pass `binding_hash_allowed`,
///   cryptographically verify against `primary`, and (if the signing flag is
///   set) carry a verified primary-key binding back-signature (0x19).
/// - `SubkeyRevocation` (0x28) signatures that cryptographically verify
///   against `primary`.
fn filter_verified_subkey_signatures(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    signatures: Vec<Signature>,
) -> Vec<Signature> {
    let mut verified = Vec::new();
    for mut sig in signatures {
        match sig.typ() {
            Some(SignatureType::SubkeyBinding) => {
                if !binding_hash_allowed(&sig, subkey_pub) {
                    log::warn!(
                        "dropping subkey {} binding with disallowed hash {:?}",
                        fingerprint_to_hex(subkey_pub),
                        sig.hash_alg()
                    );
                    continue;
                }
                if sig.verify_subkey_binding(primary, subkey_pub).is_err() {
                    continue;
                }
                strip_invalid_unhashed_embedded_sigs(&mut sig, primary, subkey_pub);
                if sig.key_flags().sign()
                    && !subkey_binding_has_valid_backsig(primary, subkey_pub, &sig)
                {
                    log::warn!(
                        "dropping signing subkey {} binding without valid back-signature",
                        fingerprint_to_hex(subkey_pub)
                    );
                    continue;
                }
                verified.push(sig);
            }
            Some(SignatureType::SubkeyRevocation)
                if sig.verify_subkey_binding(primary, subkey_pub).is_ok() =>
            {
                verified.push(sig);
            }
            _ => {}
        }
    }
    verified
}

/// Merge `src` public subkeys into `dst`: match by fingerprint, verify
/// incoming signatures, merge signatures on matches, and append new subkeys
/// only when they carry a verified `SubkeyBinding` (and respect version
/// parity and caps).
fn merge_public_subkeys(
    dst: &mut Vec<SignedPublicSubKey>,
    src: Vec<SignedPublicSubKey>,
    primary: &PublicKey,
) {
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

    for upd in updates {
        let is_revocation = upd.typ() == Some(SignatureType::SubkeyRevocation);
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            if existing.typ() == Some(SignatureType::SubkeyBinding) {
                strip_invalid_unhashed_embedded_sigs(existing, primary, subkey_pub);
            }
            merge_unhashed(existing, &upd, ctx);
        } else if is_revocation {
            target.push(upd);
        } else if binding_count < MAX_SELF_SIGNATURES_PER_COMPONENT {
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
    for upd in updates {
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            merge_unhashed(existing, &upd, ctx);
        } else {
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
    for upd in updates {
        if let Some(existing) = target.iter_mut().find(|s| same_signed_content(s, &upd)) {
            merge_unhashed(existing, &upd, ctx);
        } else if *current_count < max_entries {
            target.push(upd);
            *current_count += 1;
        }
    }
}

/// Merge safe, allowlisted unhashed subpackets from `source` into `target`
/// using append-only insertion (`unhashed_subpacket_push`).
///
/// Security properties:
/// - Never inserts at attacker-chosen indices (prevents shadowing earlier
///   subpackets and avoids silent `Index > len` insertion failures).
/// - Admits `EmbeddedSignature` only on `SubkeyBinding` signatures after
///   cryptographically verifying `verify_primary_key_binding`, and strips any
///   invalid unhashed `EmbeddedSignature` already on `target`.
/// - Prevents spoofing additional `IssuerFingerprint` / `IssuerKeyId`
///   subpackets onto signatures that already declare an issuer, and requires
///   self-signature issuer subpackets to match `primary`.
/// - Rejects security-critical subpackets (e.g. `KeyFlags`, `KeyExpirationTime`,
///   `SignatureCreationTime`, `IsPrimary`, `RevocationKey`) from being injected
///   into the unhashed area.
/// - Enforces per-signature count and per-subpacket byte caps.
fn merge_unhashed(target: &mut Signature, source: &Signature, ctx: UnhashedMergeContext<'_>) {
    let mut to_push = Vec::new();
    let mut strip_bad_embedded = false;

    if let (Some(c1), Some(c2)) = (target.config(), source.config()) {
        let mut has_issuer_fp = c1
            .hashed_subpackets()
            .chain(c1.unhashed_subpackets())
            .any(|sp| matches!(sp.data, SubpacketData::IssuerFingerprint(_)));
        let mut has_issuer_kid = c1
            .hashed_subpackets()
            .chain(c1.unhashed_subpackets())
            .any(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)));

        let mut planned_count = c1.unhashed_subpackets.len();
        let target_is_binding = target.typ() == Some(SignatureType::SubkeyBinding);

        for sub in &c2.unhashed_subpackets {
            if planned_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
                break;
            }
            if c1.unhashed_subpackets.contains(sub) || to_push.contains(sub) {
                continue;
            }
            if sub.write_len() > MAX_UNHASHED_SUBPACKET_BYTES {
                continue;
            }

            let allowed = match &sub.data {
                SubpacketData::EmbeddedSignature(backsig) => match ctx {
                    UnhashedMergeContext::Subkey { primary, subkey } if target_is_binding => {
                        let ok = backsig.verify_primary_key_binding(subkey, primary).is_ok();
                        if ok {
                            strip_bad_embedded = true;
                        }
                        ok
                    }
                    _ => false,
                },
                SubpacketData::IssuerFingerprint(fp) => {
                    if has_issuer_fp {
                        false
                    } else {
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
                }
                SubpacketData::IssuerKeyId(kid) => {
                    if has_issuer_kid {
                        false
                    } else {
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
                }
                SubpacketData::PolicyURI(_)
                | SubpacketData::PreferredKeyServer(_)
                | SubpacketData::Notation(_)
                | SubpacketData::SignersUserID(_) => true,
                _ => false,
            };

            if allowed {
                to_push.push(sub.clone());
                planned_count += 1;
            }
        }
    }

    if strip_bad_embedded {
        if let UnhashedMergeContext::Subkey { primary, subkey } = ctx {
            strip_invalid_unhashed_embedded_sigs(target, primary, subkey);
        }
    }

    for sp in to_push {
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
}
