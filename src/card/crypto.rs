//! Cryptographic operations backed by an OpenPGP smart card.
//!
//! These helpers keep private-key operations on the card and use the supplied
//! OpenPGP public certificate bytes to locate the matching card slot, validate
//! key flags, and build the OpenPGP packet output. They work with either the
//! PC/SC transport or an external backend provider.

// Keep public examples attached to the exported operation when extracting helpers.
#![deny(missing_docs)]

use std::io::Cursor;

use super::CardHash as Hash;
use openpgp_card::ocard::crypto::Cryptogram;
use openpgp_card::Card;
use secrecy::SecretString;

use super::get_card_backend;
use super::types::CardError;
use crate::error::{Error, Result};
use crate::internal::{
    accept_matching_session_key, authoritative_direct_signature, can_primary_certify,
    can_primary_sign, check_message_input_metadata, decompress_message_bounded,
    decrypt_message_bounded, equivalent_binding_for_renewal, is_certification_signature,
    is_subkey_revoked, keyid_to_hex, message_payload_limit, most_recent_verified_binding_sig,
    most_recent_verified_binding_sig_with_backsig_budgeted, normalize_decryption_error,
    normalize_subkey_fingerprint_selectors, parse_public_key, read_message_bounded,
    renewal_binding_timestamp_after, select_verified_renewal_backsig, subkey_binding_can_encrypt,
    subkey_binding_can_sign, subkey_matches_fingerprint_selector, uid_renewal_template,
    validate_primary_key_signing_usage, verified_uid_states_at,
    verified_usable_subkey_binding_budgeted, verify_self_certification, RenewalBacksigBudget,
    SigningKeyUsage, MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS,
};
use pgp::composed::{
    CleartextSignedMessage, DetachedSignature, Esk, Message, MessageBuilder, PlainSessionKey,
    RawSessionKey, SignedPublicKey,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    Signature, SignatureConfig, SignatureType, SignatureVersionSpecific, Subpacket, SubpacketData,
};
use pgp::types::{
    EskType, Fingerprint, KeyDetails, KeyVersion, Mpi, Password, PkeskBytes, PkeskVersion,
    PublicParams, SignatureBytes, Timestamp,
};
use rand::rng;
use zeroize::Zeroizing;

/// Sign bytes using the signing key on the smart card.
///
/// Creates a detached signature using the key stored in the signature slot
/// of the connected smart card.
///
/// # Arguments
///
/// * `data` - The data to sign
/// * `public_key` - The public key corresponding to the key on the card
/// * `pin` - The user PIN for the card
///
/// # Returns
///
/// The ASCII-armored detached signature.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::sign_bytes_detached_on_card;
///
/// let public_key = std::fs::read("pubkey.asc").unwrap();
/// let signature = sign_bytes_detached_on_card(
///     b"Important document",
///     &public_key,
///     b"123456",
///     None,
/// ).unwrap();
/// ```
pub fn sign_bytes_detached_on_card(
    data: &[u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> Result<String> {
    let public_key = parse_public_key(public_key)?;

    // Get signing key info from the public key
    let key_info = get_signing_key_info(&public_key, SigningKeyUsage::DataSignature, ident)?;

    // Create the signature using the card
    let signature = create_card_signature(data, &key_info, pin, ident)?;

    // Wrap in DetachedSignature and armor
    let detached = DetachedSignature::new(signature);
    detached
        .to_armored_string(None.into())
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Convert a PIN byte slice to SecretString, zeroizing the intermediate allocation.
fn pin_to_secret(pin: &[u8]) -> Result<SecretString> {
    let pin_str = std::str::from_utf8(pin).map_err(|_| {
        Error::Card(CardError::InvalidData(
            "PIN must be valid UTF-8".to_string(),
        ))
    })?;
    let mut pin_owned = pin_str.to_string();
    let secret = pin_owned.clone().into();
    zeroize::Zeroize::zeroize(&mut pin_owned);
    Ok(secret)
}

/// Signing key info extracted from a public key
struct SigningKeyInfo {
    algorithm: pgp::crypto::public_key::PublicKeyAlgorithm,
    public_params: PublicParams,
    fingerprint: Fingerprint,
    key_id: pgp::types::KeyId,
    hash_alg: HashAlgorithm,
}

fn card_primary_authorized_for_usage(public_key: &SignedPublicKey, usage: SigningKeyUsage) -> bool {
    can_primary_sign(public_key)
        || (usage == SigningKeyUsage::KeyMaintenance && can_primary_certify(public_key))
}

/// Get signing key info by matching the card's signing slot fingerprint against the public key.
///
/// This queries the card to get the actual fingerprint of the key in the signing slot,
/// then finds the matching key in the public key.
fn get_signing_key_info(
    public_key: &SignedPublicKey,
    usage: SigningKeyUsage,
    ident: Option<&str>,
) -> Result<SigningKeyInfo> {
    validate_primary_key_signing_usage(public_key, usage)?;

    // First, query the card to get the fingerprint of the key in the signing slot
    let card_fp = get_card_signing_fingerprint(ident)?;

    // Try to match against the primary key
    let primary = &public_key.primary_key;
    let primary_fp = hex::encode(primary.fingerprint().as_bytes());
    let primary_can_sign = card_primary_authorized_for_usage(public_key, usage);
    if primary_fp == card_fp && can_sign(primary.public_params()) && primary_can_sign {
        let params = primary.public_params();
        let hash_alg = select_hash_for_params(params);
        return Ok(SigningKeyInfo {
            algorithm: primary.algorithm(),
            public_params: params.clone(),
            fingerprint: primary.fingerprint(),
            key_id: primary.legacy_key_id(),
            hash_alg,
        });
    }

    // Try to match against subkeys
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    for subkey in &public_key.public_subkeys {
        let key = &subkey.key;
        let subkey_fp = hex::encode(key.fingerprint().as_bytes());
        if subkey_fp != card_fp || !can_sign(key.public_params()) {
            continue;
        }

        let allow_expired = matches!(usage, SigningKeyUsage::KeyMaintenance);
        let Some(binding) = verified_usable_subkey_binding_budgeted(
            &public_key.primary_key,
            subkey,
            allow_expired,
            &mut policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_sign(binding) {
            continue;
        }

        let params = key.public_params();
        let hash_alg = select_hash_for_params(params);
        return Ok(SigningKeyInfo {
            algorithm: key.algorithm(),
            public_params: params.clone(),
            fingerprint: key.fingerprint(),
            key_id: key.legacy_key_id(),
            hash_alg,
        });
    }

    Err(Error::Crypto(format!(
        "No key in key matches card signing slot fingerprint: {}",
        card_fp
    )))
}

/// Get the fingerprint of the key currently in the card's signing slot.
fn get_card_signing_fingerprint(ident: Option<&str>) -> Result<String> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend).map_err(|e| Error::Card(CardError::from(e)))?;

    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::from(e)))?;

    let fps = tx
        .fingerprints()
        .map_err(|e| Error::Card(CardError::from(e)))?;

    fps.signature()
        .map(|fp| hex::encode(fp.as_bytes()))
        .ok_or_else(|| {
            Error::Card(CardError::InvalidData(
                "No signing key fingerprint on card".to_string(),
            ))
        })
}

/// Check if the public params indicate a signing-capable key
fn can_sign(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_)
            | PublicParams::DSA(_)
            | PublicParams::ECDSA(_)
            | PublicParams::EdDSALegacy(_)
            | PublicParams::Ed25519(_)
            | PublicParams::Ed448(_)
    )
}

/// Select appropriate hash algorithm based on key parameters.
fn select_hash_for_params(params: &PublicParams) -> HashAlgorithm {
    match params {
        PublicParams::ECDSA(ecdsa) => {
            use pgp::types::EcdsaPublicParams;
            match ecdsa {
                EcdsaPublicParams::P256 { .. } => HashAlgorithm::Sha256,
                EcdsaPublicParams::P384 { .. } => HashAlgorithm::Sha384,
                EcdsaPublicParams::P521 { .. } => HashAlgorithm::Sha512,
                _ => HashAlgorithm::Sha256,
            }
        }
        PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => HashAlgorithm::Sha256,
        PublicParams::Ed448(_) => HashAlgorithm::Sha512,
        PublicParams::RSA(_) => HashAlgorithm::Sha256,
        _ => HashAlgorithm::Sha256,
    }
}

/// Create a signature using the smart card.
fn create_card_signature(
    data: &[u8],
    key_info: &SigningKeyInfo,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Signature> {
    let config = card_data_signature_config(key_info, pin, ident)?;

    // Diagnostic: dump sha256 of the data buffer + hash bytes the card will sign.
    // Captures the stdin-vs-hasher divergence reported on tumpa-cli BAD-sig
    // incidents. Enable with `RUST_LOG=wecanencrypt=debug`.
    log_card_sign_diag("create_card_signature", data, &config, key_info);

    // Compute the hash for the signature
    let hash_data = compute_signature_hash(data, &config, key_info.hash_alg)?;
    let signed_hash_value = [hash_data[0], hash_data[1]];

    log::debug!(
        target: "wecanencrypt::card::sign",
        "hash_data ({} bytes) = {}; signed_hash_value left16 = {:02x}{:02x}",
        hash_data.len(),
        hex::encode(&hash_data),
        hash_data[0],
        hash_data[1],
    );

    // Sign on the card
    let raw_signature = sign_on_card(
        &hash_data,
        key_info.hash_alg,
        &key_info.public_params,
        pin,
        ident,
    )?;

    // Create the SignatureBytes from raw card output
    let signature_bytes = create_signature_bytes(&raw_signature, &key_info.public_params)?;

    // Build the signature
    Signature::from_config(config, signed_hash_value, signature_bytes)
        .map_err(|e| Error::Crypto(e.to_string()))
}

fn card_data_signature_config(
    key_info: &SigningKeyInfo,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<SignatureConfig> {
    let version = key_info
        .fingerprint
        .version()
        .filter(|version| matches!(version, KeyVersion::V4 | KeyVersion::V6))
        .ok_or_else(|| Error::Crypto("Unsupported card signing key version".into()))?;
    let signer = CardSigningKey {
        public_params: key_info.public_params.clone(),
        fingerprint: key_info.fingerprint.clone(),
        key_id: key_info.key_id,
        algorithm: key_info.algorithm,
        version,
        created_at: Timestamp::now(),
        hash_alg: key_info.hash_alg,
        pin,
        ident,
    };
    let mut config = SignatureConfig::from_key(&mut rng(), &signer, SignatureType::Binary)
        .map_err(|e| Error::Crypto(e.to_string()))?;

    // Add subpackets
    let now = Timestamp::now();
    config.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::SignatureCreationTime(now))
            .map_err(|e| Error::Crypto(e.to_string()))?,
    );

    // Add issuer fingerprint
    config.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            key_info.fingerprint.clone(),
        ))
        .map_err(|e| Error::Crypto(e.to_string()))?,
    );

    if version == KeyVersion::V4 {
        config.unhashed_subpackets.push(
            Subpacket::regular(SubpacketData::IssuerKeyId(key_info.key_id))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    Ok(config)
}

/// Log the inputs the card-sign path is about to hash.
///
/// Cheap, non-secret diagnostic. Output appears at `debug` level under the
/// `wecanencrypt::card::sign` target - enable with
/// `RUST_LOG=wecanencrypt::card::sign=debug` (or just `wecanencrypt=debug`).
fn log_card_sign_diag(
    site: &str,
    data: &[u8],
    config: &SignatureConfig,
    key_info: &SigningKeyInfo,
) {
    if !log::log_enabled!(target: "wecanencrypt::card::sign", log::Level::Debug) {
        return;
    }
    use sha2::{Digest, Sha256};
    let data_sha256 = Sha256::digest(data);
    let head = &data[..data.len().min(48)];
    let tail = if data.len() > 48 {
        &data[data.len().saturating_sub(48)..]
    } else {
        &[][..]
    };
    log::debug!(
        target: "wecanencrypt::card::sign",
        "{site}: fp={fp} hash_alg={ha:?} data_len={dl} data_sha256={ds} \
         data_head_hex={head} data_tail_hex={tail} \
         hashed_subpackets={hsubs} unhashed_subpackets={usubs}",
        fp = hex::encode(key_info.fingerprint.as_bytes()),
        ha = key_info.hash_alg,
        dl = data.len(),
        ds = hex::encode(data_sha256),
        head = hex::encode(head),
        tail = hex::encode(tail),
        hsubs = config.hashed_subpackets.len(),
        usubs = config.unhashed_subpackets.len(),
    );
}

/// Compute the hash for the signature packet.
fn compute_signature_hash(
    data: &[u8],
    config: &SignatureConfig,
    hash_alg: HashAlgorithm,
) -> Result<Vec<u8>> {
    // Create hasher
    let mut hasher = hash_alg
        .new_hasher()
        .map_err(|e| Error::Crypto(e.to_string()))?;

    // V6 data signatures hash their salt before the signed data.
    if let SignatureVersionSpecific::V6 { salt } = &config.version_specific {
        hasher.update(salt.as_ref());
    }

    // Hash the data
    config
        .hash_data_to_sign(&mut hasher, Cursor::new(data))
        .map_err(|e| Error::Crypto(e.to_string()))?;

    // Hash the signature packet metadata
    let sig_len = config
        .hash_signature_data(&mut hasher)
        .map_err(|e| Error::Crypto(e.to_string()))?;

    // Add trailer
    let trailer = config
        .trailer(sig_len)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    hasher.update(&trailer);

    Ok(hasher.finalize_reset().to_vec())
}

/// Sign a hash on the smart card using openpgp-card.
fn sign_on_card(
    hash: &[u8],
    hash_alg: HashAlgorithm,
    public_params: &PublicParams,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend).map_err(|e| Error::Card(CardError::from(e)))?;

    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Verify PIN for signing
    let secret_pin = pin_to_secret(pin)?;
    tx.verify_user_signing_pin(secret_pin)
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Get low-level transaction for signing
    let low_tx = tx.card();

    // Convert hash to openpgp-card Hash type based on algorithm and key type
    let card_hash =
        match public_params {
            PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => {
                // EdDSA uses the raw hash data
                Hash::EdDSA(hash)
            }
            PublicParams::ECDSA(_) => {
                // ECDSA uses the raw hash data
                Hash::ECDSA(hash)
            }
            _ => {
                // RSA uses algorithm-specific hash type
                match hash_alg {
                    HashAlgorithm::Sha256 => Hash::SHA256(hash.try_into().map_err(|_| {
                        Error::Crypto("Invalid hash length for SHA256".to_string())
                    })?),
                    HashAlgorithm::Sha384 => Hash::SHA384(hash.try_into().map_err(|_| {
                        Error::Crypto("Invalid hash length for SHA384".to_string())
                    })?),
                    HashAlgorithm::Sha512 => Hash::SHA512(hash.try_into().map_err(|_| {
                        Error::Crypto("Invalid hash length for SHA512".to_string())
                    })?),
                    _ => {
                        return Err(Error::Crypto(format!(
                            "Unsupported hash algorithm: {:?}",
                            hash_alg
                        )))
                    }
                }
            }
        };

    // Perform the signature operation
    let signature = low_tx
        .signature_for_hash(card_hash.algorithm(), card_hash.digest())
        .map_err(|e| Error::Card(CardError::from(e)))?;

    Ok(signature)
}

/// Create SignatureBytes from raw card output.
fn create_signature_bytes(raw_sig: &[u8], public_params: &PublicParams) -> Result<SignatureBytes> {
    use pgp::bytes::Bytes;

    match public_params {
        PublicParams::RSA(_) => {
            // RSA signature is a single MPI
            let mpi = Mpi::from_slice(raw_sig);
            Ok(SignatureBytes::Mpis(vec![mpi]))
        }
        PublicParams::EdDSALegacy(_) => {
            // EdDSA Legacy: r and s are each 32 bytes (for Ed25519)
            if raw_sig.len() != 64 {
                return Err(Error::Crypto(format!(
                    "Invalid EdDSA signature length: {} (expected 64)",
                    raw_sig.len()
                )));
            }
            let r = Mpi::from_slice(&raw_sig[..32]);
            let s = Mpi::from_slice(&raw_sig[32..]);
            Ok(SignatureBytes::Mpis(vec![r, s]))
        }
        PublicParams::Ed25519(_) => {
            // Ed25519 native format (RFC 9580)
            Ok(SignatureBytes::Native(Bytes::copy_from_slice(raw_sig)))
        }
        PublicParams::ECDSA(_) => {
            // ECDSA: r and s MPIs
            let half = raw_sig.len() / 2;
            let r = Mpi::from_slice(&raw_sig[..half]);
            let s = Mpi::from_slice(&raw_sig[half..]);
            Ok(SignatureBytes::Mpis(vec![r, s]))
        }
        _ => Err(Error::Crypto(format!(
            "Unsupported algorithm: {:?}",
            public_params
        ))),
    }
}

/// Accept both armored and binary input with the same public parse error.
fn parse_encrypted_card_message(data: &[u8]) -> Result<Message<'_>> {
    match Message::from_armor(Cursor::new(data)) {
        Ok((msg, _headers)) => Ok(msg),
        Err(_) => Message::from_bytes(data).map_err(|_| Error::Crypto("Decryption failed".into())),
    }
}

fn decrypt_card_message_to_decompressed<'a>(
    data: &'a [u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> Result<(Message<'a>, Vec<u8>)> {
    let public_key = parse_public_key(public_key)?;
    crate::internal::validate_direct_signature_for_decryption(
        &public_key.primary_key,
        &public_key.details,
    )?;

    // Parse the encrypted message (try armored first, then binary)
    check_message_input_metadata(data).map_err(normalize_decryption_error)?;
    let message = parse_encrypted_card_message(data)?;

    // Extract the encrypted message with its ESK packets
    let esk_packets = match &message {
        Message::Encrypted { esk, .. } => esk,
        _ => return Err(Error::Crypto("Decryption failed".into())),
    };

    // Find a matching PKESK for our encryption subkey
    let card_fp = get_card_decryption_fingerprint(ident)?;
    let enc_key_info = get_encryption_key_info(&public_key, &card_fp)?;

    let session_key = card_message_session_key(esk_packets, &enc_key_info, pin, ident)?;

    // Decrypt the message with the session key
    let decrypted = decrypt_message_bounded(message, &session_key, false, data.len())
        .map_err(normalize_decryption_error)?;

    // Handle compression (bounded depth) and read plaintext with a strict cap
    // to prevent decompression bombs (OOM DoS).
    let (mut decompressed, was_compressed) =
        decompress_message_bounded(decrypted).map_err(normalize_decryption_error)?;
    let max_bytes = message_payload_limit(was_compressed, data.len());
    let plaintext =
        read_message_bounded(&mut decompressed, max_bytes).map_err(normalize_decryption_error)?;

    Ok((decompressed, plaintext))
}

/// Decrypts an armored or binary message with the card's decryption key.
///
/// Supply the matching public certificate in `public_key` and the user PIN
/// in `pin`. On PC/SC, `ident` selects a particular card or defaults to the
/// first available card. Use [`decrypt_and_verify_on_card`] to check an inner
/// signature as well.
///
/// # Errors
///
/// Returns an error if the certificate is invalid, the card has no matching
/// key, or the message cannot be decrypted within the configured limits.
/// PIN and reader failures are reported through [`Error::Card`].
///
/// # Examples
///
/// ```no_run
/// use wecanencrypt::card::decrypt_bytes_on_card;
///
/// let public_key = std::fs::read("pubkey.asc").unwrap();
/// let encrypted = std::fs::read("secret.gpg").unwrap();
/// let plaintext = decrypt_bytes_on_card(
///     &encrypted,
///     &public_key,
///     b"123456",
///     None,
/// ).unwrap();
/// ```
pub fn decrypt_bytes_on_card(
    data: &[u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    let (_decompressed, plaintext) =
        decrypt_card_message_to_decompressed(data, public_key, pin, ident)?;
    Ok(plaintext)
}

/// Encryption key info extracted from a public key
#[derive(Debug)]
struct EncryptionKeyInfo {
    public_params: PublicParams,
    fingerprint: Fingerprint,
    key_id: pgp::types::KeyId,
}

impl KeyDetails for EncryptionKeyInfo {
    fn version(&self) -> pgp::types::KeyVersion {
        self.fingerprint
            .version()
            .unwrap_or(pgp::types::KeyVersion::V4)
    }

    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.key_id
    }

    fn fingerprint(&self) -> Fingerprint {
        self.fingerprint.clone()
    }

    fn algorithm(&self) -> pgp::crypto::public_key::PublicKeyAlgorithm {
        match &self.public_params {
            PublicParams::RSA(_) => pgp::crypto::public_key::PublicKeyAlgorithm::RSA,
            PublicParams::ECDH(_) => pgp::crypto::public_key::PublicKeyAlgorithm::ECDH,
            PublicParams::X25519(_) => pgp::crypto::public_key::PublicKeyAlgorithm::X25519,
            PublicParams::X448(_) => pgp::crypto::public_key::PublicKeyAlgorithm::X448,
            _ => pgp::crypto::public_key::PublicKeyAlgorithm::RSA,
        }
    }

    fn created_at(&self) -> Timestamp {
        Timestamp::now()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        None
    }

    fn public_params(&self) -> &PublicParams {
        &self.public_params
    }
}

/// Get encryption key info for the key actually loaded in the card's decryption slot.
fn get_encryption_key_info(
    public_key: &SignedPublicKey,
    card_fp: &str,
) -> Result<EncryptionKeyInfo> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    for subkey in &public_key.public_subkeys {
        let key = &subkey.key;
        if !hex::encode(key.fingerprint().as_bytes()).eq_ignore_ascii_case(card_fp)
            || !can_encrypt_algorithm(key.public_params())
        {
            continue;
        }
        // Historical ciphertext remains decryptable after subkey expiry or
        // revocation, matching software decryption. The binding itself must
        // still verify, including a back-signature for dual-use subkeys.
        let Some(binding) = most_recent_verified_binding_sig_with_backsig_budgeted(
            &public_key.primary_key,
            subkey,
            &mut policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_encrypt(binding) {
            continue;
        }

        return Ok(EncryptionKeyInfo {
            public_params: key.public_params().clone(),
            fingerprint: key.fingerprint(),
            key_id: key.legacy_key_id(),
        });
    }

    // The card may contain an encryption-capable primary key.
    let primary = &public_key.primary_key;
    if hex::encode(primary.fingerprint().as_bytes()).eq_ignore_ascii_case(card_fp)
        && can_encrypt_algorithm(primary.public_params())
    {
        return Ok(EncryptionKeyInfo {
            public_params: primary.public_params().clone(),
            fingerprint: primary.fingerprint(),
            key_id: primary.legacy_key_id(),
        });
    }

    Err(Error::Crypto(
        "No usable encryption key matches card decryption slot".to_string(),
    ))
}

/// Compare every successful card decryption of a matching PKESK before
/// accepting the session key, as rPGP does for software key rings.
fn card_message_session_key(
    esk_packets: &[Esk],
    key_info: &EncryptionKeyInfo,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<PlainSessionKey> {
    let mut selected = None;
    for esk in esk_packets {
        let Esk::PublicKeyEncryptedSessionKey(pkesk) = esk else {
            continue;
        };
        if !pkesk.match_identity(key_info) {
            continue;
        }
        let values = pkesk
            .values()
            .map_err(|_| Error::Crypto("Decryption failed".into()))?;
        let esk_type = match pkesk.version() {
            PkeskVersion::V3 => EskType::V3_4,
            PkeskVersion::V6 => EskType::V6,
            _ => continue,
        };
        let candidate = match decrypt_session_key_on_card(values, key_info, pin, esk_type, ident) {
            Ok(candidate) => candidate,
            Err(Error::Crypto(_)) => continue,
            Err(error) => return Err(error),
        };
        accept_matching_session_key(&mut selected, candidate)?;
    }
    selected.ok_or_else(|| Error::Crypto("Decryption failed".into()))
}

fn get_card_decryption_fingerprint(ident: Option<&str>) -> Result<String> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend).map_err(|e| Error::Card(CardError::from(e)))?;
    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::from(e)))?;
    let fps = tx
        .fingerprints()
        .map_err(|e| Error::Card(CardError::from(e)))?;
    fps.decryption()
        .map(|fp| hex::encode(fp.as_bytes()))
        .ok_or_else(|| {
            Error::Card(CardError::InvalidData(
                "No decryption key fingerprint on card".to_string(),
            ))
        })
}

/// Check if the algorithm supports encryption
fn can_encrypt_algorithm(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_)
            | PublicParams::ECDH(_)
            | PublicParams::X25519(_)
            | PublicParams::X448(_)
    )
}

/// Collapse ciphertext-dependent card decipher errors (such as 6A80 invalid
/// RSA PKCS#1 v1.5 padding) to a uniform `"Decryption failed"` error while
/// preserving PIN, connection, and timeout errors.
fn map_decipher_error(err: openpgp_card::Error) -> Error {
    match CardError::from(err) {
        card_err @ (CardError::PinBlocked
        | CardError::PinIncorrect { .. }
        | CardError::NotConnected
        | CardError::Timeout) => Error::Card(card_err),
        // A transport failure must stop the recipient loop. Keep arbitrary
        // backend diagnostics out of the public decryption error.
        CardError::CommunicationError(_) => Error::Card(CardError::CommunicationError(
            "Card communication failed during decryption".into(),
        )),
        _ => Error::Crypto("Decryption failed".into()),
    }
}

/// Left-pad an RSA MPI ciphertext to the exact modulus byte width expected by
/// OpenPGP smart cards (RFC 8017 §7.2.2).
fn pad_rsa_ciphertext(ciphertext: &[u8], modulus_len: usize) -> Result<Vec<u8>> {
    if modulus_len == 0 || ciphertext.len() > modulus_len {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    if ciphertext.len() == modulus_len {
        return Ok(ciphertext.to_vec());
    }
    let mut padded = vec![0u8; modulus_len];
    let offset = modulus_len - ciphertext.len();
    padded[offset..].copy_from_slice(ciphertext);
    Ok(padded)
}

/// Constant-time verification of the 2-octet OpenPGP simple session-key
/// checksum (sum of octets mod 65536).
fn verify_session_key_checksum_ct(actual: [u8; 2], key_bytes: &[u8]) -> bool {
    let expected = pgp::crypto::checksum::calculate_simple(key_bytes).to_be_bytes();
    ((actual[0] ^ expected[0]) | (actual[1] ^ expected[1])) == 0
}

/// Parse and checksum-verify a decrypted session key for RSA or legacy ECDH.
///
/// Format for V3/V4: `sym_algo (1 byte) || session_key || checksum (2 bytes)`.
/// Format for V6: `session_key || checksum (2 bytes)` (RFC 9580 §5.1.3).
fn parse_checksummed_session_key(decrypted: &[u8], esk_type: EskType) -> Result<PlainSessionKey> {
    match esk_type {
        EskType::V3_4 => {
            let Some((&sym_byte, rest)) = decrypted.split_first() else {
                return Err(Error::Crypto("Decryption failed".into()));
            };
            let sym_alg = SymmetricKeyAlgorithm::from(sym_byte);
            let key_size = sym_alg.key_size();
            if sym_alg == SymmetricKeyAlgorithm::Plaintext
                || key_size == 0
                || decrypted.len() != key_size + 3
            {
                return Err(Error::Crypto("Decryption failed".into()));
            }
            let Some((key_bytes, checksum)) = rest.split_last_chunk::<2>() else {
                return Err(Error::Crypto("Decryption failed".into()));
            };
            if !verify_session_key_checksum_ct(*checksum, key_bytes) {
                return Err(Error::Crypto("Decryption failed".into()));
            }
            Ok(PlainSessionKey::V3_4 {
                sym_alg,
                key: RawSessionKey::from(key_bytes),
            })
        }
        EskType::V6 => {
            if decrypted.len() <= 2 {
                return Err(Error::Crypto("Decryption failed".into()));
            }
            let Some((key_bytes, checksum)) = decrypted.split_last_chunk::<2>() else {
                return Err(Error::Crypto("Decryption failed".into()));
            };
            if !verify_session_key_checksum_ct(*checksum, key_bytes) {
                return Err(Error::Crypto("Decryption failed".into()));
            }
            Ok(PlainSessionKey::V6 {
                key: RawSessionKey::from(key_bytes),
            })
        }
    }
}

/// Decrypt session key using the card.
fn decrypt_session_key_on_card(
    values: &PkeskBytes,
    key_info: &EncryptionKeyInfo,
    pin: &[u8],
    esk_type: EskType,
    ident: Option<&str>,
) -> Result<PlainSessionKey> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend).map_err(|e| Error::Card(CardError::from(e)))?;

    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Verify PIN for decryption
    let secret_pin = pin_to_secret(pin)?;
    tx.verify_user_pin(secret_pin)
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Get low-level transaction for decryption
    let low_tx = tx.card();

    // Prepare data for card based on algorithm and decrypt
    match (values, &key_info.public_params) {
        (PkeskBytes::Rsa { mpi }, PublicParams::RSA(rsa_pub)) => {
            use rsa::traits::PublicKeyParts;

            let padded = pad_rsa_ciphertext(mpi.as_ref(), rsa_pub.key.size())?;
            let cryptogram = Cryptogram::RSA(&padded);
            let decrypted =
                Zeroizing::new(low_tx.decipher(cryptogram).map_err(map_decipher_error)?);
            parse_checksummed_session_key(&decrypted, esk_type)
        }
        (
            PkeskBytes::Ecdh {
                public_point,
                encrypted_session_key,
            },
            PublicParams::ECDH(ecdh_params),
        ) => {
            // ECDH decryption - card returns the shared secret
            let point_bytes: &[u8] = public_point.as_ref();

            // For CV25519, the point may have a 0x40 prefix that needs to be stripped
            // The card expects raw 32-byte public key for X25519/CV25519
            let card_point = if is_cv25519_key(ecdh_params) {
                strip_cv25519_prefix(point_bytes)?
            } else {
                point_bytes
            };

            let cryptogram = Cryptogram::ECDH(card_point);
            let shared_secret =
                Zeroizing::new(low_tx.decipher(cryptogram).map_err(map_decipher_error)?);

            // Unwrap the session key using the shared secret
            let decrypted = ecdh_unwrap_session_key(
                &shared_secret,
                encrypted_session_key.as_ref(),
                ecdh_params,
                &key_info.fingerprint,
            )?;
            parse_checksummed_session_key(&decrypted, esk_type)
        }
        (
            PkeskBytes::X25519 {
                ephemeral,
                session_key,
                sym_alg,
            },
            PublicParams::X25519(x25519_params),
        ) => {
            // X25519 native format (RFC 9580 §5.1.6): no 2-byte checksum
            let cryptogram = Cryptogram::ECDH(ephemeral.as_ref());
            let shared_secret =
                Zeroizing::new(low_tx.decipher(cryptogram).map_err(map_decipher_error)?);

            x25519_unwrap_session_key(
                *ephemeral,
                x25519_params.key.to_bytes(),
                &shared_secret,
                session_key.as_ref(),
                *sym_alg,
                esk_type,
            )
        }
        _ => Err(Error::Crypto("Decryption failed".into())),
    }
}

/// Check if ECDH params indicate a CV25519 key (legacy Curve25519)
fn is_cv25519_key(params: &pgp::types::EcdhPublicParams) -> bool {
    matches!(
        params.curve_params,
        pgp::types::EcdhPublicParamsCurve::Curve25519Legacy { .. }
    )
}

/// Strip the 0x40 prefix from CV25519 public points
fn strip_cv25519_prefix(point: &[u8]) -> Result<&[u8]> {
    if point.len() == 33 && point[0] == 0x40 {
        Ok(&point[1..])
    } else if point.len() == 32 {
        Ok(point)
    } else {
        Err(Error::Crypto("Decryption failed".into()))
    }
}

/// ECDH unwrap the session key using the shared secret from the card.
/// Implements RFC 6637/9580 KDF for OpenPGP ECDH.
fn ecdh_unwrap_session_key(
    shared_secret: &[u8],
    encrypted_session_key: &[u8],
    ecdh_params: &pgp::types::EcdhPublicParams,
    fingerprint: &Fingerprint,
) -> Result<Zeroizing<Vec<u8>>> {
    use pgp::crypto::ecdh::derive_session_key;
    if let pgp::types::EcdhPublicParamsCurve::Unsupported { .. } = &ecdh_params.curve_params {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    // Reject all-zero (non-contributory) Curve25519 shared secrets.
    if is_cv25519_key(ecdh_params)
        && (shared_secret.len() != 32 || shared_secret.iter().all(|&b| b == 0))
    {
        return Err(Error::Crypto("Decryption failed".into()));
    }

    // Use rpgp's derive_session_key which handles KDF, AES key unwrap, and
    // PKCS#5 unpadding while keeping the buffer Zeroizing.
    derive_session_key(
        shared_secret,
        encrypted_session_key,
        encrypted_session_key.len(),
        ecdh_params.curve_params.curve(),
        ecdh_params.hash,
        ecdh_params.alg_sym,
        fingerprint.as_bytes(),
    )
    .map_err(|_| Error::Crypto("Decryption failed".into()))
}

/// X25519 native format session key unwrap (RFC 9580 §5.1.6 / §11.5).
///
/// Delegates HKDF-SHA256 (`ephemeral || recipient_public || shared_secret`,
/// info `"OpenPGP X25519"`, 16-byte AES-128 KEK) and RFC 3394 AES-128-KW
/// unwrap directly to `pgp::crypto::x25519::derive_session_key`.
fn x25519_unwrap_session_key(
    ephemeral: [u8; 32],
    recipient_public: [u8; 32],
    shared_secret: &[u8],
    encrypted_session_key: &[u8],
    sym_alg: Option<SymmetricKeyAlgorithm>,
    esk_type: EskType,
) -> Result<PlainSessionKey> {
    let shared_secret_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
        shared_secret
            .try_into()
            .map_err(|_| Error::Crypto("Decryption failed".into()))?,
    );
    // Reject all-zero (non-contributory) X25519 shared secrets.
    if shared_secret_arr.iter().all(|&b| b == 0) {
        return Err(Error::Crypto("Decryption failed".into()));
    }

    let key = pgp::crypto::x25519::derive_session_key(
        ephemeral,
        recipient_public,
        *shared_secret_arr,
        encrypted_session_key,
    )
    .map_err(|_| Error::Crypto("Decryption failed".into()))?;

    match (esk_type, sym_alg) {
        (EskType::V3_4, Some(sym_alg))
            if sym_alg != SymmetricKeyAlgorithm::Plaintext
                && sym_alg.key_size() > 0
                && key.len() == sym_alg.key_size() =>
        {
            Ok(PlainSessionKey::V3_4 {
                sym_alg,
                key: key.into(),
            })
        }
        (EskType::V6, None) if !key.is_empty() => Ok(PlainSessionKey::V6 { key: key.into() }),
        _ => Err(Error::Crypto("Decryption failed".into())),
    }
}

/// A signing key wrapper that delegates signing to the smart card.
///
/// This allows using the card's primary key for certification operations
/// through the standard SigningKey trait.
struct CardSigningKey<'a> {
    /// Public key parameters
    public_params: PublicParams,
    /// Key fingerprint
    fingerprint: Fingerprint,
    /// Key ID
    key_id: pgp::types::KeyId,
    /// Key algorithm
    algorithm: pgp::crypto::public_key::PublicKeyAlgorithm,
    /// Key version
    version: pgp::types::KeyVersion,
    /// Creation timestamp
    created_at: Timestamp,
    /// Hash algorithm to use
    hash_alg: HashAlgorithm,
    /// PIN for card operations
    pin: &'a [u8],
    /// Optional card ident for multi-card setups
    ident: Option<&'a str>,
}

impl std::fmt::Debug for CardSigningKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardSigningKey")
            .field("fingerprint", &hex::encode(self.fingerprint.as_bytes()))
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl pgp::types::KeyDetails for CardSigningKey<'_> {
    fn version(&self) -> pgp::types::KeyVersion {
        self.version
    }

    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.key_id
    }

    fn fingerprint(&self) -> Fingerprint {
        self.fingerprint.clone()
    }

    fn algorithm(&self) -> pgp::crypto::public_key::PublicKeyAlgorithm {
        self.algorithm
    }

    fn created_at(&self) -> Timestamp {
        self.created_at
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        None
    }

    fn public_params(&self) -> &PublicParams {
        &self.public_params
    }
}

impl pgp::types::SigningKey for CardSigningKey<'_> {
    fn sign(
        &self,
        _key_pw: &pgp::types::Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> pgp::errors::Result<pgp::types::SignatureBytes> {
        // Sign on the card instead of using software key
        let raw_signature = sign_on_card(data, hash, &self.public_params, self.pin, self.ident)
            .map_err(|e| -> String { e.to_string() })?;

        create_signature_bytes(&raw_signature, &self.public_params)
            .map_err(|e| -> pgp::errors::Error { e.to_string().into() })
    }

    fn hash_alg(&self) -> HashAlgorithm {
        self.hash_alg
    }
}

/// Get primary key info for card signing operations.
///
/// This retrieves the primary key from the key and verifies it matches
/// the card's signing slot fingerprint.
fn get_primary_key_for_card_signing<'a>(
    public_key: &'a SignedPublicKey,
    pin: &'a [u8],
    ident: Option<&'a str>,
) -> Result<CardSigningKey<'a>> {
    validate_primary_key_signing_usage(public_key, SigningKeyUsage::KeyMaintenance)?;

    // Get the fingerprint of the key in the card's signature slot
    let card_fp = get_card_signing_fingerprint(ident)?;

    let primary = &public_key.primary_key;
    let primary_fp = hex::encode(primary.fingerprint().as_bytes());

    // Verify the primary key matches what's on the card
    if primary_fp != card_fp {
        return Err(Error::Crypto(format!(
            "Primary key fingerprint {} does not match card signing slot {}",
            primary_fp, card_fp
        )));
    }

    let params = primary.public_params();
    let hash_alg = select_hash_for_params(params);

    Ok(CardSigningKey {
        public_params: params.clone(),
        fingerprint: primary.fingerprint(),
        key_id: primary.legacy_key_id(),
        algorithm: primary.algorithm(),
        version: primary.version(),
        created_at: primary.created_at(),
        hash_alg,
        pin,
        ident,
    })
}

/// Rebuild hashed and unhashed subpackets for a smartcard primary-key expiry
/// renewal signature (0x1F direct-key or 0x10..=0x13 UID self-certification).
///
/// Mirrors software `rebuild_expiry_subpackets`: preserves key flags,
/// preferences, and primary-UID markers, drops any prior
/// `SignatureExpirationTime`, ensures `IssuerFingerprint`, and never clones
/// attacker-modifiable unhashed subpackets verbatim (emitting only `IssuerKeyId`
/// for `<= V4`).
fn build_card_primary_renewal_subpackets(
    existing_config: &SignatureConfig,
    primary: &pgp::packet::PublicKey,
    now: Timestamp,
    expiry_duration: pgp::types::ExpirationDuration,
) -> Result<(Vec<Subpacket>, Vec<Subpacket>)> {
    let mut new_hashed_subpackets: Vec<Subpacket> = Vec::new();
    let mut has_creation_time = false;
    let mut has_expiry_time = false;
    let mut has_issuer_fingerprint = false;

    for subpacket in existing_config.hashed_subpackets() {
        match &subpacket.data {
            SubpacketData::SignatureCreationTime(_) => {
                new_hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::SignatureCreationTime(now))
                        .map_err(|e| Error::Crypto(e.to_string()))?,
                );
                has_creation_time = true;
            }
            SubpacketData::KeyExpirationTime(_) => {
                new_hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::KeyExpirationTime(expiry_duration))
                        .map_err(|e| Error::Crypto(e.to_string()))?,
                );
                has_expiry_time = true;
            }
            SubpacketData::SignatureExpirationTime(_) => {
                // Drop any prior signature-expiration limit so the renewed
                // self-signature stays live for the new key expiry.
            }
            SubpacketData::IssuerFingerprint(_) => {
                new_hashed_subpackets.push(subpacket.clone());
                has_issuer_fingerprint = true;
            }
            _ => {
                new_hashed_subpackets.push(subpacket.clone());
            }
        }
    }

    if !has_creation_time {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::SignatureCreationTime(now))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    if !has_issuer_fingerprint {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    if !has_expiry_time {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(expiry_duration))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    let mut new_unhashed_subpackets: Vec<Subpacket> = Vec::new();
    if primary.version() <= KeyVersion::V4 {
        new_unhashed_subpackets.push(
            Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id()))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    Ok((new_hashed_subpackets, new_unhashed_subpackets))
}

/// Rebuild hashed and unhashed subpackets for a smartcard subkey-binding
/// expiry renewal signature (0x18), matching software `renew_subkey_binding`:
/// - Replaces `SignatureCreationTime` and `KeyExpirationTime` and drops prior
///   `SignatureExpirationTime` and raw `EmbeddedSignature` entries.
/// - Scans ALL `EmbeddedSignature` subpackets across both hashed and unhashed
///   areas via [`select_verified_renewal_backsig`] under the shared finite
///   `backsig_budget`, failing closed on exhaustion or invalid back-signatures.
/// - Bounds the verified back-signature's own unauthenticated unhashed area
///   before embedding it into the renewed signature's hashed area.
/// - Emits only the V4 `IssuerKeyId` hint in unhashed subpackets (never
///   cloning attacker-modifiable unhashed metadata verbatim).
fn build_card_subkey_renewal_subpackets(
    primary: &pgp::packet::PublicKey,
    subkey: &pgp::packet::PublicSubkey,
    existing_binding: &Signature,
    now: Timestamp,
    expiry_duration: pgp::types::ExpirationDuration,
    backsig_budget: &mut RenewalBacksigBudget,
) -> Result<(Vec<Subpacket>, Vec<Subpacket>)> {
    use pgp::ser::Serialize as _;

    let existing_config = existing_binding.config().ok_or_else(|| {
        Error::Crypto("Cannot read existing binding signature config".to_string())
    })?;

    let mut new_hashed_subpackets: Vec<Subpacket> = Vec::new();
    let mut has_creation_time = false;
    let mut has_expiry_time = false;
    let mut has_issuer_fingerprint = false;

    for subpacket in existing_config.hashed_subpackets() {
        match &subpacket.data {
            SubpacketData::SignatureCreationTime(_) => {
                new_hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::SignatureCreationTime(now))
                        .map_err(|e| Error::Crypto(e.to_string()))?,
                );
                has_creation_time = true;
            }
            SubpacketData::KeyExpirationTime(_) => {
                new_hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::KeyExpirationTime(expiry_duration))
                        .map_err(|e| Error::Crypto(e.to_string()))?,
                );
                has_expiry_time = true;
            }
            SubpacketData::SignatureExpirationTime(_) | SubpacketData::EmbeddedSignature(_) => {
                // Prior signature expirations are dropped; embedded back-sigs
                // are verified across both hashed & unhashed areas below so an
                // invalid earlier hashed entry is never carried forward.
            }
            SubpacketData::IssuerFingerprint(_) => {
                new_hashed_subpackets.push(subpacket.clone());
                has_issuer_fingerprint = true;
            }
            _ => {
                new_hashed_subpackets.push(subpacket.clone());
            }
        }
    }

    if !has_creation_time {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::SignatureCreationTime(now))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    if !has_issuer_fingerprint {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    if !has_expiry_time {
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(expiry_duration))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    if let Some(backsig) =
        select_verified_renewal_backsig(primary, subkey, existing_binding, backsig_budget)?
    {
        let hashed_bytes: usize = new_hashed_subpackets.iter().map(|sp| sp.write_len()).sum();
        let max_hashed_bytes = if primary.version() <= KeyVersion::V4 {
            u16::MAX as usize
        } else {
            u32::MAX as usize
        };
        let sanitized = crate::keyring::sanitize_renewal_backsig(
            backsig,
            subkey,
            max_hashed_bytes.saturating_sub(hashed_bytes),
        )
        .ok_or_else(|| Error::Crypto("Cannot sanitize renewal back-signature".into()))?;
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(sanitized)))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    } else if subkey_binding_can_sign(existing_binding) {
        return Err(Error::Crypto(
            "Signing subkey binding is missing a valid primary-key binding back-signature".into(),
        ));
    }

    let mut new_unhashed_subpackets: Vec<Subpacket> = Vec::new();
    if primary.version() <= KeyVersion::V4 {
        new_unhashed_subpackets.push(
            Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id()))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    }

    Ok((new_hashed_subpackets, new_unhashed_subpackets))
}

fn card_primary_renewal_template<'a>(
    public_key: &'a SignedPublicKey,
    now: &mut Timestamp,
) -> Result<Option<&'a Signature>> {
    let mut template =
        authoritative_direct_signature(&public_key.primary_key, &public_key.details, *now);
    if public_key.primary_key.version() != KeyVersion::V6 {
        return Ok(template);
    }
    let Some(existing) = template else {
        return Err(Error::InvalidInput(
            "V6 certificate lacks a verified direct-key self-signature".into(),
        ));
    };
    if existing.created() == Some(*now) {
        let next = std::time::SystemTime::from(*now) + std::time::Duration::from_secs(1);
        if let Ok(delay) = next.duration_since(std::time::SystemTime::now()) {
            std::thread::sleep(delay.min(std::time::Duration::from_secs(1)));
        }
        let previous = *now;
        *now = Timestamp::now();
        if *now <= previous {
            return Err(Error::InvalidInput(
                "Clock did not advance for V6 renewal".into(),
            ));
        }
        template =
            authoritative_direct_signature(&public_key.primary_key, &public_key.details, *now);
    }
    Ok(template)
}

fn direct_signatures_with_renewal(
    renewal: Option<Signature>,
    existing: &[Signature],
) -> Vec<Signature> {
    let mut signatures = Vec::with_capacity(existing.len() + usize::from(renewal.is_some()));
    if let Some(signature) = renewal {
        signatures.push(signature);
    }
    signatures.extend(existing.iter().cloned());
    signatures
}

fn uid_signatures_with_renewal(
    primary: &pgp::packet::PublicKey,
    user: &pgp::types::SignedUser,
    renewal: Signature,
) -> Vec<Signature> {
    let mut signatures = vec![renewal];
    for existing in &user.signatures {
        // rPGP includes CertRevocation in `is_certification`, so use the
        // narrower predicate to retain revocations on reactivated UIDs.
        let is_verified_self_cert = is_certification_signature(existing)
            && verify_self_certification(existing, primary, pgp::types::Tag::UserId, &user.id);
        if !is_verified_self_cert {
            signatures.push(existing.clone());
        }
    }
    signatures
}

/// Update the primary key expiration time using the smart card.
///
/// Updates all signatures that contain key expiration information, signing
/// with the primary key stored on the card's signature slot.
///
/// # Signatures Updated
///
/// This function updates two types of signatures that can contain key expiration:
///
/// 1. **Direct key signatures (signature type 0x1f)** - These are signatures
///    directly on the primary key itself. GPG uses these as the authoritative
///    source for primary key expiration when present.
///
/// 2. **User ID self-certifications (signature type 0x13)** - These are
///    self-signatures on each user ID that also contain key expiration.
///
/// A V6 key requires a verified direct-key signature. Renewal selects the
/// currently live verified direct-key signature when one exists and advances
/// the timestamp if it shares a second with that signature. Hashed key
/// metadata is preserved; unauthenticated unhashed metadata is rebuilt.
///
/// # Arguments
///
/// * `certdata` - The public key data (armored or binary)
/// * `expirytime` - Expiration time as seconds from now
/// * `pin` - The user PIN for the card
///
/// # Returns
///
/// The updated public key with new expiration signatures (armored).
///
/// # Errors
///
/// Returns an error if:
/// - No smart card is connected
/// - The primary key fingerprint doesn't match the card's signature slot
/// - PIN verification fails
/// - The key has no self-certification signatures
/// - A V6 key has no verified direct-key self-signature
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::update_primary_expiry_on_card;
///
/// let public_key = std::fs::read("pubkey.asc").unwrap();
///
/// // Set expiry to 1 year from now (in seconds)
/// let one_year = 365 * 24 * 60 * 60;
/// let updated = update_primary_expiry_on_card(&public_key, one_year, b"123456", None).unwrap();
///
/// std::fs::write("updated_key.pub", &updated).unwrap();
/// ```
pub fn update_primary_expiry_on_card(
    certdata: &[u8],
    expirytime: u64,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    use pgp::types::{ExpirationDuration, KeyDetails, Tag};

    let public_key = parse_public_key(certdata)?;

    // Calculate the expiry duration from key creation
    let key_creation = public_key.primary_key.created_at();
    let mut now_ts = Timestamp::now();
    let template = card_primary_renewal_template(&public_key, &mut now_ts)?;
    let card_signer = get_primary_key_for_card_signing(&public_key, pin, ident)?;

    // Calculate seconds from key creation to (now + expirytime)
    let creation_secs: u64 = key_creation.as_secs() as u64;
    let now_secs: u64 = now_ts.as_secs() as u64;
    let expiry_secs = now_secs
        .saturating_sub(creation_secs)
        .saturating_add(expirytime);
    let expiry_duration = ExpirationDuration::try_from(std::time::Duration::from_secs(expiry_secs))
        .map_err(|e| Error::InvalidInput(e.to_string()))?;

    let password = pgp::types::Password::from(""); // Not used for card signing

    // Add the renewal while preserving every published direct-key signature,
    // including historical and future-dated self-signatures.
    let renewal_direct_signature = if let Some(existing_sig) = template {
        let existing_config = existing_sig.config().ok_or_else(|| {
            Error::Crypto("Cannot read existing direct signature config".to_string())
        })?;
        let (new_hashed, new_unhashed) = build_card_primary_renewal_subpackets(
            existing_config,
            &public_key.primary_key,
            now_ts,
            expiry_duration,
        )?;
        let mut config = SignatureConfig::from_key(&mut rng(), &card_signer, SignatureType::Key)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        config.hashed_subpackets = new_hashed;
        config.unhashed_subpackets = new_unhashed;

        let sig = config
            .sign_key(&card_signer, &password, &public_key.primary_key)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Some(sig)
    } else {
        None
    };
    let new_direct_signatures = direct_signatures_with_renewal(
        renewal_direct_signature,
        &public_key.details.direct_signatures,
    );

    // Renew each certified UID packet from its grouped live certification
    // while preserving third-party certifications and revocations.
    let mut new_users: Vec<pgp::types::SignedUser> = Vec::new();
    let uid_states = verified_uid_states_at(&public_key.primary_key, &public_key.details, now_ts);

    for signed_user in &public_key.details.users {
        let state = uid_states.get(signed_user.id.id());
        let Some(existing_self_sig) =
            uid_renewal_template(&public_key.primary_key, signed_user, state)
        else {
            new_users.push(signed_user.clone());
            continue;
        };

        let existing_config = existing_self_sig
            .config()
            .ok_or_else(|| Error::Crypto("Cannot read existing signature config".to_string()))?;

        let (new_hashed, new_unhashed) = build_card_primary_renewal_subpackets(
            existing_config,
            &public_key.primary_key,
            now_ts,
            expiry_duration,
        )?;

        let mut config = SignatureConfig::from_key(&mut rng(), &card_signer, existing_config.typ())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        config.hashed_subpackets = new_hashed;
        config.unhashed_subpackets = new_unhashed;

        let sig = config
            .sign_certification_third_party(
                &card_signer,
                &password,
                &public_key.primary_key,
                Tag::UserId,
                &signed_user.id,
            )
            .map_err(|e| Error::Crypto(e.to_string()))?;

        let combined_sigs = uid_signatures_with_renewal(&public_key.primary_key, signed_user, sig);
        new_users.push(pgp::types::SignedUser::new(
            signed_user.id.clone(),
            combined_sigs,
        ));
    }

    // Rebuild the public key with new signatures
    let updated_key = SignedPublicKey {
        primary_key: public_key.primary_key.clone(),
        details: pgp::composed::SignedKeyDetails::new(
            public_key.details.revocation_signatures.clone(),
            new_direct_signatures,
            new_users,
            public_key.details.user_attributes.clone(),
        ),
        public_subkeys: public_key.public_subkeys.clone(),
    };

    // Serialize to armored format
    let armored = crate::internal::public_key_to_armored(&updated_key)?;
    Ok(armored.into_bytes())
}

/// Update the expiration time for specific subkeys using the smart card.
///
/// Creates new subkey binding signatures (signature type 0x18) for the
/// specified subkeys with the updated expiration time, signing with the
/// primary key stored on the card's signature slot.
///
/// # Signature Details
///
/// Subkey binding signatures are created by the primary key to bind a subkey
/// to the key and define its properties (capabilities, expiration).
/// This function updates these signatures while preserving all other subpackets:
///
/// - **Key flags** - Preserved to maintain subkey capabilities (encrypt, sign, etc.)
/// - **Preferred algorithms** - Preserved for compatibility
/// - **Embedded signatures** - For signing subkeys, the embedded primary key
///   binding signature is preserved (required for signing-capable subkeys)
/// - **Other subpackets** - All other metadata is preserved unchanged
///
/// Only the signature creation time and key expiration time are updated.
///
/// # Fingerprint Matching
///
/// Selectors are matched case-insensitively (ignoring spaces and an optional
/// `0x` prefix) and must be either a 16-hex-character long key ID, a
/// 40-hex-character V4 fingerprint, or a 64-hex-character V6 fingerprint.
/// Empty, shorter, or non-hex selectors return [`Error::InvalidInput`] before
/// any card I/O. Attempting to renew a revoked subkey returns
/// [`Error::KeyRevoked`].
///
/// # Arguments
///
/// * `certdata` - The public key data (armored or binary)
/// * `fingerprints` - Fingerprints of subkeys to update (hex strings)
/// * `expirytime` - Expiration time as seconds from now
/// * `pin` - The user PIN for the card
///
/// # Returns
///
/// The updated public key with new binding signatures (armored).
///
/// # Errors
///
/// Returns an error if:
/// - No smart card is connected
/// - The primary key fingerprint doesn't match the card's signature slot
/// - PIN verification fails
/// - A specified subkey has no binding signature to update
/// - A specified subkey fingerprint is not found in the key
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::update_subkeys_expiry_on_card;
///
/// let public_key = std::fs::read("pubkey.asc").unwrap();
/// let subkey_fps = vec!["ABCD1234...", "EFGH5678..."];
///
/// // Set expiry to 6 months from now (in seconds)
/// let six_months = 180 * 24 * 60 * 60;
/// let updated = update_subkeys_expiry_on_card(
///     &public_key,
///     &subkey_fps,
///     six_months,
///     b"123456",
///     None,
/// ).unwrap();
/// ```
pub fn update_subkeys_expiry_on_card(
    certdata: &[u8],
    fingerprints: &[&str],
    expirytime: u64,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    use pgp::types::{ExpirationDuration, KeyDetails};

    let public_key = parse_public_key(certdata)?;
    // Validate fingerprint selectors before performing any card I/O.
    let normalized_fps = normalize_subkey_fingerprint_selectors(fingerprints)?;
    for subkey in &public_key.public_subkeys {
        let subkey_fp = hex::encode(subkey.key.fingerprint().as_bytes()).to_uppercase();
        let subkey_key_id = keyid_to_hex(&subkey.key);
        if subkey_matches_fingerprint_selector(&subkey_fp, &subkey_key_id, &normalized_fps)
            && is_subkey_revoked(&public_key.primary_key, subkey)
        {
            return Err(Error::KeyRevoked);
        }
    }
    let card_signer = get_primary_key_for_card_signing(&public_key, pin, ident)?;

    let password = pgp::types::Password::from(""); // Not used for card signing

    // Share one finite embedded back-signature verification budget across all
    // subkeys renewed in this call, matching software `update_subkeys_expiry`.
    let mut backsig_budget = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
    let mut binding_budget = crate::internal::PolicyVerifyBudget::default();

    // Update public subkeys
    let mut new_public_subkeys = Vec::new();
    for subkey in &public_key.public_subkeys {
        let subkey_fp = hex::encode(subkey.key.fingerprint().as_bytes()).to_uppercase();
        let subkey_key_id = keyid_to_hex(&subkey.key);
        let should_update =
            subkey_matches_fingerprint_selector(&subkey_fp, &subkey_key_id, &normalized_fps);

        if should_update {
            // Select the most recent cryptographically verified binding signature.
            let existing_binding_sig = most_recent_verified_binding_sig(
                &public_key.primary_key,
                subkey,
                &mut binding_budget,
            )
            .ok_or_else(|| {
                Error::Crypto("No verified binding signature found for subkey".to_string())
            })?;
            let existing_binding_sig = equivalent_binding_for_renewal(
                &public_key.primary_key,
                &subkey.key,
                &subkey.signatures,
                existing_binding_sig,
                &mut backsig_budget,
            )?;
            let now_ts = renewal_binding_timestamp_after(existing_binding_sig)?;
            // Calculate duration from subkey creation to (now + expirytime)
            // after any same-second wait, so the requested lifetime is exact.
            let creation_secs: u64 = subkey.key.created_at().as_secs() as u64;
            let expiry_secs = u64::from(now_ts.as_secs())
                .saturating_sub(creation_secs)
                .saturating_add(expirytime);
            let expiry_duration =
                ExpirationDuration::try_from(std::time::Duration::from_secs(expiry_secs))
                    .map_err(|e| Error::InvalidInput(e.to_string()))?;

            let (new_hashed_subpackets, new_unhashed_subpackets) =
                build_card_subkey_renewal_subpackets(
                    &public_key.primary_key,
                    &subkey.key,
                    existing_binding_sig,
                    now_ts,
                    expiry_duration,
                    &mut backsig_budget,
                )?;

            let mut config =
                SignatureConfig::from_key(&mut rng(), &card_signer, SignatureType::SubkeyBinding)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
            config.hashed_subpackets = new_hashed_subpackets;
            config.unhashed_subpackets = new_unhashed_subpackets;

            let sig = config
                .sign_subkey_binding(
                    &card_signer,
                    &public_key.primary_key,
                    &password,
                    &subkey.key,
                )
                .map_err(|e| Error::Crypto(e.to_string()))?;

            // Preserve binding history for verification of older signatures.
            let mut new_sigs = vec![sig];
            new_sigs.extend(subkey.signatures.iter().cloned());

            new_public_subkeys.push(pgp::composed::SignedPublicSubKey {
                key: subkey.key.clone(),
                signatures: new_sigs,
            });
        } else {
            new_public_subkeys.push(subkey.clone());
        }
    }

    // Rebuild the public key with updated subkeys
    let updated_key = SignedPublicKey {
        primary_key: public_key.primary_key.clone(),
        details: public_key.details.clone(),
        public_subkeys: new_public_subkeys,
    };

    // Serialize to armored format
    let armored = crate::internal::public_key_to_armored(&updated_key)?;
    Ok(armored.into_bytes())
}

/// Perform an SSH authentication operation using the card's authentication key.
///
/// This executes the INTERNAL AUTHENTICATE command on the card, which is used
/// for SSH authentication with Ed25519 and ECDSA keys. For RSA, use
/// [`ssh_authenticate_for_hash_on_card`] instead.
///
/// # Arguments
///
/// * `data` - The data to authenticate (for Ed25519: raw message; for ECDSA: pre-hashed digest)
/// * `pin` - The user PIN for the card
/// * `ident` - Optional card identifier. If None, uses the first available card.
///
/// # Returns
///
/// The raw signature bytes from the card.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::ssh_authenticate_on_card;
///
/// let signature = ssh_authenticate_on_card(
///     b"ssh session identifier and request",
///     b"123456",
///     None,
/// ).unwrap();
/// println!("card returned {} signature bytes", signature.len());
/// ```
pub fn ssh_authenticate_on_card(data: &[u8], pin: &[u8], ident: Option<&str>) -> Result<Vec<u8>> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend)
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;
    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;

    // Verify user PIN - zeroize the intermediate String
    let pin_utf8 = std::str::from_utf8(pin)
        .map_err(|_| Error::Card(CardError::InvalidData("PIN is not valid UTF-8".into())))?;
    let mut pin_owned = pin_utf8.to_string();
    let pin_secret: SecretString = pin_owned.clone().into();
    zeroize::Zeroize::zeroize(&mut pin_owned);
    tx.verify_user_pin(pin_secret)
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Perform internal authenticate via the inner ocard::Transaction
    let signature = tx
        .card()
        .internal_authenticate(data.to_vec())
        .map_err(|e| {
            Error::Card(CardError::CommunicationError(format!(
                "Internal authenticate failed: {}",
                e
            )))
        })?;

    Ok(signature)
}

/// Perform an SSH authentication operation for RSA keys using hash-based authentication.
///
/// RSA SSH authentication requires `authenticate_for_hash` which wraps the
/// digest in the appropriate PKCS#1 DigestInfo structure before sending to
/// the card.
///
/// # Arguments
///
/// * `hash` - The hash algorithm and pre-hashed digest
/// * `pin` - The user PIN for the card
/// * `ident` - Optional card identifier
///
/// # Returns
///
/// The raw RSA signature bytes.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::{ssh_authenticate_for_hash_on_card, CardHash};
///
/// let digest = CardHash::SHA256([0u8; 32]);
/// let signature = ssh_authenticate_for_hash_on_card(digest, b"123456", None).unwrap();
/// println!("RSA signature length: {}", signature.len());
/// ```
pub fn ssh_authenticate_for_hash_on_card(
    hash: Hash,
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    let backend = get_card_backend(ident)?;
    let mut card = Card::new(backend)
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;
    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;

    // Verify user PIN - zeroize the intermediate String
    let pin_utf8 = std::str::from_utf8(pin)
        .map_err(|_| Error::Card(CardError::InvalidData("PIN is not valid UTF-8".into())))?;
    let mut pin_owned = pin_utf8.to_string();
    let pin_secret: SecretString = pin_owned.clone().into();
    zeroize::Zeroize::zeroize(&mut pin_owned);
    tx.verify_user_pin(pin_secret)
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Perform authenticate with hash via the inner ocard::Transaction
    let signature = tx
        .card()
        .authenticate_for_hash(hash.algorithm(), hash.digest())
        .map_err(|e| {
            Error::Card(CardError::CommunicationError(format!(
                "Authenticate for hash failed: {}",
                e
            )))
        })?;

    Ok(signature)
}

/// Build a [`CardSigningKey`] over the public-key entry that matches the
/// card's signing-slot fingerprint. Picks the primary or whichever subkey
/// matches; mirrors the lookup in [`get_signing_key_info`] but yields a
/// `CardSigningKey<'a>` so it can plug into [`MessageBuilder::sign`] /
/// [`CleartextSignedMessage::sign`] for sign-then-encrypt and cleartext
/// signing on the card.
///
/// `usage` is `DataSignature` for sign / sign+encrypt / cleartext-sign and
/// `KeyMaintenance` only for certifying-on-card paths (e.g. expiry update).
fn get_card_signing_key<'a>(
    public_key: &'a SignedPublicKey,
    pin: &'a [u8],
    ident: Option<&'a str>,
    usage: SigningKeyUsage,
) -> Result<CardSigningKey<'a>> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    get_card_signing_key_budgeted(public_key, pin, ident, usage, &mut policy_budget)
}

fn get_card_signing_key_budgeted<'a>(
    public_key: &'a SignedPublicKey,
    pin: &'a [u8],
    ident: Option<&'a str>,
    usage: SigningKeyUsage,
    policy_budget: &mut crate::internal::PolicyVerifyBudget,
) -> Result<CardSigningKey<'a>> {
    validate_primary_key_signing_usage(public_key, usage)?;

    let card_fp = get_card_signing_fingerprint(ident)?;

    // Try primary first.
    let primary = &public_key.primary_key;
    let primary_fp = hex::encode(primary.fingerprint().as_bytes());
    let primary_can_sign = card_primary_authorized_for_usage(public_key, usage);
    if primary_fp == card_fp && can_sign(primary.public_params()) && primary_can_sign {
        let params = primary.public_params();
        let hash_alg = select_hash_for_params(params);
        return Ok(CardSigningKey {
            public_params: params.clone(),
            fingerprint: primary.fingerprint(),
            key_id: primary.legacy_key_id(),
            algorithm: primary.algorithm(),
            version: primary.version(),
            created_at: primary.created_at(),
            hash_alg,
            pin,
            ident,
        });
    }

    // Try each subkey.
    for subkey in &public_key.public_subkeys {
        let key = &subkey.key;
        let subkey_fp = hex::encode(key.fingerprint().as_bytes());
        if subkey_fp != card_fp {
            continue;
        }
        if !can_sign(key.public_params()) {
            continue;
        }
        let allow_expired = matches!(usage, SigningKeyUsage::KeyMaintenance);
        let Some(binding) = verified_usable_subkey_binding_budgeted(
            &public_key.primary_key,
            subkey,
            allow_expired,
            policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_sign(binding) {
            continue;
        }

        let params = key.public_params();
        let hash_alg = select_hash_for_params(params);
        return Ok(CardSigningKey {
            public_params: params.clone(),
            fingerprint: key.fingerprint(),
            key_id: key.legacy_key_id(),
            algorithm: key.algorithm(),
            version: key.version(),
            created_at: key.created_at(),
            hash_alg,
            pin,
            ident,
        });
    }

    Err(Error::Crypto(format!(
        "No key in public key matches card signing slot fingerprint: {}",
        card_fp
    )))
}

/// Sign with a key on the card and encrypt to one or more recipients in a
/// single OpenPGP message (sign-then-encrypt).
///
/// Card-backed counterpart to [`crate::sign_and_encrypt_to_multiple`]. The
/// signer is identified by `signer_public_key` (armored or binary OpenPGP
/// public key); the matching secret key MUST live in the card's signing
/// slot. The card produces the inner signature; the encrypted outer
/// message is built in software.
///
/// Auto-routes to SEIPD v1 (V4 recipients) or SEIPD v2 (V6 recipients), the
/// same way [`crate::sign_and_encrypt_to_multiple`] does. A mixed V4/V6
/// recipient list is rejected with [`Error::KeyVersionMismatch`].
///
/// # Arguments
/// * `signer_public_key` - The signer's public key; must match the card's
///   signing slot fingerprint.
/// * `pin` - The user PIN for the card (UTF-8).
/// * `ident` - Optional card ident (`"MANUFACTURER:SERIAL"`); pass `None`
///   when only one card is connected.
/// * `recipient_keys` - Slice of recipient public keys (armored or binary).
/// * `plaintext` - The data to sign and encrypt.
/// * `armor` - If true, output ASCII-armored; otherwise binary.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::sign_and_encrypt_to_multiple_on_card;
///
/// let signer_public = std::fs::read("card-signer.asc").unwrap();
/// let recipient_public = std::fs::read("recipient.asc").unwrap();
///
/// let ciphertext = sign_and_encrypt_to_multiple_on_card(
///     &signer_public,
///     b"123456",
///     None,
///     &[&recipient_public],
///     b"signed on card",
///     true,
/// ).unwrap();
/// assert!(!ciphertext.is_empty());
/// ```
pub fn sign_and_encrypt_to_multiple_on_card(
    signer_public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
    recipient_keys: &[&[u8]],
    plaintext: &[u8],
    armor: bool,
) -> Result<Vec<u8>> {
    if recipient_keys.is_empty() {
        return Err(Error::InvalidInput("No recipients specified".to_string()));
    }
    let public_key = parse_public_key(signer_public_key)?;
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    let card_signing_key = get_card_signing_key_budgeted(
        &public_key,
        pin,
        ident,
        SigningKeyUsage::DataSignature,
        &mut policy_budget,
    )?;

    let (encryption_keys, recipients_version) =
        crate::encrypt::collect_encryption_keys_budgeted(recipient_keys, &mut policy_budget)?;

    let mut rng = rng();
    // CardSigningKey ignores the password (PIN flows through self.pin), but
    // MessageBuilder::sign still requires a Password - pass an empty one.
    let empty_pwd: Password = "".into();
    let hash_alg = card_signing_key.hash_alg;

    if recipients_version == KeyVersion::V6 {
        let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec()).seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        builder.sign(&card_signing_key, empty_pwd, hash_alg);
        for key in &encryption_keys {
            builder
                .encrypt_to_key(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        if armor {
            builder
                .to_armored_string(&mut rng, None.into())
                .map(|s| s.into_bytes())
                .map_err(|e| Error::Crypto(e.to_string()))
        } else {
            builder
                .to_vec(&mut rng)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
    } else {
        let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.sign(&card_signing_key, empty_pwd, hash_alg);
        for key in &encryption_keys {
            builder
                .encrypt_to_key(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        if armor {
            builder
                .to_armored_string(&mut rng, None.into())
                .map(|s| s.into_bytes())
                .map_err(|e| Error::Crypto(e.to_string()))
        } else {
            builder
                .to_vec(&mut rng)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
    }
}

/// Card-backed sign-and-encrypt to a mixed visible/hidden recipient set.
///
/// Sibling of [`crate::sign_and_encrypt_to_multiple_with_hidden`],
/// with the signer key living on a smartcard. Hidden
/// recipients receive a PKESK whose recipient identifier is suppressed:
///
/// * V3 PKESK (used with V4 recipient keys): the 8-byte recipient key-id
///   field is set to the all-zero wildcard.
/// * V6 PKESK (used with V6 recipient keys, RFC 9580): the optional
///   recipient fingerprint field is omitted entirely.
///
/// Either form leaks no identifier for the recipient (RFC 4880
/// `throw-keyid` / `--hidden-recipient`).
///
/// # Arguments
/// * `signer_public_key` - The signer's public key; must match the card's
///   signing slot fingerprint.
/// * `pin` - The user PIN for the card (UTF-8).
/// * `ident` - Optional card ident (`"MANUFACTURER:SERIAL"`).
/// * `visible_recipient_keys` - Recipient public keys whose identifiers are
///   visible in PKESK packets.
/// * `hidden_recipient_keys` - Recipient public keys whose PKESK identifiers
///   are suppressed.
/// * `plaintext` - The data to sign and encrypt.
/// * `armor` - If true, output ASCII-armored; otherwise binary.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::sign_and_encrypt_to_multiple_on_card_with_hidden;
///
/// let signer_public = std::fs::read("card-signer.asc").unwrap();
/// let visible_public = std::fs::read("visible-recipient.asc").unwrap();
/// let hidden_public = std::fs::read("hidden-recipient.asc").unwrap();
///
/// let ciphertext = sign_and_encrypt_to_multiple_on_card_with_hidden(
///     &signer_public,
///     b"123456",
///     None,
///     &[&visible_public],
///     &[&hidden_public],
///     b"bcc body",
///     true,
/// ).unwrap();
/// assert!(!ciphertext.is_empty());
/// ```
pub fn sign_and_encrypt_to_multiple_on_card_with_hidden(
    signer_public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
    visible_recipient_keys: &[&[u8]],
    hidden_recipient_keys: &[&[u8]],
    plaintext: &[u8],
    armor: bool,
) -> Result<Vec<u8>> {
    // Validate the recipient lists BEFORE touching the card. An
    // empty-empty call (or a cross-list V4/V6 split) must fail fast with
    // a precise `Error::InvalidInput` / `Error::KeyVersionMismatch` and
    // never depend on a card being plugged in. Running
    // `get_card_signing_key` first would surface a card-comm or
    // fingerprint error instead, hiding the real problem.
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    let (visible_subkeys, hidden_subkeys, recipients_version) =
        crate::encrypt::collect_visible_and_hidden_keys_budgeted(
            visible_recipient_keys,
            hidden_recipient_keys,
            &mut policy_budget,
        )?;

    let public_key = parse_public_key(signer_public_key)?;
    let card_signing_key = get_card_signing_key_budgeted(
        &public_key,
        pin,
        ident,
        SigningKeyUsage::DataSignature,
        &mut policy_budget,
    )?;

    let mut rng = rng();
    let empty_pwd: Password = "".into();
    let hash_alg = card_signing_key.hash_alg;

    if recipients_version == KeyVersion::V6 {
        let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec()).seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        builder.sign(&card_signing_key, empty_pwd, hash_alg);
        for key in &visible_subkeys {
            builder
                .encrypt_to_key(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        for key in &hidden_subkeys {
            builder
                .encrypt_to_key_anonymous(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        if armor {
            builder
                .to_armored_string(&mut rng, None.into())
                .map(|s| s.into_bytes())
                .map_err(|e| Error::Crypto(e.to_string()))
        } else {
            builder
                .to_vec(&mut rng)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
    } else {
        let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.sign(&card_signing_key, empty_pwd, hash_alg);
        for key in &visible_subkeys {
            builder
                .encrypt_to_key(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        for key in &hidden_subkeys {
            builder
                .encrypt_to_key_anonymous(&mut rng, key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
        if armor {
            builder
                .to_armored_string(&mut rng, None.into())
                .map(|s| s.into_bytes())
                .map_err(|e| Error::Crypto(e.to_string()))
        } else {
            builder
                .to_vec(&mut rng)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
    }
}

/// Sign `text` with a key on the card, producing a cleartext-signed
/// (`-----BEGIN PGP SIGNED MESSAGE-----`) message.
///
/// Card-backed counterpart to [`crate::sign_bytes_cleartext`]. The card's
/// signing slot key (primary or signing subkey) signs the normalized
/// (CRLF-line-ending) text; the resulting armored output is byte-for-byte
/// the shape `gpg --clearsign` would produce.
///
/// Accepts UTF-8 and removes one optional leading byte order mark.
/// Use [`sign_bytes_detached_on_card`] to sign the exact input bytes.
///
/// # Errors
/// Returns [`Error::InvalidInput`] before accessing the card if the input is
/// not valid UTF-8. Certificate, card, and signing failures also return errors.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::sign_text_cleartext_on_card;
///
/// let signer_public = std::fs::read("card-signer.asc").unwrap();
/// let signed = sign_text_cleartext_on_card(
///     b"release notes\n",
///     &signer_public,
///     b"123456",
///     None,
/// ).unwrap();
/// assert!(signed.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----"));
/// ```
pub fn sign_text_cleartext_on_card(
    text: &[u8],
    signer_public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> Result<Vec<u8>> {
    let text = crate::sign::validate_cleartext(text)?;
    let public_key = parse_public_key(signer_public_key)?;
    let card_signing_key =
        get_card_signing_key(&public_key, pin, ident, SigningKeyUsage::DataSignature)?;

    let mut rng = rng();
    let empty_pwd: Password = "".into();

    let csm = CleartextSignedMessage::sign(&mut rng, text, &card_signing_key, &empty_pwd)
        .map_err(|e| Error::Crypto(e.to_string()))?;

    csm.to_armored_string(None.into())
        .map(|s| s.into_bytes())
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Decrypt `data` on the card and, if the inner payload was sign-then-
/// encrypted, verify the signature against a caller-supplied resolver.
///
/// Card-backed counterpart to [`crate::decrypt_and_verify`]. The session
/// key is decrypted on the card, the rest of the message is parsed and
/// decompressed in software, and the inner signature classification follows
/// the same `Good`/`Bad`/`Unsigned`/`UnknownKey` semantics as the software
/// path.
///
/// `public_key` is the recipient's own public key (whose decryption
/// subkey lives on the card). `resolve_signer` is called to look up the
/// inner signature's signer (a *different* key, the sender's public key);
/// it gets the issuer ids extracted from each inner signature.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{card::decrypt_and_verify_on_card, DecryptVerifySignature};
///
/// let recipient_public = std::fs::read("card-recipient.asc").unwrap();
/// let sender_public = std::fs::read("sender.asc").unwrap();
/// let ciphertext = std::fs::read("message.pgp").unwrap();
///
/// let result = decrypt_and_verify_on_card(
///     &ciphertext,
///     &recipient_public,
///     b"123456",
///     None,
///     |_issuer_ids| Some(sender_public.clone()),
/// ).unwrap();
///
/// if let DecryptVerifySignature::Good { verifier_fingerprint } = result.signature {
///     println!("verified sender {}", verifier_fingerprint);
/// }
/// ```
pub fn decrypt_and_verify_on_card<F>(
    data: &[u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
    mut resolve_signer: F,
) -> Result<crate::decrypt::DecryptVerifyResult>
where
    F: FnMut(&[String]) -> Option<Vec<u8>>,
{
    let (decompressed, plaintext) =
        decrypt_card_message_to_decompressed(data, public_key, pin, ident)?;

    let signature = crate::decrypt::inspect_inner_signatures(&decompressed, &mut resolve_signer)?;

    Ok(crate::decrypt::DecryptVerifyResult {
        plaintext,
        signature,
    })
}

#[cfg(test)]
mod tests {
    // Most tests require a virtual card or physical YubiKey
    // Run with: cargo test --features card-pcsc -- --ignored
    //
    // The tests below exercise input-validation paths that MUST fail fast
    // before any card I/O - they intentionally run without a card.

    use super::*;
    use crate::{
        create_key, create_key_simple, create_key_v6_simple, get_pub_key, CipherSuite, SubkeyFlags,
    };

    #[test]
    fn card_data_signing_requires_primary_sign_flag() {
        for public_bytes in [
            create_key_simple("", &["V4 <v4@example.org>"])
                .unwrap()
                .public_key
                .as_bytes()
                .to_vec(),
            create_key_v6_simple("", &["V6 <v6@example.org>"], CipherSuite::Cv25519Modern)
                .unwrap()
                .public_key
                .as_bytes()
                .to_vec(),
        ] {
            let public = parse_public_key(&public_bytes).unwrap();
            assert!(!card_primary_authorized_for_usage(
                &public,
                SigningKeyUsage::DataSignature
            ));
            assert!(card_primary_authorized_for_usage(
                &public,
                SigningKeyUsage::KeyMaintenance
            ));
        }

        let signable = create_key(
            "",
            &["Signer <signer@example.org>"],
            CipherSuite::Cv25519,
            None,
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        let public = parse_public_key(signable.public_key.as_bytes()).unwrap();
        assert!(card_primary_authorized_for_usage(
            &public,
            SigningKeyUsage::DataSignature
        ));
    }

    #[test]
    fn card_uid_renewal_retains_verified_revocation() {
        let generated = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let revoked =
            crate::revoke_uid(&generated.secret_key, "Alice <alice@example.org>", "").unwrap();
        let public = parse_public_key(get_pub_key(&revoked).unwrap().as_bytes()).unwrap();
        let user = &public.details.users[0];
        let original = user
            .signatures
            .iter()
            .find(|sig| is_certification_signature(sig))
            .unwrap()
            .clone();
        let signatures = uid_signatures_with_renewal(&public.primary_key, user, original);
        assert_eq!(signatures.len(), 2);
        assert_eq!(
            signatures
                .iter()
                .filter(|sig| sig.typ() == Some(SignatureType::CertRevocation))
                .count(),
            1
        );
    }

    #[test]
    fn card_primary_renewal_requires_v6_direct_signature_and_prefers_live_template() {
        use pgp::ser::Serialize as _;

        let generated = create_key_v6_simple(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519Modern,
        )
        .unwrap();
        let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let mut public = secret.to_public_key();
        let live = public.details.direct_signatures[0].clone();
        let now = Timestamp::from_secs(Timestamp::now().as_secs() + 2);

        let mut cfg =
            SignatureConfig::from_key(&mut rng(), &secret.primary_key, SignatureType::Key).unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                now.as_secs() + 3_600,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        let future = cfg
            .sign_key(
                &secret.primary_key,
                &Password::empty(),
                secret.primary_key.public_key(),
            )
            .unwrap();
        public.details.direct_signatures.push(future.clone());
        let history = public.details.direct_signatures.clone();
        let renewed = direct_signatures_with_renewal(Some(live.clone()), &history);
        assert_eq!(&renewed[1..], history);
        let mut at = now;
        let selected = card_primary_renewal_template(&public, &mut at)
            .unwrap()
            .unwrap();
        assert_eq!(selected, &live);

        // A same-second V6 renewal must use a later whole-second timestamp.
        let previous = live.created().unwrap();
        let mut same_second = previous;
        card_primary_renewal_template(&public, &mut same_second).unwrap();
        assert!(same_second > previous);

        public.details.direct_signatures = vec![future];
        let mut at = now;
        assert!(card_primary_renewal_template(&public, &mut at).is_err());

        public.details.direct_signatures.clear();
        let mut at = now;
        assert!(card_primary_renewal_template(&public, &mut at).is_err());
        let bytes = public.to_bytes().unwrap();
        let err = update_primary_expiry_on_card(&bytes, 86_400, b"", None).unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    #[test]
    fn x25519_unwrap_known_answer_and_invalid_inputs() {
        // RFC 9580 §11.5: HKDF-SHA256(ephemeral || recipient_public || shared_secret,
        // info = "OpenPGP X25519") -> 16-byte AES-128-KW KEK.
        let ephemeral: [u8; 32] = core::array::from_fn(|i| i as u8);
        let recipient_public: [u8; 32] = core::array::from_fn(|i| (i + 32) as u8);
        let shared_secret: [u8; 32] = core::array::from_fn(|i| (i + 64) as u8);
        let expected_key: Vec<u8> = (0..16).collect();
        let okm = pgp::crypto::x25519::hkdf(&ephemeral, &recipient_public, &shared_secret).unwrap();
        let wrapped = pgp::crypto::aes_kw::wrap(&*okm, &expected_key).unwrap();

        assert_eq!(
            x25519_unwrap_session_key(
                ephemeral,
                recipient_public,
                &shared_secret,
                &wrapped,
                None,
                EskType::V6,
            )
            .unwrap(),
            PlainSessionKey::V6 {
                key: RawSessionKey::from(expected_key.as_slice()),
            }
        );

        let mut corrupted = wrapped.clone();
        corrupted[0] ^= 1;
        assert!(x25519_unwrap_session_key(
            ephemeral,
            recipient_public,
            &shared_secret,
            &corrupted,
            None,
            EskType::V6,
        )
        .is_err());
        for length in [0, 1, 7, 9, 15, 23] {
            assert!(x25519_unwrap_session_key(
                ephemeral,
                recipient_public,
                &shared_secret,
                &wrapped[..length],
                None,
                EskType::V6,
            )
            .is_err());
        }
    }

    /// `sign_and_encrypt_to_multiple_on_card_with_hidden` must reject an
    /// empty-empty recipient list with `Error::InvalidInput` BEFORE doing
    /// any card I/O. If the order is wrong, the call returns a card-comm
    /// / fingerprint error when no card is connected, which hides the
    /// real cause from the caller and makes the API non-deterministic.
    ///
    /// The signer key bytes are intentionally junk (`b""`): if recipient
    /// validation ran late, we'd see a parse-key error or a card error
    /// instead of `Error::InvalidInput`.
    #[test]
    fn on_card_with_hidden_validates_recipients_before_touching_card() {
        let err = sign_and_encrypt_to_multiple_on_card_with_hidden(
            b"",       // signer_public_key - never reached
            b"123456", // pin                 - never reached
            None,      // ident               - never reached
            &[],       // visible_recipient_keys
            &[],       // hidden_recipient_keys
            b"payload",
            true,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "expected InvalidInput for empty-empty recipients, got {err:?}",
        );
    }

    /// Same fast-fail guarantee for the cross-list V4/V6 mismatch path:
    /// `KeyVersionMismatch` must come back before any card I/O.
    #[test]
    fn on_card_with_hidden_validates_version_match_before_touching_card() {
        let bob_v4 = create_key_simple("bob-pw", &["Bob <bob@example.com>"]).unwrap();
        let carol_v6 = create_key_v6_simple(
            "carol-pw",
            &["Carol <carol@example.com>"],
            CipherSuite::Cv25519Modern,
        )
        .unwrap();
        let bob_v4_pub = get_pub_key(&bob_v4.secret_key).unwrap();
        let carol_v6_pub = get_pub_key(&carol_v6.secret_key).unwrap();

        let err = sign_and_encrypt_to_multiple_on_card_with_hidden(
            b"",       // signer_public_key - never reached
            b"123456", // pin                 - never reached
            None,
            &[bob_v4_pub.as_bytes()],
            &[carol_v6_pub.as_bytes()],
            b"payload",
            true,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::KeyVersionMismatch { .. }),
            "expected KeyVersionMismatch for V4-visible + V6-hidden, got {err:?}",
        );
    }

    /// Card subkey renewal must match software `renew_subkey_binding`:
    /// - Select a valid back-signature even after an invalid earlier hashed
    ///   `EmbeddedSignature` (and drop the invalid hashed entry).
    /// - Enforce the shared finite back-signature verification budget against
    ///   distinct bogus unhashed entries.
    /// - Never clone attacker-stuffed unhashed metadata verbatim.
    #[test]
    fn card_subkey_renewal_budgets_backsigs_and_drops_stuffed_unhashed() {
        use pgp::packet::KeyFlags;
        use pgp::ser::Serialize as _;
        use pgp::types::ExpirationDuration;

        let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let mallory = create_key_simple("", &["Mallory <mallory@evil.example>"]).unwrap();
        let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let mallory_sec = crate::internal::parse_secret_key(&mallory.secret_key).unwrap();
        let primary = &alice_sec.primary_key;

        let alice_sign = alice_sec
            .secret_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("alice has signing subkey");
        let mallory_sign = mallory_sec
            .secret_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("mallory has signing subkey");

        let valid_backsig = alice_sign
            .key
            .sign_primary_key_binding(&mut rng(), primary.public_key(), &Password::empty())
            .unwrap();
        let bogus_backsig = mallory_sign
            .key
            .sign_primary_key_binding(
                &mut rng(),
                mallory_sec.primary_key.public_key(),
                &Password::empty(),
            )
            .unwrap();
        let distinct_bogus = |i: usize| {
            let mut cfg = bogus_backsig.config().unwrap().clone();
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://evil.example/signed/{i}"
                )))
                .unwrap(),
            );
            Signature::from_config(
                cfg,
                bogus_backsig.signed_hash_value().unwrap(),
                bogus_backsig.signature().unwrap().clone(),
            )
            .unwrap()
        };

        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut cfg =
            SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyBinding).unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                bogus_backsig.clone(),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        ];
        let mut multi_hashed_binding = cfg
            .sign_subkey_binding(
                primary,
                primary.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();
        multi_hashed_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(
                    "https://attacker.example/stuffed".into(),
                ))
                .unwrap(),
            )
            .unwrap();

        let expiry = ExpirationDuration::try_from(std::time::Duration::from_secs(86400)).unwrap();
        let mut budget = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
        let (hashed, unhashed) = build_card_subkey_renewal_subpackets(
            primary.public_key(),
            alice_sign.key.public_key(),
            &multi_hashed_binding,
            Timestamp::now(),
            expiry,
            &mut budget,
        )
        .expect("card renewal must select the valid second hashed back-signature");

        let embedded: Vec<&Signature> = hashed
            .iter()
            .filter_map(|sp| match &sp.data {
                SubpacketData::EmbeddedSignature(bs) => Some(bs.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(
            embedded.len(),
            1,
            "invalid earlier hashed EmbeddedSignature must not be carried into renewed card binding"
        );
        assert!(
            embedded[0]
                .verify_primary_key_binding(alice_sign.key.public_key(), primary.public_key())
                .is_ok(),
            "retained embedded back-signature must verify cleanly"
        );
        assert!(
            !unhashed
                .iter()
                .any(|sp| matches!(sp.data, SubpacketData::PolicyURI(_))),
            "attacker-stuffed unhashed PolicyURI must not be cloned into renewed card binding"
        );

        // A direct card renewal must shrink the inner unhashed area before
        // embedding it into the newly signed hashed area.
        let mut oversized_backsig = valid_backsig.clone();
        oversized_backsig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI("x".repeat(60_000))).unwrap(),
            )
            .unwrap();
        let mut large_cfg =
            SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyBinding).unwrap();
        large_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::PolicyURI("y".repeat(60_000))).unwrap(),
        ];
        let mut large_binding = large_cfg
            .sign_subkey_binding(
                primary,
                primary.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();
        large_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    oversized_backsig,
                )))
                .unwrap(),
            )
            .unwrap();
        let mut large_budget = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
        let (large_hashed, _) = build_card_subkey_renewal_subpackets(
            primary.public_key(),
            alice_sign.key.public_key(),
            &large_binding,
            Timestamp::now(),
            expiry,
            &mut large_budget,
        )
        .unwrap();
        let hashed_bytes: usize = large_hashed.iter().map(|sp| sp.write_len()).sum();
        assert!(hashed_bytes <= u16::MAX as usize);
        let cleaned = large_hashed
            .iter()
            .find_map(|sp| match &sp.data {
                SubpacketData::EmbeddedSignature(bs) => Some(bs),
                _ => None,
            })
            .unwrap();
        assert!(cleaned
            .config()
            .unwrap()
            .unhashed_subpackets
            .iter()
            .all(|sp| !matches!(sp.data, SubpacketData::PolicyURI(_))));

        // Distinct bogus unhashed back-signatures exceeding the finite budget
        // must fail closed without checking past MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS.
        let mut bare_cfg =
            SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyBinding).unwrap();
        bare_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let mut flooded_binding = bare_cfg
            .sign_subkey_binding(
                primary,
                primary.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();
        // Signing subkey binding with zero embedded back-signatures must be rejected.
        let mut missing_budget = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
        assert!(
            build_card_subkey_renewal_subpackets(
                primary.public_key(),
                alice_sign.key.public_key(),
                &flooded_binding,
                Timestamp::now(),
                expiry,
                &mut missing_budget,
            )
            .is_err(),
            "card subkey renewal must reject a signing binding missing a back-signature"
        );
        for i in 0..(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS + 10) {
            let variant = distinct_bogus(i);
            flooded_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(variant)))
                        .unwrap(),
                )
                .unwrap();
        }
        flooded_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig)))
                    .unwrap(),
            )
            .unwrap();

        crate::internal::reset_renewal_backsig_verify_calls();
        let mut flood_budget = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
        let err = build_card_subkey_renewal_subpackets(
            primary.public_key(),
            alice_sign.key.public_key(),
            &flooded_binding,
            Timestamp::now(),
            expiry,
            &mut flood_budget,
        );
        assert!(
            err.is_err(),
            "card subkey renewal must fail closed when distinct bogus unhashed backsigs exhaust budget"
        );
        assert_eq!(
            crate::internal::renewal_backsig_verify_calls(),
            MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS
        );

        // Card primary renewal must also drop attacker-stuffed unhashed subpackets.
        let mut stuffed_cert = alice_sec.details.users[0].signatures[0].clone();
        stuffed_cert
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(
                    "https://attacker.example/primary".into(),
                ))
                .unwrap(),
            )
            .unwrap();
        let (_p_hashed, p_unhashed) = build_card_primary_renewal_subpackets(
            stuffed_cert.config().unwrap(),
            primary.public_key(),
            Timestamp::now(),
            expiry,
        )
        .unwrap();
        assert!(
            !p_unhashed
                .iter()
                .any(|sp| matches!(sp.data, SubpacketData::PolicyURI(_))),
            "card primary renewal must not copy raw unhashed subpackets verbatim"
        );
    }

    #[test]
    fn get_encryption_key_info_allows_expired_encryption_subkey_for_decryption() {
        let created = jiff::civil::date(2010, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let expired = jiff::civil::date(2011, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let key = crate::create_key(
            "",
            &["Card Decrypt <card-decrypt@example.com>"],
            crate::CipherSuite::Cv25519,
            Some(created),
            None,
            Some(expired),
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let public = parse_public_key(key.public_key.as_bytes()).unwrap();
        let expected_enc_fp = public
            .public_subkeys
            .iter()
            .find(|sk| {
                sk.signatures
                    .iter()
                    .any(|sig| sig.key_flags().encrypt_comms() || sig.key_flags().encrypt_storage())
            })
            .expect("encryption subkey")
            .key
            .fingerprint();

        let info = get_encryption_key_info(&public, &hex::encode(expected_enc_fp.as_bytes()))
            .expect("expired encryption subkey must remain usable for historical card decryption");
        assert_eq!(info.fingerprint, expected_enc_fp);
    }

    #[test]
    fn card_decryption_selects_rotated_subkey_by_slot_fingerprint() {
        use pgp::composed::SignedPublicSubKey;
        use pgp::packet::KeyFlags;
        use pgp::types::Password;

        let created = jiff::civil::date(2010, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let expired = jiff::civil::date(2011, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let old = crate::create_key(
            "",
            &["Card Rotation <card-rotation@example.com>"],
            crate::CipherSuite::Cv25519,
            Some(created),
            None,
            Some(expired),
            crate::SubkeyFlags::encryption_only(),
            false,
            true,
        )
        .unwrap();
        let new = crate::create_key(
            "",
            &["New Material <new@example.com>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::encryption_only(),
            false,
            true,
        )
        .unwrap();
        let old_secret = crate::internal::parse_secret_key(&old.secret_key).unwrap();
        let new_secret = crate::internal::parse_secret_key(&new.secret_key).unwrap();
        let new_subkey = &new_secret.secret_subkeys[0].key;
        let new_public = new_subkey.public_key();
        let mut flags = KeyFlags::default();
        flags.set_encrypt_comms(true);
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &old_secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                old_secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let binding = cfg
            .sign_subkey_binding(
                &old_secret.primary_key,
                old_secret.primary_key.public_key(),
                &Password::empty(),
                new_public,
            )
            .unwrap();
        let mut public = old_secret.to_public_key();
        public
            .public_subkeys
            .push(SignedPublicSubKey::new(new_public.clone(), vec![binding]));

        let old_fp = hex::encode(public.public_subkeys[0].key.fingerprint().as_bytes());
        let new_fp = hex::encode(new_public.fingerprint().as_bytes());
        assert_eq!(
            get_encryption_key_info(&public, &new_fp)
                .unwrap()
                .fingerprint,
            new_public.fingerprint()
        );
        assert_eq!(
            get_encryption_key_info(&public, &old_fp)
                .unwrap()
                .fingerprint,
            public.public_subkeys[0].key.fingerprint()
        );
    }

    #[test]
    fn card_decryption_keeps_revoked_historical_subkey() {
        use pgp::ser::Serialize;
        use pgp::types::Password;

        let key = crate::create_key(
            "",
            &["Archive <archive@example.org>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::encryption_only(),
            false,
            true,
        )
        .unwrap();
        let ciphertext =
            crate::encrypt_bytes(key.public_key.as_bytes(), b"archive", false).unwrap();
        let mut secret = crate::internal::parse_secret_key(&key.secret_key).unwrap();
        let subkey = secret.secret_subkeys[0].key.public_key().clone();
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyRevocation,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        let revocation = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                &subkey,
            )
            .unwrap();
        secret.secret_subkeys[0].signatures.push(revocation);
        let public = secret.to_public_key();
        assert!(crate::internal::is_subkey_revoked(
            &public.primary_key,
            &public.public_subkeys[0],
        ));

        let fp = hex::encode(subkey.fingerprint().as_bytes());
        assert_eq!(
            get_encryption_key_info(&public, &fp).unwrap().fingerprint,
            subkey.fingerprint()
        );
        assert_eq!(
            crate::decrypt_bytes(&secret.to_bytes().unwrap(), &ciphertext, "").unwrap(),
            b"archive"
        );
    }

    #[test]
    fn card_data_signatures_follow_v4_and_v6_key_versions() {
        use pgp::packet::SignatureVersion;
        use pgp::types::SigningKey;

        for (generated, version) in [
            (
                crate::create_key(
                    "",
                    &["V4 <v4@example.org>"],
                    crate::CipherSuite::Cv25519,
                    None,
                    None,
                    None,
                    crate::SubkeyFlags::all(),
                    false,
                    true,
                )
                .unwrap(),
                SignatureVersion::V4,
            ),
            (
                crate::create_key_v6(
                    "",
                    &["V6 <v6@example.org>"],
                    crate::CipherSuite::Cv25519Modern,
                    None,
                    None,
                    None,
                    crate::SubkeyFlags::all(),
                    false,
                    false,
                )
                .unwrap(),
                SignatureVersion::V6,
            ),
        ] {
            let public = parse_public_key(generated.public_key.as_bytes()).unwrap();
            let subkey = public
                .public_subkeys
                .iter()
                .find(|sub| sub.signatures.iter().any(|sig| sig.key_flags().sign()))
                .unwrap();
            let info = SigningKeyInfo {
                algorithm: subkey.key.algorithm(),
                public_params: subkey.key.public_params().clone(),
                fingerprint: subkey.key.fingerprint(),
                key_id: subkey.key.legacy_key_id(),
                hash_alg: select_hash_for_params(subkey.key.public_params()),
            };
            let config = card_data_signature_config(&info, b"", None).unwrap();
            assert_eq!(config.version(), version);
            assert_eq!(
                config.unhashed_subpackets.len(),
                usize::from(version == SignatureVersion::V4)
            );

            // Exercise the same digest and packet construction used after a
            // card returns its raw signature, then verify the complete packet.
            let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
            let signer = secret
                .secret_subkeys
                .iter()
                .find(|sub| sub.key.fingerprint() == info.fingerprint)
                .unwrap();
            let data = b"card detached signature digest";
            let hash = compute_signature_hash(data, &config, info.hash_alg).unwrap();
            let signature_bytes =
                SigningKey::sign(&signer.key, &Password::empty(), info.hash_alg, &hash).unwrap();
            let signature =
                Signature::from_config(config, [hash[0], hash[1]], signature_bytes).unwrap();
            signature
                .verify(&signer.key.public_key(), Cursor::new(data))
                .unwrap();
        }
    }

    #[test]
    fn card_decryption_rejects_v6_cert_without_direct_signature_before_card_access() {
        use pgp::ser::Serialize;

        let key = crate::create_key_v6(
            "",
            &["V6 <v6@example.org>"],
            crate::CipherSuite::Cv25519Modern,
            None,
            None,
            None,
            crate::SubkeyFlags::encryption_only(),
            false,
            false,
        )
        .unwrap();
        let mut public = parse_public_key(key.public_key.as_bytes()).unwrap();
        public.details.direct_signatures.clear();
        let bytes = public.to_bytes().unwrap();

        assert!(matches!(
            decrypt_bytes_on_card(b"not ciphertext", &bytes, b"", None),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            decrypt_and_verify_on_card(b"not ciphertext", &bytes, b"", None, |_| None),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn parse_checksummed_session_key_verifies_checksum_and_uniform_errors() {
        let raw_key = [0x42u8; 32];
        let checksum = pgp::crypto::checksum::calculate_simple(&raw_key).to_be_bytes();

        // Valid V3/V4 AES-256 session key: sym_alg || key || checksum
        let mut v4_buf = vec![u8::from(SymmetricKeyAlgorithm::AES256)];
        v4_buf.extend_from_slice(&raw_key);
        v4_buf.extend_from_slice(&checksum);
        let parsed = parse_checksummed_session_key(&v4_buf, EskType::V3_4).unwrap();
        assert_eq!(
            parsed,
            PlainSessionKey::V3_4 {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                key: RawSessionKey::from(&raw_key[..]),
            }
        );

        // Corrupted V3/V4 checksum must be rejected with uniform error
        let mut bad_v4_checksum = v4_buf.clone();
        *bad_v4_checksum.last_mut().unwrap() ^= 0x01;
        let err = parse_checksummed_session_key(&bad_v4_checksum, EskType::V3_4).unwrap_err();
        assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));

        // Plaintext algorithm, empty buffer, and wrong length all return the
        // exact same uniform error (no oracle distinction).
        let mut plaintext_buf = vec![u8::from(SymmetricKeyAlgorithm::Plaintext)];
        plaintext_buf.extend_from_slice(&raw_key);
        plaintext_buf.extend_from_slice(&checksum);
        for bad in [&[][..], &plaintext_buf[..], &v4_buf[..v4_buf.len() - 1]] {
            let err = parse_checksummed_session_key(bad, EskType::V3_4).unwrap_err();
            assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));
        }

        // Valid V6 RSA/ECDH session key: key || checksum
        let mut v6_buf = raw_key.to_vec();
        v6_buf.extend_from_slice(&checksum);
        let parsed_v6 = parse_checksummed_session_key(&v6_buf, EskType::V6).unwrap();
        assert_eq!(
            parsed_v6,
            PlainSessionKey::V6 {
                key: RawSessionKey::from(&raw_key[..]),
            }
        );

        // Corrupted V6 checksum or truncated buffer must fail uniformly
        let mut bad_v6 = v6_buf.clone();
        bad_v6[0] ^= 0x80;
        for bad in [&bad_v6[..], &[0x01, 0x02][..]] {
            let err = parse_checksummed_session_key(bad, EskType::V6).unwrap_err();
            assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));
        }
    }

    #[test]
    fn x25519_unwrap_matches_rfc9580_kdf_and_framing() {
        let ephemeral = [0x11u8; 32];
        let recipient_public = [0x22u8; 32];
        let shared_secret = [0x33u8; 32];
        let session_key = [0xABu8; 32];

        // Wrap with rPGP's RFC 9580 X25519 HKDF (16-byte AES-128 KEK) + AES-KW
        let okm = pgp::crypto::x25519::hkdf(&ephemeral, &recipient_public, &shared_secret).unwrap();
        let wrapped = pgp::crypto::aes_kw::wrap(&*okm, &session_key).unwrap();

        // V6 PKESK: no checksum, sym_alg == None
        let v6 = x25519_unwrap_session_key(
            ephemeral,
            recipient_public,
            &shared_secret,
            &wrapped,
            None,
            EskType::V6,
        )
        .unwrap();
        assert_eq!(
            v6,
            PlainSessionKey::V6 {
                key: RawSessionKey::from(&session_key[..]),
            }
        );

        // V3 PKESK: no checksum, sym_alg carried in PKESK header
        let v3 = x25519_unwrap_session_key(
            ephemeral,
            recipient_public,
            &shared_secret,
            &wrapped,
            Some(SymmetricKeyAlgorithm::AES256),
            EskType::V3_4,
        )
        .unwrap();
        assert_eq!(
            v3,
            PlainSessionKey::V3_4 {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                key: RawSessionKey::from(&session_key[..]),
            }
        );

        // Wrong recipient public key fails RFC 9580 HKDF binding
        let err = x25519_unwrap_session_key(
            ephemeral,
            [0x99u8; 32],
            &shared_secret,
            &wrapped,
            None,
            EskType::V6,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));

        // Non-contributory all-zero shared secret is rejected
        let err = x25519_unwrap_session_key(
            ephemeral,
            recipient_public,
            &[0u8; 32],
            &wrapped,
            None,
            EskType::V6,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));

        // Mismatched EskType / sym_alg combinations and Plaintext are rejected
        for (esk_type, sym_alg) in [
            (EskType::V6, Some(SymmetricKeyAlgorithm::AES256)),
            (EskType::V3_4, None),
            (EskType::V3_4, Some(SymmetricKeyAlgorithm::Plaintext)),
            (EskType::V3_4, Some(SymmetricKeyAlgorithm::AES128)), // key is 32B, not 16B
        ] {
            let err = x25519_unwrap_session_key(
                ephemeral,
                recipient_public,
                &shared_secret,
                &wrapped,
                sym_alg,
                esk_type,
            )
            .unwrap_err();
            assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));
        }
    }

    #[test]
    fn pad_rsa_ciphertext_pads_short_mpi_and_rejects_oversized() {
        let padded = pad_rsa_ciphertext(&[0x12, 0x34], 4).unwrap();
        assert_eq!(padded, vec![0x00, 0x00, 0x12, 0x34]);

        let exact = pad_rsa_ciphertext(&[0x12, 0x34, 0x56, 0x78], 4).unwrap();
        assert_eq!(exact, vec![0x12, 0x34, 0x56, 0x78]);

        let err = pad_rsa_ciphertext(&[1, 2, 3, 4, 5], 4).unwrap_err();
        assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));
    }

    #[test]
    fn decipher_preserves_transport_failures_and_decodes_backend_status_words() {
        use card_backend::SmartcardError;

        let map = |err| map_decipher_error(openpgp_card::Error::Smartcard(err));
        for err in [
            SmartcardError::NoReaderFoundError,
            SmartcardError::CardNotFound("reader".into()),
            SmartcardError::Error("Transmit failed: RemovedCard".into()),
        ] {
            assert!(matches!(map(err), Error::Card(CardError::NotConnected)));
        }
        assert!(matches!(
            map(SmartcardError::Error("Transmit failed: Timeout".into())),
            Error::Card(CardError::Timeout)
        ));
        for err in [
            SmartcardError::NotTransacted,
            SmartcardError::SmartCardConnectionError("diagnostic".into()),
            SmartcardError::Error("diagnostic".into()),
        ] {
            assert!(
                matches!(map(err), Error::Card(CardError::CommunicationError(msg))
                if !msg.contains("diagnostic"))
            );
        }

        // A status word still belongs to the command even when a backend
        // delivers it via the same error channel as a missing reader.
        assert!(matches!(
            map(SmartcardError::SmartCardStatus(0x63, 0xc2)),
            Error::Card(CardError::PinIncorrect {
                retries_remaining: 2
            })
        ));
        assert!(matches!(
            map(SmartcardError::SmartCardStatus(0x69, 0x83)),
            Error::Card(CardError::PinBlocked)
        ));
        assert!(matches!(
            map(SmartcardError::SmartCardStatus(0x6a, 0x80)),
            Error::Crypto(msg) if msg == "Decryption failed"
        ));
    }

    #[test]
    fn map_decipher_error_hides_padding_oracle_but_preserves_pin_errors() {
        use openpgp_card::ocard::StatusBytes;

        // 6A80 (invalid RSA PKCS#1 v1.5 padding on card) collapses to uniform error
        let err = map_decipher_error(openpgp_card::Error::CardStatus(
            StatusBytes::IncorrectParametersCommandDataField,
        ));
        assert!(matches!(err, Error::Crypto(ref m) if m == "Decryption failed"));

        // PIN errors remain distinct for caller UX
        let err = map_decipher_error(openpgp_card::Error::CardStatus(
            StatusBytes::PasswordNotChecked(2),
        ));
        assert!(matches!(
            err,
            Error::Card(CardError::PinIncorrect {
                retries_remaining: 2
            })
        ));

        let err = map_decipher_error(openpgp_card::Error::CardStatus(
            StatusBytes::AuthenticationMethodBlocked,
        ));
        assert!(matches!(err, Error::Card(CardError::PinBlocked)));
    }
}
