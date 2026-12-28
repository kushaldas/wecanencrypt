//! Key upload functionality for smart cards.
//!
//! This module provides functions to upload private keys to an OpenPGP smart card.
//! Uses openpgp-card's key import API for structured key upload with proper
//! algorithm attribute negotiation and TLV encoding.
//!
//! RFC 9980 keys have no representation in the supported card slots.
//! The upload helpers never split a composite key into individual components.
//!
//! # V6 (RFC 9580) certificates cannot be uploaded to any current card
//!
//! V6 keys use 32-byte SHA2-256 fingerprints. OpenPGP Smart Card
//! Application Functional Specification v3.4.1 fingerprint Data Objects
//! (`C4`, `C7`, `C8`, `C9`) are fixed at 20 bytes for SHA-1-based V4
//! fingerprints, and no current firmware stores a 32-byte fingerprint.
//! `upload_via_openpgp_card` enforces this with a `TryInto<[u8; 20]>`
//! on the fingerprint slice, which will reject any V6 cert before any
//! APDU is sent. This is a card-spec limitation, not a wecanencrypt bug.
//!
//! The V6 unit tests in this module's `tests` submodule therefore only
//! drive `extract_key_info` in isolation - they prove the key-material
//! extraction side is correct, so that when the card spec eventually
//! gains a V6 fingerprint DO only the guard and the `[u8; 20]` type
//! will need revisiting. See `future_todo.md`.

use std::cell::RefCell;

use openpgp_card::ocard::crypto::{CardUploadableKey, EccType, PrivateKeyMaterial};
use openpgp_card::ocard::data::{Fingerprint, KeyGenerationTime};
use openpgp_card::Card;
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::internal::{
    subkey_binding_can_authenticate, subkey_binding_can_encrypt, subkey_binding_can_sign,
    verified_usable_secret_subkey_binding_budgeted,
    verified_usable_secret_subkey_binding_matching_budgeted,
};
use pgp::composed::SignedSecretKey;
use pgp::types::{KeyDetails, Password, PlainSecretParams, PublicParams};

use super::types::CardError;

/// Key slot on the card
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardKeySlot {
    /// Signing key slot
    Signing,
    /// Decryption/encryption key slot
    Decryption,
    /// Authentication key slot
    Authentication,
}

impl CardKeySlot {
    fn to_openpgp_key_type(self) -> openpgp_card::ocard::KeyType {
        match self {
            CardKeySlot::Signing => openpgp_card::ocard::KeyType::Signing,
            CardKeySlot::Decryption => openpgp_card::ocard::KeyType::Decryption,
            CardKeySlot::Authentication => openpgp_card::ocard::KeyType::Authentication,
        }
    }
}

/// Which key to upload from a key
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySelection {
    /// Automatically select the best key for the slot (default behavior)
    /// For signing: prefers signing subkey, falls back to primary
    /// For decryption: prefers encryption subkey, falls back to primary
    Auto,
    /// Upload the primary key regardless of subkeys
    Primary,
    /// Upload a subkey by its fingerprint (hex string, case insensitive)
    ByFingerprint,
}

/// Upload a key from a secret key file to a specific card slot.
///
/// # Arguments
///
/// * `secret_key_data` - The secret key file contents (armored or binary)
/// * `key_password` - Password to unlock the secret key (empty for unencrypted keys)
/// * `slot` - Which card slot to upload to
/// * `admin_pin` - The admin PIN for the card
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::upload::{upload_key_to_card, CardKeySlot};
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// upload_key_to_card(&secret_key, b"password", CardKeySlot::Signing, b"12345678", None).unwrap();
/// ```
pub fn upload_key_to_card(
    secret_key_data: &[u8],
    key_password: &[u8],
    slot: CardKeySlot,
    admin_pin: &[u8],
    ident: Option<&str>,
) -> Result<()> {
    let secret_key = parse_secret_key(secret_key_data)?;
    let password = if key_password.is_empty() {
        Password::empty()
    } else {
        Password::from(
            std::str::from_utf8(key_password)
                .map_err(|_| Error::Parse("Password must be valid UTF-8".to_string()))?,
        )
    };

    let key_info = find_key_for_slot(&secret_key, &password, slot)?;
    upload_via_openpgp_card(key_info, slot, admin_pin, ident)
}

/// Upload the PRIMARY key to a specific card slot.
///
/// Use this when you have a key with subkeys but specifically want
/// to upload the primary key (e.g., a primary key with Sign+Certify capabilities).
///
/// # Arguments
///
/// * `secret_key_data` - The secret key file contents (armored or binary)
/// * `key_password` - Password to unlock the secret key (empty for unencrypted keys)
/// * `slot` - Which card slot to upload to
/// * `admin_pin` - The admin PIN for the card
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::upload::{upload_primary_key_to_card, CardKeySlot};
///
/// // Key structure:
/// // - Primary: Ed25519 [S,C] (Sign + Certify)
/// // - Subkey 1: Ed25519 [S] (Sign)
/// // - Subkey 2: CV25519 [E] (Encrypt)
/// // - Subkey 3: Ed25519 [A] (Authenticate)
/// //
/// // This uploads ONLY the primary key to the signing slot
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// upload_primary_key_to_card(&secret_key, b"password", CardKeySlot::Signing, b"12345678", None).unwrap();
/// ```
pub fn upload_primary_key_to_card(
    secret_key_data: &[u8],
    key_password: &[u8],
    slot: CardKeySlot,
    admin_pin: &[u8],
    ident: Option<&str>,
) -> Result<()> {
    let secret_key = parse_secret_key(secret_key_data)?;
    let password = if key_password.is_empty() {
        Password::empty()
    } else {
        Password::from(
            std::str::from_utf8(key_password)
                .map_err(|_| Error::Parse("Password must be valid UTF-8".to_string()))?,
        )
    };

    let key_info = extract_primary_key_info_for_slot(&secret_key, &password, slot)?;
    upload_via_openpgp_card(key_info, slot, admin_pin, ident)
}

/// Upload a specific subkey by fingerprint to a card slot.
///
/// # Arguments
///
/// * `secret_key_data` - The secret key file contents (armored or binary)
/// * `key_password` - Password to unlock the secret key (empty for unencrypted keys)
/// * `fingerprint` - Hex fingerprint of the subkey to upload (case insensitive)
/// * `slot` - Which card slot to upload to
/// * `admin_pin` - The admin PIN for the card
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::card::upload::{upload_subkey_by_fingerprint, CardKeySlot};
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// // Upload a specific subkey by its fingerprint
/// upload_subkey_by_fingerprint(
///     &secret_key,
///     b"password",
///     "5286C32E7C71E14C4C82F9AE0B207108925CB162",
///     CardKeySlot::Signing,
///     b"12345678",
///     None,
/// ).unwrap();
/// ```
pub fn upload_subkey_by_fingerprint(
    secret_key_data: &[u8],
    key_password: &[u8],
    fingerprint: &str,
    slot: CardKeySlot,
    admin_pin: &[u8],
    ident: Option<&str>,
) -> Result<()> {
    let secret_key = parse_secret_key(secret_key_data)?;
    let password = if key_password.is_empty() {
        Password::empty()
    } else {
        Password::from(
            std::str::from_utf8(key_password)
                .map_err(|_| Error::Parse("Password must be valid UTF-8".to_string()))?,
        )
    };

    let key_info = find_subkey_by_fingerprint(&secret_key, &password, fingerprint, slot)?;
    upload_via_openpgp_card(key_info, slot, admin_pin, ident)
}

fn find_subkey_by_fingerprint(
    secret_key: &SignedSecretKey,
    password: &Password,
    fingerprint: &str,
    slot: CardKeySlot,
) -> Result<KeyUploadInfo> {
    crate::internal::validate_live_secret_primary(secret_key)?;
    // Normalize fingerprint (remove spaces, lowercase)
    let fp_normalized: String = fingerprint
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();

    // Check primary key first
    let primary_fp = hex::encode(secret_key.primary_key.fingerprint().as_bytes());
    if primary_fp == fp_normalized {
        return extract_primary_key_info_for_slot(secret_key, password, slot);
    }

    // Search in subkeys using the same binding policy as automatic upload.
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    for subkey in &secret_key.secret_subkeys {
        let subkey_fp = hex::encode(subkey.key.fingerprint().as_bytes());
        if subkey_fp == fp_normalized {
            let Some(binding) = verified_usable_secret_subkey_binding_budgeted(
                secret_key.primary_key.public_key(),
                subkey,
                false,
                &mut policy_budget,
            ) else {
                return Err(Error::Crypto("Subkey has no usable binding".into()));
            };
            let pub_params = subkey.key.public_params();
            let allowed = match slot {
                CardKeySlot::Signing => {
                    is_signing_algorithm(pub_params) && subkey_binding_can_sign(binding)
                }
                CardKeySlot::Authentication => {
                    is_signing_algorithm(pub_params)
                        && (subkey_binding_can_authenticate(binding)
                            || subkey_binding_can_sign(binding))
                }
                CardKeySlot::Decryption => {
                    is_encryption_algorithm(pub_params) && subkey_binding_can_encrypt(binding)
                }
            };
            if !allowed {
                return Err(Error::Crypto(
                    "Subkey is not valid for this card slot".into(),
                ));
            }
            let timestamp = subkey.key.created_at().as_secs();
            let fp_bytes = subkey.key.fingerprint().as_bytes().to_vec();

            return Ok(subkey
                .key
                .unlock(password, |pub_p, priv_key| {
                    extract_key_info(pub_p, priv_key, timestamp, fp_bytes.clone())
                })
                .map_err(|e| Error::Crypto(e.to_string()))??);
        }
    }

    Err(Error::Crypto(format!(
        "No key found with fingerprint: {}",
        fingerprint
    )))
}

fn extract_primary_key_info_for_slot(
    secret_key: &SignedSecretKey,
    password: &Password,
    slot: CardKeySlot,
) -> Result<KeyUploadInfo> {
    crate::internal::validate_live_secret_primary(secret_key)?;
    let params = secret_key.primary_key.public_params();
    let allowed = match slot {
        CardKeySlot::Signing | CardKeySlot::Authentication => is_signing_algorithm(params),
        CardKeySlot::Decryption => is_encryption_algorithm(params),
    };
    if !allowed {
        return Err(Error::Crypto(
            "Primary key is not valid for this card slot".into(),
        ));
    }
    extract_primary_key_info(secret_key, password)
}

// ---------------------------------------------------------------------------
// Internal data structures
// ---------------------------------------------------------------------------

struct KeyUploadInfo {
    fingerprint: Vec<u8>,
    timestamp: u32,
    key_material: KeyMaterial,
}

enum KeyMaterial {
    Ecc {
        scalar: Zeroizing<Vec<u8>>,
        public_key: Vec<u8>,
        oid: Vec<u8>,
        ecc_type: EccType,
    },
    Rsa {
        e: Vec<u8>,
        n: Vec<u8>,
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
        dp1: Zeroizing<Vec<u8>>,
        dq1: Zeroizing<Vec<u8>>,
        pq: Zeroizing<Vec<u8>>,
    },
}

// ---------------------------------------------------------------------------
// openpgp-card trait implementations
// ---------------------------------------------------------------------------

struct UploadableEccKey {
    oid: Vec<u8>,
    private_scalar: Zeroizing<Vec<u8>>,
    public_point: Vec<u8>,
    ecc_type: EccType,
}

impl openpgp_card::ocard::crypto::EccKey for UploadableEccKey {
    fn oid(&self) -> &[u8] {
        &self.oid
    }
    fn private(&self) -> &[u8] {
        &self.private_scalar
    }
    fn public(&self) -> &[u8] {
        &self.public_point
    }
    fn ecc_type(&self) -> EccType {
        self.ecc_type
    }
}

struct UploadableRsaKey {
    e: Vec<u8>,
    n: Vec<u8>,
    p: Zeroizing<Vec<u8>>,
    q: Zeroizing<Vec<u8>>,
    dp1: Zeroizing<Vec<u8>>,
    dq1: Zeroizing<Vec<u8>>,
    pq: Zeroizing<Vec<u8>>,
}

impl openpgp_card::ocard::crypto::RSAKey for UploadableRsaKey {
    fn e(&self) -> &[u8] {
        &self.e
    }
    fn p(&self) -> &[u8] {
        &self.p
    }
    fn q(&self) -> &[u8] {
        &self.q
    }
    fn pq(&self) -> &[u8] {
        &self.pq
    }
    fn dp1(&self) -> &[u8] {
        &self.dp1
    }
    fn dq1(&self) -> &[u8] {
        &self.dq1
    }
    fn n(&self) -> &[u8] {
        &self.n
    }
}

struct UploadableKey {
    material: RefCell<Option<PrivateKeyMaterial>>,
    fp: [u8; 20],
    ts: u32,
}

impl CardUploadableKey for UploadableKey {
    fn private_key(&self) -> std::result::Result<PrivateKeyMaterial, openpgp_card::Error> {
        self.material.borrow_mut().take().ok_or_else(|| {
            openpgp_card::Error::InternalError("Key material already consumed".into())
        })
    }

    fn timestamp(&self) -> KeyGenerationTime {
        self.ts.into()
    }

    fn fingerprint(&self) -> std::result::Result<Fingerprint, openpgp_card::Error> {
        Ok(self.fp.into())
    }
}

// ---------------------------------------------------------------------------
// Upload via openpgp-card
// ---------------------------------------------------------------------------

fn upload_via_openpgp_card(
    key_info: KeyUploadInfo,
    slot: CardKeySlot,
    admin_pin: &[u8],
    ident: Option<&str>,
) -> Result<()> {
    let key_type = slot.to_openpgp_key_type();

    // Build the PrivateKeyMaterial
    let material = match key_info.key_material {
        KeyMaterial::Ecc {
            scalar,
            public_key,
            oid,
            ecc_type,
        } => PrivateKeyMaterial::E(Box::new(UploadableEccKey {
            oid,
            private_scalar: scalar,
            public_point: public_key,
            ecc_type,
        })),
        KeyMaterial::Rsa {
            e,
            n,
            p,
            q,
            dp1,
            dq1,
            pq,
        } => PrivateKeyMaterial::R(Box::new(UploadableRsaKey {
            e,
            n,
            p,
            q,
            dp1,
            dq1,
            pq,
        })),
    };

    // Build the fingerprint array
    let fp: [u8; 20] = key_info
        .fingerprint
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("Fingerprint must be exactly 20 bytes".to_string()))?;

    let uploadable = UploadableKey {
        material: RefCell::new(Some(material)),
        fp,
        ts: key_info.timestamp,
    };

    // Connect to card
    let backend = super::connection::get_card_backend(ident)?;
    let mut card = Card::new(backend)
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;
    let mut tx = card
        .transaction()
        .map_err(|e| Error::Card(CardError::CommunicationError(e.to_string())))?;

    // Verify admin PIN and get admin card - zeroize the intermediate String
    let pin_str = std::str::from_utf8(admin_pin).map_err(|_| {
        Error::Card(CardError::InvalidData(
            "Admin PIN must be valid UTF-8".to_string(),
        ))
    })?;
    let mut pin_owned = pin_str.to_string();
    let pin_secret: SecretString = pin_owned.clone().into();
    zeroize::Zeroize::zeroize(&mut pin_owned);

    let mut admin = tx
        .as_admin_card(pin_secret)
        .map_err(|e| Error::Card(CardError::from(e)))?;

    // Import the key
    admin.import_key(&uploadable, key_type).map_err(|e| {
        Error::Card(CardError::CommunicationError(format!(
            "Key import failed: {}",
            e
        )))
    })?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Key parsing and extraction
// ---------------------------------------------------------------------------

/// Parse a secret key from armored or binary format
fn parse_secret_key(data: &[u8]) -> Result<SignedSecretKey> {
    crate::internal::parse_secret_key(data)
}

/// Find the appropriate key material for the requested slot
fn find_key_for_slot(
    secret_key: &SignedSecretKey,
    password: &Password,
    slot: CardKeySlot,
) -> Result<KeyUploadInfo> {
    crate::internal::validate_live_secret_primary(secret_key)?;
    match slot {
        CardKeySlot::Signing => find_signing_key(secret_key, password),
        CardKeySlot::Authentication => find_authentication_key(secret_key, password),
        CardKeySlot::Decryption => find_encryption_key(secret_key, password),
    }
}

fn find_authentication_key(
    secret_key: &SignedSecretKey,
    password: &Password,
) -> Result<KeyUploadInfo> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    let mut signing_fallback = None;
    for subkey in &secret_key.secret_subkeys {
        let pub_params = subkey.key.public_params();
        if !is_signing_algorithm(pub_params) {
            continue;
        }
        let Some(binding) = verified_usable_secret_subkey_binding_budgeted(
            secret_key.primary_key.public_key(),
            subkey,
            false,
            &mut policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_authenticate(binding) {
            if subkey_binding_can_sign(binding) && signing_fallback.is_none() {
                signing_fallback = Some(subkey);
            }
            continue;
        }
        return unlock_subkey_info(subkey, password);
    }

    // Reuse the already verified candidate and the same operation budget.
    if let Some(subkey) = signing_fallback {
        return unlock_subkey_info(subkey, password);
    }
    find_signing_primary_key(secret_key, password)
}

fn unlock_subkey_info(
    subkey: &pgp::composed::SignedSecretSubKey,
    password: &Password,
) -> Result<KeyUploadInfo> {
    let timestamp = subkey.key.created_at().as_secs();
    let fingerprint = subkey.key.fingerprint().as_bytes().to_vec();
    Ok(subkey
        .key
        .unlock(password, |pub_p, priv_key| {
            extract_key_info(pub_p, priv_key, timestamp, fingerprint.clone())
        })
        .map_err(|e| Error::Crypto(e.to_string()))??)
}

fn is_signing_algorithm(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_)
            | PublicParams::EdDSALegacy(_)
            | PublicParams::Ed25519(_)
            | PublicParams::ECDSA(_)
    )
}

fn is_encryption_algorithm(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_) | PublicParams::ECDH(_) | PublicParams::X25519(_)
    )
}

fn find_signing_key(secret_key: &SignedSecretKey, password: &Password) -> Result<KeyUploadInfo> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    for subkey in &secret_key.secret_subkeys {
        let pub_params = subkey.key.public_params();
        if !is_signing_algorithm(pub_params) {
            continue;
        }
        let Some(binding) = verified_usable_secret_subkey_binding_budgeted(
            secret_key.primary_key.public_key(),
            subkey,
            false,
            &mut policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_sign(binding) {
            continue;
        }

        return unlock_subkey_info(subkey, password);
    }

    find_signing_primary_key(secret_key, password)
}

fn find_signing_primary_key(
    secret_key: &SignedSecretKey,
    password: &Password,
) -> Result<KeyUploadInfo> {
    let primary = &secret_key.primary_key;
    let pub_params = primary.public_params();
    if is_signing_algorithm(pub_params) {
        let timestamp = primary.created_at().as_secs();
        let fingerprint = primary.fingerprint().as_bytes().to_vec();

        let info = primary
            .unlock(password, |pub_p, priv_key| {
                extract_key_info(pub_p, priv_key, timestamp, fingerprint.clone())
            })
            .map_err(|e| Error::Crypto(e.to_string()))??;

        return Ok(info);
    }

    Err(Error::Crypto("No signing-capable key found".to_string()))
}

fn find_encryption_key(secret_key: &SignedSecretKey, password: &Password) -> Result<KeyUploadInfo> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    for subkey in &secret_key.secret_subkeys {
        let pub_params = subkey.key.public_params();
        if !is_encryption_algorithm(pub_params) {
            continue;
        }
        let Some(_binding) = verified_usable_secret_subkey_binding_matching_budgeted(
            secret_key.primary_key.public_key(),
            subkey,
            false,
            &mut policy_budget,
            subkey_binding_can_encrypt,
        ) else {
            continue;
        };

        let timestamp = subkey.key.created_at().as_secs();
        let fingerprint = subkey.key.fingerprint().as_bytes().to_vec();

        let info = subkey
            .key
            .unlock(password, |pub_p, priv_key| {
                extract_key_info(pub_p, priv_key, timestamp, fingerprint.clone())
            })
            .map_err(|e| Error::Crypto(e.to_string()))??;

        return Ok(info);
    }

    let primary = &secret_key.primary_key;
    let pub_params = primary.public_params();
    if is_encryption_algorithm(pub_params) {
        let timestamp = primary.created_at().as_secs();
        let fingerprint = primary.fingerprint().as_bytes().to_vec();

        let info = primary
            .unlock(password, |pub_p, priv_key| {
                extract_key_info(pub_p, priv_key, timestamp, fingerprint.clone())
            })
            .map_err(|e| Error::Crypto(e.to_string()))??;

        return Ok(info);
    }

    Err(Error::Crypto("No encryption-capable key found".to_string()))
}

/// Extract key info from the primary key
fn extract_primary_key_info(
    secret_key: &SignedSecretKey,
    password: &Password,
) -> Result<KeyUploadInfo> {
    let primary = &secret_key.primary_key;
    let timestamp = primary.created_at().as_secs();
    let fingerprint = primary.fingerprint().as_bytes().to_vec();

    primary
        .unlock(password, |pub_p, priv_key| {
            extract_key_info(pub_p, priv_key, timestamp, fingerprint.clone())
        })
        .map_err(|e| Error::Crypto(e.to_string()))?
        .map_err(|e| Error::Crypto(e.to_string()))
}

// OID constants matching openpgp-card's oid module
const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const OID_CV25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];
const OID_NIST_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_NIST_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_NIST_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Normalize a Curve25519 public key to the 33-byte `0x40 || x` form that
/// OpenPGP card firmware requires (spec v3.4.1 §B.5).
///
/// Accepts either a raw 32-byte point or an already-prefixed 33-byte value.
/// Any other length (including the empty slice) is rejected with a clear
/// error instead of silently producing a malformed value that the card
/// would later reject with an opaque `SW 6A80`.
fn ensure_curve25519_card_public_key_format(public_key: &[u8]) -> pgp::errors::Result<Vec<u8>> {
    match public_key {
        [0x40, rest @ ..] if rest.len() == 32 => Ok(public_key.to_vec()),
        raw if raw.len() == 32 => {
            let mut prefixed = Vec::with_capacity(33);
            prefixed.push(0x40);
            prefixed.extend_from_slice(raw);
            Ok(prefixed)
        }
        _ => Err(format!(
            "invalid Curve25519 public key: expected 32 raw bytes or 33 bytes with 0x40 prefix, got {} bytes",
            public_key.len()
        )
        .into()),
    }
}

/// Format an RSA CRT component to the fixed half-modulus byte width expected by
/// the OpenPGP smart-card template.
///
/// Components shorter than `field_len` are left-padded with zeros; components
/// longer than `field_len` are trimmed only when all excess leading bytes are
/// zero.
fn rsa_card_field(
    value: &rsa::BoxedUint,
    field_len: usize,
) -> pgp::errors::Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(value.to_be_bytes().into_vec());
    if bytes.len() <= field_len {
        let mut padded = Zeroizing::new(vec![0u8; field_len]);
        let offset = field_len - bytes.len();
        padded[offset..].copy_from_slice(&bytes);
        return Ok(padded);
    }
    let (padding, field) = bytes.split_at(bytes.len() - field_len);
    if padding.iter().any(|&byte| byte != 0) {
        return Err("RSA component exceeds the card field width"
            .to_string()
            .into());
    }
    Ok(Zeroizing::new(field.to_vec()))
}

fn extract_key_info(
    pub_params: &PublicParams,
    priv_params: &PlainSecretParams,
    timestamp: u32,
    fingerprint: Vec<u8>,
) -> pgp::errors::Result<KeyUploadInfo> {
    match (pub_params, priv_params) {
        // Ed25519 (legacy v4 and modern v6)
        (
            PublicParams::EdDSALegacy(ed_pub),
            PlainSecretParams::EdDSALegacy(pgp::crypto::eddsa_legacy::SecretKey::Ed25519(ed_priv)),
        ) => {
            use pgp::types::EddsaLegacyPublicParams;
            let public_key = match ed_pub {
                EddsaLegacyPublicParams::Ed25519 { key } => {
                    ensure_curve25519_card_public_key_format(key.as_bytes())?
                }
                _ => return Err("Unsupported EdDSA curve for card".to_string().into()),
            };
            Ok(KeyUploadInfo {
                fingerprint,
                timestamp,
                key_material: KeyMaterial::Ecc {
                    scalar: Zeroizing::new(ed_priv.to_bytes().to_vec()),
                    public_key,
                    oid: OID_ED25519.to_vec(),
                    ecc_type: EccType::EdDSA,
                },
            })
        }
        (PublicParams::Ed25519(ed_pub), PlainSecretParams::Ed25519(ed_priv)) => Ok(KeyUploadInfo {
            fingerprint,
            timestamp,
            key_material: KeyMaterial::Ecc {
                scalar: Zeroizing::new(ed_priv.to_bytes().to_vec()),
                public_key: ensure_curve25519_card_public_key_format(ed_pub.key.as_bytes())?,
                oid: OID_ED25519.to_vec(),
                ecc_type: EccType::EdDSA,
            },
        }),
        (PublicParams::X25519(x25519_pub), PlainSecretParams::X25519(x25519_priv)) => {
            let scalar_le = x25519_priv.as_bytes();
            let scalar_be: Vec<u8> = scalar_le.iter().rev().copied().collect();

            Ok(KeyUploadInfo {
                fingerprint,
                timestamp,
                key_material: KeyMaterial::Ecc {
                    scalar: Zeroizing::new(scalar_be),
                    public_key: ensure_curve25519_card_public_key_format(
                        x25519_pub.key.as_bytes(),
                    )?,
                    oid: OID_CV25519.to_vec(),
                    ecc_type: EccType::ECDH,
                },
            })
        }
        // ECDH (Cv25519 and NIST curves)
        (PublicParams::ECDH(ecdh_pub), PlainSecretParams::ECDH(ecdh_priv)) => {
            use pgp::types::EcdhPublicParamsCurve;
            match &ecdh_pub.curve_params {
                EcdhPublicParamsCurve::Curve25519Legacy { p, .. } => {
                    // CV25519 scalar: rpgp stores little-endian, card expects big-endian
                    let scalar_le = ecdh_priv.to_bytes();
                    let scalar_be: Vec<u8> = scalar_le.iter().rev().copied().collect();
                    Ok(KeyUploadInfo {
                        fingerprint,
                        timestamp,
                        key_material: KeyMaterial::Ecc {
                            scalar: Zeroizing::new(scalar_be),
                            public_key: ensure_curve25519_card_public_key_format(p.as_bytes())?,
                            oid: OID_CV25519.to_vec(),
                            ecc_type: EccType::ECDH,
                        },
                    })
                }
                EcdhPublicParamsCurve::P256 { p, .. } => Ok(KeyUploadInfo {
                    fingerprint,
                    timestamp,
                    key_material: KeyMaterial::Ecc {
                        scalar: Zeroizing::new(ecdh_priv.to_bytes()),
                        public_key: p.to_sec1_bytes().to_vec(),
                        oid: OID_NIST_P256.to_vec(),
                        ecc_type: EccType::ECDH,
                    },
                }),
                EcdhPublicParamsCurve::P384 { p, .. } => Ok(KeyUploadInfo {
                    fingerprint,
                    timestamp,
                    key_material: KeyMaterial::Ecc {
                        scalar: Zeroizing::new(ecdh_priv.to_bytes()),
                        public_key: p.to_sec1_bytes().to_vec(),
                        oid: OID_NIST_P384.to_vec(),
                        ecc_type: EccType::ECDH,
                    },
                }),
                EcdhPublicParamsCurve::P521 { p, .. } => Ok(KeyUploadInfo {
                    fingerprint,
                    timestamp,
                    key_material: KeyMaterial::Ecc {
                        scalar: Zeroizing::new(ecdh_priv.to_bytes()),
                        public_key: p.to_sec1_bytes().to_vec(),
                        oid: OID_NIST_P521.to_vec(),
                        ecc_type: EccType::ECDH,
                    },
                }),
                _ => Err("Unsupported ECDH curve for card".to_string().into()),
            }
        }
        // RSA
        (PublicParams::RSA(rsa_pub), PlainSecretParams::RSA(rsa_priv)) => {
            use rsa::traits::{PrivateKeyParts, PublicKeyParts};

            let rsa_key =
                crate::internal::rsa_private_key(rsa_pub, rsa_priv).map_err(|e| e.to_string())?;
            let [p, q] = rsa_key.primes() else {
                return Err("Card upload requires two RSA primes".to_string().into());
            };
            let field_len = rsa_key.size() / 2;
            let dp1 = rsa_key.dp().ok_or_else(|| String::from("Missing dp1"))?;
            let dq1 = rsa_key.dq().ok_or_else(|| String::from("Missing dq1"))?;
            let pq = rsa_key
                .qinv()
                .ok_or_else(|| String::from("Missing qinv"))?
                .retrieve();

            Ok(KeyUploadInfo {
                fingerprint,
                timestamp,
                key_material: KeyMaterial::Rsa {
                    e: rsa_pub.key.e_bytes().into_vec(),
                    n: rsa_pub.key.n_bytes().into_vec(),
                    p: rsa_card_field(p, field_len)?,
                    q: rsa_card_field(q, field_len)?,
                    dp1: rsa_card_field(dp1, field_len)?,
                    dq1: rsa_card_field(dq1, field_len)?,
                    pq: rsa_card_field(&pq, field_len)?,
                },
            })
        }
        // ECDSA (NIST curves)
        (PublicParams::ECDSA(ecdsa_pub), PlainSecretParams::ECDSA(ecdsa_priv)) => {
            use pgp::types::EcdsaPublicParams;
            match ecdsa_pub {
                EcdsaPublicParams::P256 { key } => {
                    use p256::elliptic_curve::sec1::ToSec1Point;
                    Ok(KeyUploadInfo {
                        fingerprint,
                        timestamp,
                        key_material: KeyMaterial::Ecc {
                            scalar: Zeroizing::new(ecdsa_priv.to_bytes()),
                            public_key: key.to_sec1_point(false).as_bytes().to_vec(),
                            oid: OID_NIST_P256.to_vec(),
                            ecc_type: EccType::ECDSA,
                        },
                    })
                }
                EcdsaPublicParams::P384 { key } => {
                    use p384::elliptic_curve::sec1::ToSec1Point;
                    Ok(KeyUploadInfo {
                        fingerprint,
                        timestamp,
                        key_material: KeyMaterial::Ecc {
                            scalar: Zeroizing::new(ecdsa_priv.to_bytes()),
                            public_key: key.to_sec1_point(false).as_bytes().to_vec(),
                            oid: OID_NIST_P384.to_vec(),
                            ecc_type: EccType::ECDSA,
                        },
                    })
                }
                EcdsaPublicParams::P521 { key } => {
                    use p521::elliptic_curve::sec1::ToSec1Point;
                    Ok(KeyUploadInfo {
                        fingerprint,
                        timestamp,
                        key_material: KeyMaterial::Ecc {
                            scalar: Zeroizing::new(ecdsa_priv.to_bytes()),
                            public_key: key.to_sec1_point(false).as_bytes().to_vec(),
                            oid: OID_NIST_P521.to_vec(),
                            ecc_type: EccType::ECDSA,
                        },
                    })
                }
                _ => Err("Unsupported ECDSA curve for card".to_string().into()),
            }
        }
        _ => Err("Unsupported key type for card upload".to_string().into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSWORD: &str = "card-upload-test";

    #[test]
    fn rsa_card_fields_preserve_half_modulus_width() {
        let secret = pgp::crypto::rsa::SecretKey::generate(&mut rand::rng(), 2048).unwrap();
        let public = PublicParams::RSA((&secret).into());
        let info = extract_key_info(&public, &PlainSecretParams::RSA(secret), 0, vec![]).unwrap();
        let KeyMaterial::Rsa {
            n,
            p,
            q,
            dp1,
            dq1,
            pq,
            ..
        } = info.key_material
        else {
            panic!("expected RSA key material");
        };
        for component in [p, q, dp1, dq1, pq] {
            assert_eq!(component.len(), n.len() / 2);
        }
    }

    #[test]
    fn rsa_card_field_left_pads_short_components_without_panicking() {
        // BoxedUint serializes whole machine limbs. Derive the target widths
        // from the actual encoding so both cases run on 32- and 64-bit hosts.
        let value = rsa::BoxedUint::from_be_slice(&[0xAB, 0xCD], 16).unwrap();
        let encoded = value.to_be_bytes();
        let padded = rsa_card_field(&value, encoded.len() + 2).unwrap();
        assert_eq!(&padded[..2], &[0, 0]);
        assert_eq!(&padded[2..], encoded.as_ref());

        let exact = rsa_card_field(&value, encoded.len()).unwrap();
        assert_eq!(exact.as_slice(), encoded.as_ref());

        // Wider buffer with zero leading padding trims cleanly to field_len.
        let wide_zero = rsa::BoxedUint::from_be_slice(&[0, 0, 0x12, 0x34], 32).unwrap();
        let trimmed = rsa_card_field(&wide_zero, 2).unwrap();
        assert_eq!(&*trimmed, &[0x12, 0x34]);

        // Wider buffer with non-zero leading bytes is rejected cleanly.
        let too_wide = rsa::BoxedUint::from_be_slice(&[0x01, 0x00, 0x12, 0x34], 32).unwrap();
        assert!(rsa_card_field(&too_wide, 2).is_err());
    }

    fn dt(year: i16, month: i8, day: i8) -> jiff::Timestamp {
        jiff::civil::date(year, month, day)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp()
    }

    /// Exercise slot selection without connecting to a card or sending APDUs.
    #[cfg(feature = "pqc")]
    #[test]
    fn composite_keys_have_no_card_representation() {
        let key =
            parse_secret_key(include_bytes!("../../tests/files/rfc9980/a3-secret.asc")).unwrap();
        for slot in [
            CardKeySlot::Signing,
            CardKeySlot::Authentication,
            CardKeySlot::Decryption,
        ] {
            assert!(find_key_for_slot(&key, &Password::empty(), slot).is_err());
        }
        assert!(extract_primary_key_info(&key, &Password::empty()).is_err());
    }

    fn expired_subkey_secret_key() -> SignedSecretKey {
        let key = crate::create_key(
            TEST_PASSWORD,
            &["Card Upload <card-upload@example.com>"],
            crate::CipherSuite::Cv25519,
            Some(dt(2010, 1, 1)),
            None,
            Some(dt(2011, 1, 1)),
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .expect("create key with expired subkeys");
        parse_secret_key(&key.secret_key).expect("parse generated secret key")
    }

    fn v6_fixture_secret_key() -> SignedSecretKey {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/v6/alice_v6_cv25519modern_sec.asc");
        let secret = std::fs::read(path).expect("read V6 fixture secret key");
        parse_secret_key(&secret).expect("parse V6 fixture secret key")
    }

    #[test]
    fn v6_ed25519_card_upload_uses_prefixed_public_key() {
        let secret_key = v6_fixture_secret_key();
        let password = Password::from("v6-fixture-password");

        let key_info = extract_primary_key_info(&secret_key, &password).expect("extract primary");

        match key_info.key_material {
            KeyMaterial::Ecc {
                public_key,
                oid,
                ecc_type,
                ..
            } => {
                assert_eq!(ecc_type, EccType::EdDSA);
                assert_eq!(oid, OID_ED25519);
                assert_eq!(public_key.len(), 33);
                assert_eq!(public_key[0], 0x40);
            }
            KeyMaterial::Rsa { .. } => panic!("expected ECC key material"),
        }
    }

    #[test]
    fn v6_x25519_card_upload_is_supported_and_prefixed() {
        let secret_key = v6_fixture_secret_key();
        let password = Password::from("v6-fixture-password");

        let key_info = find_encryption_key(&secret_key, &password).expect("extract encryption key");

        match key_info.key_material {
            KeyMaterial::Ecc {
                public_key,
                oid,
                ecc_type,
                ..
            } => {
                assert_eq!(ecc_type, EccType::ECDH);
                assert_eq!(oid, OID_CV25519);
                assert_eq!(public_key.len(), 33);
                assert_eq!(public_key[0], 0x40);
            }
            KeyMaterial::Rsa { .. } => panic!("expected ECC key material"),
        }
    }

    /// Regression test for the legacy `PublicParams::ECDH(EcdhPublicParamsCurve::Curve25519Legacy)`
    /// arm. The V6 tests above cover the raw-packet `PublicParams::Ed25519` /
    /// `PublicParams::X25519` paths; this one drives the older MPI-based
    /// V4 representation used by `CipherSuite::Cv25519` (as opposed to
    /// `Cv25519Modern`). The 0x40 prefix fix must apply here too -
    /// otherwise strict firmware (opcard-rs >= 1.5) rejects the import.
    #[test]
    fn v4_cv25519_legacy_encryption_subkey_is_prefixed() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/files/card_keys/5286C32E7C71E14C4C82F9AE0B207108925CB162.sec");
        let secret = std::fs::read(path).expect("read V4 Cv25519 fixture");
        let secret_key = parse_secret_key(&secret).expect("parse V4 Cv25519 fixture");
        let password = Password::from("redhat");

        let key_info = find_encryption_key(&secret_key, &password).expect("extract encryption key");

        match key_info.key_material {
            KeyMaterial::Ecc {
                public_key,
                oid,
                ecc_type,
                ..
            } => {
                assert_eq!(ecc_type, EccType::ECDH);
                assert_eq!(oid, OID_CV25519);
                assert_eq!(public_key.len(), 33);
                assert_eq!(public_key[0], 0x40);
            }
            KeyMaterial::Rsa { .. } => panic!("expected ECC key material"),
        }
    }

    #[test]
    fn auto_upload_decryption_skips_expired_encryption_subkey() {
        let secret_key = expired_subkey_secret_key();
        let password = Password::from(TEST_PASSWORD);

        let err = match find_encryption_key(&secret_key, &password) {
            Ok(_) => panic!("expired encryption subkey was selected for upload"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::Crypto(ref msg) if msg.contains("No encryption-capable key found")),
            "expired encryption subkey must not be selected for upload: {err:?}"
        );
    }

    #[test]
    fn signing_only_rsa_does_not_exhaust_decryption_upload_budget() {
        use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{KeyDetails, Timestamp};

        let generated = crate::create_key(
            "",
            &["Card RSA <card-rsa@example.org>"],
            crate::CipherSuite::Rsa2k,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let mut secret = parse_secret_key(&generated.secret_key).unwrap();
        let mut signing = secret
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures[0].key_flags().sign())
            .unwrap()
            .clone();
        let mut encryption = secret
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures[0].key_flags().encrypt_comms())
            .unwrap()
            .clone();

        let mut backsig_cfg =
            SignatureConfig::from_key(&mut rand::rng(), &encryption.key, SignatureType::KeyBinding)
                .unwrap();
        backsig_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                encryption.key.fingerprint(),
            ))
            .unwrap(),
        ];
        let backsig = backsig_cfg
            .sign_primary_key_binding(
                &encryption.key,
                encryption.key.public_key(),
                &Password::empty(),
                secret.primary_key.public_key(),
            )
            .unwrap();

        let bind = |subkey: &pgp::packet::PublicSubkey, flags: KeyFlags, backsigs: Vec<_>| {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &secret.primary_key,
                SignatureType::SubkeyBinding,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    secret.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            ];
            for backsig in backsigs {
                cfg.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig)))
                        .unwrap(),
                );
            }
            cfg.sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                subkey,
            )
            .unwrap()
        };

        let mut signing_flags = KeyFlags::default();
        signing_flags.set_sign(true);
        signing.signatures = vec![bind(
            signing.key.public_key(),
            signing_flags,
            std::iter::repeat_n(backsig.clone(), 32).collect(),
        )];
        let mut encryption_flags = KeyFlags::default();
        encryption_flags.set_sign(true);
        encryption_flags.set_encrypt_comms(true);
        encryption.signatures = vec![bind(
            encryption.key.public_key(),
            encryption_flags,
            vec![backsig],
        )];
        let expected = encryption.key.fingerprint().as_bytes().to_vec();
        secret.secret_subkeys = vec![signing, encryption];

        let selected = find_encryption_key(&secret, &Password::empty()).unwrap();
        assert_eq!(selected.fingerprint, expected);
    }

    #[test]
    fn auto_upload_signing_skips_expired_signing_subkey() {
        let secret_key = expired_subkey_secret_key();
        let password = Password::from(TEST_PASSWORD);
        let expired_signing_fp = secret_key
            .secret_subkeys
            .iter()
            .find(|subkey| subkey.signatures.iter().any(|sig| sig.key_flags().sign()))
            .map(|subkey| subkey.key.fingerprint().as_bytes().to_vec())
            .expect("generated key has a signing subkey");

        let key_info = find_signing_key(&secret_key, &password).expect("extract signing key");

        assert_ne!(
            key_info.fingerprint, expired_signing_fp,
            "expired signing subkey must not be selected for upload"
        );
    }

    /// The validator rejects inputs that are not exactly 32 raw bytes or
    /// 33 bytes with a `0x40` prefix, instead of silently manufacturing an
    /// invalid point that would later surface as an opaque `SW 6A80` on
    /// the card.
    #[test]
    fn ensure_curve25519_card_public_key_format_rejects_bad_lengths() {
        assert!(ensure_curve25519_card_public_key_format(&[]).is_err());
        assert!(ensure_curve25519_card_public_key_format(&[0x40]).is_err());
        assert!(ensure_curve25519_card_public_key_format(&[0u8; 31]).is_err());
        assert!(ensure_curve25519_card_public_key_format(&[0u8; 34]).is_err());
    }

    #[test]
    fn ensure_curve25519_card_public_key_format_accepts_raw_and_prefixed() {
        let raw = [1u8; 32];
        let out = ensure_curve25519_card_public_key_format(&raw).unwrap();
        assert_eq!(out.len(), 33);
        assert_eq!(out[0], 0x40);
        assert_eq!(&out[1..], &raw[..]);

        let mut prefixed = vec![0x40];
        prefixed.extend_from_slice(&[2u8; 32]);
        let out = ensure_curve25519_card_public_key_format(&prefixed).unwrap();
        assert_eq!(out, prefixed);
    }

    #[test]
    fn upload_by_fingerprint_and_auto_select_support_authentication_subkey() {
        let key = crate::create_key(
            TEST_PASSWORD,
            &["Card Auth <card-auth@example.com>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .expect("create key with all subkeys");
        let secret_key = parse_secret_key(&key.secret_key).expect("parse generated secret key");
        let password = Password::from(TEST_PASSWORD);

        let auth_sub = secret_key
            .secret_subkeys
            .iter()
            .find(|sk| {
                sk.signatures
                    .iter()
                    .any(|sig| sig.key_flags().authentication() && !sig.key_flags().sign())
            })
            .expect("dedicated authentication subkey");
        let enc_sub = secret_key
            .secret_subkeys
            .iter()
            .find(|sk| {
                sk.signatures
                    .iter()
                    .any(|sig| sig.key_flags().encrypt_comms())
            })
            .expect("encryption subkey");

        let auth_fp_bytes = auth_sub.key.fingerprint().as_bytes().to_vec();
        let auth_fp_hex = hex::encode(&auth_fp_bytes);
        let enc_fp_hex = hex::encode(enc_sub.key.fingerprint().as_bytes());

        // Uploading a dedicated authentication subkey to Authentication slot succeeds.
        let by_fp = find_subkey_by_fingerprint(
            &secret_key,
            &password,
            &auth_fp_hex,
            CardKeySlot::Authentication,
        )
        .expect("authentication subkey must be allowed for Authentication slot");
        assert_eq!(by_fp.fingerprint, auth_fp_bytes);

        // Automatic Authentication slot selection picks the dedicated auth subkey.
        let auto_auth = find_key_for_slot(&secret_key, &password, CardKeySlot::Authentication)
            .expect("auto selection must find authentication subkey");
        assert_eq!(auto_auth.fingerprint, auth_fp_bytes);

        // Mismatched slots are rejected cleanly.
        assert!(find_subkey_by_fingerprint(
            &secret_key,
            &password,
            &auth_fp_hex,
            CardKeySlot::Signing,
        )
        .is_err());
        assert!(find_subkey_by_fingerprint(
            &secret_key,
            &password,
            &auth_fp_hex,
            CardKeySlot::Decryption,
        )
        .is_err());
        assert!(find_subkey_by_fingerprint(
            &secret_key,
            &password,
            &enc_fp_hex,
            CardKeySlot::Authentication,
        )
        .is_err());
    }

    #[test]
    fn primary_upload_rejects_incompatible_slot_before_card_access() {
        let key = crate::create_key(
            "",
            &["Card Primary <primary@example.org>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let secret = parse_secret_key(&key.secret_key).unwrap();
        let primary_fp = hex::encode(secret.primary_key.fingerprint().as_bytes());
        let slot = CardKeySlot::Decryption;

        assert!(matches!(
            extract_primary_key_info_for_slot(&secret, &Password::empty(), slot),
            Err(Error::Crypto(message)) if message.contains("not valid for this card slot")
        ));
        assert!(matches!(
            upload_primary_key_to_card(&key.secret_key, b"", slot, b"12345678", None),
            Err(Error::Crypto(message)) if message.contains("not valid for this card slot")
        ));
        assert!(matches!(
            upload_subkey_by_fingerprint(
                &key.secret_key,
                b"",
                &primary_fp,
                slot,
                b"12345678",
                None,
            ),
            Err(Error::Crypto(message)) if message.contains("not valid for this card slot")
        ));
    }

    #[test]
    fn card_upload_rejects_revoked_or_expired_primary_before_card_access() {
        let key = crate::create_key(
            "",
            &["Card Policy <card-policy@example.org>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let revoked = crate::revoke_key(&key.secret_key, "").unwrap();
        let revoked = parse_secret_key(&revoked).unwrap();
        let primary_fp = hex::encode(revoked.primary_key.fingerprint().as_bytes());
        assert!(matches!(
            find_key_for_slot(&revoked, &Password::empty(), CardKeySlot::Signing),
            Err(Error::KeyRevoked)
        ));
        assert!(matches!(
            find_subkey_by_fingerprint(
                &revoked,
                &Password::empty(),
                &primary_fp,
                CardKeySlot::Signing,
            ),
            Err(Error::KeyRevoked)
        ));

        let created = jiff::civil::date(2020, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let expired = jiff::civil::date(2021, 1, 1)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        let key = crate::create_key(
            "",
            &["Expired <expired@example.org>"],
            crate::CipherSuite::Cv25519,
            Some(created),
            Some(expired),
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let expired = parse_secret_key(&key.secret_key).unwrap();
        assert!(matches!(
            find_key_for_slot(&expired, &Password::empty(), CardKeySlot::Signing),
            Err(Error::KeyExpired)
        ));
        assert!(matches!(
            extract_primary_key_info_for_slot(&expired, &Password::empty(), CardKeySlot::Signing,),
            Err(Error::KeyExpired)
        ));
    }

    #[test]
    fn card_upload_rejects_v4_primary_with_only_expired_self_certification() {
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{ExpirationDuration, KeyDetails, Tag, Timestamp};

        let created = jiff::Timestamp::now()
            .checked_sub(jiff::Span::new().hours(2))
            .unwrap();
        let generated = crate::create_key(
            "",
            &["Card Expired <card-expired@example.org>"],
            crate::CipherSuite::Cv25519,
            Some(created),
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let mut secret = parse_secret_key(&generated.secret_key).unwrap();
        let mut config = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created.as_second() as u32 + 60,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::SignatureExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZeroU32::new(60).unwrap()),
            ))
            .unwrap(),
        ];
        let cert = config
            .sign_certification(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &secret.details.users[0].id,
            )
            .unwrap();
        secret.details.users[0].signatures = vec![cert];

        assert!(matches!(
            find_key_for_slot(&secret, &Password::empty(), CardKeySlot::Signing),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            extract_primary_key_info_for_slot(&secret, &Password::empty(), CardKeySlot::Signing),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn authentication_fallback_uses_one_backsig_budget() {
        use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{KeyDetails, Timestamp};

        let alice = crate::create_key(
            "",
            &["Alice <alice@example.org>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let bob = crate::create_key(
            "",
            &["Bob <bob@example.org>"],
            crate::CipherSuite::Cv25519,
            None,
            None,
            None,
            crate::SubkeyFlags::all(),
            false,
            true,
        )
        .unwrap();
        let mut secret = parse_secret_key(&alice.secret_key).unwrap();
        let bob_secret = parse_secret_key(&bob.secret_key).unwrap();
        let sign_sub = secret
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures.iter().any(|sig| sig.key_flags().sign()))
            .unwrap();
        let sign_pub = sign_sub.key.public_key().clone();
        let sign_fp = sign_sub.key.fingerprint().as_bytes().to_vec();
        let valid = crate::internal::subkey_binding_embedded_signatures(&sign_sub.signatures[0])
            .next()
            .unwrap()
            .clone();
        let bob_sign_sub = bob_secret
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures.iter().any(|sig| sig.key_flags().sign()))
            .unwrap();
        let bogus =
            crate::internal::subkey_binding_embedded_signatures(&bob_sign_sub.signatures[0])
                .next()
                .unwrap()
                .clone();

        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        for backsig in std::iter::repeat_n(bogus, 31).chain(std::iter::once(valid)) {
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig))).unwrap(),
            );
        }
        let binding = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                &sign_pub,
            )
            .unwrap();
        secret
            .secret_subkeys
            .retain(|sub| sub.key.public_key() == &sign_pub);
        secret.secret_subkeys[0].signatures = vec![binding];

        crate::internal::reset_policy_backsig_verify_calls();
        let selected = find_authentication_key(&secret, &Password::empty()).unwrap();
        assert_eq!(selected.fingerprint, sign_fp);
        assert_eq!(
            crate::internal::policy_backsig_verify_calls(),
            crate::internal::MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS
        );
    }
}
