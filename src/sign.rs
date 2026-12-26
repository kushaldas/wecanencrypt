//! OpenPGP signing helpers.
//!
//! This module creates inline signed messages, cleartext signatures, detached
//! signatures, and file signatures from armored or binary secret certificate
//! bytes. By default signing prefers a valid signing subkey; the
//! `*_with_primary_key` variants force use of the primary key when a protocol
//! needs that exact issuer.
//!
//! The selected hash algorithm is derived from the signing key type: for
//! example P-384 uses SHA-384 and Ed25519 uses SHA-256. Detached signatures can
//! opt into a specific hash with [`sign_bytes_detached_with_hash`].

use std::io::Cursor;
use std::path::Path;

use pgp::composed::{
    CleartextSignedMessage, DetachedSignature, MessageBuilder, SignedSecretKey, SignedSecretSubKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::{KeyDetails, Password, PublicParams};
use rand::rng;

use crate::error::{Error, Result};
use crate::internal::{
    can_secret_primary_sign, parse_secret_key, subkey_binding_can_sign,
    validate_secret_signing_usage, verified_usable_secret_subkey_binding_budgeted, SigningKeyUsage,
};

/// Select appropriate hash algorithm based on public key params.
/// ECDSA keys require hash algorithms that match or exceed their security level.
pub(crate) fn select_hash_for_params(params: &PublicParams) -> HashAlgorithm {
    match params {
        PublicParams::ECDSA(ecdsa) => {
            // Match hash size to curve size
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
        // rPGP selects SHA3-256 or SHA3-512 for RFC 9980 signatures.
        _ => params.hash_alg(),
    }
}

/// Find the best signing subkey: valid, non-revoked, non-expired, with sign flag.
///
/// When multiple signing subkeys are valid, the most recently created one is
/// preferred (e.g. after key rotation the newest subkey should be used).
pub(crate) fn find_signing_subkey(secret_key: &SignedSecretKey) -> Option<&SignedSecretSubKey> {
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    find_signing_subkey_budgeted(secret_key, &mut policy_budget)
}

/// Select a signing subkey while sharing the caller's binding and
/// back-signature verification budgets.
pub(crate) fn find_signing_subkey_budgeted<'a>(
    secret_key: &'a SignedSecretKey,
    policy_budget: &mut crate::internal::PolicyVerifyBudget,
) -> Option<&'a SignedSecretSubKey> {
    let mut best: Option<&SignedSecretSubKey> = None;

    for subkey in &secret_key.secret_subkeys {
        let Some(binding) = verified_usable_secret_subkey_binding_budgeted(
            secret_key.primary_key.public_key(),
            subkey,
            false,
            policy_budget,
        ) else {
            continue;
        };
        if !subkey_binding_can_sign(binding) {
            continue;
        }

        // Prefer the most recently created signing subkey
        let dominated = match best {
            Some(prev) => subkey.key.created_at() > prev.key.created_at(),
            None => true,
        };
        if dominated {
            best = Some(subkey);
        }
    }
    best
}

/// Verify that a passphrase unlocks the primary secret key without
/// performing a sign or decrypt round-trip.
///
/// The S2K KDF and the secret-key-packet decryption do run as part of
/// `unlock` - those are the cheapest crypto bits and are exactly what
/// proves the passphrase correct. What this function explicitly skips
/// is producing a signature or decrypting message data with the
/// unlocked key.
///
/// Useful for daemons (tumpa-cli agent, Tumpa Mail XPC service) that
/// just received a freshly-typed passphrase from a pinentry frontend
/// and want to validate it before broadcasting it as cached.
///
/// Implementation: parses the secret key bytes, then calls
/// `pgp::SignedSecretKey::primary_key.unlock(password, |_, _| Ok(()))`.
/// The closure returns immediately, so we exercise only the
/// passphrase-driven secret-packet decrypt step.
///
/// # Errors
///
/// * `Error::Parse` - secret key bytes do not parse.
/// * `Error::Crypto` - the passphrase did not unlock the secret-key
///   packet (wrong passphrase, or a corrupted key).
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{create_key_simple, verify_software_passphrase};
///
/// let key = create_key_simple("password", &["Alice <a@example.com>"]).unwrap();
/// assert!(verify_software_passphrase(&key.secret_key, "password").is_ok());
/// assert!(verify_software_passphrase(&key.secret_key, "wrong").is_err());
/// ```
pub fn verify_software_passphrase(secret_key: &[u8], password: &str) -> Result<()> {
    let secret_key = parse_secret_key(secret_key)?;
    let password_obj: Password = password.into();
    let unlock_err =
        |e: pgp::errors::Error| Error::Crypto(format!("primary-key unlock failed: {e}"));
    secret_key
        .primary_key
        .unlock(&password_obj, |_pub_params, _plain| Ok(()))
        .map_err(unlock_err)?
        .map_err(unlock_err)?;
    Ok(())
}

/// Sign bytes with an inline binary signature.
///
/// Creates an OpenPGP signed message that includes both the signature and
/// the original data. The recipient can verify and extract the original message.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - The data to sign
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The signed message containing both the signature and the original data.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{create_key_simple, sign_bytes, verify_bytes, get_pub_key};
///
/// let key = create_key_simple("password", &["Alice <alice@example.com>"]).unwrap();
/// let public_key = get_pub_key(&key.secret_key).unwrap();
///
/// // Sign a message
/// let signed = sign_bytes(&key.secret_key, b"Important message", "password").unwrap();
///
/// // Verify it
/// let valid = verify_bytes(public_key.as_bytes(), &signed).unwrap();
/// assert!(valid);
/// ```
pub fn sign_bytes(secret_key: &[u8], data: &[u8], password: &str) -> Result<Vec<u8>> {
    sign_bytes_internal(secret_key, data, password, false, false)
}

/// Sign bytes with a binary signature, forcing use of the primary key.
///
/// Like [`sign_bytes`], but always uses the primary key for signing even when
/// a signing subkey is available. Useful when you need the signature to come
/// from the primary key specifically (e.g., for certification-level trust).
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - The data to sign
/// * `password` - Password to unlock the secret key
///
/// # Example
/// ```no_run
/// use wecanencrypt::{create_key, sign_bytes_with_primary_key, CipherSuite, SubkeyFlags};
///
/// let key = create_key(
///     "password",
///     &["Alice <alice@example.com>"],
///     CipherSuite::Cv25519,
///     None,
///     None,
///     None,
///     SubkeyFlags::signing_only(),
///     true,
///     true,
/// ).unwrap();
///
/// let signed = sign_bytes_with_primary_key(&key.secret_key, b"primary signed", "password").unwrap();
/// assert!(!signed.is_empty());
/// ```
pub fn sign_bytes_with_primary_key(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    sign_bytes_internal(secret_key, data, password, false, true)
}

/// Validate UTF-8 before signing and consume one optional leading UTF-8 BOM.
///
/// Encoding conversion belongs to the caller. Lossy decoding could produce a
/// valid signature over replacement characters that the caller never supplied.
pub(crate) fn validate_cleartext(data: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(data).map_err(|_| {
        Error::InvalidInput(
            "Cleartext signing requires UTF-8 input. Convert the file to UTF-8 or use a detached signature.".into(),
        )
    })?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

/// Sign bytes with a cleartext signature.
///
/// Creates a cleartext signed message where the original text remains
/// human-readable with the signature appended. Useful for email and text files.
/// Accepts UTF-8 and removes one optional leading byte order mark (BOM).
/// Convert UTF-16 files to UTF-8 first, or use [`sign_bytes_detached`] to
/// sign the exact input bytes.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - UTF-8 text
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The cleartext signed message (text remains visible).
///
/// # Errors
/// Returns [`Error::InvalidInput`] if the input is not valid UTF-8.
/// Key parsing, signing authorization, and signing failures also return errors.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{create_key_simple, sign_bytes_cleartext};
///
/// let key = create_key_simple("password", &["Alice <alice@example.com>"]).unwrap();
///
/// let signed = sign_bytes_cleartext(&key.secret_key, b"Hello, World!", "password").unwrap();
/// // The output looks like:
/// // -----BEGIN PGP SIGNED MESSAGE-----
/// // Hash: SHA256
/// //
/// // Hello, World!
/// // -----BEGIN PGP SIGNATURE-----
/// // ...
/// // -----END PGP SIGNATURE-----
/// ```
pub fn sign_bytes_cleartext(secret_key: &[u8], data: &[u8], password: &str) -> Result<Vec<u8>> {
    sign_bytes_internal(secret_key, data, password, true, false)
}

/// Sign bytes with a cleartext signature, forcing use of the primary key.
///
/// Like [`sign_bytes_cleartext`], but always uses the primary key for signing.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - UTF-8 text
/// * `password` - Password to unlock the secret key
///
/// # Errors
/// Returns the same errors as [`sign_bytes_cleartext`] and fails if the
/// primary key cannot sign data.
///
/// # Example
/// ```no_run
/// use wecanencrypt::{create_key, sign_bytes_cleartext_with_primary_key, CipherSuite, SubkeyFlags};
///
/// let key = create_key(
///     "password",
///     &["Alice <alice@example.com>"],
///     CipherSuite::Cv25519,
///     None,
///     None,
///     None,
///     SubkeyFlags::signing_only(),
///     true,
///     true,
/// ).unwrap();
///
/// let clearsigned = sign_bytes_cleartext_with_primary_key(
///     &key.secret_key,
///     b"status update",
///     "password",
/// ).unwrap();
/// assert!(clearsigned.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----"));
/// ```
pub fn sign_bytes_cleartext_with_primary_key(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    sign_bytes_internal(secret_key, data, password, true, true)
}

/// Create a detached signature for bytes.
///
/// Creates a signature that is separate from the original data. The recipient
/// needs both the signature and the original file to verify.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - The data to sign
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The ASCII-armored detached signature.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{create_key_simple, sign_bytes_detached, verify_bytes_detached, get_pub_key};
///
/// let key = create_key_simple("password", &["Alice <alice@example.com>"]).unwrap();
/// let public_key = get_pub_key(&key.secret_key).unwrap();
///
/// let data = b"File contents";
/// let signature = sign_bytes_detached(&key.secret_key, data, "password").unwrap();
///
/// // Verify with the original data and signature
/// let valid = verify_bytes_detached(public_key.as_bytes(), data, signature.as_bytes()).unwrap();
/// assert!(valid);
/// ```
pub fn sign_bytes_detached(secret_key: &[u8], data: &[u8], password: &str) -> Result<String> {
    sign_bytes_detached_impl(secret_key, data, password, false, None).map(|out| out.armored)
}

/// Create a detached signature for bytes, forcing use of the primary key.
///
/// Like [`sign_bytes_detached`], but always uses the primary key for signing
/// even when a signing subkey is available.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `data` - The data to sign
/// * `password` - Password to unlock the secret key
///
/// # Example
/// ```no_run
/// use wecanencrypt::{create_key, sign_bytes_detached_with_primary_key, CipherSuite, SubkeyFlags};
///
/// let key = create_key(
///     "password",
///     &["Alice <alice@example.com>"],
///     CipherSuite::Cv25519,
///     None,
///     None,
///     None,
///     SubkeyFlags::signing_only(),
///     true,
///     true,
/// ).unwrap();
///
/// let signature = sign_bytes_detached_with_primary_key(
///     &key.secret_key,
///     b"primary detached",
///     "password",
/// ).unwrap();
/// assert!(signature.contains("BEGIN PGP SIGNATURE"));
/// ```
pub fn sign_bytes_detached_with_primary_key(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
) -> Result<String> {
    sign_bytes_detached_impl(secret_key, data, password, true, None).map(|out| out.armored)
}

/// Output of [`sign_bytes_detached_with_hash`]: the armored signature plus
/// the hash algorithm that was actually used.
///
/// Callers building PGP/MIME `multipart/signed` parts need the hash to fill
/// the `micalg` parameter (e.g. `pgp-sha256`); rather than re-parsing the
/// signature packet, we surface it directly here.
#[derive(Debug, Clone)]
pub struct DetachedSignOutput {
    /// ASCII-armored detached OpenPGP signature.
    pub armored: String,
    /// Hash algorithm selected or explicitly requested for the signature.
    pub hash_algorithm: HashAlgorithm,
}

/// Create a detached signature for bytes, optionally pinning the hash
/// algorithm.
///
/// Behaves like [`sign_bytes_detached`] when `hash_algo` is `None` (the
/// hash is derived from the signing key's public parameters). When
/// `hash_algo` is `Some(algo)`, that algorithm is requested. The
/// chosen algorithm is returned in the output so the caller can echo it
/// onto a status line or into a `multipart/signed` `micalg` parameter.
///
/// # Errors
/// Returns [`Error::InvalidInput`] for an RFC 9980 signature if the requested
/// digest is shorter than 256 bits or its size is unknown.
/// rpgp may reject combinations the underlying public-key algorithm
/// disallows (e.g. an unsupported hash for an Ed448 key); those surface
/// as [`Error::Crypto`].
///
/// # Example
/// ```no_run
/// use wecanencrypt::{create_key_simple, sign_bytes_detached_with_hash, HashAlgorithm};
///
/// let key = create_key_simple("password", &["Alice <alice@example.com>"]).unwrap();
/// let output = sign_bytes_detached_with_hash(
///     &key.secret_key,
///     b"mime body",
///     "password",
///     Some(HashAlgorithm::Sha256),
/// ).unwrap();
///
/// assert_eq!(output.hash_algorithm, HashAlgorithm::Sha256);
/// assert!(output.armored.contains("BEGIN PGP SIGNATURE"));
/// ```
pub fn sign_bytes_detached_with_hash(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
    hash_algo: Option<HashAlgorithm>,
) -> Result<DetachedSignOutput> {
    sign_bytes_detached_impl(secret_key, data, password, false, hash_algo)
}

/// Log the data buffer the software-sign path is about to hash. Mirror of
/// the card-path diagnostic; enable with
/// `RUST_LOG=wecanencrypt::sign=debug`.
fn log_software_sign_diag(site: &str, data: &[u8], use_primary: bool) {
    if !log::log_enabled!(target: "wecanencrypt::sign", log::Level::Debug) {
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
        target: "wecanencrypt::sign",
        "{site}: use_primary={up} data_len={dl} data_sha256={ds} \
         data_head_hex={head} data_tail_hex={tail}",
        up = use_primary,
        dl = data.len(),
        ds = hex::encode(data_sha256),
        head = hex::encode(head),
        tail = hex::encode(tail),
    );
}

/// Internal implementation for detached signatures.
///
/// `hash_override`: when `Some`, that hash algorithm is used for the
/// signature; when `None`, the algorithm is derived from the signing key's
/// public params via [`select_hash_for_params`].
fn sign_bytes_detached_impl(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
    use_primary: bool,
    hash_override: Option<HashAlgorithm>,
) -> Result<DetachedSignOutput> {
    log_software_sign_diag("sign_bytes_detached_impl", data, use_primary);
    let secret_key = parse_secret_key(secret_key)?;
    validate_secret_signing_usage(&secret_key, SigningKeyUsage::DataSignature)?;
    let password: Password = password.into();

    let subkey = if use_primary {
        None
    } else {
        find_signing_subkey(&secret_key)
    };
    if let Some(subkey) = subkey {
        detached_signature(&subkey.key, &password, data, hash_override)
    } else if can_secret_primary_sign(&secret_key) {
        detached_signature(&secret_key.primary_key, &password, data, hash_override)
    } else {
        Err(Error::NoSigningSubkey)
    }
}

/// Check the hash against the selected signer, which may use a different
/// algorithm from the primary key on an imported certificate.
fn detached_signature(
    key: &impl pgp::types::SigningKey,
    password: &Password,
    data: &[u8],
    hash_override: Option<HashAlgorithm>,
) -> Result<DetachedSignOutput> {
    let hash_used = hash_override.unwrap_or_else(|| select_hash_for_params(key.public_params()));
    if key.algorithm().is_pqc() && !matches!(hash_used.digest_size(), Some(32..)) {
        return Err(Error::InvalidInput(
            "RFC 9980 signatures require a digest of at least 256 bits".into(),
        ));
    }
    let signature = DetachedSignature::sign_binary_data(
        &mut rng(),
        key,
        password,
        hash_used,
        Cursor::new(data),
    )
    .map_err(|e| Error::Crypto(e.to_string()))?;
    let armored = signature
        .to_armored_string(None.into())
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(DetachedSignOutput {
        armored,
        hash_algorithm: hash_used,
    })
}

/// Sign a file to an output file (binary signature).
///
/// Reads the input file, signs it, and writes the signed message to the output file.
///
/// # Arguments
/// * `secret_key` - The signer's secret key (armored or binary)
/// * `input` - Path to the file to sign
/// * `output` - Path to write the signed file
/// * `password` - Password to unlock the secret key
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::sign_file;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// sign_file(&secret_key, "document.pdf", "document.pdf.sig", "password").unwrap();
/// ```
pub fn sign_file(
    secret_key: &[u8],
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &str,
) -> Result<()> {
    let data = std::fs::read(input.as_ref())?;
    let signed = sign_bytes(secret_key, &data, password)?;
    std::fs::write(output.as_ref(), signed)?;
    Ok(())
}

/// Sign a file with cleartext signature.
///
/// # Arguments
/// * `secret_key` - The signer's secret key
/// * `input` - Path to a UTF-8 file
/// * `output` - Path to write the signed file
/// * `password` - Password to unlock the secret key
///
/// # Errors
/// Returns I/O errors or errors from [`sign_bytes_cleartext`]. The output
/// file is only opened after validation and signing succeed.
///
/// # Example
/// ```no_run
/// use wecanencrypt::sign_file_cleartext;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// sign_file_cleartext(&secret_key, "announcement.txt", "announcement.asc", "password").unwrap();
/// ```
pub fn sign_file_cleartext(
    secret_key: &[u8],
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &str,
) -> Result<()> {
    let data = std::fs::read(input.as_ref())?;
    let signed = sign_bytes_cleartext(secret_key, &data, password)?;
    std::fs::write(output.as_ref(), signed)?;
    Ok(())
}

/// Create a detached signature for a file.
///
/// # Arguments
/// * `secret_key` - The signer's secret key
/// * `input` - Path to the file to sign
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The ASCII-armored detached signature.
///
/// # Example
/// ```no_run
/// use wecanencrypt::sign_file_detached;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// let signature = sign_file_detached(&secret_key, "release.tar.gz", "password").unwrap();
/// std::fs::write("release.tar.gz.asc", signature).unwrap();
/// ```
pub fn sign_file_detached(
    secret_key: &[u8],
    input: impl AsRef<Path>,
    password: &str,
) -> Result<String> {
    let data = std::fs::read(input.as_ref())?;
    sign_bytes_detached(secret_key, &data, password)
}

/// Internal implementation for signing with or without cleartext.
fn sign_bytes_internal(
    secret_key: &[u8],
    data: &[u8],
    password: &str,
    cleartext: bool,
    use_primary: bool,
) -> Result<Vec<u8>> {
    let text = cleartext.then(|| validate_cleartext(data)).transpose()?;
    let secret_key = parse_secret_key(secret_key)?;
    validate_secret_signing_usage(&secret_key, SigningKeyUsage::DataSignature)?;
    let password_obj: Password = password.into();

    let mut rng = rng();

    // Determine which key to use: signing subkey (preferred) or primary key.
    // When not explicitly using the primary, check that the primary has the
    // signing capability flag before falling back to it.
    let signing_subkey = if !use_primary {
        find_signing_subkey(&secret_key)
    } else {
        None
    };
    let use_subkey = signing_subkey.is_some();

    if use_primary {
        if !can_secret_primary_sign(&secret_key) {
            return Err(Error::NoSigningSubkey);
        }
    } else if !use_subkey && !can_secret_primary_sign(&secret_key) {
        return Err(Error::NoSigningSubkey);
    }

    if let Some(text) = text {
        let csf = if let Some(subkey) = signing_subkey {
            CleartextSignedMessage::sign(&mut rng, text, &subkey.key, &password_obj)
                .map_err(|e| Error::Crypto(e.to_string()))?
        } else {
            CleartextSignedMessage::sign(&mut rng, text, &secret_key.primary_key, &password_obj)
                .map_err(|e| Error::Crypto(e.to_string()))?
        };

        csf.to_armored_string(None.into())
            .map(|s| s.into_bytes())
            .map_err(|e| Error::Crypto(e.to_string()))
    } else {
        let mut builder = MessageBuilder::from_bytes("", data.to_vec());

        if let Some(subkey) = signing_subkey {
            let hash_alg = select_hash_for_params(subkey.key.public_params());
            builder.sign(&subkey.key, password_obj, hash_alg);
        } else {
            let hash_alg = select_hash_for_params(secret_key.primary_key.public_params());
            builder.sign(&secret_key.primary_key, password_obj, hash_alg);
        };

        builder
            .to_armored_string(&mut rng, None.into())
            .map(|s| s.into_bytes())
            .map_err(|e| Error::Crypto(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_key_simple;

    #[test]
    fn verify_software_passphrase_accepts_correct() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        verify_software_passphrase(&key.secret_key, "pw").unwrap();
    }

    #[test]
    fn verify_software_passphrase_rejects_wrong() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let err = verify_software_passphrase(&key.secret_key, "WRONG").unwrap_err();
        match err {
            Error::Crypto(_) => (),
            other => panic!("expected Error::Crypto, got {:?}", other),
        }
    }

    #[test]
    fn verify_software_passphrase_rejects_garbage_key() {
        // Random bytes that don't parse as an OpenPGP key should fail
        // at the parse step, not at the unlock step.
        let err = verify_software_passphrase(b"not an openpgp key", "anything").unwrap_err();
        match err {
            Error::Parse(_) => (),
            other => panic!("expected Error::Parse, got {:?}", other),
        }
    }

    /// `sign_bytes_detached_with_hash(_, _, _, None)` matches the auto-
    /// selected algorithm for an Ed25519 key (SHA256).
    #[test]
    fn sign_with_hash_default_is_sha256_for_ed25519() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let out = sign_bytes_detached_with_hash(&key.secret_key, b"hello", "pw", None).unwrap();
        assert_eq!(out.hash_algorithm, HashAlgorithm::Sha256);
        assert!(out.armored.contains("BEGIN PGP SIGNATURE"));
    }

    /// Explicit override is honored and reflected in the output struct.
    #[test]
    fn sign_with_hash_override_sha512() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let out = sign_bytes_detached_with_hash(
            &key.secret_key,
            b"hello",
            "pw",
            Some(HashAlgorithm::Sha512),
        )
        .unwrap();
        assert_eq!(out.hash_algorithm, HashAlgorithm::Sha512);

        // Resulting signature must still verify.
        let valid = crate::verify_bytes_detached(
            key.public_key.as_bytes(),
            b"hello",
            out.armored.as_bytes(),
        )
        .unwrap();
        assert!(valid, "overridden-hash signature must verify");
    }

    /// CRLF input must be signed verbatim (no normalization). PGP/MIME
    /// `multipart/signed` requires the signed part to be CRLF-canonical
    /// before hashing; libtumpa's contract is "we sign exactly the bytes
    /// you hand us." Regression guard so future refactors don't slip in
    /// a normalize-to-LF.
    #[test]
    fn detached_sign_does_not_normalize_crlf() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let crlf = b"line one\r\nline two\r\n";

        let out =
            sign_bytes_detached_with_hash(&key.secret_key, crlf, "pw", Some(HashAlgorithm::Sha256))
                .unwrap();

        // Verify against the EXACT CRLF bytes - succeeds only if the
        // signer hashed the CRLF form, not an LF-normalized version.
        let valid =
            crate::verify_bytes_detached(key.public_key.as_bytes(), crlf, out.armored.as_bytes())
                .unwrap();
        assert!(
            valid,
            "CRLF-signed signature must verify against CRLF input"
        );

        // Negative side: same signature against the LF-normalized input
        // must NOT verify. Confirms we're really signing CRLF, not LF.
        let lf = b"line one\nline two\n";
        let still_valid =
            crate::verify_bytes_detached(key.public_key.as_bytes(), lf, out.armored.as_bytes())
                .unwrap();
        assert!(
            !still_valid,
            "signature over CRLF must NOT verify against LF (would mean signer normalized line endings)"
        );
    }
}
