//! OpenPGP signature verification helpers.
//!
//! The verification functions accept armored or binary public certificate bytes
//! and verify inline, cleartext, detached, and file signatures. Revoked primary
//! certificates and revoked signing subkeys are ignored. Expired keys may still
//! verify signatures made while the key was valid, matching OpenPGP's usual
//! semantics.

use std::io::Cursor;
use std::path::Path;

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, SignedPublicKey,
};
use pgp::packet::Signature;

use crate::error::{Error, Result};
use crate::internal::{
    can_subkey_sign_budgeted, is_subkey_revoked, parse_public_key, verification_scope,
    VerificationScope, MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS,
};

/// Verify a signed message (inline or cleartext signature).
///
/// Checks key revocation before verifying the signature.
/// Returns `false` if the signing key is revoked. Expired keys can
/// still verify old signatures - expiry only prevents new signatures.
///
/// # Arguments
/// * `signer_key` - The signer's public key (armored or binary)
/// * `signed_message` - The signed message data
///
/// # Returns
/// `true` if the signature is valid, `false` otherwise.
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_bytes;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// let signed_msg = std::fs::read("message.asc").unwrap();
/// let valid = verify_bytes(&public_key, &signed_msg).unwrap();
/// assert!(valid);
/// ```
pub fn verify_bytes(signer_key: &[u8], signed_message: &[u8]) -> Result<bool> {
    let public_key = parse_public_key(signer_key)?;

    // Try cleartext signature first
    if let Ok(result) = verify_cleartext(&public_key, signed_message) {
        return Ok(result);
    }

    // Try inline signed message
    Ok(verify_inline_signed(&public_key, signed_message)?.is_some())
}

/// Verify and extract the original message from signed bytes.
///
/// Checks key revocation before verifying the signature.
///
/// # Arguments
/// * `signer_key` - The signer's public key
/// * `signed_message` - The signed message data
///
/// # Returns
/// The original message content if the signature is valid.
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_and_extract_bytes;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// let signed_message = std::fs::read("message.asc").unwrap();
/// let plaintext = verify_and_extract_bytes(&public_key, &signed_message).unwrap();
/// println!("{}", String::from_utf8_lossy(&plaintext));
/// ```
pub fn verify_and_extract_bytes(signer_key: &[u8], signed_message: &[u8]) -> Result<Vec<u8>> {
    let public_key = parse_public_key(signer_key)?;

    // Try cleartext signature first
    if let Some(content) = extract_cleartext(&public_key, signed_message)? {
        return Ok(content);
    }

    // Try inline signed message
    verify_inline_signed(&public_key, signed_message)?.ok_or(Error::VerificationFailed)
}

/// Verify a detached signature on bytes.
///
/// Checks key revocation before verifying the signature.
/// Returns `false` if the signing key is revoked. Expired keys can
/// still verify old signatures.
///
/// # Arguments
/// * `signer_key` - The signer's public key
/// * `data` - The original data that was signed
/// * `signature` - The detached signature (armored or binary)
///
/// # Returns
/// `true` if the signature is valid.
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_bytes_detached;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// let document = std::fs::read("document.txt").unwrap();
/// let signature = std::fs::read("document.txt.asc").unwrap();
/// assert!(verify_bytes_detached(&public_key, &document, &signature).unwrap());
/// ```
pub fn verify_bytes_detached(signer_key: &[u8], data: &[u8], signature: &[u8]) -> Result<bool> {
    let public_key = parse_public_key(signer_key)?;

    // Parse the detached signature
    let sig = match DetachedSignature::from_armor_single(Cursor::new(signature)) {
        Ok((result, _headers)) => result,
        Err(_) => {
            // Try binary format
            match DetachedSignature::from_bytes(Cursor::new(signature)) {
                Ok(result) => result,
                Err(_) => return Ok(false),
            }
        }
    };

    let mut backsig_budget = MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS;
    Ok(verify_data_signature(
        &public_key,
        &sig.signature,
        data,
        &mut backsig_budget,
    ))
}

/// Bind the policy decision to the exact signature being checked, including
/// when a cleartext message contains multiple signatures.
fn verify_data_signature(
    key: &SignedPublicKey,
    sig: &Signature,
    data: &[u8],
    backsig_budget: &mut usize,
) -> bool {
    let Some(scope) = verification_scope(key, sig) else {
        return false;
    };
    if scope == VerificationScope::PrimaryAndSubkeys && sig.verify(&key.primary_key, data).is_ok() {
        return true;
    }
    key.public_subkeys.iter().any(|subkey| {
        !is_subkey_revoked(&key.primary_key, subkey)
            && sig.verify(&subkey.key, data).is_ok()
            && can_subkey_sign_budgeted(&key.primary_key, subkey, backsig_budget)
    })
}

/// Verify a signed file.
///
/// # Arguments
/// * `signer_key` - The signer's public key
/// * `signed_file` - Path to the signed file
///
/// # Returns
/// `true` if the signature is valid.
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_file;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// let valid = verify_file(&public_key, "message.signed.asc").unwrap();
/// assert!(valid);
/// ```
pub fn verify_file(signer_key: &[u8], signed_file: impl AsRef<Path>) -> Result<bool> {
    let signed_message = std::fs::read(signed_file.as_ref())?;
    verify_bytes(signer_key, &signed_message)
}

/// Verify and extract a signed file to an output path.
///
/// # Arguments
/// * `signer_key` - The signer's public key
/// * `signed_file` - Path to the signed file
/// * `output` - Path to write the extracted content
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_and_extract_file;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// verify_and_extract_file(&public_key, "message.signed.asc", "message.txt").unwrap();
/// ```
pub fn verify_and_extract_file(
    signer_key: &[u8],
    signed_file: impl AsRef<Path>,
    output: impl AsRef<Path>,
) -> Result<()> {
    let signed_message = std::fs::read(signed_file.as_ref())?;
    let content = verify_and_extract_bytes(signer_key, &signed_message)?;
    std::fs::write(output.as_ref(), content)?;
    Ok(())
}

/// Verify a detached signature on a file.
///
/// # Arguments
/// * `signer_key` - The signer's public key
/// * `file` - Path to the original file
/// * `signature` - The detached signature (armored or binary)
///
/// # Returns
/// `true` if the signature is valid.
///
/// # Example
/// ```no_run
/// use wecanencrypt::verify_file_detached;
///
/// let public_key = std::fs::read("signer.asc").unwrap();
/// let signature = std::fs::read("document.txt.asc").unwrap();
/// assert!(verify_file_detached(&public_key, "document.txt", &signature).unwrap());
/// ```
pub fn verify_file_detached(
    signer_key: &[u8],
    file: impl AsRef<Path>,
    signature: &[u8],
) -> Result<bool> {
    let data = std::fs::read(file.as_ref())?;
    verify_bytes_detached(signer_key, &data, signature)
}

/// Verify a cleartext signed message.
fn verify_cleartext(public_key: &SignedPublicKey, signed_message: &[u8]) -> Result<bool> {
    // Try to parse as cleartext signed message
    let text = String::from_utf8_lossy(signed_message);
    let (msg, _) =
        CleartextSignedMessage::from_string(&text).map_err(|e| Error::Parse(e.to_string()))?;

    Ok(verified_cleartext(public_key, &msg).is_some())
}

fn verified_cleartext(key: &SignedPublicKey, msg: &CleartextSignedMessage) -> Option<String> {
    let text = msg.signed_text();
    let mut backsig_budget = MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS;
    msg.signatures()
        .iter()
        .any(|sig| verify_data_signature(key, sig, text.as_bytes(), &mut backsig_budget))
        .then_some(text)
}

/// Extract content from a cleartext signed message after verification.
fn extract_cleartext(
    public_key: &SignedPublicKey,
    signed_message: &[u8],
) -> Result<Option<Vec<u8>>> {
    // Try to parse as cleartext signed message
    let text = match String::from_utf8(signed_message.to_vec()) {
        Ok(t) => t,
        Err(_) => return Ok(None),
    };

    let (msg, _) = match CleartextSignedMessage::from_string(&text) {
        Ok(result) => result,
        Err(_) => return Ok(None),
    };

    let text = verified_cleartext(public_key, &msg).ok_or(Error::VerificationFailed)?;
    Ok(Some(normalize_line_endings(&text)))
}

/// Normalize CRLF line endings to LF.
fn normalize_line_endings(text: &str) -> Vec<u8> {
    text.replace("\r\n", "\n").into_bytes()
}

/// Return the signed content only after verifying the inline signature.
fn verify_inline_signed(
    public_key: &SignedPublicKey,
    signed_message: &[u8],
) -> Result<Option<Vec<u8>>> {
    // Try armored first, then binary
    let mut message = match Message::from_armor(Cursor::new(signed_message)) {
        Ok((msg, _headers)) => msg,
        Err(_) => Message::from_bytes(signed_message).map_err(|e| Error::Parse(e.to_string()))?,
    };

    // Handle compression if needed
    if message.is_compressed() {
        message = message
            .decompress()
            .map_err(|e| Error::Parse(e.to_string()))?;
    }

    // Read the message content (required before verification)
    let content = message
        .as_data_vec()
        .map_err(|e| Error::Parse(e.to_string()))?;

    Ok(verify_inline_message(public_key, &message)?.then_some(content))
}

/// rPGP's Message::verify checks the first signature after the reader drains.
fn verify_inline_message(key: &SignedPublicKey, message: &Message<'_>) -> Result<bool> {
    let Message::Signed { reader, .. } = message else {
        return Ok(false);
    };
    let Some(sig) = reader.signature(0)? else {
        return Ok(false);
    };
    let Some(scope) = verification_scope(key, sig) else {
        return Ok(false);
    };
    if scope == VerificationScope::PrimaryAndSubkeys && message.verify(&key.primary_key).is_ok() {
        return Ok(true);
    }
    let mut backsig_budget = MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS;
    Ok(key.public_subkeys.iter().any(|subkey| {
        !is_subkey_revoked(&key.primary_key, subkey)
            && message.verify(&subkey.key).is_ok()
            && can_subkey_sign_budgeted(&key.primary_key, subkey, &mut backsig_budget)
    }))
}
