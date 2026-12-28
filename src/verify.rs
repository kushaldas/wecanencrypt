//! OpenPGP signature verification helpers.
//!
//! The verification functions accept armored or binary public certificate bytes
//! and verify inline, cleartext, detached, and file signatures. Revoked primary
//! certificates and revoked signing subkeys are ignored. Expired keys may still
//! verify signatures made while the key was valid, matching OpenPGP's usual
//! semantics.

use pgp::types::{KeyDetails, VerifyingKey};
use std::io::{BufReader, Seek};
use std::path::Path;

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, SignedPublicKey,
};
use pgp::packet::Signature;

use crate::error::{Error, Result};
use crate::internal::{
    can_subkey_sign_at_budgeted, check_message_signature_count, decompress_message_bounded,
    is_subkey_revoked_budgeted, message_payload_limit, parse_public_key, verification_scope,
    write_message_bounded, MessageFile, MessageInput, VerificationScope,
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
    verify_input(signer_key, signed_message, std::io::sink())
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
    let mut output = Vec::new();
    if verify_input(signer_key, signed_message, &mut output)? {
        Ok(output)
    } else {
        Err(Error::VerificationFailed)
    }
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
    verify_detached(signer_key, SignedData::Bytes(data), signature)
}

fn verify_detached(signer_key: &[u8], data: SignedData<'_, '_>, signature: &[u8]) -> Result<bool> {
    let key = parse_public_key(signer_key)?;
    let Ok((detached, _)) = DetachedSignature::from_reader_single_buf(signature) else {
        return Ok(false);
    };
    Ok(VerificationCache::default()
        .verify(
            &key,
            &detached.signature,
            data,
            None,
            &mut Default::default(),
        )?
        .is_some())
}

/// Inline messages already contain the computed hashes. Detached signatures
/// need a fresh reader for every candidate signing key.
pub(crate) enum SignedData<'a, 'm> {
    Bytes(&'a [u8]),
    File(std::fs::File),
    Inline(&'a Message<'m>, usize),
}

impl SignedData<'_, '_> {
    fn verify(&mut self, sig: &Signature, key: &impl VerifyingKey) -> Result<bool> {
        Ok(match self {
            Self::Inline(message, index) => message.verify_nested_explicit(*index, key).is_ok(),
            Self::Bytes(data) => sig.verify(key, *data).is_ok(),
            Self::File(file) => {
                file.rewind()?;
                match sig.verify(key, BufReader::new(file)) {
                    Ok(()) => true,
                    Err(pgp::errors::Error::IO { source, .. }) => return Err(Error::Io(source)),
                    Err(_) => false,
                }
            }
        })
    }
}

/// Cached policy decisions are valid for one certificate's exact contents.
/// The caller shares a single attempt budget across all certificates.
#[derive(Default)]
pub(crate) struct VerificationCache {
    primary: crate::internal::PrimaryVerificationCache,
    revoked: std::collections::HashMap<pgp::types::Fingerprint, bool>,
}

impl VerificationCache {
    /// Return the fingerprint of the key which verified this exact signature.
    pub(crate) fn verify(
        &mut self,
        key: &SignedPublicKey,
        sig: &Signature,
        mut data: SignedData<'_, '_>,
        issuers: Option<&[String]>,
        budget: &mut crate::internal::PolicyVerifyBudget,
    ) -> Result<Option<pgp::types::Fingerprint>> {
        let Some(scope) = verification_scope(key, sig, budget, &mut self.primary)? else {
            return Ok(None);
        };
        let matches = |fp: &pgp::types::Fingerprint, id: pgp::types::KeyId| {
            issuers.is_none_or(|issuers| {
                let fp = hex::encode_upper(fp.as_bytes());
                let kid = hex::encode_upper(id);
                issuers.iter().any(|id| id == &fp || id == &kid)
            })
        };
        let primary = &key.primary_key;
        if scope == VerificationScope::PrimaryAndSubkeys
            && matches(&primary.fingerprint(), primary.legacy_key_id())
            && budget.take_data_attempt()
            && data.verify(sig, primary)?
        {
            return Ok(Some(primary.fingerprint()));
        }
        for sub in &key.public_subkeys {
            let fp = sub.fingerprint();
            if !matches(&fp, sub.legacy_key_id()) {
                continue;
            }
            let revoked = match self.revoked.entry(fp.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    *e.insert(is_subkey_revoked_budgeted(primary, sub, budget)?)
                }
            };
            if !revoked
                && budget.take_data_attempt()
                && data.verify(sig, &sub.key)?
                && can_subkey_sign_at_budgeted(primary, sub, sig.created(), budget)
            {
                return Ok(Some(fp));
            }
        }
        Ok(None)
    }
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
    let input = MessageFile::snapshot(std::fs::File::open(signed_file)?)?;
    verify_input(signer_key, &input, std::io::sink())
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
    let input = MessageFile::snapshot(std::fs::File::open(signed_file)?)?;
    crate::internal::write_message_file(output, |out| {
        if verify_input(signer_key, &input, out)? {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    })
}

/// Verify a detached signature on a file.
///
/// File open, seek and read failures return [`Error::Io`].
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
    verify_detached(
        signer_key,
        SignedData::File(std::fs::File::open(file)?),
        signature,
    )
}

fn verified_cleartext(
    key: &SignedPublicKey,
    msg: &CleartextSignedMessage,
) -> Result<Option<String>> {
    let text = msg.signed_text();
    check_message_signature_count(msg.signatures().len())?;
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    let mut cache = VerificationCache::default();
    for sig in msg.signatures() {
        if cache
            .verify(
                key,
                sig,
                SignedData::Bytes(text.as_bytes()),
                None,
                &mut policy_budget,
            )?
            .is_some()
        {
            return Ok(Some(text));
        }
    }
    Ok(None)
}

/// The writer must remain private until verification succeeds. Using a sink
/// for verify-only calls still populates the inline signature hash state.
fn verify_input(
    signer_key: &[u8],
    input: &(impl MessageInput + ?Sized),
    mut out: impl std::io::Write,
) -> Result<bool> {
    let key = parse_public_key(signer_key)?;
    if let Ok((msg, _)) = CleartextSignedMessage::from_armor(input.reader()?) {
        let Some(text) = verified_cleartext(&key, &msg)? else {
            return Ok(false);
        };
        out.write_all(text.replace("\r\n", "\n").as_bytes())?;
        return Ok(true);
    }
    let (mut message, compressed) = decompress_message_bounded(input.checked_message()?)?;
    let limit = message_payload_limit(compressed, input.len());
    write_message_bounded(&mut message, limit, out)?;
    verify_inline_message(&key, &message)
}

/// Inspect every signature on a drained inline signed message, matching
/// `decrypt::inspect_inner_signatures` so co-signed messages verify regardless
/// of signature ordering while sharing one back-signature verification budget.
fn verify_inline_message(key: &SignedPublicKey, message: &Message<'_>) -> Result<bool> {
    let Message::Signed { reader, .. } = message else {
        return Ok(false);
    };
    let n = reader.num_signatures()?;
    check_message_signature_count(n)?;
    if n == 0 {
        return Ok(false);
    }
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();

    let mut cache = VerificationCache::default();
    for index in 0..n {
        let Some(sig) = reader.signature(index)? else {
            continue;
        };
        if cache
            .verify(
                key,
                sig,
                SignedData::Inline(message, index),
                None,
                &mut policy_budget,
            )?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}
