//! OpenPGP decryption helpers.
//!
//! [`decrypt_bytes`] is the normal entry point for messages encrypted with
//! [`crate::encrypt_bytes`] or another OpenPGP implementation. It accepts
//! armored or binary ciphertext plus the recipient's armored or binary secret
//! certificate bytes.
//!
//! Integrity-protected packets are required by default. Historical SED packets
//! without MDC/AEAD integrity protection are rejected unless callers explicitly
//! choose [`decrypt_bytes_legacy`].

use std::io::{Cursor, Read};
use std::path::Path;

use pgp::composed::{Esk, Message, PlainSessionKey, SignedPublicKey, SignedSecretKey, TheRing};
use pgp::types::{DecryptionKey, EskType, KeyDetails, Password, PkeskVersion};

use crate::error::{Error, Result};
use crate::internal::{
    accept_matching_session_key, can_subkey_sign_at_budgeted, check_message_input_metadata,
    check_message_signature_count, check_signed_encrypted_message_bounded,
    decompress_message_bounded, decrypt_message_bounded, is_subkey_revoked_budgeted,
    message_payload_limit, parse_secret_key, read_message_bounded, verification_scope,
    VerificationScope,
};

/// Keep decryption failures indistinguishable after parsing untrusted
/// ciphertext. Resource bounds remain actionable for callers.
fn normalize_decryption_error(error: Error) -> Error {
    match error {
        Error::InvalidInput(message)
            if message.starts_with("OpenPGP ") && message.contains(" exceeds maximum ") =>
        {
            Error::InvalidInput(message)
        }
        _ => Error::Crypto("Decryption failed".into()),
    }
}

fn parse_encrypted_message(ciphertext: &[u8]) -> Result<Message<'_>> {
    match Message::from_armor(Cursor::new(ciphertext)) {
        Ok((message, _)) => Ok(message),
        Err(_) => {
            Message::from_bytes(ciphertext).map_err(|_| Error::Crypto("Decryption failed".into()))
        }
    }
}

/// Recover a PKESK session key without parsing the encrypted packet stream.
/// This follows rPGP's PKESK order and tries the primary key and then subkeys.
fn message_session_key(
    message: &Message<'_>,
    secret_key: &SignedSecretKey,
    password: &Password,
) -> Result<PlainSessionKey> {
    let mut inner = message;
    let esk = loop {
        match inner {
            Message::Encrypted { esk, .. } => break esk,
            Message::Signed { reader, .. } => {
                inner = reader
                    .get_ref()
                    .map_err(|_| Error::Crypto("Decryption failed".into()))?;
            }
            _ => return Err(Error::Crypto("Decryption failed".into())),
        }
    };
    let empty_password = Password::empty();
    let mut selected = None;
    for packet in esk {
        let Esk::PublicKeyEncryptedSessionKey(pkesk) = packet else {
            continue;
        };
        let typ = match pkesk.version() {
            PkeskVersion::V3 => EskType::V3_4,
            PkeskVersion::V6 => EskType::V6,
            _ => continue,
        };
        let values = pkesk
            .values()
            .map_err(|_| Error::Crypto("Decryption failed".into()))?;
        let mut found_for_packet = false;
        if pkesk.match_identity(secret_key.primary_key.public_key()) {
            let key = &secret_key.primary_key;
            let pw = if key.secret_params().is_encrypted() {
                password
            } else {
                &empty_password
            };
            if let Ok(Ok(session_key)) = key.decrypt(pw, values, typ) {
                accept_matching_session_key(&mut selected, session_key)?;
                found_for_packet = true;
            }
        }
        for subkey in &secret_key.secret_subkeys {
            // rPGP uses only the first successful key within one PKESK, but
            // compares successful results across all PKESKs.
            if found_for_packet {
                break;
            }
            if pkesk.match_identity(subkey.public_key()) {
                let pw = if subkey.secret_params().is_encrypted() {
                    password
                } else {
                    &empty_password
                };
                if let Ok(Ok(session_key)) = subkey.key.decrypt(pw, values, typ) {
                    accept_matching_session_key(&mut selected, session_key)?;
                    found_for_packet = true;
                }
            }
        }
    }
    selected.ok_or_else(|| Error::Crypto("Decryption failed".into()))
}

fn decrypt_software_message_bounded<'a>(
    message: Message<'a>,
    secret_key: &SignedSecretKey,
    password: &Password,
    ciphertext: &'a [u8],
    allow_legacy: bool,
) -> Result<Message<'a>> {
    let session_key = message_session_key(&message, secret_key, password)?;
    if matches!(&message, Message::Signed { .. }) {
        // The preflight consumes the encrypted reader. Parse again so rPGP
        // retains the outer Signed reader and its trailing signature packets.
        check_signed_encrypted_message_bounded(
            message,
            &session_key,
            allow_legacy,
            ciphertext.len(),
        )
        .map_err(normalize_decryption_error)?;
        let fresh = parse_encrypted_message(ciphertext)?;
        let options = if allow_legacy {
            pgp::composed::DecryptionOptions::new().enable_legacy()
        } else {
            pgp::composed::DecryptionOptions::default()
        };
        let ring = TheRing {
            session_keys: vec![session_key],
            decrypt_options: options,
            ..Default::default()
        };
        fresh
            .decrypt_the_ring(ring, true)
            .map(|(message, _)| message)
            .map_err(|_| Error::Crypto("Decryption failed".into()))
    } else {
        decrypt_message_bounded(message, &session_key, allow_legacy, ciphertext.len())
            .map_err(normalize_decryption_error)
    }
}

/// Decrypt bytes using a secret key.
///
/// Decrypts an OpenPGP encrypted message using the recipient's secret key. The
/// message must have been encrypted to this key or one of its encryption
/// subkeys.
///
/// Only decrypts integrity-protected messages (SEIPDv1 with MDC, SEIPDv2 with AEAD).
/// Legacy SED packets (no integrity protection) are rejected by default.
/// Use [`decrypt_bytes_legacy`] to opt into decrypting legacy messages.
///
/// # Arguments
/// * `secret_key` - The recipient's secret key (armored or binary)
/// * `ciphertext` - The encrypted data (armored or binary)
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The decrypted plaintext bytes.
///
/// # Errors
/// * [`Error::InvalidPassword`] - If the password is incorrect
/// * [`Error::Crypto`] - If the message wasn't encrypted to this key
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::{create_key_simple, encrypt_bytes, decrypt_bytes, get_pub_key};
///
/// let key = create_key_simple("password", &["Alice <alice@example.com>"]).unwrap();
/// let public_key = get_pub_key(&key.secret_key).unwrap();
///
/// // Encrypt
/// let ciphertext = encrypt_bytes(public_key.as_bytes(), b"Hello!", true).unwrap();
///
/// // Decrypt
/// let plaintext = decrypt_bytes(&key.secret_key, &ciphertext, "password").unwrap();
/// assert_eq!(plaintext, b"Hello!");
/// ```
pub fn decrypt_bytes(secret_key: &[u8], ciphertext: &[u8], password: &str) -> Result<Vec<u8>> {
    let secret_key = parse_secret_key(secret_key)?;
    decrypt_with_key(&secret_key, ciphertext, password, false)
}

/// Decrypt bytes, allowing legacy SED (no integrity protection) messages.
///
/// **WARNING**: Legacy SED packets (packet type 9) have no integrity protection.
/// An attacker can modify the ciphertext without detection. Only use this for
/// historical data encrypted before 2007 that cannot be re-encrypted.
///
/// # Arguments
/// * `secret_key` - The recipient's secret key (armored or binary)
/// * `ciphertext` - The encrypted data (armored or binary)
/// * `password` - Password to unlock the secret key
///
/// # Returns
/// The decrypted plaintext bytes.
///
/// # Example
/// ```no_run
/// use wecanencrypt::decrypt_bytes_legacy;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// let old_ciphertext = std::fs::read("archive-message.pgp").unwrap();
/// let plaintext = decrypt_bytes_legacy(&secret_key, &old_ciphertext, "password").unwrap();
/// println!("recovered {} bytes", plaintext.len());
/// ```
pub fn decrypt_bytes_legacy(
    secret_key: &[u8],
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    let secret_key = parse_secret_key(secret_key)?;
    decrypt_with_key(&secret_key, ciphertext, password, true)
}

/// Decrypt bytes using an already-parsed secret key.
///
/// # Arguments
/// * `secret_key` - The parsed secret key
/// * `ciphertext` - The encrypted data
/// * `password` - Password to unlock the secret key
/// * `allow_legacy` - If true, allows decryption of legacy SED packets (no integrity protection)
///
/// # Returns
/// The decrypted plaintext.
pub fn decrypt_with_key(
    secret_key: &SignedSecretKey,
    ciphertext: &[u8],
    password: &str,
    allow_legacy: bool,
) -> Result<Vec<u8>> {
    crate::internal::validate_direct_signature_for_decryption(
        secret_key.primary_key.public_key(),
        &secret_key.details,
    )?;
    let password: Password = password.into();

    // Parse the encrypted message (try armored first, then binary)
    check_message_input_metadata(ciphertext).map_err(normalize_decryption_error)?;
    let message = parse_encrypted_message(ciphertext)?;

    // Scan the decrypted packet stream before rPGP constructs a signed Message.
    let decrypted =
        decrypt_software_message_bounded(message, secret_key, &password, ciphertext, allow_legacy)?;

    // Handle compression (bounded depth) and read plaintext with a strict
    // upper bound to prevent decompression bombs (OOM DoS).
    let (mut decompressed, was_compressed) =
        decompress_message_bounded(decrypted).map_err(normalize_decryption_error)?;
    let max_bytes = message_payload_limit(was_compressed, ciphertext.len());
    read_message_bounded(&mut decompressed, max_bytes).map_err(normalize_decryption_error)
}

/// Outcome of [`decrypt_and_verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptVerifySignature {
    /// Ciphertext contained no inner OpenPGP signature (encrypt-only).
    Unsigned,
    /// Inner signature(s) present and at least one verified against a key
    /// returned by `resolve_signer`. The fingerprint is the 40-char
    /// uppercase hex of the verifying key (subkey fingerprint when the
    /// signature was made by a subkey, else primary).
    Good {
        /// Fingerprint of the key or subkey that verified the signature.
        verifier_fingerprint: String,
    },
    /// Inner signature(s) present, signer(s) resolved by the caller, but
    /// none verified.
    Bad,
    /// Inner signature(s) present, but no signer was resolvable via
    /// `resolve_signer`. Returns the issuer ids (uppercase hex
    /// fingerprints / 16-char key IDs) so the caller can report them.
    UnknownKey {
        /// Issuer fingerprints or key IDs advertised by the inner signature.
        issuer_ids: Vec<String>,
    },
}

/// Result of [`decrypt_and_verify`].
#[derive(Debug)]
pub struct DecryptVerifyResult {
    /// Decrypted plaintext.
    pub plaintext: Vec<u8>,
    /// Whether and how the inner OpenPGP signature was checked.
    pub signature: DecryptVerifySignature,
}

/// Decrypt `ciphertext` and, if the encrypted payload was sign-then-encrypt,
/// verify the inner signature against a signer key the caller supplies via
/// `resolve_signer`.
///
/// `resolve_signer` is invoked once per inner signature with the issuer
/// identifiers extracted from that signature (uppercase hex; both 40-char
/// fingerprints and 16-char key IDs may appear in the slice). Return
/// `Some(cert_bytes)` (armored or binary OpenPGP public key, or a secret
/// key - only the public material is used) for a candidate signer, or
/// `None` if the issuer is unknown.
///
/// PGP/MIME `multipart/encrypted` messages from clients that sign-then-
/// encrypt (Thunderbird, ProtonMail, etc.) all hit the `Good`/`Bad` arms;
/// encrypt-only messages return `Unsigned`.
///
/// Verification checks revocation and signing permissions. For V6 signers
/// it selects the direct-key self-signature valid at the inner signature's
/// creation time. Callers remain responsible for trust and key expiry policy.
///
/// Only integrity-protected messages (SEIPDv1 with MDC, SEIPDv2 with
/// AEAD) are decrypted; legacy SED packets are rejected, matching
/// [`decrypt_bytes`].
///
/// # Example
/// ```no_run
/// use wecanencrypt::{decrypt_and_verify, DecryptVerifySignature};
///
/// let recipient_secret = std::fs::read("recipient-secret.asc").unwrap();
/// let signer_public = std::fs::read("sender-public.asc").unwrap();
/// let ciphertext = std::fs::read("message.pgp").unwrap();
///
/// let result = decrypt_and_verify(
///     &recipient_secret,
///     &ciphertext,
///     "recipient-password",
///     |_issuer_ids| Some(signer_public.clone()),
/// ).unwrap();
///
/// match result.signature {
///     DecryptVerifySignature::Good { verifier_fingerprint } => {
///         println!("signed by {}", verifier_fingerprint);
///     }
///     DecryptVerifySignature::Unsigned => println!("message was not signed"),
///     other => println!("signature status: {:?}", other),
/// }
/// ```
pub fn decrypt_and_verify<F>(
    secret_key: &[u8],
    ciphertext: &[u8],
    password: &str,
    mut resolve_signer: F,
) -> Result<DecryptVerifyResult>
where
    F: FnMut(&[String]) -> Option<Vec<u8>>,
{
    let secret_key = parse_secret_key(secret_key)?;
    crate::internal::validate_direct_signature_for_decryption(
        secret_key.primary_key.public_key(),
        &secret_key.details,
    )?;
    let password: Password = password.into();

    // Parse the encrypted message (try armored first, then binary).
    check_message_input_metadata(ciphertext).map_err(normalize_decryption_error)?;
    let message = parse_encrypted_message(ciphertext)?;

    let decrypted =
        decrypt_software_message_bounded(message, &secret_key, &password, ciphertext, false)?;

    let (mut decompressed, was_compressed) =
        decompress_message_bounded(decrypted).map_err(normalize_decryption_error)?;
    let max_bytes = message_payload_limit(was_compressed, ciphertext.len());

    // Drain the message with a strict size cap to prevent decompression bombs
    // while populating the internal hash state needed by inner verification.
    let plaintext =
        read_message_bounded(&mut decompressed, max_bytes).map_err(normalize_decryption_error)?;

    let signature = inspect_inner_signatures(&decompressed, &mut resolve_signer)?;

    Ok(DecryptVerifyResult {
        plaintext,
        signature,
    })
}

/// After a signed-then-encrypted message has been drained, inspect its
/// inner signature(s) and verify against caller-supplied signer keys.
///
/// Crate-public so the card path (`card::decrypt_and_verify_on_card`) can
/// reuse the exact same signer-resolution and `Good`/`Bad`/`UnknownKey`
/// classification after on-card session-key decryption.
pub(crate) fn inspect_inner_signatures<F>(
    message: &Message<'_>,
    resolve_signer: &mut F,
) -> Result<DecryptVerifySignature>
where
    F: FnMut(&[String]) -> Option<Vec<u8>>,
{
    let reader = match message {
        Message::Signed { reader, .. } => reader,
        // Literal-only or other shapes mean encrypt-only - no inner sig.
        _ => return Ok(DecryptVerifySignature::Unsigned),
    };

    let n = reader.num_signatures()?;
    check_message_signature_count(n)?;
    if n == 0 {
        return Ok(DecryptVerifySignature::Unsigned);
    }

    let mut all_unknown_issuers: Vec<String> = Vec::new();
    let mut saw_resolvable = false;
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    let mut primary_caches =
        std::collections::HashMap::<[u8; 32], crate::internal::PrimaryVerificationCache>::new();
    // The resolver may return the same certificate for every co-signature.
    // Key by certificate content as a fingerprint alone does not capture
    // added or removed revocation packets.
    let mut revocations =
        std::collections::HashMap::<([u8; 32], pgp::types::Fingerprint), bool>::new();

    for index in 0..n {
        let Some(sig) = reader.signature(index)? else {
            continue;
        };
        let Some(cfg) = sig.config() else { continue };

        let mut issuer_ids: Vec<String> = Vec::new();
        for fp in cfg.issuer_fingerprint() {
            let id = hex::encode(fp.as_bytes()).to_uppercase();
            if !issuer_ids.contains(&id) {
                issuer_ids.push(id);
            }
        }
        for kid in cfg.issuer_key_id() {
            let id = hex::encode(kid).to_uppercase();
            if !issuer_ids.contains(&id) {
                issuer_ids.push(id);
            }
        }
        if issuer_ids.is_empty() {
            continue;
        }

        let Some(cert_bytes) = resolve_signer(&issuer_ids) else {
            for id in &issuer_ids {
                if !all_unknown_issuers.contains(id) {
                    all_unknown_issuers.push(id.clone());
                }
            }
            continue;
        };

        saw_resolvable = true;

        use sha2::Digest as _;
        let cert_digest: [u8; 32] = sha2::Sha256::digest(&cert_bytes).into();
        let cert = parse_verifying_cert(&cert_bytes)?;

        // Apply the same certificate and binding checks as detached verification.
        let primary_cache = primary_caches.entry(cert_digest).or_default();
        let Some(scope) = verification_scope(&cert, sig, &mut policy_budget, primary_cache)? else {
            continue;
        };

        // Try primary first, then each subkey. We need to find which
        // specific key was used so we can report its fingerprint.
        let primary_fp = hex::encode(cert.primary_key.fingerprint().as_bytes()).to_uppercase();
        let primary_kid = hex::encode(cert.primary_key.legacy_key_id()).to_uppercase();

        if issuer_matches(&issuer_ids, &primary_fp, &primary_kid)
            && scope == VerificationScope::PrimaryAndSubkeys
            && policy_budget.take_data_attempt()
            && message
                .verify_nested_explicit(index, &cert.primary_key)
                .is_ok()
        {
            return Ok(DecryptVerifySignature::Good {
                verifier_fingerprint: primary_fp,
            });
        }
        for sub in &cert.public_subkeys {
            let sub_fp = hex::encode(sub.fingerprint().as_bytes()).to_uppercase();
            let sub_kid = hex::encode(sub.legacy_key_id()).to_uppercase();
            if !issuer_matches(&issuer_ids, &sub_fp, &sub_kid) {
                continue;
            }
            let cache_key = (cert_digest, sub.fingerprint());
            let revoked = if let Some(&revoked) = revocations.get(&cache_key) {
                revoked
            } else {
                let revoked =
                    is_subkey_revoked_budgeted(&cert.primary_key, sub, &mut policy_budget)?;
                revocations.insert(cache_key, revoked);
                revoked
            };
            if !revoked
                && policy_budget.take_data_attempt()
                && message.verify_nested_explicit(index, &sub.key).is_ok()
                && can_subkey_sign_at_budgeted(
                    &cert.primary_key,
                    sub,
                    sig.created(),
                    &mut policy_budget,
                )
            {
                return Ok(DecryptVerifySignature::Good {
                    verifier_fingerprint: sub_fp,
                });
            }
        }
    }

    if saw_resolvable {
        Ok(DecryptVerifySignature::Bad)
    } else {
        Ok(DecryptVerifySignature::UnknownKey {
            issuer_ids: all_unknown_issuers,
        })
    }
}

fn issuer_matches(issuer_ids: &[String], fingerprint: &str, key_id: &str) -> bool {
    issuer_ids
        .iter()
        .any(|id| id.eq_ignore_ascii_case(fingerprint) || id.eq_ignore_ascii_case(key_id))
}

/// Parse caller-supplied bytes as a public key, accepting armored, binary,
/// and secret-key forms (we only consume the public component for
/// verification).
fn parse_verifying_cert(cert_bytes: &[u8]) -> Result<SignedPublicKey> {
    crate::internal::parse_public_key(cert_bytes)
}

/// Decrypt a file using a secret key.
///
/// # Arguments
/// * `secret_key` - The recipient's secret key
/// * `input` - Path to the encrypted file
/// * `output` - Path to write the decrypted file
/// * `password` - Password to unlock the secret key
///
/// # Example
/// ```no_run
/// use wecanencrypt::decrypt_file;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// decrypt_file(&secret_key, "document.pdf.gpg", "document.pdf", "password").unwrap();
/// ```
pub fn decrypt_file(
    secret_key: &[u8],
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &str,
) -> Result<()> {
    let ciphertext = std::fs::read(input.as_ref())?;
    let plaintext = decrypt_bytes(secret_key, &ciphertext, password)?;
    std::fs::write(output.as_ref(), plaintext)?;
    Ok(())
}

/// Decrypt data from a reader to a file.
///
/// # Arguments
/// * `secret_key` - The recipient's secret key
/// * `reader` - Source of encrypted data
/// * `output` - Path to write the decrypted file
/// * `password` - Password to unlock the secret key
///
/// # Example
/// ```no_run
/// use std::fs::File;
/// use wecanencrypt::decrypt_reader_to_file;
///
/// let secret_key = std::fs::read("secret.asc").unwrap();
/// let input = File::open("document.pdf.gpg").unwrap();
/// decrypt_reader_to_file(&secret_key, input, "document.pdf", "password").unwrap();
/// ```
pub fn decrypt_reader_to_file<R: Read>(
    secret_key: &[u8],
    mut reader: R,
    output: impl AsRef<Path>,
    password: &str,
) -> Result<()> {
    let mut ciphertext = Vec::new();
    reader.read_to_end(&mut ciphertext)?;
    let plaintext = decrypt_bytes(secret_key, &ciphertext, password)?;
    std::fs::write(output.as_ref(), plaintext)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        create_key_simple, create_key_v6_simple, encrypt_bytes, encrypt_bytes_to_multiple,
        sign_and_encrypt_to_multiple, sign_bytes, CipherSuite,
    };
    use pgp::composed::{MessageBuilder, RawSessionKey};
    use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::crypto::sym::SymmetricKeyAlgorithm;
    use pgp::packet::{
        PacketParser, PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData,
    };
    use pgp::ser::Serialize;
    use pgp::types::Tag;

    fn assert_uniform_decryption_failure(secret_key: &[u8], ciphertext: &[u8], password: &str) {
        assert!(matches!(
            decrypt_bytes(secret_key, ciphertext, password),
            Err(Error::Crypto(message)) if message == "Decryption failed"
        ));
        assert!(matches!(
            decrypt_and_verify(secret_key, ciphertext, password, |_| None),
            Err(Error::Crypto(message)) if message == "Decryption failed"
        ));
    }

    fn with_outer_signature(secret_key: &SignedSecretKey, ciphertext: &[u8]) -> Vec<u8> {
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", b"placeholder".to_vec());
        builder.sign(
            &secret_key.secret_subkeys[1].key,
            Password::from("pw"),
            HashAlgorithm::Sha256,
        );
        let signed = builder.to_vec(&mut rng).unwrap();
        let mut prefix = Vec::new();
        let mut suffix = Vec::new();
        let mut packets = PacketParser::new(Cursor::new(signed));
        while let Some(packet) = packets.next_ref() {
            let mut packet = packet.unwrap();
            let tag = packet.packet_header().tag();
            let header = packet.packet_header();
            let mut body = Vec::new();
            packet.read_to_end(&mut body).unwrap();
            let output = match tag {
                Tag::OnePassSignature => &mut prefix,
                Tag::Signature => &mut suffix,
                _ => continue,
            };
            header.to_writer(output).unwrap();
            output.extend_from_slice(&body);
        }
        assert!(!prefix.is_empty() && !suffix.is_empty());
        prefix.extend_from_slice(ciphertext);
        prefix.extend_from_slice(&suffix);
        prefix
    }

    #[test]
    fn decryption_failures_hide_failure_stage() {
        let key = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let secret = parse_secret_key(&key.secret_key).unwrap();
        let ciphertext = encrypt_bytes(key.public_key.as_bytes(), b"hello", false).unwrap();

        assert_uniform_decryption_failure(&key.secret_key, &ciphertext, "wrong-pw");
        assert_uniform_decryption_failure(&key.secret_key, &[0x00], "pw");

        let mut bad_tag = ciphertext.clone();
        *bad_tag.last_mut().unwrap() ^= 0x80;
        assert_uniform_decryption_failure(&key.secret_key, &bad_tag, "pw");

        let mut trailing_packet = ciphertext.clone();
        trailing_packet.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);
        assert_uniform_decryption_failure(&key.secret_key, &trailing_packet, "pw");

        // The encrypted payload authenticates, but its inner packet header is
        // invalid. Parsing it must disclose no more than a failed key lookup.
        let session_key = RawSessionKey::from(vec![0x42; 32]);
        let pkesk = PublicKeyEncryptedSessionKey::from_session_key_v3(
            &mut rand::rng(),
            &session_key,
            SymmetricKeyAlgorithm::AES256,
            &secret.to_public_key().public_subkeys[0],
            false,
        )
        .unwrap();
        let edata = SymEncryptedProtectedData::encrypt_seipdv1(
            &mut rand::rng(),
            SymmetricKeyAlgorithm::AES256,
            session_key.as_ref(),
            &[0x00],
        )
        .unwrap();
        let mut malformed_inner = Vec::new();
        pkesk.to_writer_with_header(&mut malformed_inner).unwrap();
        edata.to_writer_with_header(&mut malformed_inner).unwrap();
        assert_uniform_decryption_failure(&key.secret_key, &malformed_inner, "pw");

        // A signed outer message takes a separate preflight branch.
        let signed_bad_tag = with_outer_signature(&secret, &bad_tag);
        assert!(matches!(
            Message::from_bytes(Cursor::new(&signed_bad_tag)).unwrap(),
            Message::Signed { .. }
        ));
        assert_uniform_decryption_failure(&key.secret_key, &signed_bad_tag, "pw");
    }

    fn assert_matching_pkesks_agree(v6: bool) {
        let key = if v6 {
            create_key_v6_simple("pw", &["Alice <a@example.com>"], CipherSuite::Cv25519Modern)
                .unwrap()
        } else {
            create_key_simple("pw", &["Alice <a@example.com>"]).unwrap()
        };
        let secret = parse_secret_key(&key.secret_key).unwrap();
        let public = secret.to_public_key();
        let recipient = &public.public_subkeys[0];
        let mut rng = rand::rng();
        let first_key = RawSessionKey::from(vec![0x42; 32]);
        let other_key = RawSessionKey::from(vec![0x24; 32]);
        let encrypt_pkesk = |rng: &mut _, session_key: &RawSessionKey| {
            if v6 {
                PublicKeyEncryptedSessionKey::from_session_key_v6(
                    rng,
                    session_key,
                    recipient,
                    false,
                )
                .unwrap()
            } else {
                PublicKeyEncryptedSessionKey::from_session_key_v3(
                    rng,
                    session_key,
                    SymmetricKeyAlgorithm::AES256,
                    recipient,
                    false,
                )
                .unwrap()
            }
        };
        let first = encrypt_pkesk(&mut rng, &first_key);
        let same = encrypt_pkesk(&mut rng, &first_key);
        let other = encrypt_pkesk(&mut rng, &other_key);
        let literal = [0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x'];
        let edata = if v6 {
            SymEncryptedProtectedData::encrypt_seipdv2(
                &mut rng,
                SymmetricKeyAlgorithm::AES256,
                AeadAlgorithm::Ocb,
                ChunkSize::default(),
                first_key.as_ref(),
                &literal,
            )
            .unwrap()
        } else {
            SymEncryptedProtectedData::encrypt_seipdv1(
                &mut rng,
                SymmetricKeyAlgorithm::AES256,
                first_key.as_ref(),
                &literal,
            )
            .unwrap()
        };
        let ciphertext = |packets: &[&PublicKeyEncryptedSessionKey]| {
            let mut out = Vec::new();
            for packet in packets {
                packet.to_writer_with_header(&mut out).unwrap();
            }
            edata.to_writer_with_header(&mut out).unwrap();
            out
        };

        // Distinct PKESKs carrying the same session key are valid.
        let duplicate = ciphertext(&[&first, &same]);
        assert_eq!(
            decrypt_bytes(&key.secret_key, &duplicate, "pw").unwrap(),
            b"x"
        );
        assert_eq!(
            decrypt_and_verify(&key.secret_key, &duplicate, "pw", |_| None)
                .unwrap()
                .plaintext,
            b"x"
        );

        // Either conflicting order must fail, even when the first PKESK
        // alone could decrypt the payload.
        for packets in [[&first, &other], [&other, &first]] {
            let conflicting = ciphertext(&packets);
            assert_uniform_decryption_failure(&key.secret_key, &conflicting, "pw");
        }
    }

    #[test]
    fn matching_v4_pkesks_must_agree_on_session_key() {
        assert_matching_pkesks_agree(false);
    }

    #[test]
    fn matching_v6_pkesks_must_agree_on_session_key() {
        assert_matching_pkesks_agree(true);
    }

    /// Encrypt-only ciphertext should decrypt and report Unsigned.
    #[test]
    fn decrypt_and_verify_encrypt_only_is_unsigned() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();

        // Encrypt-only - no signer.
        let ct = encrypt_bytes_to_multiple(&[alice.public_key.as_bytes()], b"hello world", true)
            .unwrap();

        let result = decrypt_and_verify(&alice.secret_key, &ct, "pw", |_| {
            panic!("resolve_signer must not be invoked for unsigned message");
        })
        .unwrap();

        assert_eq!(result.plaintext, b"hello world");
        assert_eq!(result.signature, DecryptVerifySignature::Unsigned);
    }

    /// Sign-then-encrypt with a known signer should return Good and the
    /// verifier fingerprint must match the signer's primary or signing
    /// subkey fingerprint.
    #[test]
    fn decrypt_and_verify_sign_then_encrypt_good() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("pw", &["Bob <b@example.com>"]).unwrap();

        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "pw",
            &[bob.public_key.as_bytes()],
            b"signed and sealed",
            true,
        )
        .unwrap();

        let mut resolver_calls = 0;
        let result = decrypt_and_verify(&bob.secret_key, &ct, "pw", |issuer_ids| {
            resolver_calls += 1;
            // Caller-side issuer ids must be uppercase hex.
            for id in issuer_ids {
                assert!(
                    id.chars().all(|c| c.is_ascii_hexdigit()),
                    "issuer id must be hex: {id}",
                );
                assert_eq!(id.to_uppercase(), *id, "issuer id must be uppercase");
            }
            Some(alice.public_key.as_bytes().to_vec())
        })
        .unwrap();

        assert_eq!(result.plaintext, b"signed and sealed");
        assert!(
            resolver_calls >= 1,
            "resolve_signer must be invoked at least once for signed payload"
        );
        match result.signature {
            DecryptVerifySignature::Good {
                verifier_fingerprint,
            } => {
                assert_eq!(verifier_fingerprint.len(), 40);
                assert_eq!(
                    verifier_fingerprint.to_uppercase(),
                    verifier_fingerprint,
                    "verifier fingerprint must be uppercase",
                );
            }
            other => panic!("expected Good, got {other:?}"),
        }
    }

    /// Sign-then-encrypt where the resolver returns None for the issuer
    /// must surface UnknownKey with the issuer ids.
    #[test]
    fn decrypt_and_verify_unknown_signer() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("pw", &["Bob <b@example.com>"]).unwrap();

        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "pw",
            &[bob.public_key.as_bytes()],
            b"signed by alice",
            true,
        )
        .unwrap();

        let result = decrypt_and_verify(&bob.secret_key, &ct, "pw", |_| None).unwrap();

        assert_eq!(result.plaintext, b"signed by alice");
        match result.signature {
            DecryptVerifySignature::UnknownKey { issuer_ids } => {
                assert!(!issuer_ids.is_empty(), "must surface issuer ids for UI");
            }
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    /// If the resolver returns the WRONG key (well-formed but not the
    /// actual signer), the signature must fail to verify and we must
    /// report Bad - never Good.
    #[test]
    fn decrypt_and_verify_wrong_signer_key_is_bad() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("pw", &["Bob <b@example.com>"]).unwrap();
        let mallory = create_key_simple("pw", &["Mallory <m@example.com>"]).unwrap();

        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "pw",
            &[bob.public_key.as_bytes()],
            b"signed by alice",
            true,
        )
        .unwrap();

        // Resolver returns Mallory's key for whatever issuer ids. Because
        // the resolver returns Some(_), this exercises the "resolvable but
        // wrong key" path: verification must fail and must not report
        // "Good" for a substituted key.
        let result = decrypt_and_verify(&bob.secret_key, &ct, "pw", |_| {
            Some(mallory.public_key.as_bytes().to_vec())
        })
        .unwrap();

        assert!(
            !matches!(result.signature, DecryptVerifySignature::Good { .. }),
            "must not report Good when caller returns a non-matching key: {:?}",
            result.signature
        );
    }

    /// Wrong passphrase must surface a uniform "Decryption failed" so we
    /// don't leak which step failed.
    #[test]
    fn decrypt_and_verify_wrong_passphrase() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();

        let ct = encrypt_bytes_to_multiple(&[alice.public_key.as_bytes()], b"hello", true).unwrap();

        let err = decrypt_and_verify(&alice.secret_key, &ct, "wrong-pw", |_| None).unwrap_err();
        assert!(err.to_string().contains("Decryption failed"), "got: {err}");
    }

    /// Standalone signed-not-encrypted message should error: this API is
    /// for ciphertext only. We expect a Crypto/Parse error rather than a
    /// "successful decrypt with Unsigned".
    #[test]
    fn decrypt_and_verify_rejects_non_ciphertext() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let signed = sign_bytes(&alice.secret_key, b"hello", "pw").unwrap();
        let err = decrypt_and_verify(&alice.secret_key, &signed, "pw", |_| None).unwrap_err();
        // Either decryption fails (it's not encrypted) or parsing fails;
        // either is fine, just must not silently succeed.
        let msg = err.to_string();
        assert!(
            msg.contains("Decryption failed") || msg.contains("parse"),
            "expected decrypt or parse error, got: {msg}",
        );
    }
}
