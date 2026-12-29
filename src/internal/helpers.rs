//! Internal helper functions.

use std::io::Cursor;

use pgp::composed::{Deserializable, PublicOrSecret, SignedPublicKey, SignedSecretKey};
use pgp::ser::Serialize;
use pgp::types::KeyDetails;

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// RFC 9580 section 6.1 excludes CRC24 on V6 signatures and SEIPDv2 messages.
pub(crate) fn armor_options(
    version: pgp::types::KeyVersion,
) -> pgp::composed::ArmorOptions<'static> {
    pgp::composed::ArmorOptions {
        headers: None,
        include_checksum: version != pgp::types::KeyVersion::V6,
    }
}

/// Publish only a complete file, even when input and output are the same path.
/// Follow existing symlinks but refuse dangling links and non-regular targets.
pub(crate) fn write_message_file(
    path: impl AsRef<std::path::Path>,
    write: impl FnOnce(&mut std::fs::File) -> Result<()>,
) -> Result<()> {
    use std::io::{Error as IoError, ErrorKind};

    let path = path.as_ref();
    let resolved;
    let (path, metadata) = match path.symlink_metadata() {
        Ok(meta) if meta.is_symlink() => {
            resolved = path.canonicalize()?;
            (resolved.as_path(), Some(resolved.metadata()?))
        }
        Ok(meta) => (path, Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => (path, None),
        Err(e) => return Err(e.into()),
    };
    if let Some(meta) = &metadata {
        if !meta.is_file() {
            return Err(
                IoError::new(ErrorKind::InvalidInput, "Output must be a regular file").into(),
            );
        }
        // Rename permission on the directory alone must not grant write access.
        if meta.permissions().readonly() {
            return Err(IoError::new(ErrorKind::PermissionDenied, "Output is read-only").into());
        }
        std::fs::OpenOptions::new().write(true).open(path)?;
    }

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    write(staged.as_file_mut())?;
    // Keep plaintext private until authentication succeeds. Preserve ordinary
    // access bits on replacement, never setuid/setgid bits on new content.
    if let Some(meta) = &metadata {
        let permissions = meta.permissions();
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::Permissions::from_mode(permissions.mode() & 0o777)
        };
        staged.as_file().set_permissions(permissions)?;
    }
    staged.as_file().sync_all()?;
    if metadata.is_some() {
        staged.persist(path)
    } else {
        staged.persist_noclobber(path)
    }
    .map_err(|e| e.error)?;
    Ok(())
}

/// Parse a secret key from bytes (armored or binary).
pub(crate) fn parse_secret_key(data: &[u8]) -> Result<SignedSecretKey> {
    let (mut key, _) =
        SignedSecretKey::from_reader_single_buf(data).map_err(|e| Error::Parse(e.to_string()))?;
    fold_secret_subkeys(&mut key);
    Ok(key)
}

/// A binding on one copy of a subkey applies to every copy of that same key.
/// Fold packet duplicates before any caller selects a latest binding or checks
/// revocation, including verification and secret-key operations.
pub(crate) fn fold_public_subkeys(key: &mut SignedPublicKey) {
    fold_public_packets(&mut key.public_subkeys);
}

pub(crate) fn fold_public_packets(subkeys: &mut Vec<pgp::composed::SignedPublicSubKey>) {
    let mut positions = std::collections::HashMap::new();
    let mut folded: Vec<pgp::composed::SignedPublicSubKey> = Vec::with_capacity(subkeys.len());
    for subkey in std::mem::take(subkeys) {
        let fp = subkey.key.fingerprint();
        if let Some(&idx) = positions.get(&fp) {
            let existing: &mut pgp::composed::SignedPublicSubKey = &mut folded[idx];
            if crate::internal::key_material_matches(&existing.key, &subkey.key) {
                existing.signatures.extend(subkey.signatures);
            }
            continue;
        }
        positions.insert(fp, folded.len());
        folded.push(subkey);
    }
    *subkeys = folded;
}

pub(crate) fn fold_secret_subkeys(key: &mut SignedSecretKey) {
    let mut positions = std::collections::HashMap::new();
    let mut folded: Vec<pgp::composed::SignedSecretSubKey> =
        Vec::with_capacity(key.secret_subkeys.len());
    for subkey in std::mem::take(&mut key.secret_subkeys) {
        let fp = subkey.key.fingerprint();
        if let Some(&idx) = positions.get(&fp) {
            let existing: &mut pgp::composed::SignedSecretSubKey = &mut folded[idx];
            if crate::internal::key_material_matches(
                existing.key.public_key(),
                subkey.key.public_key(),
            ) {
                if !crate::internal::has_usable_secret_material(existing.key.secret_params())
                    && crate::internal::has_usable_secret_material(subkey.key.secret_params())
                {
                    existing.key = subkey.key;
                }
                existing.signatures.extend(subkey.signatures);
            }
            continue;
        }
        positions.insert(fp, folded.len());
        folded.push(subkey);
    }
    key.secret_subkeys = folded;

    key.public_subkeys.retain_mut(|subkey| {
        let Some(&idx) = positions.get(&subkey.key.fingerprint()) else {
            return true;
        };
        let existing = &mut key.secret_subkeys[idx];
        if crate::internal::key_material_matches(existing.key.public_key(), &subkey.key) {
            existing.signatures.append(&mut subkey.signatures);
        }
        false
    });
    fold_public_packets(&mut key.public_subkeys);
}

/// Parse a public key from bytes (armored or binary).
/// Also handles secret key data by extracting the public key.
pub(crate) fn parse_public_key(data: &[u8]) -> Result<SignedPublicKey> {
    parse_key(data).map(|(key, _)| key)
}

/// Dispatch on the first certificate packet, retaining secret material for merge.
pub(crate) fn parse_key_preserving_secret(data: &[u8]) -> Result<PublicOrSecret> {
    let (mut keys, _) =
        PublicOrSecret::from_reader_many_buf(data).map_err(|e| Error::Parse(e.to_string()))?;
    let mut key = keys
        .next()
        .ok_or_else(|| Error::Parse("no matching packet found".into()))?
        .map_err(|e| Error::Parse(e.to_string()))?;
    match &mut key {
        PublicOrSecret::Public(key) => fold_public_subkeys(key),
        PublicOrSecret::Secret(key) => fold_secret_subkeys(key),
    }
    Ok(key)
}

/// Returns the public projection and whether the input contained a secret key.
pub(crate) fn parse_key(data: &[u8]) -> Result<(SignedPublicKey, bool)> {
    match parse_key_preserving_secret(data)? {
        PublicOrSecret::Public(key) => Ok((key, false)),
        PublicOrSecret::Secret(key) => Ok((key.to_public_key(), true)),
    }
}

/// Serialize a secret key to binary format.
///
/// Returns `Zeroizing<Vec<u8>>` so the secret key material is securely
/// erased from memory when the value is dropped.
pub(crate) fn secret_key_to_bytes(key: &SignedSecretKey) -> Result<Zeroizing<Vec<u8>>> {
    key.to_bytes()
        .map(Zeroizing::new)
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Serialize a public key to ASCII-armored format.
pub(crate) fn public_key_to_armored(key: &SignedPublicKey) -> Result<String> {
    key.to_armored_string(None.into())
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Get the fingerprint as a hex string (uppercase, no spaces).
pub(crate) fn fingerprint_to_hex(key: &impl KeyDetails) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

/// Pull the email out of a `"Name <addr@host>"` UID string, or treat a bare
/// `addr@host` token as the email. Returns `None` for comment-only UIDs
/// with no address (so callers don't silently pick a UID with no email).
///
/// Shared between the keystore email-index population and the Autocrypt
/// minimised-key export - keeping the two in sync matters because the
/// keystore's per-UID `email` column is what tools use to look up keys for
/// the address that's about to go into an `Autocrypt:` header, and the
/// export then has to match on the same address.
pub(crate) fn extract_uid_email(uid: &str) -> Option<String> {
    // Bracketed form: `Name <addr@host>` - trim whitespace inside the
    // angle brackets. Some UIDs in the wild include incidental spaces
    // around the address (e.g. "Alice < alice@example.com >"); without
    // trimming we'd return " alice@example.com " and miss the match
    // against `addr.trim()` in autocrypt export, and pollute the
    // keystore email index with whitespace-padded values.
    //
    // The closing `>` MUST be searched after the opening `<` rather than
    // with a naive `uid.find('>')`. A display name can legitimately
    // contain `>` (e.g. `"A>lice <alice@example.com>"`); searching from
    // the start of the string would find the wrong `>`, give an `end`
    // ordinal smaller than `start`, and miss the bracketed address
    // entirely.
    if let Some(start) = uid.find('<') {
        if let Some(rel_end) = uid[start + 1..].find('>') {
            let end = start + 1 + rel_end;
            let inner = uid[start + 1..end].trim();
            // Same shape check as the bare-token branch below: the
            // contents between the brackets must contain `@` and no
            // embedded whitespace. Without this, a malformed UID like
            // `"Name <not_an_email>"` or `"Name <addr with space>"`
            // would put a non-email token into the keystore email index
            // and into Autocrypt address comparisons. Rejecting any
            // `char::is_whitespace()` (not just ASCII `' '`) covers
            // tabs, newlines, and NBSPs that an addr-spec also can't
            // contain.
            if inner.contains('@') && !inner.chars().any(char::is_whitespace) {
                return Some(inner.to_string());
            }
        }
    }
    // Bare-address form: the whole UID is the address. Strip outer
    // whitespace before checking for embedded whitespace - that's how
    // "alice@example.com\n" or "  alice@example.com  " still classifies
    // as a bare email, while "Just A Name" with internal spaces does not.
    let trimmed = uid.trim();
    if trimmed.contains('@') && !trimmed.chars().any(char::is_whitespace) {
        return Some(trimmed.to_string());
    }
    None
}

/// Get the key ID as a hex string.
pub(crate) fn keyid_to_hex(key: &impl KeyDetails) -> String {
    hex::encode_upper(key.legacy_key_id().as_ref())
}

/// Convert a packet-derived time (32-bit creation time plus 32-bit validity) to UTC.
pub(crate) fn system_time_to_datetime(st: std::time::SystemTime) -> jiff::Timestamp {
    jiff::Timestamp::try_from(st).expect("OpenPGP times fit in a Jiff timestamp")
}

/// Get a normalized algorithm name for display.
/// Converts rpgp's internal naming to common OpenPGP names.
pub(crate) fn get_algorithm_name(key: &impl KeyDetails) -> String {
    use pgp::crypto::public_key::PublicKeyAlgorithm;

    match key.algorithm() {
        PublicKeyAlgorithm::RSA => "RSA".to_string(),
        PublicKeyAlgorithm::RSAEncrypt => "RSA".to_string(),
        PublicKeyAlgorithm::RSASign => "RSA".to_string(),
        PublicKeyAlgorithm::EdDSALegacy | PublicKeyAlgorithm::Ed25519 => "EdDSA".to_string(),
        PublicKeyAlgorithm::ECDH => "ECDH".to_string(),
        PublicKeyAlgorithm::ECDSA => "ECDSA".to_string(),
        PublicKeyAlgorithm::X25519 => "X25519".to_string(),
        PublicKeyAlgorithm::X448 => "X448".to_string(),
        alg if alg.is_pqc() => classify_key_algorithm(key).name().to_string(),
        PublicKeyAlgorithm::Ed448 => "Ed448".to_string(),
        PublicKeyAlgorithm::DSA => "DSA".to_string(),
        PublicKeyAlgorithm::Elgamal => "Elgamal".to_string(),
        algo => format!("{:?}", algo),
    }
}

/// Classify an OpenPGP key into a [`crate::types::KeyAlgorithm`], looking
/// into `PublicParams` so that ECDH/Curve25519 is distinguished from
/// ECDH/NIST and `EdDSALegacy` from `Ed25519`.
pub(crate) fn classify_key_algorithm(key: &impl KeyDetails) -> crate::types::KeyAlgorithm {
    use crate::types::KeyAlgorithm;
    use pgp::crypto::public_key::PublicKeyAlgorithm;
    use pgp::types::{EcdhPublicParamsCurve, PublicParams};

    match key.algorithm() {
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSAEncrypt | PublicKeyAlgorithm::RSASign => {
            KeyAlgorithm::Rsa
        }
        PublicKeyAlgorithm::DSA => KeyAlgorithm::Dsa,
        PublicKeyAlgorithm::Elgamal => KeyAlgorithm::Elgamal,
        PublicKeyAlgorithm::EdDSALegacy => KeyAlgorithm::EdDsaLegacy,
        PublicKeyAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
        PublicKeyAlgorithm::Ed448 => KeyAlgorithm::Ed448,
        PublicKeyAlgorithm::X25519 => KeyAlgorithm::X25519,
        PublicKeyAlgorithm::X448 => KeyAlgorithm::X448,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa65Ed25519 => KeyAlgorithm::MlDsa65Ed25519,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa87Ed448 => KeyAlgorithm::MlDsa87Ed448,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake128s => KeyAlgorithm::SlhDsaShake128s,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake128f => KeyAlgorithm::SlhDsaShake128f,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake256s => KeyAlgorithm::SlhDsaShake256s,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlKem768X25519 => KeyAlgorithm::MlKem768X25519,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlKem1024X448 => KeyAlgorithm::MlKem1024X448,
        PublicKeyAlgorithm::ECDSA => KeyAlgorithm::Ecdsa,
        PublicKeyAlgorithm::ECDH => match key.public_params() {
            PublicParams::ECDH(params) => match &params.curve_params {
                EcdhPublicParamsCurve::Curve25519Legacy { .. } => KeyAlgorithm::EcdhCurve25519,
                EcdhPublicParamsCurve::P256 { .. }
                | EcdhPublicParamsCurve::P384 { .. }
                | EcdhPublicParamsCurve::P521 { .. } => KeyAlgorithm::EcdhNist,
                EcdhPublicParamsCurve::Brainpool256 { .. }
                | EcdhPublicParamsCurve::Brainpool384 { .. }
                | EcdhPublicParamsCurve::Brainpool512 { .. } => KeyAlgorithm::EcdhBrainpool,
                _ => KeyAlgorithm::Unknown,
            },
            _ => KeyAlgorithm::Unknown,
        },
        _ => KeyAlgorithm::Unknown,
    }
}

/// Get the bit size for a key based on its algorithm and parameters.
/// Returns 0 if the bit size cannot be determined.
pub(crate) fn get_key_bit_size(key: &impl KeyDetails) -> usize {
    use pgp::crypto::public_key::PublicKeyAlgorithm;

    match key.algorithm() {
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSAEncrypt | PublicKeyAlgorithm::RSASign => {
            // Extract actual RSA modulus bit length from the public parameters
            match key.public_params() {
                pgp::types::PublicParams::RSA(ref rsa) => {
                    use rsa::traits::PublicKeyParts;
                    rsa.key.n().bit_width() as usize
                }
                _ => 0,
            }
        }
        PublicKeyAlgorithm::EdDSALegacy | PublicKeyAlgorithm::Ed25519 => 256,
        PublicKeyAlgorithm::X25519 => 256,
        PublicKeyAlgorithm::X448 => 448,
        // Composite parameters contain both public keys in their wire encoding.
        alg if alg.is_pqc() => key.public_params().write_len() * 8,
        PublicKeyAlgorithm::Ed448 => 448,
        PublicKeyAlgorithm::ECDH => {
            // Could be 256 (Curve25519) or other sizes
            256
        }
        PublicKeyAlgorithm::ECDSA => 256,
        PublicKeyAlgorithm::DSA => 2048,
        PublicKeyAlgorithm::Elgamal => 2048,
        _ => 0,
    }
}

/// Reconstruct the RSA key for SSH signing and card provisioning.
///
/// Decode each factor at its encoded width. The wide-prime constructor
/// validates the components and uses a public modulus-derived width for
/// private operations, even when the primes have different sizes.
pub(crate) fn rsa_private_key(
    public: &pgp::types::RsaPublicParams,
    secret: &pgp::crypto::rsa::SecretKey,
) -> Result<rsa::PrivateKey> {
    use rsa::{traits::PublicKeyParts, BoxedUint};

    let (d, p, q, u) = secret.to_bytes()?;
    let (d, p, q, _u) = (
        Zeroizing::new(d),
        Zeroizing::new(p),
        Zeroizing::new(q),
        Zeroizing::new(u),
    );
    let decode = |bytes: &[u8]| {
        // rPGP bounds RSA components to the size of the modulus.
        let width = bytes.len() as u32 * 8;
        BoxedUint::from_be_slice(bytes, width)
            .map_err(|e| Error::Crypto(format!("Invalid RSA component: {e}")))
    };
    rsa::PrivateKey::from_components_with_wide_primes(
        public.key.n().clone().get(),
        public.key.e().clone(),
        decode(&d)?,
        vec![decode(&p)?, decode(&q)?],
    )
    .map_err(|e| Error::Crypto(format!("Invalid RSA key: {e}")))
}

/// Default maximum decompressed payload size (64 MiB) when reading compressed
/// OpenPGP messages into memory. Prevents decompression bombs (OOM DoS)
/// across software decryption, card decryption, and inline verification.
pub(crate) const MAX_DECOMPRESSED_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum nested OpenPGP Compressed Data packet layers unwrapped before
/// rejecting a message as malformed.
pub(crate) const MAX_COMPRESSION_LAYERS: usize = 8;

/// Bound metadata and packet scanning before rPGP yields a message body.
pub(crate) const MAX_MESSAGE_SIGNATURE_PACKETS: usize = 512;
pub(crate) const MAX_MESSAGE_PACKETS: usize = 4_096;

/// Keep decryption failures indistinguishable after parsing untrusted
/// ciphertext. Resource bounds remain actionable for callers.
pub(crate) fn normalize_decryption_error(error: Error) -> Error {
    match error {
        Error::InvalidInput(message)
            if message.starts_with("OpenPGP ") && message.contains(" exceeds maximum ") =>
        {
            Error::InvalidInput(message)
        }
        _ => Error::Crypto("Decryption failed".into()),
    }
}

/// All successfully recovered PKESKs for one message must carry the same key.
/// rPGP enforces this when it decrypts a message through its key ring.
pub(crate) fn accept_matching_session_key(
    selected: &mut Option<pgp::composed::PlainSessionKey>,
    candidate: pgp::composed::PlainSessionKey,
) -> Result<()> {
    match selected {
        Some(first) if first != &candidate => Err(Error::Crypto("Decryption failed".into())),
        Some(_) => Ok(()),
        None => {
            *selected = Some(candidate);
            Ok(())
        }
    }
}

pub(crate) fn check_message_signature_count(count: usize) -> Result<()> {
    if count > MAX_MESSAGE_SIGNATURE_PACKETS {
        return Err(Error::InvalidInput(format!(
            "OpenPGP message exceeds maximum signature packet count ({MAX_MESSAGE_SIGNATURE_PACKETS})"
        )));
    }
    Ok(())
}

fn check_message_packet_metadata_reader(reader: impl std::io::BufRead) -> Result<()> {
    use std::io::Read as _;

    let mut packets = pgp::packet::PacketParser::new(reader);
    let mut signatures = 0usize;
    let mut total_packets = 0usize;
    let mut skipped_bytes_remaining = MAX_DECOMPRESSED_MESSAGE_BYTES;
    while let Some(packet) = packets.next_ref() {
        let mut packet = packet.map_err(|e| Error::Parse(e.to_string()))?;
        total_packets += 1;
        if total_packets > MAX_MESSAGE_PACKETS {
            return Err(Error::InvalidInput(format!(
                "OpenPGP message exceeds maximum packet count ({MAX_MESSAGE_PACKETS})"
            )));
        }
        let tag = packet.packet_header().tag();
        if matches!(
            tag,
            pgp::types::Tag::Signature | pgp::types::Tag::OnePassSignature
        ) {
            signatures += 1;
            check_message_signature_count(signatures)?;
        }
        // rPGP's signed-message reader parses skipped packets before the
        // closing signatures. Bound their bodies before it can allocate them.
        if matches!(
            tag,
            pgp::types::Tag::Padding
                | pgp::types::Tag::Marker
                | pgp::types::Tag::UnassignedNonCritical(_)
                | pgp::types::Tag::Experimental(_)
        ) {
            let size = std::io::copy(
                &mut (&mut packet).take((skipped_bytes_remaining as u64) + 1),
                &mut std::io::sink(),
            )
            .map_err(|e| Error::Crypto(e.to_string()))? as usize;
            if size > skipped_bytes_remaining {
                return Err(Error::InvalidInput(
                    "OpenPGP ignored packet data exceeds maximum allowed size".into(),
                ));
            }
            skipped_bytes_remaining -= size;
        }
        packet.skip().map_err(|e| Error::Parse(e.to_string()))?;
    }
    Ok(())
}

fn check_message_packet_metadata(bytes: &[u8]) -> Result<()> {
    check_message_packet_metadata_reader(Cursor::new(bytes))
}

/// Decrypt and inspect the inner packet stream before rPGP constructs a
/// `Message`. Its parser retains every leading signature and creates a hasher
/// for each one, so checking the returned message would be too late.
pub(crate) fn decrypt_message_bounded<'a>(
    message: pgp::composed::Message<'a>,
    session_key: &pgp::composed::PlainSessionKey,
    allow_legacy: bool,
    input_len: usize,
) -> Result<pgp::composed::Message<'a>> {
    let pgp::composed::Message::Encrypted { mut edata, .. } = message else {
        return Err(Error::Crypto("Message is not encrypted".into()));
    };
    decrypt_edata_bounded(&mut edata, session_key, allow_legacy, input_len, true)
}

/// Preflight an encrypted message inside outer signature readers. The caller
/// reparses the original input afterward so those readers retain their
/// trailing signature packets.
pub(crate) fn check_signed_encrypted_message_bounded(
    mut message: pgp::composed::Message<'_>,
    session_key: &pgp::composed::PlainSessionKey,
    allow_legacy: bool,
    input_len: usize,
) -> Result<()> {
    let mut inner = &mut message;
    loop {
        match inner {
            pgp::composed::Message::Signed { reader, .. } => {
                inner = reader.get_mut().map_err(|e| Error::Crypto(e.to_string()))?;
            }
            pgp::composed::Message::Encrypted { edata, .. } => {
                let _ = decrypt_edata_bounded(edata, session_key, allow_legacy, input_len, false)?;
                return Ok(());
            }
            _ => return Err(Error::Crypto("Message is not encrypted".into())),
        }
    }
}

fn decrypt_edata_bounded<'a>(
    edata: &mut pgp::composed::Edata<'a>,
    session_key: &pgp::composed::PlainSessionKey,
    allow_legacy: bool,
    input_len: usize,
    finalize_outer: bool,
) -> Result<pgp::composed::Message<'a>> {
    use std::io::Read as _;

    let options = if allow_legacy {
        pgp::composed::DecryptionOptions::new().enable_legacy()
    } else {
        pgp::composed::DecryptionOptions::default()
    };
    edata
        .decrypt_with_options(session_key, options)
        .map_err(|e| Error::Crypto(e.to_string()))?;

    // Keep the decrypted packet stream
    // within the same input-sized budget (or the standard 64 MiB allowance)
    // before allocating any signature hashers or parsing packet bodies.
    let limit = input_len.max(MAX_DECOMPRESSED_MESSAGE_BYTES);
    let mut decoded = Vec::new();
    (&mut *edata)
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut decoded)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    if decoded.len() > limit {
        return Err(Error::InvalidInput(format!(
            "OpenPGP decrypted message exceeds maximum allowed size ({limit} bytes)"
        )));
    }
    // An enclosing Signed reader owns its trailing signature packets. For a
    // root encrypted message, check trailing packets here before dropping the
    // original reader.
    if finalize_outer {
        let mut remaining = MAX_DECOMPRESSED_MESSAGE_BYTES;
        let mut packets_seen = 0;
        let body = edata.get_mut().map_err(|e| Error::Crypto(e.to_string()))?;
        drain_trailing_bytes_bounded(body, &mut remaining)?;
        finalize_enclosing_reader_bounded(
            body.get_mut().map_err(|e| Error::Crypto(e.to_string()))?,
            &mut remaining,
            &mut packets_seen,
        )?;
    }
    check_message_packet_metadata(&decoded)?;
    pgp::composed::Message::from_bytes(Cursor::new(decoded))
        .map_err(|e| Error::Parse(e.to_string()))
}

/// Locate the session-key packets inside any outer signatures without
/// consuming the message or implying that the signatures have been verified.
pub(crate) fn message_esks<'a>(
    mut message: &'a pgp::composed::Message<'_>,
) -> std::io::Result<&'a [pgp::composed::Esk]> {
    use pgp::composed::Message;
    while let Message::Signed { reader, .. } = message {
        message = reader.get_ref()?;
    }
    match message {
        Message::Encrypted { esk, .. } => Ok(esk),
        _ => Ok(&[]),
    }
}

/// A repeatable input for packet preflight and parsing. Readers are consumed
/// sequentially, including the second pass for signatures around ciphertext.
pub(crate) trait MessageInput {
    fn len(&self) -> usize;
    fn reader(&self) -> Result<impl std::io::BufRead + Send + std::fmt::Debug>;

    fn checked_message(&self) -> Result<pgp::composed::Message<'_>> {
        check_message_input_metadata(self.reader()?)?;
        pgp::composed::Message::from_reader(self.reader()?)
            .map(|(message, _)| message)
            .map_err(|e| Error::Parse(e.to_string()))
    }
}

impl MessageInput for [u8] {
    fn len(&self) -> usize {
        self.len()
    }
    fn reader(&self) -> Result<impl std::io::BufRead + Send + std::fmt::Debug> {
        Ok(self)
    }
}

/// Snapshot external streams once so a changing file cannot invalidate
/// packet limits between the preflight and the parser.
pub(crate) struct MessageFile {
    file: std::fs::File,
    len: usize,
}

impl MessageFile {
    pub(crate) fn snapshot(mut input: impl std::io::Read) -> Result<Self> {
        let mut file = tempfile::tempfile()?;
        let len = std::io::copy(&mut input, &mut file)?;
        let len =
            usize::try_from(len).map_err(|_| Error::InvalidInput("Message too large".into()))?;
        Ok(Self { file, len })
    }
}

impl MessageInput for MessageFile {
    fn len(&self) -> usize {
        self.len
    }
    fn reader(&self) -> Result<impl std::io::BufRead + Send + std::fmt::Debug> {
        use std::io::Seek;
        let mut file = &self.file;
        file.rewind()?;
        Ok(std::io::BufReader::new(file))
    }
}

/// Scan outer signature metadata before pgp allocates signature hashers.
/// Follow its binary dispatch even if a literal packet contains ASCII armor.
fn check_message_input_metadata(mut input: impl std::io::BufRead) -> Result<()> {
    if input.fill_buf()?.first().is_some_and(|b| b & 0x80 != 0) {
        check_message_packet_metadata_reader(input)
    } else {
        let mut dearmor = pgp::armor::Dearmor::new(input);
        dearmor
            .read_header()
            .map_err(|e| Error::Parse(e.to_string()))?;
        check_message_packet_metadata_reader(std::io::BufReader::new(dearmor))
    }
}

/// Consume allowed trailing packets without rPGP's unbounded padding buffer.
/// Reaching the encrypted reader's EOF also checks its final AEAD tag.
fn check_trailing_packets_bounded(
    reader: impl std::io::BufRead,
    remaining: &mut usize,
    packets_seen: &mut usize,
) -> Result<()> {
    use std::io::Read as _;

    let mut packets = pgp::packet::PacketParser::new(reader);
    while let Some(packet) = packets.next_ref() {
        let mut packet = packet.map_err(|e| Error::Parse(e.to_string()))?;
        *packets_seen += 1;
        if *packets_seen > MAX_MESSAGE_PACKETS {
            return Err(Error::InvalidInput(
                "OpenPGP message exceeds maximum trailing packet count".into(),
            ));
        }
        if !matches!(
            packet.packet_header().tag(),
            pgp::types::Tag::Padding
                | pgp::types::Tag::Marker
                | pgp::types::Tag::UnassignedNonCritical(_)
                | pgp::types::Tag::Experimental(_)
        ) {
            return Err(Error::InvalidInput(
                "Unexpected trailing OpenPGP packet".into(),
            ));
        }
        let size = std::io::copy(
            &mut (&mut packet).take((*remaining as u64) + 1),
            &mut std::io::sink(),
        )
        .map_err(|e| Error::Crypto(e.to_string()))? as usize;
        if size > *remaining {
            return Err(Error::InvalidInput(
                "OpenPGP trailing packet data exceeds maximum allowed size".into(),
            ));
        }
        *remaining -= size;
    }
    Ok(())
}

fn drain_trailing_bytes_bounded(
    reader: &mut impl std::io::Read,
    remaining: &mut usize,
) -> Result<()> {
    use std::io::Read as _;

    let size = std::io::copy(
        &mut reader.take((*remaining as u64) + 1),
        &mut std::io::sink(),
    )
    .map_err(|e| Error::Crypto(e.to_string()))? as usize;
    if size > *remaining {
        return Err(Error::InvalidInput(
            "OpenPGP trailing data exceeds maximum allowed size".into(),
        ));
    }
    *remaining -= size;
    Ok(())
}

fn finalize_enclosing_reader_bounded(
    reader: &mut pgp::composed::MessageReader<'_>,
    remaining: &mut usize,
    packets_seen: &mut usize,
) -> Result<()> {
    match reader {
        pgp::composed::MessageReader::Compressed(compressed) => {
            let body = compressed
                .get_mut()
                .map_err(|e| Error::Crypto(e.to_string()))?;
            drain_trailing_bytes_bounded(body, remaining)?;
            finalize_enclosing_reader_bounded(
                body.get_mut().map_err(|e| Error::Crypto(e.to_string()))?,
                remaining,
                packets_seen,
            )
        }
        pgp::composed::MessageReader::Edata(edata) => {
            check_trailing_packets_bounded(edata.as_mut(), remaining, packets_seen)?;
            let body = edata.get_mut().map_err(|e| Error::Crypto(e.to_string()))?;
            finalize_enclosing_reader_bounded(
                body.get_mut().map_err(|e| Error::Crypto(e.to_string()))?,
                remaining,
                packets_seen,
            )
        }
        pgp::composed::MessageReader::Reader(root) => {
            check_trailing_packets_bounded(root.as_mut(), remaining, packets_seen)
        }
    }
}

/// Unwrap nested OpenPGP Compressed Data layers up to [`MAX_COMPRESSION_LAYERS`].
///
/// Returns `(unwrapped_message, was_compressed)`.
pub(crate) fn decompress_message_bounded(
    mut message: pgp::composed::Message<'_>,
) -> Result<(pgp::composed::Message<'_>, bool)> {
    let mut was_compressed = false;
    let mut layers = 0usize;
    while message.is_compressed() {
        if layers >= MAX_COMPRESSION_LAYERS {
            return Err(Error::InvalidInput(format!(
                "OpenPGP message exceeds maximum compression nesting depth ({MAX_COMPRESSION_LAYERS})"
            )));
        }
        // rPGP parses leading signature packets inside `decompress()` before
        // returning a Message. Read and inspect the decoded packet stream first.
        // Keep the enclosing readers until the decoded stream and its trailing
        // packets have been checked, including the SEIPD v2 final tag.
        message = match message {
            pgp::composed::Message::Compressed { reader, .. } => {
                use std::io::Read as _;
                let mut decoded = Vec::new();
                let mut stream = reader
                    .decompress()
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                (&mut stream)
                    .take((MAX_DECOMPRESSED_MESSAGE_BYTES as u64) + 1)
                    .read_to_end(&mut decoded)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                if decoded.len() > MAX_DECOMPRESSED_MESSAGE_BYTES {
                    return Err(Error::InvalidInput(format!(
                        "OpenPGP decompressed message exceeds maximum allowed size ({MAX_DECOMPRESSED_MESSAGE_BYTES} bytes)"
                    )));
                }
                let mut remaining = MAX_DECOMPRESSED_MESSAGE_BYTES;
                let mut packets_seen = 0;
                let body = stream.get_mut().map_err(|e| Error::Crypto(e.to_string()))?;
                drain_trailing_bytes_bounded(body, &mut remaining)?;
                finalize_enclosing_reader_bounded(
                    body.get_mut().map_err(|e| Error::Crypto(e.to_string()))?,
                    &mut remaining,
                    &mut packets_seen,
                )?;
                check_message_packet_metadata(&decoded)?;
                pgp::composed::Message::from_bytes(Cursor::new(decoded))
                    .map_err(|e| Error::Parse(e.to_string()))?
            }
            _ => unreachable!("is_compressed checked above"),
        };
        was_compressed = true;
        layers += 1;
    }
    Ok((message, was_compressed))
}

/// Compute the maximum payload byte budget for a message: compressed payloads
/// are bounded by [`MAX_DECOMPRESSED_MESSAGE_BYTES`], while uncompressed
/// payloads allow at least `input_len` (already resident in memory).
pub(crate) fn message_payload_limit(was_compressed: bool, input_len: usize) -> usize {
    if was_compressed {
        MAX_DECOMPRESSED_MESSAGE_BYTES
    } else {
        input_len.max(MAX_DECOMPRESSED_MESSAGE_BYTES)
    }
}

/// Read a message's body without invoking rPGP's allocating EOF handler.
fn read_message_body_only(
    message: &mut pgp::composed::Message<'_>,
    buf: &mut [u8],
) -> Result<usize> {
    use std::io::Read as _;

    let read = match message {
        pgp::composed::Message::Literal { reader, .. } => reader.read(buf),
        pgp::composed::Message::Signed { reader, .. } => reader.read(buf),
        pgp::composed::Message::Compressed { reader, .. } => reader.read(buf),
        pgp::composed::Message::Encrypted { edata, .. } => edata.read(buf),
    };
    read.map_err(|e| Error::Crypto(e.to_string()))
}

/// Finish the packet body and check allowed trailing packets without rPGP's
/// `Message::check_trailing_data`, which buffers each packet in a `Vec`.
fn finalize_message_trailing_bounded(message: &mut pgp::composed::Message<'_>) -> Result<()> {
    let mut remaining = MAX_DECOMPRESSED_MESSAGE_BYTES;
    let mut packets_seen = 0;
    let body = message
        .get_mut()
        .map_err(|e| Error::Crypto(e.to_string()))?;
    drain_trailing_bytes_bounded(body, &mut remaining)?;
    finalize_enclosing_reader_bounded(
        body.get_mut().map_err(|e| Error::Crypto(e.to_string()))?,
        &mut remaining,
        &mut packets_seen,
    )
}

/// Copy bounded data into an unpublished destination and check trailing packets.
pub(crate) fn write_message_bounded(
    message: &mut pgp::composed::Message<'_>,
    max_bytes: usize,
    mut out: impl std::io::Write,
) -> Result<()> {
    let mut buf = [0u8; 8192];
    let mut total: usize = 0;
    loop {
        let next = buf
            .len()
            .min(max_bytes.saturating_sub(total).saturating_add(1));
        let n = read_message_body_only(message, &mut buf[..next])?;
        if n == 0 {
            return finalize_message_trailing_bounded(message);
        }
        total = total.saturating_add(n);
        if total > max_bytes {
            return Err(Error::InvalidInput(format!(
                "OpenPGP message payload exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        out.write_all(&buf[..n])?;
    }
}

/// Read an OpenPGP message body into a `Vec<u8>` without exceeding `max_bytes`.
pub(crate) fn read_message_bounded(
    message: &mut pgp::composed::Message<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_message_bounded(message, max_bytes, &mut out)?;
    Ok(out)
}

/// Drain an OpenPGP message body into a small stack buffer (populating inline
/// signature hash state) without exceeding `max_bytes` or buffering the payload.
#[cfg(test)]
fn drain_message_bounded(message: &mut pgp::composed::Message<'_>, max_bytes: usize) -> Result<()> {
    write_message_bounded(message, max_bytes, std::io::sink())
}

/// Normalize and validate subkey fingerprint / long key-ID selectors for
/// subkey expiry renewal (software and smartcard).
///
/// Accepts 16-hex-char long key IDs, 40-hex-char V4 fingerprints, and
/// 64-hex-char V6 fingerprints (case-insensitive, ignoring whitespace and an
/// optional `0x` prefix). Rejects empty strings, short prefixes, and non-hex
/// input so a malformed selector can never accidentally match every subkey.
pub(crate) fn normalize_subkey_fingerprint_selectors(fingerprints: &[&str]) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(fingerprints.len());
    for raw in fingerprints {
        let stripped: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let hex_part = stripped
            .strip_prefix("0x")
            .or_else(|| stripped.strip_prefix("0X"))
            .unwrap_or(&stripped);
        if !matches!(hex_part.len(), 16 | 40 | 64)
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::InvalidInput(format!(
                "Invalid subkey fingerprint or key ID selector: '{raw}'"
            )));
        }
        normalized.push(hex_part.to_ascii_uppercase());
    }
    Ok(normalized)
}

/// Check whether a subkey matches any normalized selector produced by
/// [`normalize_subkey_fingerprint_selectors`].
pub(crate) fn subkey_matches_fingerprint_selector(
    subkey_fp: &str,
    subkey_key_id: &str,
    selectors: &[String],
) -> bool {
    selectors.iter().any(|sel| {
        if sel.len() == 16 {
            subkey_key_id.eq_ignore_ascii_case(sel)
        } else {
            subkey_fp.eq_ignore_ascii_case(sel)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::Message;
    use pgp::packet::PacketHeader;
    use pgp::types::Tag;

    #[test]
    fn oversized_trailing_padding_is_bounded_for_read_and_drain() {
        // A one-byte Literal Data payload followed by a Padding packet whose
        // body exceeds the separate trailing-packet budget.
        let mut encoded = vec![0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x'];
        let padding_size = MAX_DECOMPRESSED_MESSAGE_BYTES + 1;
        PacketHeader::new_fixed(Tag::Padding, padding_size as u32)
            .to_writer(&mut encoded)
            .unwrap();
        encoded.resize(encoded.len() + padding_size, 0);

        for drain in [false, true] {
            let mut message = Message::from_bytes(Cursor::new(&encoded)).unwrap();
            let result = if drain {
                drain_message_bounded(&mut message, 1)
            } else {
                read_message_bounded(&mut message, 1).map(|_| ())
            };
            assert!(matches!(
                result,
                Err(Error::InvalidInput(text)) if text.contains("trailing packet data")
            ));
        }
        assert!(matches!(
            check_message_input_metadata(encoded.as_slice()),
            Err(Error::InvalidInput(text)) if text.contains("ignored packet data")
        ));
    }
}
