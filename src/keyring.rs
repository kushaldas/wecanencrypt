//! OpenPGP keyring file operations.
//!
//! These helpers read and write concatenated OpenPGP certificate streams such
//! as `pubring.gpg` style files. Each parsed key is returned with both its
//! [`KeyInfo`] summary and its serialized key bytes, which lets applications
//! inspect the keyring and then import or store selected entries unchanged.

use crate::error::{Error, Result};
use crate::internal::{parse_public_key, TrackedIo};
use crate::types::KeyInfo;
use pgp::composed::PublicOrSecret;
use pgp::ser::Serialize;
use std::path::Path;

/// Parse a keyring file containing multiple keys.
///
/// A read failure returns [`Error::Io`] even after some keys have been parsed.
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
    parse_keyring(std::fs::File::open(path)?)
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
    parse_certificates(data)
}

fn parse_keyring(reader: impl std::io::Read) -> Result<Vec<(KeyInfo, Vec<u8>)>> {
    let mut input = TrackedIo::new(reader);
    let result = parse_certificates(std::io::BufReader::new(&mut input));
    input.finish(result)
}

fn parse_certificates(input: impl std::io::BufRead) -> Result<Vec<(KeyInfo, Vec<u8>)>> {
    let mut results = Vec::new();
    let (keys, _) =
        PublicOrSecret::from_reader_many_buf(input).map_err(|e| Error::Parse(e.to_string()))?;
    for key_result in keys {
        match key_result {
            Ok(key) => {
                // A keyring export always returns public packets only.
                let mut key = match key {
                    PublicOrSecret::Public(key) => key,
                    PublicOrSecret::Secret(key) => key.to_public_key(),
                };
                crate::internal::fold_public_subkeys(&mut key);
                let bytes = key.to_bytes().map_err(|e| Error::Crypto(e.to_string()))?;
                let info = crate::parse::extract_key_info(&key, false, true)?;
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
/// A write failure returns [`Error::Io`] and leaves the destination unchanged.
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
    crate::internal::write_message_file(output, |out| write_keyring(keys, out))
}

fn write_keyring(keys: &[&[u8]], out: impl std::io::Write) -> Result<()> {
    let mut out = TrackedIo::new(out);
    let result = keys.iter().try_for_each(|key_data| {
        parse_public_key(key_data)?
            .to_writer(&mut out)
            .map_err(|e| Error::Crypto(e.to_string()))
    });
    out.finish(result)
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
    if keys.is_empty() {
        return Ok(String::new());
    }
    // A keyring is a stream of packets in a single armor block. pgp's
    // reader stops at the end of the first block.
    let certificates = keys
        .iter()
        .map(|key| parse_public_key(key))
        .collect::<Result<Vec<_>>>()?;
    let mut armored = Vec::new();
    pgp::armor::write(
        &certificates,
        pgp::armor::BlockType::PublicKey,
        &mut armored,
        None,
        false,
    )
    .map_err(|e| Error::Crypto(e.to_string()))?;
    String::from_utf8(armored).map_err(|e| Error::Crypto(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read};

    struct ReadFailure(io::ErrorKind);

    impl Read for ReadFailure {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "keyring read failed"))
        }
    }

    #[test]
    fn keyring_io_errors_never_return_partial_results() {
        let key = crate::create_key_simple("", &["Alice"]).unwrap();
        let binary = parse_public_key(key.public_key.as_bytes())
            .unwrap()
            .to_bytes()
            .unwrap();
        let mut partial = binary.clone();
        partial.extend_from_slice(&binary[..binary.len() / 2]);
        for prefix in [&[][..], &binary, &partial] {
            for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::UnexpectedEof] {
                let reader = prefix.chain(ReadFailure(kind));
                let result = parse_keyring(reader);
                assert!(
                    matches!(result, Err(Error::Io(ref e))
                    if e.kind() == kind && e.to_string() == "keyring read failed"),
                    "read failure after {} bytes was lost ({kind:?})",
                    prefix.len()
                );
            }
        }
        assert!(matches!(
            parse_keyring_bytes(b"not armor"),
            Err(Error::Parse(_))
        ));
    }

    #[test]
    fn keyring_io_errors_preserve_short_writes() {
        let key = crate::create_key_simple("", &["Alice"]).unwrap();
        let err = write_keyring(&[key.public_key.as_bytes()], &mut [0u8; 8][..]).unwrap_err();
        assert!(
            matches!(err, Error::Io(ref e) if e.kind() == io::ErrorKind::WriteZero),
            "{err:?}"
        );
    }
}
