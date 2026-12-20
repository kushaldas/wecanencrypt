//! Windows signing regressions for PowerShell output and Git object payloads.
//!
//! Check the verified bytes as well as the signature. A signature over text
//! corrupted during decoding can still verify successfully.

use std::fs;
use wecanencrypt::{
    create_key, sign_bytes, sign_bytes_cleartext, sign_bytes_cleartext_with_primary_key,
    sign_bytes_detached, sign_bytes_detached_with_hash, sign_file_cleartext,
    verify_and_extract_bytes, verify_bytes_detached, CipherSuite, Error, GeneratedKey, Result,
    SubkeyFlags,
};

/// Exact output of `'hello' > hello.txt` in Windows PowerShell 5.1, including CRLF.
const POWERSHELL_HELLO: &[u8] = b"\xff\xfeh\0e\0l\0l\0o\0\r\0\n\0";

/// Allow both the default signing subkey and the explicit primary-key path.
fn signing_key() -> Result<GeneratedKey> {
    create_key(
        "",
        &["Test <test@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::signing_only(),
        true,
        false,
    )
}

/// Reject real Windows PowerShell 5.1 output without creating a signed file.
#[test]
fn powershell_file_requires_explicit_utf8_conversion() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("hello.txt");
    let output = dir.path().join("hello.txt.asc");

    // PowerShell 7 (pwsh) defaults to UTF-8 and would miss the original bug.
    #[cfg(windows)]
    {
        let status = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "'hello' > hello.txt",
            ])
            .current_dir(dir.path())
            .status()?;
        assert!(status.success());
        assert_eq!(fs::read(&input)?, POWERSHELL_HELLO);
    }
    #[cfg(not(windows))]
    fs::write(&input, POWERSHELL_HELLO)?;

    let key = signing_key()?;
    let result = sign_file_cleartext(&key.secret_key, &input, &output, "");
    assert!(matches!(result, Err(Error::InvalidInput(ref message))
        if message.contains("UTF-8") && message.contains("detached")));
    assert!(!output.try_exists()?);
    assert_eq!(fs::read(&input)?, POWERSHELL_HELLO);

    // The caller can explicitly save the same text as UTF-8 with Windows CRLF.
    fs::write(&input, b"hello\r\n")?;
    sign_file_cleartext(&key.secret_key, &input, &output, "")?;
    let signed = fs::read(output)?;
    // Extraction normalizes CRLF to LF. Preserve exactly one final newline.
    assert_eq!(
        verify_and_extract_bytes(key.public_key.as_bytes(), &signed)?,
        b"hello\n"
    );
    Ok(())
}

/// Preserve UTF-8 text, including an interior U+FEFF, with or without a BOM.
#[test]
fn unicode_text_survives_cleartext_signing() -> Result<()> {
    let key = signing_key()?;
    let text = "Hej Åsa! 🦀\n- a\u{feff}b";
    let marked = format!("\u{feff}{text}");
    for input in [text.as_bytes(), marked.as_bytes()] {
        let signed = sign_bytes_cleartext_with_primary_key(&key.secret_key, input, "")?;
        assert_eq!(
            verify_and_extract_bytes(key.public_key.as_bytes(), &signed)?,
            text.as_bytes()
        );
    }
    Ok(())
}

/// Even well-formed UTF-16 must be converted explicitly by the caller.
#[test]
fn both_software_signers_reject_utf16() -> Result<()> {
    let key = signing_key()?;
    let text = "\u{feff}Hej Åsa! 🦀\r\n";
    let le: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let be: Vec<_> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for input in [&le, &be] {
        assert!(matches!(
            sign_bytes_cleartext(&key.secret_key, input, ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            sign_bytes_cleartext_with_primary_key(&key.secret_key, input, ""),
            Err(Error::InvalidInput(_))
        ));
    }
    Ok(())
}

/// Never sign replacement characters for malformed UTF-8 or UTF-16.
#[test]
fn malformed_cleartext_is_rejected() -> Result<()> {
    let key = signing_key()?;
    for input in [
        &b"bad\x80"[..],
        b"\xff\xfeA",           // Incomplete code unit.
        b"\xff\xfe\x00\xd8",    // Unpaired high surrogate.
        b"\xfe\xff\xdc\x00",    // Unpaired low surrogate.
        b"\xff\xfe\0\0A\0\0\0", // UTF-32LE shares the UTF-16LE prefix.
        b"\0\0\xfe\xff\0\0\0A", // UTF-32BE.
    ] {
        assert!(
            matches!(
                sign_bytes_cleartext(&key.secret_key, input, ""),
                Err(Error::InvalidInput(_))
            ),
            "unexpected result for {input:x?}"
        );
    }
    Ok(())
}

/// Bad text must fail before key lookup or any interaction with a card.
#[cfg(feature = "card")]
#[test]
fn card_rejects_non_utf8_before_key_lookup() {
    for input in [POWERSHELL_HELLO, b"\xfe\xff\0A", b"bad\x80"] {
        let result = wecanencrypt::card::sign_text_cleartext_on_card(input, &[], &[], None);
        assert!(matches!(result, Err(Error::InvalidInput(_))));
    }
}

/// Byte-oriented signatures must continue to cover the original file verbatim.
#[test]
fn binary_and_detached_signatures_preserve_utf16_bytes() -> Result<()> {
    let key = signing_key()?;
    let public = key.public_key.as_bytes();
    let signed = sign_bytes(&key.secret_key, POWERSHELL_HELLO, "")?;
    assert_eq!(verify_and_extract_bytes(public, &signed)?, POWERSHELL_HELLO);
    let sig = sign_bytes_detached(&key.secret_key, POWERSHELL_HELLO, "")?;
    assert!(verify_bytes_detached(
        public,
        POWERSHELL_HELLO,
        sig.as_bytes()
    )?);
    assert!(!verify_bytes_detached(
        public,
        b"hello\r\n",
        sig.as_bytes()
    )?);
    Ok(())
}

/// Git supplies the unsigned commit object to the detached signer. A Latin-1
/// message can contain bytes that would fail strict UTF-8 cleartext decoding.
#[test]
fn git_commit_signature_covers_original_latin1_message() -> Result<()> {
    let key = signing_key()?;
    let headers = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                    author Alice <alice@example.org> 1700000000 +0100\n\
                    committer Alice <alice@example.org> 1700000000 +0100\n\
                    encoding ISO-8859-1\n\n";
    let commit = [headers.as_slice(), b"Update \xa7 1\n"].concat();
    let sig = sign_bytes_detached_with_hash(&key.secret_key, &commit, "", None)?;
    let public = key.public_key.as_bytes();
    let armor = sig.armored.as_bytes();
    assert!(verify_bytes_detached(public, &commit, armor)?);

    // The same visible character encoded as UTF-8 changes the Git object.
    let recoded = [headers.as_slice(), "Update § 1\n".as_bytes()].concat();
    assert!(!verify_bytes_detached(public, &recoded, armor)?);
    Ok(())
}

/// An annotated tag can have LF headers and a message copied from a CRLF file.
/// Detached verification must detect even a line-ending-only change.
#[test]
fn git_tag_signature_covers_windows_line_endings() -> Result<()> {
    let key = signing_key()?;
    let tag = "object 0123456789abcdef0123456789abcdef01234567\n\
               type commit\n\
               tag v1.0\n\
               tagger Alice <alice@example.org> 1700000000 +0100\n\n\
               Release v1.0\r\n\r\nSigned on Windows.\r\n";
    let sig = sign_bytes_detached_with_hash(&key.secret_key, tag.as_bytes(), "", None)?;
    let public = key.public_key.as_bytes();
    let armor = sig.armored.as_bytes();
    assert!(verify_bytes_detached(public, tag.as_bytes(), armor)?);
    let normalized = tag.replace("\r\n", "\n");
    assert!(!verify_bytes_detached(
        public,
        normalized.as_bytes(),
        armor
    )?);
    Ok(())
}
