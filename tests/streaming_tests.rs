use std::fs;
use std::io::{self, Read};

use tempfile::tempdir;
use wecanencrypt::{
    bytes_encrypted_for, create_key_simple, create_key_v6_simple, decrypt_file,
    decrypt_reader_to_file, encrypt_file, encrypt_reader_to_file, export_keyring_armored,
    file_encrypted_for, parse_key_bytes, parse_keyring_bytes, sign_file, sign_file_detached,
    verify_and_extract_file, verify_file, verify_file_detached, CipherSuite,
};

#[test]
fn file_round_trips_preserve_binary_data_and_allow_same_path() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("message");
    let payload: Vec<u8> = (0..=255).cycle().take(131_075).collect();
    for (key, checksum) in [
        (create_key_simple("", &["Alice"]).unwrap(), true),
        (
            create_key_v6_simple("", &["Bob"], CipherSuite::Cv25519Modern).unwrap(),
            false,
        ),
    ] {
        let public = key.public_key.as_bytes();
        fs::write(&path, &payload).unwrap();
        let sig = sign_file_detached(&key.secret_key, &path, "").unwrap();
        assert!(verify_file_detached(public, &path, sig.as_bytes()).unwrap());
        sign_file(&key.secret_key, &path, &path, "").unwrap();
        assert!(verify_file(public, &path).unwrap());
        verify_and_extract_file(public, &path, &path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), payload);

        encrypt_file(public, &path, &path, true).unwrap();
        let mut ciphertext = b"Leading text\n".to_vec();
        let armor = fs::read_to_string(&path).unwrap();
        assert_eq!(armor.lines().any(|line| line.starts_with('=')), checksum);
        ciphertext.extend_from_slice(armor.as_bytes());
        fs::write(&path, &ciphertext).unwrap();
        let ids = file_encrypted_for(&path).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids, bytes_encrypted_for(&ciphertext).unwrap());
        decrypt_file(&key.secret_key, &path, &path, "").unwrap();
        assert_eq!(fs::read(&path).unwrap(), payload);
    }
}

#[test]
fn detached_verification_distinguishes_read_errors_from_bad_signatures() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("data");
    let key = create_key_simple("", &["Alice"]).unwrap();
    let public = key.public_key.as_bytes();
    fs::write(&path, b"signed").unwrap();
    let sig = sign_file_detached(&key.secret_key, &path, "").unwrap();
    fs::write(&path, b"changed").unwrap();
    assert!(!verify_file_detached(public, &path, sig.as_bytes()).unwrap());
    // On Linux the directory opens and rewinds successfully, then fails on read.
    assert!(matches!(
        verify_file_detached(public, dir.path(), sig.as_bytes()),
        Err(wecanencrypt::Error::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn file_publication_replaces_the_target_and_preserves_the_link_and_mode() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let target = dir.path().join("data");
    let original = dir.path().join("original");
    let link = dir.path().join("link");
    fs::write(&target, b"original").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&target, &original).unwrap();
    symlink("data", &link).unwrap();

    let key = create_key_simple("", &["Alice"]).unwrap();
    sign_file(&key.secret_key, &link, &link, "").unwrap();
    assert_eq!(fs::read(&original).unwrap(), b"original");
    assert!(link.is_symlink());
    assert_eq!(
        target.metadata().unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(verify_file(key.public_key.as_bytes(), &link).unwrap());
}

#[test]
#[cfg(unix)]
fn file_publication_respects_read_only_files_and_dangling_links() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let path = dir.path().join("output");
    let link = dir.path().join("link");
    let key = create_key_simple("", &["Alice"]).unwrap();
    let encrypt = |output: &std::path::Path| {
        encrypt_reader_to_file(&[key.public_key.as_bytes()], &b"data"[..], output, false)
    };
    symlink("output", &link).unwrap();
    assert!(matches!(encrypt(&link), Err(wecanencrypt::Error::Io(_))));
    assert!(link.is_symlink());
    assert!(!path.exists());

    fs::write(&path, b"preserve").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
    for output in [&path, &link] {
        assert!(matches!(
            encrypt(output),
            Err(wecanencrypt::Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied
        ));
    }
    assert_eq!(fs::read(&path).unwrap(), b"preserve");
    assert!(link.is_symlink());
}

#[test]
fn failed_operations_leave_destination_untouched() {
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "read failed"))
        }
    }

    let dir = tempdir().unwrap();
    let key = create_key_simple("", &["Alice"]).unwrap();
    let other = create_key_simple("", &["Bob"]).unwrap();
    let public = key.public_key.as_bytes();
    let input = dir.path().join("input");
    let output = dir.path().join("output");
    fs::write(&input, vec![42; 131_075]).unwrap();
    fs::write(&output, b"preserve").unwrap();
    for armor in [false, true] {
        let reader = fs::File::open(&input).unwrap().chain(BrokenReader);
        let err = encrypt_reader_to_file(&[public], reader, &output, armor).unwrap_err();
        assert!(
            matches!(err, wecanencrypt::Error::Io(ref e)
            if e.kind() == io::ErrorKind::BrokenPipe && e.to_string() == "read failed"),
            "{err:?}"
        );
        assert_eq!(fs::read(&output).unwrap(), b"preserve");
    }

    // A directory can be opened as a file on Unix but fails on read.
    assert!(matches!(
        sign_file(&key.secret_key, dir.path(), &output, ""),
        Err(wecanencrypt::Error::Io(_))
    ));
    assert_eq!(fs::read(&output).unwrap(), b"preserve");

    encrypt_file(public, &input, &input, false).unwrap();
    let mut ciphertext = fs::read(&input).unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    assert!(decrypt_reader_to_file(&key.secret_key, ciphertext.as_slice(), &output, "").is_err());
    assert_eq!(fs::read(&output).unwrap(), b"preserve");

    sign_file(&key.secret_key, &input, &input, "").unwrap();
    assert!(verify_and_extract_file(other.public_key.as_bytes(), &input, &output).is_err());
    assert_eq!(fs::read(&output).unwrap(), b"preserve");
}

#[test]
fn armored_keyring_round_trips_all_certificates_as_public_packets() {
    let first = create_key_simple("", &["Alice"]).unwrap();
    let second = create_key_simple("", &["Bob"]).unwrap();
    let keys = export_keyring_armored(&[&first.secret_key, &second.secret_key]).unwrap();
    let parsed = parse_keyring_bytes(keys.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 2);
    for ((info, bytes), key) in parsed.iter().zip([&first, &second]) {
        assert_eq!(info.fingerprint, key.fingerprint);
        assert!(!parse_key_bytes(bytes, true).unwrap().is_secret);
    }
    let private = parse_keyring_bytes(&first.secret_key).unwrap();
    assert_eq!(private.len(), 1);
    assert!(!private[0].0.is_secret);
    assert!(!parse_key_bytes(&private[0].1, true).unwrap().is_secret);
}
