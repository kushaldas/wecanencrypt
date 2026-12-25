//! Exercise RFC 9980 through the public software-key API.
//! Run with `cargo test --release --features pqc --test pqc`. SLH-DSA
//! uses many hash computations, so optimized builds are considerably faster.
#![cfg(feature = "pqc")]

use wecanencrypt::pgp::{
    composed::{Deserializable, SignedPublicKey},
    crypto::aead::AeadAlgorithm,
    ser::Serialize,
};
use wecanencrypt::*;

const UID: &[&str] = &["Alice <alice@example.org>"];
const DATA: &[u8] = b"OpenPGP\x00\xff\r\n";
const SUITES: &[CipherSuite] = &[
    CipherSuite::MlDsa65Ed25519,
    CipherSuite::MlDsa87Ed448,
    CipherSuite::SlhDsaShake128s,
    CipherSuite::SlhDsaShake128f,
    CipherSuite::SlhDsaShake256s,
];

/// The five RFC 9980 signing algorithms require V6. Never silently
/// substitute a classical signing key for a V4 caller.
#[test]
fn suite_names_and_version_guards() {
    for &suite in SUITES {
        assert_eq!(suite.name().parse(), Ok(suite));
        assert_eq!(format!("{suite:?}").parse(), Ok(suite));
        assert!(suite.is_allowed_for_v6());
        assert!(!suite.is_allowed_for_v4());
        assert!(matches!(
            create_key("", UID, suite, None, None, None, SubkeyFlags::all(), false, true),
            Err(Error::InvalidInput(message)) if message.contains("V6")
        ));
    }
}

/// Check the actual certificate packets and the metadata exposed by the
/// library, including the full size of each composite public key.
fn check_certificate(key: &GeneratedKey, signer: KeyAlgorithm, kem: KeyAlgorithm) {
    let public = key.public_key.as_bytes();
    let (cert, _) = SignedPublicKey::from_armor_single(public).unwrap();
    cert.verify_bindings().unwrap();
    let direct = &cert.details.direct_signatures[0];
    assert!(direct
        .preferred_symmetric_algs()
        .contains(&SymmetricKeyAlgorithm::AES256));
    assert!(direct
        .preferred_aead_algs()
        .contains(&(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)));
    let info = parse_key_bytes(public, false).unwrap();
    assert_eq!(info.key_version, KeyVersion::V6);
    assert_eq!(info.primary_algorithm_detail, signer);
    assert_eq!(info.fingerprint, key.fingerprint);
    assert!(info
        .subkeys
        .iter()
        .any(|sk| sk.key_type == KeyType::Encryption));
    for sub in &info.subkeys {
        assert_eq!(sub.key_version, KeyVersion::V6);
        let expected = match sub.key_type {
            KeyType::Encryption => kem,
            KeyType::Signing | KeyType::Authentication => signer,
            _ => panic!("unexpected subkey purpose"),
        };
        assert_eq!(sub.algorithm_detail, expected);
        assert_eq!(sub.algorithm, expected.name());
    }
    let exported = get_signing_pubkey(public).unwrap();
    let SigningPublicKey::Pqc {
        algorithm,
        public: bytes,
    } = exported
    else {
        panic!("missing RFC 9980 signing parameters");
    };
    assert_eq!(algorithm, signer);
    let details = get_key_cipher_details(&key.secret_key).unwrap();
    assert_eq!(details[0].algorithm, signer.name());
    assert_eq!(bytes.len() * 4, details[0].bit_length);
    assert!(details.iter().all(|d| d.bit_length > 0));
    // RFC 9980 section 4.3.2.1 encodes the two components consecutively.
    let bytes = if kem == KeyAlgorithm::MlKem768X25519 {
        1184 + 32
    } else {
        1568 + 56
    };
    assert_eq!(
        details
            .iter()
            .find(|d| d.algorithm == kem.name())
            .unwrap()
            .bit_length,
        bytes * 8
    );
}

/// Sign binary data and verify the signature against the exported
/// certificate. Exercise both binary and armored encrypted messages.
fn check_round_trip(key: &GeneratedKey, password: &str, hash: HashAlgorithm) {
    let public = key.public_key.as_bytes();
    let secret = &key.secret_key;
    let sig = sign_bytes_detached_with_hash(secret, DATA, password, None).unwrap();
    assert_eq!(sig.hash_algorithm, hash);
    assert!(verify_bytes_detached(public, DATA, sig.armored.as_bytes()).unwrap());
    assert!(!verify_bytes_detached(public, b"changed", sig.armored.as_bytes()).unwrap());
    for armor in [false, true] {
        let encrypted = encrypt_bytes(public, DATA, armor).unwrap();
        assert_eq!(decrypt_bytes(secret, &encrypted, password).unwrap(), DATA);
    }
}

/// Use the default subkey layout, including an authentication subkey.
/// Neither SSH export nor explicit primary signing may bypass key policy.
#[test]
fn composite_signing_subkeys_and_messages() {
    for (suite, signer, kem, hash) in [
        (
            CipherSuite::MlDsa65Ed25519,
            KeyAlgorithm::MlDsa65Ed25519,
            KeyAlgorithm::MlKem768X25519,
            HashAlgorithm::Sha3_256,
        ),
        (
            CipherSuite::MlDsa87Ed448,
            KeyAlgorithm::MlDsa87Ed448,
            KeyAlgorithm::MlKem1024X448,
            HashAlgorithm::Sha3_512,
        ),
    ] {
        let key = create_key_v6_simple("pw", UID, suite).unwrap();
        check_certificate(&key, signer, kem);
        check_round_trip(&key, "pw", hash);
        let public = key.public_key.as_bytes();
        let secret = &key.secret_key;
        assert_eq!(parse_key_bytes(public, false).unwrap().subkeys.len(), 3);
        assert!(get_ssh_pubkey(public, None).is_err());
        assert!(matches!(
            sign_bytes_detached_with_primary_key(secret, DATA, "pw"),
            Err(Error::NoSigningSubkey)
        ));
        assert!(matches!(
            sign_bytes_detached_with_hash(secret, DATA, "pw", Some(HashAlgorithm::Sha224)),
            Err(Error::InvalidInput(_))
        ));
        let inline = sign_bytes(secret, DATA, "pw").unwrap();
        assert_eq!(verify_and_extract_bytes(public, &inline).unwrap(), DATA);
        let clear = sign_bytes_cleartext(secret, b"hello", "pw").unwrap();
        assert!(verify_bytes(public, &clear).unwrap());

        let encrypted = sign_and_encrypt_to_multiple(secret, "pw", &[public], DATA, false).unwrap();
        let result =
            decrypt_and_verify(secret, &encrypted, "pw", |_| Some(public.to_vec())).unwrap();
        assert_eq!(result.plaintext, DATA);
        assert!(matches!(
            result.signature,
            DecryptVerifySignature::Good { .. }
        ));
    }
}

/// Exercise every SLH-DSA parameter set. A signing primary and one
/// encryption subkey also exercise the V6 direct-key signing flag.
#[test]
fn hash_based_signing_primaries() {
    for (suite, signer, kem, hash) in [
        (
            CipherSuite::SlhDsaShake128f,
            KeyAlgorithm::SlhDsaShake128f,
            KeyAlgorithm::MlKem768X25519,
            HashAlgorithm::Sha3_256,
        ),
        (
            CipherSuite::SlhDsaShake128s,
            KeyAlgorithm::SlhDsaShake128s,
            KeyAlgorithm::MlKem768X25519,
            HashAlgorithm::Sha3_256,
        ),
        (
            CipherSuite::SlhDsaShake256s,
            KeyAlgorithm::SlhDsaShake256s,
            KeyAlgorithm::MlKem1024X448,
            HashAlgorithm::Sha3_512,
        ),
    ] {
        let key = create_key_v6(
            "",
            UID,
            suite,
            None,
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            false,
        )
        .unwrap();
        check_certificate(&key, signer, kem);
        check_round_trip(&key, "", hash);
    }
}

/// The V4 exception in RFC 9980 section 4.3.2 covers encryption only.
/// Require that subkey so this suite cannot produce a classical-only key.
#[test]
fn migration_suite_with_classical_signatures() {
    let suite = CipherSuite::Ed25519MlKem768;
    assert_eq!(suite.name().parse(), Ok(suite));
    assert!(suite.is_allowed_for_v4());
    assert!(matches!(
        create_key(
            "",
            UID,
            suite,
            None,
            None,
            None,
            SubkeyFlags::signing_only(),
            true,
            false
        ),
        Err(Error::InvalidInput(_))
    ));
    let key = create_key(
        "",
        UID,
        suite,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        true,
        false,
    )
    .unwrap();
    let info = parse_key_bytes(&key.secret_key, false).unwrap();
    assert_eq!(info.key_version, KeyVersion::V4);
    assert_eq!(info.primary_algorithm_detail, KeyAlgorithm::Ed25519);
    assert_eq!(
        info.subkeys[0].algorithm_detail,
        KeyAlgorithm::MlKem768X25519
    );
    check_round_trip(&key, "", HashAlgorithm::Sha256);
    let public = key.public_key.as_bytes();
    for cipher in [SymmetricKeyAlgorithm::AES128, SymmetricKeyAlgorithm::AES192] {
        let encrypted =
            encrypt_bytes_to_multiple_with_algo(&[public], DATA, false, cipher).unwrap();
        assert_eq!(
            decrypt_bytes(&key.secret_key, &encrypted, "").unwrap(),
            DATA
        );
    }
    assert!(matches!(
        encrypt_bytes_to_multiple_with_algo(&[public], DATA, false, SymmetricKeyAlgorithm::Twofish),
        Err(Error::InvalidInput(_))
    ));
}

/// Each V4 Autocrypt export must carry the primary key's metadata on
/// its sole UID, including the RFC 9980 preferences after expiry renewal.
#[test]
fn v4_migration_suite_expiry_preserves_rfc9980_preferences() {
    let initial_expiry =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
    let key = create_key(
        "",
        UID,
        CipherSuite::Ed25519MlKem768,
        None,
        Some(initial_expiry),
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();

    let work_uid = "Alice <work@example.org>";
    let with_work = add_uid(&key.secret_key, work_uid, "").unwrap();
    let extended_expiry =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 172_800).unwrap();
    let renewed = update_primary_expiry(&with_work, extended_expiry, "").unwrap();
    let renewed_pub = get_pub_key(&renewed).unwrap();

    let (original, _) = SignedPublicKey::from_armor_single(key.public_key.as_bytes()).unwrap();
    let template = &original.details.users[0].signatures[0];
    assert!(template.features().is_some_and(|f| f.seipd_v2()));
    assert!(template
        .preferred_symmetric_algs()
        .contains(&SymmetricKeyAlgorithm::AES256));
    assert!(template
        .preferred_aead_algs()
        .contains(&(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)));

    for (secret, expiry) in [(&with_work, initial_expiry), (&renewed, extended_expiry)] {
        for (addr, uid, primary) in [
            ("alice@example.org", UID[0], true),
            ("work@example.org", work_uid, false),
        ] {
            let exported = export_public_for_autocrypt(secret, addr).unwrap();
            let info = parse_key_bytes(&exported, false).unwrap();
            assert_eq!(info.user_ids.len(), 1);
            assert_eq!(info.user_ids[0].value, uid);
            assert_eq!(info.fingerprint, key.fingerprint);
            assert_eq!(info.expiration_time, Some(expiry), "{addr}");
            assert!(info.can_primary_sign);

            let cert = SignedPublicKey::from_bytes(exported.as_slice()).unwrap();
            cert.verify_bindings().unwrap();
            let sig = &cert.details.users[0].signatures[0];
            assert_eq!(sig.is_primary(), primary);
            assert_eq!(sig.key_flags(), template.key_flags());
            assert_eq!(sig.features(), template.features());
            assert_eq!(
                sig.preferred_symmetric_algs(),
                template.preferred_symmetric_algs()
            );
            assert_eq!(sig.preferred_aead_algs(), template.preferred_aead_algs());
            assert_eq!(sig.preferred_hash_algs(), template.preferred_hash_algs());
            assert_eq!(
                sig.preferred_compression_algs(),
                template.preferred_compression_algs()
            );
        }
    }

    let info = parse_key_bytes(renewed_pub.as_bytes(), false).unwrap();
    assert_eq!(info.expiration_time, Some(extended_expiry));
    let encrypted = encrypt_bytes(renewed_pub.as_bytes(), DATA, false).unwrap();
    assert_eq!(decrypt_bytes(&renewed, &encrypted, "").unwrap(), DATA);
}

/// A V6 UID certification cannot replace the direct-key self-signature,
/// even if the data signature and subkey binding both verify.
#[test]
fn missing_direct_key_signature_disables_subkeys() {
    let key = create_key_v6_simple("", UID, CipherSuite::MlDsa65Ed25519).unwrap();
    let sig = sign_bytes_detached(&key.secret_key, DATA, "").unwrap();
    let (mut cert, _) = SignedPublicKey::from_armor_single(key.public_key.as_bytes()).unwrap();
    cert.details.direct_signatures.clear();
    let incomplete = cert.to_bytes().unwrap();
    assert!(!verify_bytes_detached(&incomplete, DATA, sig.as_bytes()).unwrap());
    assert!(encrypt_bytes(&incomplete, DATA, false).is_err());
    assert!(get_available_signing_subkeys(&incomplete).is_err());
    // Decryption can recover plaintext even when the supplied signer
    // certificate no longer authorizes its signing subkey.
    let encrypted = sign_and_encrypt_to_multiple(
        &key.secret_key,
        "",
        &[key.public_key.as_bytes()],
        DATA,
        false,
    )
    .unwrap();
    let result = decrypt_and_verify(&key.secret_key, &encrypted, "", |_| {
        Some(incomplete.clone())
    })
    .unwrap();
    assert!(matches!(result.signature, DecryptVerifySignature::Bad));
}

/// Check interoperability independently of the local generator and signer.
/// The public test key and messages are from RFC 9980 Appendix A.3,
/// https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.3.
#[test]
fn rfc9980_appendix_a3() {
    // This unprotected test secret is published in the RFC. Never use it
    // outside this fixture.
    let secret = include_bytes!("files/rfc9980/a3-secret.asc");
    let message = include_bytes!("files/rfc9980/a3-message.asc");
    let detached = include_bytes!("files/rfc9980/a3-detached.asc");
    let public = get_pub_key(secret).unwrap();
    let info = parse_key_bytes(public.as_bytes(), false).unwrap();
    assert_eq!(
        info.fingerprint,
        "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F"
    );
    assert_eq!(info.primary_algorithm_detail, KeyAlgorithm::MlDsa65Ed25519);
    assert_eq!(
        info.subkeys[0].algorithm_detail,
        KeyAlgorithm::MlKem768X25519
    );
    assert!(verify_bytes_detached(public.as_bytes(), b"Testing\n", detached).unwrap());
    let result =
        decrypt_and_verify(secret, message, "", |_| Some(public.as_bytes().to_vec())).unwrap();
    assert_eq!(result.plaintext, b"Testing\n");
    assert!(
        matches!(result.signature, DecryptVerifySignature::Good {verifier_fingerprint} if verifier_fingerprint == info.fingerprint)
    );
}

/// Password rotation, UID certification, and expiry renewal re-sign metadata
/// while preserving the original algorithms and fingerprints.
#[test]
fn protected_key_lifecycle() {
    let key = create_key_v6(
        "old",
        UID,
        CipherSuite::MlDsa65Ed25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let secret = update_password(&key.secret_key, "old", "new").unwrap();
    assert!(verify_software_passphrase(&secret, "old").is_err());
    let secret = add_uid(&secret, "Alice <work@example.org>", "new").unwrap();
    let expiry = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86400).unwrap();
    let secret = update_primary_expiry(&secret, expiry, "new").unwrap();
    let info = parse_key_bytes(&secret, false).unwrap();
    let secret =
        update_subkeys_expiry(&secret, &[&info.subkeys[0].fingerprint], expiry, "new").unwrap();
    let public = get_pub_key(&secret).unwrap();
    let info = parse_key_bytes(public.as_bytes(), false).unwrap();
    assert_eq!(info.fingerprint, key.fingerprint);
    assert_eq!(info.user_ids.len(), 2);
    assert_eq!(info.expiration_time, Some(expiry));
    assert_eq!(info.subkeys[0].expiration_time, Some(expiry));
    let sig = sign_bytes_detached_with_primary_key(&secret, DATA, "new").unwrap();
    assert!(verify_bytes_detached(public.as_bytes(), DATA, sig.as_bytes()).unwrap());
    let encrypted = encrypt_bytes(public.as_bytes(), DATA, false).unwrap();
    assert_eq!(decrypt_bytes(&secret, &encrypted, "new").unwrap(), DATA);
    let revoked = revoke_key(&secret, "new").unwrap();
    assert!(matches!(
        sign_bytes(&revoked, DATA, "new"),
        Err(Error::KeyRevoked)
    ));
    assert!(!verify_bytes_detached(
        get_pub_key(&revoked).unwrap().as_bytes(),
        DATA,
        sig.as_bytes()
    )
    .unwrap());
}

/// The SQLite store must retain the full composite key and its metadata
/// after importing a public certificate followed by the secret key.
#[cfg(feature = "keystore")]
#[test]
fn keystore_import_and_use() {
    let store = KeyStore::open_in_memory().unwrap();
    let key = create_key_v6_simple("", UID, CipherSuite::MlDsa87Ed448).unwrap();
    let fp = store.import_key(key.public_key.as_bytes()).unwrap();
    assert_eq!(store.import_key(&key.secret_key).unwrap(), fp);
    let info = store.get_key_info(&fp).unwrap();
    assert_eq!(info.primary_algorithm_detail, KeyAlgorithm::MlDsa87Ed448);
    assert!(info
        .subkeys
        .iter()
        .any(|sk| sk.algorithm_detail == KeyAlgorithm::MlKem1024X448));
    let encrypted = encrypt_bytes_from_store(&store, &fp, DATA, false).unwrap();
    assert_eq!(
        decrypt_bytes_from_store(&store, &fp, &encrypted, "").unwrap(),
        DATA
    );
    let signed = sign_bytes_from_store(&store, &fp, DATA, "").unwrap();
    assert!(verify_bytes(key.public_key.as_bytes(), &signed).unwrap());
}

/// A PQC-enabled build should repair both a deferred upgrade and an
/// original schema-v5 store that had already lost its expiry windows.
#[cfg(feature = "keystore")]
#[test]
fn reopen_backfills_pqc_expiry_without_reimport() {
    let expiry = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86400).unwrap();
    let key = create_key_v6(
        "",
        UID,
        CipherSuite::MlDsa65Ed25519,
        None,
        Some(expiry),
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let fp = KeyStore::open(&path)
        .unwrap()
        .import_key(key.public_key.as_bytes())
        .unwrap();

    for legacy_v5 in [true, false] {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute("DELETE FROM v6_expirations", []).unwrap();
        if legacy_v5 {
            db.execute("DROP TABLE IF EXISTS pending_v6_expirations", [])
                .unwrap();
        } else {
            db.execute(
                "INSERT INTO pending_v6_expirations (fingerprint) VALUES (?1)",
                [&fp],
            )
            .unwrap();
            db.execute(
                "UPDATE keys SET expiration_time = '2020-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        }
        let store = KeyStore::open(&path).unwrap();
        assert_eq!(
            store.get_key_summary(&fp).unwrap().expiration_time,
            Some(expiry)
        );
        assert_eq!(
            store.list_keys_summary().unwrap()[0].expiration_time,
            Some(expiry)
        );
        assert_eq!(
            store.get_key_info(&fp).unwrap().expiration_time,
            Some(expiry)
        );
        let pending: i64 = db
            .query_row("SELECT COUNT(*) FROM pending_v6_expirations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 0);
    }
}

#[cfg(feature = "keystore")]
#[test]
fn reopen_reindexes_deferred_hybrid_pqc_encryption_subkey() {
    let key = create_key_v6_simple("", UID, CipherSuite::Ed25519MlKem768).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hybrid-pqc-encryption.db");
    let store = KeyStore::open(&path).unwrap();
    let fp = store.import_key(key.public_key.as_bytes()).unwrap();
    let pqc_fp = store
        .get_key_summary(&fp)
        .unwrap()
        .subkeys
        .into_iter()
        .find(|sub| sub.algorithm.as_deref() == Some(KeyAlgorithm::MlKem768X25519.name()))
        .unwrap()
        .fingerprint;
    drop(store);

    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE subkeys SET algorithm = 'Unknown' WHERE fingerprint = ?1
         AND subkey_fingerprint = ?2",
        rusqlite::params![&fp, &pqc_fp],
    )
    .unwrap();
    db.execute(
        "INSERT INTO pending_v6_expirations (fingerprint) VALUES (?1)",
        [&fp],
    )
    .unwrap();
    drop(db);

    let store = KeyStore::open(&path).unwrap();
    assert!(store
        .get_key_summary(&fp)
        .unwrap()
        .subkeys
        .iter()
        .any(|sub| {
            sub.fingerprint == pqc_fp
                && sub.algorithm.as_deref() == Some(KeyAlgorithm::MlKem768X25519.name())
        }));
}

/// Combine both KEMs in one V6 message. The anonymous recipient uses
/// the Ed25519 migration suite, which still encrypts with a composite key.
#[test]
fn visible_and_hidden_composite_recipients() {
    let a = create_key_v6_simple("", UID, CipherSuite::MlDsa87Ed448).unwrap();
    let b = create_key_v6_simple("", UID, CipherSuite::Ed25519MlKem768).unwrap();
    let encrypted = encrypt_bytes_to_multiple_with_hidden(
        &[a.public_key.as_bytes()],
        &[b.public_key.as_bytes()],
        DATA,
        false,
    )
    .unwrap();
    for recipient in [a, b] {
        assert_eq!(
            decrypt_bytes(&recipient.secret_key, &encrypted, "").unwrap(),
            DATA
        );
    }
}

/// A valid direct-key signature belonging to a different primary must
/// never grant permissions on this certificate.
#[test]
fn unrelated_direct_signature_cannot_authorize_signing() {
    use wecanencrypt::pgp::composed::SignedSecretKey;
    let key = create_key_v6_simple("", UID, CipherSuite::MlDsa65Ed25519).unwrap();
    let mut secret = SignedSecretKey::from_bytes(key.secret_key.as_slice()).unwrap();
    let (other, _) =
        SignedSecretKey::from_armor_single(&include_bytes!("files/rfc9980/a3-secret.asc")[..])
            .unwrap();
    secret.details.direct_signatures = other.details.direct_signatures;
    assert!(matches!(
        sign_bytes(&secret.to_bytes().unwrap(), DATA, ""),
        Err(Error::InvalidInput(_))
    ));
}
