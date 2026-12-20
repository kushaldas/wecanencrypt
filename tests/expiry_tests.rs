//! Tests for key expiry functionality.
//!
//! These tests port the expiry-related tests from johnnycanencrypt's test suite.

use std::path::PathBuf;

use jiff::{civil::date, SignedDuration, Timestamp};
use wecanencrypt::{
    add_uid, certify_key, create_key, create_key_simple, get_pub_key, parse_key_bytes, revoke_key,
    revoke_uid, sign_bytes_detached, update_primary_expiry, update_subkeys_expiry,
    CertificationType, CipherSuite, Error, SubkeyFlags,
};

fn utc_date(timestamp: jiff::Timestamp) -> jiff::civil::Date {
    jiff::tz::Offset::UTC.to_datetime(timestamp).date()
}

/// Base path for test files.
fn test_files_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("files")
}

fn store_dir() -> PathBuf {
    test_files_dir().join("store")
}

fn read_file(path: &PathBuf) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|_| panic!("Failed to read file: {:?}", path))
}

// =============================================================================
// Tests using existing update_*_expiry functions (should pass without code changes)
// =============================================================================

/// Port of JCE test_rust.py::test_update_primary_expiry_in_cert
#[test]
fn test_update_primary_expiry_with_fixture() {
    // Known values from the fixture key
    let expected_creation = date(2025, 1, 22);
    let expected_expiry = date(2026, 1, 22);

    let keypath = store_dir().join("363F0180891AB46098F4463864AB0060FAB80A18.sec");
    let keydata = read_file(&keypath);

    // Verify initial dates
    let info = parse_key_bytes(&keydata, false).unwrap();
    assert_eq!(utc_date(info.creation_time), expected_creation);
    assert_eq!(utc_date(info.expiration_time.unwrap()), expected_expiry);
    assert!(info.can_primary_sign);

    // Update primary expiry to 2050-10-25
    let new_expiry = "2050-10-25T10:00:00Z".parse::<jiff::Timestamp>().unwrap();
    let updated = update_primary_expiry(&keydata, new_expiry, "redhat").unwrap();

    // Verify creation preserved, expiry updated
    let updated_info = parse_key_bytes(&updated, true).unwrap();
    assert_eq!(utc_date(updated_info.creation_time), expected_creation);
    assert_eq!(
        utc_date(updated_info.expiration_time.unwrap()),
        date(2050, 10, 25)
    );
}

#[test]
fn test_expired_key_cannot_sign_data_but_can_extend_expiry() {
    let keypath = store_dir().join("363F0180891AB46098F4463864AB0060FAB80A18.sec");
    let keydata = read_file(&keypath);

    let sign_result = sign_bytes_detached(&keydata, b"fresh data", "redhat");
    assert!(matches!(sign_result, Err(Error::KeyExpired)));

    let new_expiry = "2050-10-25T10:00:00Z".parse::<jiff::Timestamp>().unwrap();
    let updated = update_primary_expiry(&keydata, new_expiry, "redhat").unwrap();

    let updated_info = parse_key_bytes(&updated, true).unwrap();
    assert_eq!(
        utc_date(updated_info.expiration_time.unwrap()),
        date(2050, 10, 25)
    );

    let post_update_sign = sign_bytes_detached(&updated, b"fresh data", "redhat");
    assert!(post_update_sign.is_ok());
}

#[test]
fn test_expired_key_can_do_self_maintenance_but_not_third_party_certification() {
    let keypath = store_dir().join("363F0180891AB46098F4463864AB0060FAB80A18.sec");
    let keydata = read_file(&keypath);

    let with_uid = add_uid(&keydata, "Expiry Maint <expiry@example.com>", "redhat").unwrap();
    let with_uid_info = parse_key_bytes(&with_uid, true).unwrap();
    assert!(with_uid_info
        .user_ids
        .iter()
        .any(|uid| uid.value == "Expiry Maint <expiry@example.com>"),);

    let revoked_uid = revoke_uid(&with_uid, "Expiry Maint <expiry@example.com>", "redhat").unwrap();
    let revoked_uid_info = parse_key_bytes(&revoked_uid, true).unwrap();
    assert!(revoked_uid_info
        .user_ids
        .iter()
        .any(|uid| uid.value == "Expiry Maint <expiry@example.com>" && uid.revoked),);

    let target = create_key_simple("redhat", &["Target <target@example.com>"]).unwrap();
    let target_pub = get_pub_key(&target.secret_key).unwrap();
    let certification = certify_key(
        &keydata,
        target_pub.as_bytes(),
        CertificationType::Casual,
        None,
        "redhat",
    );
    assert!(matches!(certification, Err(Error::KeyExpired)));
}

/// Port of JCE test_keystore.py::test_ks_update_expiry_time_for_subkeys
#[test]
fn test_update_subkey_expiry_with_fixture() {
    let keypath = store_dir().join("secret.asc");
    let keydata = read_file(&keypath);

    let subkey_fp = "102EBD23BD5D2D340FBBDE0ADFD1C55926648D2F";
    let new_expiry = "2050-10-25T10:00:00Z".parse::<jiff::Timestamp>().unwrap();

    let updated = update_subkeys_expiry(&keydata, &[subkey_fp], new_expiry, "redhat").unwrap();

    let updated_info = parse_key_bytes(&updated, true).unwrap();
    for subkey in &updated_info.subkeys {
        if subkey.fingerprint == subkey_fp {
            assert_eq!(
                utc_date(subkey.expiration_time.unwrap()),
                date(2050, 10, 25)
            );
        }
    }
}

/// Port of JCE test_keystore.py::test_ks_update_expiry_time_for_primary
#[test]
fn test_update_primary_expiry_fixture_key() {
    let keypath = store_dir().join("secret.asc");
    let keydata = read_file(&keypath);

    let new_expiry = "2050-10-25T10:00:00Z".parse::<jiff::Timestamp>().unwrap();

    let updated = update_primary_expiry(&keydata, new_expiry, "redhat").unwrap();

    let updated_info = parse_key_bytes(&updated, true).unwrap();
    assert!(updated_info.expiration_time.is_some());
    assert_eq!(
        utc_date(updated_info.expiration_time.unwrap()),
        date(2050, 10, 25)
    );
}

#[test]
fn test_revoked_key_cannot_sign_or_extend_expiry() {
    let key = create_key_simple("redhat", &["Revoked <revoked@example.com>"]).unwrap();
    let revoked = revoke_key(&key.secret_key, "redhat").unwrap();

    let sign_result = sign_bytes_detached(&revoked, b"fresh data", "redhat");
    assert!(matches!(sign_result, Err(Error::KeyRevoked)));

    let new_expiry = "2050-10-25T10:00:00Z".parse::<jiff::Timestamp>().unwrap();

    let primary_update = update_primary_expiry(&revoked, new_expiry, "redhat");
    assert!(matches!(primary_update, Err(Error::KeyRevoked)));

    let info = parse_key_bytes(&revoked, true).unwrap();
    let subkey_fps: Vec<&str> = info
        .subkeys
        .iter()
        .map(|s| s.fingerprint.as_str())
        .collect();
    let subkey_update = update_subkeys_expiry(&revoked, &subkey_fps, new_expiry, "redhat");
    assert!(matches!(subkey_update, Err(Error::KeyRevoked)));

    let add_uid_result = add_uid(&revoked, "Revoked Extra <revoked2@example.com>", "redhat");
    assert!(matches!(add_uid_result, Err(Error::KeyRevoked)));

    let first_uid = info.user_ids.first().unwrap().value.clone();
    let revoke_uid_result = revoke_uid(&revoked, &first_uid, "redhat");
    assert!(matches!(revoke_uid_result, Err(Error::KeyRevoked)));

    let target = create_key_simple("redhat", &["Target <target@example.com>"]).unwrap();
    let target_pub = get_pub_key(&target.secret_key).unwrap();
    let certification = certify_key(
        &revoked,
        target_pub.as_bytes(),
        CertificationType::Casual,
        None,
        "redhat",
    );
    assert!(matches!(certification, Err(Error::KeyRevoked)));
}

/// Port of JCE test_keystore.py::test_update_subkey_expiry_time (duration-based)
#[test]
fn test_update_subkey_expiry_duration() {
    let keypath = store_dir().join("secret.asc");
    let keydata = read_file(&keypath);

    let subkey_fp = "102EBD23BD5D2D340FBBDE0ADFD1C55926648D2F";
    let tomorrow = Timestamp::now() + SignedDuration::from_hours(24);

    let updated = update_subkeys_expiry(&keydata, &[subkey_fp], tomorrow, "redhat").unwrap();

    let updated_info = parse_key_bytes(&updated, true).unwrap();
    let tomorrow_date = utc_date(tomorrow);
    for subkey in &updated_info.subkeys {
        if subkey.fingerprint == subkey_fp {
            assert_eq!(utc_date(subkey.expiration_time.unwrap()), tomorrow_date);
        }
    }
}

/// Port of JCE error case: passing past date for expiry should fail
#[test]
fn test_update_subkey_expiry_past_fails() {
    let keypath = store_dir().join("secret.asc");
    let keydata = read_file(&keypath);

    let subkey_fp = "102EBD23BD5D2D340FBBDE0ADFD1C55926648D2F";
    let past = "2000-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap();

    let result = update_subkeys_expiry(&keydata, &[subkey_fp], past, "redhat");
    assert!(result.is_err());
}

/// Port of JCE test_keystore.py::test_create_primary_key_with_encryption
#[test]
fn test_create_primary_key_with_sign() {
    let key = create_key(
        "redhat",
        &["test key42 <42@example.com>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        true, // can_primary_sign
        true,
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert!(info.can_primary_sign);
}

// =============================================================================
// Tests that require the create_key() fix (creation_time, expiration_time, etc.)
// =============================================================================

/// Port of JCE test_keystore.py::test_ks_creation_expiration_time (creation time part)
#[test]
fn test_create_key_with_creation_time() {
    let ctime = "2010-10-10T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let key = create_key(
        "redhat",
        &["Another test key <test@example.com>"],
        CipherSuite::Cv25519,
        Some(ctime),
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert_eq!(utc_date(info.creation_time), date(2010, 10, 10));
    assert!(info.expiration_time.is_none());
}

/// Port of JCE test_keystore.py::test_ks_creation_expiration_time (primary expiry part)
#[test]
fn test_create_key_with_primary_expiration() {
    let etime = "2035-12-15T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let before_creation = Timestamp::now().as_second();
    let key = create_key(
        "redhat",
        &["Another test key <test@example.com>"],
        CipherSuite::Cv25519,
        None,
        Some(etime),
        None,
        SubkeyFlags::all(),
        false,
        true, // can_primary_expire
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert!(
        (before_creation..=Timestamp::now().as_second()).contains(&info.creation_time.as_second())
    );
    assert_eq!(utc_date(info.expiration_time.unwrap()), date(2035, 12, 15));
}

/// Port of JCE test_keystore.py::test_ks_creation_expiration_time (subkeys expiry part)
#[test]
fn test_create_key_with_subkeys_expiration() {
    let ctime = "2008-10-10T20:53:47Z".parse::<jiff::Timestamp>().unwrap();
    let etime = "2029-12-15T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let key = create_key(
        "redhat",
        &["Test key with subkey expiration <test@example.com>"],
        CipherSuite::Cv25519,
        Some(ctime),
        Some(etime),
        Some(etime), // subkeys_expiration
        SubkeyFlags::all(),
        false,
        false, // can_primary_expire = false
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert_eq!(utc_date(info.creation_time), date(2008, 10, 10));

    // Verify all subkeys have the expiry date
    for subkey in &info.subkeys {
        assert!(
            subkey.expiration_time.is_some(),
            "Subkey {} should have expiration",
            subkey.fingerprint
        );
        assert_eq!(
            utc_date(subkey.expiration_time.unwrap()),
            date(2029, 12, 15)
        );
    }
}

/// Port of JCE: subkeys expire but primary does NOT
#[test]
fn test_create_key_subkeys_only_expiration() {
    let etime = "2030-06-05T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let before_creation = Timestamp::now().as_second();
    let key = create_key(
        "redhat",
        &["Test key with subkey expiration <test@example.com>"],
        CipherSuite::Cv25519,
        None,
        Some(etime),
        Some(etime),
        SubkeyFlags::all(),
        false,
        false, // can_primary_expire = false, so primary should NOT expire
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert!(
        (before_creation..=Timestamp::now().as_second()).contains(&info.creation_time.as_second())
    );
    assert!(info.expiration_time.is_none(), "Primary should NOT expire");

    for subkey in &info.subkeys {
        assert!(
            subkey.expiration_time.is_some(),
            "Subkey {} should have expiration",
            subkey.fingerprint
        );
        assert_eq!(utc_date(subkey.expiration_time.unwrap()), date(2030, 6, 5));
    }
}

/// Port of JCE: both primary and subkeys expire at same date
#[test]
fn test_create_key_both_primary_and_subkeys_expire() {
    let etime = "2030-06-05T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let before_creation = Timestamp::now().as_second();
    let key = create_key(
        "redhat",
        &["Test key with subkey expiration <test@example.com>"],
        CipherSuite::Cv25519,
        None,
        Some(etime),
        Some(etime),
        SubkeyFlags::all(),
        false,
        true, // can_primary_expire = true
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert!(
        (before_creation..=Timestamp::now().as_second()).contains(&info.creation_time.as_second())
    );
    assert_eq!(utc_date(info.expiration_time.unwrap()), date(2030, 6, 5));

    for subkey in &info.subkeys {
        assert!(
            subkey.expiration_time.is_some(),
            "Subkey {} should have expiration",
            subkey.fingerprint
        );
        assert_eq!(utc_date(subkey.expiration_time.unwrap()), date(2030, 6, 5));
    }
}

/// Port of JCE: custom creation time + primary expiry together
#[test]
fn test_create_key_with_creation_and_primary_expiry() {
    let ctime = "2008-10-10T20:53:47Z".parse::<jiff::Timestamp>().unwrap();
    let etime = "2025-12-15T20:53:47Z".parse::<jiff::Timestamp>().unwrap();

    let key = create_key(
        "redhat",
        &["Another test key <test@example.com>"],
        CipherSuite::Cv25519,
        Some(ctime),
        Some(etime),
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();

    let info = parse_key_bytes(&key.secret_key, true).unwrap();
    assert_eq!(utc_date(info.creation_time), date(2008, 10, 10));
    assert_eq!(utc_date(info.expiration_time.unwrap()), date(2025, 12, 15));
}

mod signing_subkey_renewal {
    use super::*;
    use pgp::composed::{Deserializable, SignedSecretKey};
    use pgp::packet::{SignatureType, Subpacket, SubpacketData};
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, Password};

    fn signing_cert() -> SignedSecretKey {
        let generated = create_key(
            "",
            &["Renewal test <renewal@example.org>"],
            CipherSuite::Cv25519,
            None,
            None,
            None,
            SubkeyFlags {
                signing: true,
                encryption: false,
                authentication: false,
            },
            false,
            true,
        )
        .unwrap();
        SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap()
    }

    // Exercise both representations with the same primary, subkey and binding.
    fn with_public_only_subkey(mut cert: SignedSecretKey) -> SignedSecretKey {
        let subkey = cert.secret_subkeys.remove(0);
        cert.public_subkeys.push(subkey.signed_public_key());
        cert
    }

    #[test]
    fn preserves_valid_back_signature() {
        let cert = signing_cert();
        let subkey = &cert.secret_subkeys[0];
        let fingerprint = subkey.key.fingerprint();
        let original = subkey.signatures[0]
            .embedded_signature()
            .unwrap()
            .to_bytes()
            .unwrap();
        let lifetime = 86_400;
        let expiry =
            Timestamp::from_second(i64::from(subkey.key.created_at().as_secs() + lifetime))
                .unwrap();

        for input in [cert.clone(), with_public_only_subkey(cert)] {
            let bytes = update_subkeys_expiry(
                &input.to_bytes().unwrap(),
                &[&hex::encode_upper(fingerprint.as_bytes())],
                expiry,
                "",
            )
            .unwrap();
            let renewed = SignedSecretKey::from_bytes(&bytes[..]).unwrap();
            let subkey = if input.secret_subkeys.is_empty() {
                renewed.public_subkeys[0].clone()
            } else {
                renewed.secret_subkeys[0].signed_public_key()
            };
            assert_eq!(subkey.key.fingerprint(), fingerprint);
            let binding = subkey
                .signatures
                .iter()
                .find(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
                .unwrap();
            assert_eq!(
                binding.key_expiration_time().unwrap().as_secs(),
                Some(lifetime)
            );
            binding
                .verify_subkey_binding(renewed.primary_key.public_key(), &subkey.key)
                .unwrap();
            let backsig = binding
                .embedded_signature()
                .expect("renewal must preserve the back signature");
            assert_eq!(backsig.to_bytes().unwrap(), original);
            backsig
                .verify_primary_key_binding(&subkey.key, renewed.primary_key.public_key())
                .unwrap();
        }
    }

    #[test]
    fn rejects_invalid_back_signature() {
        let mut cert = signing_cert();
        let other = signing_cert();
        let foreign = other.secret_subkeys[0].signatures[0]
            .embedded_signature()
            .unwrap();
        let subkey = &mut cert.secret_subkeys[0];
        let primary = cert.primary_key.public_key();
        let public_subkey = subkey.key.public_key();
        assert!(foreign
            .verify_primary_key_binding(public_subkey, primary)
            .is_err());

        // Re-sign the outer binding so that only the embedded signature is invalid.
        let mut config = subkey.signatures[0].config().unwrap().clone();
        for packets in [
            &mut config.hashed_subpackets,
            &mut config.unhashed_subpackets,
        ] {
            packets.retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
        }
        config.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(foreign.clone())))
                .unwrap(),
        );
        let binding = config
            .sign_subkey_binding(
                &cert.primary_key,
                primary,
                &Password::from(""),
                public_subkey,
            )
            .unwrap();
        binding
            .verify_subkey_binding(primary, public_subkey)
            .unwrap();
        subkey.signatures = vec![binding];

        let fingerprint = hex::encode_upper(public_subkey.fingerprint().as_bytes());
        let expiry = Timestamp::now() + SignedDuration::from_hours(24);
        for input in [cert.clone(), with_public_only_subkey(cert)] {
            let result =
                update_subkeys_expiry(&input.to_bytes().unwrap(), &[&fingerprint], expiry, "");
            assert!(
                matches!(result, Err(Error::OpenPgp(_))),
                "renewal must reject a foreign back signature"
            );
        }
    }
}

mod v6_direct_signatures {
    use pgp::composed::{Deserializable, DetachedSignature, SignedSecretKey};
    use pgp::packet::{
        KeyFlags, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    };
    use pgp::ser::Serialize;
    use pgp::types::{ExpirationDuration, KeyDetails, Password, Timestamp};
    use wecanencrypt::{
        create_key_v6, encrypt_bytes, parse_key_bytes, sign_bytes_detached, verify_bytes_detached,
        CipherSuite, Error, SubkeyFlags,
    };

    const START: u32 = 1_700_000_000;
    const DATA: &[u8] = b"historical document";

    fn key() -> SignedSecretKey {
        let generated = create_key_v6(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519Modern,
            Some(jiff::Timestamp::from_second(i64::from(START - 100)).unwrap()),
            None,
            None,
            SubkeyFlags::all(),
            true,
            false,
        )
        .unwrap();
        SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap()
    }

    fn config(key: &SignedSecretKey, typ: SignatureType, time: u32) -> SignatureConfig {
        let mut config =
            SignatureConfig::from_key(&mut rand::rng(), &key.primary_key, typ).unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                time,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                key.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        config
    }

    fn direct(key: &SignedSecretKey, time: u32, lifetime: u32, sign: bool) -> Signature {
        let mut config = config(key, SignatureType::Key, time);
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(sign);
        let duration = std::num::NonZeroU32::new(lifetime).map_or(
            ExpirationDuration::NoExpiration,
            ExpirationDuration::from_secs,
        );
        config.hashed_subpackets.extend([
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            Subpacket::critical(SubpacketData::SignatureExpirationTime(duration)).unwrap(),
        ]);
        config
            .sign_key(
                &key.primary_key,
                &Password::empty(),
                key.primary_key.public_key(),
            )
            .unwrap()
    }

    #[test]
    fn expired_direct_signature_disables_new_operations_even_with_subkeys() {
        let mut key = key();
        key.details.direct_signatures = vec![direct(&key, START, 60, true)];
        let public = key.to_public_key().to_bytes().unwrap();
        let secret = key.to_bytes().unwrap();
        assert!(matches!(
            sign_bytes_detached(&secret, DATA, ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            encrypt_bytes(&public, DATA, false),
            Err(Error::InvalidInput(_))
        ));
        assert!(!parse_key_bytes(&public, false).unwrap().can_primary_sign);
    }

    #[test]
    fn direct_signature_must_be_live_when_the_document_was_signed() {
        let mut key = key();
        key.details.direct_signatures = vec![direct(&key, START, 60, true)];
        let public = key.to_public_key().to_bytes().unwrap();
        for (time, valid) in [
            (START - 1, false),
            (START, true),
            (START + 59, true),
            (START + 60, false),
        ] {
            let signature = config(&key, SignatureType::Binary, time)
                .sign(&key.primary_key, &Password::empty(), DATA)
                .unwrap();
            let detached = DetachedSignature::new(signature).to_bytes().unwrap();
            assert_eq!(
                verify_bytes_detached(&public, DATA, &detached).unwrap(),
                valid,
                "time {time}"
            );
        }
    }

    #[test]
    fn historical_message_verification_uses_the_signers_direct_signature_at_signing() {
        use pgp::composed::{CleartextSignedMessage, MessageBuilder, SubpacketConfig};
        use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
        use wecanencrypt::{
            decrypt_and_verify, verify_and_extract_bytes, verify_bytes, DecryptVerifySignature,
            SymmetricKeyAlgorithm,
        };

        let recipient = key();
        let recipient_public = recipient.to_public_key();
        let mut signer = key();
        signer.details.direct_signatures = vec![direct(&signer, START, 60, true)];
        let public = signer.to_public_key().to_bytes().unwrap();
        let mut rng = rand::rng();
        for (time, valid) in [(START + 59, true), (START + 60, false)] {
            let clear = CleartextSignedMessage::new(
                std::str::from_utf8(DATA).unwrap(),
                config(&signer, SignatureType::Text, time),
                &signer.primary_key,
                &Password::empty(),
            )
            .unwrap()
            .to_armored_bytes(None.into())
            .unwrap();
            let signed = || {
                let sig = config(&signer, SignatureType::Binary, time);
                let mut builder = MessageBuilder::from_bytes("", DATA);
                builder.sign_with_subpackets(
                    &signer.primary_key,
                    Password::empty(),
                    sig.hash_alg,
                    SubpacketConfig::UserDefined {
                        hashed: sig.hashed_subpackets,
                        unhashed: vec![],
                    },
                );
                builder
            };
            let inline = signed().to_vec(&mut rng).unwrap();
            for message in [clear, inline] {
                assert_eq!(verify_bytes(&public, &message).unwrap(), valid);
                let result = verify_and_extract_bytes(&public, &message);
                if valid {
                    assert_eq!(result.unwrap(), DATA);
                } else {
                    assert!(matches!(result, Err(Error::VerificationFailed)));
                }
            }

            let mut encrypted = signed().seipd_v2(
                &mut rng,
                SymmetricKeyAlgorithm::AES256,
                AeadAlgorithm::Ocb,
                ChunkSize::default(),
            );
            encrypted
                .encrypt_to_key(&mut rng, &recipient_public.public_subkeys[0])
                .unwrap();
            let ciphertext = encrypted.to_vec(&mut rng).unwrap();
            let result =
                decrypt_and_verify(&recipient.to_bytes().unwrap(), &ciphertext, "", |_| {
                    Some(public.clone())
                })
                .unwrap();
            if valid {
                assert!(matches!(
                    result.signature,
                    DecryptVerifySignature::Good { .. }
                ));
            } else {
                assert_eq!(result.signature, DecryptVerifySignature::Bad);
            }
        }
    }

    #[test]
    fn expired_direct_signature_does_not_override_a_live_signature() {
        let mut key = key();
        key.details.direct_signatures = vec![
            direct(&key, START, 0, true),
            direct(&key, START + 10, 60, false),
        ];
        let public = key.to_public_key().to_bytes().unwrap();
        assert!(parse_key_bytes(&public, false).unwrap().can_primary_sign);
        assert!(encrypt_bytes(&public, DATA, false).is_ok());
    }
}
