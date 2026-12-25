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

mod v4_expiry_selection {
    use pgp::composed::{Deserializable, DetachedSignature, SignedSecretKey};
    use pgp::packet::{
        KeyFlags, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    };
    use pgp::ser::Serialize;
    use pgp::types::{ExpirationDuration, KeyDetails, Password, SignedUser, Tag, Timestamp};
    use wecanencrypt::{
        add_uid, certify_key, create_key, create_key_simple, encrypt_bytes,
        encrypt_bytes_to_multiple_with_hidden, get_pub_key, get_ssh_pubkey, parse_key_bytes,
        sign_and_encrypt_to_multiple, sign_bytes, sign_bytes_detached, ssh_sign_raw,
        update_primary_expiry, verify_bytes_detached, CertificationType, CipherSuite, Error,
        SshHashAlgorithm, SubkeyFlags,
    };

    const START: u32 = 1_700_000_000;
    const LIFETIME: u32 = 3_600;
    const DURATION: ExpirationDuration =
        ExpirationDuration::from_secs(std::num::NonZeroU32::new(LIFETIME).unwrap());

    fn key() -> SignedSecretKey {
        let generated = create_key(
            "",
            &["Alice <alice@example.org>", "Alice <work@example.org>"],
            CipherSuite::Cv25519,
            Some(jiff::Timestamp::from_second(i64::from(START - 100)).unwrap()),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap()
    }

    fn certification_with_sig_expiry(
        key: &SignedSecretKey,
        uid: usize,
        created: u32,
        key_expiry: Option<u32>,
        sig_expiry: Option<u32>,
    ) -> Signature {
        let mut config = SignatureConfig::from_key(
            &mut rand::rng(),
            &key.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(true);
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                key.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        if let Some(seconds) = sig_expiry {
            config.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::SignatureExpirationTime(
                    ExpirationDuration::from_secs(std::num::NonZeroU32::new(seconds).unwrap()),
                ))
                .unwrap(),
            );
        }
        if let Some(seconds) = key_expiry {
            config.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::KeyExpirationTime(
                    ExpirationDuration::from_secs(std::num::NonZeroU32::new(seconds).unwrap()),
                ))
                .unwrap(),
            );
        }
        config
            .sign_certification(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &key.details.users[uid].id,
            )
            .unwrap()
    }

    fn certification(
        key: &SignedSecretKey,
        uid: usize,
        created: u32,
        expiry: Option<u32>,
    ) -> Signature {
        certification_with_sig_expiry(key, uid, created, expiry, None)
    }

    fn expiration(bytes: &[u8]) -> Option<jiff::Timestamp> {
        parse_key_bytes(bytes, false).unwrap().expiration_time
    }

    fn assert_merge_expiration(original: &[u8], updated: &[u8], expected: Option<jiff::Timestamp>) {
        for merged in [
            wecanencrypt::merge_keys(original, updated).unwrap(),
            wecanencrypt::merge_keys(updated, original).unwrap(),
        ] {
            assert_eq!(expiration(&merged), expected);
        }
    }

    #[test]
    fn newer_self_certification_removes_expiry_but_same_second_ties_keep_it() {
        let key = key();
        let expires = jiff::Timestamp::from_second(i64::from(START + LIFETIME - 100)).unwrap();
        for (removed_at, expected) in [(START + 10, None), (START, Some(expires))] {
            let mut original = key.to_public_key();
            original.details.users.truncate(1);
            original.details.users[0].signatures =
                vec![certification(&key, 0, START, Some(LIFETIME))];
            let mut updated = key.to_public_key();
            updated.details.users.truncate(1);
            updated.details.users[0].signatures = vec![certification(&key, 0, removed_at, None)];
            let original = original.to_bytes().unwrap();
            let updated = updated.to_bytes().unwrap();
            assert_eq!(expiration(&original), Some(expires));
            assert_eq!(expiration(&updated), None);
            assert_merge_expiration(&original, &updated, expected);
        }
    }

    #[test]
    fn new_uid_without_expiry_does_not_clear_existing_expiry() {
        let key = key();
        let mut updated = key.to_public_key();
        updated.details.users[0].signatures = vec![certification(&key, 0, START, Some(LIFETIME))];
        updated.details.users[1].signatures = vec![certification(&key, 1, START + 10, None)];
        let mut original = updated.clone();
        original.details.users.truncate(1);
        let original = original.to_bytes().unwrap();
        let updated = updated.to_bytes().unwrap();
        let expires = jiff::Timestamp::from_second(i64::from(START + LIFETIME - 100)).unwrap();
        assert_eq!(expiration(&updated), Some(expires));
        assert_merge_expiration(&original, &updated, Some(expires));
    }

    #[test]
    fn expired_or_future_removal_preserves_earlier_expiry_and_blocks_signing() {
        let base = key();
        let expires = jiff::Timestamp::from_second(i64::from(START + LIFETIME - 100)).unwrap();
        let now = Timestamp::now().as_secs();
        let original_cert = certification(&base, 0, START, Some(LIFETIME));

        // Before the removal certification expires: live removal clears expiry,
        // allows fresh detached signing, and does not copy the old expiry onto an added UID.
        let mut live_removed = base.clone();
        live_removed.details.users.truncate(1);
        live_removed.details.users[0].signatures = vec![
            original_cert.clone(),
            certification_with_sig_expiry(&base, 0, now - 60, None, Some(3_600)),
        ];
        let live_secret = live_removed.to_bytes().unwrap();
        let live_public = live_removed.to_public_key().to_bytes().unwrap();
        assert_eq!(expiration(&live_public), None);
        let sig = sign_bytes_detached(&live_secret, b"before transition", "").unwrap();
        assert!(verify_bytes_detached(&live_public, b"before transition", sig.as_bytes()).unwrap());
        let with_uid = add_uid(&live_secret, "Extra <extra@example.org>", "").unwrap();
        let with_uid_parsed = SignedSecretKey::from_bytes(with_uid.as_slice()).unwrap();
        assert!(with_uid_parsed.details.users[1].signatures[0]
            .key_expiration_time()
            .is_none());

        // After the removal certification expires: fall back to the still-valid
        // earlier certification, report the finite expiry, block signing, and
        // preserve that expiry when adding a UID.
        let mut expired_removed = base.clone();
        expired_removed.details.users.truncate(1);
        expired_removed.details.users[0].signatures = vec![
            original_cert.clone(),
            certification_with_sig_expiry(&base, 0, START + 10, None, Some(30)),
        ];
        let expired_secret = expired_removed.to_bytes().unwrap();
        let expired_public = expired_removed.to_public_key().to_bytes().unwrap();
        assert_eq!(expiration(&expired_public), Some(expires));
        assert!(matches!(
            sign_bytes_detached(&expired_secret, b"after transition", ""),
            Err(Error::KeyExpired)
        ));
        let with_uid = add_uid(&expired_secret, "Extra <extra@example.org>", "").unwrap();
        let with_uid_parsed = SignedSecretKey::from_bytes(with_uid.as_slice()).unwrap();
        assert_eq!(
            with_uid_parsed.details.users[1].signatures[0]
                .key_expiration_time()
                .and_then(|d| d.as_secs()),
            Some(LIFETIME)
        );

        // A self-certification dated in the future is not live yet and cannot
        // clear the active finite expiry.
        let mut future_removed = base.clone();
        future_removed.details.users.truncate(1);
        future_removed.details.users[0].signatures =
            vec![original_cert, certification(&base, 0, now + 3_600, None)];
        let future_secret = future_removed.to_bytes().unwrap();
        let future_public = future_removed.to_public_key().to_bytes().unwrap();
        assert_eq!(expiration(&future_public), Some(expires));
        assert!(matches!(
            sign_bytes_detached(&future_secret, b"before creation", ""),
            Err(Error::KeyExpired)
        ));
    }

    #[test]
    fn duplicate_uid_packets_share_expiry_history_regardless_of_merge_order() {
        let base = key();
        let expires = jiff::Timestamp::from_second(i64::from(START + LIFETIME - 100)).unwrap();
        let uid = base.details.users[0].id.clone();
        let finite_cert = certification(&base, 0, START, Some(LIFETIME));
        let live_removal = certification(&base, 0, START + 10, None);
        let expired_removal = certification_with_sig_expiry(&base, 0, START + 10, None, Some(30));

        let mut original = base.to_public_key();
        original.details.users = vec![SignedUser::new(uid.clone(), vec![finite_cert.clone()])];
        let original_bytes = original.to_bytes().unwrap();
        assert_eq!(expiration(&original_bytes), Some(expires));

        // Split the finite expiry and the later live removal across two identical
        // UID packets in both packet orders. Direct parsing and both merge orders
        // must all agree that expiry was removed.
        for packets in [
            vec![
                SignedUser::new(uid.clone(), vec![finite_cert.clone()]),
                SignedUser::new(uid.clone(), vec![live_removal.clone()]),
            ],
            vec![
                SignedUser::new(uid.clone(), vec![live_removal]),
                SignedUser::new(uid.clone(), vec![finite_cert.clone()]),
            ],
        ] {
            let mut split = base.to_public_key();
            split.details.users = packets;
            let split_bytes = split.to_bytes().unwrap();
            assert_eq!(expiration(&split_bytes), None);
            assert_merge_expiration(&original_bytes, &split_bytes, None);
        }

        // When the removal on the duplicate UID packet has expired, direct parsing,
        // both merge orders, and signing all preserve the earlier finite expiry.
        let mut split_expired_secret = base.clone();
        split_expired_secret.details.users = vec![
            SignedUser::new(uid.clone(), vec![finite_cert]),
            SignedUser::new(uid, vec![expired_removal]),
        ];
        let split_expired_sec_bytes = split_expired_secret.to_bytes().unwrap();
        let split_expired_pub_bytes = split_expired_secret.to_public_key().to_bytes().unwrap();
        assert_eq!(expiration(&split_expired_pub_bytes), Some(expires));
        assert_merge_expiration(&original_bytes, &split_expired_pub_bytes, Some(expires));
        assert!(matches!(
            sign_bytes_detached(&split_expired_sec_bytes, b"split expired", ""),
            Err(Error::KeyExpired)
        ));
    }

    /// Replaces the UIDs with a single direct-key or User Attribute self-signature.
    fn without_uid(
        base: &SignedSecretKey,
        typ: SignatureType,
        expiry: Option<SubpacketData>,
    ) -> Vec<u8> {
        let mut key = base.clone();
        key.details.users.clear();
        key.details.direct_signatures.clear();
        let primary = &key.primary_key;
        let mut config = SignatureConfig::from_key(&mut rand::rng(), primary, typ).unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                START,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        if let Some(expiry) = expiry {
            config
                .hashed_subpackets
                .push(Subpacket::regular(expiry).unwrap());
        }
        if typ == SignatureType::Key {
            let sig = config
                .sign_key(primary, &Password::empty(), primary.public_key())
                .unwrap();
            key.details.direct_signatures.push(sig);
        } else {
            let attr =
                pgp::packet::UserAttribute::new_image(vec![0xff, 0xd8, 0xff, 0xd9].into()).unwrap();
            let sig = config
                .sign_certification(
                    primary,
                    primary.public_key(),
                    &Password::empty(),
                    Tag::UserAttribute,
                    &attr,
                )
                .unwrap();
            key.details.user_attributes.push(attr.into_signed(sig));
        }
        key.to_bytes().unwrap()
    }

    fn signing_subkey_cert() -> SignedSecretKey {
        let generated = create_key(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519,
            Some(jiff::Timestamp::from_second(i64::from(START - 100)).unwrap()),
            None,
            None,
            SubkeyFlags::signing_only(),
            false,
            false,
        )
        .unwrap();
        SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap()
    }

    #[test]
    fn signing_subkey_accepts_live_v4_self_signatures_without_a_uid() {
        let base = signing_subkey_cert();

        // Keep the signing subkey unchanged and supply just one self-signature.
        for typ in [SignatureType::Key, SignatureType::CertPositive] {
            let secret = without_uid(&base, typ, None);
            let imported = SignedSecretKey::from_bytes(secret.as_slice()).unwrap();
            assert!(imported.details.users.is_empty());
            imported.verify_bindings().unwrap();
            let data = b"subkey signature";
            let sig = sign_bytes_detached(&secret, data, "").unwrap();
            DetachedSignature::from_armor_single(sig.as_bytes())
                .unwrap()
                .0
                .verify(imported.secret_subkeys[0].key.public_key(), data)
                .unwrap();

            let mut unrelated = key();
            unrelated.details = imported.details;
            assert!(matches!(
                sign_bytes_detached(&unrelated.to_bytes().unwrap(), data, ""),
                Err(Error::InvalidInput(_))
            ));

            let expired_sig = without_uid(
                &base,
                typ,
                Some(SubpacketData::SignatureExpirationTime(DURATION)),
            );
            assert!(matches!(
                sign_bytes_detached(&expired_sig, data, ""),
                Err(Error::InvalidInput(_))
            ));
            let expired_key =
                without_uid(&base, typ, Some(SubpacketData::KeyExpirationTime(DURATION)));
            assert!(matches!(
                sign_bytes_detached(&expired_key, data, ""),
                Err(Error::KeyExpired)
            ));
        }
    }

    /// Adding a third UID must leave the key usable for signing when only
    /// the expired certification specified a finite key lifetime.
    #[test]
    fn add_uid_ignores_expired_certification_when_another_uid_is_live_without_expiry() {
        let mut base = key();
        base.details.users[0].signatures = vec![certification_with_sig_expiry(
            &base,
            0,
            START,
            Some(LIFETIME),
            Some(7_200),
        )];
        base.details.users[1].signatures = vec![certification(&base, 1, START + 10, None)];
        let secret = base.to_bytes().unwrap();
        assert_eq!(expiration(&secret), None);
        sign_bytes_detached(&secret, b"before adding UID", "").unwrap();

        let updated = add_uid(&secret, "Extra <extra@example.org>", "").unwrap();
        let parsed = SignedSecretKey::from_bytes(updated.as_slice()).unwrap();
        assert_eq!(
            parsed.details.users[2].signatures[0].key_expiration_time(),
            None
        );
        assert_eq!(expiration(&updated), None);
        sign_bytes_detached(&updated, b"after adding UID", "").unwrap();
    }

    #[test]
    fn add_uid_preserves_last_effective_expiry_after_final_certification_expires() {
        let mut base = key();
        base.details.users.truncate(1);
        let finite = certification_with_sig_expiry(&base, 0, START, Some(LIFETIME), Some(7_200));
        // A short-lived removal expired first. A future renewal has never applied.
        base.details.users[0].signatures = vec![
            finite,
            certification_with_sig_expiry(&base, 0, START + 10, None, Some(30)),
            certification(&base, 0, Timestamp::now().as_secs() + 3_600, Some(86_400)),
        ];
        let secret = base.to_bytes().unwrap();
        assert_eq!(expiration(&secret), None);
        assert!(matches!(
            sign_bytes_detached(&secret, b"expired certification", ""),
            Err(Error::InvalidInput(_))
        ));

        let updated = add_uid(&secret, "Extra <extra@example.org>", "").unwrap();
        let expires = jiff::Timestamp::from_second(i64::from(START - 100 + LIFETIME)).unwrap();
        assert_eq!(expiration(&updated), Some(expires));
        assert!(matches!(
            sign_bytes_detached(&updated, b"expired primary", ""),
            Err(Error::KeyExpired)
        ));

        // A removal still effective at the end of the final window wins the tie.
        base.details.users[0].signatures[1] =
            certification_with_sig_expiry(&base, 0, START + 10, None, Some(7_190));
        let updated = add_uid(&base.to_bytes().unwrap(), "Extra <extra@example.org>", "").unwrap();
        assert_eq!(expiration(&updated), None);
    }

    #[test]
    fn add_uid_inherits_direct_key_and_attribute_expiry() {
        let base = signing_subkey_cert();
        for typ in [SignatureType::Key, SignatureType::CertPositive] {
            let secret = without_uid(&base, typ, Some(SubpacketData::KeyExpirationTime(DURATION)));
            let updated = add_uid(&secret, "Extra <extra@example.org>", "").unwrap();
            let parsed = SignedSecretKey::from_bytes(updated.as_slice()).unwrap();
            let sig = &parsed.details.users[0].signatures[0];
            assert_eq!(sig.key_expiration_time(), Some(DURATION), "{typ:?}");
            assert!(!sig.key_flags().sign());
            assert!(matches!(
                sign_bytes_detached(&updated, b"expired primary", ""),
                Err(Error::KeyExpired)
            ));
        }
    }

    #[test]
    fn uid_without_expiry_cannot_mask_direct_key_or_attribute_expiry() {
        let base = signing_subkey_cert();
        let expires = jiff::Timestamp::from_second(i64::from(START - 100 + LIFETIME)).unwrap();
        for typ in [SignatureType::Key, SignatureType::CertPositive] {
            let secret = without_uid(&base, typ, Some(SubpacketData::KeyExpirationTime(DURATION)));
            let mut mixed = SignedSecretKey::from_bytes(secret.as_slice()).unwrap();
            mixed.details.users = base.details.users.clone();
            let bytes = mixed.to_bytes().unwrap();
            assert!(matches!(
                sign_bytes_detached(&bytes, b"expired primary", ""),
                Err(Error::KeyExpired)
            ));
            assert_eq!(expiration(&bytes), Some(expires), "{typ:?}");

            // A verified removal on the same UID still takes precedence.
            mixed.details.users[0].signatures = vec![
                certification(&base, 0, START, Some(LIFETIME)),
                certification(&base, 0, START + 10, None),
            ];
            let removed = mixed.to_bytes().unwrap();
            assert_eq!(expiration(&removed), None);
            sign_bytes_detached(&removed, b"expiry removed", "").unwrap();
            let updated = add_uid(&removed, "Extra <extra@example.org>", "").unwrap();
            assert_eq!(expiration(&updated), None);
        }
    }

    #[cfg(feature = "keystore")]
    #[test]
    fn keystore_refreshes_v4_expiry_from_non_uid_self_signatures() {
        let base = signing_subkey_cert();
        let expires = jiff::Timestamp::from_second(i64::from(START - 100 + LIFETIME)).unwrap();
        for typ in [SignatureType::Key, SignatureType::CertPositive] {
            let secret = without_uid(&base, typ, Some(SubpacketData::KeyExpirationTime(DURATION)));
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("store.db");
            let store = wecanencrypt::KeyStore::open(&path).unwrap();
            let fp = store.import_key(&secret).unwrap();
            let check = |store: &wecanencrypt::KeyStore| {
                assert_eq!(
                    store.get_key_info(&fp).unwrap().expiration_time,
                    Some(expires)
                );
                assert_eq!(
                    store.get_key_summary(&fp).unwrap().expiration_time,
                    Some(expires)
                );
                assert_eq!(
                    store.list_keys_summary().unwrap()[0].expiration_time,
                    Some(expires)
                );
            };
            check(&store);
            drop(store);

            // The previous cache only recorded UID expiry windows.
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "DELETE FROM v4_expirations;
                     UPDATE schema_version SET version = 20261222;",
                )
                .unwrap();
            check(&wecanencrypt::KeyStore::open(&path).unwrap());
        }
    }

    #[test]
    fn expired_final_self_certification_rejects_signing_and_clears_can_primary_sign() {
        // Use a key with BOTH a signing primary and an unexpired signing subkey
        // to ensure data signing is rejected across all signing paths once the
        // final V4 self-certification expires.
        let generated = create_key(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519,
            Some(jiff::Timestamp::from_second(i64::from(START - 100)).unwrap()),
            None,
            None,
            SubkeyFlags::all(),
            true,
            true,
        )
        .unwrap();
        let base = SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap();
        let target = create_key_simple("", &["Target <target@example.org>"]).unwrap();
        let target_pub = get_pub_key(&target.secret_key).unwrap();

        // Case 1: The final self-certification expired after its key lifetime
        // already elapsed. Previously this returned None for expiry and kept
        // can_primary_sign == true, allowing fresh signatures again.
        let mut expired_after_key_expiry = base.clone();
        expired_after_key_expiry.details.users[0].signatures = vec![certification_with_sig_expiry(
            &base,
            0,
            START,
            Some(LIFETIME),
            Some(LIFETIME * 2),
        )];
        let secret = expired_after_key_expiry.to_bytes().unwrap();
        let public = expired_after_key_expiry.to_public_key().to_bytes().unwrap();

        let info = parse_key_bytes(&public, false).unwrap();
        assert!(!info.can_primary_sign);
        assert!(matches!(
            sign_bytes_detached(&secret, b"after final cert expired", ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            sign_bytes(&secret, b"after final cert expired", ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            certify_key(
                &secret,
                target_pub.as_bytes(),
                CertificationType::Casual,
                None,
                ""
            ),
            Err(Error::InvalidInput(_))
        ));

        // A historical signature produced while the self-certification was live
        // still verifies against the certificate.
        let historical_sig = {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &expired_after_key_expiry.primary_key,
                SignatureType::Binary,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    START + 30,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    expired_after_key_expiry.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            DetachedSignature::new(
                cfg.sign(
                    &expired_after_key_expiry.primary_key,
                    &Password::empty(),
                    b"historical doc".as_slice(),
                )
                .unwrap(),
            )
            .to_bytes()
            .unwrap()
        };
        assert!(verify_bytes_detached(&public, b"historical doc", &historical_sig).unwrap());

        // Owner-authorized renewal still works and restores signing capability.
        let new_expiry =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
        let renewed = update_primary_expiry(&secret, new_expiry, "").unwrap();
        let renewed_pub = SignedSecretKey::from_bytes(renewed.as_slice())
            .unwrap()
            .to_public_key()
            .to_bytes()
            .unwrap();
        let renewed_info = parse_key_bytes(&renewed_pub, false).unwrap();
        assert!(renewed_info.can_primary_sign);
        assert_eq!(renewed_info.expiration_time, Some(new_expiry));
        let fresh_sig = sign_bytes_detached(&renewed, b"renewed doc", "").unwrap();
        assert!(verify_bytes_detached(&renewed_pub, b"renewed doc", fresh_sig.as_bytes()).unwrap());

        // Case 2: Final self-certification without a key expiry, whose signature
        // lifetime has expired, also lacks live certification authority.
        let mut expired_no_key_exp = base.clone();
        expired_no_key_exp.details.users[0].signatures = vec![certification_with_sig_expiry(
            &base,
            0,
            START,
            None,
            Some(30),
        )];
        let expired_no_key_exp_sec = expired_no_key_exp.to_bytes().unwrap();
        let expired_no_key_exp_pub = expired_no_key_exp.to_public_key().to_bytes().unwrap();
        assert!(
            !parse_key_bytes(&expired_no_key_exp_sec, true)
                .unwrap()
                .can_primary_sign
        );
        assert!(matches!(
            sign_bytes_detached(&expired_no_key_exp_sec, b"expired cert", ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            encrypt_bytes(&expired_no_key_exp_pub, b"new message", false),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            encrypt_bytes_to_multiple_with_hidden(
                &[],
                &[&expired_no_key_exp_pub],
                b"new message",
                false,
            ),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            sign_and_encrypt_to_multiple(
                &expired_no_key_exp_sec,
                "",
                &[target_pub.as_bytes()],
                b"new message",
                false,
            ),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            get_ssh_pubkey(&expired_no_key_exp_pub, None),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            ssh_sign_raw(
                &expired_no_key_exp_sec,
                b"new message",
                "",
                SshHashAlgorithm::Sha256,
            ),
            Err(Error::InvalidInput(_))
        ));

        // Case 3: Future-only self-certification is not yet live.
        let now = Timestamp::now().as_secs();
        let mut future_only = base.clone();
        future_only.details.users[0].signatures = vec![certification(&base, 0, now + 3_600, None)];
        let future_only_sec = future_only.to_bytes().unwrap();
        assert!(
            !parse_key_bytes(&future_only_sec, true)
                .unwrap()
                .can_primary_sign
        );
        assert!(matches!(
            sign_bytes_detached(&future_only_sec, b"future cert", ""),
            Err(Error::InvalidInput(_))
        ));

        // Case 4: A live self-certification with no key expiry still allows signing.
        let mut live_unlimited = base.clone();
        live_unlimited.details.users[0].signatures = vec![certification(&base, 0, START, None)];
        let live_unlimited_sec = live_unlimited.to_bytes().unwrap();
        let live_unlimited_pub = live_unlimited.to_public_key().to_bytes().unwrap();
        let live_info = parse_key_bytes(&live_unlimited_pub, false).unwrap();
        assert!(live_info.can_primary_sign);
        assert_eq!(live_info.expiration_time, None);
        let sig = sign_bytes_detached(&live_unlimited_sec, b"live unlimited", "").unwrap();
        assert!(encrypt_bytes(&live_unlimited_pub, b"live unlimited", false).is_ok());
        assert!(
            verify_bytes_detached(&live_unlimited_pub, b"live unlimited", sig.as_bytes()).unwrap()
        );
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
        add_uid, certify_key, create_key_simple, create_key_v6, decrypt_and_verify, decrypt_bytes,
        encrypt_bytes, get_pub_key, parse_key_bytes, revoke_key, revoke_uid,
        sign_and_encrypt_to_multiple, sign_bytes_detached, update_primary_expiry,
        update_subkeys_expiry, verify_bytes_detached, CertificationType, CipherSuite,
        DecryptVerifySignature, Error, SubkeyFlags,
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
    fn initial_v6_expiry_and_immediate_renewal_survive_merging() {
        for suite in [
            CipherSuite::Cv25519Modern,
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa65Ed25519,
        ] {
            let now = jiff::Timestamp::now().as_second();
            let expiry = jiff::Timestamp::from_second(now + 86_400).unwrap();
            let extended = jiff::Timestamp::from_second(now + 172_800).unwrap();
            let generated = create_key_v6(
                "",
                &["Alice <alice@example.org>"],
                suite,
                None,
                Some(expiry),
                None,
                SubkeyFlags::encryption_only(),
                true,
                true,
            )
            .unwrap();
            let secret = SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap();
            assert_eq!(secret.details.direct_signatures.len(), 1);
            let original = generated.public_key.as_bytes();
            assert_eq!(
                parse_key_bytes(original, false).unwrap().expiration_time,
                Some(expiry)
            );

            let renewed = update_primary_expiry(&generated.secret_key, extended, "").unwrap();
            let updated = get_pub_key(&renewed).unwrap();
            let updated = updated.as_bytes();
            for merged in [
                wecanencrypt::merge_keys(original, updated).unwrap(),
                wecanencrypt::merge_keys(updated, original).unwrap(),
            ] {
                assert_eq!(
                    parse_key_bytes(&merged, false).unwrap().expiration_time,
                    Some(extended)
                );
            }
        }
    }

    #[test]
    fn same_second_direct_signatures_prefer_finite_expiry_in_either_order() {
        let mut key = key();
        let mut cfg = config(&key, SignatureType::Key, START);
        cfg.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZeroU32::new(3600).unwrap()),
            ))
            .unwrap(),
        );
        let finite = cfg
            .sign_key(
                &key.primary_key,
                &Password::empty(),
                key.primary_key.public_key(),
            )
            .unwrap();
        key.details.direct_signatures = vec![finite, direct(&key, START, 0, true)];
        for _ in 0..2 {
            let info = parse_key_bytes(&key.to_public_key().to_bytes().unwrap(), false).unwrap();
            assert_eq!(
                info.expiration_time,
                Some(jiff::Timestamp::from_second(i64::from(START + 3500)).unwrap())
            );
            key.details.direct_signatures.reverse();
        }
    }

    #[test]
    fn renewal_requires_a_verified_v6_direct_signature_even_with_a_signed_uid() {
        let mut cert = key();
        let unrelated = key();
        let expiry =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
        for signatures in [vec![], unrelated.details.direct_signatures] {
            cert.details.direct_signatures = signatures;
            assert!(matches!(
                update_primary_expiry(&cert.to_bytes().unwrap(), expiry, ""),
                Err(Error::InvalidInput(message)) if message.contains("direct-key")
            ));
        }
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

    #[test]
    fn renewing_primary_expiry_preserves_historical_direct_signatures() {
        let mut key = key();
        let signing_subkey = key
            .secret_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("signing subkey present")
            .clone();

        // Historical direct signature at START allowed primary signing; a later
        // authoritative direct signature at START + 20 revoked primary signing
        // while keeping subkeys active.
        key.details.direct_signatures = vec![
            direct(&key, START, 0, true),
            direct(&key, START + 20, 0, false),
        ];

        let primary_pre_sig = DetachedSignature::new(
            config(&key, SignatureType::Binary, START + 10)
                .sign(&key.primary_key, &Password::empty(), DATA)
                .unwrap(),
        )
        .to_bytes()
        .unwrap();
        let subkey_pre_sig = {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &signing_subkey.key,
                SignatureType::Binary,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![
                // The generated subkey binding is timestamped at key
                // generation, not at the synthetic historical START.
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    signing_subkey.key.fingerprint(),
                ))
                .unwrap(),
            ];
            DetachedSignature::new(
                cfg.sign(&signing_subkey.key, &Password::empty(), DATA)
                    .unwrap(),
            )
            .to_bytes()
            .unwrap()
        };

        let new_expiry =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
        let renewed_secret =
            update_primary_expiry(&key.to_bytes().unwrap(), new_expiry, "").unwrap();
        let renewed_parsed = SignedSecretKey::from_bytes(renewed_secret.as_slice()).unwrap();
        let renewed_public = renewed_parsed.to_public_key().to_bytes().unwrap();

        // Both historical direct-key signatures remain, plus one renewal derived
        // from the newest authoritative signature.
        assert_eq!(renewed_parsed.details.direct_signatures.len(), 3);

        // Pre-renewal primary-signed and subkey-signed documents still verify.
        assert!(verify_bytes_detached(&renewed_public, DATA, &primary_pre_sig).unwrap());
        assert!(verify_bytes_detached(&renewed_public, DATA, &subkey_pre_sig).unwrap());

        // The renewed certificate reflects the new expiry and preserves the
        // newest authoritative flags (can_primary_sign == false).
        let info = parse_key_bytes(&renewed_public, false).unwrap();
        assert_eq!(info.expiration_time, Some(new_expiry));
        assert!(!info.can_primary_sign);

        // Fresh subkey signing and encryption work with the renewed certificate.
        let fresh_sig = sign_bytes_detached(&renewed_secret, DATA, "").unwrap();
        assert!(verify_bytes_detached(&renewed_public, DATA, fresh_sig.as_bytes()).unwrap());
        assert!(encrypt_bytes(&renewed_public, DATA, false).is_ok());
    }

    #[test]
    fn expired_direct_signature_allows_self_maintenance_and_renewal() {
        let mut key = key();
        key.details.direct_signatures = vec![direct(&key, START, 60, true)];
        let secret = key.to_bytes().unwrap();
        let public = key.to_public_key().to_bytes().unwrap();

        // Historical signature while live vs. during the expired gap.
        let live_era_sig = DetachedSignature::new(
            config(&key, SignatureType::Binary, START + 30)
                .sign(&key.primary_key, &Password::empty(), DATA)
                .unwrap(),
        )
        .to_bytes()
        .unwrap();
        let expired_gap_sig = DetachedSignature::new(
            config(&key, SignatureType::Binary, START + 60)
                .sign(&key.primary_key, &Password::empty(), DATA)
                .unwrap(),
        )
        .to_bytes()
        .unwrap();

        // External / message operations remain blocked while expired.
        let target = create_key_simple("", &["Target <target@example.org>"]).unwrap();
        let target_pub = get_pub_key(&target.secret_key).unwrap();
        assert!(matches!(
            sign_bytes_detached(&secret, DATA, ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            encrypt_bytes(&public, DATA, false),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            certify_key(
                &secret,
                target_pub.as_bytes(),
                CertificationType::Casual,
                None,
                ""
            ),
            Err(Error::InvalidInput(_))
        ));

        // Owner-authorized self-maintenance succeeds even when the direct signature expired.
        let with_uid = add_uid(&secret, "Maint <maint@example.org>", "").unwrap();
        let with_uid_info = parse_key_bytes(&with_uid, true).unwrap();
        assert!(with_uid_info
            .user_ids
            .iter()
            .any(|u| u.value == "Maint <maint@example.org>" && !u.revoked));
        // Adding a UID does not re-enable message signing until the direct sig is renewed.
        assert!(matches!(
            sign_bytes_detached(&with_uid, DATA, ""),
            Err(Error::InvalidInput(_))
        ));

        let with_revoked_uid = revoke_uid(&with_uid, "Maint <maint@example.org>", "").unwrap();
        let revoked_uid_info = parse_key_bytes(&with_revoked_uid, true).unwrap();
        assert!(revoked_uid_info
            .user_ids
            .iter()
            .any(|u| u.value == "Maint <maint@example.org>" && u.revoked));

        let new_expiry =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
        let subkey_fp = revoked_uid_info.subkeys[0].fingerprint.clone();
        let with_subkey_renewed =
            update_subkeys_expiry(&with_revoked_uid, &[&subkey_fp], new_expiry, "").unwrap();
        let subkey_info = parse_key_bytes(&with_subkey_renewed, true).unwrap();
        assert_eq!(subkey_info.subkeys[0].expiration_time, Some(new_expiry));

        // Renewing the primary appends a live direct-key signature while keeping
        // the historical one intact.
        let renewed = update_primary_expiry(&with_subkey_renewed, new_expiry, "").unwrap();
        let renewed_parsed = SignedSecretKey::from_bytes(renewed.as_slice()).unwrap();
        assert_eq!(renewed_parsed.details.direct_signatures.len(), 2);
        assert!(renewed_parsed
            .details
            .direct_signatures
            .last()
            .unwrap()
            .signature_expiration_time()
            .is_none());

        let renewed_pub = renewed_parsed.to_public_key().to_bytes().unwrap();
        let renewed_info = parse_key_bytes(&renewed_pub, false).unwrap();
        assert_eq!(renewed_info.expiration_time, Some(new_expiry));
        assert!(renewed_info.can_primary_sign);

        // New operations work again after renewal.
        let fresh_sig = sign_bytes_detached(&renewed, DATA, "").unwrap();
        assert!(verify_bytes_detached(&renewed_pub, DATA, fresh_sig.as_bytes()).unwrap());
        assert!(encrypt_bytes(&renewed_pub, DATA, false).is_ok());
        assert!(certify_key(
            &renewed,
            target_pub.as_bytes(),
            CertificationType::Casual,
            None,
            ""
        )
        .is_ok());

        // Historical signature from before expiry still verifies; one from the
        // expired gap remains rejected.
        assert!(verify_bytes_detached(&renewed_pub, DATA, &live_era_sig).unwrap());
        assert!(!verify_bytes_detached(&renewed_pub, DATA, &expired_gap_sig).unwrap());

        // Revoking the expired certificate still blocks all self-maintenance.
        let revoked = revoke_key(&secret, "").unwrap();
        assert!(matches!(
            update_primary_expiry(&revoked, new_expiry, ""),
            Err(Error::KeyRevoked)
        ));
        assert!(matches!(
            update_subkeys_expiry(&revoked, &[&subkey_fp], new_expiry, ""),
            Err(Error::KeyRevoked)
        ));
        assert!(matches!(
            add_uid(&revoked, "Blocked <blocked@example.org>", ""),
            Err(Error::KeyRevoked)
        ));
        assert!(matches!(
            revoke_uid(&revoked, "Alice <alice@example.org>", ""),
            Err(Error::KeyRevoked)
        ));
    }

    #[test]
    fn expired_direct_signature_still_decrypts_historical_messages() {
        let mut recipient = key();
        let signer = key();
        let recipient_live_pub = recipient.to_public_key().to_bytes().unwrap();
        let signer_pub = signer.to_public_key().to_bytes().unwrap();

        // Encrypt both an unsigned message and a signed-then-encrypted message
        // while the recipient's direct-key signature is live.
        let unsigned_ct = encrypt_bytes(&recipient_live_pub, DATA, false).unwrap();
        let signed_ct = sign_and_encrypt_to_multiple(
            &signer.to_bytes().unwrap(),
            "",
            &[recipient_live_pub.as_slice()],
            DATA,
            false,
        )
        .unwrap();

        // Replace recipient's direct-key signature with an expired one.
        recipient.details.direct_signatures = vec![direct(&recipient, START, 60, true)];
        let expired_secret = recipient.to_bytes().unwrap();
        let expired_pub = recipient.to_public_key().to_bytes().unwrap();

        // New encryptions to the expired certificate are rejected, but the
        // owner can still decrypt already-received historical ciphertexts.
        assert!(matches!(
            encrypt_bytes(&expired_pub, DATA, false),
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(
            decrypt_bytes(&expired_secret, &unsigned_ct, "").unwrap(),
            DATA
        );
        let verified = decrypt_and_verify(&expired_secret, &signed_ct, "", |_| {
            Some(signer_pub.clone())
        })
        .unwrap();
        assert_eq!(verified.plaintext, DATA);
        assert!(matches!(
            verified.signature,
            DecryptVerifySignature::Good { .. }
        ));

        // Missing or forged direct-key signatures remain rejected on decryption.
        let mut missing = recipient.clone();
        missing.details.direct_signatures.clear();
        let missing_secret = missing.to_bytes().unwrap();
        assert!(matches!(
            decrypt_bytes(&missing_secret, &unsigned_ct, ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            decrypt_and_verify(&missing_secret, &signed_ct, "", |_| Some(
                signer_pub.clone()
            )),
            Err(Error::InvalidInput(_))
        ));

        let mut forged = recipient;
        forged.details.direct_signatures = signer.details.direct_signatures.clone();
        let forged_secret = forged.to_bytes().unwrap();
        assert!(matches!(
            decrypt_bytes(&forged_secret, &unsigned_ct, ""),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            decrypt_and_verify(&forged_secret, &signed_ct, "", |_| Some(signer_pub.clone())),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn update_primary_expiry_preserves_uid_preferences_and_third_party_certs() {
        let generated = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let certifier = create_key_simple("", &["Bob <bob@example.org>"]).unwrap();

        // Add a third-party CertPositive certification on Alice's UID.
        let certified_pub = certify_key(
            &certifier.secret_key,
            generated.public_key.as_bytes(),
            CertificationType::Positive,
            None,
            "",
        )
        .unwrap();
        let merged = wecanencrypt::merge_keys(&generated.secret_key, &certified_pub).unwrap();

        let before = SignedSecretKey::from_bytes(merged.as_slice()).unwrap();
        let before_self_sig = before.details.users[0]
            .signatures
            .iter()
            .find(|s| {
                s.verify_certification(
                    before.primary_key.public_key(),
                    pgp::types::Tag::UserId,
                    &before.details.users[0].id,
                )
                .is_ok()
            })
            .expect("initial self-certification")
            .clone();

        let new_expiry =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();
        let renewed_bytes = update_primary_expiry(&merged, new_expiry, "").unwrap();
        let renewed = SignedSecretKey::from_bytes(renewed_bytes.as_slice()).unwrap();
        let after_self_sig = renewed.details.users[0]
            .signatures
            .iter()
            .find(|s| {
                s.verify_certification(
                    renewed.primary_key.public_key(),
                    pgp::types::Tag::UserId,
                    &renewed.details.users[0].id,
                )
                .is_ok()
            })
            .expect("renewed self-certification");

        assert_eq!(after_self_sig.features(), before_self_sig.features());
        assert_eq!(
            after_self_sig.preferred_symmetric_algs(),
            before_self_sig.preferred_symmetric_algs()
        );
        assert_eq!(
            after_self_sig.preferred_aead_algs(),
            before_self_sig.preferred_aead_algs()
        );
        assert_eq!(
            after_self_sig.preferred_hash_algs(),
            before_self_sig.preferred_hash_algs()
        );
        assert_eq!(
            after_self_sig.preferred_compression_algs(),
            before_self_sig.preferred_compression_algs()
        );
        assert_eq!(after_self_sig.is_primary(), before_self_sig.is_primary());
        assert_eq!(after_self_sig.key_flags(), before_self_sig.key_flags());

        let info = parse_key_bytes(&renewed_bytes, false).unwrap();
        assert_eq!(info.expiration_time, Some(new_expiry));
        assert_eq!(info.user_ids[0].certifications.len(), 1);
        assert_eq!(
            info.user_ids[0].certifications[0].certification_type,
            "positive"
        );
    }
}
