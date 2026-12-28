//! Exercise the public VKS API against a local, single-response server.
#![cfg(feature = "network")]

use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::ser::Serialize;
use pgp::types::KeyDetails;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use wecanencrypt::{
    create_key_simple, create_key_v6_simple, fetch_key_by_email_from_keyserver,
    fetch_key_by_fingerprint, fetch_key_by_keyid, get_pub_key, parse_key_bytes, revoke_key,
    revoke_uid, CipherSuite, Error, Result,
};

/// Check the actual request path, including any query string or escaping.
fn lookup(
    path: &str,
    status: u16,
    body: &[u8],
    fetch: impl FnOnce(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            // Fail promptly if validation rejects a positive test before I/O.
            listener.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < Duration::from_secs(5), "no VKS request");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("VKS test server: {e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut lines = BufReader::new(&socket).lines();
            let request = lines.next().unwrap().unwrap();
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            // No Content-Length, so the client must enforce its streaming limit.
            write!(socket, "HTTP/1.1 {status} Test\r\n").unwrap();
            if status == 302 {
                write!(socket, "Location: /vks/v1/by-keyid/1234567890ABCDEF\r\n").unwrap();
            }
            write!(socket, "Connection: close\r\n\r\n").unwrap();
            socket.write_all(body).unwrap();
            request
        });
        let result = fetch(&url);
        assert_eq!(
            server.join().unwrap(),
            format!("GET /vks/v1/{path} HTTP/1.1")
        );
        result
    })
}

/// Share generation only. Each test parses its own copy before changing packets.
fn alice_key() -> &'static wecanencrypt::GeneratedKey {
    static ALICE: std::sync::OnceLock<wecanencrypt::GeneratedKey> = std::sync::OnceLock::new();
    ALICE.get_or_init(|| create_key_simple("", &["alice@example.org"]).unwrap())
}

fn public(bytes: &[u8]) -> SignedPublicKey {
    SignedPublicKey::from_reader_single(bytes).unwrap().0
}

fn by_email(bytes: &[u8]) -> Result<Vec<u8>> {
    lookup("by-email/alice%40example.org", 200, bytes, |server| {
        fetch_key_by_email_from_keyserver("alice@example.org", Some(server))
    })
}

#[test]
fn email_is_one_uri_component_and_preserves_the_complete_certificate() {
    let uid = "Alice <alice+work/#?%Bob@example.org>";
    let key = create_key_simple("", &["Other <other@example.org>", uid]).unwrap();
    let bytes = lookup(
        "by-email/alice%2Bwork%2F%23%3F%25Bob%40example.org",
        200,
        key.public_key.as_bytes(),
        |server| fetch_key_by_email_from_keyserver("alice+work/#?%Bob@example.org", Some(server)),
    )
    .unwrap();
    assert!(bytes.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let info = parse_key_bytes(&bytes, false).unwrap();
    assert_eq!(info.fingerprint, key.fingerprint);
    assert_eq!(info.user_ids.len(), 2);
    assert_eq!(public(&bytes), public(key.public_key.as_bytes()));
}

#[test]
fn email_requires_a_matching_verified_self_certification() {
    let other = create_key_simple("", &["alice@example.org <other@example.org>"]).unwrap();
    let mut key = public(other.public_key.as_bytes());
    assert!(matches!(
        by_email(&key.to_bytes().unwrap()),
        Err(Error::KeyNotFound(_))
    ));
    let alice = alice_key();
    let alice_key = public(alice.public_key.as_bytes());
    // A real certification from a different primary cannot establish a match.
    key.details.users = alice_key.details.users.clone();
    assert!(matches!(
        by_email(&key.to_bytes().unwrap()),
        Err(Error::KeyNotFound(_))
    ));
    key.details.users.clear();
    assert!(matches!(
        by_email(&key.to_bytes().unwrap()),
        Err(Error::KeyNotFound(_))
    ));
    assert!(by_email(&alice.secret_key).is_err());
    let mut response = alice_key.to_bytes().unwrap();
    response.extend(key.to_bytes().unwrap());
    assert!(matches!(by_email(&response), Err(Error::Parse(_))));
}

#[test]
fn email_rejects_revoked_keys_and_duplicate_revoked_identities() {
    let uid = "Alice <alice@example.org>";
    let alice = create_key_simple("", &[uid]).unwrap();
    let revoked = revoke_uid(&alice.secret_key, uid, "").unwrap();
    let mut cert = public(get_pub_key(&revoked).unwrap().as_bytes());
    let original = public(alice.public_key.as_bytes());
    cert.details.users.extend(original.details.users);
    assert!(matches!(
        by_email(&cert.to_bytes().unwrap()),
        Err(Error::KeyNotFound(_))
    ));
    let revoked = revoke_key(&alice.secret_key, "").unwrap();
    assert!(matches!(
        by_email(get_pub_key(&revoked).unwrap().as_bytes()),
        Err(Error::KeyNotFound(_))
    ));
}

#[test]
fn v4_and_v6_primary_and_bound_subkey_lookups_work_without_uids() {
    let uid = &["alice@example.org"];
    let v6 = create_key_v6_simple("", uid, CipherSuite::Cv25519Modern).unwrap();
    for generated in [alice_key(), &v6] {
        let mut key = public(generated.public_key.as_bytes());
        assert!(by_email(generated.public_key.as_bytes()).is_ok());
        key.details.users.clear();
        let data = key.to_bytes().unwrap();
        let fp = &generated.fingerprint;
        let bytes = lookup(&format!("by-fingerprint/{fp}"), 200, &data, |server| {
            fetch_key_by_fingerprint(&format!("0x{}", fp.to_lowercase()), Some(server))
        })
        .unwrap();
        assert_eq!(bytes, data);

        // Exercise both signing subkeys with back signatures and non-signing
        // subkeys that do not require one.
        for subkey in &key.public_subkeys {
            let fp = hex::encode_upper(subkey.key.fingerprint().as_bytes());
            let id = hex::encode_upper(subkey.key.legacy_key_id().as_ref());
            let bytes = lookup(&format!("by-fingerprint/{fp}"), 200, &data, |server| {
                fetch_key_by_fingerprint(&fp, Some(server))
            })
            .unwrap();
            assert_eq!(bytes, data);
            let bytes = lookup(&format!("by-keyid/{id}"), 200, &data, |server| {
                fetch_key_by_keyid(&id.to_lowercase(), Some(server))
            })
            .unwrap();
            assert_eq!(bytes, data);
        }
    }
}

fn assert_subkey_lookups_rejected(key: &SignedPublicKey) {
    let sub = &key.public_subkeys[0].key;
    let fp = hex::encode_upper(sub.fingerprint().as_bytes());
    let id = hex::encode_upper(sub.legacy_key_id().as_ref());
    let bytes = key.to_bytes().unwrap();
    let by_fp = lookup(&format!("by-fingerprint/{fp}"), 200, &bytes, |server| {
        fetch_key_by_fingerprint(&fp, Some(server))
    });
    let by_id = lookup(&format!("by-keyid/{id}"), 200, &bytes, |server| {
        fetch_key_by_keyid(&id, Some(server))
    });
    assert!(matches!(by_fp, Err(Error::KeyNotFound(_))));
    assert!(matches!(by_id, Err(Error::KeyNotFound(_))));
}

#[test]
fn unrelated_primary_cannot_claim_a_subkey() {
    let alice = alice_key();
    let bob = create_key_simple("", &["bob@example.org"]).unwrap();
    let mut key = public(bob.public_key.as_bytes());
    key.public_subkeys = public(alice.public_key.as_bytes()).public_subkeys;
    assert_subkey_lookups_rejected(&key);
}

#[test]
fn signing_subkey_requires_a_back_signature_for_the_returned_primary() {
    use pgp::composed::SignedSecretKey;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = public(alice_key().public_key.as_bytes());
    let signing = alice
        .public_subkeys
        .iter()
        .find(|sub| sub.signatures[0].key_flags().sign())
        .unwrap();
    let original = &signing.signatures[0];
    let backsig = original.embedded_signature().unwrap();
    backsig
        .verify_primary_key_binding(&signing.key, &alice.primary_key)
        .unwrap();

    let bob = create_key_simple("", &["bob@example.org"]).unwrap();
    let secret = SignedSecretKey::from_bytes(bob.secret_key.as_slice()).unwrap();
    let mut key = secret.to_public_key();
    key.public_subkeys = vec![signing.clone()];

    // The outer binding verifies in both cases. The subkey has either
    // supplied no back signature or signed a different primary.
    for embedded in [None, Some(backsig)] {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(original.key_flags())).unwrap(),
        ];
        if let Some(sig) = embedded {
            cfg.hashed_subpackets.push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(sig.clone())))
                    .unwrap(),
            );
        }
        let binding = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                &key.primary_key,
                &Password::empty(),
                &signing.key,
            )
            .unwrap();
        binding
            .verify_subkey_binding(&key.primary_key, &signing.key)
            .unwrap();
        key.public_subkeys[0].signatures = vec![binding];
        assert_subkey_lookups_rejected(&key);
    }
}

#[test]
fn vks_distinguishes_missing_keys_from_http_errors() {
    for status in [404, 429, 500, 503, 403, 302] {
        let err = lookup("by-email/alice%40example.org", status, b"", |server| {
            fetch_key_by_email_from_keyserver("alice@example.org", Some(server))
        })
        .unwrap_err();
        if status == 404 {
            assert!(matches!(err, Error::KeyNotFound(_)));
        } else {
            assert!(matches!(err, Error::Network(msg) if msg.contains(&status.to_string())));
        }
    }
}

#[test]
fn malformed_queries_are_rejected_before_io() {
    let server = Some("invalid");
    for address in ["@example.org", "alice@", "a@b@c", "Alice <a@b>", "a@b/path"] {
        assert!(matches!(
            fetch_key_by_email_from_keyserver(address, server),
            Err(Error::InvalidInput(_))
        ));
    }
    for id in ["12345678", "gggggggggggggggg", "abcd/efg12345678"] {
        assert!(matches!(
            fetch_key_by_keyid(id, server),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            fetch_key_by_fingerprint(id, server),
            Err(Error::InvalidInput(_))
        ));
    }
}

#[test]
fn remote_plaintext_http_keyserver_is_rejected_before_io() {
    let fp = &alice_key().fingerprint;
    let key_id = &fp[fp.len() - 16..];
    for server in ["http://keys.openpgp.org", "http://192.0.2.1:8080"] {
        assert!(matches!(
            fetch_key_by_email_from_keyserver("alice@example.org", Some(server)),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            fetch_key_by_fingerprint(fp, Some(server)),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            fetch_key_by_keyid(key_id, Some(server)),
            Err(Error::InvalidInput(_))
        ));
    }
}

#[test]
fn email_rejects_expired_and_future_self_certifications() {
    use pgp::composed::SignedSecretKey;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{ExpirationDuration, Password, Tag, Timestamp};

    let generated = alice_key();
    let secret = SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap();
    let mut key = secret.to_public_key();
    let now = Timestamp::now().as_secs();
    for start in [now - 3600, now + 3600] {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                start,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::SignatureExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZeroU32::new(60).unwrap()),
            ))
            .unwrap(),
        ];
        let user = &mut key.details.users[0];
        let sig = cfg
            .sign_certification(
                &secret.primary_key,
                &key.primary_key,
                &Password::empty(),
                Tag::UserId,
                &user.id,
            )
            .unwrap();
        sig.verify_certification(&key.primary_key, Tag::UserId, &user.id)
            .unwrap();
        user.signatures = vec![sig];
        assert!(matches!(
            by_email(&key.to_bytes().unwrap()),
            Err(Error::KeyNotFound(_))
        ));
    }
}

#[test]
fn lookup_rejects_ambiguous_uids_and_multiple_certificates() {
    let bad = create_key_simple("", &["Alice <alice@example.org> <other@example.org>"]).unwrap();
    let mut bytes = public(bad.public_key.as_bytes()).to_bytes().unwrap();
    assert!(matches!(by_email(&bytes), Err(Error::KeyNotFound(_))));
    let alice = alice_key();
    bytes.extend(public(alice.public_key.as_bytes()).to_bytes().unwrap());
    assert!(matches!(by_email(&bytes), Err(Error::Parse(_))));
    let blocks = format!("{}\n{}", alice.public_key, bad.public_key);
    assert!(matches!(by_email(blocks.as_bytes()), Err(Error::Parse(_))));
}

#[test]
fn vks_rejects_duplicate_primary_even_if_the_first_copy_matches() {
    let alice = alice_key();
    let original = public(alice.public_key.as_bytes());
    let fp = &alice.fingerprint;
    let id = hex::encode_upper(original.primary_key.legacy_key_id().as_ref());
    let original = original.to_bytes().unwrap();
    for revoked in [
        revoke_uid(&alice.secret_key, "alice@example.org", "").unwrap(),
        revoke_key(&alice.secret_key, "").unwrap(),
    ] {
        let update = public(get_pub_key(&revoked).unwrap().as_bytes())
            .to_bytes()
            .unwrap();
        for data in [
            [&original[..], &update[..]].concat(),
            [&update[..], &original[..]].concat(),
        ] {
            assert!(matches!(by_email(&data), Err(Error::Parse(_))));
            let by_fp = lookup(&format!("by-fingerprint/{fp}"), 200, &data, |server| {
                fetch_key_by_fingerprint(fp, Some(server))
            });
            assert!(matches!(by_fp, Err(Error::Parse(_))));
            let by_id = lookup(&format!("by-keyid/{id}"), 200, &data, |server| {
                fetch_key_by_keyid(&id, Some(server))
            });
            assert!(matches!(by_id, Err(Error::Parse(_))));
        }
    }
}

#[test]
fn v4_expiry_on_another_uid_survives_email_lookup() {
    use pgp::composed::SignedSecretKey;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{ExpirationDuration, Password, Tag, Timestamp};
    use wecanencrypt::{create_key, SubkeyFlags};

    const DAY: u32 = 86400;
    let now = Timestamp::now().as_secs();
    let start = now - DAY;
    let generated = create_key(
        "",
        &["alice@example.org", "work@example.org"],
        CipherSuite::Cv25519,
        Some(jiff::Timestamp::from_second(start.into()).unwrap()),
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let secret = SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap();
    let cert = |uid: usize, created: u32, lifetime: u32| {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZeroU32::new(lifetime).unwrap()),
            ))
            .unwrap(),
        ];
        cfg.sign_certification(
            &secret.primary_key,
            secret.primary_key.public_key(),
            &Password::empty(),
            Tag::UserId,
            &secret.details.users[uid].id,
        )
        .unwrap()
    };
    let expected = jiff::Timestamp::from_second((start + 2 * DAY).into()).unwrap();
    // Removing the work UID would either erase the expiry or restore an expired one.
    for old_expiry in [false, true] {
        let mut key = secret.to_public_key();
        if old_expiry {
            key.details.users[0].signatures = vec![cert(0, start, 3600)];
        }
        key.details.users[1].signatures = vec![cert(1, start + 1, 2 * DAY)];
        let bytes = key.to_bytes().unwrap();
        assert_eq!(
            parse_key_bytes(&bytes, true).unwrap().expiration_time,
            Some(expected)
        );
        let fetched = by_email(&bytes).unwrap();
        assert_eq!(
            parse_key_bytes(&fetched, true).unwrap().expiration_time,
            Some(expected)
        );
        assert_eq!(public(&fetched), key);
    }
}

#[test]
fn expired_primary_is_only_available_for_refresh() {
    use wecanencrypt::{create_key, SubkeyFlags};
    let generated = create_key(
        "",
        &["alice@example.org"],
        CipherSuite::Cv25519,
        Some(jiff::Timestamp::from_second(1_700_000_000).unwrap()),
        Some(jiff::Timestamp::from_second(1_700_086_400).unwrap()),
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let data = generated.public_key.as_bytes();
    assert!(matches!(by_email(data), Err(Error::KeyNotFound(_))));
    let id = &generated.fingerprint;
    let refreshed = lookup(&format!("by-fingerprint/{id}"), 200, data, |server| {
        fetch_key_by_fingerprint(id, Some(server))
    })
    .unwrap();
    assert_eq!(parse_key_bytes(&refreshed, true).unwrap().fingerprint, *id);
}

/// The published RFC 9980 A.3 fixture avoids key generation in regular PQC tests.
#[cfg(feature = "pqc")]
#[test]
fn v6_pqc_fingerprint_lookup() {
    let data = get_pub_key(include_bytes!("files/rfc9980/a3-secret.asc")).unwrap();
    let fp = "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F";
    let fetched = lookup(
        &format!("by-fingerprint/{fp}"),
        200,
        data.as_bytes(),
        |server| fetch_key_by_fingerprint(fp, Some(server)),
    )
    .unwrap();
    assert_eq!(parse_key_bytes(&fetched, true).unwrap().fingerprint, fp);
}

/// Reuse a real binding packet to exercise a large armored V6 certificate
/// without generating thousands of signatures or checking in a large fixture.
#[cfg(feature = "pqc")]
#[test]
#[ignore = "large PQC response, run explicitly in release mode"]
fn large_armored_v6_pqc_certificate_survives_email_lookup() {
    let generated =
        create_key_v6_simple("", &["alice@example.org"], CipherSuite::MlDsa65Ed25519).unwrap();
    let mut key = public(generated.public_key.as_bytes());
    let subkey = &mut key.public_subkeys[0];
    let binding = subkey.signatures[0].clone();
    binding
        .verify_subkey_binding(&key.primary_key, &subkey.key)
        .unwrap();
    let copies = 8 * 1024 * 1024 / binding.to_bytes().unwrap().len();
    subkey.signatures.resize(copies, binding);
    let response = key.to_armored_bytes(None.into()).unwrap();
    assert!(response.len() > 10 * 1024 * 1024);
    let fetched = by_email(&response).unwrap();
    let cert = public(&fetched);
    assert_eq!(
        cert.primary_key.fingerprint(),
        key.primary_key.fingerprint()
    );
    assert_eq!(cert.public_subkeys[0].signatures.len(), copies);
}
