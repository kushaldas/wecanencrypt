//! The reported signer must be the key that verified the signature, never a
//! key named by the signature's issuer subpackets.

use std::num::NonZeroU32;

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey, SignedSecretKey,
};
use pgp::packet::{Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{
    ExpirationDuration, Fingerprint, KeyDetails, KeyId, Password, SigningKey, Timestamp,
};
use wecanencrypt::{
    create_key, create_key_simple, create_key_v6_simple, get_ssh_pubkey, sign_bytes,
    sign_bytes_cleartext, sign_bytes_detached, verify_bytes_cleartext_signer,
    verify_bytes_detached, verify_bytes_detached_signer, CipherSuite, Error, GeneratedKey,
    SubkeyFlags,
};

const PW: &str = "test-password";
const TEXT: &str = "pay 10 EUR\nto bob";

fn key(uid: &str) -> GeneratedKey {
    create_key(
        PW,
        &[uid],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        true,
        true,
    )
    .unwrap()
}

fn secret(key: &GeneratedKey) -> SignedSecretKey {
    SignedSecretKey::from_bytes(key.secret_key.as_slice())
        .or_else(|_| {
            SignedSecretKey::from_armor_single(key.secret_key.as_slice()).map(|(key, _)| key)
        })
        .unwrap()
}

fn hex_fp(key: &impl KeyDetails) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

fn sign(
    signer: &impl SigningKey,
    typ: SignatureType,
    data: &[u8],
    created: Timestamp,
    lifetime: Option<u32>,
    hashed_issuer: Option<Fingerprint>,
    unhashed: Vec<SubpacketData>,
) -> Signature {
    let mut config = SignatureConfig::from_key(&mut rand::rng(), signer, typ).unwrap();
    let mut hashed = vec![SubpacketData::SignatureCreationTime(created)];
    hashed.extend(hashed_issuer.map(SubpacketData::IssuerFingerprint));
    hashed.extend(lifetime.map(|secs| {
        SubpacketData::SignatureExpirationTime(ExpirationDuration::from_secs(
            NonZeroU32::new(secs).unwrap(),
        ))
    }));
    let regular = |data| Subpacket::regular(data).unwrap();
    config.hashed_subpackets = hashed.into_iter().map(regular).collect();
    config.unhashed_subpackets = unhashed.into_iter().map(regular).collect();
    config.sign(signer, &Password::from(PW), data).unwrap()
}

fn cleartext(sign: impl FnOnce(&str) -> Signature) -> String {
    CleartextSignedMessage::new_many(TEXT, |normalized| Ok(vec![sign(normalized)]))
        .unwrap()
        .to_armored_string(None.into())
        .unwrap()
}

#[test]
fn reports_the_subkey_that_signed() {
    for key in [
        create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap(),
        create_key_v6_simple(
            PW,
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519Modern,
        )
        .unwrap(),
    ] {
        let public = key.public_key.as_bytes();
        let (parsed, _) = SignedPublicKey::from_armor_single(public).unwrap();
        let signers: Vec<String> = std::iter::once(hex_fp(&parsed.primary_key))
            .chain(
                parsed
                    .public_subkeys
                    .iter()
                    .filter(|sub| sub.signatures[0].key_flags().sign())
                    .map(|sub| hex_fp(&sub.key)),
            )
            .collect();

        let detached = sign_bytes_detached(&key.secret_key, b"data", PW).unwrap();
        let found = verify_bytes_detached_signer(public, b"data", detached.as_bytes())
            .unwrap()
            .unwrap();
        assert!(signers.contains(&found), "{found} not in {signers:?}");
        assert_eq!(
            verify_bytes_detached_signer(public, b"tampered", detached.as_bytes()).unwrap(),
            None
        );

        let message = sign_bytes_cleartext(&key.secret_key, TEXT.as_bytes(), PW).unwrap();
        assert_eq!(
            verify_bytes_cleartext_signer(public, &message).unwrap(),
            Some(found)
        );
        let tampered = String::from_utf8(message).unwrap().replace("10", "99");
        assert_eq!(
            verify_bytes_cleartext_signer(public, tampered.as_bytes()).unwrap(),
            None
        );
    }
}

#[test]
fn issuer_subpackets_cannot_change_the_reported_signer() {
    let mallory = key("Mallory <mallory@example.org>");
    let boss = secret(&key("Boss <boss@example.org>"));
    let boss_fp = boss.primary_key.fingerprint();
    let mallory_secret = secret(&mallory);
    let signer = &mallory_secret.primary_key;
    let own_id: KeyId = signer.legacy_key_id();
    let public = mallory.public_key.as_bytes();
    let now = Timestamp::now();

    // The false issuer is signed by Mallory, or added later by anyone.
    let variants = [
        (
            Some(boss_fp.clone()),
            vec![SubpacketData::IssuerKeyId(own_id)],
        ),
        (
            None,
            vec![
                SubpacketData::IssuerFingerprint(boss_fp),
                SubpacketData::IssuerKeyId(own_id),
            ],
        ),
    ];
    for (hashed, unhashed) in variants {
        let make = |typ, data: &[u8]| {
            sign(
                signer,
                typ,
                data,
                now,
                None,
                hashed.clone(),
                unhashed.clone(),
            )
        };
        let detached = DetachedSignature::new(make(SignatureType::Binary, b"data"))
            .to_bytes()
            .unwrap();
        assert_eq!(
            verify_bytes_detached_signer(public, b"data", &detached).unwrap(),
            Some(hex_fp(signer))
        );
        let message = cleartext(|text| make(SignatureType::Text, text.as_bytes()));
        assert_eq!(
            verify_bytes_cleartext_signer(public, message.as_bytes()).unwrap(),
            Some(hex_fp(signer))
        );
    }
}

#[test]
fn signer_functions_enforce_signature_policy() {
    let generated = key("Alice <alice@example.org>");
    let public = generated.public_key.as_bytes();
    let secret = secret(&generated);
    let primary = &secret.primary_key;
    let auth = &secret
        .secret_subkeys
        .iter()
        .find(|sub| {
            let flags = sub.signatures[0].key_flags();
            flags.authentication() && !flags.sign()
        })
        .expect("authentication subkey")
        .key;
    let now = Timestamp::now().as_secs();
    let at = Timestamp::from_secs;

    let check = |name: &str, valid: bool, make: &dyn Fn(SignatureType, &[u8]) -> Signature| {
        let detached = DetachedSignature::new(make(SignatureType::Binary, b"data"))
            .to_bytes()
            .unwrap();
        let detached = verify_bytes_detached_signer(public, b"data", &detached).unwrap();
        assert_eq!(detached.is_some(), valid, "{name}: detached");
        let message = cleartext(|text| make(SignatureType::Text, text.as_bytes()));
        let inline = verify_bytes_cleartext_signer(public, message.as_bytes()).unwrap();
        assert_eq!(inline.is_some(), valid, "{name}: cleartext");
    };
    let fp = || Some(primary.fingerprint());
    check("live", true, &|typ, data| {
        sign(primary, typ, data, at(now), Some(3600), fp(), vec![])
    });
    check("future", false, &|typ, data| {
        sign(primary, typ, data, at(now + 3600), None, fp(), vec![])
    });
    // Older than its lifetime, whatever the key's own creation time.
    check("expired", false, &|typ, data| {
        sign(primary, typ, data, at(now - 3600), Some(60), fp(), vec![])
    });
    check("authentication subkey", false, &|typ, data| {
        let issuer = Some(auth.fingerprint());
        sign(auth, typ, data, at(now), None, issuer, vec![])
    });
}

#[test]
fn cleartext_signer_accepts_only_one_cleartext_block() {
    let key = key("Alice <alice@example.org>");
    let public = key.public_key.as_bytes();
    let message =
        String::from_utf8(sign_bytes_cleartext(&key.secret_key, TEXT.as_bytes(), PW).unwrap())
            .unwrap();
    assert!(verify_bytes_cleartext_signer(public, message.as_bytes())
        .unwrap()
        .is_some());

    let inline = sign_bytes(&key.secret_key, TEXT.as_bytes(), PW).unwrap();
    let mut prefixed_inline = b"unsigned text\n".to_vec();
    prefixed_inline.extend_from_slice(&inline);
    for bad in [
        format!("unsigned text\n{message}").into_bytes(),
        format!("{message}unsigned text\n").into_bytes(),
        inline,
        prefixed_inline,
        b"\xff\xfe".to_vec(),
    ] {
        assert!(verify_bytes_cleartext_signer(public, &bad).is_err());
    }
}

#[test]
fn malformed_detached_signature_has_no_signer() {
    let key = key("Alice <alice@example.org>");
    let public = key.public_key.as_bytes();
    assert_eq!(
        verify_bytes_detached_signer(public, b"data", b"not a signature").unwrap(),
        None
    );
    assert!(!verify_bytes_detached(public, b"data", b"not a signature").unwrap());
}

#[test]
fn ssh_comment_cannot_inject_authorized_keys_lines() {
    let key = key("Alice <alice@example.org>");
    let public = key.public_key.as_bytes();
    for comment in [
        "bob\nssh-ed25519 AAAA attacker",
        "bob\rssh-ed25519 AAAA attacker",
        "bob\0",
        "bob\x1b[31m",
        "bob\u{85}next",
    ] {
        assert!(
            matches!(
                get_ssh_pubkey(public, Some(comment)),
                Err(Error::InvalidInput(_))
            ),
            "{comment:?}"
        );
    }
    let line = get_ssh_pubkey(public, Some("Zoë <zoe@example.org>")).unwrap();
    assert!(line.ends_with(" Zoë <zoe@example.org>\n"));
    assert_eq!(line.lines().count(), 1);
}
