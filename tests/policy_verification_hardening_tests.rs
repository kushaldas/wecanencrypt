//! Adversarial regression tests for core policy and verification hardening:
//! - F-04: subkey binding & data signature expiration / future timestamps,
//!   deterministic same-second tie-breaking, and revoked V4 UID exclusion.
//! - F-05: bounded decompression (zip-bomb OOM DoS & nesting-depth protection).
//! - F-18: multi-signature (co-signed) inline message verification.
//! - F-19: explicit SEIPD v2 APIs rejecting V4 recipients.
//! - F-21: `certify_key` certify-flag & revoked-target checks, safe subkey
//!   fingerprint/key-ID selectors, and revoked subkey renewal rejection.

use std::io::Cursor;
use std::num::NonZeroU32;

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, MessageBuilder, RawSessionKey,
    SignedPublicKey, SignedSecretKey, SubpacketConfig,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    KeyFlags, PacketTrait, PublicKeyEncryptedSessionKey, Signature, SignatureConfig, SignatureType,
    Subpacket, SubpacketData, SymEncryptedProtectedData,
};
use pgp::ser::Serialize;
use pgp::types::{
    CompressionAlgorithm, ExpirationDuration, KeyDetails, KeyVersion, Password, Tag, Timestamp,
};
use wecanencrypt::{
    add_uid, certify_key, create_key, create_key_simple, create_key_v6, create_key_v6_simple,
    decrypt_and_verify, decrypt_bytes, encrypt_bytes, encrypt_bytes_to_multiple_seipd_v2,
    encrypt_bytes_to_multiple_v2, encrypt_bytes_v2, get_all_available_subkeys, get_pub_key,
    get_ssh_pubkey, parse_key_bytes, revoke_key, revoke_uid, sign_bytes_detached, ssh_sign_raw,
    update_primary_expiry, update_subkeys_expiry, verify_and_extract_bytes, verify_bytes,
    verify_bytes_detached, CertificationType, CipherSuite, DecryptVerifySignature, Error,
    SshHashAlgorithm, SubkeyFlags,
};

const PW: &str = "test-password";

fn parse_sec(bytes: &[u8]) -> SignedSecretKey {
    SignedSecretKey::from_bytes(Cursor::new(bytes))
        .or_else(|_| SignedSecretKey::from_armor_single(Cursor::new(bytes)).map(|(k, _)| k))
        .expect("parse secret key")
}

fn sec_to_pub_bytes(sec: &SignedSecretKey) -> Vec<u8> {
    sec.to_public_key().to_bytes().expect("serialize pub")
}

fn make_duration(secs: u32) -> ExpirationDuration {
    ExpirationDuration::from_secs(NonZeroU32::new(secs).expect("non-zero duration"))
}

fn make_subkey_binding(
    sec: &SignedSecretKey,
    subkey_idx: usize,
    created: Timestamp,
    sig_lifetime_secs: Option<u32>,
    key_lifetime_secs: Option<u32>,
    flags: KeyFlags,
    include_backsig: bool,
) -> Signature {
    let mut rng = rand::rng();
    let password = Password::from(PW);
    let subkey = &sec.secret_subkeys[subkey_idx];
    let primary_pub = sec.primary_key.public_key();
    let subkey_pub = subkey.key.public_key();

    let mut cfg =
        SignatureConfig::from_key(&mut rng, &sec.primary_key, SignatureType::SubkeyBinding)
            .expect("binding config");
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    if let Some(secs) = sig_lifetime_secs {
        cfg.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::SignatureExpirationTime(make_duration(secs)))
                .unwrap(),
        );
    }
    if let Some(secs) = key_lifetime_secs {
        cfg.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(make_duration(secs))).unwrap(),
        );
    }
    if include_backsig {
        let mut back_cfg =
            SignatureConfig::from_key(&mut rng, &subkey.key, SignatureType::KeyBinding)
                .expect("backsig config");
        back_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(subkey.key.fingerprint())).unwrap(),
        ];
        if sec.primary_key.version() <= KeyVersion::V4 {
            back_cfg.unhashed_subpackets =
                vec![
                    Subpacket::regular(SubpacketData::IssuerKeyId(subkey.key.legacy_key_id()))
                        .unwrap(),
                ];
        }
        let backsig = back_cfg
            .sign_primary_key_binding(&subkey.key, subkey_pub, &password, primary_pub)
            .expect("sign backsig");
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig))).unwrap());
    }
    if sec.primary_key.version() <= KeyVersion::V4 {
        cfg.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(sec.primary_key.legacy_key_id()))
                    .unwrap(),
            ];
    }
    cfg.sign_subkey_binding(&sec.primary_key, primary_pub, &password, subkey_pub)
        .expect("sign subkey binding")
}

fn make_subkey_revocation(sec: &SignedSecretKey, subkey_idx: usize) -> Signature {
    let mut rng = rand::rng();
    let password = Password::from(PW);
    let subkey = &sec.secret_subkeys[subkey_idx];
    let primary_pub = sec.primary_key.public_key();
    let subkey_pub = subkey.key.public_key();

    let mut cfg =
        SignatureConfig::from_key(&mut rng, &sec.primary_key, SignatureType::SubkeyRevocation)
            .expect("revocation config");
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            sec.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    if sec.primary_key.version() <= KeyVersion::V4 {
        cfg.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(sec.primary_key.legacy_key_id()))
                    .unwrap(),
            ];
    }
    cfg.sign_subkey_binding(&sec.primary_key, primary_pub, &password, subkey_pub)
        .expect("sign subkey revocation")
}

fn make_data_sig_with_times(
    sec: &SignedSecretKey,
    use_subkey_idx: Option<usize>,
    data: &[u8],
    created: Timestamp,
    sig_lifetime_secs: Option<u32>,
) -> Signature {
    let mut rng = rand::rng();
    let password = Password::from(PW);
    let build = |fp: pgp::types::Fingerprint, kid: pgp::types::KeyId, ver: KeyVersion| {
        let mut hashed = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(fp)).unwrap(),
        ];
        if let Some(secs) = sig_lifetime_secs {
            hashed.push(
                Subpacket::regular(SubpacketData::SignatureExpirationTime(make_duration(secs)))
                    .unwrap(),
            );
        }
        let unhashed = if ver <= KeyVersion::V4 {
            vec![Subpacket::regular(SubpacketData::IssuerKeyId(kid)).unwrap()]
        } else {
            vec![]
        };
        (hashed, unhashed)
    };

    if let Some(idx) = use_subkey_idx {
        let sk = &sec.secret_subkeys[idx].key;
        let mut cfg = SignatureConfig::from_key(&mut rng, sk, SignatureType::Binary).unwrap();
        let (h, u) = build(sk.fingerprint(), sk.legacy_key_id(), sk.version());
        cfg.hashed_subpackets = h;
        cfg.unhashed_subpackets = u;
        cfg.sign(sk, &password, data).unwrap()
    } else {
        let pk = &sec.primary_key;
        let mut cfg = SignatureConfig::from_key(&mut rng, pk, SignatureType::Binary).unwrap();
        let (h, u) = build(pk.fingerprint(), pk.legacy_key_id(), pk.version());
        cfg.hashed_subpackets = h;
        cfg.unhashed_subpackets = u;
        cfg.sign(pk, &password, data).unwrap()
    }
}

// =========================================================================
// F-04: Subkey binding SignatureExpirationTime, future timestamps & ties
// =========================================================================

#[test]
fn expired_subkey_binding_rejected_for_new_ops_but_allows_historical_decrypt_and_renewal() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 7_200)).unwrap();

    for is_v6 in [false, true] {
        let generated = if is_v6 {
            create_key_v6(
                PW,
                &["Alice <alice@example.org>"],
                CipherSuite::Cv25519Modern,
                Some(created),
                None,
                None,
                SubkeyFlags::all(),
                false,
                true,
            )
            .unwrap()
        } else {
            create_key(
                PW,
                &["Alice <alice@example.org>"],
                CipherSuite::Cv25519,
                Some(created),
                None,
                None,
                SubkeyFlags::all(),
                false,
                true,
            )
            .unwrap()
        };

        // Encrypt a ciphertext while the subkey binding is still live.
        let orig_pub = get_pub_key(&generated.secret_key).unwrap();
        let historical_ct = encrypt_bytes(orig_pub.as_bytes(), b"historical secret", false)
            .expect("encrypt while live");

        let mut sec = parse_sec(&generated.secret_key);
        // Replace every subkey's binding with an expired binding signature
        // (created 3600s ago, signature lifetime 60s -> expired 3540s ago).
        let old_ts = Timestamp::from_secs(now_secs - 3_600);
        for idx in 0..sec.secret_subkeys.len() {
            let orig_flags = sec.secret_subkeys[idx].signatures[0].key_flags();
            let is_sign = orig_flags.sign();
            let expired_binding =
                make_subkey_binding(&sec, idx, old_ts, Some(60), None, orig_flags, is_sign);
            sec.secret_subkeys[idx].signatures = vec![expired_binding];
        }

        let sec_bytes = sec.to_bytes().unwrap();
        let pub_bytes = sec_to_pub_bytes(&sec);

        // New operations must reject the expired subkey bindings.
        assert!(
            encrypt_bytes(&pub_bytes, b"new msg", false).is_err(),
            "v6={is_v6}: encrypt must reject subkey with expired binding signature"
        );
        assert!(
            sign_bytes_detached(&sec_bytes, b"new msg", PW).is_err(),
            "v6={is_v6}: sign must reject subkey with expired binding signature"
        );
        assert!(
            get_ssh_pubkey(&pub_bytes, None).is_err(),
            "v6={is_v6}: get_ssh_pubkey must reject auth subkey with expired binding signature"
        );
        assert!(
            ssh_sign_raw(&sec_bytes, b"ssh challenge", PW, SshHashAlgorithm::Sha256).is_err(),
            "v6={is_v6}: ssh_sign_raw must reject auth subkey with expired binding signature"
        );
        assert!(
            get_all_available_subkeys(&pub_bytes).unwrap().is_empty(),
            "v6={is_v6}: get_all_available_subkeys must exclude expired binding signatures"
        );

        // Historical decryption must still succeed.
        let decrypted = decrypt_bytes(&sec_bytes, &historical_ct, PW)
            .expect("historical decryption must succeed after binding sig expires");
        assert_eq!(decrypted, b"historical secret");

        // Owner-authorized renewal must still succeed and restore usability.
        let all_fps: Vec<String> = sec
            .secret_subkeys
            .iter()
            .map(|sk| hex::encode_upper(sk.key.fingerprint().as_bytes()))
            .collect();
        let fp_refs: Vec<&str> = all_fps.iter().map(String::as_str).collect();
        let future_exp = jiff::Timestamp::from_second(i64::from(now_secs + 86_400)).unwrap();
        let renewed = update_subkeys_expiry(&sec_bytes, &fp_refs, future_exp, PW)
            .expect("renewal must work on expired binding signature");
        let renewed_pub = get_pub_key(&renewed).unwrap();
        assert!(encrypt_bytes(renewed_pub.as_bytes(), b"after renewal", false).is_ok());
        assert!(sign_bytes_detached(&renewed, b"after renewal", PW).is_ok());
    }
}

#[test]
fn expired_or_future_newer_subkey_binding_cannot_override_live_binding() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 7_200)).unwrap();
    let generated = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let mut sec = parse_sec(&generated.secret_key);
    let sign_idx = 0;

    // Live baseline binding: auth-only (sign = false), never expires.
    let mut auth_flags = KeyFlags::default();
    auth_flags.set_authentication(true);
    let live_auth_binding = make_subkey_binding(
        &sec,
        sign_idx,
        Timestamp::from_secs(now_secs - 3_600),
        None,
        None,
        auth_flags,
        false,
    );

    // Newer EXPIRED binding claiming sign=true (valid [now-1800, now-1740)).
    let mut sign_flags = KeyFlags::default();
    sign_flags.set_sign(true);
    let expired_sign_binding = make_subkey_binding(
        &sec,
        sign_idx,
        Timestamp::from_secs(now_secs - 1_800),
        Some(60),
        None,
        sign_flags.clone(),
        true,
    );

    // Newer FUTURE binding claiming sign=true (created now + 3600).
    let future_sign_binding = make_subkey_binding(
        &sec,
        sign_idx,
        Timestamp::from_secs(now_secs + 3_600),
        None,
        None,
        sign_flags,
        true,
    );

    sec.secret_subkeys[sign_idx].signatures =
        vec![live_auth_binding, expired_sign_binding, future_sign_binding];
    let sec_bytes = sec.to_bytes().unwrap();
    let pub_bytes = sec_to_pub_bytes(&sec);

    // Neither the expired nor future binding may grant signing capability.
    assert!(sign_bytes_detached(&sec_bytes, b"msg", PW).is_err());

    // A fresh data signature created by that subkey must NOT verify.
    let fresh_sig = make_data_sig_with_times(&sec, Some(sign_idx), b"msg", Timestamp::now(), None);
    let detached = DetachedSignature::new(fresh_sig).to_bytes().unwrap();
    assert!(!verify_bytes_detached(&pub_bytes, b"msg", &detached).unwrap());

    // A historical data signature created DURING the expired binding's live
    // window [now-1800, now-1740) MUST still verify.
    let hist_sig = make_data_sig_with_times(
        &sec,
        Some(sign_idx),
        b"historical",
        Timestamp::from_secs(now_secs - 1_770),
        None,
    );
    let hist_detached = DetachedSignature::new(hist_sig).to_bytes().unwrap();
    assert!(verify_bytes_detached(&pub_bytes, b"historical", &hist_detached).unwrap());

    // Authentication (from the still-live baseline binding) must still work.
    assert!(get_ssh_pubkey(&pub_bytes, None).is_ok());
}

#[test]
fn same_second_subkey_binding_tie_breaker_is_packet_order_independent() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 7_200)).unwrap();
    let generated = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let sec = parse_sec(&generated.secret_key);
    let ts = Timestamp::from_secs(now_secs - 100);
    let mut enc_flags = KeyFlags::default();
    enc_flags.set_encrypt_comms(true);
    enc_flags.set_encrypt_storage(true);

    // Same-second bindings: one with a finite 1-day expiry, one with no expiry.
    let finite_binding =
        make_subkey_binding(&sec, 0, ts, None, Some(86_400), enc_flags.clone(), false);
    let unlimited_binding = make_subkey_binding(&sec, 0, ts, None, None, enc_flags, false);

    let mut sec_ab = sec.clone();
    sec_ab.secret_subkeys[0].signatures = vec![finite_binding.clone(), unlimited_binding.clone()];
    let mut sec_ba = sec.clone();
    sec_ba.secret_subkeys[0].signatures = vec![unlimited_binding, finite_binding];

    let info_ab = parse_key_bytes(&sec_to_pub_bytes(&sec_ab), false).unwrap();
    let info_ba = parse_key_bytes(&sec_to_pub_bytes(&sec_ba), false).unwrap();

    assert!(info_ab.subkeys[0].expiration_time.is_some());
    assert_eq!(
        info_ab.subkeys[0].expiration_time, info_ba.subkeys[0].expiration_time,
        "same-second tie-breaking must be independent of packet order and prefer finite expiry"
    );
}

#[test]
fn later_sign_binding_does_not_authorize_earlier_auth_only_signature() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 7_200)).unwrap();
    let key = create_key(
        PW,
        &["Historical <historical@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let mut sec = parse_sec(&key.secret_key);
    let mut auth = KeyFlags::default();
    auth.set_authentication(true);
    let mut sign = KeyFlags::default();
    sign.set_sign(true);
    let old = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 3_600),
        None,
        None,
        auth,
        false,
    );
    let new = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 60),
        None,
        None,
        sign,
        true,
    );
    sec.secret_subkeys[0].signatures = vec![old, new];
    let historical = make_data_sig_with_times(
        &sec,
        Some(0),
        b"historical authorization",
        Timestamp::from_secs(now - 1_800),
        None,
    );
    let historical = DetachedSignature::new(historical).to_bytes().unwrap();
    assert!(!verify_bytes_detached(
        &sec_to_pub_bytes(&sec),
        b"historical authorization",
        &historical,
    )
    .unwrap());
}

#[test]
fn software_renewal_retains_historical_signing_authority() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 7_200)).unwrap();
    let key = create_key(
        PW,
        &["Renewal <renewal@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let mut sec = parse_sec(&key.secret_key);
    let mut sign = KeyFlags::default();
    sign.set_sign(true);
    sec.secret_subkeys[0].signatures = vec![make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 3_600),
        None,
        None,
        sign,
        true,
    )];
    let historical = make_data_sig_with_times(
        &sec,
        Some(0),
        b"before renewal",
        Timestamp::from_secs(now - 1_800),
        None,
    );
    let historical = DetachedSignature::new(historical).to_bytes().unwrap();
    let fp = hex::encode_upper(sec.secret_subkeys[0].key.fingerprint().as_bytes());
    let expiry = jiff::Timestamp::from_second(i64::from(now + 86_400)).unwrap();
    let renewed = update_subkeys_expiry(&sec.to_bytes().unwrap(), &[&fp], expiry, PW).unwrap();
    let renewed_sec = parse_sec(&renewed);
    assert!(renewed_sec.secret_subkeys[0].signatures.len() >= 2);
    assert!(verify_bytes_detached(
        &sec_to_pub_bytes(&renewed_sec),
        b"before renewal",
        &historical,
    )
    .unwrap());
}

#[test]
fn historical_signatures_respect_subkey_key_expiration() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 7_200)).unwrap();
    for is_v6 in [false, true] {
        let key = if is_v6 {
            create_key_v6(
                PW,
                &["Lifetime <lifetime@example.org>"],
                CipherSuite::Cv25519Modern,
                Some(created),
                None,
                None,
                SubkeyFlags::signing_only(),
                false,
                true,
            )
            .unwrap()
        } else {
            create_key(
                PW,
                &["Lifetime <lifetime@example.org>"],
                CipherSuite::Cv25519,
                Some(created),
                None,
                None,
                SubkeyFlags::signing_only(),
                false,
                true,
            )
            .unwrap()
        };
        let mut sec = parse_sec(&key.secret_key);
        if is_v6 {
            // The generator timestamps direct-key signatures at generation;
            // install a valid older one for this historical verification case.
            let mut cfg =
                SignatureConfig::from_key(&mut rand::rng(), &sec.primary_key, SignatureType::Key)
                    .unwrap();
            let mut primary_flags = KeyFlags::default();
            primary_flags.set_certify(true);
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    now - 7_100,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    sec.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(primary_flags)).unwrap(),
            ];
            sec.details.direct_signatures = vec![cfg
                .sign_key(
                    &sec.primary_key,
                    &Password::from(PW),
                    sec.primary_key.public_key(),
                )
                .unwrap()];
        }
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        sec.secret_subkeys[0].signatures = vec![make_subkey_binding(
            &sec,
            0,
            Timestamp::from_secs(now - 7_000),
            None,
            Some(3_600),
            flags,
            true,
        )];
        let signed = |at| {
            DetachedSignature::new(make_data_sig_with_times(
                &sec,
                Some(0),
                b"historical key lifetime",
                Timestamp::from_secs(at),
                None,
            ))
            .to_bytes()
            .unwrap()
        };
        let before = signed(now - 5_400);
        let at_expiry = signed(now - 3_600);
        let after = signed(now - 1_800);
        assert!(
            verify_bytes_detached(&sec_to_pub_bytes(&sec), b"historical key lifetime", &before)
                .unwrap(),
            "baseline historical signature must verify, v6={is_v6}"
        );
        let fp = hex::encode_upper(sec.secret_subkeys[0].key.fingerprint().as_bytes());
        let expiry = jiff::Timestamp::from_second(i64::from(now + 86_400)).unwrap();
        let renewed = update_subkeys_expiry(&sec.to_bytes().unwrap(), &[&fp], expiry, PW).unwrap();
        let public = get_pub_key(&renewed).unwrap();
        assert!(
            verify_bytes_detached(public.as_bytes(), b"historical key lifetime", &before).unwrap(),
            "historical signature must survive renewal, v6={is_v6}"
        );
        assert!(
            !verify_bytes_detached(public.as_bytes(), b"historical key lifetime", &at_expiry)
                .unwrap()
        );
        assert!(
            !verify_bytes_detached(public.as_bytes(), b"historical key lifetime", &after).unwrap()
        );
    }
}

#[test]
fn immediate_subkey_renewal_becomes_authoritative() {
    let now = Timestamp::now().as_secs();
    let old_expiry = jiff::Timestamp::from_second(i64::from(now + 3_600)).unwrap();
    let new_expiry = jiff::Timestamp::from_second(i64::from(now + 86_400)).unwrap();
    let key = create_key(
        PW,
        &["Immediate <immediate@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        Some(old_expiry),
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let original = parse_sec(&key.secret_key);
    let old_created = original.secret_subkeys[0]
        .signatures
        .iter()
        .filter_map(Signature::created)
        .max()
        .unwrap();
    let fp = hex::encode_upper(original.secret_subkeys[0].key.fingerprint().as_bytes());
    let renewed = update_subkeys_expiry(&key.secret_key, &[&fp], new_expiry, PW).unwrap();
    let parsed = parse_sec(&renewed);
    let newest = parsed.secret_subkeys[0]
        .signatures
        .iter()
        .max_by_key(|sig| sig.created())
        .unwrap();
    assert!(newest.created().unwrap() > old_created);
    assert_eq!(
        parse_key_bytes(&renewed, true).unwrap().subkeys[0].expiration_time,
        Some(new_expiry)
    );
}

#[test]
fn equivalent_binding_copies_find_unhashed_backsig_in_either_order() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 7_200)).unwrap();
    let key = create_key(
        PW,
        &["Equivalent <equivalent@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let sec = parse_sec(&key.secret_key);
    let mut sign = KeyFlags::default();
    sign.set_sign(true);
    let bare = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 60),
        None,
        None,
        sign.clone(),
        false,
    );
    let with_hashed_backsig = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 60),
        None,
        None,
        sign,
        true,
    );
    let backsig = with_hashed_backsig
        .config()
        .unwrap()
        .hashed_subpackets
        .iter()
        .find_map(|sp| match &sp.data {
            SubpacketData::EmbeddedSignature(sig) => Some(sig.as_ref().clone()),
            _ => None,
        })
        .unwrap();
    let mut with_unhashed_backsig = bare.clone();
    with_unhashed_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig))).unwrap(),
        )
        .unwrap();
    for copies in [
        vec![bare.clone(), with_unhashed_backsig.clone()],
        vec![with_unhashed_backsig.clone(), bare.clone()],
    ] {
        let mut candidate = sec.clone();
        candidate.secret_subkeys[0].signatures = copies;
        let bytes = candidate.to_bytes().unwrap();
        let sig = sign_bytes_detached(&bytes, b"equivalent bindings", PW).unwrap();
        assert!(verify_bytes_detached(
            &sec_to_pub_bytes(&candidate),
            b"equivalent bindings",
            sig.as_bytes()
        )
        .unwrap());
    }
}

#[test]
fn distinct_same_second_sign_bindings_are_order_independent() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 7_200)).unwrap();
    let key = create_key(
        PW,
        &["Tie <tie@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let sec = parse_sec(&key.secret_key);
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let bare = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 60),
        None,
        None,
        flags.clone(),
        false,
    );
    let backed = make_subkey_binding(
        &sec,
        0,
        Timestamp::from_secs(now - 60),
        None,
        None,
        flags,
        true,
    );
    let mut outcomes = Vec::new();
    for copies in [
        vec![bare.clone(), backed.clone()],
        vec![backed.clone(), bare.clone()],
    ] {
        let mut candidate = sec.clone();
        candidate.secret_subkeys[0].signatures = copies;
        let bytes = candidate.to_bytes().unwrap();
        let info = parse_key_bytes(&sec_to_pub_bytes(&candidate), false).unwrap();
        let data = b"same-second tie";
        let signature = DetachedSignature::new(make_data_sig_with_times(
            &candidate,
            Some(0),
            data,
            Timestamp::now(),
            None,
        ))
        .to_bytes()
        .unwrap();
        outcomes.push((
            sign_bytes_detached(&bytes, data, PW).is_ok(),
            verify_bytes_detached(&sec_to_pub_bytes(&candidate), data, &signature).unwrap(),
            info.subkeys.first().map(|subkey| subkey.key_type),
        ));
    }
    assert_eq!(outcomes[0], outcomes[1]);
}

// =========================================================================
// F-04: Data signature SignatureExpirationTime & future creation timestamps
// =========================================================================

#[test]
fn expired_and_future_data_signatures_rejected_across_all_verification_paths() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 7_200)).unwrap();
    let payload = b"important signed document";

    for is_v6 in [false, true] {
        let signer = if is_v6 {
            create_key_v6(
                PW,
                &["Signer <signer@example.org>"],
                CipherSuite::Cv25519Modern,
                Some(created),
                None,
                None,
                SubkeyFlags::signing_only(),
                true,
                true,
            )
            .unwrap()
        } else {
            create_key(
                PW,
                &["Signer <signer@example.org>"],
                CipherSuite::Cv25519,
                Some(created),
                None,
                None,
                SubkeyFlags::signing_only(),
                true,
                true,
            )
            .unwrap()
        };
        let recipient = if is_v6 {
            create_key_v6_simple(PW, &["Recip <r@example.org>"], CipherSuite::Cv25519Modern)
                .unwrap()
        } else {
            create_key_simple(PW, &["Recip <r@example.org>"]).unwrap()
        };

        let sec = parse_sec(&signer.secret_key);
        let pub_bytes = sec_to_pub_bytes(&sec);

        // 1. Expired data signature (created 3600s ago, lifetime 60s).
        let expired_sig = make_data_sig_with_times(
            &sec,
            Some(0),
            payload,
            Timestamp::from_secs(now_secs - 3_600),
            Some(60),
        );
        // 2. Future-dated data signature (created now + 3600s).
        let future_sig = make_data_sig_with_times(
            &sec,
            Some(0),
            payload,
            Timestamp::from_secs(now_secs + 3_600),
            None,
        );
        // 3. Control: live data signature (created now, lifetime 3600s).
        let live_ts = Timestamp::now();
        let live_sig = make_data_sig_with_times(&sec, Some(0), payload, live_ts, Some(3_600));

        // Detached verification
        let det_expired = DetachedSignature::new(expired_sig.clone())
            .to_bytes()
            .unwrap();
        let det_future = DetachedSignature::new(future_sig.clone())
            .to_bytes()
            .unwrap();
        let det_live = DetachedSignature::new(live_sig.clone()).to_bytes().unwrap();

        assert!(
            !verify_bytes_detached(&pub_bytes, payload, &det_expired).unwrap(),
            "v6={is_v6}: detached verify must reject expired data signature"
        );
        assert!(
            !verify_bytes_detached(&pub_bytes, payload, &det_future).unwrap(),
            "v6={is_v6}: detached verify must reject future data signature"
        );
        assert!(
            verify_bytes_detached(&pub_bytes, payload, &det_live).unwrap(),
            "v6={is_v6}: detached verify must accept live data signature"
        );

        // Cleartext verification
        let text = "cleartext payload";
        let ct_expired = {
            CleartextSignedMessage::new_many(text, |normalized| {
                let mut cfg = SignatureConfig::from_key(
                    &mut rand::rng(),
                    &sec.secret_subkeys[0].key,
                    SignatureType::Text,
                )?;
                cfg.hashed_subpackets = vec![
                    Subpacket::regular(SubpacketData::SignatureCreationTime(
                        Timestamp::from_secs(now_secs - 3_600),
                    ))?,
                    Subpacket::regular(SubpacketData::SignatureExpirationTime(make_duration(60)))?,
                    Subpacket::regular(SubpacketData::IssuerFingerprint(
                        sec.secret_subkeys[0].key.fingerprint(),
                    ))?,
                ];
                let sig = cfg.sign(
                    &sec.secret_subkeys[0].key,
                    &Password::from(PW),
                    normalized.as_bytes(),
                )?;
                Ok(vec![sig])
            })
            .unwrap()
            .to_armored_string(None.into())
            .unwrap()
        };
        assert!(
            !verify_bytes(&pub_bytes, ct_expired.as_bytes()).unwrap(),
            "v6={is_v6}: cleartext verify must reject expired data signature"
        );
        assert!(
            verify_and_extract_bytes(&pub_bytes, ct_expired.as_bytes()).is_err(),
            "v6={is_v6}: cleartext extract must reject expired data signature"
        );

        // Helper to build inline signed and sign-then-encrypted messages with a
        // custom signature creation/expiration time via MessageBuilder::sign_with_subpackets.
        let build_inline_and_enc = |sig_created: Timestamp, sig_exp: Option<u32>| {
            let mut rng = rand::rng();
            let sk = &sec.secret_subkeys[0].key;
            let mut hashed = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(sig_created)).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(sk.fingerprint())).unwrap(),
            ];
            if let Some(secs) = sig_exp {
                hashed.push(
                    Subpacket::regular(SubpacketData::SignatureExpirationTime(make_duration(secs)))
                        .unwrap(),
                );
            }
            let unhashed = if sk.version() <= KeyVersion::V4 {
                vec![Subpacket::regular(SubpacketData::IssuerKeyId(sk.legacy_key_id())).unwrap()]
            } else {
                vec![]
            };

            let mut inline_builder = MessageBuilder::from_bytes("", payload.to_vec());
            inline_builder.sign_with_subpackets(
                sk,
                Password::from(PW),
                HashAlgorithm::Sha256,
                SubpacketConfig::UserDefined {
                    hashed: hashed.clone(),
                    unhashed: unhashed.clone(),
                },
            );
            let inline_bytes = inline_builder.to_vec(&mut rng).unwrap();

            let recip_pub =
                SignedPublicKey::from_armor_single(Cursor::new(recipient.public_key.as_bytes()))
                    .unwrap()
                    .0;
            let enc_subkey = &recip_pub.public_subkeys[0];
            let subpackets = SubpacketConfig::UserDefined { hashed, unhashed };
            let enc_bytes = if is_v6 {
                let mut b = MessageBuilder::from_bytes("", payload.to_vec()).seipd_v2(
                    &mut rng,
                    SymmetricKeyAlgorithm::AES256,
                    pgp::crypto::aead::AeadAlgorithm::Ocb,
                    pgp::crypto::aead::ChunkSize::default(),
                );
                b.sign_with_subpackets(sk, Password::from(PW), HashAlgorithm::Sha256, subpackets);
                b.encrypt_to_key(&mut rng, enc_subkey).unwrap();
                b.to_vec(&mut rng).unwrap()
            } else {
                let mut b = MessageBuilder::from_bytes("", payload.to_vec())
                    .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
                b.sign_with_subpackets(sk, Password::from(PW), HashAlgorithm::Sha256, subpackets);
                b.encrypt_to_key(&mut rng, enc_subkey).unwrap();
                b.to_vec(&mut rng).unwrap()
            };
            (inline_bytes, enc_bytes)
        };

        let (inline_expired, enc_expired) =
            build_inline_and_enc(Timestamp::from_secs(now_secs - 3_600), Some(60));
        let (inline_future, enc_future) =
            build_inline_and_enc(Timestamp::from_secs(now_secs + 3_600), None);
        let (inline_live, enc_live) = build_inline_and_enc(live_ts, Some(3_600));

        // Inline verification
        assert!(
            !verify_bytes(&pub_bytes, &inline_expired).unwrap(),
            "v6={is_v6}: inline verify must reject expired data signature"
        );
        assert!(verify_and_extract_bytes(&pub_bytes, &inline_expired).is_err());
        assert!(
            !verify_bytes(&pub_bytes, &inline_future).unwrap(),
            "v6={is_v6}: inline verify must reject future data signature"
        );
        assert!(verify_and_extract_bytes(&pub_bytes, &inline_future).is_err());
        assert!(verify_bytes(&pub_bytes, &inline_live).unwrap());
        assert_eq!(
            verify_and_extract_bytes(&pub_bytes, &inline_live).unwrap(),
            payload
        );

        // decrypt_and_verify
        let res_expired = decrypt_and_verify(&recipient.secret_key, &enc_expired, PW, |_| {
            Some(pub_bytes.clone())
        })
        .unwrap();
        assert_eq!(
            res_expired.signature,
            DecryptVerifySignature::Bad,
            "v6={is_v6}: decrypt_and_verify must reject expired inner signature"
        );

        let res_future = decrypt_and_verify(&recipient.secret_key, &enc_future, PW, |_| {
            Some(pub_bytes.clone())
        })
        .unwrap();
        assert_eq!(
            res_future.signature,
            DecryptVerifySignature::Bad,
            "v6={is_v6}: decrypt_and_verify must reject future inner signature"
        );

        let res_live = decrypt_and_verify(&recipient.secret_key, &enc_live, PW, |_| {
            Some(pub_bytes.clone())
        })
        .unwrap();
        assert!(matches!(
            res_live.signature,
            DecryptVerifySignature::Good { .. }
        ));
    }
}

// =========================================================================
// F-04: Revoked V4 UIDs excluded from primary policy
// =========================================================================

#[test]
fn revoked_v4_uid_cannot_grant_primary_signing_or_certification() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 3_600)).unwrap();
    let expires = jiff::Timestamp::from_second(i64::from(now_secs) + 86_400).unwrap();

    // Primary-signing V4 key (no signing subkey) with a single UID.
    let key = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        Some(expires),
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let target = create_key_simple(PW, &["Bob <bob@example.org>"]).unwrap();
    let target_pub = get_pub_key(&target.secret_key).unwrap();

    // Control: works before UID revocation.
    assert!(
        parse_key_bytes(&key.secret_key, false)
            .unwrap()
            .can_primary_sign
    );
    assert!(sign_bytes_detached(&key.secret_key, b"hello", PW).is_ok());
    assert!(encrypt_bytes(key.public_key.as_bytes(), b"hello", false).is_ok());
    assert!(certify_key(
        &key.secret_key,
        target_pub.as_bytes(),
        CertificationType::Casual,
        None,
        PW
    )
    .is_ok());

    // Revoke the only UID.
    let revoked_uid_key = revoke_uid(&key.secret_key, "Alice <alice@example.org>", PW).unwrap();
    let info = parse_key_bytes(&revoked_uid_key, false).unwrap();
    assert!(
        !info.can_primary_sign,
        "revoking the only V4 UID must revoke primary signing capability"
    );
    assert!(info.user_ids[0].revoked);
    assert!(!info.user_ids[0].is_primary);
    assert!(info.expiration_time.is_none());
    let revoked_public = get_pub_key(&revoked_uid_key).unwrap();
    assert!(matches!(
        encrypt_bytes(revoked_public.as_bytes(), b"hello", false),
        Err(Error::InvalidInput(_))
    ));
    assert!(
        sign_bytes_detached(&revoked_uid_key, b"hello", PW).is_err(),
        "V4 key with all UIDs revoked must not sign data"
    );
    assert!(
        certify_key(
            &revoked_uid_key,
            target_pub.as_bytes(),
            CertificationType::Casual,
            None,
            PW
        )
        .is_err(),
        "V4 key with all UIDs revoked must not certify other keys"
    );

    // Split duplicate UID packets must agree in either packet order.
    let split_sec = parse_sec(&revoked_uid_key);
    let rev_sigs: Vec<Signature> = split_sec.details.users[0]
        .signatures
        .iter()
        .filter(|s| s.typ() == Some(SignatureType::CertRevocation))
        .cloned()
        .collect();
    let cert_sigs: Vec<Signature> = split_sec.details.users[0]
        .signatures
        .iter()
        .filter(|s| s.typ() != Some(SignatureType::CertRevocation))
        .cloned()
        .collect();
    let uid = split_sec.details.users[0].id.clone();
    for revocation_first in [false, true] {
        let mut split = split_sec.clone();
        let cert_packet = pgp::types::SignedUser::new(uid.clone(), cert_sigs.clone());
        let revocation_packet = pgp::types::SignedUser::new(uid.clone(), rev_sigs.clone());
        split.details.users = if revocation_first {
            vec![revocation_packet, cert_packet]
        } else {
            vec![cert_packet, revocation_packet]
        };
        let split_bytes = split.to_bytes().unwrap();
        let split_info = parse_key_bytes(&split_bytes, false).unwrap();
        assert!(!split_info.can_primary_sign);
        assert!(split_info
            .user_ids
            .iter()
            .all(|uid| { uid.revoked && !uid.is_primary && uid.revocation_time.is_some() }));
        assert!(matches!(
            encrypt_bytes(
                get_pub_key(&split_bytes).unwrap().as_bytes(),
                b"hello",
                false
            ),
            Err(Error::InvalidInput(_))
        ));
        assert!(sign_bytes_detached(&split_bytes, b"hello", PW).is_err());
    }

    // Multi-UID case: revoking ONE UID when another live UID remains keeps primary usable.
    let two_uid = add_uid(&key.secret_key, "Alice Work <work@example.org>", PW).unwrap();
    let one_revoked = revoke_uid(&two_uid, "Alice <alice@example.org>", PW).unwrap();
    assert!(
        parse_key_bytes(&one_revoked, false)
            .unwrap()
            .can_primary_sign
    );
    assert!(sign_bytes_detached(&one_revoked, b"hello", PW).is_ok());
    assert!(encrypt_bytes(
        get_pub_key(&one_revoked).unwrap().as_bytes(),
        b"hello",
        false
    )
    .is_ok());
    assert!(certify_key(
        &one_revoked,
        target_pub.as_bytes(),
        CertificationType::Casual,
        None,
        PW
    )
    .is_ok());
}

#[test]
fn later_v4_uid_self_cert_reactivates_split_packets_in_both_orders() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 3_600)).unwrap();
    let generated = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        None,
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let secret = parse_sec(&generated.secret_key);
    let uid = secret.details.users[0].id.clone();
    let sign = |typ: SignatureType, at: u32, can_sign: bool| {
        let mut cfg =
            SignatureConfig::from_key(&mut rand::rng(), &secret.primary_key, typ).unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                at,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        if typ == SignatureType::CertPositive {
            let mut flags = KeyFlags::default();
            flags.set_sign(can_sign);
            flags.set_certify(true);
            cfg.hashed_subpackets.extend([
                Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
                Subpacket::regular(SubpacketData::IsPrimary(true)).unwrap(),
                Subpacket::regular(SubpacketData::KeyExpirationTime(make_duration(90_000)))
                    .unwrap(),
            ]);
        }
        cfg.sign_certification(
            &secret.primary_key,
            secret.primary_key.public_key(),
            &Password::from(PW),
            Tag::UserId,
            &uid,
        )
        .unwrap()
    };
    let baseline = sign(SignatureType::CertPositive, now - 120, true);
    let revocation = sign(SignatureType::CertRevocation, now - 60, false);
    let renewal = sign(SignatureType::CertPositive, now - 30, false);
    let future = sign(SignatureType::CertPositive, now + 3_600, true);

    for renewal_first in [false, true] {
        let mut key = secret.clone();
        let packets = [
            pgp::types::SignedUser::new(uid.clone(), vec![baseline.clone(), future.clone()]),
            pgp::types::SignedUser::new(uid.clone(), vec![revocation.clone()]),
            pgp::types::SignedUser::new(uid.clone(), vec![renewal.clone()]),
        ];
        key.details.users = if renewal_first {
            vec![packets[2].clone(), packets[0].clone(), packets[1].clone()]
        } else {
            packets.to_vec()
        };
        let bytes = key.to_bytes().unwrap();
        let info = parse_key_bytes(&bytes, false).unwrap();
        assert!(info
            .user_ids
            .iter()
            .all(|user| !user.revoked && user.is_primary && user.revocation_time.is_none()));
        assert!(info.expiration_time.is_some());
        assert!(encrypt_bytes(get_pub_key(&bytes).unwrap().as_bytes(), b"hello", false).is_ok());

        let autocrypt =
            wecanencrypt::export_public_for_autocrypt(&bytes, "alice@example.org").unwrap();
        let exported = parse_key_bytes(&autocrypt, false).unwrap();
        assert_eq!(exported.user_ids.len(), 1);
        assert!(!exported.user_ids[0].revoked);
        assert!(exported.user_ids[0].revocation_time.is_none());
        assert_eq!(exported.expiration_time, info.expiration_time);

        // Adding and renewing a UID must copy the live post-revocation
        // certification, not old or future signing flags on another packet.
        let added = add_uid(&bytes, "Alice New <new@example.org>", PW).unwrap();
        let added_key = parse_sec(&added);
        let new_cert = &added_key.details.users.last().unwrap().signatures[0];
        assert!(!new_cert.key_flags().sign());
        assert!(new_cert.key_flags().certify());

        let expires = jiff::Timestamp::from_second(i64::from(now) + 86_400).unwrap();
        let renewed = update_primary_expiry(&bytes, expires, PW).unwrap();
        let renewed_key = parse_sec(&renewed);
        for user in &renewed_key.details.users {
            for cert in user
                .signatures
                .iter()
                .filter(|sig| sig.typ() == Some(SignatureType::CertPositive))
            {
                assert!(!cert.key_flags().sign());
                assert!(cert.key_flags().certify());
            }
        }
    }
}

#[test]
fn primary_expiry_renewal_preserves_revoked_uid_across_split_packets() {
    let now = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now - 3_600)).unwrap();
    let expires = jiff::Timestamp::from_second(i64::from(now) + 86_400).unwrap();
    let generated = create_key(
        PW,
        &["Alice <alice@example.org>", "Alice Work <work@example.org>"],
        CipherSuite::Cv25519,
        Some(created),
        Some(expires),
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let revoked = revoke_uid(&generated.secret_key, "Alice <alice@example.org>", PW).unwrap();
    let mut secret = parse_sec(&revoked);
    let revoked_user = secret.details.users.remove(0);
    let uid = revoked_user.id;
    let (revocations, certifications): (Vec<_>, Vec<_>) = revoked_user
        .signatures
        .into_iter()
        .partition(|sig| sig.typ() == Some(SignatureType::CertRevocation));

    for revocation_first in [false, true] {
        let mut split = secret.clone();
        let cert_packet = pgp::types::SignedUser::new(uid.clone(), certifications.clone());
        let revocation_packet = pgp::types::SignedUser::new(uid.clone(), revocations.clone());
        split.details.users.extend(if revocation_first {
            [revocation_packet, cert_packet]
        } else {
            [cert_packet, revocation_packet]
        });
        let renewed = update_primary_expiry(&split.to_bytes().unwrap(), expires, PW).unwrap();
        let info = parse_key_bytes(&renewed, false).unwrap();
        assert!(info
            .user_ids
            .iter()
            .filter(|user| user.value == "Alice <alice@example.org>")
            .all(|user| user.revoked));
        assert!(info
            .user_ids
            .iter()
            .any(|user| user.value == "Alice Work <work@example.org>" && !user.revoked));
        assert!(info.expiration_time.is_some());
    }
}

// =========================================================================
// F-05: Bounded decompression (decompression bomb & nesting protection)
// =========================================================================

#[test]
fn decompression_bomb_rejected_across_decrypt_and_verify_paths() {
    let key = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let sec = parse_sec(&key.secret_key);
    let pub_key = sec.to_public_key();
    let pub_bytes = pub_key.to_bytes().unwrap();

    // 65 MiB of zeros compresses with ZIP to ~65 KiB (over the 64 MiB cap).
    let bomb_payload = vec![0u8; 65 * 1024 * 1024];

    // 1. Encrypted compressed bomb (decrypt_bytes & decrypt_and_verify).
    let enc_bomb = {
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", bomb_payload.clone())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.compression(CompressionAlgorithm::ZIP);
        builder
            .encrypt_to_key(&mut rng, &pub_key.public_subkeys[0])
            .unwrap();
        builder.to_vec(&mut rng).unwrap()
    };
    // Verify it actually compressed small (true decompression bomb shape).
    assert!(
        enc_bomb.len() < 256 * 1024,
        "bomb ciphertext should be small ({} bytes)",
        enc_bomb.len()
    );

    assert!(
        matches!(
            decrypt_bytes(&key.secret_key, &enc_bomb, PW),
            Err(Error::InvalidInput(_))
        ),
        "decrypt_bytes must reject compressed payloads exceeding the decompression limit"
    );
    assert!(
        matches!(
            decrypt_and_verify(&key.secret_key, &enc_bomb, PW, |_| None),
            Err(Error::InvalidInput(_))
        ),
        "decrypt_and_verify must reject compressed payloads exceeding the decompression limit"
    );

    // 2. Inline signed compressed bomb (verify_bytes & verify_and_extract_bytes).
    let signed_bomb = {
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", bomb_payload);
        builder.compression(CompressionAlgorithm::ZIP);
        builder.sign(
            &sec.secret_subkeys[1].key,
            Password::from(PW),
            HashAlgorithm::Sha256,
        );
        builder.to_vec(&mut rng).unwrap()
    };
    assert!(
        signed_bomb.len() < 256 * 1024,
        "signed bomb should be small ({} bytes)",
        signed_bomb.len()
    );
    assert!(
        matches!(
            verify_bytes(&pub_bytes, &signed_bomb),
            Err(Error::InvalidInput(_))
        ),
        "verify_bytes must reject compressed inline bomb"
    );
    assert!(
        matches!(
            verify_and_extract_bytes(&pub_bytes, &signed_bomb),
            Err(Error::InvalidInput(_))
        ),
        "verify_and_extract_bytes must reject compressed inline bomb"
    );

    // 3. Control: normal small compressed encrypted & inline-signed messages succeed.
    let small_payload = vec![b'A'; 16 * 1024];
    let enc_small = {
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", small_payload.clone())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.compression(CompressionAlgorithm::ZIP);
        builder
            .encrypt_to_key(&mut rng, &pub_key.public_subkeys[0])
            .unwrap();
        builder.to_vec(&mut rng).unwrap()
    };
    assert_eq!(
        decrypt_bytes(&key.secret_key, &enc_small, PW).unwrap(),
        small_payload
    );
    let signed_small = {
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", small_payload.clone());
        builder.compression(CompressionAlgorithm::ZIP);
        builder.sign(
            &sec.secret_subkeys[1].key,
            Password::from(PW),
            HashAlgorithm::Sha256,
        );
        builder.to_vec(&mut rng).unwrap()
    };
    assert!(verify_bytes(&pub_bytes, &signed_small).unwrap());
    assert_eq!(
        verify_and_extract_bytes(&pub_bytes, &signed_small).unwrap(),
        small_payload
    );
}

#[test]
fn compressed_seipd_v2_finalizes_authentication_and_trailing_data() {
    let key = create_key_v6_simple(
        PW,
        &["Compressed <compressed@example.org>"],
        CipherSuite::Cv25519Modern,
    )
    .unwrap();
    let secret = parse_sec(&key.secret_key);
    let public = secret.to_public_key();
    let payload = b"authenticated compressed payload";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        pgp::crypto::aead::AeadAlgorithm::Ocb,
        pgp::crypto::aead::ChunkSize::default(),
    );
    builder.compression(CompressionAlgorithm::ZIP);
    builder
        .encrypt_to_key(&mut rng, &public.public_subkeys[0])
        .unwrap();
    let ciphertext = builder.to_vec(&mut rng).unwrap();
    assert_eq!(
        decrypt_bytes(&key.secret_key, &ciphertext, PW).unwrap(),
        payload
    );
    assert_eq!(
        decrypt_and_verify(&key.secret_key, &ciphertext, PW, |_| None)
            .unwrap()
            .plaintext,
        payload
    );
    let mut padded = ciphertext.clone();
    padded.extend_from_slice(&[0xD5, 0]); // Empty OpenPGP Padding packet.
    assert_eq!(
        decrypt_bytes(&key.secret_key, &padded, PW).unwrap(),
        payload
    );

    let mut corrupt_tag = ciphertext.clone();
    *corrupt_tag.last_mut().unwrap() ^= 0x80;
    let truncated_tag = ciphertext[..ciphertext.len() - 1].to_vec();
    let missing_tag = ciphertext[..ciphertext.len() - 16].to_vec();
    let mut trailing_packet = ciphertext.clone();
    // A valid Literal Data packet after the encrypted message is not padding.
    trailing_packet.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);
    for (name, altered) in [
        ("corrupt final tag", corrupt_tag),
        ("truncated final tag", truncated_tag),
        ("missing final tag", missing_tag),
        ("unexpected trailing packet", trailing_packet),
    ] {
        assert!(
            decrypt_bytes(&key.secret_key, &altered, PW).is_err(),
            "{name} must fail decryption"
        );
        assert!(
            decrypt_and_verify(&key.secret_key, &altered, PW, |_| None).is_err(),
            "{name} must fail verified decryption"
        );
    }

    let mut signed = MessageBuilder::from_bytes("", payload.to_vec());
    signed.compression(CompressionAlgorithm::ZIP);
    signed.sign(
        &secret.secret_subkeys[1].key,
        Password::from(PW),
        HashAlgorithm::Sha256,
    );
    let mut signed = signed.to_vec(&mut rng).unwrap();
    signed.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);
    assert!(verify_and_extract_bytes(&public.to_bytes().unwrap(), &signed).is_err());
}

// =========================================================================
// F-18: Co-signed inline message verification (all signature indices)
// =========================================================================

#[test]
fn compressed_metadata_flood_is_rejected_before_signature_parsing() {
    let key = create_key_simple(PW, &["Metadata <metadata@example.org>"]).unwrap();
    let mut decoded = Vec::new();
    // A one-pass signature packet has a fixed 13-byte V3 body. Its crypto
    // fields need not be valid because the metadata limit precedes parsing.
    for _ in 0..513 {
        decoded.extend_from_slice(&[0xC4, 13, 3, 0, 8, 22]);
        decoded.extend_from_slice(&[0; 8]);
        decoded.push(1);
    }
    decoded.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);
    let mut compressed_body = vec![0]; // OpenPGP uncompressed algorithm.
    compressed_body.extend_from_slice(&decoded);
    let len = compressed_body.len();
    let mut message = vec![0xC8]; // New-format Compressed Data packet.
    message.push(192 + ((len - 192) >> 8) as u8);
    message.push(((len - 192) & 0xff) as u8);
    message.extend_from_slice(&compressed_body);

    assert!(matches!(
        verify_bytes(key.public_key.as_bytes(), &message),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        verify_and_extract_bytes(key.public_key.as_bytes(), &message),
        Err(Error::InvalidInput(_))
    ));
    // The outer scanner must also cap an uncompressed signature flood.
    assert!(matches!(
        verify_bytes(key.public_key.as_bytes(), &decoded),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn inline_signature_finishes_with_trailing_padding() {
    let key = create_key_simple(PW, &["Padding <padding@example.org>"]).unwrap();
    let secret = parse_sec(&key.secret_key);
    let payload = b"signed payload";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    builder.sign(
        &secret.secret_subkeys[1].key,
        Password::from(PW),
        HashAlgorithm::Sha256,
    );
    let mut signed = builder.to_vec(&mut rng).unwrap();
    signed.extend_from_slice(&[0xD5, 3, 0, 0, 0]);

    assert!(verify_bytes(key.public_key.as_bytes(), &signed).unwrap());
    assert_eq!(
        verify_and_extract_bytes(key.public_key.as_bytes(), &signed).unwrap(),
        payload
    );

    signed.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);
    assert!(verify_bytes(key.public_key.as_bytes(), &signed).is_err());
    assert!(verify_and_extract_bytes(key.public_key.as_bytes(), &signed).is_err());
}

fn assert_encrypted_signature_flood_is_bounded(v6: bool) {
    let key = if v6 {
        create_key_v6_simple(
            PW,
            &["Encrypted flood <encrypted@example.org>"],
            CipherSuite::Cv25519Modern,
        )
        .unwrap()
    } else {
        create_key_simple(PW, &["Encrypted flood <encrypted@example.org>"]).unwrap()
    };
    let public = parse_sec(&key.secret_key).to_public_key();
    let mut decoded = Vec::new();
    // The packet scanner only needs headers; rPGP must never parse these
    // deliberately invalid one-pass signature bodies or allocate hashers.
    for _ in 0..513 {
        decoded.extend_from_slice(&[0xC4, 13, 3, 0, 8, 22]);
        decoded.extend_from_slice(&[0; 8]);
        decoded.push(1);
    }
    decoded.extend_from_slice(&[0xCB, 7, b'b', 0, 0, 0, 0, 0, b'x']);

    let mut rng = rand::rng();
    let session_key = RawSessionKey::from(vec![0x42; 32]);
    let pkesk = if v6 {
        PublicKeyEncryptedSessionKey::from_session_key_v6(
            &mut rng,
            &session_key,
            &public.public_subkeys[0],
            false,
        )
        .unwrap()
    } else {
        PublicKeyEncryptedSessionKey::from_session_key_v3(
            &mut rng,
            &session_key,
            SymmetricKeyAlgorithm::AES256,
            &public.public_subkeys[0],
            false,
        )
        .unwrap()
    };
    let edata = if v6 {
        SymEncryptedProtectedData::encrypt_seipdv2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            pgp::crypto::aead::AeadAlgorithm::Ocb,
            pgp::crypto::aead::ChunkSize::default(),
            session_key.as_ref(),
            &decoded,
        )
        .unwrap()
    } else {
        SymEncryptedProtectedData::encrypt_seipdv1(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            session_key.as_ref(),
            &decoded,
        )
        .unwrap()
    };
    let mut ciphertext = Vec::new();
    pkesk.to_writer_with_header(&mut ciphertext).unwrap();
    edata.to_writer_with_header(&mut ciphertext).unwrap();

    assert!(matches!(
        decrypt_bytes(&key.secret_key, &ciphertext, PW),
        Err(Error::InvalidInput(message)) if message.contains("signature packet count")
    ));
    assert!(matches!(
        decrypt_and_verify(&key.secret_key, &ciphertext, PW, |_| None),
        Err(Error::InvalidInput(message)) if message.contains("signature packet count")
    ));

    let valid = encrypt_bytes(key.public_key.as_bytes(), b"valid message", false).unwrap();
    assert_eq!(
        decrypt_bytes(&key.secret_key, &valid, PW).unwrap(),
        b"valid message"
    );
    let mut invalid_tag = valid;
    *invalid_tag.last_mut().unwrap() ^= 0x80;
    assert!(decrypt_bytes(&key.secret_key, &invalid_tag, PW).is_err());
}

#[test]
fn encrypted_uncompressed_v4_signature_flood_is_rejected() {
    assert_encrypted_signature_flood_is_bounded(false);
}

#[test]
fn encrypted_uncompressed_v6_signature_flood_is_rejected() {
    assert_encrypted_signature_flood_is_bounded(true);
}

#[test]
fn invalid_inline_cosignature_flood_is_bounded() {
    let key = create_key_simple(PW, &["Flood <flood@example.org>"]).unwrap();
    let sec = parse_sec(&key.secret_key);
    let payload = b"co-signature verification budget payload";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    // Two subkey candidates plus the primary can otherwise perform 600
    // cryptographic checks for these 200 invalid signatures.
    for _ in 0..200 {
        builder.sign(
            &sec.secret_subkeys[1].key,
            Password::from(PW),
            HashAlgorithm::Sha256,
        );
    }
    let mut signed = builder.to_vec(&mut rng).unwrap();
    let offset = signed
        .windows(payload.len())
        .position(|window| window == payload)
        .unwrap();
    signed[offset] ^= 1;
    assert!(!verify_bytes(key.public_key.as_bytes(), &signed).unwrap());
    assert!(verify_and_extract_bytes(key.public_key.as_bytes(), &signed).is_err());
}

#[test]
fn cosignatures_share_bounded_subkey_revocation_checks() {
    let key = create_key_simple(PW, &["Revocations <revocations@example.org>"]).unwrap();
    let foreign = create_key_simple(PW, &["Foreign <foreign@example.org>"]).unwrap();
    let sec = parse_sec(&key.secret_key);
    let foreign = parse_sec(&foreign.secret_key);
    let signing = &sec.secret_subkeys[1].key;
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &foreign.primary_key,
        SignatureType::SubkeyRevocation,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            foreign.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let bogus = cfg
        .sign_subkey_binding(
            &foreign.primary_key,
            foreign.primary_key.public_key(),
            &Password::from(PW),
            signing.public_key(),
        )
        .unwrap();
    let payload = b"revocation cache regression";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    for _ in 0..3 {
        builder.sign(signing, Password::from(PW), HashAlgorithm::Sha256);
    }
    let mut signed = builder.to_vec(&mut rng).unwrap();
    let offset = signed
        .windows(payload.len())
        .position(|window| window == payload)
        .unwrap();
    signed[offset] ^= 1;

    let mut under_limit = sec.clone();
    under_limit.secret_subkeys[1]
        .signatures
        .extend(std::iter::repeat_n(bogus.clone(), 1_000));
    assert!(!verify_bytes(&sec_to_pub_bytes(&under_limit), &signed).unwrap());

    let valid = sign_bytes_detached(&key.secret_key, payload, PW).unwrap();
    let mut over_limit = sec.clone();
    over_limit.secret_subkeys[1]
        .signatures
        .extend(std::iter::repeat_n(bogus, 1_025));
    assert!(matches!(
        verify_bytes_detached(&sec_to_pub_bytes(&over_limit), payload, valid.as_bytes()),
        Err(Error::InvalidInput(_))
    ));

    // Primary revocations are checked by verification_scope before trying
    // either primary or subkeys, and need the same shared limit and cache.
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &foreign.primary_key,
        SignatureType::KeyRevocation,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            foreign.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let bogus_primary = cfg
        .sign_key(
            &foreign.primary_key,
            &Password::from(PW),
            sec.primary_key.public_key(),
        )
        .unwrap();
    let mut under_limit = sec.clone();
    under_limit
        .details
        .revocation_signatures
        .extend(std::iter::repeat_n(bogus_primary.clone(), 1_000));
    assert!(!verify_bytes(&sec_to_pub_bytes(&under_limit), &signed).unwrap());

    let mut over_limit = sec;
    over_limit
        .details
        .revocation_signatures
        .extend(std::iter::repeat_n(bogus_primary, 1_025));
    assert!(matches!(
        verify_bytes_detached(&sec_to_pub_bytes(&over_limit), payload, valid.as_bytes()),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn cosignatures_share_bounded_primary_policy_checks() {
    let key = create_key_v6_simple(
        PW,
        &["Policy <policy@example.org>"],
        CipherSuite::Cv25519Modern,
    )
    .unwrap();
    let foreign = create_key_v6_simple(
        PW,
        &["Foreign <foreign@example.org>"],
        CipherSuite::Cv25519Modern,
    )
    .unwrap();
    let sec = parse_sec(&key.secret_key);
    let foreign = parse_sec(&foreign.secret_key);
    let mut cfg =
        SignatureConfig::from_key(&mut rand::rng(), &foreign.primary_key, SignatureType::Key)
            .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            foreign.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let bogus = cfg
        .sign_key(
            &foreign.primary_key,
            &Password::from(PW),
            sec.primary_key.public_key(),
        )
        .unwrap();
    let payload = b"primary policy cache regression";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    for _ in 0..3 {
        builder.sign(
            &sec.secret_subkeys[1].key,
            Password::from(PW),
            HashAlgorithm::Sha256,
        );
    }
    let mut signed = builder.to_vec(&mut rng).unwrap();
    let offset = signed
        .windows(payload.len())
        .position(|window| window == payload)
        .unwrap();
    signed[offset] ^= 1;

    let mut under_limit = sec.clone();
    under_limit
        .details
        .direct_signatures
        .extend(std::iter::repeat_n(bogus.clone(), 1_000));
    assert!(!verify_bytes(&sec_to_pub_bytes(&under_limit), &signed).unwrap());

    let valid = sign_bytes_detached(&key.secret_key, payload, PW).unwrap();
    let mut over_limit = sec;
    over_limit
        .details
        .direct_signatures
        .extend(std::iter::repeat_n(bogus, 1_025));
    assert!(matches!(
        verify_bytes_detached(&sec_to_pub_bytes(&over_limit), payload, valid.as_bytes()),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn inline_cosigned_message_verifies_for_both_signers() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let bob = create_key_simple(PW, &["Bob <bob@example.org>"]).unwrap();
    let carol = create_key_simple(PW, &["Carol <carol@example.org>"]).unwrap();

    let alice_sec = parse_sec(&alice.secret_key);
    let bob_sec = parse_sec(&bob.secret_key);
    let alice_pub = alice_sec.to_public_key().to_bytes().unwrap();
    let bob_pub = bob_sec.to_public_key().to_bytes().unwrap();
    let carol_pub = get_pub_key(&carol.secret_key).unwrap();

    let payload = b"co-signed release manifest";
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    // Index 0: Alice; Index 1: Bob.
    builder.sign(
        &alice_sec.secret_subkeys[1].key,
        Password::from(PW),
        HashAlgorithm::Sha256,
    );
    builder.sign(
        &bob_sec.secret_subkeys[1].key,
        Password::from(PW),
        HashAlgorithm::Sha256,
    );
    let cosigned = builder.to_vec(&mut rng).unwrap();

    // Both Alice (sig 0) and Bob (sig 1) must verify and extract.
    assert!(verify_bytes(&alice_pub, &cosigned).unwrap());
    assert_eq!(
        verify_and_extract_bytes(&alice_pub, &cosigned).unwrap(),
        payload
    );
    assert!(
        verify_bytes(&bob_pub, &cosigned).unwrap(),
        "second signer in co-signed inline message must verify"
    );
    assert_eq!(
        verify_and_extract_bytes(&bob_pub, &cosigned).unwrap(),
        payload
    );

    // Non-signer Carol must still be rejected.
    assert!(!verify_bytes(carol_pub.as_bytes(), &cosigned).unwrap());
    assert!(verify_and_extract_bytes(carol_pub.as_bytes(), &cosigned).is_err());
}

// =========================================================================
// F-19: Explicit SEIPD v2 APIs must reject V4 recipients
// =========================================================================

#[test]
fn seipd_v2_explicit_apis_reject_v4_recipients_and_accept_v6() {
    let v4 = create_key_simple(PW, &["V4 <v4@example.org>"]).unwrap();
    let v6 =
        create_key_v6_simple(PW, &["V6 <v6@example.org>"], CipherSuite::Cv25519Modern).unwrap();

    let v4_pub = v4.public_key.as_bytes();
    let v6_pub = v6.public_key.as_bytes();

    assert!(matches!(
        encrypt_bytes_v2(v4_pub, b"hello", false),
        Err(Error::KeyVersionMismatch {
            existing: KeyVersion::V6,
            incoming: KeyVersion::V4
        })
    ));
    assert!(matches!(
        encrypt_bytes_to_multiple_v2(&[v4_pub], b"hello", false),
        Err(Error::KeyVersionMismatch {
            existing: KeyVersion::V6,
            incoming: KeyVersion::V4
        })
    ));
    assert!(matches!(
        encrypt_bytes_to_multiple_seipd_v2(
            &[v4_pub],
            b"hello",
            false,
            SymmetricKeyAlgorithm::AES256
        ),
        Err(Error::KeyVersionMismatch {
            existing: KeyVersion::V6,
            incoming: KeyVersion::V4
        })
    ));

    // V6 recipients continue to succeed across all three SEIPD v2 entry points.
    for ct in [
        encrypt_bytes_v2(v6_pub, b"hello v6", false).unwrap(),
        encrypt_bytes_to_multiple_v2(&[v6_pub], b"hello v6", false).unwrap(),
        encrypt_bytes_to_multiple_seipd_v2(
            &[v6_pub],
            b"hello v6",
            false,
            SymmetricKeyAlgorithm::AES256,
        )
        .unwrap(),
    ] {
        assert_eq!(decrypt_bytes(&v6.secret_key, &ct, PW).unwrap(), b"hello v6");
    }
}

// =========================================================================
// F-21 (+ F-07 leftover): certify_key & safe subkey fingerprint selectors
// =========================================================================

#[test]
fn certify_key_requires_certify_flag_and_rejects_revoked_target() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 3_600)).unwrap();

    for is_v6 in [false, true] {
        let certifier = if is_v6 {
            create_key_v6(
                PW,
                &["Certifier <c@example.org>"],
                CipherSuite::Cv25519Modern,
                Some(created),
                None,
                None,
                SubkeyFlags::encryption_only(),
                true,
                true,
            )
            .unwrap()
        } else {
            create_key(
                PW,
                &["Certifier <c@example.org>"],
                CipherSuite::Cv25519,
                Some(created),
                None,
                None,
                SubkeyFlags::encryption_only(),
                true,
                true,
            )
            .unwrap()
        };
        let target = create_key_simple(PW, &["Target <t@example.org>"]).unwrap();
        let target_pub = get_pub_key(&target.secret_key).unwrap();
        let revoked_target = revoke_key(&target.secret_key, PW).unwrap();
        let revoked_target_pub = get_pub_key(&revoked_target).unwrap();

        // Revoked target must be rejected.
        assert!(
            matches!(
                certify_key(
                    &certifier.secret_key,
                    revoked_target_pub.as_bytes(),
                    CertificationType::Casual,
                    None,
                    PW
                ),
                Err(Error::KeyRevoked)
            ),
            "v6={is_v6}: certify_key must reject a revoked target certificate"
        );

        // Strip the Certify flag from the certifier's primary (leaving Sign=true).
        let mut sec = parse_sec(&certifier.secret_key);
        let mut sign_only = KeyFlags::default();
        sign_only.set_sign(true);
        let password = Password::from(PW);
        let mut rng = rand::rng();
        let ts = Timestamp::from_secs(now_secs - 10);

        if is_v6 {
            let mut cfg =
                SignatureConfig::from_key(&mut rng, &sec.primary_key, SignatureType::Key).unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(ts)).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    sec.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(sign_only)).unwrap(),
            ];
            let sig = cfg
                .sign_key(&sec.primary_key, &password, sec.primary_key.public_key())
                .unwrap();
            sec.details.direct_signatures = vec![sig];
        } else {
            let mut cfg =
                SignatureConfig::from_key(&mut rng, &sec.primary_key, SignatureType::CertPositive)
                    .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(ts)).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    sec.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(sign_only)).unwrap(),
            ];
            let sig = cfg
                .sign_certification(
                    &sec.primary_key,
                    sec.primary_key.public_key(),
                    &password,
                    Tag::UserId,
                    &sec.details.users[0].id,
                )
                .unwrap();
            sec.details.users[0].signatures = vec![sig];
        }
        let no_certify_bytes = sec.to_bytes().unwrap();

        assert!(
            matches!(
                certify_key(
                    &no_certify_bytes,
                    target_pub.as_bytes(),
                    CertificationType::Casual,
                    None,
                    PW
                ),
                Err(Error::Crypto(_))
            ),
            "v6={is_v6}: certify_key must reject a primary lacking the Certify flag"
        );
    }
}

#[test]
fn update_subkeys_expiry_validates_selectors_and_rejects_revoked_subkeys() {
    let key = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let info = parse_key_bytes(&key.secret_key, false).unwrap();
    assert!(info.subkeys.len() >= 2);
    let future_exp =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400).unwrap();

    // Empty, short prefix, and non-hex selectors must fail with InvalidInput.
    for bad in ["", "   ", "ABCD", "0x12345678", "ZZZZZZZZZZZZZZZZ"] {
        assert!(
            matches!(
                update_subkeys_expiry(&key.secret_key, &[bad], future_exp, PW),
                Err(Error::InvalidInput(_))
            ),
            "selector '{bad}' must be rejected with InvalidInput"
        );
    }

    // Valid 16-hex long key ID (with 0x prefix and spaces) updates ONLY that subkey.
    let target_sub = &info.subkeys[0];
    let other_sub = &info.subkeys[1];
    let formatted_kid = format!(
        "0x{} {}",
        target_sub.key_id[..8].to_lowercase(),
        target_sub.key_id[8..].to_lowercase()
    );
    let updated =
        update_subkeys_expiry(&key.secret_key, &[formatted_kid.as_str()], future_exp, PW).unwrap();
    let updated_info = parse_key_bytes(&updated, false).unwrap();
    let updated_target = updated_info
        .subkeys
        .iter()
        .find(|s| s.fingerprint == target_sub.fingerprint)
        .unwrap();
    let updated_other = updated_info
        .subkeys
        .iter()
        .find(|s| s.fingerprint == other_sub.fingerprint)
        .unwrap();
    assert_eq!(updated_target.expiration_time, Some(future_exp));
    assert_eq!(updated_other.expiration_time, other_sub.expiration_time);

    // Renewing a revoked subkey must fail with Error::KeyRevoked.
    let mut sec = parse_sec(&key.secret_key);
    let rev = make_subkey_revocation(&sec, 0);
    sec.secret_subkeys[0].signatures.push(rev);
    let revoked_sub_bytes = sec.to_bytes().unwrap();
    assert!(matches!(
        update_subkeys_expiry(
            &revoked_sub_bytes,
            &[target_sub.fingerprint.as_str()],
            future_exp,
            PW
        ),
        Err(Error::KeyRevoked)
    ));

    // Smartcard sibling must also validate selectors before any card I/O.
    #[cfg(feature = "card")]
    {
        let pub_key = get_pub_key(&key.secret_key).unwrap();
        let revoked_pub = get_pub_key(&revoked_sub_bytes).unwrap();
        assert!(matches!(
            wecanencrypt::card::update_subkeys_expiry_on_card(
                revoked_pub.as_bytes(),
                &[target_sub.fingerprint.as_str()],
                86_400,
                b"123456",
                None,
            ),
            Err(Error::KeyRevoked)
        ));
        for bad in ["", "ABCD", "ZZZZZZZZZZZZZZZZ"] {
            assert!(
                matches!(
                    wecanencrypt::card::update_subkeys_expiry_on_card(
                        pub_key.as_bytes(),
                        &[bad],
                        86_400,
                        b"123456",
                        None,
                    ),
                    Err(Error::InvalidInput(_))
                ),
                "card renewal must reject invalid selector '{bad}' before card I/O"
            );
        }
    }
}
