//! Security regression tests for hardened OpenPGP key merging (ADR 0009).
//!
//! Covers KM-1 through KM-7:
//! - KM-1: public + secret binding verification and stub-only upgrade refusal
//! - KM-2: cryptographic verification of incoming public subkeys, UIDs,
//!   direct-key signatures, and revocations across all merge branches
//! - KM-3: unhashed subpacket allowlisting, append-only merging, and
//!   back-signature shadowing defense in both merge orders
//! - KM-4: per-signature subkey filtering (single forged signature does not
//!   drop a valid secret subkey; revocation-only subkey is not admitted;
//!   RFC 9980 §7.2 PQC binding hash enforcement)
//! - KM-5: resource caps with uncapped verified revocation preservation
//! - KM-6: component canonicalization and GNU dummy secret stub upgrades

use std::io::Cursor;

use pgp::bytes::Bytes;
use pgp::composed::{
    Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey,
};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    KeyFlags, SecretKey, SecretSubkey, Signature, SignatureConfig, SignatureType, Subpacket,
    SubpacketData, UserId,
};
use pgp::ser::Serialize;
use pgp::types::{
    EncryptedSecretParams, KeyDetails, KeyVersion, PacketHeaderVersion, Password, S2kParams,
    SecretParams, SignedUser, StringToKey, Tag, Timestamp,
};
use wecanencrypt::{
    certify_key, create_key_simple, get_pub_key, merge_keys, parse_key_bytes, revoke_key,
    revoke_uid, update_primary_expiry, update_subkeys_expiry, CertificationType,
};

const PW: &str = "merge-security-test-pw";

fn parse_pub(data: &[u8]) -> SignedPublicKey {
    SignedPublicKey::from_armor_single(Cursor::new(data))
        .map(|(k, _)| k)
        .or_else(|_| SignedPublicKey::from_bytes(Cursor::new(data)))
        .expect("parse public key")
}

fn parse_sec(data: &[u8]) -> SignedSecretKey {
    SignedSecretKey::from_armor_single(Cursor::new(data))
        .map(|(k, _)| k)
        .or_else(|_| SignedSecretKey::from_bytes(Cursor::new(data)))
        .expect("parse secret key")
}

fn fp_hex(fp: &pgp::types::Fingerprint) -> String {
    hex::encode_upper(fp.as_bytes())
}

fn gnu_dummy_s2k_params() -> SecretParams {
    // Wire-accurate GnuPG GNU-dummy S2K (usage 254, cipher 0/Plaintext,
    // S2K type 101, hash byte 0x00, "GNU", mode 0x01 = gnu-dummy).
    SecretParams::Encrypted(EncryptedSecretParams::new(
        Bytes::new(),
        S2kParams::Cfb {
            sym_alg: SymmetricKeyAlgorithm::Plaintext,
            s2k: StringToKey::Private {
                typ: 101,
                unknown: Bytes::from_static(b"\x00GNU\x01"),
            },
            iv: Bytes::new(),
        },
    ))
}

fn empty_encrypted_secret_params() -> SecretParams {
    SecretParams::Encrypted(EncryptedSecretParams::new(
        Bytes::new(),
        S2kParams::Cfb {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            s2k: StringToKey::new_default(&mut rand::rng()),
            iv: Bytes::from_static(&[0u8; 16]),
        },
    ))
}

fn make_stub_primary(primary: &SecretKey) -> SecretKey {
    SecretKey::new(primary.public_key().clone(), gnu_dummy_s2k_params()).unwrap()
}

fn make_stub_subkey(subkey: &SecretSubkey) -> SecretSubkey {
    SecretSubkey::new(subkey.public_key().clone(), gnu_dummy_s2k_params()).unwrap()
}

fn sign_subkey_revocation(
    primary: &SecretKey,
    subkey_pub: &pgp::packet::PublicSubkey,
    pw: &str,
) -> Signature {
    let mut cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
            .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    cfg.sign_subkey_binding(
        primary,
        primary.public_key(),
        &Password::from(pw),
        subkey_pub,
    )
    .unwrap()
}

fn sign_uid_cert(
    signer: &SecretKey,
    target_primary: &pgp::packet::PublicKey,
    uid: &UserId,
    pw: &str,
) -> Signature {
    let mut cfg =
        SignatureConfig::from_key(&mut rand::rng(), signer, SignatureType::CertPositive).unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint())).unwrap(),
    ];
    if signer.version() <= KeyVersion::V4 {
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::IssuerKeyId(signer.legacy_key_id())).unwrap()];
    }
    cfg.sign_certification_third_party(
        signer,
        &Password::from(pw),
        target_primary,
        Tag::UserId,
        uid,
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// KM-1: Public + Secret upgrade verification and stub-only refusal
// ---------------------------------------------------------------------------

#[test]
fn km1_public_plus_secret_drops_unverified_secret_and_public_subkeys() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();

    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);
    let evil_sec_subkey = mallory_sec.secret_subkeys[0].clone();
    let evil_pub_subkey = mallory_sec.secret_subkeys[1].signed_public_key();
    let evil_sec_fp = evil_sec_subkey.key.fingerprint();
    let evil_pub_fp = evil_pub_subkey.key.fingerprint();

    // Crafted TSK claiming Alice's primary plus Mallory's secret and public subkeys.
    let mut crafted_sec_subkeys = alice_sec.secret_subkeys.clone();
    crafted_sec_subkeys.push(evil_sec_subkey);
    let crafted = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        vec![evil_pub_subkey],
        crafted_sec_subkeys,
    );
    let crafted_bytes = crafted.to_bytes().unwrap();

    // (false, true) branch: Alice's public key merged with crafted TSK.
    let merged = merge_keys(alice.public_key.as_bytes(), &crafted_bytes).unwrap();
    let merged_sec = parse_sec(&merged);

    assert!(
        !merged_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == evil_sec_fp),
        "KM-1: unverified secret subkey must be dropped in (false, true) merge"
    );
    assert!(
        !merged_sec
            .public_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == evil_pub_fp),
        "KM-1/KM-2: unverified Tag-14 public subkey in TSK must be dropped"
    );
    assert_eq!(
        merged_sec.secret_subkeys.len(),
        alice_sec.secret_subkeys.len(),
        "legitimate secret subkeys must survive (false, true) upgrade"
    );
}

#[test]
fn km1_public_plus_stub_only_tsk_refuses_secret_upgrade() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);

    // Case 1: GNU dummy stub primary + GNU dummy stub subkeys (zero real secret material).
    let stub_only = SignedSecretKey::new(
        make_stub_primary(&alice_sec.primary_key),
        alice_sec.details.clone(),
        Vec::new(),
        alice_sec
            .secret_subkeys
            .iter()
            .map(|sk| SignedSecretSubKey::new(make_stub_subkey(&sk.key), sk.signatures.clone()))
            .collect(),
    );
    let stub_bytes = stub_only.to_bytes().unwrap();

    let merged_stub = merge_keys(alice.public_key.as_bytes(), &stub_bytes).unwrap();
    let info_stub = parse_key_bytes(&merged_stub, true).unwrap();
    assert!(
        !info_stub.is_secret,
        "KM-1: stub-only TSK with zero usable secret material must not flip public key to secret"
    );

    // Case 2: Empty encrypted payload on primary and no secret subkeys.
    let empty_enc_primary = SecretKey::new(
        alice_sec.primary_key.public_key().clone(),
        empty_encrypted_secret_params(),
    )
    .unwrap();
    let empty_shell = SignedSecretKey::new(
        empty_enc_primary,
        alice_sec.details.clone(),
        alice_sec.to_public_key().public_subkeys,
        Vec::new(),
    );
    let empty_bytes = empty_shell.to_bytes().unwrap();

    let merged_empty = merge_keys(alice.public_key.as_bytes(), &empty_bytes).unwrap();
    let info_empty = parse_key_bytes(&merged_empty, true).unwrap();
    assert!(
        !info_empty.is_secret,
        "KM-1: empty-encrypted TSK shell must not flip public key to secret"
    );

    // Case 3: Legitimate offline-primary backup (GNU dummy primary + REAL verified secret subkeys)
    // MUST still upgrade to secret.
    let offline_primary = SignedSecretKey::new(
        make_stub_primary(&alice_sec.primary_key),
        alice_sec.details.clone(),
        Vec::new(),
        alice_sec.secret_subkeys.clone(),
    );
    let offline_bytes = offline_primary.to_bytes().unwrap();
    let merged_offline = merge_keys(alice.public_key.as_bytes(), &offline_bytes).unwrap();
    let info_offline = parse_key_bytes(&merged_offline, true).unwrap();
    assert!(
        info_offline.is_secret,
        "legitimate offline-primary TSK with real secret subkeys must upgrade to secret"
    );
}

// ---------------------------------------------------------------------------
// KM-2: Cryptographic verification across public & secret merges
// ---------------------------------------------------------------------------

#[test]
fn v4_unhashed_issuer_cannot_hide_key_or_component_signatures() {
    use pgp::packet::UserAttribute;
    use pgp::types::SignedUserAttribute;

    let alice = create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = parse_sec(&alice.secret_key);
    let primary = &secret.primary_key;
    let key = primary.public_key();
    let uid = &secret.details.users[0].id;
    let attr = UserAttribute::new_image(Bytes::from_static(b"photo")).unwrap();
    let config = |typ| {
        let mut cfg = SignatureConfig::from_key(&mut rand::rng(), primary, typ).unwrap();
        cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            ];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap()];
        cfg
    };
    let copies = |sig: Signature| {
        let mut changed = sig.clone();
        changed.unhashed_subpacket_remove(0).unwrap();
        changed
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(
                    secret.secret_subkeys[0].key.legacy_key_id(),
                ))
                .unwrap(),
            )
            .unwrap();
        vec![changed, sig]
    };
    let mut update = secret.to_public_key();
    update.details.direct_signatures = copies(
        config(SignatureType::Key)
            .sign_key(primary, &Password::empty(), key)
            .unwrap(),
    );
    update.details.revocation_signatures = copies(
        config(SignatureType::KeyRevocation)
            .sign_key(primary, &Password::empty(), key)
            .unwrap(),
    );
    assert!(update.details.revocation_signatures[0]
        .verify_key(key)
        .is_err());
    let mut uid_sigs = Vec::new();
    let mut attr_sigs = Vec::new();
    for typ in [SignatureType::CertPositive, SignatureType::CertRevocation] {
        uid_sigs.extend(copies(
            config(typ)
                .sign_certification(primary, key, &Password::empty(), Tag::UserId, uid)
                .unwrap(),
        ));
        attr_sigs.extend(copies(
            config(typ)
                .sign_certification(primary, key, &Password::empty(), Tag::UserAttribute, &attr)
                .unwrap(),
        ));
    }
    update.details.users[0].signatures = uid_sigs;
    update.details.user_attributes = vec![SignedUserAttribute::new(attr.clone(), attr_sigs)];

    let mut empty = secret.to_public_key();
    empty.details.users.clear();
    let mut damaged = update.clone();
    damaged.details.direct_signatures.truncate(1);
    damaged.details.revocation_signatures.truncate(1);
    damaged.details.users[0].signatures.remove(3);
    damaged.details.users[0].signatures.remove(1);
    damaged.details.user_attributes[0].signatures.remove(3);
    damaged.details.user_attributes[0].signatures.remove(1);
    for base in [empty, damaged] {
        let merged =
            parse_pub(&merge_keys(&base.to_bytes().unwrap(), &update.to_bytes().unwrap()).unwrap());
        assert_eq!(merged.details.revocation_signatures.len(), 1);
        assert_eq!(merged.details.direct_signatures.len(), 1);
        merged.details.revocation_signatures[0]
            .verify_key(key)
            .unwrap();
        merged.details.direct_signatures[0].verify_key(key).unwrap();
        assert_eq!(merged.details.users[0].signatures.len(), 2);
        for sig in &merged.details.users[0].signatures {
            sig.verify_certification(key, Tag::UserId, uid).unwrap();
        }
        assert_eq!(merged.details.user_attributes[0].signatures.len(), 2);
        for sig in &merged.details.user_attributes[0].signatures {
            sig.verify_certification(key, Tag::UserAttribute, &attr)
                .unwrap();
        }
    }
}

#[test]
fn km2_public_merge_drops_forged_subkey_uid_direct_and_revocations_but_keeps_third_party_cert() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();
    let carol = create_key_simple(PW, &["Carol <carol@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let mallory_sec = parse_sec(&mallory.secret_key);
    let mallory_pub = parse_pub(mallory.public_key.as_bytes());

    // Start with a legitimate third-party certification from Carol on Alice's UID.
    let carol_certified = certify_key(
        &carol.secret_key,
        alice.public_key.as_bytes(),
        CertificationType::Positive,
        None,
        PW,
    )
    .unwrap();
    let mut poisoned = parse_pub(&carol_certified);

    // 1. Inject forged UID signed by Mallory.
    let fake_uid = UserId::from_str(PacketHeaderVersion::New, "CEO <ceo@corp.example>").unwrap();
    let fake_uid_sig = sign_uid_cert(
        &mallory_sec.primary_key,
        &alice_pub.primary_key,
        &fake_uid,
        PW,
    );
    poisoned
        .details
        .users
        .push(SignedUser::new(fake_uid, vec![fake_uid_sig]));

    // 2. Inject forged KeyRevocation signed by Mallory.
    let mallory_revoked = revoke_key(&mallory.secret_key, PW).unwrap();
    let mallory_rev_sig = parse_sec(&mallory_revoked).details.revocation_signatures[0].clone();
    poisoned.details.revocation_signatures.push(mallory_rev_sig);

    // 3. Inject forged direct-key signature (0x1F) signed by Mallory.
    let mut direct_cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &mallory_sec.primary_key,
        SignatureType::Key,
    )
    .unwrap();
    direct_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            mallory_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let forged_direct = direct_cfg
        .sign_key(
            &mallory_sec.primary_key,
            &Password::from(PW),
            &alice_pub.primary_key,
        )
        .unwrap();
    poisoned.details.direct_signatures.push(forged_direct);

    // 4. Inject forged CertRevocation onto Alice's real UID.
    let mallory_uid_rev =
        revoke_uid(&mallory.secret_key, "Mallory <mallory@example.org>", PW).unwrap();
    let forged_cert_rev = parse_sec(&mallory_uid_rev).details.users[0]
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::CertRevocation))
        .unwrap()
        .clone();
    poisoned.details.users[0].signatures.push(forged_cert_rev);

    // 5. Inject forged public subkey (Mallory's subkey) and forged SubkeyRevocation on Alice's subkey.
    let evil_subkey = mallory_pub.public_subkeys[0].clone();
    let evil_subkey_fp = evil_subkey.key.fingerprint();
    poisoned.public_subkeys.push(evil_subkey);
    let forged_sk_rev = sign_subkey_revocation(
        &mallory_sec.primary_key,
        &alice_pub.public_subkeys[0].key,
        PW,
    );
    poisoned.public_subkeys[0].signatures.push(forged_sk_rev);

    let poisoned_bytes = poisoned.to_bytes().unwrap();

    // Test both pub+pub and sec+pub.
    for (label, merged_bytes) in [
        (
            "pub+pub",
            merge_keys(alice.public_key.as_bytes(), &poisoned_bytes).unwrap(),
        ),
        (
            "sec+pub",
            merge_keys(&alice.secret_key, &poisoned_bytes).unwrap(),
        ),
    ] {
        let merged_pub = if label == "pub+pub" {
            parse_pub(&merged_bytes)
        } else {
            parse_sec(&merged_bytes).to_public_key()
        };

        assert_eq!(
            merged_pub.details.users.len(),
            1,
            "{label}: forged UID must be dropped"
        );
        assert!(
            merged_pub.details.revocation_signatures.is_empty(),
            "{label}: forged KeyRevocation must be dropped"
        );
        assert_eq!(
            merged_pub.details.direct_signatures.len(),
            alice_pub.details.direct_signatures.len(),
            "{label}: forged direct-key signature must be dropped"
        );
        assert!(
            !merged_pub.details.users[0]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "{label}: forged CertRevocation must be dropped"
        );
        assert!(
            !merged_pub
                .public_subkeys
                .iter()
                .any(|sk| sk.key.fingerprint() == evil_subkey_fp),
            "{label}: forged public subkey must be dropped"
        );
        assert!(
            !merged_pub.public_subkeys.iter().any(|sk| {
                sk.signatures
                    .iter()
                    .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
            }),
            "{label}: forged SubkeyRevocation must be dropped"
        );

        // Carol's legitimate third-party certification MUST still be preserved!
        let info = parse_key_bytes(&merged_bytes, true).unwrap();
        assert_eq!(
            info.user_ids[0].certifications.len(),
            1,
            "{label}: legitimate third-party certification from Carol must be preserved"
        );
    }
}

#[test]
fn km2_signing_subkey_without_valid_backsig_is_rejected_on_merge() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();

    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);

    // Alice signs a SubkeyBinding with KeyFlags::sign over Mallory's signing subkey
    // WITHOUT an EmbeddedSignature back-signature from Mallory's subkey.
    let target_subkey = &mallory_sec.secret_subkeys[1].key;
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &alice_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let binding_without_backsig = cfg
        .sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
            target_subkey.public_key(),
        )
        .unwrap();

    let mut update_pub = alice_sec.to_public_key();
    update_pub.public_subkeys.push(SignedPublicSubKey::new(
        target_subkey.public_key().clone(),
        vec![binding_without_backsig],
    ));
    let update_bytes = update_pub.to_bytes().unwrap();

    let merged = merge_keys(alice.public_key.as_bytes(), &update_bytes).unwrap();
    let merged_pub = parse_pub(&merged);
    assert!(
        !merged_pub
            .public_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == target_subkey.fingerprint()),
        "KM-2: signing subkey bound without a valid back-signature must be dropped on merge"
    );
}

// ---------------------------------------------------------------------------
// KM-3: Unhashed subpacket poisoning & back-signature shadowing
// ---------------------------------------------------------------------------

#[test]
fn km3_unhashed_backsig_shadowing_defeated_in_both_merge_orders() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();

    let mut alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);

    // Locate Alice's signing subkey and produce a binding whose valid backsig
    // lives in `unhashed_subpackets` (allowed by RFC 4880 §5.2.3.26 and used by GnuPG).
    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &alice_sec.secret_subkeys[sign_idx];
    let sign_fp_hex = fp_hex(&sign_sk.key.fingerprint());

    let valid_backsig = sign_sk
        .key
        .sign_primary_key_binding(
            &mut rand::rng(),
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
        )
        .unwrap();
    let mallory_sign_sk = mallory_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("mallory has signing subkey");
    let bogus_backsig = mallory_sign_sk
        .key
        .sign_primary_key_binding(
            &mut rand::rng(),
            mallory_sec.primary_key.public_key(),
            &Password::from(PW),
        )
        .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &alice_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    cfg.unhashed_subpackets = vec![
        Subpacket::regular(SubpacketData::IssuerKeyId(
            alice_sec.primary_key.legacy_key_id(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
            valid_backsig.clone(),
        )))
        .unwrap(),
    ];
    let valid_binding = cfg
        .sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
            sign_sk.key.public_key(),
        )
        .unwrap();

    // Attacker copy: identical hashed content & signature value, but with a
    // bogus EmbeddedSignature inserted at index 0 of unhashed_subpackets.
    let mut poisoned_binding = valid_binding.clone();
    poisoned_binding
        .unhashed_subpacket_insert(
            0,
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(bogus_backsig))).unwrap(),
        )
        .unwrap();

    alice_sec.secret_subkeys[sign_idx].signatures = vec![valid_binding];
    let valid_sec_bytes = alice_sec.to_bytes().unwrap();

    let mut poisoned_sec = alice_sec.clone();
    poisoned_sec.secret_subkeys[sign_idx].signatures = vec![poisoned_binding];
    let poisoned_pub_bytes = poisoned_sec.to_public_key().to_bytes().unwrap();
    let poisoned_sec_bytes = poisoned_sec.to_bytes().unwrap();

    // Order 1: valid secret base + poisoned public update.
    let merged_1 = merge_keys(&valid_sec_bytes, &poisoned_pub_bytes).unwrap();
    // Order 2: poisoned secret base + valid public update.
    let merged_2 = merge_keys(
        &poisoned_sec_bytes,
        get_pub_key(&valid_sec_bytes).unwrap().as_bytes(),
    )
    .unwrap();

    let future = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24 * 365);
    for (label, merged) in [("valid+poisoned", merged_1), ("poisoned+valid", merged_2)] {
        let sec = parse_sec(&merged);
        let sk = &sec.secret_subkeys[sign_idx];
        assert!(
            sk.verify_bindings(sec.primary_key.public_key()).is_ok(),
            "KM-3 ({label}): verify_bindings must succeed without bogus backsig shadowing"
        );
        // Subkey renewal scans all EmbeddedSignature subpackets and re-verifies the back-signature.
        assert!(
            update_subkeys_expiry(&merged, &[&sign_fp_hex], future, PW).is_ok(),
            "KM-3 ({label}): subkey renewal must not be broken by bogus unhashed backsig"
        );
    }
}

#[test]
fn km3_unhashed_merge_blocks_spoofed_issuers_and_security_subpackets_and_appends_safely() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let mallory_pub = parse_pub(mallory.public_key.as_bytes());

    let mut update_pub = alice_pub.clone();
    let sig = &mut update_pub.details.users[0].signatures[0];

    // Duplicate the existing IssuerKeyId twice so a valid trailing PolicyURI
    // sits at index > target.len() (previously silently dropped by positional insert!).
    let existing_kid = Subpacket::regular(SubpacketData::IssuerKeyId(
        alice_pub.primary_key.legacy_key_id(),
    ))
    .unwrap();
    sig.unhashed_subpacket_push(existing_kid.clone()).unwrap();
    sig.unhashed_subpacket_push(existing_kid).unwrap();

    // Inject spoofed issuer fingerprint (Mallory's), spoofed KeyFlags, and IsPrimary
    // into unhashed_subpackets, followed by a legitimate PolicyURI.
    sig.unhashed_subpacket_push(
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            mallory_pub.primary_key.fingerprint(),
        ))
        .unwrap(),
    )
    .unwrap();
    let mut all_flags = KeyFlags::default();
    all_flags.set_sign(true);
    sig.unhashed_subpacket_push(Subpacket::regular(SubpacketData::KeyFlags(all_flags)).unwrap())
        .unwrap();
    sig.unhashed_subpacket_push(Subpacket::regular(SubpacketData::IsPrimary(true)).unwrap())
        .unwrap();
    let policy = Subpacket::regular(SubpacketData::PolicyURI(
        "https://example.org/policy".into(),
    ))
    .unwrap();
    sig.unhashed_subpacket_push(policy.clone()).unwrap();

    let merged = merge_keys(alice.public_key.as_bytes(), &update_pub.to_bytes().unwrap()).unwrap();
    let merged_pub = parse_pub(&merged);
    let merged_sig = &merged_pub.details.users[0].signatures[0];
    let unhashed = &merged_sig.config().unwrap().unhashed_subpackets;

    assert!(
        unhashed.contains(&policy),
        "KM-3: legitimate PolicyURI at high source index must be appended, not silently dropped"
    );
    assert!(
        !unhashed
            .iter()
            .any(|sp| matches!(sp.data, SubpacketData::IssuerFingerprint(_))),
        "KM-3: spoofed unhashed IssuerFingerprint must be rejected"
    );
    assert!(
        !unhashed.iter().any(|sp| matches!(
            sp.data,
            SubpacketData::KeyFlags(_) | SubpacketData::IsPrimary(_)
        )),
        "KM-3: security-critical subpackets must not be injected into unhashed area"
    );
}

// ---------------------------------------------------------------------------
// KM-4: Per-signature subkey filtering (not all-or-nothing)
// ---------------------------------------------------------------------------

#[test]
fn km4_extra_forged_signature_does_not_drop_valid_incoming_secret_subkey() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();

    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);
    let target_sk = alice_sec.secret_subkeys[1].clone();
    let target_fp = target_sk.key.fingerprint();

    // Base key is missing `target_sk`.
    let base = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        alice_sec.public_subkeys.clone(),
        vec![alice_sec.secret_subkeys[0].clone()],
    );

    // Update carries `target_sk` with its genuine binding PLUS a forged revocation
    // signed by Mallory (which previously caused `verify_bindings` to fail and drop
    // the entire legitimate subkey!).
    let mut noisy_sk = target_sk;
    let forged_rev =
        sign_subkey_revocation(&mallory_sec.primary_key, noisy_sk.key.public_key(), PW);
    noisy_sk.signatures.push(forged_rev);

    let update = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        alice_sec.public_subkeys.clone(),
        vec![alice_sec.secret_subkeys[0].clone(), noisy_sk],
    );

    let merged = merge_keys(&base.to_bytes().unwrap(), &update.to_bytes().unwrap()).unwrap();
    let merged_sec = parse_sec(&merged);

    let absorbed = merged_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == target_fp)
        .expect("KM-4: valid secret subkey must survive despite an extra forged signature");
    assert!(
        !absorbed
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "KM-4: forged SubkeyRevocation must be stripped during absorption"
    );
}

#[test]
fn km4_revocation_only_new_subkey_without_binding_is_not_admitted() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let target_sk = alice_sec.secret_subkeys[1].clone();
    let target_fp = target_sk.key.fingerprint();

    let base = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        alice_sec.public_subkeys.clone(),
        vec![alice_sec.secret_subkeys[0].clone()],
    );

    // Subkey carries ONLY a verified SubkeyRevocation and zero SubkeyBindings.
    let rev_only = SignedSecretSubKey::new(
        target_sk.key.clone(),
        vec![sign_subkey_revocation(
            &alice_sec.primary_key,
            target_sk.key.public_key(),
            PW,
        )],
    );
    let update = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        alice_sec.public_subkeys.clone(),
        vec![alice_sec.secret_subkeys[0].clone(), rev_only],
    );

    let merged = merge_keys(&base.to_bytes().unwrap(), &update.to_bytes().unwrap()).unwrap();
    let merged_sec = parse_sec(&merged);
    assert!(
        !merged_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == target_fp),
        "KM-4: new secret subkey with only a revocation and no binding must not be admitted"
    );
}

// ---------------------------------------------------------------------------
// KM-5: Resource caps & uncapped verified revocations
// ---------------------------------------------------------------------------

#[test]
fn km5_unhashed_subpacket_flood_is_capped() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mut flooded = parse_pub(alice.public_key.as_bytes());
    let sig = &mut flooded.details.users[0].signatures[0];
    for i in 0..80 {
        sig.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!("https://example.org/{i}")))
                .unwrap(),
        )
        .unwrap();
    }

    let merged = merge_keys(alice.public_key.as_bytes(), &flooded.to_bytes().unwrap()).unwrap();
    let merged_pub = parse_pub(&merged);
    let count = merged_pub.details.users[0].signatures[0]
        .config()
        .unwrap()
        .unhashed_subpackets
        .len();
    assert!(
        count <= 32,
        "KM-5: unhashed subpackets must be capped at 32, got {count}"
    );
}

#[test]
fn km5_verified_uid_revocation_survives_third_party_cert_cap() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let carol = create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let carol_sec = parse_sec(&carol.secret_key);
    let uid = &alice_pub.details.users[0].id;
    let base_ts = Timestamp::now().as_secs();

    // Part 1 (kernel-developer / Web-of-Trust case): a heavily cross-signed key
    // carrying 1,200 distinct third-party certifications (both modern hashed
    // issuers and legacy V4 unhashed-only issuers) must retain all 1,200 certs.
    let mut heavily_signed = alice_pub.clone();
    for i in 0..1_200u32 {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &carol_sec.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        if i % 2 == 0 {
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(i + 1),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    carol_sec.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
        } else {
            // Legacy V4 third-party certification carrying issuer only in unhashed area.
            cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(base_ts.saturating_sub(i + 1)),
            ))
            .unwrap()];
            cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_sec.primary_key.legacy_key_id(),
            ))
            .unwrap()];
        }
        let cert = cfg
            .sign_certification_third_party(
                &carol_sec.primary_key,
                &Password::empty(),
                &alice_pub.primary_key,
                Tag::UserId,
                uid,
            )
            .unwrap();
        heavily_signed.details.users[0].signatures.push(cert);
    }
    let merged_wot = parse_pub(
        &merge_keys(
            alice.public_key.as_bytes(),
            &heavily_signed.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(
        merged_wot.details.users[0].signatures.len(),
        1 + 1_200,
        "heavily cross-signed keys with >1,000 third-party certs (hashed + legacy V4) must preserve all 1,200"
    );

    // Part 1b (expiry renewal on a heavily cross-signed legacy V4 key):
    // Build a key whose UID holds 1 self-certification + 1,200 legacy V4
    // third-party certifications carrying issuers ONLY in the unhashed area.
    // Merging a valid expiry renewal must NOT drop the renewal due to stored
    // certification recounting exhausting the 1,024-attempt budget — both when
    // the renewal arrives in a follow-up merge AND when all 1,200 legacy certs
    // and the renewal arrive in a single update.
    let mut legacy_only_wot = alice_pub.clone();
    for i in 0..1_200u32 {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &carol_sec.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(10_000 + i),
                )))
                .unwrap(),
            ];
        cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            carol_sec.primary_key.legacy_key_id(),
        ))
        .unwrap()];
        let cert = cfg
            .sign_certification_third_party(
                &carol_sec.primary_key,
                &Password::empty(),
                &alice_pub.primary_key,
                Tag::UserId,
                uid,
            )
            .unwrap();
        legacy_only_wot.details.users[0].signatures.push(cert);
    }

    let renewed_expiry = jiff::Timestamp::now()
        .checked_add(jiff::Span::new().hours(24 * 365))
        .unwrap();
    let renewed_sec_bytes = update_primary_expiry(&alice.secret_key, renewed_expiry, "").unwrap();
    let renewed_pub_armored = get_pub_key(&renewed_sec_bytes).unwrap();
    let renewed_pub = parse_pub(renewed_pub_armored.as_bytes());
    let renewal_sig = renewed_pub.details.users[0]
        .signatures
        .iter()
        .find(|s| s.key_expiration_time().is_some())
        .expect("renewed key carries an expiring UID self-certification")
        .clone();

    // Case 1: follow-up merge of the renewal into the stored 1,200-cert legacy key.
    let renewed_followup_bytes = merge_keys(
        &legacy_only_wot.to_bytes().unwrap(),
        renewed_pub_armored.as_bytes(),
    )
    .unwrap();
    let renewed_followup = parse_pub(&renewed_followup_bytes);
    assert_eq!(
        renewed_followup.details.users[0].signatures.len(),
        1 + 1_200 + 1,
        "follow-up expiry renewal must be admitted without dropping any of the 1,200 legacy V4 certs"
    );
    assert!(
        parse_key_bytes(&renewed_followup_bytes, true)
            .unwrap()
            .expiration_time
            .is_some(),
        "merged key must reflect the newly admitted expiry renewal"
    );

    // Case 2: single merge carrying 1,200 legacy V4 unhashed-only certs followed
    // by the valid expiry renewal at the end of the UID's signature list.
    let mut combined_update = legacy_only_wot;
    combined_update.details.users[0]
        .signatures
        .push(renewal_sig);
    let renewed_single_bytes = merge_keys(
        alice.public_key.as_bytes(),
        &combined_update.to_bytes().unwrap(),
    )
    .unwrap();
    let renewed_single = parse_pub(&renewed_single_bytes);
    assert_eq!(
        renewed_single.details.users[0].signatures.len(),
        1 + 1_200 + 1,
        "single-merge update with 1,200 legacy V4 certs + trailing renewal must preserve both"
    );
    assert!(
        parse_key_bytes(&renewed_single_bytes, true)
            .unwrap()
            .expiration_time
            .is_some(),
        "single-merge key must reflect the trailing expiry renewal"
    );

    // Part 2 (flood cap + uncapped revocation): build an update carrying 4,200
    // distinct third-party certifications from Carol (exceeding
    // MAX_THIRD_PARTY_CERTS_PER_COMPONENT = 4,096) PLUS Alice's genuine
    // CertRevocation at the end.
    let mut flooded = heavily_signed;
    for i in 1_200..4_200u32 {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &carol_sec.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(i + 1),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                carol_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        let cert = cfg
            .sign_certification_third_party(
                &carol_sec.primary_key,
                &Password::empty(),
                &alice_pub.primary_key,
                Tag::UserId,
                uid,
            )
            .unwrap();
        flooded.details.users[0].signatures.push(cert);
    }

    let revoked_alice = revoke_uid(&alice.secret_key, "Alice <alice@example.org>", "").unwrap();
    let rev_sig = parse_sec(&revoked_alice).details.users[0]
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::CertRevocation))
        .unwrap()
        .clone();
    flooded.details.users[0].signatures.push(rev_sig);

    let merged = merge_keys(alice.public_key.as_bytes(), &flooded.to_bytes().unwrap()).unwrap();
    let merged_pub = parse_pub(&merged);
    // Third-party certs are capped (4,096 + 1 self-cert + 1 revocation = 4,098).
    assert!(
        merged_pub.details.users[0].signatures.len() <= 4_099,
        "KM-5: third-party cert flood must be capped at 4,096, got {}",
        merged_pub.details.users[0].signatures.len()
    );
    assert!(
        merged_pub.details.users[0].signatures.len() >= 4_097,
        "KM-5: cap must still admit up to 4,096 third-party certifications, got {}",
        merged_pub.details.users[0].signatures.len()
    );
    // Genuine revocation MUST still survive despite the flood!
    let info = parse_key_bytes(&merged, true).unwrap();
    assert!(
        info.user_ids[0].revoked,
        "KM-5 / ADR 0008: verified UID revocation must bypass third-party certification cap"
    );
}

// ---------------------------------------------------------------------------
// KM-6: Canonicalization & GNU dummy secret stub upgrade
// ---------------------------------------------------------------------------

#[test]
fn km6_canonicalizes_duplicates_and_upgrades_gnu_dummy_stubs() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let sub0 = alice_sec.secret_subkeys[0].clone();

    // Base secret key has:
    // - GNU dummy stub primary
    // - GNU dummy stub on subkey 0
    // - Duplicate UID packet in `details.users`
    // - Subkey 0 ALSO duplicated in `public_subkeys`
    let mut dup_details = alice_sec.details.clone();
    dup_details.users.push(alice_sec.details.users[0].clone());

    let stubbed_base = SignedSecretKey::new(
        make_stub_primary(&alice_sec.primary_key),
        dup_details,
        vec![sub0.signed_public_key()],
        vec![SignedSecretSubKey::new(
            make_stub_subkey(&sub0.key),
            sub0.signatures.clone(),
        )],
    );

    // Merge real secret backup into stubbed base: primary & subkey 0 must be upgraded
    // to usable secret material, and duplicate UID / public_subkey entries collapsed.
    let merged = merge_keys(&stubbed_base.to_bytes().unwrap(), &alice.secret_key).unwrap();
    let merged_sec = parse_sec(&merged);

    assert_eq!(
        merged_sec.details.users.len(),
        1,
        "KM-6: duplicate UID packets must be collapsed"
    );
    assert!(
        merged_sec.public_subkeys.is_empty(),
        "KM-6: subkeys already in secret_subkeys must not remain duplicated in public_subkeys"
    );
    // Verify the upgraded primary can actually unlock with the real passphrase!
    wecanencrypt::verify_software_passphrase(&merged, PW)
        .expect("KM-6: GNU dummy primary stub must be upgraded to real secret material");

    // Reverse order: merging a stubbed update into a real secret key must NEVER
    // downgrade the real primary or subkey back to a stub!
    let merged_rev = merge_keys(&alice.secret_key, &stubbed_base.to_bytes().unwrap()).unwrap();
    wecanencrypt::verify_software_passphrase(&merged_rev, PW)
        .expect("KM-6: stub update must never downgrade real secret key material");
}

#[test]
fn promotion_preserves_existing_public_binding_when_backup_reaches_signature_cap() {
    use pgp::types::ExpirationDuration;
    use std::num::NonZeroU32;

    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let enc_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| {
            sk.signatures
                .iter()
                .any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
        })
        .expect("alice has encryption subkey");
    let enc_sk = &alice_sec.secret_subkeys[enc_idx];
    let enc_fp = enc_sk.key.fingerprint();
    let now_secs = Timestamp::now().as_secs();

    let make_enc_binding = |created_secs: u32, key_expiry_secs: u32| {
        let mut flags = KeyFlags::default();
        flags.set_encrypt_comms(true);
        flags.set_encrypt_storage(true);
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &alice_sec.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created_secs,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            Subpacket::regular(SubpacketData::KeyExpirationTime(
                ExpirationDuration::from_secs(NonZeroU32::new(key_expiry_secs).unwrap()),
            ))
            .unwrap(),
        ];
        cfg.sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
            enc_sk.key.public_key(),
        )
        .unwrap()
    };

    // Stored key has `enc_sk` demoted to `public_subkeys` with a NEWER binding
    // granting a 2-year lifetime.
    let newer_lifetime = 2 * 365 * 24 * 3600;
    let newer_binding = make_enc_binding(now_secs, newer_lifetime);
    let mut orig_sec_subkeys = alice_sec.secret_subkeys.clone();
    orig_sec_subkeys.remove(enc_idx);
    let orig = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        vec![SignedPublicSubKey::new(
            enc_sk.key.public_key().clone(),
            vec![newer_binding.clone()],
        )],
        orig_sec_subkeys,
    );

    // Incoming secret backup has 512 distinct OLDER bindings (1-day lifetime),
    // filling the entire MAX_SELF_SIGNATURES_PER_COMPONENT budget.
    let older_lifetime = 24 * 3600;
    let older_bindings: Vec<Signature> = (1..=512u32)
        .map(|i| make_enc_binding(now_secs - 10 - i, older_lifetime))
        .collect();
    // Folding already stored copies must retain even the 513th binding.
    let mut stored = orig.clone();
    stored.public_subkeys.insert(
        0,
        SignedPublicSubKey::new(enc_sk.key.public_key().clone(), older_bindings.clone()),
    );
    let mut no_subkeys = alice_sec.to_public_key();
    no_subkeys.public_subkeys.clear();
    let update = no_subkeys.to_bytes().unwrap();
    let public =
        parse_pub(&merge_keys(&stored.to_public_key().to_bytes().unwrap(), &update).unwrap());
    let folded = public
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == enc_fp)
        .unwrap();
    assert_eq!(folded.signatures.len(), 513);
    assert!(folded.signatures.contains(&newer_binding));

    stored.public_subkeys.remove(0);
    stored.secret_subkeys.push(SignedSecretSubKey::new(
        enc_sk.key.clone(),
        older_bindings.clone(),
    ));
    let secret = parse_sec(&merge_keys(&stored.to_bytes().unwrap(), &update).unwrap());
    let folded = secret
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == enc_fp)
        .unwrap();
    assert_eq!(folded.signatures.len(), 513);
    assert!(folded.signatures.contains(&newer_binding));

    let mut backup_sec_subkeys = alice_sec.secret_subkeys.clone();
    backup_sec_subkeys[enc_idx] = SignedSecretSubKey::new(enc_sk.key.clone(), older_bindings);
    let backup = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        Vec::new(),
        backup_sec_subkeys,
    );

    let merged = merge_keys(&orig.to_bytes().unwrap(), &backup.to_bytes().unwrap()).unwrap();
    let merged_sec = parse_sec(&merged);

    assert!(
        !merged_sec
            .public_subkeys
            .iter()
            .any(|sk| sk.fingerprint() == enc_fp),
        "promoted subkey must be removed from public_subkeys"
    );
    let promoted = merged_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == enc_fp)
        .expect("subkey must be promoted to secret_subkeys");
    assert!(
        promoted
            .signatures
            .iter()
            .any(|s| s.signature() == newer_binding.signature()),
        "existing newer binding from public_subkeys must survive promotion even when \
         the incoming backup supplies 512 older bindings"
    );

    // Verify effective parsed expiry reflects the preserved 2-year binding, not the 1-day backup.
    let expected_expiry = jiff::Timestamp::from_second(
        i64::from(enc_sk.key.created_at().as_secs()) + i64::from(newer_lifetime),
    )
    .unwrap();
    let info = parse_key_bytes(&merged, true).unwrap();
    let sub_info = info
        .subkeys
        .iter()
        .find(|s| s.fingerprint == fp_hex(&enc_fp))
        .expect("promoted subkey in KeyInfo");
    assert_eq!(sub_info.expiration_time, Some(expected_expiry));
}

#[test]
fn first_seen_signatures_sanitize_unhashed_metadata_preserving_backsig_and_revocations() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@example.org>"]).unwrap();
    let carol = create_key_simple(PW, &["Carol <carol@example.org>"]).unwrap();

    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_pub = parse_pub(mallory.public_key.as_bytes());
    let carol_sec = parse_sec(&carol.secret_key);

    let stuff_unhashed = |sig: &mut Signature| {
        for i in 0..45 {
            sig.unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://flood.example/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
        }
        // Oversized (> 16 KiB) optional metadata.
        sig.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI("x".repeat(20 * 1024))).unwrap(),
        )
        .unwrap();
        // Disallowed security-critical unhashed subpackets + spoofed issuer.
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        sig.unhashed_subpacket_push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap())
            .unwrap();
        sig.unhashed_subpacket_push(Subpacket::regular(SubpacketData::IsPrimary(true)).unwrap())
            .unwrap();
        sig.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                mallory_pub.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();
    };

    let assert_sanitized = |label: &str, sig: &Signature| {
        let unhashed = &sig.config().unwrap().unhashed_subpackets;
        assert!(
            unhashed.len() <= 32,
            "{label}: first-seen unhashed subpackets must be capped at 32, got {}",
            unhashed.len()
        );
        for sp in unhashed {
            if !matches!(sp.data, SubpacketData::EmbeddedSignature(_)) {
                assert!(
                    sp.write_len() <= 16 * 1024,
                    "{label}: oversized unhashed subpacket ({} bytes) must be trimmed",
                    sp.write_len()
                );
            }
            assert!(
                !matches!(
                    sp.data,
                    SubpacketData::KeyFlags(_) | SubpacketData::IsPrimary(_)
                ),
                "{label}: disallowed security subpacket leaked into unhashed area: {:?}",
                sp.data
            );
            assert!(
                !matches!(
                    &sp.data,
                    SubpacketData::IssuerFingerprint(fp) if *fp == mallory_pub.primary_key.fingerprint()
                ),
                "{label}: spoofed unhashed IssuerFingerprint leaked"
            );
        }
    };

    // 1. First-seen signing subkey binding with 45 PolicyURIs prepended BEFORE
    //    the valid unhashed EmbeddedSignature back-signature.
    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &alice_sec.secret_subkeys[sign_idx];
    let sign_fp = sign_sk.key.fingerprint();
    let valid_backsig = sign_sk
        .key
        .sign_primary_key_binding(
            &mut rand::rng(),
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
        )
        .unwrap();
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &alice_sec.primary_key,
        SignatureType::SubkeyBinding,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            alice_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let mut stuffed_binding = cfg
        .sign_subkey_binding(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
            sign_sk.key.public_key(),
        )
        .unwrap();
    let missing_backsig = stuffed_binding.clone();
    // Stuff junk BEFORE the valid unhashed back-signature so Pass-1 priority is exercised.
    stuff_unhashed(&mut stuffed_binding);
    stuffed_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        )
        .unwrap();

    // Base key does NOT have the signing subkey yet (so the binding is first-seen).
    let mut base_subkeys = alice_sec.secret_subkeys.clone();
    base_subkeys.remove(sign_idx);
    let base_pub = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        Vec::new(),
        base_subkeys,
    )
    .to_public_key();

    // Exercise both a full stored area and an incoming copy whose optional
    // metadata precedes the only valid back-signature on a duplicate packet.
    for count in [0, 32] {
        let mut stored = base_pub.clone();
        let mut incomplete = missing_backsig.clone();
        for i in 0..count {
            incomplete
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::PolicyURI(format!("stored/{i}"))).unwrap(),
                )
                .unwrap();
        }
        stored.public_subkeys.push(SignedPublicSubKey::new(
            sign_sk.key.public_key().clone(),
            vec![incomplete],
        ));
        let mut update = stored.clone();
        update.public_subkeys.push(SignedPublicSubKey::new(
            sign_sk.key.public_key().clone(),
            vec![stuffed_binding.clone()],
        ));
        let repaired = parse_pub(
            &merge_keys(&stored.to_bytes().unwrap(), &update.to_bytes().unwrap()).unwrap(),
        );
        let subkey = repaired
            .public_subkeys
            .iter()
            .find(|sk| sk.fingerprint() == sign_fp)
            .unwrap();
        assert_eq!(subkey.signatures.len(), 1);
        assert_sanitized("repaired binding", &subkey.signatures[0]);
        subkey.verify_bindings(&repaired.primary_key).unwrap();
    }

    // Also build first-seen stuffed revocations (key, subkey, UID) and a first-seen
    // stuffed third-party certification from Carol.
    let mut key_rev = parse_sec(&revoke_key(&alice.secret_key, PW).unwrap())
        .details
        .revocation_signatures[0]
        .clone();
    stuff_unhashed(&mut key_rev);

    let mut uid_rev =
        parse_sec(&revoke_uid(&alice.secret_key, "Alice <alice@example.org>", PW).unwrap())
            .details
            .users[0]
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::CertRevocation))
            .unwrap()
            .clone();
    stuff_unhashed(&mut uid_rev);

    let mut sub_rev = sign_subkey_revocation(&alice_sec.primary_key, sign_sk.key.public_key(), PW);
    stuff_unhashed(&mut sub_rev);

    let mut carol_cert = sign_uid_cert(
        &carol_sec.primary_key,
        alice_sec.primary_key.public_key(),
        &alice_sec.details.users[0].id,
        PW,
    );
    stuff_unhashed(&mut carol_cert);

    let mut update_pub = base_pub.clone();
    update_pub.details.revocation_signatures.push(key_rev);
    update_pub.details.users[0].signatures.push(uid_rev);
    update_pub.details.users[0].signatures.push(carol_cert);
    update_pub.public_subkeys.push(SignedPublicSubKey::new(
        sign_sk.key.public_key().clone(),
        vec![stuffed_binding, sub_rev],
    ));

    let merged = merge_keys(
        &base_pub.to_bytes().unwrap(),
        &update_pub.to_bytes().unwrap(),
    )
    .unwrap();
    let merged_pub = parse_pub(&merged);

    // First-seen signing subkey admitted, sanitized, AND required back-signature preserved!
    let merged_sign_sk = merged_pub
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("first-seen signing subkey must be admitted");
    assert!(
        merged_sign_sk
            .verify_bindings(&merged_pub.primary_key)
            .is_ok(),
        "required verified unhashed back-signature must survive first-seen sanitization"
    );
    let merged_binding = merged_sign_sk
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::SubkeyBinding))
        .expect("binding present");
    assert_sanitized("first-seen SubkeyBinding", merged_binding);

    let merged_sub_rev = merged_sign_sk
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
        .expect("first-seen SubkeyRevocation must be admitted");
    assert_sanitized("first-seen SubkeyRevocation", merged_sub_rev);

    let merged_key_rev = merged_pub
        .details
        .revocation_signatures
        .first()
        .expect("first-seen KeyRevocation must be admitted");
    assert_sanitized("first-seen KeyRevocation", merged_key_rev);

    let merged_uid_rev = merged_pub.details.users[0]
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::CertRevocation))
        .expect("first-seen CertRevocation must be admitted");
    assert_sanitized("first-seen CertRevocation", merged_uid_rev);

    let merged_carol_cert = merged_pub.details.users[0]
        .signatures
        .iter()
        .find(|s| {
            s.issuer_fingerprint()
                .iter()
                .any(|fp| **fp == carol_sec.primary_key.fingerprint())
        })
        .expect("first-seen third-party cert must be admitted");
    assert_sanitized("first-seen third-party cert", merged_carol_cert);
}

#[test]
fn split_incoming_subkey_preserves_revocation_before_binding_in_public_and_secret_merges() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);

    // Pick a subkey to remove from `base` so it arrives as a *new* subkey in `update`.
    let target_sk = alice_sec.secret_subkeys[0].clone();
    let target_fp = target_sk.key.fingerprint();
    let subkey_rev = sign_subkey_revocation(&alice_sec.primary_key, target_sk.key.public_key(), PW);

    let mut base_sec_subkeys = alice_sec.secret_subkeys.clone();
    base_sec_subkeys.remove(0);
    let base_sec = SignedSecretKey::new(
        alice_sec.primary_key.clone(),
        alice_sec.details.clone(),
        Vec::new(),
        base_sec_subkeys,
    );
    let base_pub = base_sec.to_public_key();

    // Case 1 (public + public): `update` splits the new subkey across two
    // `public_subkeys` packets — revocation FIRST, binding SECOND.
    let mut split_pub_update = base_pub.clone();
    split_pub_update
        .public_subkeys
        .push(SignedPublicSubKey::new(
            target_sk.key.public_key().clone(),
            vec![subkey_rev.clone()],
        ));
    split_pub_update
        .public_subkeys
        .push(SignedPublicSubKey::new(
            target_sk.key.public_key().clone(),
            target_sk.signatures.clone(),
        ));
    let merged_pub = parse_pub(
        &merge_keys(
            &base_pub.to_bytes().unwrap(),
            &split_pub_update.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    let pub_sk = merged_pub
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == target_fp)
        .expect("split incoming public subkey must be admitted");
    assert!(
        pub_sk
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "verified SubkeyRevocation on earlier split public subkey packet must not be dropped"
    );

    // Case 2 (secret + secret): `update` puts the verified `SubkeyRevocation`
    // in `public_subkeys` and the verified `SubkeyBinding` in `secret_subkeys`.
    let mut cross_list_update = base_sec.clone();
    cross_list_update
        .public_subkeys
        .push(SignedPublicSubKey::new(
            target_sk.key.public_key().clone(),
            vec![subkey_rev.clone()],
        ));
    cross_list_update.secret_subkeys.push(target_sk.clone());
    let merged_cross = parse_sec(
        &merge_keys(
            &base_sec.to_bytes().unwrap(),
            &cross_list_update.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    let sec_sk = merged_cross
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == target_fp)
        .expect("cross-list secret subkey must be admitted");
    assert!(
        sec_sk
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "verified SubkeyRevocation in public_subkeys must survive when binding is in secret_subkeys"
    );

    // Case 3 (secret + secret): `update` has duplicate `secret_subkeys` for the
    // new subkey — GNU dummy stub + revocation FIRST, real secret + binding SECOND.
    let mut dup_sec_update = base_sec.clone();
    dup_sec_update.secret_subkeys.push(SignedSecretSubKey::new(
        make_stub_subkey(&target_sk.key),
        vec![subkey_rev],
    ));
    dup_sec_update.secret_subkeys.push(target_sk);
    let merged_dup_sec = parse_sec(
        &merge_keys(
            &base_sec.to_bytes().unwrap(),
            &dup_sec_update.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    let upgraded_sk = merged_dup_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == target_fp)
        .expect("duplicate incoming secret subkey must be admitted");
    assert!(
        upgraded_sk
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "verified SubkeyRevocation on earlier stub secret subkey packet must not be dropped"
    );
    assert!(
        upgraded_sk
            .key
            .unlock(&Password::from(PW), |_, _| Ok(()))
            .is_ok(),
        "real secret subkey material from second duplicate packet must win over earlier stub"
    );
}

#[test]
fn canonicalization_deduplicates_within_component_signatures_and_repairs_duplicate_uid_issuer() {
    let alice = create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = parse_sec(&alice.secret_key);
    let primary = &secret.primary_key;
    let key = primary.public_key();
    let uid = &secret.details.users[0].id;

    // Build a V4 self-certification whose issuer lives only in the unhashed area.
    let mut cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive).unwrap();
    cfg.hashed_subpackets =
        vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    cfg.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap()];
    let mut valid_cert = cfg
        .sign_certification(primary, key, &Password::empty(), Tag::UserId, uid)
        .unwrap();
    valid_cert
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI("https://example.org/p".into())).unwrap(),
        )
        .unwrap();

    let mut damaged_cert = valid_cert.clone();
    damaged_cert.unhashed_subpacket_remove(1).unwrap();
    damaged_cert.unhashed_subpacket_remove(0).unwrap();
    damaged_cert
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                secret.secret_subkeys[0].key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    assert!(damaged_cert
        .verify_certification(key, Tag::UserId, uid)
        .is_err());

    // Build a stored base with:
    // 1. Two duplicate copies of the same signature inside `public_subkeys[0].signatures`
    //    (second copy carries an extra PolicyURI).
    // 2. Two duplicate UID packets — first has the damaged V4 self-cert, second
    //    has the valid copy with PolicyURI.
    let mut orig = secret.to_public_key();
    let mut sub_sig_annotated = orig.public_subkeys[0].signatures[0].clone();
    sub_sig_annotated
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI("https://example.org/sub".into())).unwrap(),
        )
        .unwrap();
    orig.public_subkeys[0].signatures.push(sub_sig_annotated);

    orig.details.users = vec![
        SignedUser::new(uid.clone(), vec![damaged_cert]),
        SignedUser::new(uid.clone(), vec![valid_cert]),
    ];

    // Merge with an empty-details, no-subkeys update so only canonicalization of
    // `orig` acts on the stored packets (matching `rpgpie::util::canonicalize`).
    let mut empty_update = secret.to_public_key();
    empty_update.details.users.clear();
    empty_update.public_subkeys.clear();

    let merged = parse_pub(
        &merge_keys(&orig.to_bytes().unwrap(), &empty_update.to_bytes().unwrap()).unwrap(),
    );

    assert_eq!(
        merged.public_subkeys[0].signatures.len(),
        1,
        "within-subkey duplicate signatures in orig must be deduplicated"
    );
    assert!(
        merged.public_subkeys[0].signatures[0]
            .config()
            .unwrap()
            .unhashed_subpackets
            .iter()
            .any(|sp| matches!(&sp.data, SubpacketData::PolicyURI(u) if u == "https://example.org/sub")),
        "unhashed metadata from within-subkey duplicate signature must be merged"
    );

    assert_eq!(merged.details.users.len(), 1);
    assert_eq!(merged.details.users[0].signatures.len(), 1);
    merged.details.users[0].signatures[0]
        .verify_certification(key, Tag::UserId, uid)
        .expect("folding duplicate stored UIDs must repair damaged V4 unhashed issuer");
    assert!(
        merged.details.users[0].signatures[0]
            .config()
            .unwrap()
            .unhashed_subpackets
            .iter()
            .any(
                |sp| matches!(&sp.data, SubpacketData::PolicyURI(u) if u == "https://example.org/p")
            ),
        "unhashed metadata from second stored UID copy must survive canonicalization"
    );
}

#[test]
fn km5_forged_signature_flood_does_not_suppress_revocations_across_components() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let orig = alice_sec.to_public_key();
    let primary = &alice_sec.primary_key;
    let base_ts = Timestamp::now().as_secs();

    let template_cert = orig.details.users[0].signatures[0].clone();
    let template_binding = orig.public_subkeys[0].signatures[0].clone();

    let make_forged_variant = |template: &Signature, i: u32| {
        let mut cfg = template.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(200 + i),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let mut prefix = template.signed_hash_value().unwrap();
        prefix[0] ^= (i & 0xff) as u8;
        prefix[1] ^= ((i >> 8) & 0xff) as u8;
        Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
    };

    let mut flooded = orig.clone();
    for i in 1..=2_000u32 {
        flooded.details.users[0]
            .signatures
            .push(make_forged_variant(&template_cert, i));
        flooded.public_subkeys[0]
            .signatures
            .push(make_forged_variant(&template_binding, i));
    }

    let key_rev = parse_sec(&revoke_key(&alice.secret_key, PW).unwrap())
        .details
        .revocation_signatures
        .remove(0);
    let uid_rev =
        parse_sec(&revoke_uid(&alice.secret_key, "Alice <alice@example.org>", PW).unwrap())
            .details
            .users[0]
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::CertRevocation))
            .unwrap()
            .clone();
    let sub_rev = sign_subkey_revocation(primary, &orig.public_subkeys[0].key, PW);

    flooded.details.revocation_signatures.push(key_rev);
    flooded.details.users[0].signatures.push(uid_rev);
    flooded.public_subkeys[0].signatures.push(sub_rev);

    let merged =
        parse_pub(&merge_keys(&orig.to_bytes().unwrap(), &flooded.to_bytes().unwrap()).unwrap());
    assert_eq!(merged.details.revocation_signatures.len(), 1);
    assert!(merged.details.users[0]
        .signatures
        .iter()
        .any(|s| s.typ() == Some(SignatureType::CertRevocation)));
    assert!(merged.public_subkeys[0]
        .signatures
        .iter()
        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)));
    assert_eq!(
        merged.details.users[0].signatures.len(),
        orig.details.users[0].signatures.len() + 1,
        "no forged UID certifications may be admitted"
    );
    assert_eq!(
        merged.public_subkeys[0].signatures.len(),
        orig.public_subkeys[0].signatures.len() + 1,
        "no forged subkey bindings may be admitted"
    );
}

#[cfg(feature = "pqc")]
#[test]
fn km4_pqc_binding_with_sha1_is_rejected_during_secret_merge() {
    use pgp::crypto::hash::HashAlgorithm;
    use wecanencrypt::{create_key, CipherSuite, SubkeyFlags};

    // Use a classical V4 RSA primary (which allows signing with SHA-1 in rpgp)
    // paired with a V4 ML-KEM-768+X25519 subkey to test RFC 9980 §7.2.
    let rsa_primary_key = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Rsa2k,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();
    let pqc_source = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Ed25519MlKem768,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        true,
        true,
    )
    .unwrap();

    let rsa_sec = parse_sec(&rsa_primary_key.secret_key);
    let pqc_subkey = parse_sec(&pqc_source.secret_key).secret_subkeys[0].clone();
    let pqc_fp = pqc_subkey.key.fingerprint();

    // Base key has only the RSA primary (and its original RSA encryption subkey).
    let base_bytes = rsa_primary_key.secret_key.to_vec();

    // Sign a cryptographically valid RSA + SHA-1 SubkeyBinding over the composite
    // ML-KEM subkey (forbidden by RFC 9980 §7.2 even though rpgp verifies it).
    let mut cfg = SignatureConfig::v4(
        SignatureType::SubkeyBinding,
        rsa_sec.primary_key.algorithm(),
        HashAlgorithm::Sha1,
    );
    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            rsa_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let sha1_binding = cfg
        .sign_subkey_binding(
            &rsa_sec.primary_key,
            rsa_sec.primary_key.public_key(),
            &Password::from(PW),
            pqc_subkey.key.public_key(),
        )
        .unwrap();
    assert!(
        sha1_binding
            .verify_subkey_binding(
                rsa_sec.primary_key.public_key(),
                pqc_subkey.key.public_key()
            )
            .is_ok(),
        "test setup: rpgp itself verifies RSA+SHA-1 binding; our merge policy must reject it"
    );

    let mut update_sec_subkeys = rsa_sec.secret_subkeys.clone();
    update_sec_subkeys.push(SignedSecretSubKey::new(pqc_subkey.key, vec![sha1_binding]));
    let bad_update = SignedSecretKey::new(
        rsa_sec.primary_key.clone(),
        rsa_sec.details.clone(),
        Vec::new(),
        update_sec_subkeys,
    );

    let merged = merge_keys(&base_bytes, &bad_update.to_bytes().unwrap()).unwrap();
    let merged_sec = parse_sec(&merged);
    assert!(
        !merged_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == pqc_fp),
        "KM-4: PQC subkey bound with SHA-1 must be dropped during secret merge"
    );
}

#[test]
fn failed_secret_subkey_promotion_preserves_verified_subkey_revocation() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = alice_sec.secret_subkeys[sign_idx].clone();
    let sign_pub = sign_sk.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();

    // Build a signing SubkeyBinding WITHOUT a primary-key binding back-signature
    // so the existing public subkey lacks a fully valid binding and cannot be
    // promoted to `secret_subkeys`.
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let binding_without_backsig = bind_cfg
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::from(PW),
            &sign_pub,
        )
        .unwrap();

    // Build a cryptographically verified SubkeyRevocation for `sign_pub`.
    let subkey_rev = sign_subkey_revocation(primary, &sign_pub, PW);

    // 1. (Secret, Secret) path: `orig_sec` holds `sign_pub` in `public_subkeys`
    //    with only `binding_without_backsig`; `update_sec` carries `sign_sk` in
    //    `secret_subkeys` with the verified `SubkeyRevocation`.
    let mut orig_sec = alice_sec.clone();
    orig_sec
        .secret_subkeys
        .retain(|sk| sk.key.fingerprint() != sign_fp);
    orig_sec.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub.clone(),
        vec![binding_without_backsig.clone()],
    ));

    let mut update_sec = alice_sec.clone();
    update_sec.public_subkeys.clear();
    update_sec.secret_subkeys = vec![SignedSecretSubKey::new(
        sign_sk.key.clone(),
        vec![subkey_rev.clone()],
    )];

    let merged_sec = parse_sec(
        &merge_keys(
            &orig_sec.to_bytes().unwrap(),
            &update_sec.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    assert!(
        !merged_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == sign_fp),
        "secret promotion must still be rejected when no valid signing binding with back-signature exists"
    );
    let preserved_pub = merged_sec
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("existing public subkey must remain in public_subkeys after failed promotion");
    assert!(
        preserved_pub
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "verified SubkeyRevocation must be preserved on existing public subkey when secret promotion fails"
    );

    // 2. (Public, Secret) path: same scenario when `orig` is a public key.
    let mut orig_pub = alice_sec.to_public_key();
    orig_pub
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);
    orig_pub.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub,
        vec![binding_without_backsig],
    ));

    let merged_pub_sec = parse_sec(
        &merge_keys(
            &orig_pub.to_bytes().unwrap(),
            &update_sec.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    assert!(
        !merged_pub_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == sign_fp),
        "(Public, Secret): secret promotion must be rejected without a valid back-signature"
    );
    let preserved_pub2 = merged_pub_sec
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("(Public, Secret): existing public subkey must remain in public_subkeys");
    assert!(
        preserved_pub2
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "(Public, Secret): verified SubkeyRevocation must survive failed secret subkey promotion"
    );
}

#[test]
fn embedded_backsig_unhashed_metadata_is_sanitized_and_bounded() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple(PW, &["Mallory <mallory@evil.example>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = sign_sk.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();

    // Create a V4 primary-key binding back-signature whose issuer lives only in
    // its unhashed area, then stuff its inner unhashed area with attacker junk:
    // spoofed IssuerKeyId, disallowed KeyFlags, an oversized 20 KiB PolicyURI,
    // two 10 KiB PolicyURIs (each < 16 KiB individually, > 16 KiB cumulatively),
    // 80 inner PolicyURIs, and (trailing) the subkey's genuine IssuerKeyId.
    let mut bs_cfg =
        SignatureConfig::from_key(&mut rand::rng(), &sign_sk.key, SignatureType::KeyBinding)
            .unwrap();
    bs_cfg.hashed_subpackets =
        vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    bs_cfg.unhashed_subpackets = Vec::new();
    let clean_backsig = bs_cfg
        .sign_primary_key_binding(
            &sign_sk.key,
            &sign_pub,
            &Password::from(PW),
            primary.public_key(),
        )
        .unwrap();

    let mut bloated_backsig = clean_backsig;
    // Spoofed inner issuer (Mallory)
    bloated_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                mallory_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    // Disallowed security-critical inner subpacket
    let mut bad_flags = KeyFlags::default();
    bad_flags.set_certify(true);
    bloated_backsig
        .unhashed_subpacket_push(Subpacket::regular(SubpacketData::KeyFlags(bad_flags)).unwrap())
        .unwrap();
    // Oversized inner PolicyURI (> 16 KiB)
    bloated_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI("a".repeat(20 * 1024))).unwrap(),
        )
        .unwrap();
    // Two 10 KiB inner PolicyURIs (each <= 16 KiB, but combined > 16 KiB so
    // cumulative non-signature-material bounding must trim the second).
    bloated_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://big1.example/{}",
                "b".repeat(10 * 1024)
            )))
            .unwrap(),
        )
        .unwrap();
    bloated_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://big2.example/{}",
                "c".repeat(10 * 1024)
            )))
            .unwrap(),
        )
        .unwrap();
    // 80 inner PolicyURIs (exceeding 32 cap)
    for i in 0..80u32 {
        bloated_backsig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://inner-flood.example/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
    }
    // Genuine subkey IssuerKeyId placed AFTER all the junk (Pass 1 must preserve it)
    bloated_backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(sign_pub.legacy_key_id())).unwrap(),
        )
        .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::from(PW),
            &sign_pub,
        )
        .unwrap();

    let mut binding_with_bloated_bs = bare_binding.clone();
    binding_with_bloated_bs
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(bloated_backsig)))
                .unwrap(),
        )
        .unwrap();

    let assert_sanitized_backsig = |label: &str, merged: &SignedPublicKey| {
        let sk = merged
            .public_subkeys
            .iter()
            .find(|sk| sk.fingerprint() == sign_fp)
            .unwrap_or_else(|| panic!("{label}: signing subkey must survive"));
        let binding = sk
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::SubkeyBinding))
            .unwrap_or_else(|| panic!("{label}: signing binding must survive"));
        let bs_sp = binding
            .config()
            .unwrap()
            .unhashed_subpackets
            .iter()
            .find(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .unwrap_or_else(|| panic!("{label}: verified embedded back-signature must survive"));
        let SubpacketData::EmbeddedSignature(inner_bs) = &bs_sp.data else {
            unreachable!();
        };
        inner_bs
            .verify_primary_key_binding(&sign_pub, primary.public_key())
            .unwrap_or_else(|e| panic!("{label}: sanitized back-signature must still verify: {e}"));

        let inner_unhashed = &inner_bs.config().unwrap().unhashed_subpackets;
        assert!(
            inner_unhashed.len() <= 32,
            "{label}: embedded backsig inner unhashed count must be <= 32, got {}",
            inner_unhashed.len()
        );
        assert!(
            bs_sp.write_len() <= 16 * 1024 + 256,
            "{label}: classical embedded backsig subpacket must be bounded, got {} bytes",
            bs_sp.write_len()
        );
        assert!(
            !inner_unhashed
                .iter()
                .any(|sp| matches!(sp.data, SubpacketData::KeyFlags(_))),
            "{label}: disallowed KeyFlags must be stripped from embedded backsig"
        );
        assert!(
            !inner_unhashed
                .iter()
                .any(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_))),
            "{label}: nested EmbeddedSignature must be stripped from embedded backsig"
        );
        assert!(
            !inner_unhashed.iter().any(|sp| matches!(
                sp.data,
                SubpacketData::IssuerKeyId(kid) if kid == mallory_sec.primary_key.legacy_key_id()
            )),
            "{label}: spoofed inner IssuerKeyId must be stripped from embedded backsig"
        );
        assert!(
            inner_unhashed.iter().any(|sp| matches!(
                sp.data,
                SubpacketData::IssuerKeyId(kid) if kid == sign_pub.legacy_key_id()
            )),
            "{label}: genuine subkey IssuerKeyId must be preserved in embedded backsig"
        );
        assert!(
            inner_unhashed.iter().all(|sp| sp.write_len() <= 16 * 1024),
            "{label}: oversized inner subpackets must be stripped from embedded backsig"
        );
    };

    // Path 1: first-seen admission of a new signing subkey carrying the bloated back-sig.
    let mut orig_without_sign = alice_sec.to_public_key();
    orig_without_sign
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);
    let mut update_first_seen = orig_without_sign.clone();
    update_first_seen
        .public_subkeys
        .push(SignedPublicSubKey::new(
            sign_pub.clone(),
            vec![binding_with_bloated_bs.clone()],
        ));
    let merged_first = parse_pub(
        &merge_keys(
            &orig_without_sign.to_bytes().unwrap(),
            &update_first_seen.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    assert_sanitized_backsig("first-seen", &merged_first);

    // Path 2: duplicate-merge path (`orig` holds bare binding missing back-sig;
    // `update` carries duplicate binding with bloated back-sig).
    let mut orig_missing_bs = orig_without_sign.clone();
    orig_missing_bs.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub.clone(),
        vec![bare_binding],
    ));
    let mut update_dup = orig_without_sign;
    update_dup.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub.clone(),
        vec![binding_with_bloated_bs],
    ));
    let merged_dup = parse_pub(
        &merge_keys(
            &orig_missing_bs.to_bytes().unwrap(),
            &update_dup.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    assert_sanitized_backsig("duplicate-merge", &merged_dup);
}

#[test]
fn v4_unhashed_merge_enforces_u16_cumulative_byte_limit_and_prioritizes_essential_subpackets() {
    let alice = create_key_simple(PW, &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let primary = &alice_sec.primary_key;

    // Case A: Two valid V4 copies of the same UID self-certification each carry
    // four distinct ~15 KiB PolicyURIs (~60 KiB each, each valid V4 <= 65,535).
    // Merging all eight would be ~120 KiB and overflow V4's u16 length field;
    // merge_keys must enforce the cumulative V4 u16 byte budget and succeed.
    let mut orig_a = alice_sec.to_public_key();
    let mut update_a = orig_a.clone();
    let base_sig_a = orig_a.details.users[0].signatures[0].clone();

    let mut sig_left = base_sig_a.clone();
    let mut sig_right = base_sig_a;
    for i in 0..4u8 {
        let left_uri = format!("https://left.example/{i}/{}", "L".repeat(14_800));
        let right_uri = format!("https://right.example/{i}/{}", "R".repeat(14_800));
        sig_left
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(left_uri)).unwrap(),
            )
            .unwrap();
        sig_right
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(right_uri)).unwrap(),
            )
            .unwrap();
    }
    assert!(
        sig_left.config().unwrap().unhashed_subpackets.write_len() <= u16::MAX as usize,
        "test setup: left V4 copy must serialize cleanly"
    );
    assert!(
        sig_right.config().unwrap().unhashed_subpackets.write_len() <= u16::MAX as usize,
        "test setup: right V4 copy must serialize cleanly"
    );
    orig_a.details.users[0].signatures = vec![sig_left];
    update_a.details.users[0].signatures = vec![sig_right];

    let merged_a_bytes = merge_keys(&orig_a.to_bytes().unwrap(), &update_a.to_bytes().unwrap())
        .expect("merging two ~60 KiB V4 unhashed copies must stay within u16::MAX and serialize");
    let merged_a = parse_pub(&merged_a_bytes);
    let merged_a_len = merged_a.details.users[0].signatures[0]
        .config()
        .unwrap()
        .unhashed_subpackets
        .write_len();
    assert!(
        merged_a_len <= u16::MAX as usize,
        "merged V4 unhashed area must fit in u16::MAX, got {merged_a_len}"
    );

    // Case B: A stored V4 signing SubkeyBinding missing its back-signature has
    // ~65,450 bytes of optional PolicyURIs (just under u16::MAX, leaving no room
    // for a ~150-byte back-signature without eviction). Merging an update with
    // the verified back-signature plus more ~15 KiB PolicyURIs must evict
    // trailing optional PolicyURIs to admit the essential back-signature and
    // serialize cleanly within u16::MAX.
    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = sign_sk.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();

    let mut bs_cfg =
        SignatureConfig::from_key(&mut rand::rng(), &sign_sk.key, SignatureType::KeyBinding)
            .unwrap();
    bs_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
    ];
    let valid_backsig = bs_cfg
        .sign_primary_key_binding(
            &sign_sk.key,
            &sign_pub,
            &Password::from(PW),
            primary.public_key(),
        )
        .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::from(PW),
            &sign_pub,
        )
        .unwrap();

    // Fill stored binding to ~65,484 bytes (within u16::MAX, but too full to
    // append the ~107-byte back-signature without evicting optional metadata).
    let mut stored_binding = bare_binding.clone();
    for i in 0..4u8 {
        let uri = format!("https://stored.example/{i}/{}", "S".repeat(16_340));
        stored_binding
            .unhashed_subpacket_push(Subpacket::regular(SubpacketData::PolicyURI(uri)).unwrap())
            .unwrap();
    }
    let stored_len = stored_binding
        .config()
        .unwrap()
        .unhashed_subpackets
        .write_len();
    assert!(
        stored_len <= u16::MAX as usize && stored_len + valid_backsig.write_len() > u16::MAX as usize,
        "test setup: stored V4 unhashed area ({stored_len}) must leave insufficient room for backsig ({})",
        valid_backsig.write_len()
    );

    let mut incoming_binding = bare_binding;
    for i in 0..3u8 {
        let uri = format!("https://incoming.example/{i}/{}", "I".repeat(15_000));
        incoming_binding
            .unhashed_subpacket_push(Subpacket::regular(SubpacketData::PolicyURI(uri)).unwrap())
            .unwrap();
    }
    incoming_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        )
        .unwrap();

    let mut orig_b = alice_sec.to_public_key();
    orig_b.public_subkeys[sign_idx].signatures = vec![stored_binding];
    let mut update_b = alice_sec.to_public_key();
    update_b.public_subkeys[sign_idx].signatures = vec![incoming_binding];

    let merged_b_bytes = merge_keys(&orig_b.to_bytes().unwrap(), &update_b.to_bytes().unwrap())
        .expect("V4 merge must evict optional metadata to admit essential back-signature");
    let merged_b = parse_pub(&merged_b_bytes);
    let merged_sk = merged_b
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("signing subkey must remain");
    let merged_binding = &merged_sk.signatures[0];
    let merged_b_len = merged_binding
        .config()
        .unwrap()
        .unhashed_subpackets
        .write_len();
    assert!(
        merged_b_len <= u16::MAX as usize,
        "merged V4 binding unhashed area must fit in u16::MAX, got {merged_b_len}"
    );
    merged_binding
        .embedded_signature()
        .expect("verified back-signature must be admitted by evicting optional V4 metadata")
        .verify_primary_key_binding(&sign_pub, primary.public_key())
        .expect("admitted back-signature must verify");
}

#[test]
fn conflicting_unhashed_issuer_cannot_suppress_hashed_third_party_certification() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let carol = create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let carol_sec = parse_sec(&carol.secret_key);
    let uid = &alice_pub.details.users[0].id;

    // Carol creates a genuine third-party certification with Carol's
    // IssuerFingerprint in the hashed subpacket area.
    let mut cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &carol_sec.primary_key,
        SignatureType::CertPositive,
    )
    .unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            carol_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let clean_carol_cert = cfg
        .sign_certification_third_party(
            &carol_sec.primary_key,
            &Password::empty(),
            &alice_pub.primary_key,
            Tag::UserId,
            uid,
        )
        .unwrap();

    // First incoming duplicate injects Alice's fingerprint and key ID into the
    // unhashed area to try to trick `claims_primary_issuer` into dropping it.
    let mut poisoned_first = clean_carol_cert.clone();
    poisoned_first
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice_pub.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();
    poisoned_first
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                alice_pub.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    // Second incoming duplicate carries Carol's consistent unhashed key ID + PolicyURI.
    let mut clean_second = clean_carol_cert;
    clean_second
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    clean_second
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(
                "https://carol.example/policy".into(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut update = alice_pub.clone();
    update.details.users[0].signatures.push(poisoned_first);
    update.details.users[0].signatures.push(clean_second);

    let merged =
        parse_pub(&merge_keys(alice.public_key.as_bytes(), &update.to_bytes().unwrap()).unwrap());
    assert_eq!(
        merged.details.users[0].signatures.len(),
        2,
        "Carol's hashed third-party certification must not be suppressed by a conflicting unhashed primary issuer"
    );

    let carol_merged = merged.details.users[0]
        .signatures
        .iter()
        .find(|s| {
            s.verify_third_party_certification(
                &alice_pub.primary_key,
                carol_sec.primary_key.public_key(),
                Tag::UserId,
                uid,
            )
            .is_ok()
        })
        .expect("merged key must contain Carol's verifiable third-party certification");
    let unhashed = &carol_merged.config().unwrap().unhashed_subpackets;
    assert!(
        !unhashed.iter().any(|sp| matches!(
            &sp.data,
            SubpacketData::IssuerFingerprint(fp) if *fp == alice_pub.primary_key.fingerprint()
        )),
        "conflicting unhashed primary IssuerFingerprint must be stripped from Carol's cert"
    );
    assert!(
        !unhashed.iter().any(|sp| matches!(
            &sp.data,
            SubpacketData::IssuerKeyId(kid) if *kid == alice_pub.primary_key.legacy_key_id()
        )),
        "conflicting unhashed primary IssuerKeyId must be stripped from Carol's cert"
    );
    assert!(
        unhashed.iter().any(|sp| matches!(
            &sp.data,
            SubpacketData::IssuerKeyId(kid) if *kid == carol_sec.primary_key.legacy_key_id()
        )),
        "Carol's consistent unhashed IssuerKeyId from the clean duplicate must be preserved"
    );
    assert!(
        unhashed.iter().any(|sp| matches!(
            &sp.data,
            SubpacketData::PolicyURI(uri) if uri == "https://carol.example/policy"
        )),
        "benign metadata from the clean duplicate must be merged"
    );
}

#[test]
fn multiple_hashed_embedded_backsigs_survive_merge_and_subkey_renewal() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let mallory = create_key_simple("", &["Mallory <mallory@evil.example>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let mallory_sec = parse_sec(&mallory.secret_key);
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let alice_sign = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = alice_sign.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();
    let sign_fp_hex = fp_hex(&sign_fp);

    let mallory_sign = mallory_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("mallory has signing subkey");

    let valid_backsig = alice_sign
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();
    let bogus_backsig = mallory_sign
        .key
        .sign_primary_key_binding(
            &mut rand::rng(),
            mallory_sec.primary_key.public_key(),
            &Password::empty(),
        )
        .unwrap();

    // Build a signing SubkeyBinding whose HASHED subpackets carry an invalid
    // EmbeddedSignature FIRST and the valid back-signature SECOND (unhashed
    // sanitization cannot strip a hashed subpacket).
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
            bogus_backsig.clone(),
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
    ];
    let multi_hashed_binding = bind_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();

    // Merge this subkey into a base secret key that does not yet have `sign_fp`.
    let mut base_sec = alice_sec.clone();
    base_sec
        .secret_subkeys
        .retain(|sk| sk.key.fingerprint() != sign_fp);
    let mut update_sec = base_sec.clone();
    update_sec.secret_subkeys.push(SignedSecretSubKey::new(
        alice_sign.key.clone(),
        vec![multi_hashed_binding],
    ));

    let merged_bytes = merge_keys(
        &base_sec.to_bytes().unwrap(),
        &update_sec.to_bytes().unwrap(),
    )
    .unwrap();
    let merged_sec = parse_sec(&merged_bytes);
    assert!(
        merged_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == sign_fp),
        "merge_keys must admit a signing subkey with a valid hashed back-signature after an invalid hashed entry"
    );

    // Renewal (`update_subkeys_expiry` -> `renew_subkey_binding`) must find the
    // valid second hashed back-signature rather than failing on the first entry.
    let new_expiry = jiff::Timestamp::now()
        .checked_add(jiff::Span::new().hours(24 * 365))
        .unwrap();
    let renewed_bytes =
        update_subkeys_expiry(&merged_bytes, &[sign_fp_hex.as_str()], new_expiry, "").expect(
            "update_subkeys_expiry must select the valid back-signature across all hashed entries",
        );
    let renewed_sec = parse_sec(&renewed_bytes);
    let renewed_sk = renewed_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint() == sign_fp)
        .expect("renewed signing subkey present");
    let newest_binding = renewed_sk
        .signatures
        .iter()
        // Renewal retains the historical binding, and both signatures can be
        // issued in the same second. The new one adds the requested expiry.
        .max_by_key(|s| {
            (
                s.created().map(|t| t.as_secs()).unwrap_or(0),
                s.key_expiration_time().is_some(),
            )
        })
        .expect("renewed binding present");
    newest_binding
        .embedded_signature()
        .expect("renewed binding carries the verified back-signature")
        .verify_primary_key_binding(&sign_pub, primary.public_key())
        .expect("renewed binding's back-signature must verify cleanly");

    // Also check mixed hashed + unhashed placement: invalid hashed
    // EmbeddedSignature followed by a valid unhashed back-signature must
    // survive merge and subkey renewal cleanly.
    let mut mixed_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    mixed_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
            bogus_backsig.clone(),
        )))
        .unwrap(),
    ];
    let mut mixed_binding = mixed_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();
    let valid_backsig_2 = alice_sign
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();
    mixed_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig_2)))
                .unwrap(),
        )
        .unwrap();
    let mut mixed_update = base_sec.clone();
    mixed_update.secret_subkeys.push(SignedSecretSubKey::new(
        alice_sign.key.clone(),
        vec![mixed_binding],
    ));
    let merged_mixed_bytes = merge_keys(
        &base_sec.to_bytes().unwrap(),
        &mixed_update.to_bytes().unwrap(),
    )
    .unwrap();
    let merged_mixed_sec = parse_sec(&merged_mixed_bytes);
    assert!(
        merged_mixed_sec
            .secret_subkeys
            .iter()
            .any(|sk| sk.key.fingerprint() == sign_fp),
        "merge_keys must admit a signing subkey with an invalid hashed entry + valid unhashed back-signature"
    );
    update_subkeys_expiry(
        &merged_mixed_bytes,
        &[sign_fp_hex.as_str()],
        new_expiry,
        "",
    )
    .expect(
        "update_subkeys_expiry must select the valid unhashed back-signature after an invalid hashed entry",
    );

    // Negative check: renewal must still fail when the binding's ONLY hashed
    // EmbeddedSignature is invalid.
    let mut bad_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bad_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(bogus_backsig))).unwrap(),
    ];
    let bad_binding = bad_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();
    let mut invalid_sec = base_sec;
    invalid_sec.secret_subkeys.push(SignedSecretSubKey::new(
        alice_sign.key.clone(),
        vec![bad_binding],
    ));
    assert!(
        update_subkeys_expiry(
            &invalid_sec.to_bytes().unwrap(),
            &[sign_fp_hex.as_str()],
            new_expiry,
            "",
        )
        .is_err(),
        "update_subkeys_expiry must still reject a signing binding whose only back-signature is invalid"
    );
}

#[test]
fn legacy_v4_unhashed_only_third_party_cert_survives_conflicting_primary_duplicate_both_orders() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let carol = create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let carol_sec = parse_sec(&carol.secret_key);
    let uid = &alice_pub.details.users[0].id;
    let base_ts = Timestamp::now().as_secs();

    // Build a legacy V4 third-party certification from Carol with NO hashed
    // issuer subpackets at all (unhashed issuer only).
    let make_legacy_carol_cert =
        |ts_offset: u32, clean_issuer_subpacket: Subpacket| {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &carol_sec.primary_key,
                SignatureType::CertPositive,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(base_ts.saturating_sub(ts_offset)),
            ))
            .unwrap()];
            let bare = cfg
                .sign_certification_third_party(
                    &carol_sec.primary_key,
                    &Password::empty(),
                    &alice_pub.primary_key,
                    Tag::UserId,
                    uid,
                )
                .unwrap();

            let mut damaged_primary = bare.clone();
            damaged_primary
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::IssuerKeyId(
                        alice_pub.primary_key.legacy_key_id(),
                    ))
                    .unwrap(),
                )
                .unwrap();
            damaged_primary
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::IssuerFingerprint(
                        alice_pub.primary_key.fingerprint(),
                    ))
                    .unwrap(),
                )
                .unwrap();

            let mut clean = bare;
            clean
                .unhashed_subpacket_push(clean_issuer_subpacket)
                .unwrap();
            (damaged_primary, clean)
        };

    let (damaged_kid, clean_kid) = make_legacy_carol_cert(
        10,
        Subpacket::regular(SubpacketData::IssuerKeyId(
            carol_sec.primary_key.legacy_key_id(),
        ))
        .unwrap(),
    );
    let (damaged_fp, clean_fp) = make_legacy_carol_cert(
        20,
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            carol_sec.primary_key.fingerprint(),
        ))
        .unwrap(),
    );

    // Helper generating 1,050 distinct forged primary-issuer certifications to
    // exhaust the 1,024-attempt per-component non-revocation budget first.
    let template_self = &alice_pub.details.users[0].signatures[0];
    let forged_budget_drain: Vec<Signature> = (0..1_050u32)
        .map(|salt| {
            let mut cfg = template_self.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(5_000 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    alice_pub.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            let mut prefix = template_self.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            Signature::from_config(cfg, prefix, template_self.signature().unwrap().clone()).unwrap()
        })
        .collect();

    // Forged certification whose HASHED issuer claims Alice, followed by a
    // duplicate attaching Carol's unhashed issuer: must ALWAYS be rejected
    // (both under normal budget and under exhausted budget).
    let forged_hashed_primary = forged_budget_drain[0].clone();
    let mut forged_hashed_primary_with_carol = forged_hashed_primary.clone();
    forged_hashed_primary_with_carol
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    for (label, exhaust_budget, first_kid, second_kid, first_fp, second_fp) in [
        (
            "normal-damaged-first",
            false,
            damaged_kid.clone(),
            clean_kid.clone(),
            damaged_fp.clone(),
            clean_fp.clone(),
        ),
        (
            "normal-clean-first",
            false,
            clean_kid.clone(),
            damaged_kid.clone(),
            clean_fp.clone(),
            damaged_fp.clone(),
        ),
        (
            "exhausted-budget-damaged-first",
            true,
            damaged_kid.clone(),
            clean_kid.clone(),
            damaged_fp.clone(),
            clean_fp.clone(),
        ),
        (
            "exhausted-budget-clean-first",
            true,
            clean_kid,
            damaged_kid,
            clean_fp,
            damaged_fp,
        ),
    ] {
        let mut update = alice_pub.clone();
        if exhaust_budget {
            update.details.users[0]
                .signatures
                .extend(forged_budget_drain.iter().cloned());
        }
        update.details.users[0].signatures.push(first_kid);
        update.details.users[0].signatures.push(second_kid);
        update.details.users[0].signatures.push(first_fp);
        update.details.users[0].signatures.push(second_fp);
        update.details.users[0]
            .signatures
            .push(forged_hashed_primary.clone());
        update.details.users[0]
            .signatures
            .push(forged_hashed_primary_with_carol.clone());

        let merged = parse_pub(
            &merge_keys(alice.public_key.as_bytes(), &update.to_bytes().unwrap()).unwrap(),
        );
        assert_eq!(
            merged.details.users[0].signatures.len(),
            3,
            "{label}: must admit Alice's self-cert + both of Carol's legacy V4 certs and reject the forged hashed-primary cert"
        );

        let verified_carol_certs: Vec<&Signature> = merged.details.users[0]
            .signatures
            .iter()
            .filter(|s| {
                s.verify_third_party_certification(
                    &alice_pub.primary_key,
                    carol_sec.primary_key.public_key(),
                    Tag::UserId,
                    uid,
                )
                .is_ok()
            })
            .collect();
        assert_eq!(
            verified_carol_certs.len(),
            2,
            "{label}: both legacy V4 Carol certs (IssuerKeyId and IssuerFingerprint) must verify against Carol"
        );
        for cert in verified_carol_certs {
            let unhashed = &cert.config().unwrap().unhashed_subpackets;
            assert!(
                !unhashed.iter().any(|sp| matches!(
                    &sp.data,
                    SubpacketData::IssuerKeyId(kid) if *kid == alice_pub.primary_key.legacy_key_id()
                )),
                "{label}: conflicting unhashed primary IssuerKeyId must be stripped"
            );
            assert!(
                !unhashed.iter().any(|sp| matches!(
                    &sp.data,
                    SubpacketData::IssuerFingerprint(fp) if *fp == alice_pub.primary_key.fingerprint()
                )),
                "{label}: conflicting unhashed primary IssuerFingerprint must be stripped"
            );
        }
    }
}

#[test]
fn legacy_v4_unhashed_only_third_party_cert_preserves_bounded_distinct_issuer_hints_both_orders() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let bob = create_key_simple("", &["Bob <bob@example.org>"]).unwrap();
    let carol = create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_pub = parse_pub(alice.public_key.as_bytes());
    let bob_pub = parse_pub(bob.public_key.as_bytes());
    let carol_sec = parse_sec(&carol.secret_key);
    let uid = &alice_pub.details.users[0].id;
    let base_ts = Timestamp::now().as_secs();

    // Build two legacy V4 third-party certifications from Carol with NO hashed
    // issuer subpackets: one using unhashed IssuerKeyId, one using unhashed
    // IssuerFingerprint.
    let make_bare_legacy_carol =
        |ts_offset: u32| {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &carol_sec.primary_key,
                SignatureType::CertPositive,
            )
            .unwrap();
            cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(base_ts.saturating_sub(ts_offset)),
            ))
            .unwrap()];
            cfg.sign_certification_third_party(
                &carol_sec.primary_key,
                &Password::empty(),
                &alice_pub.primary_key,
                Tag::UserId,
                uid,
            )
            .unwrap()
        };

    let bare_for_kid = make_bare_legacy_carol(10);
    let mut wrong_bob_kid = bare_for_kid.clone();
    wrong_bob_kid
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                bob_pub.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    let mut clean_carol_kid = bare_for_kid.clone();
    clean_carol_kid
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let bare_for_fp = make_bare_legacy_carol(20);
    let mut wrong_bob_fp = bare_for_fp.clone();
    wrong_bob_fp
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                bob_pub.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();
    let mut clean_carol_fp = bare_for_fp.clone();
    clean_carol_fp
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                carol_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();

    // Case 1: Duplicate copies within one incoming update in BOTH orders.
    for (label, kid_pair, fp_pair) in [
        (
            "same-update-wrong-first",
            [wrong_bob_kid.clone(), clean_carol_kid.clone()],
            [wrong_bob_fp.clone(), clean_carol_fp.clone()],
        ),
        (
            "same-update-clean-first",
            [clean_carol_kid.clone(), wrong_bob_kid.clone()],
            [clean_carol_fp.clone(), wrong_bob_fp.clone()],
        ),
    ] {
        let mut update = alice_pub.clone();
        update.details.users[0].signatures.extend(kid_pair);
        update.details.users[0].signatures.extend(fp_pair);

        let merged = parse_pub(
            &merge_keys(alice.public_key.as_bytes(), &update.to_bytes().unwrap()).unwrap(),
        );
        let verified_count = merged.details.users[0]
            .signatures
            .iter()
            .filter(|s| {
                s.verify_third_party_certification(
                    &alice_pub.primary_key,
                    carol_sec.primary_key.public_key(),
                    Tag::UserId,
                    uid,
                )
                .is_ok()
            })
            .count();
        assert_eq!(
            verified_count, 2,
            "{label}: both IssuerKeyId and IssuerFingerprint legacy certs must verify against Carol"
        );
    }

    // Case 2: Separate merges across `orig` and `update` in BOTH orders.
    for (label, orig_sigs, upd_sigs) in [
        (
            "cross-merge-wrong-stored-clean-incoming",
            vec![wrong_bob_kid.clone(), wrong_bob_fp.clone()],
            vec![clean_carol_kid.clone(), clean_carol_fp.clone()],
        ),
        (
            "cross-merge-clean-stored-wrong-incoming",
            vec![clean_carol_kid.clone(), clean_carol_fp.clone()],
            vec![wrong_bob_kid, wrong_bob_fp],
        ),
    ] {
        let mut orig = alice_pub.clone();
        orig.details.users[0].signatures.extend(orig_sigs);
        let mut update = alice_pub.clone();
        update.details.users[0].signatures.extend(upd_sigs);

        let merged =
            parse_pub(&merge_keys(&orig.to_bytes().unwrap(), &update.to_bytes().unwrap()).unwrap());
        let verified_count = merged.details.users[0]
            .signatures
            .iter()
            .filter(|s| {
                s.verify_third_party_certification(
                    &alice_pub.primary_key,
                    carol_sec.primary_key.public_key(),
                    Tag::UserId,
                    uid,
                )
                .is_ok()
            })
            .count();
        assert_eq!(
            verified_count, 2,
            "{label}: cross-merge must preserve Carol's issuer hints and pass match_identity"
        );
    }

    // Case 3: Single incoming signature carrying BOTH Bob's and Carol's
    // unhashed hints (first-seen sanitization path) must retain Carol's hint
    // while bounding excessive distinct hints to <= 8 per kind.
    let mut single_both_kid = bare_for_kid;
    single_both_kid
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                bob_pub.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();
    single_both_kid
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut single_both_fp = bare_for_fp;
    single_both_fp
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                bob_pub.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();
    single_both_fp
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                carol_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
        )
        .unwrap();

    // Also attach a single incoming legacy cert stuffed with 12 distinct
    // non-primary IssuerKeyIds + 12 distinct non-primary IssuerFingerprints.
    let mut stuffed = make_bare_legacy_carol(30);
    for i in 1..=12u8 {
        let mut kid_bytes = [0x42u8; 8];
        kid_bytes[7] = i;
        let kid = pgp::types::KeyId::new(kid_bytes);
        let mut fp_bytes = [0x55u8; 20];
        fp_bytes[19] = i;
        let fp = pgp::types::Fingerprint::V4(fp_bytes);
        stuffed
            .unhashed_subpacket_push(Subpacket::regular(SubpacketData::IssuerKeyId(kid)).unwrap())
            .unwrap();
        stuffed
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerFingerprint(fp)).unwrap(),
            )
            .unwrap();
    }

    let mut sanitize_update = alice_pub.clone();
    sanitize_update.details.users[0]
        .signatures
        .push(single_both_kid);
    sanitize_update.details.users[0]
        .signatures
        .push(single_both_fp);
    sanitize_update.details.users[0].signatures.push(stuffed);

    let merged_sanitized = parse_pub(
        &merge_keys(
            alice.public_key.as_bytes(),
            &sanitize_update.to_bytes().unwrap(),
        )
        .unwrap(),
    );
    let verified_sanitized = merged_sanitized.details.users[0]
        .signatures
        .iter()
        .filter(|s| {
            s.verify_third_party_certification(
                &alice_pub.primary_key,
                carol_sec.primary_key.public_key(),
                Tag::UserId,
                uid,
            )
            .is_ok()
        })
        .count();
    assert_eq!(
        verified_sanitized, 2,
        "first-seen sanitization must retain Carol's unhashed IssuerKeyId and IssuerFingerprint after Bob's wrong hint"
    );
    let merged_stuffed = merged_sanitized.details.users[0]
        .signatures
        .last()
        .expect("stuffed legacy cert admitted");
    let stuffed_unhashed = &merged_stuffed.config().unwrap().unhashed_subpackets;
    let kept_kids = stuffed_unhashed
        .iter()
        .filter(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)))
        .count();
    let kept_fps = stuffed_unhashed
        .iter()
        .filter(|sp| matches!(sp.data, SubpacketData::IssuerFingerprint(_)))
        .count();
    assert_eq!(
        kept_kids, 8,
        "distinct unhashed third-party IssuerKeyId hints must be bounded at 8, got {kept_kids}"
    );
    assert_eq!(
        kept_fps, 8,
        "distinct unhashed third-party IssuerFingerprint hints must be bounded at 8, got {kept_fps}"
    );
}

/// Reframe the final OpenPGP signature packet of a binary certificate so its
/// packet header uses old-format indeterminate length (`0x80 | (2 << 2) | 3 =
/// 0x8B`), which `rpgp` parses as `PacketLength::Indeterminate` and rejects in
/// `unhashed_subpacket_remove` / `unhashed_subpacket_push`.
fn reframe_trailing_signature_indeterminate(
    cert_bytes: &[u8],
    trailing_sig: &Signature,
) -> Vec<u8> {
    use pgp::packet::PacketTrait as _;
    use pgp::types::PacketLength;

    assert!(
        matches!(
            trailing_sig.packet_header().packet_length(),
            PacketLength::Fixed(_)
        ),
        "test setup: original signature starts with fixed framing"
    );
    let header_bytes = trailing_sig
        .packet_header()
        .to_bytes()
        .expect("serialize trailing sig header");
    let body_bytes = trailing_sig
        .to_bytes()
        .expect("serialize trailing sig body");
    let mut framed = Vec::with_capacity(header_bytes.len() + body_bytes.len());
    framed.extend_from_slice(&header_bytes);
    framed.extend_from_slice(&body_bytes);
    assert!(
        cert_bytes.ends_with(&framed),
        "test setup: cert bytes must end with the framed trailing signature"
    );

    let prefix = &cert_bytes[..cert_bytes.len() - framed.len()];
    let mut reframed = Vec::with_capacity(prefix.len() + 1 + body_bytes.len());
    reframed.extend_from_slice(prefix);
    // Old-format packet header: bit 7 set (0x80), tag 2 (Signature -> 2 << 2),
    // length type 3 (indeterminate length).
    reframed.push(0x80 | (2 << 2) | 3);
    reframed.extend_from_slice(&body_bytes);
    reframed
}

#[test]
fn indeterminate_length_signatures_are_sanitized_and_repaired_on_merge() {
    use pgp::packet::PacketTrait as _;
    use pgp::types::PacketLength;

    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let alice_pub = alice_sec.to_public_key();
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let alice_sign = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = alice_sign.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();

    let valid_backsig = alice_sign
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();

    // Build a valid signing SubkeyBinding whose back-signature lives in the
    // unhashed area (matching legacy / GnuPG-style keys).
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();

    // ------------------------------------------------------------------
    // Case 1: First-seen sanitization of an indeterminate-length incoming
    // signature carrying disallowed unhashed `KeyFlags` + 40 `PolicyURI`s.
    // ------------------------------------------------------------------
    let mut stuffed_binding = bare_binding.clone();
    stuffed_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    stuffed_binding
        .unhashed_subpacket_push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap())
        .unwrap();
    for i in 0..40 {
        stuffed_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://attacker.example/indet/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
    }

    let mut base_without_sign = alice_pub.clone();
    base_without_sign
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);

    let mut incoming_with_stuffed = base_without_sign.clone();
    incoming_with_stuffed
        .public_subkeys
        .push(SignedPublicSubKey::new(
            sign_pub.clone(),
            vec![stuffed_binding.clone()],
        ));
    let incoming_fixed_bytes = incoming_with_stuffed.to_bytes().unwrap();
    let incoming_indet_bytes =
        reframe_trailing_signature_indeterminate(&incoming_fixed_bytes, &stuffed_binding);

    // Confirm rPGP actually parses the trailing signature with indeterminate length.
    let parsed_incoming = parse_pub(&incoming_indet_bytes);
    let parsed_trailing = parsed_incoming
        .public_subkeys
        .last()
        .unwrap()
        .signatures
        .last()
        .unwrap();
    assert_eq!(
        parsed_trailing.packet_header().packet_length(),
        PacketLength::Indeterminate,
        "test setup: incoming trailing signature must parse with Indeterminate length"
    );

    let merged_first_bytes = merge_keys(
        &base_without_sign.to_bytes().unwrap(),
        &incoming_indet_bytes,
    )
    .unwrap();
    let merged_first = parse_pub(&merged_first_bytes);
    let merged_first_sk = merged_first
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("sanitized signing subkey admitted");
    let merged_first_sig = &merged_first_sk.signatures[0];
    assert!(
        matches!(
            merged_first_sig.packet_header().packet_length(),
            PacketLength::Fixed(_)
        ),
        "admitted signature must be normalized to Fixed packet framing"
    );
    let first_unhashed = &merged_first_sig.config().unwrap().unhashed_subpackets;
    assert!(
        !first_unhashed
            .iter()
            .any(|sp| matches!(sp.data, SubpacketData::KeyFlags(_))),
        "disallowed unhashed KeyFlags must be stripped even from indeterminate-length signatures"
    );
    assert!(
        first_unhashed.len() <= 32,
        "indeterminate-length signature must still obey 32-subpacket cap, got {}",
        first_unhashed.len()
    );
    assert!(
        merged_first_sk
            .verify_bindings(&merged_first.primary_key)
            .is_ok(),
        "normalized and sanitized signing subkey binding must verify"
    );

    // ------------------------------------------------------------------
    // Case 2: Duplicate repair of a stored indeterminate-length binding
    // missing its back-signature from a clean duplicate carrying the back-sig.
    // ------------------------------------------------------------------
    let mut stored_indet_key = base_without_sign.clone();
    stored_indet_key
        .public_subkeys
        .push(SignedPublicSubKey::new(
            sign_pub.clone(),
            vec![bare_binding.clone()],
        ));
    let stored_indet_bytes = reframe_trailing_signature_indeterminate(
        &stored_indet_key.to_bytes().unwrap(),
        &bare_binding,
    );
    let parsed_stored = parse_pub(&stored_indet_bytes);
    assert_eq!(
        parsed_stored
            .public_subkeys
            .last()
            .unwrap()
            .signatures
            .last()
            .unwrap()
            .packet_header()
            .packet_length(),
        PacketLength::Indeterminate,
        "test setup: stored binding must parse with Indeterminate length"
    );

    let mut clean_binding = bare_binding;
    clean_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        )
        .unwrap();
    let mut clean_update = base_without_sign;
    clean_update
        .public_subkeys
        .push(SignedPublicSubKey::new(sign_pub, vec![clean_binding]));

    let repaired_bytes =
        merge_keys(&stored_indet_bytes, &clean_update.to_bytes().unwrap()).unwrap();
    let repaired = parse_pub(&repaired_bytes);
    let repaired_sk = repaired
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("repaired signing subkey present");
    let repaired_sig = &repaired_sk.signatures[0];
    assert!(
        matches!(
            repaired_sig.packet_header().packet_length(),
            PacketLength::Fixed(_)
        ),
        "repaired stored signature must be normalized to Fixed packet framing"
    );
    assert!(
        repaired_sk.verify_bindings(&repaired.primary_key).is_ok(),
        "indeterminate-length stored signing binding must be repaired by clean duplicate"
    );
}

#[test]
fn poisoned_base_with_32_matching_issuer_key_ids_repairs_from_clean_duplicate() {
    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let alice_sign = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = alice_sign.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();
    let sign_fp_hex = fp_hex(&sign_fp);

    let valid_backsig = alice_sign
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();

    // Signing binding whose back-signature lives in the unhashed area.
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();

    // Poisoned base: replaces the unhashed back-signature with 32 copies of the
    // matching primary `IssuerKeyId` without changing the signed content.
    let mut poisoned_binding = bare_binding.clone();
    for _ in 0..32 {
        poisoned_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap(),
            )
            .unwrap();
    }

    // Clean update: carries the genuine unhashed back-signature and 1 IssuerKeyId.
    let mut clean_binding = bare_binding;
    clean_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap(),
        )
        .unwrap();
    clean_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        )
        .unwrap();

    // Test both public-key and secret-key merges.
    let mut poisoned_base_pub = alice_sec.to_public_key();
    poisoned_base_pub.public_subkeys[sign_idx].signatures = vec![poisoned_binding.clone()];
    let mut poisoned_base_sec = alice_sec.clone();
    poisoned_base_sec.secret_subkeys[sign_idx].signatures = vec![poisoned_binding];
    let mut clean_update_pub = alice_sec.to_public_key();
    clean_update_pub.public_subkeys[sign_idx].signatures = vec![clean_binding];

    let repaired_pub_bytes = merge_keys(
        &poisoned_base_pub.to_bytes().unwrap(),
        &clean_update_pub.to_bytes().unwrap(),
    )
    .unwrap();
    let repaired_pub_only = parse_pub(&repaired_pub_bytes);
    let repaired_pub_sk = &repaired_pub_only.public_subkeys[sign_idx];
    assert!(
        repaired_pub_sk
            .verify_bindings(&repaired_pub_only.primary_key)
            .is_ok(),
        "public-key merge must repair poisoned base stuffed with 32 matching IssuerKeyIds"
    );
    let pub_unhashed = &repaired_pub_sk.signatures[0]
        .config()
        .unwrap()
        .unhashed_subpackets;
    assert_eq!(
        pub_unhashed
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)))
            .count(),
        1,
        "public-key merge must collapse 32 duplicate matching IssuerKeyIds to 1"
    );
    assert_eq!(
        pub_unhashed
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .count(),
        1,
        "public-key merge must admit the verified back-signature from clean duplicate"
    );

    let repaired_sec_bytes = merge_keys(
        &poisoned_base_sec.to_bytes().unwrap(),
        &clean_update_pub.to_bytes().unwrap(),
    )
    .unwrap();
    let repaired_sec = parse_sec(&repaired_sec_bytes);
    let repaired_pub = repaired_sec.to_public_key();
    let repaired_sk = &repaired_pub.public_subkeys[sign_idx];
    assert!(
        repaired_sk
            .verify_bindings(&repaired_pub.primary_key)
            .is_ok(),
        "clean duplicate must repair poisoned base stuffed with 32 matching IssuerKeyIds"
    );

    let unhashed = &repaired_sk.signatures[0]
        .config()
        .unwrap()
        .unhashed_subpackets;
    let kid_count = unhashed
        .iter()
        .filter(|sp| matches!(sp.data, SubpacketData::IssuerKeyId(_)))
        .count();
    let backsig_count = unhashed
        .iter()
        .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
        .count();
    assert_eq!(
        kid_count, 1,
        "32 duplicate matching IssuerKeyIds must collapse to 1, got {kid_count}"
    );
    assert_eq!(
        backsig_count, 1,
        "verified back-signature from clean duplicate must be admitted, got {backsig_count}"
    );

    // Renewal on the repaired secret key must succeed as well.
    let new_expiry = jiff::Timestamp::now()
        .checked_add(jiff::Span::new().hours(24 * 365))
        .unwrap();
    update_subkeys_expiry(&repaired_sec_bytes, &[sign_fp_hex.as_str()], new_expiry, "")
        .expect("renewing repaired signing subkey must succeed");
}

/// Reframe the final OpenPGP signature packet of a binary certificate using an
/// old-format fixed-length header (`0x88` for 1-octet length `< 256`, `0x89`
/// for 2-octet length `< 65536`). `rpgp` 0.23.x's `unhashed_subpacket_push` /
/// `unhashed_subpacket_remove` update the fixed length without updating
/// `OldPacketHeader::length_type`, so mutating across the 256-byte boundary
/// corrupts the wire packet unless the framing is normalized to new-format.
fn reframe_trailing_signature_old_fixed(cert_bytes: &[u8], trailing_sig: &Signature) -> Vec<u8> {
    use pgp::packet::PacketTrait as _;

    let header_bytes = trailing_sig
        .packet_header()
        .to_bytes()
        .expect("serialize trailing sig header");
    let body_bytes = trailing_sig
        .to_bytes()
        .expect("serialize trailing sig body");
    let mut framed = Vec::with_capacity(header_bytes.len() + body_bytes.len());
    framed.extend_from_slice(&header_bytes);
    framed.extend_from_slice(&body_bytes);
    assert!(
        cert_bytes.ends_with(&framed),
        "test setup: cert bytes must end with the framed trailing signature"
    );

    let prefix = &cert_bytes[..cert_bytes.len() - framed.len()];
    let mut reframed = Vec::with_capacity(prefix.len() + 3 + body_bytes.len());
    reframed.extend_from_slice(prefix);
    if body_bytes.len() < 256 {
        // Old-format tag 2, length_type 0 (1-octet length)
        reframed.push(0x80 | (2 << 2));
        reframed.push(body_bytes.len() as u8);
    } else {
        // Old-format tag 2, length_type 1 (2-octet length)
        reframed.push(0x80 | (2 << 2) | 1);
        reframed.extend_from_slice(&(body_bytes.len() as u16).to_be_bytes());
    }
    reframed.extend_from_slice(&body_bytes);
    reframed
}

#[test]
fn old_format_fixed_length_signatures_crossing_256_bytes_do_not_corrupt_wire_output() {
    use pgp::packet::{PacketHeader, PacketTrait as _};
    use pgp::types::PacketLength;

    let alice = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let alice_sec = parse_sec(&alice.secret_key);
    let alice_pub = alice_sec.to_public_key();
    let primary = &alice_sec.primary_key;

    let sign_idx = alice_sec
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let alice_sign = &alice_sec.secret_subkeys[sign_idx];
    let sign_pub = alice_sign.key.public_key().clone();
    let sign_fp = sign_pub.fingerprint();

    let valid_backsig = alice_sign
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();
    assert!(
        bare_binding.to_bytes().unwrap().len() < 256,
        "test setup: bare Ed25519 binding must start under 256 bytes to exercise 1-byte old-format growth"
    );

    // Case 1: Old-format 1-octet fixed-length base (< 256 bytes) repaired by
    // appending an unhashed back-signature + PolicyURI so its length grows > 256.
    let mut base_pub = alice_pub.clone();
    base_pub
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);
    base_pub.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub.clone(),
        vec![bare_binding.clone()],
    ));
    let base_bytes = base_pub.to_bytes().unwrap();
    let old_1byte_base = reframe_trailing_signature_old_fixed(&base_bytes, &bare_binding);

    let mut clean_binding = bare_binding.clone();
    clean_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    clean_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://example.org/{}",
                "a".repeat(120)
            )))
            .unwrap(),
        )
        .unwrap();
    assert!(
        clean_binding.to_bytes().unwrap().len() >= 256,
        "test setup: repaired binding must cross the 256-byte boundary"
    );
    let mut clean_update = alice_pub.clone();
    clean_update
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);
    clean_update.public_subkeys.push(SignedPublicSubKey::new(
        sign_pub.clone(),
        vec![clean_binding],
    ));

    let repaired_bytes = merge_keys(&old_1byte_base, &clean_update.to_bytes().unwrap()).unwrap();
    // Must re-parse cleanly (without rpgp old-format length_type corruption!).
    let repaired = parse_pub(&repaired_bytes);
    let repaired_sk = repaired
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("repaired signing subkey present");
    assert!(
        matches!(
            repaired_sk.signatures[0].packet_header(),
            PacketHeader::New {
                length: PacketLength::Fixed(_),
                ..
            }
        ),
        "repaired old-format fixed signature must be normalized to New/Fixed framing"
    );
    assert!(
        repaired_sk.verify_bindings(&repaired.primary_key).is_ok(),
        "repaired old-format fixed signing subkey must verify cleanly after round-trip parse"
    );

    // Case 2: Old-format 2-octet fixed-length incoming signature (> 256 bytes
    // due to disallowed unhashed KeyFlags + oversized PolicyURI) shrinking
    // below 256 bytes during first-seen sanitization.
    let mut stuffed_binding = bare_binding;
    stuffed_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        )
        .unwrap();
    stuffed_binding
        .unhashed_subpacket_push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap())
        .unwrap();
    stuffed_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://attacker.example/{}",
                "b".repeat(17 * 1024)
            )))
            .unwrap(),
        )
        .unwrap();
    assert!(stuffed_binding.to_bytes().unwrap().len() >= 256);

    let mut base_without_sign = alice_pub.clone();
    base_without_sign
        .public_subkeys
        .retain(|sk| sk.fingerprint() != sign_fp);
    let mut update_with_stuffed = base_without_sign.clone();
    update_with_stuffed
        .public_subkeys
        .push(SignedPublicSubKey::new(
            sign_pub,
            vec![stuffed_binding.clone()],
        ));
    let old_2byte_update = reframe_trailing_signature_old_fixed(
        &update_with_stuffed.to_bytes().unwrap(),
        &stuffed_binding,
    );

    let sanitized_bytes =
        merge_keys(&base_without_sign.to_bytes().unwrap(), &old_2byte_update).unwrap();
    let sanitized = parse_pub(&sanitized_bytes);
    let sanitized_sk = sanitized
        .public_subkeys
        .iter()
        .find(|sk| sk.fingerprint() == sign_fp)
        .expect("sanitized signing subkey present");
    assert!(
        sanitized_sk.verify_bindings(&sanitized.primary_key).is_ok(),
        "sanitized old-format 2-byte fixed signature must re-parse and verify cleanly"
    );
}
