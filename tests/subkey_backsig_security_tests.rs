//! Security regression tests for F-01: signing-subkey primary-key binding
//! back-signature (type 0x19) verification across V4, V6, and PQC keys.
//!
//! Per RFC 4880 §5.2.3.26 / RFC 9580 §5.2.3.34, any `SubkeyBinding` (0x18)
//! granting `KeyFlags::sign` MUST carry a cryptographically verified embedded
//! Primary Key Binding Signature (0x19) signed by the subkey over
//! `(primary || subkey)`. Without it, an attacker can attach a victim's public
//! signing subkey to the attacker's own certificate and cause the victim's real
//! signatures to verify as coming from the attacker.

use pgp::composed::{
    Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey,
};
use pgp::packet::{
    KeyFlags, PublicKey, PublicSubkey, SecretKey, SecretSubkey, Signature, SignatureConfig,
    SignatureType, Subpacket, SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, Timestamp};
use rand::rng;

use wecanencrypt::{
    create_key, create_key_v6, decrypt_and_verify, encrypt_bytes, encrypt_bytes_to_multiple,
    encrypt_bytes_to_multiple_with_hidden, get_available_authentication_subkeys,
    get_available_encryption_subkeys, get_available_signing_subkeys, get_signing_pubkey,
    get_ssh_pubkey, has_available_signing_subkey, parse_key_bytes, sign_and_encrypt_to_multiple,
    sign_and_encrypt_to_multiple_with_hidden, sign_bytes, sign_bytes_cleartext,
    sign_bytes_detached, ssh_sign_raw, update_subkeys_expiry, verify_and_extract_bytes,
    verify_bytes, verify_bytes_detached, CipherSuite, DecryptVerifySignature, Error, KeyType,
    SshHashAlgorithm, SubkeyFlags,
};

const PW: &str = "";

#[test]
fn encryption_backsig_budget_is_shared_across_recipients_and_signer() {
    let signer = create_key(
        PW,
        &["Signer <signer@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::signing_only(),
        false,
        true,
    )
    .unwrap();
    let signer_secret = parse_secret(&signer.secret_key);
    let signer_subkey = find_signing_subkey(&signer_secret);

    for mut recipient in [
        parse_secret(
            &create_key(
                PW,
                &["Recipient <recipient@example.org>"],
                CipherSuite::Rsa2k,
                None,
                None,
                None,
                SubkeyFlags::encryption_only(),
                false,
                true,
            )
            .unwrap()
            .secret_key,
        ),
        parse_secret(
            &create_key_v6(
                PW,
                &["Recipient V6 <recipient-v6@example.org>"],
                CipherSuite::Rsa2k,
                None,
                None,
                None,
                SubkeyFlags::encryption_only(),
                false,
                false,
            )
            .unwrap()
            .secret_key,
        ),
    ] {
        let now = Timestamp::now().as_secs();
        let encryption_subkey = &recipient.secret_subkeys[0].key;
        let valid =
            make_primary_key_binding(encryption_subkey, recipient.primary_key.public_key(), now);
        let bogus =
            make_primary_key_binding(&signer_subkey.key, recipient.primary_key.public_key(), now);
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        flags.set_encrypt_comms(true);
        let binding = sign_subkey_binding_custom(
            &recipient.primary_key,
            encryption_subkey.public_key(),
            now,
            flags,
            std::iter::repeat_n(bogus, 31)
                .chain(std::iter::once(valid))
                .collect(),
            vec![],
        );
        recipient.secret_subkeys[0].signatures = vec![binding];
        let public = recipient.to_public_key().to_bytes().unwrap();

        assert!(encrypt_bytes(&public, b"one recipient", false).is_ok());
        assert!(matches!(
            encrypt_bytes_to_multiple(&[&public, &public], b"two recipients", false),
            Err(Error::NoEncryptionSubkey)
        ));
        assert!(matches!(
            encrypt_bytes_to_multiple_with_hidden(&[&public], &[&public], b"two lists", false),
            Err(Error::NoEncryptionSubkey)
        ));
        assert!(matches!(
            sign_and_encrypt_to_multiple(
                &signer.secret_key,
                PW,
                &[&public],
                b"signed message",
                false,
            ),
            Err(Error::NoSigningSubkey)
        ));
        assert!(matches!(
            sign_and_encrypt_to_multiple_with_hidden(
                &signer.secret_key,
                PW,
                &[],
                &[&public],
                b"signed hidden message",
                false,
            ),
            Err(Error::NoSigningSubkey)
        ));
    }
}

#[test]
fn signing_only_rsa_subkey_does_not_spend_encryption_or_authentication_budget() {
    for mut key in [
        parse_secret(
            &create_key(
                PW,
                &["RSA V4 <rsa-v4@example.org>"],
                CipherSuite::Rsa2k,
                None,
                None,
                None,
                SubkeyFlags::all(),
                false,
                true,
            )
            .unwrap()
            .secret_key,
        ),
        parse_secret(
            &create_key_v6(
                PW,
                &["RSA V6 <rsa-v6@example.org>"],
                CipherSuite::Rsa2k,
                None,
                None,
                None,
                SubkeyFlags::all(),
                false,
                false,
            )
            .unwrap()
            .secret_key,
        ),
    ] {
        let mut signing = key
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures[0].key_flags().sign())
            .unwrap()
            .clone();
        let mut encryption = key
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures[0].key_flags().encrypt_comms())
            .unwrap()
            .clone();
        let mut authentication = key
            .secret_subkeys
            .iter()
            .find(|sub| sub.signatures[0].key_flags().authentication())
            .unwrap()
            .clone();
        let now = Timestamp::now().as_secs();
        let encryption_backsig =
            make_primary_key_binding(&encryption.key, key.primary_key.public_key(), now);
        let authentication_backsig =
            make_primary_key_binding(&authentication.key, key.primary_key.public_key(), now);

        let mut signing_flags = KeyFlags::default();
        signing_flags.set_sign(true);
        signing.signatures = vec![sign_subkey_binding_custom(
            &key.primary_key,
            signing.key.public_key(),
            now,
            signing_flags,
            std::iter::repeat_n(encryption_backsig.clone(), 32).collect(),
            vec![],
        )];

        let mut encryption_flags = KeyFlags::default();
        encryption_flags.set_sign(true);
        encryption_flags.set_encrypt_comms(true);
        encryption.signatures = vec![sign_subkey_binding_custom(
            &key.primary_key,
            encryption.key.public_key(),
            now,
            encryption_flags,
            vec![encryption_backsig],
            vec![],
        )];

        let mut authentication_flags = KeyFlags::default();
        authentication_flags.set_sign(true);
        authentication_flags.set_authentication(true);
        authentication.signatures = vec![sign_subkey_binding_custom(
            &key.primary_key,
            authentication.key.public_key(),
            now,
            authentication_flags,
            vec![authentication_backsig],
            vec![],
        )];

        let encryption_fp = hex::encode_upper(encryption.key.fingerprint().as_bytes());
        let authentication_fp = hex::encode_upper(authentication.key.fingerprint().as_bytes());
        key.secret_subkeys = vec![signing, encryption, authentication];
        let public = key.to_public_key().to_bytes().unwrap();
        let secret = key.to_bytes().unwrap();

        assert!(encrypt_bytes(&public, b"eligible dual-use subkey", false).is_ok());
        assert!(get_available_encryption_subkeys(&public)
            .unwrap()
            .iter()
            .any(|sub| sub.fingerprint == encryption_fp));
        assert!(get_available_authentication_subkeys(&public)
            .unwrap()
            .iter()
            .any(|sub| sub.fingerprint == authentication_fp));
        assert!(get_ssh_pubkey(&public, None).is_ok());
        assert!(ssh_sign_raw(&secret, b"ssh challenge", PW, SshHashAlgorithm::Sha256).is_ok());
    }
}

fn parse_secret(bytes: &[u8]) -> SignedSecretKey {
    SignedSecretKey::from_bytes(bytes).expect("parse secret key")
}

fn find_signing_subkey(key: &SignedSecretKey) -> &pgp::composed::SignedSecretSubKey {
    key.secret_subkeys
        .iter()
        .find(|sk| {
            sk.signatures.iter().any(|sig| {
                sig.typ() == Some(SignatureType::SubkeyBinding) && sig.key_flags().sign()
            })
        })
        .expect("expected signing subkey")
}

fn sign_subkey_binding_custom(
    primary: &SecretKey,
    subkey_pub: &PublicSubkey,
    created: u32,
    flags: KeyFlags,
    hashed_embedded: Vec<Signature>,
    unhashed_embedded: Vec<Signature>,
) -> Signature {
    let mut cfg =
        SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyBinding).unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    for backsig in hashed_embedded {
        cfg.hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig))).unwrap());
    }
    for backsig in unhashed_embedded {
        cfg.unhashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig))).unwrap());
    }
    cfg.sign_subkey_binding(
        primary,
        primary.public_key(),
        &Password::from(PW),
        subkey_pub,
    )
    .unwrap()
}

fn make_primary_key_binding(
    signer_subkey: &SecretSubkey,
    target_primary: &PublicKey,
    created: u32,
) -> Signature {
    let mut cfg =
        SignatureConfig::from_key(&mut rng(), signer_subkey, SignatureType::KeyBinding).unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            signer_subkey.fingerprint(),
        ))
        .unwrap(),
    ];
    cfg.sign_primary_key_binding(
        signer_subkey,
        signer_subkey.public_key(),
        &Password::from(PW),
        target_primary,
    )
    .unwrap()
}

fn extract_first_backsig(binding: &Signature) -> Signature {
    binding
        .config()
        .unwrap()
        .hashed_subpackets()
        .chain(binding.config().unwrap().unhashed_subpackets())
        .find_map(|sp| match &sp.data {
            SubpacketData::EmbeddedSignature(bs) => Some((**bs).clone()),
            _ => None,
        })
        .expect("binding should carry a back-signature")
}

/// Build a spoofed certificate where `mallory` attaches `victim_subkey` with
/// `flags` and the provided embedded back-signatures (empty = missing backsig).
fn build_spoofed_cert(
    mallory: &SignedSecretKey,
    victim_subkey: &PublicSubkey,
    flags: KeyFlags,
    hashed_backsigs: Vec<Signature>,
    unhashed_backsigs: Vec<Signature>,
) -> Vec<u8> {
    let mut mallory_pub: SignedPublicKey = mallory.to_public_key();
    let now = Timestamp::now().as_secs();
    let spoof_binding = sign_subkey_binding_custom(
        &mallory.primary_key,
        victim_subkey,
        now,
        flags,
        hashed_backsigs,
        unhashed_backsigs,
    );
    mallory_pub.public_subkeys.push(SignedPublicSubKey::new(
        victim_subkey.clone(),
        vec![spoof_binding],
    ));
    mallory_pub.to_bytes().unwrap()
}

/// Shared assertion helper verifying that a spoofed certificate attaching
/// Alice's signing subkey cannot verify Alice's signatures or advertise
/// Alice's subkey as a valid signing key on any path.
fn assert_spoofed_cert_rejected(
    alice_pub_bytes: &[u8],
    alice_sec_bytes: &[u8],
    bob_sec_bytes: &[u8],
    bob_pub_bytes: &[u8],
    spoof_cert_bytes: &[u8],
    alice_sign_subkey_fp: &str,
) {
    let msg = b"authentic message signed by alice";

    let detached = sign_bytes_detached(alice_sec_bytes, msg, PW).unwrap();
    let inline = sign_bytes(alice_sec_bytes, msg, PW).unwrap();
    let cleartext = sign_bytes_cleartext(alice_sec_bytes, msg, PW).unwrap();
    let encrypted =
        sign_and_encrypt_to_multiple(alice_sec_bytes, PW, &[bob_pub_bytes], msg, false).unwrap();

    // Sanity check: Alice's genuine certificate verifies on every path.
    assert!(verify_bytes_detached(alice_pub_bytes, msg, detached.as_bytes()).unwrap());
    assert!(verify_bytes(alice_pub_bytes, &inline).unwrap());
    assert_eq!(
        verify_and_extract_bytes(alice_pub_bytes, &inline).unwrap(),
        msg
    );
    assert!(verify_bytes(alice_pub_bytes, &cleartext).unwrap());
    let alice_dv = decrypt_and_verify(bob_sec_bytes, &encrypted, PW, |_| {
        Some(alice_pub_bytes.to_vec())
    })
    .unwrap();
    assert_eq!(
        alice_dv.signature,
        DecryptVerifySignature::Good {
            verifier_fingerprint: alice_sign_subkey_fp.to_string(),
        }
    );

    // Every verification path MUST reject the spoofed certificate.
    assert!(
        !verify_bytes_detached(spoof_cert_bytes, msg, detached.as_bytes()).unwrap(),
        "detached verification must reject spoofed signing subkey without valid back-signature"
    );
    assert!(
        !verify_bytes(spoof_cert_bytes, &inline).unwrap(),
        "inline verification must reject spoofed signing subkey without valid back-signature"
    );
    assert!(
        verify_and_extract_bytes(spoof_cert_bytes, &inline).is_err(),
        "verify_and_extract_bytes must reject spoofed signing subkey"
    );
    assert!(
        !verify_bytes(spoof_cert_bytes, &cleartext).unwrap(),
        "cleartext verification must reject spoofed signing subkey"
    );
    let spoof_dv = decrypt_and_verify(bob_sec_bytes, &encrypted, PW, |_| {
        Some(spoof_cert_bytes.to_vec())
    })
    .unwrap();
    assert_eq!(
        spoof_dv.signature,
        DecryptVerifySignature::Bad,
        "decrypt_and_verify must report Bad (never Good) for spoofed signing subkey"
    );

    // Key inspection & SSH signing-key export MUST NOT expose the spoofed signing subkey.
    assert!(
        get_available_signing_subkeys(spoof_cert_bytes)
            .unwrap()
            .is_empty(),
        "get_available_signing_subkeys must exclude spoofed signing subkey"
    );
    assert!(
        !has_available_signing_subkey(spoof_cert_bytes).unwrap(),
        "has_available_signing_subkey must be false for spoofed signing subkey"
    );
    assert!(
        get_signing_pubkey(spoof_cert_bytes).is_err(),
        "get_signing_pubkey must reject spoofed signing subkey when primary cannot sign"
    );

    let info_live = parse_key_bytes(spoof_cert_bytes, false).unwrap();
    assert!(
        !info_live
            .subkeys
            .iter()
            .any(|sk| sk.fingerprint == alice_sign_subkey_fp),
        "parse_key_bytes(allow_expired=false) must omit spoofed signing subkey"
    );
    let info_all = parse_key_bytes(spoof_cert_bytes, true).unwrap();
    if let Some(sk) = info_all
        .subkeys
        .iter()
        .find(|sk| sk.fingerprint == alice_sign_subkey_fp)
    {
        assert_eq!(
            sk.key_type,
            KeyType::Unknown,
            "parse_key_bytes(allow_expired=true) must never classify spoofed subkey as Signing"
        );
    }
}

#[test]
fn f01_v4_cross_key_signing_subkey_spoofing_missing_and_forged_backsigs() {
    let alice = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        PW,
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    // Mallory's primary cannot sign, so get_signing_pubkey cannot fall back to it.
    let mallory = create_key(
        PW,
        &["Mallory <mallory@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        true,
    )
    .unwrap();
    let mallory_helper = create_key(
        PW,
        &["Mallory Helper <helper@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();

    let alice_sec = parse_secret(&alice.secret_key);
    let mallory_sec = parse_secret(&mallory.secret_key);
    let helper_sec = parse_secret(&mallory_helper.secret_key);

    let alice_sign_sub = find_signing_subkey(&alice_sec);
    let alice_sign_pub = alice_sign_sub.key.public_key();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    // 1. Missing back-signature completely.
    let spoof_missing = build_spoofed_cert(
        &mallory_sec,
        alice_sign_pub,
        sign_only.clone(),
        vec![],
        vec![],
    );
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_missing,
        &alice_sign_fp,
    );

    // 2. Dual-use flags (sign + encrypt) without back-signature must also be rejected.
    let mut dual_flags = KeyFlags::default();
    dual_flags.set_sign(true);
    dual_flags.set_encrypt_comms(true);
    let spoof_dual = build_spoofed_cert(&mallory_sec, alice_sign_pub, dual_flags, vec![], vec![]);
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_dual,
        &alice_sign_fp,
    );

    // 3. Replayed original back-signature from Alice's cert (signed over P_alice || S_alice, NOT P_mallory || S_alice).
    let alice_orig_backsig = extract_first_backsig(&alice_sign_sub.signatures[0]);
    let spoof_replayed = build_spoofed_cert(
        &mallory_sec,
        alice_sign_pub,
        sign_only.clone(),
        vec![alice_orig_backsig],
        vec![],
    );
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_replayed,
        &alice_sign_fp,
    );

    // 4. Forged back-signature signed by Mallory's own subkey (wrong signing key).
    let helper_sign_sub = find_signing_subkey(&helper_sec);
    let forged_backsig = make_primary_key_binding(
        &helper_sign_sub.key,
        mallory_sec.primary_key.public_key(),
        Timestamp::now().as_secs(),
    );
    let spoof_forged = build_spoofed_cert(
        &mallory_sec,
        alice_sign_pub,
        sign_only,
        vec![],
        vec![forged_backsig],
    );
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_forged,
        &alice_sign_fp,
    );
}

#[test]
fn f01_v6_cross_key_signing_subkey_spoofing_rejected() {
    let alice = create_key_v6(
        PW,
        &["Alice V6 <alice-v6@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        false,
    )
    .unwrap();
    let bob = create_key_v6(
        PW,
        &["Bob V6 <bob-v6@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();
    let mallory = create_key_v6(
        PW,
        &["Mallory V6 <mallory-v6@example.org>"],
        CipherSuite::Cv25519Modern,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();

    let alice_sec = parse_secret(&alice.secret_key);
    let mallory_sec = parse_secret(&mallory.secret_key);
    let alice_sign_sub = find_signing_subkey(&alice_sec);
    let alice_sign_pub = alice_sign_sub.key.public_key();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    let spoof_missing = build_spoofed_cert(&mallory_sec, alice_sign_pub, sign_only, vec![], vec![]);
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_missing,
        &alice_sign_fp,
    );
}

#[cfg(feature = "pqc")]
#[test]
fn f01_pqc_v6_cross_key_signing_subkey_spoofing_rejected() {
    let alice = create_key_v6(
        PW,
        &["Alice PQC <alice-pqc@example.org>"],
        CipherSuite::MlDsa65Ed25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        false,
    )
    .unwrap();
    let bob = create_key_v6(
        PW,
        &["Bob PQC <bob-pqc@example.org>"],
        CipherSuite::MlDsa65Ed25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();
    let mallory = create_key_v6(
        PW,
        &["Mallory PQC <mallory-pqc@example.org>"],
        CipherSuite::MlDsa65Ed25519,
        None,
        None,
        None,
        SubkeyFlags::encryption_only(),
        false,
        false,
    )
    .unwrap();

    let alice_sec = parse_secret(&alice.secret_key);
    let mallory_sec = parse_secret(&mallory.secret_key);
    let alice_sign_sub = find_signing_subkey(&alice_sec);
    let alice_sign_pub = alice_sign_sub.key.public_key();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    let spoof_missing = build_spoofed_cert(&mallory_sec, alice_sign_pub, sign_only, vec![], vec![]);
    assert_spoofed_cert_rejected(
        alice.public_key.as_bytes(),
        &alice.secret_key,
        &bob.secret_key,
        bob.public_key.as_bytes(),
        &spoof_missing,
        &alice_sign_fp,
    );
}

#[test]
fn f01_invalid_earlier_embedded_sig_does_not_shadow_valid_backsig_and_budget_fails_closed() {
    let alice = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        PW,
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();

    let alice_sec = parse_secret(&alice.secret_key);
    let bob_sec = parse_secret(&bob.secret_key);
    let alice_sign_sub = find_signing_subkey(&alice_sec);
    let alice_sign_pub = alice_sign_sub.key.public_key();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());
    let valid_backsig = extract_first_backsig(&alice_sign_sub.signatures[0]);

    let bob_sign_sub = find_signing_subkey(&bob_sec);
    let bogus_backsig = make_primary_key_binding(
        &bob_sign_sub.key,
        alice_sec.primary_key.public_key(),
        Timestamp::now().as_secs(),
    );

    let msg = b"message with shadowed backsig";
    let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();
    let inline = sign_bytes(&alice.secret_key, msg, PW).unwrap();
    let encrypted = sign_and_encrypt_to_multiple(
        &alice.secret_key,
        PW,
        &[bob.public_key.as_bytes()],
        msg,
        false,
    )
    .unwrap();

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    // 1. Invalid earlier hashed EmbeddedSignature followed by valid unhashed back-signature:
    //    MUST still verify (defeats first-match shadowing).
    let mut cert_shadowed: SignedPublicKey = alice_sec.to_public_key();
    let now = Timestamp::now().as_secs();
    let shadowed_binding = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        alice_sign_pub,
        now,
        sign_only.clone(),
        vec![bogus_backsig.clone()],
        vec![valid_backsig.clone()],
    );
    for sk in &mut cert_shadowed.public_subkeys {
        if sk.key == *alice_sign_pub {
            sk.signatures = vec![shadowed_binding.clone()];
        }
    }
    let shadowed_bytes = cert_shadowed.to_bytes().unwrap();

    assert!(verify_bytes_detached(&shadowed_bytes, msg, detached.as_bytes()).unwrap());
    assert!(verify_bytes(&shadowed_bytes, &inline).unwrap());
    assert_eq!(
        decrypt_and_verify(&bob.secret_key, &encrypted, PW, |_| {
            Some(shadowed_bytes.clone())
        })
        .unwrap()
        .signature,
        DecryptVerifySignature::Good {
            verifier_fingerprint: alice_sign_fp.clone(),
        }
    );
    assert!(has_available_signing_subkey(&shadowed_bytes).unwrap());
    assert!(get_signing_pubkey(&shadowed_bytes).is_ok());

    // 2. Flooded with 33 bogus unhashed EmbeddedSignatures ahead of the valid back-signature:
    //    Exceeds MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS (32) and MUST fail closed.
    let mut flooded_unhashed = vec![bogus_backsig; 33];
    flooded_unhashed.push(valid_backsig);
    let mut cert_flooded: SignedPublicKey = alice_sec.to_public_key();
    let flooded_binding = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        alice_sign_pub,
        now,
        sign_only,
        vec![],
        flooded_unhashed,
    );
    for sk in &mut cert_flooded.public_subkeys {
        if sk.key == *alice_sign_pub {
            sk.signatures = vec![flooded_binding.clone()];
        }
    }
    let flooded_bytes = cert_flooded.to_bytes().unwrap();

    assert!(!verify_bytes_detached(&flooded_bytes, msg, detached.as_bytes()).unwrap());
    assert!(!verify_bytes(&flooded_bytes, &inline).unwrap());
    assert_eq!(
        decrypt_and_verify(&bob.secret_key, &encrypted, PW, |_| {
            Some(flooded_bytes.clone())
        })
        .unwrap()
        .signature,
        DecryptVerifySignature::Bad
    );
    assert!(!has_available_signing_subkey(&flooded_bytes).unwrap());
    assert!(get_signing_pubkey(&flooded_bytes).is_err());
}

#[test]
fn f01_newer_binding_missing_backsig_cannot_fall_back_to_older_binding_and_blocks_signing_and_renewal(
) {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
    let alice = create_key(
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
    .unwrap();
    let msg = b"signed before binding stripped";
    let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();

    let mut alice_sec = parse_secret(&alice.secret_key);
    let sign_sub = find_signing_subkey(&alice_sec);
    let alice_sign_pub = sign_sub.key.public_key().clone();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    // Replace the original binding with a valid older binding (now - 60) with
    // back-signature, then append a newer live binding (now) WITHOUT a back-sig.
    let older_backsig = make_primary_key_binding(
        &sign_sub.key,
        alice_sec.primary_key.public_key(),
        now_secs - 60,
    );
    let older_with_backsig = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &alice_sign_pub,
        now_secs - 60,
        sign_only.clone(),
        vec![older_backsig],
        vec![],
    );
    let newer_no_backsig = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &alice_sign_pub,
        now_secs,
        sign_only,
        vec![],
        vec![],
    );
    for sk in &mut alice_sec.secret_subkeys {
        if sk.key.public_key() == &alice_sign_pub {
            sk.signatures = vec![older_with_backsig.clone(), newer_no_backsig.clone()];
        }
    }

    let broken_sec_bytes = alice_sec.to_bytes().unwrap();
    let broken_pub_bytes = alice_sec.to_public_key().to_bytes().unwrap();

    // Older binding must NOT supply the missing back-signature for the newer binding.
    assert!(!verify_bytes_detached(&broken_pub_bytes, msg, detached.as_bytes()).unwrap());
    assert!(!has_available_signing_subkey(&broken_pub_bytes).unwrap());
    assert!(get_signing_pubkey(&broken_pub_bytes).is_err());

    // Software signing must refuse to use a signing subkey whose latest binding lacks a back-sig
    // (and primary cannot sign here, so signing fails cleanly).
    assert!(
        sign_bytes_detached(&broken_sec_bytes, msg, PW).is_err(),
        "software signing must reject signing subkey missing valid back-signature"
    );

    // Expiry renewal must refuse to mint a new signing binding without a verified back-signature.
    let future_expiry = jiff::Timestamp::now()
        .checked_add(jiff::Span::new().hours(24))
        .unwrap();
    assert!(
        update_subkeys_expiry(&broken_sec_bytes, &[&alice_sign_fp], future_expiry, PW).is_err(),
        "update_subkeys_expiry must refuse to renew a signing subkey lacking a back-signature"
    );
}

#[test]
fn split_duplicate_subkey_packets_use_latest_binding_in_both_orders() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
    for alice in [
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
        .unwrap(),
        create_key_v6(
            PW,
            &["Alice V6 <alice-v6@example.org>"],
            CipherSuite::Cv25519Modern,
            Some(created),
            None,
            None,
            SubkeyFlags::all(),
            false,
            false,
        )
        .unwrap(),
    ] {
        let msg = b"signed before split binding";
        let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();
        let mut alice_sec = parse_secret(&alice.secret_key);
        let sign_sub_key = find_signing_subkey(&alice_sec).key.clone();
        let subkey_pub = sign_sub_key.public_key().clone();
        let subkey_fp = hex::encode_upper(subkey_pub.fingerprint().as_bytes());
        let mut sign_only = KeyFlags::default();
        sign_only.set_sign(true);
        let older_backsig = make_primary_key_binding(
            &sign_sub_key,
            alice_sec.primary_key.public_key(),
            now_secs - 60,
        );
        let older = sign_subkey_binding_custom(
            &alice_sec.primary_key,
            &subkey_pub,
            now_secs - 60,
            sign_only.clone(),
            vec![older_backsig],
            vec![],
        );
        for sk in &mut alice_sec.secret_subkeys {
            if sk.key.public_key() == &subkey_pub {
                sk.signatures = vec![older.clone()];
            }
        }
        let newer = sign_subkey_binding_custom(
            &alice_sec.primary_key,
            &subkey_pub,
            now_secs,
            sign_only,
            vec![],
            vec![],
        );

        for newer_first in [false, true] {
            let mut secret = alice_sec.clone();
            let duplicate = SignedSecretSubKey::new(sign_sub_key.clone(), vec![newer.clone()]);
            if newer_first {
                secret.secret_subkeys.insert(0, duplicate);
            } else {
                secret.secret_subkeys.push(duplicate);
            }
            let secret_bytes = secret.to_bytes().unwrap();
            let public_bytes = secret.to_public_key().to_bytes().unwrap();

            assert!(!verify_bytes_detached(&public_bytes, msg, detached.as_bytes()).unwrap());
            assert!(!has_available_signing_subkey(&public_bytes).unwrap());
            assert!(get_signing_pubkey(&public_bytes).is_err());
            assert!(sign_bytes_detached(&secret_bytes, msg, PW).is_err());
            let future = jiff::Timestamp::now()
                .checked_add(jiff::Span::new().hours(24))
                .unwrap();
            assert!(update_subkeys_expiry(&secret_bytes, &[&subkey_fp], future, PW).is_err());

            #[cfg(feature = "card")]
            {
                let err = wecanencrypt::card::upload_subkey_by_fingerprint(
                    &secret_bytes,
                    PW.as_bytes(),
                    &subkey_fp,
                    wecanencrypt::card::CardKeySlot::Signing,
                    b"12345678",
                    None,
                )
                .unwrap_err();
                assert!(err.to_string().contains("Subkey has no usable binding"));
            }

            #[cfg(feature = "keystore")]
            {
                let store = wecanencrypt::KeyStore::open_in_memory().unwrap();
                store.import_key(&public_bytes).unwrap();
                assert!(store
                    .find_by_subkey_fingerprint(&subkey_fp)
                    .unwrap()
                    .is_none());
            }
        }
    }
}

#[test]
fn legacy_backsig_with_poisoned_unhashed_issuer_still_verifies() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
    let alice = create_key(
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
    .unwrap();
    let msg = b"legacy unhashed issuer";
    let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();
    let alice_sec = parse_secret(&alice.secret_key);
    let sign_sub = find_signing_subkey(&alice_sec);
    let subkey_pub = sign_sub.key.public_key().clone();
    #[cfg(feature = "keystore")]
    let subkey_fp = hex::encode_upper(subkey_pub.fingerprint().as_bytes());
    let mut cfg =
        SignatureConfig::from_key(&mut rng(), &sign_sub.key, SignatureType::KeyBinding).unwrap();
    cfg.hashed_subpackets =
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                now_secs - 10,
            )))
            .unwrap(),
        ];
    cfg.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(sign_sub.key.legacy_key_id())).unwrap()];
    let mut backsig = cfg
        .sign_primary_key_binding(
            &sign_sub.key,
            &subkey_pub,
            &Password::from(PW),
            alice_sec.primary_key.public_key(),
        )
        .unwrap();
    backsig.unhashed_subpacket_remove(0).unwrap();
    backsig
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                alice_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);
    let binding = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &subkey_pub,
        now_secs,
        sign_only,
        vec![backsig],
        vec![],
    );
    let mut public = alice_sec.to_public_key();
    let signing = public
        .public_subkeys
        .iter_mut()
        .find(|sk| sk.key == subkey_pub)
        .unwrap();
    signing.signatures = vec![binding];
    let bytes = public.to_bytes().unwrap();

    assert!(verify_bytes_detached(&bytes, msg, detached.as_bytes()).unwrap());
    assert!(has_available_signing_subkey(&bytes).unwrap());
    #[cfg(feature = "keystore")]
    {
        let store = wecanencrypt::KeyStore::open_in_memory().unwrap();
        store.import_key(&bytes).unwrap();
        assert!(store
            .find_by_subkey_fingerprint(&subkey_fp)
            .unwrap()
            .is_some());
    }
}

#[test]
fn ssh_selection_shares_backsig_budget_across_subkeys() {
    let alice = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        PW,
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let alice_sec = parse_secret(&alice.secret_key);
    let bob_sec = parse_secret(&bob.secret_key);
    let alice_sign = find_signing_subkey(&alice_sec);
    let bob_sign = find_signing_subkey(&bob_sec);
    let alice_sub_pub = alice_sign.key.public_key().clone();
    let bob_sub_pub = bob_sign.key.public_key().clone();
    let now = Timestamp::now().as_secs();
    let wrong_alice =
        make_primary_key_binding(&alice_sign.key, bob_sec.primary_key.public_key(), now);
    let wrong_bob = make_primary_key_binding(&bob_sign.key, bob_sec.primary_key.public_key(), now);
    let valid_bob =
        make_primary_key_binding(&bob_sign.key, alice_sec.primary_key.public_key(), now);
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    flags.set_authentication(true);
    let first = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &alice_sub_pub,
        now,
        flags.clone(),
        vec![wrong_alice; 31],
        vec![],
    );
    let second = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &bob_sub_pub,
        now,
        flags,
        vec![wrong_bob.clone(), wrong_bob, valid_bob],
        vec![],
    );
    let mut public = alice_sec.to_public_key();
    public.public_subkeys.retain(|sk| sk.key == alice_sub_pub);
    public
        .public_subkeys
        .iter_mut()
        .find(|sk| sk.key == alice_sub_pub)
        .unwrap()
        .signatures = vec![first];
    public
        .public_subkeys
        .push(SignedPublicSubKey::new(bob_sub_pub, vec![second]));
    let mut second_only = public.clone();
    second_only.public_subkeys.remove(0);
    assert!(wecanencrypt::get_ssh_pubkey(&second_only.to_bytes().unwrap(), None).is_ok());
    let bytes = public.to_bytes().unwrap();
    assert!(wecanencrypt::get_ssh_pubkey(&bytes, None).is_err());
}

#[test]
fn legacy_v4_revocations_with_poisoned_unhashed_issuer_still_apply() {
    let alice = create_key(
        PW,
        &["Alice <alice@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let bob = create_key(
        PW,
        &["Bob <bob@example.org>"],
        CipherSuite::Cv25519,
        None,
        None,
        None,
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap();
    let msg = b"revoked key check";
    let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();
    let alice_sec = parse_secret(&alice.secret_key);
    let bob_sec = parse_secret(&bob.secret_key);

    // 1. Legacy V4 primary key revocation with ONLY an unhashed IssuerKeyId,
    //    then poisoned with Bob's key ID.
    let mut rev_cfg = SignatureConfig::from_key(
        &mut rng(),
        &alice_sec.primary_key,
        SignatureType::KeyRevocation,
    )
    .unwrap();
    rev_cfg.hashed_subpackets =
        vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    rev_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        alice_sec.primary_key.legacy_key_id(),
    ))
    .unwrap()];
    let mut key_rev = rev_cfg
        .sign_key(
            &alice_sec.primary_key,
            &Password::from(PW),
            alice_sec.primary_key.public_key(),
        )
        .unwrap();
    key_rev.unhashed_subpacket_remove(0).unwrap();
    key_rev
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                bob_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut revoked_pub = alice_sec.to_public_key();
    revoked_pub
        .details
        .revocation_signatures
        .push(key_rev.clone());
    let revoked_bytes = revoked_pub.to_bytes().unwrap();

    let mut revoked_sec = alice_sec.clone();
    revoked_sec.details.revocation_signatures.push(key_rev);
    let revoked_sec_bytes = revoked_sec.to_bytes().unwrap();

    assert!(
        parse_key_bytes(&revoked_bytes, true).unwrap().is_revoked,
        "poisoned unhashed issuer on V4 key revocation must not hide primary revocation"
    );
    assert!(
        !verify_bytes_detached(&revoked_bytes, msg, detached.as_bytes()).unwrap(),
        "poisoned unhashed issuer on V4 key revocation must still reject verification"
    );
    assert!(
        matches!(
            sign_bytes_detached(&revoked_sec_bytes, msg, PW),
            Err(wecanencrypt::Error::KeyRevoked)
        ),
        "poisoned unhashed issuer on V4 key revocation must still reject signing"
    );
    #[cfg(feature = "keystore")]
    {
        let store = wecanencrypt::KeyStore::open_in_memory().unwrap();
        let fp = store.import_key(&revoked_bytes).unwrap();
        assert!(
            store.get_key_summary(&fp).unwrap().is_revoked,
            "KeyStore summary must cache revocation despite poisoned unhashed issuer"
        );
    }

    // 2. Legacy V4 UID revocation with ONLY an unhashed IssuerKeyId,
    //    then poisoned with Bob's key ID.
    let mut uid_rev_cfg = SignatureConfig::from_key(
        &mut rng(),
        &alice_sec.primary_key,
        SignatureType::CertRevocation,
    )
    .unwrap();
    uid_rev_cfg.hashed_subpackets =
        vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    uid_rev_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        alice_sec.primary_key.legacy_key_id(),
    ))
    .unwrap()];
    let uid = &alice_sec.details.users[0].id;
    let mut uid_rev = uid_rev_cfg
        .sign_certification(
            &alice_sec.primary_key,
            alice_sec.primary_key.public_key(),
            &Password::from(PW),
            pgp::types::Tag::UserId,
            uid,
        )
        .unwrap();
    uid_rev.unhashed_subpacket_remove(0).unwrap();
    uid_rev
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                bob_sec.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut uid_revoked_pub = alice_sec.to_public_key();
    uid_revoked_pub.details.users[0].signatures.push(uid_rev);
    let uid_revoked_bytes = uid_revoked_pub.to_bytes().unwrap();

    assert!(
        parse_key_bytes(&uid_revoked_bytes, true).unwrap().user_ids[0].revoked,
        "poisoned unhashed issuer on V4 UID revocation must not hide UID revocation"
    );
}

#[test]
fn parse_keyring_bytes_folds_duplicate_subkey_packets() {
    let now_secs = Timestamp::now().as_secs();
    let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
    let alice = create_key(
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
    .unwrap();
    let alice_sec = parse_secret(&alice.secret_key);
    let sign_sub = find_signing_subkey(&alice_sec);
    let subkey_pub = sign_sub.key.public_key().clone();
    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);
    let newer = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &subkey_pub,
        now_secs,
        sign_only,
        vec![],
        vec![],
    );
    let mut dup_pub = alice_sec.to_public_key();
    let orig_subkey_count = dup_pub.public_subkeys.len();
    dup_pub
        .public_subkeys
        .push(SignedPublicSubKey::new(subkey_pub.clone(), vec![newer]));
    let raw = dup_pub.to_bytes().unwrap();

    let entries = wecanencrypt::parse_keyring_bytes(&raw).unwrap();
    assert_eq!(entries.len(), 1);
    let (info, exported_bytes) = &entries[0];
    assert_eq!(info.subkeys.len(), orig_subkey_count);
    let reparsed = SignedPublicKey::from_bytes(exported_bytes.as_slice()).unwrap();
    assert_eq!(
        reparsed.public_subkeys.len(),
        orig_subkey_count,
        "parse_keyring_bytes must fold duplicate subkey packets in returned certificate bytes"
    );
}
