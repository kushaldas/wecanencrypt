//! Security regression tests for F-01: signing-subkey primary-key binding
//! back-signature (type 0x19) verification across V4, V6, and PQC keys.
//!
//! Per RFC 4880 §5.2.3.26 / RFC 9580 §5.2.3.34, any `SubkeyBinding` (0x18)
//! granting `KeyFlags::sign` MUST carry a cryptographically verified embedded
//! Primary Key Binding Signature (0x19) signed by the subkey over
//! `(primary || subkey)`. Without it, an attacker can attach a victim's public
//! signing subkey to the attacker's own certificate and cause the victim's real
//! signatures to verify as coming from the attacker.

use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
use pgp::packet::{
    KeyFlags, PublicKey, PublicSubkey, SecretKey, SecretSubkey, Signature, SignatureConfig,
    SignatureType, Subpacket, SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, Timestamp};
use rand::rng;

use wecanencrypt::{
    create_key, create_key_v6, decrypt_and_verify, get_available_signing_subkeys,
    get_signing_pubkey, has_available_signing_subkey, parse_key_bytes,
    sign_and_encrypt_to_multiple, sign_bytes, sign_bytes_cleartext, sign_bytes_detached,
    update_subkeys_expiry, verify_and_extract_bytes, verify_bytes, verify_bytes_detached,
    CipherSuite, DecryptVerifySignature, KeyType, SubkeyFlags,
};

const PW: &str = "";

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
        now + 10,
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
        now + 20,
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
    let msg = b"signed before binding stripped";
    let detached = sign_bytes_detached(&alice.secret_key, msg, PW).unwrap();

    let mut alice_sec = parse_secret(&alice.secret_key);
    let alice_sign_pub = find_signing_subkey(&alice_sec).key.public_key().clone();
    let alice_sign_fp = hex::encode_upper(alice_sign_pub.fingerprint().as_bytes());

    let mut sign_only = KeyFlags::default();
    sign_only.set_sign(true);

    // Append a newer binding WITHOUT a back-signature alongside the original valid binding.
    let newer_no_backsig = sign_subkey_binding_custom(
        &alice_sec.primary_key,
        &alice_sign_pub,
        Timestamp::now().as_secs() + 60,
        sign_only,
        vec![],
        vec![],
    );
    for sk in &mut alice_sec.secret_subkeys {
        if sk.key.public_key() == &alice_sign_pub {
            sk.signatures.push(newer_no_backsig.clone());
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
