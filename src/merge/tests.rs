use super::*;
use crate::internal::{parse_secret_key, strip_all_unhashed};
use pgp::packet::{Subpacket, SubpacketData};
use pgp::types::{S2kParams, SecretParams, StringToKey};

#[test]
fn duplicate_component_reuses_oversized_unhashed_membership_index() {
    let generated = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let key = crate::internal::parse_public_key(generated.public_key.as_bytes()).unwrap();
    let original = key.details.users[0].signatures[0].clone();
    let policy = Subpacket::regular(SubpacketData::PolicyURI("same".into())).unwrap();
    let mut stored = original.clone();
    stored.unhashed_subpacket_push(policy.clone()).unwrap();
    for i in 0..128 {
        stored
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!("stored/{i}"))).unwrap(),
            )
            .unwrap();
    }
    let mut duplicate = original.clone();
    duplicate.unhashed_subpacket_push(policy).unwrap();
    let mut target = vec![stored.clone()];
    let mut budget = MergeVerifyBudget::new();
    SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
    merge_into_existing_component(
        &mut target,
        vec![duplicate; 256],
        &key.primary_key,
        Tag::UserId,
        &key.details.users[0].id,
        &mut budget,
    );
    assert_eq!(target, vec![stored.clone()]);
    assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);

    // A new but forbidden unhashed KeyFlags subpacket must not make each
    // duplicate rebuild indexes over the oversized stored signature.
    let mut forbidden = original;
    forbidden
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::KeyFlags(pgp::packet::KeyFlags::default())).unwrap(),
        )
        .unwrap();
    let mut target = vec![stored.clone()];
    SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
    merge_into_existing_component(
        &mut target,
        vec![forbidden; 256],
        &key.primary_key,
        Tag::UserId,
        &key.details.users[0].id,
        &mut budget,
    );
    assert_eq!(target, vec![stored]);
    assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);

    let subkey = key
        .public_subkeys
        .iter()
        .find(|sk| sk.signatures.iter().any(|sig| !sig.key_flags().sign()))
        .unwrap();
    let original_binding = subkey.signatures[0].clone();
    let mut stored_binding = original_binding.clone();
    for i in 0..128 {
        stored_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!("stored/{i}"))).unwrap(),
            )
            .unwrap();
    }
    let mut forbidden_binding = original_binding;
    forbidden_binding
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::KeyFlags(pgp::packet::KeyFlags::default())).unwrap(),
        )
        .unwrap();
    let mut target = vec![stored_binding.clone()];
    SUBPACKET_INDEX_BUILDS.with(|c| c.set(0));
    assert!(!merge_into_existing_subkey(
        &mut target,
        vec![forbidden_binding; 256],
        &key.primary_key,
        &subkey.key,
        &mut budget,
    ));
    assert_eq!(target, vec![stored_binding]);
    assert!(SUBPACKET_INDEX_BUILDS.with(|c| c.get()) <= 3);
}

#[test]
fn merge_combines_unhashed_metadata_but_preserves_distinct_digest_prefixes() {
    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let key = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
    let sig = &key.details.users[0].signatures[0];
    let mut annotated = sig.clone();
    let policy = Subpacket::regular(SubpacketData::PolicyURI(
        "https://example.org/policy".into(),
    ))
    .unwrap();
    annotated.unhashed_subpacket_push(policy).unwrap();

    let mut merged = vec![sig.clone()];
    let mut budget = MergeVerifyBudget::new();
    merge_signatures_with_context(
        &mut merged,
        vec![annotated.clone()],
        UnhashedMergeContext::PrimarySelf(&key.primary_key),
        &mut budget,
    );
    assert_eq!(merged, [annotated]);

    let mut prefix = sig.signed_hash_value().unwrap();
    prefix[0] ^= 1;
    let different = Signature::from_config(
        sig.config().unwrap().clone(),
        prefix,
        sig.signature().unwrap().clone(),
    )
    .unwrap();
    merge_signatures_with_context(
        &mut merged,
        vec![different],
        UnhashedMergeContext::PrimarySelf(&key.primary_key),
        &mut budget,
    );
    assert_eq!(merged.len(), 2);
}

#[test]
fn duplicate_uid_packets_do_not_reverify_existing_certifications() {
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let uid = &secret.details.users[0].id;
    let base_ts = Timestamp::now().as_secs();

    let make_cert = |offset: u32| {
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - offset,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        cfg.sign_certification(
            &secret.primary_key,
            secret.primary_key.public_key(),
            &Password::empty(),
            Tag::UserId,
            uid,
        )
        .unwrap()
    };

    let stored_certs: Vec<Signature> = (1..=60u32).map(make_cert).collect();
    let mut orig = secret.to_public_key();
    orig.details.users[0].signatures = stored_certs.clone();

    // Update repeats 20 duplicate UID packets containing only already-stored certs.
    let mut repeat_update = orig.clone();
    repeat_update.details.users = (0..20)
        .map(|_| SignedUser::new(uid.clone(), stored_certs.clone()))
        .collect();

    VERIFY_CERT_CALLS.with(|c| c.set(0));
    let mut merged = orig.clone();
    merge_public_key(&mut merged, repeat_update);
    let repeat_calls = VERIFY_CERT_CALLS.with(|c| c.get());
    assert_eq!(
        repeat_calls, 0,
        "repeating already-stored certifications across 20 duplicate UID packets \
             must perform 0 redundant verify_certification calls, got {repeat_calls}"
    );
    assert_eq!(merged.details.users[0].signatures.len(), 60);

    // Now repeat 1 genuinely new cert across 20 duplicate UID packets alongside the
    // 60 stored certs. The new cert must be verified once and existing certs counted once.
    let new_cert = make_cert(1000);
    let mut sigs_with_new = stored_certs;
    sigs_with_new.push(new_cert);
    let mut add_update = orig.clone();
    add_update.details.users = (0..20)
        .map(|_| SignedUser::new(uid.clone(), sigs_with_new.clone()))
        .collect();

    VERIFY_CERT_CALLS.with(|c| c.set(0));
    let mut merged_add = orig;
    merge_public_key(&mut merged_add, add_update);
    let add_calls = VERIFY_CERT_CALLS.with(|c| c.get());
    assert_eq!(merged_add.details.users[0].signatures.len(), 61);
    assert!(
        add_calls <= 62,
        "expected at most 1 new verification + 1 existing-count pass (<= 62), got {add_calls}"
    );
}

#[test]
fn merge_public_key_ignores_mismatched_primary_key() {
    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let bob = crate::create_key_simple("", &["bob@example.org"]).unwrap();

    let alice_pub = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
    let bob_pub = crate::internal::parse_public_key(bob.public_key.as_bytes()).unwrap();

    let mut merged = alice_pub.clone();
    merge_public_key(&mut merged, bob_pub);
    assert_eq!(
        merged, alice_pub,
        "merge_public_key must ignore an update with a different primary key"
    );
}

#[test]
fn repeated_subkey_bindings_do_not_reverify_stored_or_duplicate_incoming_bindings() {
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let enc_idx = secret
        .secret_subkeys
        .iter()
        .position(|sk| {
            sk.signatures
                .iter()
                .any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
        })
        .expect("alice has encryption subkey");
    let enc_sk = &secret.secret_subkeys[enc_idx];
    let enc_pub = enc_sk.key.public_key().clone();
    let base_ts = Timestamp::now().as_secs();

    let make_binding = |offset: u32| {
        let mut flags = KeyFlags::default();
        flags.set_encrypt_comms(true);
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - offset,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        cfg.sign_subkey_binding(
            &secret.primary_key,
            secret.primary_key.public_key(),
            &Password::empty(),
            &enc_pub,
        )
        .unwrap()
    };

    let stored_bindings: Vec<Signature> = (1..=60u32).map(make_binding).collect();
    let mut orig_pub = secret.to_public_key();
    orig_pub.public_subkeys[enc_idx].signatures = stored_bindings.clone();

    // Update repeats all 60 stored bindings across 20 duplicate subkey packets (1,200 sigs).
    let mut repeat_update = orig_pub.clone();
    repeat_update.public_subkeys = (0..20)
        .map(|_| SignedPublicSubKey::new(enc_pub.clone(), stored_bindings.clone()))
        .collect();

    VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
    let mut merged_pub = orig_pub.clone();
    merge_public_key(&mut merged_pub, repeat_update.clone());
    let repeat_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
    assert_eq!(
        repeat_calls, 0,
        "repeating already-stored subkey bindings across 20 duplicate subkey packets \
             must perform 0 verify_subkey_binding calls, got {repeat_calls}"
    );
    assert_eq!(merged_pub.public_subkeys[enc_idx].signatures.len(), 60);

    // Also check secret + public path with the same repeated update.
    let mut orig_sec = secret.clone();
    orig_sec.secret_subkeys[enc_idx].signatures = stored_bindings.clone();
    VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
    merge_secret_key(&mut orig_sec, PublicOrSecret::Public(repeat_update));
    let sec_repeat_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
    assert_eq!(
        sec_repeat_calls, 0,
        "secret + public merge repeating stored subkey bindings must perform 0 \
             verify_subkey_binding calls, got {sec_repeat_calls}"
    );

    // Adding 1 genuinely new binding repeated across 20 duplicate subkey packets
    // alongside the 60 stored bindings must verify the new binding exactly once.
    let new_binding = make_binding(1000);
    let mut sigs_with_new = stored_bindings;
    sigs_with_new.push(new_binding);
    let mut add_update = orig_pub.clone();
    add_update.public_subkeys = (0..20)
        .map(|_| SignedPublicSubKey::new(enc_pub.clone(), sigs_with_new.clone()))
        .collect();

    VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
    let mut merged_add = orig_pub;
    merge_public_key(&mut merged_add, add_update);
    let add_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());
    assert_eq!(
        add_calls, 1,
        "adding 1 new binding repeated 20 times must verify it once, got {add_calls}"
    );
    assert_eq!(merged_add.public_subkeys[enc_idx].signatures.len(), 61);
}

#[test]
fn forged_non_revocation_flood_is_budgeted_and_preserves_trailing_revocations() {
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let orig = secret.to_public_key();
    let primary = &secret.primary_key;
    let subkey_pub = &orig.public_subkeys[0].key;
    let base_ts = Timestamp::now().as_secs();

    // Build one template signature of each type, then mutate its hashed
    // creation time + signed_hash_value to generate 2,000 distinct forged
    // packets per component without needing 6,000 signing operations.
    let template_direct = SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::Key)
        .unwrap()
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap();
    let template_cert = orig.details.users[0].signatures[0].clone();
    let template_binding = orig.public_subkeys[0].signatures[0].clone();

    let make_forged_variant = |template: &Signature, i: u32| {
        let mut cfg = template.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(100 + i),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let mut prefix = template.signed_hash_value().unwrap();
        prefix[0] ^= (i & 0xff) as u8;
        prefix[1] ^= ((i >> 8) & 0xff) as u8;
        Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
    };

    let mut update = orig.clone();
    for i in 1..=2_000u32 {
        update
            .details
            .direct_signatures
            .push(make_forged_variant(&template_direct, i));
        update.details.users[0]
            .signatures
            .push(make_forged_variant(&template_cert, i));
        update.public_subkeys[0]
            .signatures
            .push(make_forged_variant(&template_binding, i));
    }

    // Append genuine revocations AFTER all 2,000 forged packets on every component.
    let key_rev =
        crate::internal::parse_secret_key(&crate::revoke_key(&alice.secret_key, "").unwrap())
            .unwrap()
            .details
            .revocation_signatures
            .remove(0);
    let uid_rev = crate::internal::parse_secret_key(
        &crate::revoke_uid(&alice.secret_key, "alice@example.org", "").unwrap(),
    )
    .unwrap()
    .details
    .users[0]
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::CertRevocation))
        .unwrap()
        .clone();
    let mut sub_rev_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
            .unwrap();
    sub_rev_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let sub_rev = sub_rev_cfg
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::empty(),
            subkey_pub,
        )
        .unwrap();

    update.details.revocation_signatures.push(key_rev);
    update.details.users[0].signatures.push(uid_rev);
    update.public_subkeys[0].signatures.push(sub_rev);

    VERIFY_KEY_CALLS.with(|c| c.set(0));
    VERIFY_CERT_CALLS.with(|c| c.set(0));
    VERIFY_SUBKEY_CALLS.with(|c| c.set(0));

    let mut merged = orig.clone();
    merge_public_key(&mut merged, update);

    let key_calls = VERIFY_KEY_CALLS.with(|c| c.get());
    let cert_calls = VERIFY_CERT_CALLS.with(|c| c.get());
    let subkey_calls = VERIFY_SUBKEY_CALLS.with(|c| c.get());

    assert!(
        key_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
        "direct-key verification must stay within budget + 1 revocation, got {key_calls}"
    );
    assert!(
        cert_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
        "UID certification verification must stay within budget + 1 revocation, got {cert_calls}"
    );
    assert!(
        subkey_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT + 1,
        "subkey binding verification must stay within budget + 1 revocation, got {subkey_calls}"
    );

    assert_eq!(
        merged.details.revocation_signatures.len(),
        1,
        "genuine KeyRevocation must survive a 2,000-packet forged direct-sig flood"
    );
    assert!(
        merged.details.users[0]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
        "genuine CertRevocation must survive a 2,000-packet forged cert flood"
    );
    assert!(
        merged.public_subkeys[0]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "genuine SubkeyRevocation must survive a 2,000-packet forged binding flood"
    );
    assert_eq!(
        merged.details.direct_signatures.len(),
        orig.details.direct_signatures.len(),
        "no forged direct-key signatures may be admitted"
    );
    assert_eq!(
        merged.details.users[0].signatures.len(),
        orig.details.users[0].signatures.len() + 1,
        "only the genuine CertRevocation may be added to the UID"
    );
    assert_eq!(
        merged.public_subkeys[0].signatures.len(),
        orig.public_subkeys[0].signatures.len() + 1,
        "only the genuine SubkeyRevocation may be added to the subkey"
    );
}

#[test]
fn rejected_component_flood_respects_merge_wide_budget_and_preserves_revocations() {
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData, UserId};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let orig = secret.to_public_key();
    let primary = &secret.primary_key;
    let base_ts = Timestamp::now().as_secs();

    let template_cert = orig.details.users[0].signatures[0].clone();
    let template_binding = orig.public_subkeys[0].signatures[0].clone();
    let make_forged_variant = |template: &Signature, salt: u32| {
        let mut cfg = template.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(500 + salt),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let mut prefix = template.signed_hash_value().unwrap();
        prefix[0] ^= (salt & 0xff) as u8;
        prefix[1] ^= ((salt >> 8) & 0xff) as u8;
        Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
    };

    // Flood with 20 distinct forged UIDs (300 forged certs each = 6,000)
    // plus 20 distinct forged subkeys (300 forged bindings each = 6,000).
    // None will be admitted, so component caps never trigger; only the
    // merge-wide non-revocation budget bounds CPU work.
    let mut update = orig.clone();
    for comp in 0..20u32 {
        let forged_uid =
            UserId::from_str(Default::default(), format!("forged-{comp}@evil.example")).unwrap();
        let forged_sigs: Vec<Signature> = (0..300u32)
            .map(|j| make_forged_variant(&template_cert, comp * 1000 + j + 1))
            .collect();
        update
            .details
            .users
            .push(SignedUser::new(forged_uid, forged_sigs));
    }

    // Generate 20 distinct subkey packets by reusing distinct generated keys'
    // subkeys so every fingerprint is distinct and all bindings fail.
    for comp in 0..20u32 {
        let foreign = crate::create_key_simple("", &[&format!("f-{comp}@example.org")]).unwrap();
        let foreign_pub = crate::internal::parse_public_key(foreign.public_key.as_bytes()).unwrap();
        let forged_sk = foreign_pub.public_subkeys[0].key.clone();
        let forged_sigs: Vec<Signature> = (0..300u32)
            .map(|j| make_forged_variant(&template_binding, comp * 1000 + j + 1))
            .collect();
        update
            .public_subkeys
            .push(SignedPublicSubKey::new(forged_sk, forged_sigs));
    }

    // Append genuine revocations AFTER all forged components.
    let key_rev =
        crate::internal::parse_secret_key(&crate::revoke_key(&alice.secret_key, "").unwrap())
            .unwrap()
            .details
            .revocation_signatures
            .remove(0);
    let uid_rev = crate::internal::parse_secret_key(
        &crate::revoke_uid(&alice.secret_key, "alice@example.org", "").unwrap(),
    )
    .unwrap()
    .details
    .users[0]
        .signatures
        .iter()
        .find(|s| s.typ() == Some(SignatureType::CertRevocation))
        .unwrap()
        .clone();
    let mut sub_rev_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
            .unwrap();
    sub_rev_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let sub_rev = sub_rev_cfg
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::empty(),
            &orig.public_subkeys[0].key,
        )
        .unwrap();

    update.details.revocation_signatures.push(key_rev);
    update.details.users[0].signatures.push(uid_rev);
    update.public_subkeys[0].signatures.push(sub_rev);

    VERIFY_KEY_CALLS.with(|c| c.set(0));
    VERIFY_CERT_CALLS.with(|c| c.set(0));
    VERIFY_SUBKEY_CALLS.with(|c| c.set(0));
    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));

    let mut merged = orig.clone();
    merge_public_key(&mut merged, update);

    let total_calls = VERIFY_KEY_CALLS.with(|c| c.get())
        + VERIFY_CERT_CALLS.with(|c| c.get())
        + VERIFY_SUBKEY_CALLS.with(|c| c.get())
        + VERIFY_BACKSIG_CALLS.with(|c| c.get());

    // Total calls must stay within the merge-wide non-revocation budget
    // plus the 3 genuine revocations (far below the 12,000 forged packets).
    assert!(
        total_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 3,
        "rejected-component flood must respect merge-wide budget ({} + 3), got {total_calls}",
        MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
    );
    assert_eq!(merged.details.users.len(), orig.details.users.len());
    assert_eq!(merged.public_subkeys.len(), orig.public_subkeys.len());
    assert_eq!(
        merged.details.revocation_signatures.len(),
        1,
        "genuine KeyRevocation must survive a rejected-component flood"
    );
    assert!(
        merged.details.users[0]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
        "genuine CertRevocation must survive a rejected-component flood"
    );
    assert!(
        merged.public_subkeys[0]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "genuine SubkeyRevocation must survive a rejected-component flood"
    );
}

#[test]
fn incoming_user_attributes_group_linearly_and_preserve_revocations_when_full() {
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let primary = &secret.primary_key;

    let make_attr = |id: u32| {
        // Distinct 4 KiB JPEG-shaped UserAttribute payloads so quadratic
        // pairwise comparison would scan gigabytes while digest indexing is O(N).
        let mut img = vec![0xAAu8; 4096];
        img[..4].copy_from_slice(&id.to_be_bytes());
        UserAttribute::new_image(img.into()).unwrap()
    };

    // Pre-populate `orig` with `MAX_USER_ATTRIBUTES_PER_KEY` (64) attributes.
    let mut orig = secret.to_public_key();
    let first_attr = make_attr(0);
    let mut cert_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive).unwrap();
    cert_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let first_cert = cert_cfg
        .sign_certification(
            primary,
            primary.public_key(),
            &Password::empty(),
            Tag::UserAttribute,
            &first_attr,
        )
        .unwrap();
    orig.details.user_attributes.push(SignedUserAttribute::new(
        first_attr.clone(),
        vec![first_cert],
    ));
    for i in 1..MAX_USER_ATTRIBUTES_PER_KEY as u32 {
        orig.details
            .user_attributes
            .push(SignedUserAttribute::new(make_attr(i), Vec::new()));
    }

    // Build an update carrying 1,000 distinct brand-new 4 KiB attributes
    // PLUS a verified CertRevocation on `first_attr`.
    let mut rev_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertRevocation)
            .unwrap();
    rev_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let attr_rev = rev_cfg
        .sign_certification(
            primary,
            primary.public_key(),
            &Password::empty(),
            Tag::UserAttribute,
            &first_attr,
        )
        .unwrap();

    let mut update = secret.to_public_key();
    for i in 10_000..11_000u32 {
        update
            .details
            .user_attributes
            .push(SignedUserAttribute::new(make_attr(i), Vec::new()));
    }
    update
        .details
        .user_attributes
        .push(SignedUserAttribute::new(first_attr, vec![attr_rev]));

    let mut merged = orig.clone();
    merge_public_key(&mut merged, update);

    assert_eq!(
        merged.details.user_attributes.len(),
        MAX_USER_ATTRIBUTES_PER_KEY,
        "destination cap must prevent admitting any of the 1,000 extra attributes"
    );
    assert!(
        merged.details.user_attributes[0]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
        "verified CertRevocation on an existing attribute must still be admitted when full"
    );
}

#[test]
fn embedded_backsig_checks_are_cached_and_budgeted_without_blocking_revocations() {
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let primary = &secret.primary_key;
    let sign_idx = secret
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &secret.secret_subkeys[sign_idx];
    let sign_pub = sign_sk.key.public_key().clone();
    let base_ts = Timestamp::now().as_secs();

    // Build one valid primary-key binding back-signature.
    let mut bs_cfg =
        SignatureConfig::from_key(&mut rand::rng(), &sign_sk.key, SignatureType::KeyBinding)
            .unwrap();
    bs_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts - 10,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
    ];
    let valid_backsig = bs_cfg
        .sign_primary_key_binding(
            &sign_sk.key,
            &sign_pub,
            &Password::empty(),
            primary.public_key(),
        )
        .unwrap();

    // Build a signing SubkeyBinding whose back-signature lives in the unhashed area.
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut bind_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bind_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts - 5,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let bare_binding = bind_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();

    let make_forged_backsig = |salt: u32| {
        let mut cfg = valid_backsig.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(200 + salt),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
        ];
        let mut prefix = valid_backsig.signed_hash_value().unwrap();
        prefix[0] ^= (salt & 0xff) as u8;
        prefix[1] ^= ((salt >> 8) & 0xff) as u8;
        Signature::from_config(cfg, prefix, valid_backsig.signature().unwrap().clone()).unwrap()
    };

    // Case A: 50 copies of the same forged back-sig and 50 copies of the same
    // valid back-sig differing only in inner unhashed PolicyURI must verify
    // each distinct signed content at most once (<= 2 backsig crypto calls).
    let base_forged = make_forged_backsig(1);
    let mut dup_update_sigs = Vec::new();
    for i in 0..50u32 {
        let mut f = base_forged.clone();
        f.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://evil.example/f/{i}"
            )))
            .unwrap(),
        )
        .unwrap();
        let mut v = valid_backsig.clone();
        v.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://good.example/v/{i}"
            )))
            .unwrap(),
        )
        .unwrap();
        let mut copy = bare_binding.clone();
        copy.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(f))).unwrap(),
        )
        .unwrap();
        copy.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(v))).unwrap(),
        )
        .unwrap();
        dup_update_sigs.push(copy);
    }

    let mut orig_a = secret.to_public_key();
    orig_a.public_subkeys[sign_idx].signatures = vec![bare_binding.clone()];
    let mut update_a = orig_a.clone();
    update_a.public_subkeys[sign_idx].signatures = dup_update_sigs;

    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_a, update_a);
    let cache_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
    assert!(
            cache_calls <= 2,
            "caching by signed content must verify 100 unhashed variants in <= 2 calls, got {cache_calls}"
        );
    let embedded_count = orig_a.public_subkeys[sign_idx].signatures[0]
        .config()
        .unwrap()
        .unhashed_subpackets
        .iter()
        .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
        .count();
    assert_eq!(
        embedded_count, 1,
        "duplicate copies of the same valid back-signature must collapse to 1"
    );

    // Case B: 1,500 distinct forged back-signatures on duplicate copies of an
    // existing binding (which already carries `valid_backsig`) plus a trailing
    // genuine SubkeyRevocation: backsig verification must stay within the
    // per-component budget, preserve the already-stored valid back-signature,
    // and admit the genuine SubkeyRevocation.
    let mut stored_with_valid = bare_binding.clone();
    stored_with_valid
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    let mut orig_b = secret.to_public_key();
    orig_b.public_subkeys[sign_idx].signatures = vec![stored_with_valid];

    let mut flood_binding = bare_binding.clone();
    for i in 10..1_510u32 {
        flood_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    make_forged_backsig(i),
                )))
                .unwrap(),
            )
            .unwrap();
    }
    let mut sub_rev_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyRevocation)
            .unwrap();
    sub_rev_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let sub_rev = sub_rev_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();

    let mut update_b = orig_b.clone();
    update_b.public_subkeys[sign_idx].signatures = vec![flood_binding, sub_rev];

    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_b, update_b);
    let flood_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
    assert!(
        flood_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT,
        "forged back-signature flood must stay within per-component budget ({}), got {flood_calls}",
        MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
    );
    assert!(
        orig_b.public_subkeys[sign_idx]
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        "genuine SubkeyRevocation must survive a forged back-signature flood"
    );
    assert!(
        orig_b.public_subkeys[sign_idx].signatures[0]
            .embedded_signature()
            .and_then(|bs| bs
                .verify_primary_key_binding(&sign_pub, primary.public_key())
                .ok())
            .is_some(),
        "already-stored valid back-signature must be preserved when budget is exhausted"
    );

    // Case C: First-seen sanitization of a new binding carrying 1,500
    // distinct forged back-signatures must also stay within the shared
    // per-component budget rather than verifying all 1,500 candidates.
    let mut first_seen_flags = KeyFlags::default();
    first_seen_flags.set_encrypt_comms(true);
    let mut fs_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    fs_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts - 2,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(first_seen_flags)).unwrap(),
    ];
    let mut first_seen_binding = fs_cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();
    for i in 2_000..3_500u32 {
        first_seen_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    make_forged_backsig(i),
                )))
                .unwrap(),
            )
            .unwrap();
    }
    let mut orig_c = secret.to_public_key();
    orig_c.public_subkeys[sign_idx].signatures = vec![bare_binding.clone()];
    let mut update_c = orig_c.clone();
    update_c.public_subkeys[sign_idx].signatures = vec![first_seen_binding];

    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_c, update_c);
    let first_seen_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
    assert!(
            first_seen_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT,
            "first-seen sanitization of forged back-signatures must stay within budget ({}), got {first_seen_calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
        );

    // Case D: When `target` already holds 32 essential unhashed subpackets
    // (32 distinct valid back-signatures), merging a duplicate binding with
    // 20 new distinct forged back-signatures must skip checking those
    // incoming candidates once the 32 essential slots are already full.
    let mut full_essential_binding = bare_binding.clone();
    for i in 0..MAX_UNHASHED_SUBPACKETS_PER_SIG as u32 {
        let mut distinct_bs_cfg =
            SignatureConfig::from_key(&mut rand::rng(), &sign_sk.key, SignatureType::KeyBinding)
                .unwrap();
        distinct_bs_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 100 - i,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
        ];
        let distinct_bs = distinct_bs_cfg
            .sign_primary_key_binding(
                &sign_sk.key,
                &sign_pub,
                &Password::empty(),
                primary.public_key(),
            )
            .unwrap();
        full_essential_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(distinct_bs)))
                    .unwrap(),
            )
            .unwrap();
    }
    let mut extra_forged_copy = bare_binding;
    for i in 4_000..4_020u32 {
        extra_forged_copy
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    make_forged_backsig(i),
                )))
                .unwrap(),
            )
            .unwrap();
    }
    let mut orig_d = secret.to_public_key();
    orig_d.public_subkeys[sign_idx].signatures = vec![full_essential_binding];
    let mut update_d = orig_d.clone();
    update_d.public_subkeys[sign_idx].signatures = vec![extra_forged_copy];

    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_d, update_d);
    let full_slot_calls = VERIFY_BACKSIG_CALLS.with(|c| c.get());
    // Only the 32 already-stored valid back-signatures are verified during
    // stored-target cleanup; all 20 incoming forged candidates are skipped.
    assert_eq!(
            full_slot_calls, MAX_UNHASHED_SUBPACKETS_PER_SIG,
            "incoming forged back-signatures must not be verified when target already holds 32 essential subpackets, got {full_slot_calls}"
        );
}

#[test]
fn stored_duplicate_signatures_cannot_exhaust_incoming_verification_budget() {
    use pgp::types::Timestamp;

    let generated = crate::create_key_simple(
        "",
        &[
            "Alice <u0@example.org>",
            "Alice <u1@example.org>",
            "Alice <u2@example.org>",
            "Alice <u3@example.org>",
            "Alice <u4@example.org>",
            "Alice <work@example.org>",
        ],
    )
    .unwrap();
    let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
    let primary = &secret.primary_key;
    let update_pub = secret.to_public_key();
    let base_ts = Timestamp::now().as_secs();

    // Part 1: Repeated duplicates of the SAME stored signature with distinct
    // unhashed metadata must verify that stored signature at most once.
    let mut orig_single = update_pub.clone();
    orig_single.details.users.truncate(1);
    let template_sig = orig_single.details.users[0].signatures[0].clone();
    for i in 0..50u32 {
        let mut dup = template_sig.clone();
        dup.unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::PolicyURI(format!(
                "https://example.org/repeat/{i}"
            )))
            .unwrap(),
        )
        .unwrap();
        orig_single.details.users[0].signatures.push(dup);
    }
    let mut empty_update = orig_single.clone();
    empty_update.details.users.clear();
    empty_update.public_subkeys.clear();

    VERIFY_CERT_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_single, empty_update);
    assert_eq!(
        VERIFY_CERT_CALLS.with(|c| c.get()),
        1,
        "canonicalizing 50 duplicates of one stored signature must verify it at most once"
    );

    // Part 2: Populate 5 stored UIDs each with `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT`
    // (1,024) *distinct* duplicated signature pairs (5,120 distinct pairs total,
    // exceeding `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE` = 4,096).
    // Canonicalization must stay bounded by its own `canonical_budget` (<= 4,096)
    // AND leave a fresh incoming budget so the 6th UID (`Alice <work@example.org>`)
    // in `update` is still verified and admitted on both public and secret merges.
    let make_distinct_pair = |template: &Signature, salt: u32| {
        let mut cfg = template.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(1_000 + salt),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        let mut prefix = template.signed_hash_value().unwrap();
        prefix[0] ^= (salt & 0xff) as u8;
        prefix[1] ^= ((salt >> 8) & 0xff) as u8;
        let first =
            Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap();
        let mut second = first.clone();
        second
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://example.org/stored/{salt}"
                )))
                .unwrap(),
            )
            .unwrap();
        (first, second)
    };

    let mut orig_pub = update_pub.clone();
    orig_pub.details.users.truncate(5);
    for (uid_idx, user) in orig_pub.details.users.iter_mut().enumerate() {
        let tmpl = user.signatures[0].clone();
        for j in 0..MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT as u32 {
            let salt = (uid_idx as u32) * 2_000 + j + 1;
            let (a, b) = make_distinct_pair(&tmpl, salt);
            user.signatures.push(a);
            user.signatures.push(b);
        }
    }

    // Public + public merge
    let mut orig_pub_clone = orig_pub.clone();
    VERIFY_CERT_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig_pub_clone, update_pub.clone());
    let pub_calls = VERIFY_CERT_CALLS.with(|c| c.get());
    assert!(
        pub_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
        "stored canonicalization must remain bounded at {} (+1 incoming UID), got {pub_calls}",
        MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
    );
    assert!(
            orig_pub_clone
                .details
                .users
                .iter()
                .any(|user| user.id.id() == b"Alice <work@example.org>"),
            "stored duplicates must not prevent admission of a verified incoming UID in merge_public_key"
        );

    // Secret + public merge
    let mut orig_sec = secret.clone();
    orig_sec.details = orig_pub.details;
    VERIFY_CERT_CALLS.with(|c| c.set(0));
    merge_secret_key(&mut orig_sec, PublicOrSecret::Public(update_pub));
    let sec_calls = VERIFY_CERT_CALLS.with(|c| c.get());
    assert!(
        sec_calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
        "secret-key canonicalization must remain bounded at {} (+1 incoming UID), got {sec_calls}",
        MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
    );
    assert!(
            orig_sec
                .details
                .users
                .iter()
                .any(|user| user.id.id() == b"Alice <work@example.org>"),
            "stored duplicates must not prevent admission of a verified incoming UID in merge_secret_key"
        );
}

#[test]
fn recount_across_signature_heavy_uids_respects_merge_wide_budget_and_preserves_revocations() {
    use pgp::packet::SignatureConfig;
    use pgp::types::{Password, Timestamp};

    let uid_labels: Vec<String> = (0..9)
        .map(|i| format!("Alice <heavy-{i}@example.org>"))
        .collect();
    let uid_refs: Vec<&str> = uid_labels.iter().map(String::as_str).collect();
    let alice = crate::create_key_simple("", &uid_refs).unwrap();
    let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let carol_sec = crate::internal::parse_secret_key(&carol.secret_key).unwrap();
    let primary = &alice_sec.primary_key;
    let carol_fp = carol_sec.primary_key.fingerprint();
    let base_ts = Timestamp::now().as_secs();

    // Helper that creates distinct non-hashed-non-primary stored cert
    // variants (so recounting must call `verify_component_certification`)
    // and distinct hashed-Carol third-party certs (0 verify cost).
    let make_variant = |template: &Signature, issuer_fp: &pgp::types::Fingerprint, salt: u32| {
        let mut cfg = template.config().unwrap().clone();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts.saturating_sub(1_000 + salt),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(issuer_fp.clone())).unwrap(),
        ];
        let mut prefix = template.signed_hash_value().unwrap();
        prefix[0] ^= (salt & 0xff) as u8;
        prefix[1] ^= ((salt >> 8) & 0xff) as u8;
        Signature::from_config(cfg, prefix, template.signature().unwrap().clone()).unwrap()
    };

    // Populate each of the 9 UIDs with 512 stored primary-issuer certs +
    // 3,600 stored hashed-Carol third-party certs (4,112 > 4,096 cap), so
    // adding 1 new hashed-Carol cert to each UID triggers a recount on
    // every UID (9 * 512 = 4,608 > 4,096 without budget accounting).
    let mut orig = alice_sec.to_public_key();
    let mut update = alice_sec.to_public_key();
    for (uid_idx, (orig_user, upd_user)) in orig
        .details
        .users
        .iter_mut()
        .zip(update.details.users.iter_mut())
        .enumerate()
    {
        let tmpl = orig_user.signatures[0].clone();
        let base_salt = (uid_idx as u32) * 10_000;
        // 511 additional primary-issuer stored certs (512 total with original)
        for j in 1..MAX_SELF_SIGNATURES_PER_COMPONENT as u32 {
            orig_user
                .signatures
                .push(make_variant(&tmpl, &primary.fingerprint(), base_salt + j));
        }
        // 3,600 stored hashed-Carol third-party certs
        for j in 0..3_600u32 {
            orig_user
                .signatures
                .push(make_variant(&tmpl, &carol_fp, base_salt + 1_000 + j));
        }
        // Incoming update carries 1 brand-new hashed-Carol third-party cert
        upd_user.signatures = vec![make_variant(&tmpl, &carol_fp, base_salt + 9_999)];
    }

    // Also attach a genuine CertRevocation on the 9th UID (index 8) after
    // the earlier 8 UIDs have exhausted the 4,096 merge-wide recount budget.
    let mut rev_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertRevocation)
            .unwrap();
    rev_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let ninth_uid_rev = rev_cfg
        .sign_certification(
            primary,
            primary.public_key(),
            &Password::empty(),
            Tag::UserId,
            &orig.details.users[8].id,
        )
        .unwrap();
    update.details.users[8].signatures.push(ninth_uid_rev);

    let expected_stored_counts: Vec<usize> = orig
        .details
        .users
        .iter()
        .map(|u| u.signatures.len())
        .collect();

    VERIFY_CERT_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig, update);
    let calls = VERIFY_CERT_CALLS.with(|c| c.get());

    // Must never exceed the 4,096 merge-wide non-revocation budget plus the
    // 1 unbudgeted CertRevocation verification.
    assert!(
            calls <= MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE + 1,
            "stored-cert recount across 9 signature-heavy UIDs must respect merge-wide budget ({} + 1), got {calls}",
            MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
        );
    // All already-stored signatures across all 9 UIDs must remain intact.
    for (idx, (user, expected)) in orig
        .details
        .users
        .iter()
        .zip(expected_stored_counts.iter())
        .enumerate()
    {
        assert!(
            user.signatures.len() >= *expected,
            "UID {idx} lost stored signatures during budgeted recount"
        );
    }
    // The 9th UID's recount could not finish within budget: decline the new
    // third-party cert, while still admitting the verified CertRevocation.
    assert!(
            orig.details.users[8]
                .signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation)),
            "verified CertRevocation on the 9th UID must still be admitted when recount budget is exhausted"
        );
    assert_eq!(
            orig.details.users[8].signatures.len(),
            expected_stored_counts[8] + 1,
            "9th UID must decline uncounted new third-party cert while preserving stored sigs + revocation"
        );
}

#[test]
fn renewal_on_heavily_cross_signed_legacy_v4_uid_avoids_recount_exhaustion() {
    use pgp::packet::SignatureConfig;
    use pgp::types::{ExpirationDuration, Password, Timestamp};

    let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let carol_sec = crate::internal::parse_secret_key(&carol.secret_key).unwrap();
    let primary = &alice_sec.primary_key;
    let uid = &alice_sec.details.users[0].id;
    let base_ts = Timestamp::now().as_secs();

    // Populate `orig` with 1 self-certification + 1,200 legacy V4
    // third-party certifications whose issuers live ONLY in the unhashed
    // subpacket area (no hashed issuer subpackets).
    let mut orig = alice_sec.to_public_key();
    let mut legacy_cfg = SignatureConfig::from_key(
        &mut rand::rng(),
        &carol_sec.primary_key,
        SignatureType::CertPositive,
    )
    .unwrap();
    legacy_cfg.hashed_subpackets =
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 1,
            )))
            .unwrap(),
        ];
    legacy_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        carol_sec.primary_key.legacy_key_id(),
    ))
    .unwrap()];
    let legacy_tmpl = legacy_cfg
        .sign_certification_third_party(
            &carol_sec.primary_key,
            &Password::empty(),
            primary.public_key(),
            Tag::UserId,
            uid,
        )
        .unwrap();
    for salt in 0..1_200u32 {
        let mut cfg = legacy_tmpl.config().unwrap().clone();
        cfg.hashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(100 + salt),
                )))
                .unwrap(),
            ];
        let mut prefix = legacy_tmpl.signed_hash_value().unwrap();
        prefix[0] ^= (salt & 0xff) as u8;
        prefix[1] ^= ((salt >> 8) & 0xff) as u8;
        let sig =
            Signature::from_config(cfg, prefix, legacy_tmpl.signature().unwrap().clone()).unwrap();
        orig.details.users[0].signatures.push(sig);
    }

    // Create 1 valid primary expiry-renewal self-certification.
    let mut renew_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive).unwrap();
    renew_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyExpirationTime(
            ExpirationDuration::from_secs(std::num::NonZero::new(365 * 24 * 3600).unwrap()),
        ))
        .unwrap(),
    ];
    let renewal = renew_cfg
        .sign_certification(
            primary,
            primary.public_key(),
            &Password::empty(),
            Tag::UserId,
            uid,
        )
        .unwrap();

    let mut update = alice_sec.to_public_key();
    update.details.users[0].signatures = vec![renewal];

    VERIFY_CERT_CALLS.with(|c| c.set(0));
    merge_public_key(&mut orig, update);
    let calls = VERIFY_CERT_CALLS.with(|c| c.get());

    assert_eq!(
            calls, 1,
            "admitting 1 renewal on a UID with 1,200 legacy V4 third-party certs must verify only the renewal (0 stored-cert recounts), got {calls}"
        );
    assert_eq!(
        orig.details.users[0].signatures.len(),
        1 + 1_200 + 1,
        "renewal must be admitted alongside all 1,200 legacy V4 third-party certs"
    );
    assert!(
        orig.details.users[0]
            .signatures
            .iter()
            .any(|s| s.key_expiration_time().is_some()),
        "admitted renewal self-certification must be present on the merged UID"
    );
}

#[test]
fn exhausted_classification_budget_preserves_stored_legacy_self_signatures() {
    use pgp::packet::SignatureConfig;
    use pgp::types::{Password, Timestamp};

    let uid_labels: Vec<String> = (0..5)
        .map(|i| format!("Alice <exhaust-{i}@example.org>"))
        .collect();
    let uid_refs: Vec<&str> = uid_labels.iter().map(String::as_str).collect();
    let alice = crate::create_key_simple("", &uid_refs).unwrap();
    let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();

    let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let carol_pub = crate::internal::parse_public_key(carol.public_key.as_bytes()).unwrap();
    let primary = &alice_sec.primary_key;
    let primary_pub = primary.public_key();
    let base_ts = Timestamp::now().as_secs();

    // Build a valid legacy V4 self-certification on UID 4 carrying Alice's
    // IssuerKeyId ONLY in the unhashed area (no hashed issuer).
    let uid4 = &alice_sec.details.users[4].id;
    let mut legacy_self_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::CertPositive).unwrap();
    legacy_self_cfg.hashed_subpackets =
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 5,
            )))
            .unwrap(),
        ];
    legacy_self_cfg.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(primary_pub.legacy_key_id())).unwrap()];
    let legacy_self = legacy_self_cfg
        .sign_certification(primary, primary_pub, &Password::empty(), Tag::UserId, uid4)
        .unwrap();
    assert!(
        legacy_self
            .verify_certification(primary_pub, Tag::UserId, uid4)
            .is_ok(),
        "test setup: legacy V4 self-certification must verify"
    );

    // Duplicate carrying a foreign (Carol) unhashed IssuerKeyId instead of Alice's.
    let mut foreign_dup = strip_all_unhashed(&legacy_self);
    foreign_dup
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_pub.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    // Part A: In `merge_into_existing_component`, exhaust the 4,096 merge-wide
    // verification budget across UIDs 0..4, then present `foreign_dup` on UID 4.
    let mut orig = alice_sec.to_public_key();
    orig.details.users[4].signatures = vec![legacy_self.clone()];

    let mut update = alice_sec.to_public_key();
    for uid_idx in 0..4usize {
        let tmpl = update.details.users[uid_idx].signatures[0].clone();
        let base_salt = (uid_idx as u32) * 2_000;
        update.details.users[uid_idx].signatures.clear();
        for j in 0..MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT as u32 {
            let salt = base_salt + j + 1;
            let mut cfg = tmpl.config().unwrap().clone();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    base_ts.saturating_sub(1_000 + salt),
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint()))
                    .unwrap(),
            ];
            let mut prefix = tmpl.signed_hash_value().unwrap();
            prefix[0] ^= (salt & 0xff) as u8;
            prefix[1] ^= ((salt >> 8) & 0xff) as u8;
            update.details.users[uid_idx].signatures.push(
                Signature::from_config(cfg, prefix, tmpl.signature().unwrap().clone()).unwrap(),
            );
        }
    }
    update.details.users[4].signatures = vec![foreign_dup.clone()];

    merge_public_key(&mut orig, update);
    assert_eq!(orig.details.users[4].signatures.len(), 1);
    assert_eq!(
            orig.details.users[4].signatures[0], legacy_self,
            "stored legacy V4 self-certification must remain untouched when classification budget is exhausted"
        );
    assert!(
        orig.details.users[4].signatures[0]
            .verify_certification(primary_pub, Tag::UserId, uid4)
            .is_ok(),
        "preserved legacy V4 self-certification must continue to verify"
    );

    // Part B: Direct canonicalization checks (`dedup_component_signatures`
    // and `dedup_key_signatures`) under an exhausted budget must likewise
    // preserve the stored legacy V4 self-signature untouched.
    let mut exhausted = MergeVerifyBudget::new();
    while exhausted.try_consume_non_revocation() {}
    // Make merge-wide budget exhausted so `begin_component()` does not refill it.
    exhausted.merge_attempts = MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE;

    let mut stored_comp = vec![legacy_self.clone(), foreign_dup];
    dedup_component_signatures(
        &mut stored_comp,
        primary_pub,
        Tag::UserId,
        uid4,
        &mut exhausted,
    );
    assert_eq!(stored_comp.len(), 1);
    assert_eq!(
            stored_comp[0], legacy_self,
            "dedup_component_signatures must preserve stored legacy V4 self-cert when budget is exhausted"
        );

    let mut legacy_direct_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::Key).unwrap();
    legacy_direct_cfg.hashed_subpackets =
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                base_ts - 6,
            )))
            .unwrap(),
        ];
    legacy_direct_cfg.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(primary_pub.legacy_key_id())).unwrap()];
    let legacy_direct = legacy_direct_cfg
        .sign_key(primary, &Password::empty(), primary_pub)
        .unwrap();
    let mut foreign_direct_dup = strip_all_unhashed(&legacy_direct);
    foreign_direct_dup
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::IssuerKeyId(
                carol_pub.primary_key.legacy_key_id(),
            ))
            .unwrap(),
        )
        .unwrap();

    let mut stored_direct = vec![legacy_direct.clone(), foreign_direct_dup];
    dedup_key_signatures(&mut stored_direct, primary_pub, &mut exhausted);
    assert_eq!(stored_direct.len(), 1);
    assert_eq!(
            stored_direct[0], legacy_direct,
            "dedup_key_signatures must preserve stored legacy V4 direct-key sig when budget is exhausted"
        );
    assert!(stored_direct[0].verify_key(primary_pub).is_ok());
}

#[test]
fn interleaved_bogus_issuer_cleanup_preserves_order_in_linear_time() {
    let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let carol = crate::create_key_simple("", &["Carol <carol@example.org>"]).unwrap();
    let alice_pub = crate::internal::parse_public_key(alice.public_key.as_bytes()).unwrap();
    let carol_pub = crate::internal::parse_public_key(carol.public_key.as_bytes()).unwrap();

    let base_sig = strip_all_unhashed(&alice_pub.details.users[0].signatures[0]);
    let count = 2_000usize;

    // Interleave 2,000 bogus foreign IssuerKeyIds with 2,000 benign PolicyURIs.
    let mut self_sig = base_sig.clone();
    for i in 0..count {
        self_sig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(
                    carol_pub.primary_key.legacy_key_id(),
                ))
                .unwrap(),
            )
            .unwrap();
        self_sig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://example.org/p/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
    }
    strip_non_matching_unhashed_issuers(&mut self_sig, &alice_pub.primary_key);
    let kept_self = &self_sig.config().unwrap().unhashed_subpackets;
    assert_eq!(kept_self.len(), count);
    for (i, sp) in kept_self.iter().enumerate() {
        assert_eq!(
            sp.data,
            SubpacketData::PolicyURI(format!("https://example.org/p/{i}")),
            "retained PolicyURI order must be preserved at index {i}"
        );
    }

    // Interleave 2,000 conflicting primary IssuerKeyIds with 2,000 PolicyURIs
    // on a third-party certification (with no hashed issuer).
    let mut tp_cfg = base_sig.config().unwrap().clone();
    tp_cfg.hashed_subpackets.retain(|sp| {
        !matches!(
            sp.data,
            SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)
        )
    });
    let mut tp_sig = Signature::from_config(
        tp_cfg,
        base_sig.signed_hash_value().unwrap(),
        base_sig.signature().unwrap().clone(),
    )
    .unwrap();
    for i in 0..count {
        tp_sig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(
                    alice_pub.primary_key.legacy_key_id(),
                ))
                .unwrap(),
            )
            .unwrap();
        tp_sig
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::PolicyURI(format!(
                    "https://third.example/p/{i}"
                )))
                .unwrap(),
            )
            .unwrap();
    }
    strip_conflicting_third_party_unhashed_issuers(&mut tp_sig, &alice_pub.primary_key);
    let kept_tp = &tp_sig.config().unwrap().unhashed_subpackets;
    assert_eq!(kept_tp.len(), count);
    for (i, sp) in kept_tp.iter().enumerate() {
        assert_eq!(
            sp.data,
            SubpacketData::PolicyURI(format!("https://third.example/p/{i}")),
            "retained third-party PolicyURI order must be preserved at index {i}"
        );
    }
}

#[test]
fn cached_valid_backsig_survives_exhausted_budget_across_scan_sanitize_and_merge() {
    use pgp::packet::{KeyFlags, SignatureConfig};
    use pgp::types::{Password, Timestamp};

    let alice = crate::create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
    let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
    let primary = &secret.primary_key;
    let primary_pub = primary.public_key();
    let sign_idx = secret
        .secret_subkeys
        .iter()
        .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_sk = &secret.secret_subkeys[sign_idx];
    let sign_pub = sign_sk.key.public_key().clone();
    let base_ts = Timestamp::now().as_secs();

    let valid_backsig = sign_sk
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary_pub, &Password::empty())
        .unwrap();
    let mut forged_cfg = valid_backsig.config().unwrap().clone();
    forged_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts.saturating_sub(500),
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(sign_pub.fingerprint())).unwrap(),
    ];
    let mut forged_prefix = valid_backsig.signed_hash_value().unwrap();
    forged_prefix[0] ^= 0x5A;
    let uncached_forged_backsig = Signature::from_config(
        forged_cfg,
        forged_prefix,
        valid_backsig.signature().unwrap().clone(),
    )
    .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);

    // Seed the back-signature cache with `valid_backsig`, then exhaust the
    // budget completely.
    let mut budget = MergeVerifyBudget::new();
    assert_eq!(
        budget.verify_backsig(primary_pub, &sign_pub, &valid_backsig),
        BacksigCheck::Valid
    );
    while budget.try_consume_non_revocation() {}
    assert!(!budget.has_non_revocation_budget());

    VERIFY_BACKSIG_CALLS.with(|c| c.set(0));

    // 1. `subkey_binding_has_valid_backsig_budgeted`: an uncached forged
    // hashed entry before the cached-valid entry must still accept the binding.
    let mut hashed_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    hashed_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts - 10,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
            uncached_forged_backsig.clone(),
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
            valid_backsig.clone(),
        )))
        .unwrap(),
    ];
    let hashed_binding = hashed_cfg
        .sign_subkey_binding(primary, primary_pub, &Password::empty(), &sign_pub)
        .unwrap();
    assert!(
            subkey_binding_has_valid_backsig_budgeted(
                primary_pub,
                &sign_pub,
                &hashed_binding,
                &mut budget
            ),
            "scan must keep consulting cache after exhausted-budget miss and accept cached-valid backsig"
        );

    // 2. First-seen sanitization (`sanitize_incoming_unhashed`) must drop
    // the uncached entry while retaining the later cached-valid backsig.
    let mut bare_cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    bare_cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            base_ts - 5,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary_pub.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let bare_binding = bare_cfg
        .sign_subkey_binding(primary, primary_pub, &Password::empty(), &sign_pub)
        .unwrap();

    let ctx = UnhashedMergeContext::Subkey {
        primary: primary_pub,
        subkey: &sign_pub,
    };
    let mut first_seen = bare_binding.clone();
    first_seen
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                uncached_forged_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    first_seen
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    assert!(sanitize_incoming_unhashed(
        &mut first_seen,
        ctx,
        &mut budget
    ));
    let first_seen_embedded: Vec<&Signature> = first_seen
        .config()
        .unwrap()
        .unhashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::EmbeddedSignature(bs) => Some(bs.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(first_seen_embedded.len(), 1);
    assert!(
        same_signed_content(first_seen_embedded[0], &valid_backsig),
        "first-seen sanitization must retain later cached-valid backsig after budget exhaustion"
    );

    // 3. Duplicate merging (`merge_unhashed`) must likewise skip the
    // uncached entry and admit the later cached-valid backsig.
    let mut target = bare_binding.clone();
    let mut source = bare_binding;
    source
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                uncached_forged_backsig,
            )))
            .unwrap(),
        )
        .unwrap();
    source
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();
    merge_unhashed(&mut target, &source, ctx, &mut budget);
    let merged_embedded: Vec<&Signature> = target
        .config()
        .unwrap()
        .unhashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::EmbeddedSignature(bs) => Some(bs.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(merged_embedded.len(), 1);
    assert!(
        same_signed_content(merged_embedded[0], &valid_backsig),
        "duplicate merging must retain later cached-valid backsig after budget exhaustion"
    );

    assert_eq!(
        VERIFY_BACKSIG_CALLS.with(|c| c.get()),
        0,
        "all three post-exhaustion paths must perform 0 additional crypto verifications"
    );
}

#[test]
fn canonicalize_subkeys_indexed_folds_duplicates_and_upgrades_stubs() {
    use pgp::packet::SecretSubkey;
    use pgp::types::KeyDetails as _;

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let alice_sec = parse_secret_key(&alice.secret_key).unwrap();
    let alice_pub = alice_sec.to_public_key();

    // 1. `canonicalize_public_subkeys`: fold 200 duplicate copies carrying
    //    distinct bindings into one subkey per fingerprint without dropping
    //    any stored signature.
    let mut bloated_pub_subkeys = Vec::new();
    for _ in 0..100 {
        for sk in &alice_pub.public_subkeys {
            bloated_pub_subkeys.push(sk.clone());
        }
    }
    let mut budget = MergeVerifyBudget::new();
    canonicalize_public_subkeys(
        &mut bloated_pub_subkeys,
        &alice_pub.primary_key,
        &mut budget,
    );
    assert_eq!(
        bloated_pub_subkeys.len(),
        alice_pub.public_subkeys.len(),
        "indexed public subkey canonicalization must collapse all duplicates"
    );

    // 2. `canonicalize_secret_key`: upgrade a GNU dummy secret subkey stub
    //    from a later duplicate carrying real secret material, and fold
    //    duplicate public subkeys into the matching secret subkey.
    let real_sk = alice_sec.secret_subkeys[0].clone();
    let dummy_params = SecretParams::Encrypted(pgp::types::EncryptedSecretParams::new(
        Vec::new().into(),
        S2kParams::Cfb {
            sym_alg: pgp::crypto::sym::SymmetricKeyAlgorithm::Plaintext,
            s2k: StringToKey::Private {
                typ: 101,
                unknown: b"\x08GNU\x01".to_vec().into(),
            },
            iv: Vec::new().into(),
        },
    ));
    let dummy_key = SecretSubkey::new(real_sk.key.public_key().clone(), dummy_params)
        .expect("construct GNU dummy secret subkey");
    let dummy_sk = pgp::composed::SignedSecretSubKey::new(dummy_key, Vec::new());

    let mut sec_with_dups = alice_sec.clone();
    sec_with_dups.secret_subkeys = vec![dummy_sk, real_sk.clone()];
    sec_with_dups.public_subkeys = vec![
        SignedPublicSubKey::new(real_sk.key.public_key().clone(), real_sk.signatures.clone()),
        alice_pub.public_subkeys[1].clone(),
        alice_pub.public_subkeys[1].clone(),
    ];

    let mut sec_budget = MergeVerifyBudget::new();
    canonicalize_secret_key(&mut sec_with_dups, &mut sec_budget);

    assert_eq!(sec_with_dups.secret_subkeys.len(), 1);
    assert!(
        has_usable_secret_material(sec_with_dups.secret_subkeys[0].key.secret_params()),
        "indexed secret canonicalization must upgrade GNU dummy stub to real secret material"
    );
    assert_eq!(
            sec_with_dups.public_subkeys.len(),
            1,
            "public subkey already in secret_subkeys must fold into secret_subkeys and duplicate public subkeys must collapse"
        );
    assert_eq!(
        sec_with_dups.public_subkeys[0].fingerprint(),
        alice_pub.public_subkeys[1].fingerprint()
    );
}

#[test]
fn deduplicate_matching_target_issuers_preserves_exhausted_budget_stored_backsig() {
    use pgp::packet::{KeyFlags, SignatureConfig};
    use pgp::types::{KeyDetails as _, Password, Timestamp};

    let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
    let alice_sec = parse_secret_key(&alice.secret_key).unwrap();
    let primary = &alice_sec.primary_key;

    let sign_sk = alice_sec
        .secret_subkeys
        .iter()
        .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
        .expect("alice has signing subkey");
    let sign_pub = sign_sk.key.public_key().clone();

    let valid_backsig = sign_sk
        .key
        .sign_primary_key_binding(&mut rand::rng(), primary.public_key(), &Password::empty())
        .unwrap();

    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut cfg =
        SignatureConfig::from_key(&mut rand::rng(), primary, SignatureType::SubkeyBinding).unwrap();
    cfg.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let mut target = cfg
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &sign_pub)
        .unwrap();
    let source = target.clone();

    // Poison `target` with 31 duplicate copies of the matching primary
    // IssuerKeyId plus a stored unhashed EmbeddedSignature back-signature.
    for _ in 0..31 {
        target
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::IssuerKeyId(primary.legacy_key_id())).unwrap(),
            )
            .unwrap();
    }
    target
        .unhashed_subpacket_push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                valid_backsig.clone(),
            )))
            .unwrap(),
        )
        .unwrap();

    // Exhaust the verification budget BEFORE merging so the stored
    // back-signature cannot be cryptographically verified.
    let mut budget = MergeVerifyBudget::new();
    while budget.try_consume_non_revocation() {}
    assert!(!budget.has_non_revocation_budget());

    let ctx = UnhashedMergeContext::Subkey {
        primary: primary.public_key(),
        subkey: &sign_pub,
    };
    merge_unhashed(&mut target, &source, ctx, &mut budget);

    let unhashed = &target.config().unwrap().unhashed_subpackets;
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
        "duplicate matching primary IssuerKeyIds on target must collapse to 1, got {kid_count}"
    );
    assert_eq!(
        backsig_count, 1,
        "stored unhashed back-signature whose verification budget is exhausted must be preserved"
    );
}
