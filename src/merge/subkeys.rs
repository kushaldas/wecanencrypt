//! Subkey admission, binding verification and secret packet promotion.
use super::*;

/// Aggregated incoming view of a single subkey fingerprint across both
/// `public_subkeys` and `secret_subkeys` in an update certificate.
///
/// Grouping all incoming packets for a fingerprint before admission ensures
/// that a split update — e.g. a verified `SubkeyRevocation` attached to one
/// packet (or in `public_subkeys`) and a verified `SubkeyBinding` attached to
/// another packet (or in `secret_subkeys`) — is evaluated as a single logical
/// subkey so verified revocations are never dropped before the binding arrives.
struct GroupedIncomingSubkey {
    public_key: PublicSubkey,
    secret_key: Option<pgp::packet::SecretSubkey>,
    signatures: Vec<Signature>,
}

/// Merge an update into an existing secret key in place, preserving and
/// upgrading usable secret key material while verifying all incoming packets.
///
/// Pipeline (extending `rpgpie`'s `Tsk::merge` to all secret/public
/// combinations with merge-time cryptographic verification per ADR 0002,
/// ADR 0008, ADR 0009, and ADR 0010):
/// 1. Canonicalize `orig` (uncapped): collapse duplicate components, fold
///    any `public_subkeys` entry already present in `secret_subkeys` into the
///    secret entry, prefer usable secret material over GNU dummy stubs, and
///    deduplicate within-component duplicate signatures.
/// 2. Upgrade `orig.primary_key` if it is a GNU dummy stub (or empty encrypted
///    payload) and the incoming secret primary carries usable secret material
///    for identical public key parameters.
/// 3. Merge `details` via [`merge_details`].
/// 4. Group all incoming `public_subkeys` and `secret_subkeys` by fingerprint
///    into [`GroupedIncomingSubkey`], rejecting version or public-parameter
///    mismatches and preferring usable secret material over stubs.
/// 5. For each grouped subkey, verify incoming signatures once per distinct
///    signed payload via [`filter_verified_subkey_signature_groups`] and either:
///    - merge into the matching `orig.secret_subkeys` entry (upgrading a stub
///      if real secret material arrived),
///    - promote from `orig.public_subkeys` to `orig.secret_subkeys` (retaining
///      all stored `prior_sigs` before capping new incoming bindings),
///    - merge into the matching `orig.public_subkeys` entry, or
///    - admit as a new subkey only if at least one verified `SubkeyBinding`
///      survives filtering and the subkey count cap is not exceeded.
pub(super) fn merge_secret_key(orig: &mut SignedSecretKey, source: PublicOrSecret) {
    // Give stored-data canonicalization its own bounded verification budget so
    // duplicate signatures already present in `orig` can never starve incoming
    // update verification, while remaining bounded against malformed stored keys.
    let mut canonical_budget = MergeVerifyBudget::new();
    canonicalize_secret_key(orig, &mut canonical_budget);
    let mut budget = MergeVerifyBudget::new();
    let budget = &mut budget;
    let primary_pub = orig.primary_key.public_key().clone();

    let (src_primary, src_details, src_pub_subkeys, src_sec_subkeys) = match source {
        PublicOrSecret::Secret(sec) => (
            Some(sec.primary_key),
            sec.details,
            sec.public_subkeys,
            Some(sec.secret_subkeys),
        ),
        PublicOrSecret::Public(pubk) => (None, pubk.details, pubk.public_subkeys, None),
    };

    // If `orig`'s primary is a GNU dummy stub (or empty encrypted payload)
    // and `src` carries real secret material for the exact same primary key,
    // upgrade the primary secret packet.
    if let Some(incoming_primary) = src_primary {
        if !has_usable_secret_material(orig.primary_key.secret_params())
            && has_usable_secret_material(incoming_primary.secret_params())
            && key_material_matches(orig.primary_key.public_key(), incoming_primary.public_key())
        {
            orig.primary_key = incoming_primary;
        }
    }

    merge_details(&mut orig.details, src_details, &primary_pub, budget);

    merge_subkeys(
        &mut orig.public_subkeys,
        &mut orig.secret_subkeys,
        src_pub_subkeys,
        src_sec_subkeys,
        &primary_pub,
        budget,
    );
}

/// Public-only merges use empty secret collections. Both paths share the
/// same admission caps, grouping, and revocation handling.
pub(super) fn merge_subkeys(
    public_subkeys: &mut Vec<SignedPublicSubKey>,
    secret_subkeys: &mut Vec<pgp::composed::SignedSecretSubKey>,
    src_pub_subkeys: Vec<SignedPublicSubKey>,
    src_sec_subkeys: Option<Vec<pgp::composed::SignedSecretSubKey>>,
    primary_pub: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    // Group incoming public and secret subkey packets by fingerprint in O(N)
    // before filtering signatures so split revocation + binding packets are
    // always evaluated together and usable secret material wins over GNU stubs.
    let mut grouped: Vec<GroupedIncomingSubkey> = Vec::new();
    let mut grouped_positions: HashMap<pgp::types::Fingerprint, usize> = HashMap::new();

    for sk_update in src_pub_subkeys {
        if sk_update.key.version() != primary_pub.version() {
            log::warn!(
                "dropping public subkey {} with mismatched key version {:?}",
                fingerprint_to_hex(&sk_update.key),
                sk_update.key.version()
            );
            continue;
        }
        let upd_fp = sk_update.fingerprint();
        if let Some(&idx) = grouped_positions.get(&upd_fp) {
            let entry = &mut grouped[idx];
            if !key_material_matches(&entry.public_key, &sk_update.key) {
                log::warn!(
                    "dropping public subkey update {} with mismatched public parameters",
                    hex::encode_upper(upd_fp.as_bytes())
                );
                continue;
            }
            entry.signatures.extend(sk_update.signatures);
        } else {
            let idx = grouped.len();
            grouped_positions.insert(upd_fp, idx);
            grouped.push(GroupedIncomingSubkey {
                public_key: sk_update.key,
                secret_key: None,
                signatures: sk_update.signatures,
            });
        }
    }

    if let Some(src_sec) = src_sec_subkeys {
        for sk_update in src_sec {
            let upd_fp = sk_update.key.fingerprint();
            if sk_update.key.version() != primary_pub.version() {
                log::warn!(
                    "dropping secret subkey {} with mismatched key version {:?}",
                    hex::encode_upper(upd_fp.as_bytes()),
                    sk_update.key.version()
                );
                continue;
            }
            let subkey_pub = sk_update.key.public_key().clone();
            if let Some(&idx) = grouped_positions.get(&upd_fp) {
                let entry = &mut grouped[idx];
                if !key_material_matches(&entry.public_key, &subkey_pub) {
                    log::warn!(
                        "dropping secret subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let should_take_secret = match &entry.secret_key {
                    None => true,
                    Some(existing_sec) => {
                        !has_usable_secret_material(existing_sec.secret_params())
                            && has_usable_secret_material(sk_update.key.secret_params())
                    }
                };
                if should_take_secret {
                    entry.secret_key = Some(sk_update.key);
                }
                entry.signatures.extend(sk_update.signatures);
            } else {
                let idx = grouped.len();
                grouped_positions.insert(upd_fp, idx);
                grouped.push(GroupedIncomingSubkey {
                    public_key: subkey_pub,
                    secret_key: Some(sk_update.key),
                    signatures: sk_update.signatures,
                });
            }
        }
    }

    // Index already-stored secret and public subkeys by fingerprint so every
    // incoming subkey lookup runs in O(1) instead of scanning linearly.
    let mut sec_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(secret_subkeys.len());
    for (idx, sk) in secret_subkeys.iter().enumerate() {
        sec_positions.insert(sk.key.fingerprint(), idx);
    }
    let mut pub_positions: HashMap<pgp::types::Fingerprint, usize> =
        HashMap::with_capacity(public_subkeys.len());
    for (idx, sk) in public_subkeys.iter().enumerate() {
        pub_positions.insert(sk.fingerprint(), idx);
    }
    let mut promoted_pub: Vec<bool> = vec![false; public_subkeys.len()];
    let mut active_pub_count = public_subkeys.len();

    for entry in grouped {
        budget.begin_component();
        let upd_fp = entry.public_key.fingerprint();

        if let Some(incoming_sec_key) = entry.secret_key {
            if let Some(&sec_idx) = sec_positions.get(&upd_fp) {
                let existing = &mut secret_subkeys[sec_idx];
                if !key_material_matches(existing.key.public_key(), &entry.public_key) {
                    log::warn!(
                        "dropping secret subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                if !has_usable_secret_material(existing.key.secret_params())
                    && has_usable_secret_material(incoming_sec_key.secret_params())
                {
                    existing.key = incoming_sec_key;
                }
                let existing_pub = existing.key.public_key().clone();
                merge_into_existing_subkey(
                    &mut existing.signatures,
                    entry.signatures,
                    primary_pub,
                    &existing_pub,
                    budget,
                );
            } else {
                // Collect any already-known signatures from `public_subkeys`
                // for this fingerprint (revocations, historical bindings).
                let prior_pub_idx = pub_positions.get(&upd_fp).copied();
                if let Some(idx) = prior_pub_idx {
                    if !key_material_matches(&public_subkeys[idx].key, &entry.public_key) {
                        log::warn!(
                            "dropping secret subkey promotion {} with mismatched public parameters",
                            hex::encode_upper(upd_fp.as_bytes())
                        );
                        continue;
                    }
                } else if active_pub_count + secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY {
                    log::warn!(
                        "dropping new secret subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                } else if !budget.has_non_revocation_budget() {
                    // A brand-new subkey cannot be admitted without verifying a
                    // `SubkeyBinding`, so skip immediately once the merge-wide
                    // non-revocation verification budget is exhausted.
                    continue;
                }

                // Preserve all already-stored public-side signatures (including
                // revocations and newer bindings) BEFORE applying the signature
                // cap to incoming additions, skipping outer re-verification on
                // already-stored bindings.
                let mut combined_sigs: Vec<Signature> = prior_pub_idx
                    .map(|idx| public_subkeys[idx].signatures.clone())
                    .unwrap_or_default();
                let added_verified_binding = merge_into_existing_subkey(
                    &mut combined_sigs,
                    entry.signatures,
                    primary_pub,
                    &entry.public_key,
                    budget,
                );

                // Require a verified binding signature before admitting or
                // promoting a secret subkey. When promoting from
                // `public_subkeys` without a newly verified incoming binding,
                // verify lazily that at least one stored prior binding is valid.
                let has_verified_binding = added_verified_binding
                    || (prior_pub_idx.is_some()
                        && has_any_verified_stored_subkey_binding(
                            primary_pub,
                            &entry.public_key,
                            &combined_sigs,
                            budget,
                        ));
                if !has_verified_binding {
                    // Even when promotion to `secret_subkeys` is rejected
                    // (for example, an existing signing public subkey lacks a
                    // valid back-signature), preserve any filtered signature
                    // changes (such as a verified `SubkeyRevocation`) on the
                    // existing public subkey entry so revocations are never lost.
                    if let Some(idx) = prior_pub_idx {
                        public_subkeys[idx].signatures = combined_sigs;
                    }
                    log::warn!(
                        "dropping secret subkey {} with no valid binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }

                if let Some(idx) = prior_pub_idx {
                    promoted_pub[idx] = true;
                    pub_positions.remove(&upd_fp);
                    active_pub_count -= 1;
                }
                let new_sec_idx = secret_subkeys.len();
                sec_positions.insert(upd_fp, new_sec_idx);
                secret_subkeys.push(pgp::composed::SignedSecretSubKey::new(
                    incoming_sec_key,
                    combined_sigs,
                ));
            }
        } else {
            // Public-only incoming subkey: route signatures into an existing
            // secret or public subkey (skipping outer re-verification on
            // already-stored bindings), or admit as a new public subkey if it
            // carries a verified binding and respects the subkey cap.
            if let Some(&sec_idx) = sec_positions.get(&upd_fp) {
                let existing_sec = &mut secret_subkeys[sec_idx];
                if !key_material_matches(existing_sec.key.public_key(), &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let existing_pub = existing_sec.key.public_key().clone();
                merge_into_existing_subkey(
                    &mut existing_sec.signatures,
                    entry.signatures,
                    primary_pub,
                    &existing_pub,
                    budget,
                );
            } else if let Some(&pub_idx) = pub_positions.get(&upd_fp) {
                let existing_pub = &mut public_subkeys[pub_idx];
                if !key_material_matches(&existing_pub.key, &entry.public_key) {
                    log::warn!(
                        "dropping public subkey update {} with mismatched public parameters",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                merge_into_existing_subkey(
                    &mut existing_pub.signatures,
                    entry.signatures,
                    primary_pub,
                    &existing_pub.key,
                    budget,
                );
            } else {
                if active_pub_count + secret_subkeys.len() >= MAX_SUBKEYS_PER_KEY {
                    log::warn!(
                        "dropping new public subkey {}: reached max subkeys ({})",
                        hex::encode_upper(upd_fp.as_bytes()),
                        MAX_SUBKEYS_PER_KEY
                    );
                    continue;
                }
                if !budget.has_non_revocation_budget() {
                    continue;
                }
                let groups = group_by_signed_content(entry.signatures);
                let verified_sigs = filter_verified_subkey_signature_groups(
                    primary_pub,
                    &entry.public_key,
                    groups,
                    0,
                    budget,
                );
                if !has_subkey_binding(&verified_sigs) {
                    log::warn!(
                        "dropping new public subkey {} without a verified binding signature",
                        hex::encode_upper(upd_fp.as_bytes())
                    );
                    continue;
                }
                let new_pub_idx = public_subkeys.len();
                pub_positions.insert(upd_fp, new_pub_idx);
                promoted_pub.push(false);
                active_pub_count += 1;
                public_subkeys.push(SignedPublicSubKey::new(entry.public_key, verified_sigs));
            }
        }
    }

    if promoted_pub.iter().any(|&p| p) {
        let mut idx = 0usize;
        public_subkeys.retain(|_| {
            let keep = !promoted_pub[idx];
            idx += 1;
            keep
        });
    }
}

/// True when `sigs` contains at least one `SubkeyBinding` (0x18) signature.
fn has_subkey_binding(sigs: &[Signature]) -> bool {
    sigs.iter()
        .any(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
}

/// Check whether a `SubkeyBinding` carries at least one cryptographically
/// verified primary-key binding back-signature (0x19) across all hashed and
/// unhashed `EmbeddedSignature` subpackets, using `budget` for signed-content
/// result caching and CPU budgeting.
///
/// Continues scanning after a [`BacksigCheck::BudgetExhausted`] cache miss so
/// a later entry whose signed content is already cached as valid is still
/// accepted without performing any additional cryptographic verifications.
///
/// Downstream consumers (`renew_subkeys` in `src/internal/renewal.rs` and
/// `has_verified_lookup_binding` in `src/network.rs`) scan the exact same
/// `subkey_binding_embedded_signatures` iterator so bindings admitted here
/// with an invalid earlier hashed `EmbeddedSignature` followed by a valid
/// back-signature are accepted consistently across the crate.
pub(super) fn subkey_binding_has_valid_backsig_budgeted(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    binding: &Signature,
    budget: &mut MergeVerifyBudget,
) -> bool {
    for backsig in subkey_binding_embedded_signatures(binding) {
        match budget.verify_backsig(primary, subkey_pub, backsig) {
            BacksigCheck::Valid => return true,
            BacksigCheck::Invalid | BacksigCheck::BudgetExhausted => {}
        }
    }
    false
}

/// Remove invalid unhashed `EmbeddedSignature` subpackets from `sig` so they
/// cannot shadow a valid back-signature, deduplicate repeated identical
/// back-signatures by [`same_signed_content`], and sanitize any retained
/// verified back-signature's own unhashed area in O(N) time.
///
/// Uses `budget` for cached, bounded verification: if the verification budget
/// is exhausted on an uncached stored back-signature, that stored entry is
/// left intact rather than mistakenly deleted, while later cached-valid or
/// cached-invalid entries still consult the cache with zero crypto calls.
pub(super) fn strip_invalid_and_sanitize_unhashed_embedded_sigs(
    sig: &mut Signature,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) {
    enum StoredAction {
        KeepOriginal,
        Replace(Subpacket),
        Remove,
    }

    let (actions, any_change) = {
        let Some(config) = sig.config() else {
            return;
        };
        let n = config.unhashed_subpackets.len();
        if n == 0 {
            return;
        }

        let mut actions: Vec<StoredAction> = Vec::with_capacity(n);
        let mut seen_valid_backsigs: Vec<&Signature> = Vec::new();
        let mut seen_exhausted_backsigs: HashMap<[u8; 32], Vec<&Subpacket>> = HashMap::new();
        let mut any_change = false;

        for sp in &config.unhashed_subpackets {
            match &sp.data {
                SubpacketData::EmbeddedSignature(backsig) => {
                    if seen_valid_backsigs
                        .iter()
                        .any(|prev| same_signed_content(prev, backsig))
                    {
                        actions.push(StoredAction::Remove);
                        any_change = true;
                        continue;
                    }
                    match budget.verify_backsig(primary, subkey_pub, backsig) {
                        BacksigCheck::Valid => {
                            if let Some(sanitized_sp) = sanitize_embedded_backsig(
                                backsig,
                                subkey_pub,
                                sp.is_critical,
                                usize::MAX,
                            ) {
                                seen_valid_backsigs.push(backsig);
                                if sanitized_sp == *sp {
                                    actions.push(StoredAction::KeepOriginal);
                                } else {
                                    actions.push(StoredAction::Replace(sanitized_sp));
                                    any_change = true;
                                }
                            } else {
                                actions.push(StoredAction::Remove);
                                any_change = true;
                            }
                        }
                        BacksigCheck::Invalid => {
                            actions.push(StoredAction::Remove);
                            any_change = true;
                        }
                        BacksigCheck::BudgetExhausted => {
                            // Fail safe for already-stored data: preserve the
                            // first copy of each unverified stored back-signature
                            // when the merge budget runs out, while collapsing
                            // exact duplicates in O(1) amortized time so repeated
                            // copies cannot exhaust essential slots.
                            let bucket = seen_exhausted_backsigs
                                .entry(subpacket_digest(sp))
                                .or_default();
                            if bucket.contains(&sp) {
                                actions.push(StoredAction::Remove);
                                any_change = true;
                            } else {
                                bucket.push(sp);
                                actions.push(StoredAction::KeepOriginal);
                            }
                        }
                    }
                }
                _ => actions.push(StoredAction::KeepOriginal),
            }
        }
        (actions, any_change)
    };

    if !any_change {
        return;
    }

    let rebuilt: Vec<Subpacket> = {
        let Some(config) = sig.config() else {
            return;
        };
        actions
            .into_iter()
            .enumerate()
            .filter_map(|(idx, action)| match action {
                StoredAction::KeepOriginal => Some(config.unhashed_subpackets[idx].clone()),
                StoredAction::Replace(sp) => Some(sp),
                StoredAction::Remove => None,
            })
            .collect()
    };
    if !replace_unhashed_subpackets(sig, rebuilt) {
        log::warn!("failed to normalize or rewrite stored embedded back-signature subpackets");
    }
}

/// Filter grouped incoming subkey signatures against `primary`, applying both
/// the binding admission cap and the shared non-revocation verification budget
/// while keeping `SubkeyRevocation` (0x28) completely uncapped and unbudgeted.
///
/// Grouping before checking [`subkey_binding_has_valid_backsig_budgeted`]
/// ensures that:
/// - Each distinct signed payload is cryptographically verified at most once.
/// - If one incoming copy of a signing-subkey binding carries optional
///   metadata and another duplicate copy carries the valid unhashed
///   back-signature, both are combined before back-signature enforcement.
///
/// Keeps only:
/// - `SubkeyBinding` (0x18) signatures that pass `binding_hash_allowed`
///   (RFC 9980 §7.2), cryptographically verify against `primary`, and (if the
///   signing flag is set) carry a verified primary-key binding back-signature
///   (0x19).
/// - `SubkeyRevocation` (0x28) signatures that cryptographically verify
///   against `primary`.
fn filter_verified_subkey_signature_groups(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    groups: Vec<(Signature, Vec<Signature>)>,
    existing_binding_count: usize,
    budget: &mut MergeVerifyBudget,
) -> Vec<Signature> {
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut verified = Vec::new();
    let mut binding_count = existing_binding_count;

    for (mut rep, extras) in groups {
        match rep.typ() {
            Some(SignatureType::SubkeyBinding) => {
                if binding_count >= MAX_SELF_SIGNATURES_PER_COMPONENT {
                    continue;
                }
                if !binding_hash_allowed(&rep, subkey_pub) {
                    log::warn!(
                        "dropping subkey {} binding with disallowed hash {:?}",
                        fingerprint_to_hex(subkey_pub),
                        rep.hash_alg()
                    );
                    continue;
                }
                if !budget.try_consume_non_revocation() {
                    continue;
                }
                if !verify_subkey_sig(&rep, primary, subkey_pub) {
                    continue;
                }
                if !sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    continue;
                }
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                if rep.key_flags().sign()
                    && !subkey_binding_has_valid_backsig_budgeted(primary, subkey_pub, &rep, budget)
                {
                    log::warn!(
                        "dropping signing subkey {} binding without valid back-signature",
                        fingerprint_to_hex(subkey_pub)
                    );
                    continue;
                }
                verified.push(rep);
                binding_count += 1;
            }
            // Subkey revocations bypass both the binding cap and the
            // non-revocation verification budget.
            Some(SignatureType::SubkeyRevocation)
                if verify_subkey_sig(&rep, primary, subkey_pub)
                    && sanitize_incoming_unhashed(&mut rep, ctx, budget) =>
            {
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                verified.push(rep);
            }
            _ => {}
        }
    }
    verified
}

/// Lazily check whether an already-stored signature list contains at least one
/// cryptographically verified `SubkeyBinding` (used when promoting an existing
/// public subkey to `secret_subkeys` without a newly admitted incoming binding).
fn has_any_verified_stored_subkey_binding(
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    stored_sigs: &[Signature],
    budget: &mut MergeVerifyBudget,
) -> bool {
    for sig in stored_sigs {
        if sig.typ() != Some(SignatureType::SubkeyBinding) || !binding_hash_allowed(sig, subkey_pub)
        {
            continue;
        }
        if !budget.try_consume_non_revocation() {
            return false;
        }
        if verify_subkey_sig(sig, primary, subkey_pub)
            && (!sig.key_flags().sign()
                || subkey_binding_has_valid_backsig_budgeted(primary, subkey_pub, sig, budget))
        {
            return true;
        }
    }
    false
}

/// True when `target` and `source` have different unhashed subpacket lists
/// (for example when `target` holds a poisoned `[bad_backsig, valid_backsig]`
/// list and `source` carries only `[valid_backsig]`).
pub(super) fn unhashed_subpackets_differ(target: &Signature, source: &Signature) -> bool {
    match (target.config(), source.config()) {
        (Some(c1), Some(c2)) => c1.unhashed_subpackets != c2.unhashed_subpackets,
        _ => false,
    }
}

/// True when `sig` carries more than one unhashed `EmbeddedSignature`
/// subpacket (which can indicate a forged back-signature shadowing a valid
/// one).
fn has_multiple_unhashed_embedded_sigs(sig: &Signature) -> bool {
    sig.config().is_some_and(|c| {
        c.unhashed_subpackets
            .iter()
            .filter(|sp| matches!(sp.data, SubpacketData::EmbeddedSignature(_)))
            .count()
            > 1
    })
}

/// Merge incoming signatures into an already-present subkey in O(M + N) time:
/// - Matches incoming groups against `target` via [`SignedContentIndex`] first,
///   skipping outer `verify_subkey_binding` calls on already-stored bindings
///   while still merging safe unhashed subpackets (and cryptographically
///   verifying any incoming `EmbeddedSignature` back-signatures through
///   `budget`).
/// - Verifies only genuinely unseen incoming groups via
///   [`filter_verified_subkey_signature_groups`], bounding non-revocation
///   binding verifications while keeping `SubkeyRevocation` uncapped.
///
/// Returns `true` if at least one newly verified `SubkeyBinding` was admitted.
pub(super) fn merge_into_existing_subkey(
    target: &mut Vec<Signature>,
    incoming: Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) -> bool {
    budget.begin_component();
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut target_index = SignedContentIndex::from_signatures(target);
    let mut unseen_groups = Vec::new();

    for (rep, extras) in group_by_signed_content(incoming) {
        let digest = signed_content_digest(&rep);
        if let Some(pos) = target_index.find_in_slice(target, &rep, digest) {
            let existing = &target[pos];
            let membership = existing
                .config()
                .map(|config| SubpacketSet::from_slice(&config.unhashed_subpackets));
            let has_new = |candidate: &Signature| {
                membership.as_ref().is_some_and(|set| {
                    candidate
                        .config()
                        .is_some_and(|config| has_new_unhashed_with_index(set, config))
                })
            };
            let needs_merge = has_new(&rep)
                || extras.iter().any(&has_new)
                || has_non_matching_unhashed_issuer(existing, primary)
                || (existing.typ() == Some(SignatureType::SubkeyBinding)
                    && (unhashed_subpackets_differ(existing, &rep)
                        || has_multiple_unhashed_embedded_sigs(existing)));
            if needs_merge {
                let existing = &mut target[pos];
                merge_unhashed_sources(
                    existing,
                    std::iter::once(&rep).chain(extras.iter()),
                    ctx,
                    budget,
                );
            }
        } else {
            unseen_groups.push((rep, extras));
        }
    }

    if unseen_groups.is_empty() {
        return false;
    }

    let existing_binding_count = target
        .iter()
        .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding))
        .count();
    let verified_new = filter_verified_subkey_signature_groups(
        primary,
        subkey_pub,
        unseen_groups,
        existing_binding_count,
        budget,
    );
    let added_binding = has_subkey_binding(&verified_new);
    for sig in verified_new {
        let digest = signed_content_digest(&sig);
        let pos = target.len();
        target.push(sig);
        target_index.insert_digest(digest, pos);
    }
    added_binding
}
