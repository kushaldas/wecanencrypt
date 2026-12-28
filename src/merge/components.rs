//! Admission of direct signatures, user IDs and user attributes.
use super::*;

/// Incoming UID / User Attribute signatures partitioned by role after
/// duplicate grouping, verification, and unhashed sanitization.
struct ClassifiedCertSigs {
    /// Cryptographically verified self-certifications (`0x10..=0x13`) issued
    /// by the primary key.
    verified_self_certs: Vec<Signature>,
    /// Cryptographically verified self-revocations (`0x30`, never subject to
    /// admission caps or non-revocation verification budgets).
    verified_revocations: Vec<Signature>,
    /// Third-party certifications (`0x10..=0x13`) carrying a non-primary
    /// issuer hint (preserved for Web-of-Trust verification by callers).
    third_party_certs: Vec<Signature>,
}

/// Classify deduplicated incoming UID or User Attribute signature groups into
/// verified self-certifications, verified self-revocations, and third-party
/// certifications while enforcing `budget` and per-bucket admission caps.
///
/// Classification runs in priority tiers so:
/// 1. Verified `CertRevocation` (0x30) signatures are always admitted without
///    consuming `budget` or respecting admission caps.
/// 2. Certifications with authenticated non-primary issuers bypass primary
///    verification in O(1) and are sanitized in `ThirdParty` context.
/// 3. Groups with any copy claiming `primary` or lacking an issuer are
///    verified ahead of legacy V4 unhashed-only non-primary groups, ensuring
///    self-signature updates (such as expiry renewals) are not starved by
///    >1,024 legacy third-party certifications in the same update.
/// 4. Rejection of a failing or budget-exhausted legacy V4 group inspects
///    issuer hints across `rep` and every duplicate in `extras` so admission
///    never depends on duplicate ordering.
fn classify_grouped_component_signatures<C>(
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    groups: Vec<(Signature, Vec<Signature>)>,
    budget: &mut MergeVerifyBudget,
) -> ClassifiedCertSigs
where
    C: Serialize + std::fmt::Debug,
{
    let mut verified_self_certs = Vec::new();
    let mut verified_revocations = Vec::new();
    let mut third_party_certs = Vec::new();

    // Separate primary-candidate groups from purely non-primary legacy V4
    // groups so primary renewals always run before legacy WoT certifications
    // within the component's verification budget.
    let mut primary_candidate_groups = Vec::new();
    let mut legacy_non_primary_groups = Vec::new();

    for (mut rep, extras) in groups {
        if rep.typ() == Some(SignatureType::CertRevocation) {
            // Revocations are NEVER subject to the non-revocation verification
            // budget or admission cap so floods can never hide a revocation.
            if verify_component_certification(&rep, primary, tag, component) {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    verified_revocations.push(rep);
                }
            }
        } else if is_certification_signature(&rep) {
            // Fast path: a certification with a hashed (or V2/V3 fixed-header)
            // issuer that does not match `primary` is authoritatively a
            // third-party certification. Ignore any conflicting unhashed
            // issuer claiming `primary` and let `ThirdParty` sanitization
            // strip it.
            if has_hashed_non_primary_issuer(&rep, primary) {
                if third_party_certs.len() < MAX_THIRD_PARTY_CERTS_PER_COMPONENT {
                    let ctx = UnhashedMergeContext::ThirdParty(primary);
                    if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                        for extra in extras {
                            merge_unhashed(&mut rep, &extra, ctx, budget);
                        }
                        if has_any_issuer(&rep) {
                            third_party_certs.push(rep);
                        }
                    }
                }
            } else {
                let any_claims_primary_or_missing = std::iter::once(&rep)
                    .chain(extras.iter())
                    .any(|sig| claims_primary_issuer(sig, primary) || !has_any_issuer(sig));
                if any_claims_primary_or_missing {
                    primary_candidate_groups.push((rep, extras));
                } else {
                    legacy_non_primary_groups.push((rep, extras));
                }
            }
        }
    }

    for (mut rep, extras) in primary_candidate_groups
        .into_iter()
        .chain(legacy_non_primary_groups)
    {
        let self_full = verified_self_certs.len() >= MAX_SELF_SIGNATURES_PER_COMPONENT;
        let third_party_full = third_party_certs.len() >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
        if self_full && third_party_full {
            break;
        }

        if !budget.try_consume_non_revocation() {
            // When the primary-verification budget is exhausted, still
            // preserve legacy V4 third-party certifications whenever any copy
            // in the group carries a non-primary issuer hint (and no hashed
            // issuer claims `primary`), with 0 crypto verification cost up to
            // `MAX_THIRD_PARTY_CERTS_PER_COMPONENT` so heavily signed legacy
            // keys (e.g. kernel developers) keep their WoT certs regardless of
            // duplicate ordering.
            if !third_party_full && group_has_third_party_issuer_hint(&rep, &extras, primary) {
                let ctx = UnhashedMergeContext::ThirdParty(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    if has_any_issuer(&rep) {
                        third_party_certs.push(rep);
                    }
                }
            }
            continue;
        }

        if verify_component_certification(&rep, primary, tag, component) {
            if !self_full {
                let ctx = UnhashedMergeContext::PrimarySelf(primary);
                if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                    for extra in extras {
                        merge_unhashed(&mut rep, &extra, ctx, budget);
                    }
                    verified_self_certs.push(rep);
                }
            }
        } else if !third_party_full && group_has_third_party_issuer_hint(&rep, &extras, primary) {
            let ctx = UnhashedMergeContext::ThirdParty(primary);
            if sanitize_incoming_unhashed(&mut rep, ctx, budget) {
                for extra in extras {
                    merge_unhashed(&mut rep, &extra, ctx, budget);
                }
                if has_any_issuer(&rep) {
                    third_party_certs.push(rep);
                }
            }
        }
    }

    ClassifiedCertSigs {
        verified_self_certs,
        verified_revocations,
        third_party_certs,
    }
}

/// Count already-stored self-certifications and third-party certifications on
/// a component while accounting every `verify_component_certification` call
/// against `budget`.
///
/// Stored certifications that clearly identify a non-primary signer
/// ([`is_stored_non_primary_cert`]) are counted directly as third-party
/// certifications without consuming `budget`. Verification stops early as soon
/// as every needed bucket (`need_self` / `need_third_party`) has reached its
/// admission cap.
///
/// Returns `None` if `budget` is exhausted before counting finishes so the
/// caller can fail closed only on buckets whose cap could not be verified,
/// without exceeding `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE` (while
/// preserving all stored signatures and already-admitted verified revocations).
fn count_existing_component_sigs<C>(
    existing: &[Signature],
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    need_self: bool,
    need_third_party: bool,
    budget: &mut MergeVerifyBudget,
) -> Option<(usize, usize)>
where
    C: Serialize + std::fmt::Debug,
{
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;
    for sig in existing {
        if !is_certification_signature(sig) {
            continue;
        }
        if is_stored_non_primary_cert(sig, primary) {
            third_party_count += 1;
        } else {
            // Stop early once every needed bucket is already at its admission
            // cap so we do not spend merge-wide budget unnecessarily.
            let self_done = !need_self || self_count >= MAX_SELF_SIGNATURES_PER_COMPONENT;
            let third_party_done =
                !need_third_party || third_party_count >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
            if self_done && third_party_done {
                break;
            }
            if !budget.try_consume_non_revocation() {
                return None;
            }
            if verify_component_certification(sig, primary, tag, component) {
                self_count += 1;
            } else {
                third_party_count += 1;
            }
        }
    }
    Some((self_count, third_party_count))
}

/// Merge grouped incoming signatures into an already-present UID or User
/// Attribute in O(M + N) time without re-verifying already-stored signatures
/// or re-counting existing classifications across duplicate incoming packets.
pub(super) fn merge_into_existing_component<C>(
    target: &mut Vec<Signature>,
    incoming: Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    budget: &mut MergeVerifyBudget,
) where
    C: Serialize + std::fmt::Debug,
{
    budget.begin_component();
    let target_index = SignedContentIndex::from_signatures(target);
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
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && (!has_non_matching_unhashed_issuer(&rep, primary)
                        || extras
                            .iter()
                            .any(|extra| !has_non_matching_unhashed_issuer(extra, primary))))
                || (has_hashed_non_primary_issuer(existing, primary)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary))
                || ((unhashed_subpackets_differ(existing, &rep)
                    || extras
                        .iter()
                        .any(|extra| unhashed_subpackets_differ(existing, extra)))
                    && has_conflicting_third_party_unhashed_issuer(existing, primary));
            if needs_merge {
                let existing = &mut target[pos];
                // Revocation repairs remain independent of the non-revocation
                // budget; non-revocation classification is bounded by `budget`.
                // If budget is exhausted before `existing` can be classified,
                // leave the stored signature completely untouched rather than
                // misclassifying a stored legacy V4 self-certification as
                // `ThirdParty` and stripping its valid issuer hint.
                let ctx = if existing.typ() == Some(SignatureType::CertRevocation) {
                    if verify_component_certification(existing, primary, tag, component) {
                        Some(UnhashedMergeContext::PrimarySelf(primary))
                    } else {
                        Some(UnhashedMergeContext::ThirdParty(primary))
                    }
                } else if has_hashed_non_primary_issuer(existing, primary) {
                    Some(UnhashedMergeContext::ThirdParty(primary))
                } else if budget.try_consume_non_revocation() {
                    if verify_component_certification(existing, primary, tag, component) {
                        Some(UnhashedMergeContext::PrimarySelf(primary))
                    } else {
                        Some(UnhashedMergeContext::ThirdParty(primary))
                    }
                } else {
                    None
                };
                if let Some(ctx) = ctx {
                    merge_unhashed_sources(
                        existing,
                        std::iter::once(&rep).chain(extras.iter()),
                        ctx,
                        budget,
                    );
                }
            }
        } else {
            unseen_groups.push((rep, extras));
        }
    }

    if unseen_groups.is_empty() {
        return;
    }

    let classified =
        classify_grouped_component_signatures(primary, tag, component, unseen_groups, budget);

    // Always admit verified self-revocations (uncapped) so third-party
    // certification floods can never suppress a revocation.
    merge_signatures_with_context(
        target,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
        budget,
    );

    // Only count existing stored certifications when there is at least one
    // genuinely new self-cert or third-party cert to add.
    if classified.verified_self_certs.is_empty() && classified.third_party_certs.is_empty() {
        return;
    }

    // Partition already-stored certifications in O(M) without crypto calls:
    // - `stored_non_primary_certs`: stored certifications whose issuer
    //   subpackets identify a non-primary signer (hashed non-primary issuer or
    //   legacy V4 unhashed-only non-primary issuer).
    // - `stored_candidate_self_certs`: stored certifications claiming `primary`
    //   or carrying no issuer subpackets.
    //
    // This gives tight O(M) bounds for both buckets without spending
    // verification budget on legacy V4 third-party certifications:
    // - Self-signature updates (such as expiry renewals on heavily cross-signed
    //   legacy V4 keys) are admitted with 0 recount verifications whenever
    //   `stored_candidate_self_certs + new_self <= MAX_SELF_SIGNATURES_PER_COMPONENT`.
    // - Third-party certifications skip recounting when guaranteed to fit
    //   (`total_stored_certs + new_third_party <= MAX_THIRD_PARTY_CERTS_PER_COMPONENT`)
    //   or when `stored_non_primary_certs` already fills the cap.
    let mut stored_non_primary_certs = 0usize;
    let mut stored_candidate_self_certs = 0usize;
    for sig in target.iter() {
        if is_certification_signature(sig) {
            if is_stored_non_primary_cert(sig, primary) {
                stored_non_primary_certs += 1;
            } else {
                stored_candidate_self_certs += 1;
            }
        }
    }
    let total_stored_certs = stored_non_primary_certs + stored_candidate_self_certs;

    let need_self_count = !classified.verified_self_certs.is_empty()
        && stored_candidate_self_certs.saturating_add(classified.verified_self_certs.len())
            > MAX_SELF_SIGNATURES_PER_COMPONENT;
    let third_party_already_full = stored_non_primary_certs >= MAX_THIRD_PARTY_CERTS_PER_COMPONENT;
    let need_third_party_count = !classified.third_party_certs.is_empty()
        && !third_party_already_full
        && total_stored_certs.saturating_add(classified.third_party_certs.len())
            > MAX_THIRD_PARTY_CERTS_PER_COMPONENT;

    if !need_self_count && !need_third_party_count {
        let mut self_count = stored_candidate_self_certs;
        merge_signatures_bounded(
            target,
            classified.verified_self_certs,
            UnhashedMergeContext::PrimarySelf(primary),
            &mut self_count,
            MAX_SELF_SIGNATURES_PER_COMPONENT,
            budget,
        );
        if !third_party_already_full {
            let mut third_party_count = total_stored_certs;
            merge_signatures_bounded(
                target,
                classified.third_party_certs,
                UnhashedMergeContext::ThirdParty(primary),
                &mut third_party_count,
                MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                budget,
            );
        }
        return;
    }

    match count_existing_component_sigs(
        target,
        primary,
        tag,
        component,
        need_self_count,
        need_third_party_count,
        budget,
    ) {
        Some((mut self_count, mut third_party_count)) => {
            if !need_self_count {
                self_count = stored_candidate_self_certs;
            }
            merge_signatures_bounded(
                target,
                classified.verified_self_certs,
                UnhashedMergeContext::PrimarySelf(primary),
                &mut self_count,
                MAX_SELF_SIGNATURES_PER_COMPONENT,
                budget,
            );
            if !third_party_already_full {
                if !need_third_party_count {
                    third_party_count = total_stored_certs;
                }
                merge_signatures_bounded(
                    target,
                    classified.third_party_certs,
                    UnhashedMergeContext::ThirdParty(primary),
                    &mut third_party_count,
                    MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                    budget,
                );
            }
        }
        None => {
            // Budget was exhausted before stored candidate self-certifications
            // could be recounted: decline any bucket whose cap could not be
            // verified, while still admitting any bucket guaranteed to fit via
            // its O(M) fast bound (all stored signatures and verified
            // revocations remain intact).
            if !need_self_count {
                let mut self_count = stored_candidate_self_certs;
                merge_signatures_bounded(
                    target,
                    classified.verified_self_certs,
                    UnhashedMergeContext::PrimarySelf(primary),
                    &mut self_count,
                    MAX_SELF_SIGNATURES_PER_COMPONENT,
                    budget,
                );
            }
            if !need_third_party_count && !third_party_already_full {
                let mut third_party_count = total_stored_certs;
                merge_signatures_bounded(
                    target,
                    classified.third_party_certs,
                    UnhashedMergeContext::ThirdParty(primary),
                    &mut third_party_count,
                    MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
                    budget,
                );
            }
        }
    }
}

/// Assemble the initial signature list for a newly admitted UID or User
/// Attribute: verified self-revocations are always retained uncapped, while
/// verified self-certifications and third-party certifications respect their
/// independent per-component caps.
fn build_new_component_sigs(
    classified: ClassifiedCertSigs,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) -> Vec<Signature> {
    let mut sigs = Vec::new();
    let mut self_count = 0usize;
    let mut third_party_count = 0usize;

    merge_signatures_with_context(
        &mut sigs,
        classified.verified_revocations,
        UnhashedMergeContext::PrimarySelf(primary),
        budget,
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.verified_self_certs,
        UnhashedMergeContext::PrimarySelf(primary),
        &mut self_count,
        MAX_SELF_SIGNATURES_PER_COMPONENT,
        budget,
    );
    merge_signatures_bounded(
        &mut sigs,
        classified.third_party_certs,
        UnhashedMergeContext::ThirdParty(primary),
        &mut third_party_count,
        MAX_THIRD_PARTY_CERTS_PER_COMPONENT,
        budget,
    );
    sigs
}

/// Merge the signature-bearing fields of `src` into `dst`:
/// direct-key sigs, revocation sigs, UID + sigs, user-attr + sigs.
/// All incoming self-signatures, revocations, and new UIDs / User Attributes
/// are cryptographically verified against `primary` before admission, with
/// non-revocation verification work bounded by `budget`.
pub(super) fn merge_details(
    dst: &mut SignedKeyDetails,
    src: SignedKeyDetails,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    let primary_ctx = UnhashedMergeContext::PrimarySelf(primary);

    // Direct-key signatures (0x1F): deduplicate incoming packets in O(N)
    // before verifying, merge safe unhashed metadata (and repair bogus
    // unhashed issuers) on already-present matches, and admit only verified
    // self-signatures up to both the admission cap and the shared
    // non-revocation verification budget.
    budget.begin_component();
    let mut direct_index = SignedContentIndex::from_signatures(&dst.direct_signatures);
    let mut direct_count = dst.direct_signatures.len();
    for (mut rep, extras) in group_by_signed_content(src.direct_signatures) {
        if rep.typ() != Some(SignatureType::Key) {
            continue;
        }
        let digest = signed_content_digest(&rep);
        if let Some(pos) = direct_index.find_in_slice(&dst.direct_signatures, &rep, digest) {
            let existing = &mut dst.direct_signatures[pos];
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && budget.try_consume_non_revocation()
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx, budget);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx, budget);
                }
            }
        } else if direct_count < MAX_SELF_SIGNATURES_PER_COMPONENT
            && budget.try_consume_non_revocation()
            && verify_key_self_sig(&rep, primary)
            && sanitize_incoming_unhashed(&mut rep, primary_ctx, budget)
        {
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx, budget);
            }
            let pos = dst.direct_signatures.len();
            dst.direct_signatures.push(rep);
            direct_index.insert_digest(digest, pos);
            direct_count += 1;
        }
    }

    // Primary-key revocations (0x20): deduplicate incoming packets in O(N),
    // admit only verified self-revocations (resilient to tampered V4 unhashed
    // issuers), uncapped and never subject to the non-revocation budget so
    // valid revocations are never dropped.
    let mut rev_index = SignedContentIndex::from_signatures(&dst.revocation_signatures);
    for (mut rep, extras) in group_by_signed_content(src.revocation_signatures) {
        if rep.typ() != Some(SignatureType::KeyRevocation) {
            continue;
        }
        let digest = signed_content_digest(&rep);
        if let Some(pos) = rev_index.find_in_slice(&dst.revocation_signatures, &rep, digest) {
            let existing = &mut dst.revocation_signatures[pos];
            let needs_repair = has_non_matching_unhashed_issuer(existing, primary)
                && verify_key_self_sig(existing, primary);
            if needs_repair || has_new_unhashed_subpackets(existing, &rep) {
                merge_unhashed(existing, &rep, primary_ctx, budget);
            }
            for extra in extras {
                if has_new_unhashed_subpackets(existing, &extra) {
                    merge_unhashed(existing, &extra, primary_ctx, budget);
                }
            }
        } else if verify_key_self_sig(&rep, primary)
            && sanitize_incoming_unhashed(&mut rep, primary_ctx, budget)
        {
            for extra in extras {
                merge_unhashed(&mut rep, &extra, primary_ctx, budget);
            }
            let pos = dst.revocation_signatures.len();
            dst.revocation_signatures.push(rep);
            rev_index.insert_digest(digest, pos);
        }
    }

    // Index existing UIDs in O(M) and collapse duplicate incoming UID packets
    // in O(N) before verification. When `dst.users` is already at
    // `MAX_UIDS_PER_KEY`, skip brand-new incoming UIDs immediately rather than
    // grouping them only to drop them later.
    let mut dst_user_positions: HashMap<Vec<u8>, usize> = HashMap::with_capacity(dst.users.len());
    for (idx, u) in dst.users.iter().enumerate() {
        dst_user_positions.insert(u.id.id().to_vec(), idx);
    }
    let dst_users_full = dst.users.len() >= MAX_UIDS_PER_KEY;
    let mut grouped_users: Vec<SignedUser> = Vec::new();
    let mut user_positions: HashMap<Vec<u8>, usize> = HashMap::new();
    for uid_update in src.users {
        if dst_users_full && !dst_user_positions.contains_key(uid_update.id.id()) {
            continue;
        }
        if let Some(&idx) = user_positions.get(uid_update.id.id()) {
            grouped_users[idx].signatures.extend(uid_update.signatures);
        } else {
            let idx = grouped_users.len();
            user_positions.insert(uid_update.id.id().to_vec(), idx);
            grouped_users.push(uid_update);
        }
    }

    // User IDs: merge classified signatures into existing UIDs, and admit new
    // UIDs only when the cap allows and they carry at least one verified
    // self-certification.
    for uid_update in grouped_users {
        if let Some(&dst_idx) = dst_user_positions.get(uid_update.id.id()) {
            let existing = &mut dst.users[dst_idx];
            merge_into_existing_component(
                &mut existing.signatures,
                uid_update.signatures,
                primary,
                Tag::UserId,
                &existing.id,
                budget,
            );
        } else {
            if dst.users.len() >= MAX_UIDS_PER_KEY {
                log::warn!(
                    "dropping incoming UID '{}': reached max UIDs ({})",
                    String::from_utf8_lossy(uid_update.id.id()),
                    MAX_UIDS_PER_KEY
                );
                continue;
            }
            budget.begin_component();
            if !budget.has_non_revocation_budget() {
                // A brand-new UID requires at least one verified self-cert;
                // once the merge-wide non-revocation budget is exhausted, none
                // can be verified so skip grouping/classification work.
                continue;
            }
            let grouped_sigs = group_by_signed_content(uid_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserId,
                &uid_update.id,
                grouped_sigs,
                budget,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!(
                    "dropping incoming UID '{}' with no verified self-certification",
                    String::from_utf8_lossy(uid_update.id.id())
                );
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary, budget);
            let new_idx = dst.users.len();
            dst_user_positions.insert(uid_update.id.id().to_vec(), new_idx);
            dst.users.push(SignedUser::new(uid_update.id, sigs));
        }
    }

    // Index existing User Attributes by serialized-content digest in O(M) and
    // collapse duplicate incoming User Attributes in O(N) (confirming exact
    // `PartialEq` on bucket hits), avoiding O(N²) pairwise image comparisons.
    // When `dst.user_attributes` is already full, skip brand-new attributes
    // immediately without inserting them into `grouped_attrs`.
    let mut dst_attr_index = UserAttributeIndex::from_attributes(&dst.user_attributes);
    let dst_attrs_full = dst.user_attributes.len() >= MAX_USER_ATTRIBUTES_PER_KEY;
    let mut grouped_attrs: Vec<(SignedUserAttribute, [u8; 32])> = Vec::new();
    let mut grouped_attr_index = UserAttributeIndex::with_capacity(src.user_attributes.len());
    for attr_update in src.user_attributes {
        let digest = user_attribute_digest(&attr_update.attr);
        if dst_attrs_full
            && dst_attr_index
                .find_in_slice(&dst.user_attributes, &attr_update.attr, digest)
                .is_none()
        {
            continue;
        }
        let existing_grouped_pos = grouped_attr_index.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| grouped_attrs[idx].0.attr == attr_update.attr)
        });
        if let Some(pos) = existing_grouped_pos {
            grouped_attrs[pos]
                .0
                .signatures
                .extend(attr_update.signatures);
        } else {
            let pos = grouped_attrs.len();
            grouped_attrs.push((attr_update, digest));
            grouped_attr_index.insert_digest(digest, pos);
        }
    }

    // User Attributes: same rules as User IDs.
    for (attr_update, digest) in grouped_attrs {
        if let Some(dst_idx) =
            dst_attr_index.find_in_slice(&dst.user_attributes, &attr_update.attr, digest)
        {
            let existing = &mut dst.user_attributes[dst_idx];
            merge_into_existing_component(
                &mut existing.signatures,
                attr_update.signatures,
                primary,
                Tag::UserAttribute,
                &existing.attr,
                budget,
            );
        } else {
            if dst.user_attributes.len() >= MAX_USER_ATTRIBUTES_PER_KEY {
                log::warn!(
                    "dropping incoming User Attribute: reached max User Attributes ({})",
                    MAX_USER_ATTRIBUTES_PER_KEY
                );
                continue;
            }
            budget.begin_component();
            if !budget.has_non_revocation_budget() {
                continue;
            }
            let grouped_sigs = group_by_signed_content(attr_update.signatures);
            let classified = classify_grouped_component_signatures(
                primary,
                Tag::UserAttribute,
                &attr_update.attr,
                grouped_sigs,
                budget,
            );
            if classified.verified_self_certs.is_empty() {
                log::warn!("dropping incoming User Attribute with no verified self-certification");
                continue;
            }
            let sigs = build_new_component_sigs(classified, primary, budget);
            let new_idx = dst.user_attributes.len();
            dst.user_attributes
                .push(SignedUserAttribute::new(attr_update.attr, sigs));
            dst_attr_index.insert_digest(digest, new_idx);
        }
    }
}
