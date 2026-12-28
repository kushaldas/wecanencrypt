//! Canonicalization of existing certificates without incoming component caps.
use super::*;

/// Collapse duplicate UIDs, user attributes, public subkeys, and
/// within-component duplicate signatures in `key` without applying incoming
/// signature caps (already-stored signatures are never dropped).
pub(super) fn canonicalize_public_key(key: &mut SignedPublicKey, budget: &mut MergeVerifyBudget) {
    let primary = key.primary_key.clone();
    canonicalize_details(&mut key.details, &primary, budget);
    canonicalize_public_subkeys(&mut key.public_subkeys, &primary, budget);
}

/// Collapse duplicate UIDs, user attributes, public subkeys, secret subkeys,
/// and within-component duplicate signatures in `key`, folding any public
/// subkey entry whose fingerprint is already in `secret_subkeys` into the
/// secret subkey entry. Never applies incoming signature caps to already-stored
/// signatures.
pub(super) fn canonicalize_secret_key(key: &mut SignedSecretKey, budget: &mut MergeVerifyBudget) {
    let primary = key.primary_key.public_key().clone();
    canonicalize_details(&mut key.details, &primary, budget);

    crate::internal::fold_secret_subkeys(key);
    // Deduplicate within-component duplicate signatures (matching
    // `rpgpie::util::canonicalize`), uncapped so stored bindings survive.
    for sk in &mut key.secret_subkeys {
        let subkey_pub = sk.key.public_key().clone();
        dedup_subkey_signatures(&mut sk.signatures, &primary, &subkey_pub, budget);
    }
    for sk in &mut key.public_subkeys {
        dedup_subkey_signatures(&mut sk.signatures, &primary, &sk.key, budget);
    }
}

/// Deduplicate identical-signed-content signatures already present inside a
/// key-level signature vector (`direct_signatures` or `revocation_signatures`)
/// in O(N) time without applying incoming caps.
///
/// Caches each retained signature's self-signature classification so repeated
/// duplicates of the same stored signature verify at most once.
pub(super) fn dedup_key_signatures(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    budget.begin_component();
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut verified_self: Vec<Option<bool>> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            let existing = &mut dedup[pos];
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary));
            if needs_merge {
                // Reuse any cached classification for this signed content;
                // merging unhashed subpackets never alters cryptographic validity.
                // If the non-revocation budget is exhausted before `existing`
                // can be classified, leave the stored signature completely
                // untouched rather than treating exhaustion as a negative
                // verification result.
                let is_primary_self = match verified_self[pos] {
                    Some(v) => Some(v),
                    None => {
                        let is_revocation = existing.typ() == Some(SignatureType::KeyRevocation);
                        if is_revocation || budget.try_consume_non_revocation() {
                            let ok = verify_key_self_sig(existing, primary);
                            verified_self[pos] = Some(ok);
                            Some(ok)
                        } else {
                            None
                        }
                    }
                };
                if let Some(is_primary_self) = is_primary_self {
                    let ctx = if is_primary_self {
                        UnhashedMergeContext::PrimarySelf(primary)
                    } else {
                        UnhashedMergeContext::ThirdParty(primary)
                    };
                    merge_unhashed(existing, &sig, ctx, budget);
                }
            }
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            verified_self.push(None);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present inside a
/// UID or User Attribute signature vector in O(N) time without applying
/// incoming caps and without running cryptographic verification when no
/// duplicates exist.
///
/// Caches each retained signature's self-certification classification so
/// repeated duplicates of the same stored signature verify at most once.
pub(super) fn dedup_component_signatures<C>(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
    budget: &mut MergeVerifyBudget,
) where
    C: Serialize + std::fmt::Debug,
{
    budget.begin_component();
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut verified_self: Vec<Option<bool>> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            let existing = &mut dedup[pos];
            let needs_merge = has_new_unhashed_subpackets(existing, &sig)
                || (has_non_matching_unhashed_issuer(existing, primary)
                    && !has_non_matching_unhashed_issuer(&sig, primary))
                || (has_hashed_non_primary_issuer(existing, primary)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary))
                || (unhashed_subpackets_differ(existing, &sig)
                    && has_conflicting_third_party_unhashed_issuer(existing, primary));
            if needs_merge {
                // Reuse any cached classification for this signed content;
                // merging unhashed subpackets never alters cryptographic validity.
                // If the non-revocation budget is exhausted before `existing`
                // can be classified, leave the stored signature completely
                // untouched so a stored legacy V4 self-certification is never
                // misclassified as `ThirdParty` and stripped of its valid issuer.
                let is_primary_self = match verified_self[pos] {
                    Some(v) => Some(v),
                    None => {
                        let is_revocation = existing.typ() == Some(SignatureType::CertRevocation);
                        if !is_revocation && has_hashed_non_primary_issuer(existing, primary) {
                            verified_self[pos] = Some(false);
                            Some(false)
                        } else if is_revocation || budget.try_consume_non_revocation() {
                            let ok =
                                verify_component_certification(existing, primary, tag, component);
                            verified_self[pos] = Some(ok);
                            Some(ok)
                        } else {
                            None
                        }
                    }
                };
                if let Some(is_primary_self) = is_primary_self {
                    let ctx = if is_primary_self {
                        UnhashedMergeContext::PrimarySelf(primary)
                    } else {
                        UnhashedMergeContext::ThirdParty(primary)
                    };
                    merge_unhashed(existing, &sig, ctx, budget);
                }
            }
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            verified_self.push(None);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Deduplicate identical-signed-content signatures already present on a subkey
/// in O(N) time without applying incoming caps, merging safe unhashed
/// subpackets (such as a valid back-signature on a duplicate copy) in `Subkey`
/// context.
fn dedup_subkey_signatures(
    sigs: &mut Vec<Signature>,
    primary: &PublicKey,
    subkey_pub: &PublicSubkey,
    budget: &mut MergeVerifyBudget,
) {
    budget.begin_component();
    let ctx = UnhashedMergeContext::Subkey {
        primary,
        subkey: subkey_pub,
    };
    let mut dedup: Vec<Signature> = Vec::with_capacity(sigs.len());
    let mut index = SignedContentIndex::with_capacity(sigs.len());
    for sig in std::mem::take(sigs) {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_slice(&dedup, &sig, digest) {
            merge_unhashed(&mut dedup[pos], &sig, ctx, budget);
        } else {
            let pos = dedup.len();
            dedup.push(sig);
            index.insert_digest(digest, pos);
        }
    }
    *sigs = dedup;
}

/// Canonicalize `details` in place: deduplicate key-level signatures, fold
/// duplicate UID and User Attribute packets in O(M) time, and deduplicate
/// within-component duplicate signatures (uncapped, matching
/// `rpgpie::util::canonicalize`).
fn canonicalize_details(
    details: &mut SignedKeyDetails,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    dedup_key_signatures(&mut details.direct_signatures, primary, budget);
    dedup_key_signatures(&mut details.revocation_signatures, primary, budget);

    let mut dedup_users: Vec<SignedUser> = Vec::with_capacity(details.users.len());
    let mut user_positions: HashMap<Vec<u8>, usize> = HashMap::with_capacity(details.users.len());
    for user in std::mem::take(&mut details.users) {
        if let Some(&pos) = user_positions.get(user.id.id()) {
            dedup_users[pos].signatures.extend(user.signatures);
        } else {
            let pos = dedup_users.len();
            user_positions.insert(user.id.id().to_vec(), pos);
            dedup_users.push(user);
        }
    }
    for user in &mut dedup_users {
        dedup_component_signatures(&mut user.signatures, primary, Tag::UserId, &user.id, budget);
    }
    details.users = dedup_users;

    // Index User Attributes by serialized-content digest so collapsing
    // duplicate stored attributes runs in O(M) rather than O(M²).
    let mut dedup_attrs: Vec<SignedUserAttribute> =
        Vec::with_capacity(details.user_attributes.len());
    let mut attr_index = UserAttributeIndex::with_capacity(details.user_attributes.len());
    for attr in std::mem::take(&mut details.user_attributes) {
        let digest = user_attribute_digest(&attr.attr);
        if let Some(pos) = attr_index.find_in_slice(&dedup_attrs, &attr.attr, digest) {
            dedup_attrs[pos].signatures.extend(attr.signatures);
        } else {
            let pos = dedup_attrs.len();
            dedup_attrs.push(attr);
            attr_index.insert_digest(digest, pos);
        }
    }
    for attr in &mut dedup_attrs {
        dedup_component_signatures(
            &mut attr.signatures,
            primary,
            Tag::UserAttribute,
            &attr.attr,
            budget,
        );
    }
    details.user_attributes = dedup_attrs;
}

/// Canonicalize already-stored `public_subkeys`: fold duplicate entries by
/// fingerprint and deduplicate within-subkey duplicate signatures without
/// enforcing the incoming binding cap.
pub(super) fn canonicalize_public_subkeys(
    public_subkeys: &mut Vec<SignedPublicSubKey>,
    primary: &PublicKey,
    budget: &mut MergeVerifyBudget,
) {
    crate::internal::fold_public_packets(public_subkeys);
    for sk in public_subkeys {
        dedup_subkey_signatures(&mut sk.signatures, primary, &sk.key, budget);
    }
}
