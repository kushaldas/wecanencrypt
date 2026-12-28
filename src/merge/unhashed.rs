//! Bounded admission of unsigned signature metadata.
use super::*;

/// Context controlling which unhashed subpackets are safe to retain or absorb
/// during signature sanitization and duplicate-signature merging.
#[derive(Clone, Copy)]
pub(super) enum UnhashedMergeContext<'a> {
    /// Verified self-signature issued by `primary`.
    PrimarySelf(&'a PublicKey),
    /// Verified subkey binding or subkey revocation issued by `primary`.
    Subkey {
        primary: &'a PublicKey,
        subkey: &'a PublicSubkey,
    },
    /// Verified embedded primary-key binding back-signature (0x19) issued by
    /// `subkey`. Never admits nested `EmbeddedSignature` subpackets.
    EmbeddedBackSig(&'a PublicSubkey),
    /// Third-party certification (issuer is not `primary`). Carries `primary`
    /// so conflicting unhashed issuers claiming `primary` are stripped.
    ThirdParty(&'a PublicKey),
}

/// Rebuild the header and its length atomically, including for old-format inputs.
#[must_use]
pub(super) fn replace_unhashed_subpackets(sig: &mut Signature, rebuilt: Vec<Subpacket>) -> bool {
    let Some(normalized) = rebuild_signature_with_unhashed(sig, rebuilt) else {
        return false;
    };
    *sig = normalized;
    true
}

/// Maximum cumulative serialized byte length permitted for a signature's
/// unhashed subpacket area, keyed by [`SignatureVersion`].
///
/// - V4 encodes the unhashed area length as a `u16` (`<= 65,535` bytes);
///   exceeding this causes `rpgp` serialization to fail.
/// - V6 encodes the unhashed area length as a `u32`; we cap cumulative bytes at
///   [`MAX_V6_UNHASHED_AREA_BYTES`] (512 KiB) so large PQC back-signatures
///   (e.g. SLH-DSA) fit alongside optional metadata without unbounded growth.
/// - Legacy V2/V3 signatures have no subpacket areas (`0`).
fn max_unhashed_area_bytes(version: SignatureVersion) -> usize {
    match version {
        SignatureVersion::V4 => MAX_V4_UNHASHED_AREA_BYTES,
        SignatureVersion::V6 => MAX_V6_UNHASHED_AREA_BYTES,
        _ => 0,
    }
}

/// True when `sig` declares at least one *authenticated* (hashed subpacket or
/// V2/V3 fixed-header) issuer matching `primary`.
///
/// Because authenticated issuer fields are covered by the signature digest, a
/// failing certification with an authenticated primary issuer is a forged
/// self-certification and must never be reclassified as a third-party
/// certification even if a duplicate carries a non-primary unhashed issuer.
pub(super) fn has_hashed_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    if let pgp::packet::SignatureVersionSpecific::V2 { issuer_key_id, .. }
    | pgp::packet::SignatureVersionSpecific::V3 { issuer_key_id, .. } = &config.version_specific
    {
        return *issuer_key_id == primary_kid;
    }
    config.hashed_subpackets.iter().any(|sp| match &sp.data {
        SubpacketData::IssuerFingerprint(fp) => *fp == primary_fp,
        SubpacketData::IssuerKeyId(kid) => *kid == primary_kid,
        _ => false,
    })
}

/// True when `sig` declares at least one *authenticated* (hashed subpacket or
/// V2/V3 fixed-header) issuer and none of its authenticated issuers match
/// `primary`.
///
/// Such a signature can never cryptographically verify as a primary
/// self-signature because rPGP's `match_identity()` inspects authenticated
/// issuers unconditionally. Detecting this cheaply lets third-party
/// certifications with hashed issuers bypass wasted primary verification work.
pub(super) fn has_hashed_non_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    if let pgp::packet::SignatureVersionSpecific::V2 { issuer_key_id, .. }
    | pgp::packet::SignatureVersionSpecific::V3 { issuer_key_id, .. } = &config.version_specific
    {
        return *issuer_key_id != primary_kid;
    }
    let mut saw_hashed_issuer = false;
    for sp in &config.hashed_subpackets {
        match &sp.data {
            SubpacketData::IssuerFingerprint(fp) => {
                saw_hashed_issuer = true;
                if *fp == primary_fp {
                    return false;
                }
            }
            SubpacketData::IssuerKeyId(kid) => {
                saw_hashed_issuer = true;
                if *kid == primary_kid {
                    return false;
                }
            }
            _ => {}
        }
    }
    saw_hashed_issuer
}

/// True when `kid` is consistent with `fp` per RFC 4880 / RFC 9580 (last 8
/// bytes for V4 fingerprints, first 8 bytes for V5/V6 fingerprints).
fn key_id_matches_fingerprint(kid: &pgp::types::KeyId, fp: &pgp::types::Fingerprint) -> bool {
    use pgp::types::Fingerprint;
    match fp {
        Fingerprint::V4(bytes) => kid.as_ref() == &bytes[12..20],
        Fingerprint::V5(bytes) | Fingerprint::V6(bytes) => kid.as_ref() == &bytes[..8],
        Fingerprint::V2(_) | Fingerprint::V3(_) | Fingerprint::Unknown(_) => false,
    }
}

/// True when an unhashed `IssuerFingerprint` is permissible on a third-party
/// certification: it must not claim `primary` and must be consistent with any
/// hashed `IssuerKeyId` subpackets on the signature.
fn third_party_unhashed_fp_allowed(
    fp: &pgp::types::Fingerprint,
    primary: &PublicKey,
    hashed_kids: &[pgp::types::KeyId],
) -> bool {
    *fp != primary.fingerprint()
        && (hashed_kids.is_empty()
            || hashed_kids
                .iter()
                .any(|kid| key_id_matches_fingerprint(kid, fp)))
}

/// True when an unhashed `IssuerKeyId` is permissible on a third-party
/// certification: it must not claim `primary` and must be consistent with any
/// hashed `IssuerFingerprint` subpackets on the signature.
fn third_party_unhashed_kid_allowed(
    kid: &pgp::types::KeyId,
    primary: &PublicKey,
    hashed_fps: &[pgp::types::Fingerprint],
) -> bool {
    *kid != primary.legacy_key_id()
        && (hashed_fps.is_empty()
            || hashed_fps
                .iter()
                .any(|fp| key_id_matches_fingerprint(kid, fp)))
}

/// True when a third-party signature carries any unhashed `IssuerFingerprint`
/// or `IssuerKeyId` that claims `primary`, duplicates an already-hashed issuer
/// kind, or conflicts with its hashed issuer subpackets.
pub(super) fn has_conflicting_third_party_unhashed_issuer(
    sig: &Signature,
    primary: &PublicKey,
) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let hashed_fps: Vec<pgp::types::Fingerprint> = config
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
            _ => None,
        })
        .collect();
    let hashed_kids: Vec<pgp::types::KeyId> = config
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerKeyId(kid) => Some(*kid),
            _ => None,
        })
        .collect();

    config.unhashed_subpackets.iter().any(|sp| match &sp.data {
        SubpacketData::IssuerFingerprint(fp) => {
            !hashed_fps.is_empty() || !third_party_unhashed_fp_allowed(fp, primary, &hashed_kids)
        }
        SubpacketData::IssuerKeyId(kid) => {
            !hashed_kids.is_empty() || !third_party_unhashed_kid_allowed(kid, primary, &hashed_fps)
        }
        _ => false,
    })
}

/// Strip any unhashed `IssuerFingerprint` or `IssuerKeyId` subpackets on a
/// third-party certification that claim `primary`, duplicate an already-hashed
/// issuer kind, conflict with the signature's hashed issuer subpackets, or
/// repeat an already-retained unhashed issuer hint (capped at
/// [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct hints per kind),
/// in O(N) time without interior vector removals.
pub(super) fn strip_conflicting_third_party_unhashed_issuers(
    sig: &mut Signature,
    primary: &PublicKey,
) {
    let retained: Option<Vec<Subpacket>> = sig.config().and_then(|c| {
        if c.unhashed_subpackets.is_empty() {
            return None;
        }
        let hashed_fps: Vec<pgp::types::Fingerprint> = c
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
                _ => None,
            })
            .collect();
        let hashed_kids: Vec<pgp::types::KeyId> = c
            .hashed_subpackets()
            .filter_map(|sp| match &sp.data {
                SubpacketData::IssuerKeyId(kid) => Some(*kid),
                _ => None,
            })
            .collect();

        let mut seen_fps: Vec<pgp::types::Fingerprint> = Vec::new();
        let mut seen_kids: Vec<pgp::types::KeyId> = Vec::new();
        let mut kept: Vec<Subpacket> = Vec::with_capacity(c.unhashed_subpackets.len());
        let mut removed_any = false;

        for sp in &c.unhashed_subpackets {
            let keep = match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => {
                    if !hashed_fps.is_empty()
                        || !third_party_unhashed_fp_allowed(fp, primary, &hashed_kids)
                        || seen_fps.len() >= MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
                        || seen_fps.contains(fp)
                    {
                        false
                    } else {
                        seen_fps.push(fp.clone());
                        true
                    }
                }
                SubpacketData::IssuerKeyId(kid) => {
                    if !hashed_kids.is_empty()
                        || !third_party_unhashed_kid_allowed(kid, primary, &hashed_fps)
                        || seen_kids.len() >= MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
                        || seen_kids.contains(kid)
                    {
                        false
                    } else {
                        seen_kids.push(*kid);
                        true
                    }
                }
                _ => true,
            };
            if keep {
                kept.push(sp.clone());
            } else {
                removed_any = true;
            }
        }

        removed_any.then_some(kept)
    });

    if let Some(rebuilt) = retained {
        if !replace_unhashed_subpackets(sig, rebuilt) {
            log::warn!("failed to normalize or rewrite third-party unhashed issuer subpackets");
        }
    }
}

/// Remove any *unhashed* `IssuerFingerprint` or `IssuerKeyId` subpackets from
/// `sig` that do not match `primary`, duplicate an already-retained matching
/// unhashed issuer of the same kind, or duplicate a matching hashed issuer of
/// the same kind, in O(N) time without interior vector removals.
///
/// Deduplicating repeated matching target issuers prevents a poisoned stored
/// signing binding stuffed with 32 identical copies of the primary's
/// `IssuerKeyId` from exhausting the essential-slot budget and blocking repair
/// from a clean duplicate. Hashed subpackets and stored `EmbeddedSignature`
/// subpackets (including any whose verification budget is exhausted) are never
/// touched here.
pub(super) fn strip_non_matching_unhashed_issuers(sig: &mut Signature, primary: &PublicKey) {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    let retained: Option<Vec<Subpacket>> = sig.config().and_then(|c| {
        if c.unhashed_subpackets.is_empty() {
            return None;
        }
        let has_hashed_primary_fp = c.hashed_subpackets().any(|sp| {
            matches!(
                &sp.data,
                SubpacketData::IssuerFingerprint(fp) if *fp == primary_fp
            )
        });
        let has_hashed_primary_kid = c.hashed_subpackets().any(|sp| {
            matches!(
                &sp.data,
                SubpacketData::IssuerKeyId(kid) if *kid == primary_kid
            )
        });

        let mut seen_matching_fp = false;
        let mut seen_matching_kid = false;
        let mut kept: Vec<Subpacket> = Vec::with_capacity(c.unhashed_subpackets.len());
        let mut removed_any = false;

        for sp in &c.unhashed_subpackets {
            let keep = match &sp.data {
                SubpacketData::IssuerFingerprint(fp) => {
                    if *fp == primary_fp && !has_hashed_primary_fp && !seen_matching_fp {
                        seen_matching_fp = true;
                        true
                    } else {
                        false
                    }
                }
                SubpacketData::IssuerKeyId(kid) => {
                    if *kid == primary_kid && !has_hashed_primary_kid && !seen_matching_kid {
                        seen_matching_kid = true;
                        true
                    } else {
                        false
                    }
                }
                _ => true,
            };
            if keep {
                kept.push(sp.clone());
            } else {
                removed_any = true;
            }
        }

        removed_any.then_some(kept)
    });

    if let Some(rebuilt) = retained {
        if !replace_unhashed_subpackets(sig, rebuilt) {
            log::warn!("failed to normalize or rewrite primary unhashed issuer subpackets");
        }
    }
}

/// Return the serialized byte length of `sig`'s raw cryptographic signature
/// material (MPIs or native signature bytes), excluding headers and subpackets.
fn signature_material_bytes(sig: &Signature) -> usize {
    use pgp::types::SignatureBytes;
    match sig.signature() {
        Some(SignatureBytes::Mpis(mpis)) => mpis.write_len(),
        Some(SignatureBytes::Native(bytes)) => bytes.len(),
        None => 0,
    }
}

/// Sanitize an already-verified embedded primary-key binding back-signature
/// (type 0x19) and re-wrap it as a freshly length-encoded [`Subpacket`].
///
/// An embedded back-signature carries its own *unauthenticated* unhashed
/// subpacket area; without sanitization, an attacker can stuff hundreds of
/// inner `PolicyURI`s or oversized metadata into a verified back-signature
/// without invalidating either the back-signature or the outer `SubkeyBinding`.
///
/// This helper:
/// 1. Sanitizes `backsig`'s inner unhashed subpackets in
///    [`UnhashedMergeContext::EmbeddedBackSig`] context (keeping valid `subkey`
///    issuers first, then allowlisted optional metadata, never nested
///    `EmbeddedSignature` subpackets).
/// 2. Caps `backsig`'s inner unhashed area by both `backsig`'s own version
///    limit (e.g. `u16::MAX` for V4) and the remaining non-signature-material
///    portion of [`MAX_UNHASHED_SUBPACKET_BYTES`] (16 KiB).
/// 3. Re-encodes the outer `Subpacket` length so it matches the sanitized
///    back-signature, and verifies that ONLY the cryptographic signature
///    material (`backsig.signature()`, needed for large PQC algorithms such as
///    SLH-DSA) is exempt from the 16-KiB per-subpacket metadata cap.
///    `max_outer_bytes` also limits the space used when a renewal moves the
///    embedded signature into an already-large V4 hashed area.
pub(super) fn sanitize_embedded_backsig(
    backsig: &Signature,
    subkey: &PublicSubkey,
    is_critical: bool,
    max_outer_bytes: usize,
) -> Option<Subpacket> {
    let mut sanitized = backsig.clone();
    let sig_material_bytes = signature_material_bytes(&sanitized);
    let current_unhashed_len = sanitized
        .config()
        .map_or(0, |c| c.unhashed_subpackets.write_len());

    // Reserve 6 bytes for worst-case outer Subpacket framing (5-byte length +
    // 1-byte subpacket type) so the full non-signature-material footprint of
    // the re-encoded `EmbeddedSignature` subpacket stays within 16 KiB.
    let base_non_sig_bytes = sanitized
        .write_len()
        .saturating_sub(current_unhashed_len)
        .saturating_sub(sig_material_bytes)
        .saturating_add(6);
    let inner_version_max = max_unhashed_area_bytes(sanitized.version());
    let base_outer_bytes = base_non_sig_bytes.saturating_add(sig_material_bytes);
    let inner_max_bytes = inner_version_max
        .min(MAX_UNHASHED_SUBPACKET_BYTES.saturating_sub(base_non_sig_bytes))
        .min(max_outer_bytes.saturating_sub(base_outer_bytes));

    if !sanitize_unhashed_with_limit(
        &mut sanitized,
        UnhashedMergeContext::EmbeddedBackSig(subkey),
        inner_max_bytes,
        None,
    ) {
        return None;
    }

    let data = SubpacketData::EmbeddedSignature(Box::new(sanitized));
    let sp = if is_critical {
        Subpacket::critical(data).ok()?
    } else {
        Subpacket::regular(data).ok()?
    };

    // Exempt ONLY the cryptographic signature material from the 16-KiB
    // per-subpacket ceiling so PQC back-signatures survive while bloated
    // metadata is rejected.
    if sp.write_len().saturating_sub(sig_material_bytes) > MAX_UNHASHED_SUBPACKET_BYTES
        || sp.write_len() > max_outer_bytes
    {
        return None;
    }

    Some(sp)
}

/// Bound the unauthenticated inner metadata before a verified back-signature
/// becomes part of a newly signed software or card renewal binding.
pub(crate) fn sanitize_renewal_backsig(
    backsig: &Signature,
    subkey: &PublicSubkey,
    max_outer_bytes: usize,
) -> Option<Signature> {
    let wrapped = sanitize_embedded_backsig(backsig, subkey, false, max_outer_bytes)?;
    match wrapped.data {
        SubpacketData::EmbeddedSignature(sig) => Some(*sig),
        _ => None,
    }
}

/// Sanitize a first-seen incoming signature's unhashed subpackets in place
/// using the same allowlist, issuer rules, budgeted/cached back-signature
/// verification, embedded back-signature sanitization, count cap, per-subpacket
/// size limit, and version-specific cumulative byte ceiling as
/// [`merge_unhashed`].
///
/// Also normalizes non-fixed packet framing (e.g., old-format indeterminate
/// length) to `PacketLength::Fixed`. Returns `false` if normalization or
/// mutation fails so callers reject admission rather than retaining unsanitized
/// metadata.
#[must_use]
pub(super) fn sanitize_incoming_unhashed(
    sig: &mut Signature,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) -> bool {
    let max_bytes = max_unhashed_area_bytes(sig.version());
    sanitize_unhashed_with_limit(sig, ctx, max_bytes, Some(budget))
}

/// Core two-pass unhashed subpacket sanitizer enforcing count, per-subpacket,
/// and cumulative byte (`max_bytes`) bounds.
///
/// - **Pass 1 (essential):** admits verified, inner-sanitized
///   `EmbeddedSignature` back-signatures (on `SubkeyBinding` in `Subkey`
///   context only, deduplicated by [`same_signed_content`]) and valid missing
///   `IssuerFingerprint` / `IssuerKeyId` subpackets (up to
///   [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct non-primary
///   hints per kind on unhashed-only legacy third-party certifications where
///   no hashed issuer disambiguates the true signer, or at most 1 per kind
///   otherwise).
/// - **Pass 2 (optional):** admits allowlisted benign metadata (`PolicyURI`,
///   `PreferredKeyServer`, `Notation`, `SignersUserID`, each `<= 16 KiB`) only
///   while both total count and cumulative serialized byte length stay within
///   budget.
///
/// Returns `true` when the signature has fixed-length framing and all required
/// mutations succeeded, or `false` if normalization/mutation failed.
#[must_use]
fn sanitize_unhashed_with_limit(
    sig: &mut Signature,
    ctx: UnhashedMergeContext<'_>,
    max_bytes: usize,
    budget: Option<&mut MergeVerifyBudget>,
) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let sources: Vec<_> = config.unhashed_subpackets().collect();
    let rebuilt = select_unhashed(sig, &[], &sources, ctx, max_bytes, budget);
    replace_unhashed_subpackets(sig, rebuilt)
}

/// True when an unhashed subpacket is essential to signature verification or
/// issuer identification (`EmbeddedSignature`, `IssuerFingerprint`,
/// `IssuerKeyId`) and therefore must not be evicted to make room for optional
/// metadata.
fn is_essential_unhashed_subpacket(sp: &Subpacket) -> bool {
    matches!(
        sp.data,
        SubpacketData::EmbeddedSignature(_)
            | SubpacketData::IssuerFingerprint(_)
            | SubpacketData::IssuerKeyId(_)
    )
}

/// Merge safe, allowlisted unhashed subpackets from `source` into `target`
/// using two-pass priority,
/// enforcing both the 32-subpacket count cap and the version-specific
/// cumulative byte budget (`u16::MAX` for V4, 512 KiB for V6).
///
/// Security and correctness properties:
/// - Never inserts at attacker-chosen indices (prevents shadowing earlier
///   subpackets and avoids silent `Index > len` insertion failures that exist
///   in positional `unhashed_subpacket_insert`).
/// - Strips invalid unhashed `EmbeddedSignature`s (using `budget` without
///   deleting stored back-signatures if budget is exhausted), sanitizes any
///   bloated stored `EmbeddedSignature`, and strips non-matching unhashed
///   issuers on verified primary self-signatures/subkey signatures before
///   merging, so a damaged stored copy can be repaired by a valid incoming copy.
/// - **Pass 1 (essential subpackets):** admits verified, inner-sanitized
///   `EmbeddedSignature` back-signatures on `SubkeyBinding` (deduplicated by
///   [`same_signed_content`] and verified through `budget`, skipping checks
///   immediately when `target` already holds 32 essential subpackets) and valid
///   `IssuerFingerprint` / `IssuerKeyId` hints (at most 1 per missing kind on
///   self-signatures, subkey signatures, back-signatures, and hashed-issuer
///   third-party certifications; up to
///   [`MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND`] distinct non-primary
///   hints per kind on unhashed-only legacy V4 third-party certifications so a
///   wrong non-primary hint on an earlier duplicate cannot block restoring the
///   genuine signer's issuer). If `target`'s unhashed area would exceed either
///   [`MAX_UNHASHED_SUBPACKETS_PER_SIG`] or the version-specific cumulative
///   byte ceiling, trailing non-essential subpackets on `target` are evicted
///   first so optional metadata can never block a required back-signature or
///   valid issuer, nor trigger V4 `u16` serialization overflow.
/// - **Pass 2 (optional metadata):** admits allowlisted benign metadata
///   (`PolicyURI`, `PreferredKeyServer`, `Notation`, `SignersUserID`, each
///   `<= 16 KiB`) only while both total subpacket count and cumulative
///   serialized byte length stay within budget.
/// - Rejects security-critical subpackets (e.g. `KeyFlags`,
///   `KeyExpirationTime`, `SignatureCreationTime`, `IsPrimary`,
///   `RevocationKey`) from being injected into the unhashed area.
pub(super) fn merge_unhashed(
    target: &mut Signature,
    source: &Signature,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    merge_unhashed_sources(target, std::iter::once(source), ctx, budget);
}

/// Merge every duplicate's metadata in one pass so unadmittable extras cannot
/// rebuild indexes over an oversized stored signature one copy at a time.
pub(super) fn merge_unhashed_sources<'a>(
    target: &mut Signature,
    sources: impl Iterator<Item = &'a Signature>,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    let source_subpackets: Vec<&Subpacket> = sources
        .filter_map(Signature::config)
        .flat_map(|config| config.unhashed_subpackets.iter())
        .collect();

    let target_is_binding = target.typ() == Some(SignatureType::SubkeyBinding);
    let max_bytes = max_unhashed_area_bytes(target.version());

    // Repair damaged unhashed issuer or embedded back-signature subpackets on
    // `target` before computing existing issuer presence or slot/byte budgets.
    match ctx {
        UnhashedMergeContext::PrimarySelf(primary) => {
            strip_non_matching_unhashed_issuers(target, primary);
        }
        UnhashedMergeContext::Subkey { primary, subkey } => {
            strip_non_matching_unhashed_issuers(target, primary);
            if target_is_binding {
                strip_invalid_and_sanitize_unhashed_embedded_sigs(target, primary, subkey, budget);
            }
        }
        UnhashedMergeContext::ThirdParty(primary) => {
            strip_conflicting_third_party_unhashed_issuers(target, primary);
        }
        UnhashedMergeContext::EmbeddedBackSig(_) => {}
    }

    // Pass 1: collect essential subpackets from `source` (verified & sanitized
    // back-signatures and valid missing issuer subpackets).
    let Some(config) = target.config() else {
        return;
    };
    let rebuilt = select_unhashed(
        target,
        &config.unhashed_subpackets,
        &source_subpackets,
        ctx,
        max_bytes,
        Some(budget),
    );
    if !replace_unhashed_subpackets(target, rebuilt) {
        log::warn!("failed to rebuild signature after merging unhashed metadata");
    }
}

/// Reserve space for essential metadata first. Only the bounded set of new
/// admissions needs positions to restore the original order of a fresh packet.
fn select_unhashed(
    target: &Signature,
    stored: &[Subpacket],
    source_subpackets: &[&Subpacket],
    ctx: UnhashedMergeContext<'_>,
    max_bytes: usize,
    mut budget: Option<&mut MergeVerifyBudget>,
) -> Vec<Subpacket> {
    let c1 = target.config().expect("callers require a known signature");
    let target_is_binding = target.typ() == Some(SignatureType::SubkeyBinding);
    let mut essential_to_push: Vec<Subpacket> = Vec::new();
    let mut positions = Vec::new();
    let hashed_issuer_fps: Vec<pgp::types::Fingerprint> = c1
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerFingerprint(fp) => Some(fp.clone()),
            _ => None,
        })
        .collect();
    let hashed_issuer_kids: Vec<pgp::types::KeyId> = c1
        .hashed_subpackets()
        .filter_map(|sp| match &sp.data {
            SubpacketData::IssuerKeyId(kid) => Some(*kid),
            _ => None,
        })
        .collect();
    // When a legacy V4 third-party certification has NO hashed issuer
    // subpackets, allow up to
    // `MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND` distinct unhashed
    // issuer hints per kind so a duplicate with a wrong non-primary key ID
    // or fingerprint ahead of the clean copy cannot block restoring the
    // actual signer's issuer hint.
    let allow_multiple_third_party_issuers = matches!(ctx, UnhashedMergeContext::ThirdParty(_))
        && hashed_issuer_fps.is_empty()
        && hashed_issuer_kids.is_empty();
    let max_unhashed_fps = if !hashed_issuer_fps.is_empty() {
        0
    } else if allow_multiple_third_party_issuers {
        MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
    } else {
        1
    };
    let max_unhashed_kids = if !hashed_issuer_kids.is_empty() {
        0
    } else if allow_multiple_third_party_issuers {
        MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND
    } else {
        1
    };
    let mut seen_unhashed_fps: Vec<pgp::types::Fingerprint> = Vec::new();
    let mut seen_unhashed_kids: Vec<pgp::types::KeyId> = Vec::new();
    for sp in stored {
        match &sp.data {
            SubpacketData::IssuerFingerprint(fp)
                if seen_unhashed_fps.len() < max_unhashed_fps
                    && !seen_unhashed_fps.contains(fp) =>
            {
                seen_unhashed_fps.push(fp.clone());
            }
            SubpacketData::IssuerKeyId(kid)
                if seen_unhashed_kids.len() < max_unhashed_kids
                    && !seen_unhashed_kids.contains(kid) =>
            {
                seen_unhashed_kids.push(*kid);
            }
            _ => {}
        }
    }

    // Count already-essential subpackets on `target` (which cannot be
    // evicted). When 32 essential subpackets are already present, no new
    // essential subpacket can fit, avoiding wasted back-signature checks.
    let mut planned_essential_count = stored
        .iter()
        .filter(|sp| is_essential_unhashed_subpacket(sp))
        .count();
    let mut planned_essential_bytes: usize = stored
        .iter()
        .filter(|sp| is_essential_unhashed_subpacket(sp))
        .map(|sp| sp.write_len())
        .sum();

    let existing_unhashed = SubpacketSet::from_slice(stored);

    for (idx, &sub) in source_subpackets.iter().enumerate() {
        if planned_essential_count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
            break;
        }
        if existing_unhashed.contains(sub) || essential_to_push.contains(sub) {
            continue;
        }
        match &sub.data {
            SubpacketData::EmbeddedSignature(backsig) => {
                let UnhashedMergeContext::Subkey { primary, subkey } = ctx else {
                    continue;
                };
                if !target_is_binding {
                    continue;
                }
                // Skip duplicate copies of an already-present or queued
                // back-signature whose signed content is identical (e.g.
                // differing only in inner unhashed subpackets).
                let already_has_same_backsig =
                    stored.iter().chain(essential_to_push.iter()).any(|sp| {
                        matches!(
                            &sp.data,
                            SubpacketData::EmbeddedSignature(existing_bs)
                                if same_signed_content(existing_bs, backsig)
                        )
                    });
                if already_has_same_backsig {
                    continue;
                }
                // Continue consulting `budget.verify_backsig` even after
                // budget exhaustion so cached-valid back-signatures are
                // still merged without additional crypto verifications.
                let Some(budget) = budget.as_deref_mut() else {
                    continue;
                };
                match budget.verify_backsig(primary, subkey, backsig) {
                    BacksigCheck::Valid => {
                        let Some(sanitized_sp) =
                            sanitize_embedded_backsig(backsig, subkey, sub.is_critical, usize::MAX)
                        else {
                            continue;
                        };
                        let sp_len = sanitized_sp.write_len();
                        if existing_unhashed.contains(&sanitized_sp)
                            || essential_to_push.contains(&sanitized_sp)
                            || planned_essential_bytes.saturating_add(sp_len) > max_bytes
                        {
                            continue;
                        }
                        positions.push(idx);
                        essential_to_push.push(sanitized_sp);
                        planned_essential_count += 1;
                        planned_essential_bytes += sp_len;
                    }
                    BacksigCheck::Invalid | BacksigCheck::BudgetExhausted => {}
                }
            }
            SubpacketData::IssuerFingerprint(fp)
                if seen_unhashed_fps.len() < max_unhashed_fps
                    && !seen_unhashed_fps.contains(fp) =>
            {
                let sub_len = sub.write_len();
                if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                    || planned_essential_bytes.saturating_add(sub_len) > max_bytes
                {
                    continue;
                }
                let ok = match ctx {
                    UnhashedMergeContext::PrimarySelf(primary)
                    | UnhashedMergeContext::Subkey { primary, .. } => *fp == primary.fingerprint(),
                    UnhashedMergeContext::EmbeddedBackSig(subkey) => *fp == subkey.fingerprint(),
                    UnhashedMergeContext::ThirdParty(primary) => {
                        third_party_unhashed_fp_allowed(fp, primary, &hashed_issuer_kids)
                    }
                };
                if ok {
                    seen_unhashed_fps.push(fp.clone());
                    positions.push(idx);
                    essential_to_push.push(sub.clone());
                    planned_essential_count += 1;
                    planned_essential_bytes += sub_len;
                }
            }
            SubpacketData::IssuerKeyId(kid)
                if seen_unhashed_kids.len() < max_unhashed_kids
                    && !seen_unhashed_kids.contains(kid) =>
            {
                let sub_len = sub.write_len();
                if sub_len > MAX_UNHASHED_SUBPACKET_BYTES
                    || planned_essential_bytes.saturating_add(sub_len) > max_bytes
                {
                    continue;
                }
                let ok = match ctx {
                    UnhashedMergeContext::PrimarySelf(primary)
                    | UnhashedMergeContext::Subkey { primary, .. } => {
                        *kid == primary.legacy_key_id()
                    }
                    UnhashedMergeContext::EmbeddedBackSig(subkey) => *kid == subkey.legacy_key_id(),
                    UnhashedMergeContext::ThirdParty(primary) => {
                        third_party_unhashed_kid_allowed(kid, primary, &hashed_issuer_fps)
                    }
                };
                if ok {
                    seen_unhashed_kids.push(*kid);
                    positions.push(idx);
                    essential_to_push.push(sub.clone());
                    planned_essential_count += 1;
                    planned_essential_bytes += sub_len;
                }
            }
            _ => {}
        }
    }
    // Evict only trailing optional metadata, and only when new essential
    // packets need room. Already-stored bindings survive exhausted budgets.
    let mut kept = stored.to_vec();
    let mut count = stored.len() + essential_to_push.len();
    let mut bytes = stored.write_len() + essential_to_push.write_len();
    if !essential_to_push.is_empty()
        && (count > MAX_UNHASHED_SUBPACKETS_PER_SIG || bytes > max_bytes)
    {
        kept.reverse();
        kept.retain(|sp| {
            if (count > MAX_UNHASHED_SUBPACKETS_PER_SIG || bytes > max_bytes)
                && !is_essential_unhashed_subpacket(sp)
            {
                count -= 1;
                bytes -= sp.write_len();
                false
            } else {
                true
            }
        });
        kept.reverse();
    }
    let existing = SubpacketSet::from_slice(&kept);
    let mut added: Vec<_> = positions.into_iter().zip(essential_to_push).collect();
    for (idx, &sp) in source_subpackets.iter().enumerate() {
        if count >= MAX_UNHASHED_SUBPACKETS_PER_SIG {
            break;
        }
        if !matches!(
            sp.data,
            SubpacketData::PolicyURI(_)
                | SubpacketData::PreferredKeyServer(_)
                | SubpacketData::Notation(_)
                | SubpacketData::SignersUserID(_)
        ) {
            continue;
        }
        let len = sp.write_len();
        if len > MAX_UNHASHED_SUBPACKET_BYTES
            || bytes.saturating_add(len) > max_bytes
            || existing.contains(sp)
            || added.iter().any(|(_, other)| other == sp)
        {
            continue;
        }
        added.push((idx, sp.clone()));
        bytes += len;
        count += 1;
    }
    if stored.is_empty() {
        added.sort_unstable_by_key(|(index, _)| *index);
    }
    kept.extend(added.into_iter().map(|(_, sp)| sp));
    kept
}
