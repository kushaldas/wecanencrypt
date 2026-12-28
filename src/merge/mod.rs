//! Bounded admission and canonicalization of OpenPGP certificate updates.
use pgp::composed::{
    PublicOrSecret, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
};
use pgp::packet::{
    PublicKey, PublicSubkey, Signature, SignatureType, SignatureVersion, Subpacket, SubpacketData,
    UserAttribute,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, SignedUser, SignedUserAttribute, Tag};
use std::collections::HashMap;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::internal::{
    binding_hash_allowed, fingerprint_to_hex, parse_key_preserving_secret, secret_key_to_bytes,
    subkey_binding_embedded_signatures,
};
use crate::internal::{
    has_non_matching_unhashed_issuer, has_usable_secret_material, is_certification_signature,
    key_material_matches, rebuild_signature_with_unhashed, same_signed_content,
    signed_content_digest, subpacket_digest, user_attribute_digest, BacksigCache, BacksigCheck,
};

#[cfg(test)]
mod tests;

/// Upper bounds enforced on *incoming* components and signatures during key
/// merges to prevent certificate-flooding and quadratic CPU amplification.
///
/// Verified self-revocations (`KeyRevocation`, `SubkeyRevocation`,
/// `CertRevocation`) are always admitted regardless of these caps so that
/// third-party certification floods can never crowd out a genuine revocation
/// (see ADR 0008 and ADR 0009).
const MAX_UIDS_PER_KEY: usize = 256;
const MAX_USER_ATTRIBUTES_PER_KEY: usize = 64;
const MAX_SUBKEYS_PER_KEY: usize = 256;
const MAX_SELF_SIGNATURES_PER_COMPONENT: usize = 512;
/// Maximum incoming third-party certifications per UID or User Attribute.
/// Sized at 4,096 so heavily cross-signed keys (such as Linux kernel
/// developers, distribution maintainers, and large keysigning-party
/// certificates carrying >1,000 third-party certifications) preserve their
/// Web-of-Trust signatures while still bounding certificate-flooding DoS.
const MAX_THIRD_PARTY_CERTS_PER_COMPONENT: usize = 4_096;
/// Maximum number of *non-revocation* incoming signature verification attempts
/// per component (direct-key signatures, UID/User Attribute certifications, or
/// subkey bindings + embedded back-signatures) in a single merge. Decoupled
/// from [`MAX_THIRD_PARTY_CERTS_PER_COMPONENT`] because third-party
/// certifications with hashed non-primary issuers bypass primary verification
/// in O(1), while preventing a flood on one component from starving sibling
/// legitimate components and leaving revocations (`KeyRevocation`,
/// `SubkeyRevocation`, `CertRevocation`) completely uncapped.
const MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT: usize = 1_024;
/// Maximum total *non-revocation* cryptographic verification attempts across an
/// entire merge call (shared across direct-key signatures, UID/User Attribute
/// certifications, subkey bindings, and embedded back-signatures).
///
/// Component count caps (`MAX_UIDS_PER_KEY`, `MAX_USER_ATTRIBUTES_PER_KEY`,
/// `MAX_SUBKEYS_PER_KEY`) count only *admitted* components; without this
/// merge-wide ceiling, an update carrying arbitrarily many distinct forged
/// components would get a fresh per-component verification budget for every
/// rejected component. Verified revocations remain completely independent of
/// this budget.
const MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE: usize =
    4 * MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT;
const MAX_UNHASHED_SUBPACKETS_PER_SIG: usize = 32;
const MAX_UNHASHED_SUBPACKET_BYTES: usize = 16 * 1024;
/// Maximum distinct unhashed issuer hints of each kind (`IssuerFingerprint`,
/// `IssuerKeyId`) retained on a legacy third-party certification that has no
/// hashed issuer subpackets to disambiguate the true signer.
///
/// Retaining a small bounded set of distinct non-primary hints ensures that a
/// damaged duplicate carrying a wrong non-primary unhashed issuer ahead of the
/// genuine signer's copy cannot prevent `rpgp`'s `match_identity()` from
/// matching the real signer, while still leaving ample room within
/// [`MAX_UNHASHED_SUBPACKETS_PER_SIG`] for optional metadata.
const MAX_UNHASHED_THIRD_PARTY_ISSUER_HINTS_PER_KIND: usize = 8;
/// Exact maximum serialized byte length of a V4 signature's unhashed subpacket
/// area (RFC 4880 §5.2.3 / RFC 9580 §5.2.3 encode this length as a `u16`).
/// Exceeding `u16::MAX` causes `rpgp` serialization to fail.
const MAX_V4_UNHASHED_AREA_BYTES: usize = u16::MAX as usize;
/// Cumulative serialized byte ceiling for a V6 signature's unhashed subpacket
/// area. V6 encodes the unhashed area length as a `u32`, so 512 KiB leaves
/// ample headroom for large post-quantum back-signatures (e.g. SLH-DSA) plus
/// optional metadata while bounding worst-case memory growth.
const MAX_V6_UNHASHED_AREA_BYTES: usize =
    MAX_UNHASHED_SUBPACKETS_PER_SIG * MAX_UNHASHED_SUBPACKET_BYTES;

fn primary_public_key(key: &PublicOrSecret) -> &PublicKey {
    match key {
        PublicOrSecret::Public(pk) => &pk.primary_key,
        PublicOrSecret::Secret(sk) => sk.primary_key.public_key(),
    }
}

/// Merge two OpenPGP keys with the same primary key, preserving secret key
/// material from either side while cryptographically verifying incoming
/// components and signatures.
///
/// Merges new verified information (self-signatures, third-party
/// certifications on verified User IDs, verified subkeys, and revocations)
/// from `update_data` into `key_data`. Follows the same overall approach as
/// Sequoia's `Cert::merge_public_and_secret` and `rpgpie`'s
/// `Certificate::merge` / `Tsk::merge`, hardened per ADR 0002, ADR 0008,
/// ADR 0009, and ADR 0010:
///
/// # Merge Pipeline
///
/// 1. **Single-pass parse & primary identity check:** Parses both inputs into
///    `Public` or `Secret` without parsing secret keys twice. Rejects OpenPGP
///    key version mismatches ([`Error::KeyVersionMismatch`]), primary
///    fingerprint mismatches ([`Error::InvalidInput`]), and differing primary
///    public-key parameters ([`Error::InvalidInput`]).
/// 2. **Dispatch across all 4 `(orig, update)` combinations:**
///    - `(Public, Public)` merges via `merge_public_key` and returns public
///      bytes.
///    - `(Secret, Public)` and `(Secret, Secret)` merge via
///      `merge_secret_key`, upgrading GNU dummy stubs when real secret
///      material arrives and preserving existing secret packets otherwise.
///    - `(Public, Secret)` keeps `orig`'s canonicalized details and public
///      subkeys as the base, routes all of `update`'s components through
///      `merge_secret_key` (identical verification trust boundary), and
///      refuses the public-to-secret upgrade if no usable secret material
///      survives on either the primary key or any verified secret subkey.
/// 3. **Uncapped canonicalization of `orig`:** Collapses duplicate UIDs, User
///    Attributes, public subkeys, and secret subkeys (folding any public
///    subkey already in `secret_subkeys` into the secret entry) and
///    deduplicates within-component duplicate signatures (matching
///    `rpgpie::util::canonicalize`) without dropping already-stored bindings
///    past the incoming signature cap. Uses a separate verification budget so
///    stored duplicates cannot consume the budget for incoming updates.
/// 4. **Key details & V4 unhashed-issuer resilience:** Deduplicates incoming
///    components and signatures by full signed content (`same_signed_content`,
///    per ADR 0008) before verification. Verifies primary self-signatures and
///    revocations ignoring tampered *unhashed* issuer subpackets (never
///    altering hashed subpackets), repairing damaged stored copies and
///    preventing a mutated unhashed `IssuerKeyId` from hiding a valid V4
///    signature. Preserves third-party certifications on verified UIDs / User
///    Attributes.
/// 5. **Unified incoming subkey grouping & admission:** Groups incoming
///    `public_subkeys` and `secret_subkeys` by fingerprint before verifying
///    bindings and revocations so split updates (e.g. a verified
///    `SubkeyRevocation` on one packet and a verified `SubkeyBinding` on
///    another) never lose the revocation. Enforces version parity
///    (RFC 9580 §10.1.1), RFC 9980 §7.2 hash rules, and signing-subkey
///    back-signatures (type 0x19). Promotes public subkeys to secret while
///    preserving all stored `prior_sigs` before capping incoming additions,
///    and writes back filtered signature updates (including verified
///    `SubkeyRevocation`s) to an existing public subkey even when secret
///    promotion is rejected.
/// 6. **Two-pass append-only unhashed sanitization & merging:** Strips
///    disallowed or bogus unhashed subpackets and uses two-pass priority
///    (essential verified, inner-sanitized `EmbeddedSignature` — exempting
///    only raw cryptographic signature material for PQC — and valid missing
///    issuer first, evicting trailing optional metadata when needed to stay
///    within both the 32-subpacket count cap and the version-specific
///    cumulative byte limit of `u16::MAX` for V4 / 512 KiB for V6; allowlisted
///    benign metadata up to 16 KiB second).
/// 7. **Resource bounds with uncapped revocations:** Caps incoming UIDs, User
///    Attributes (indexed in O(N) by serialized-content digest), subkeys,
///    self-signatures, third-party certifications, unhashed subpackets, and
///    total non-revocation verification attempts (per component and across the
///    entire merge, with cached back-signature verification) while always
///    admitting verified `KeyRevocation`, `SubkeyRevocation`, and
///    `CertRevocation` signatures independently of those budgets.
///
/// # Note on Bare Revocation Certificates
///
/// Unlike `rpgpie`'s `CertificateInfo::Revocation`, `merge_keys` merges two
/// transferable OpenPGP keys (TPK/TSK) and does not parse standalone bare
/// revocation signature packets (such as `gpg --gen-revoke` output).
///
/// # Security Note on Passphrase-Locked Secret Upgrades
///
/// Because OpenPGP encrypts secret key packets under a passphrase not known
/// to `merge_keys`, this function cannot verify possession of an encrypted
/// incoming secret primary key. Callers merging updates fetched from
/// untrusted remote sources (such as keyservers or email headers) where a
/// public key should never upgrade to secret must strip secret packets before
/// calling `merge_keys`.
///
/// # Arguments
/// * `key_data` - The original key (armored or binary)
/// * `update_data` - The key with new data to merge (armored or binary)
///
/// # Returns
/// Merged key bytes wrapped in `Zeroizing` so any secret material is
/// scrubbed on drop. When both inputs are public only (or an incoming TSK
/// carries no usable secret material), the result is still wrapped in
/// `Zeroizing` and contains public-only bytes.
///
/// # Errors
/// * [`Error::KeyVersionMismatch`] if the two keys have different OpenPGP
///   key versions.
/// * [`Error::InvalidInput`] if the two keys have different primary
///   fingerprints or differing primary public-key parameters.
///
/// # Example
/// ```no_run
/// use wecanencrypt::merge_keys;
///
/// let stored = std::fs::read("alice-old.asc").unwrap();
/// let update = std::fs::read("alice-new.asc").unwrap();
/// let merged = merge_keys(&stored, &update).unwrap();
/// std::fs::write("alice-merged.pgp", &*merged).unwrap();
/// ```
pub fn merge_keys(key_data: &[u8], update_data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let orig = parse_key_preserving_secret(key_data)?;
    let update = parse_key_preserving_secret(update_data)?;

    let orig_primary = primary_public_key(&orig);
    let update_primary = primary_public_key(&update);

    // RFC 9580 §10.1.1: every subkey of a V6 primary must be V6 and vice versa.
    // A V4 and V6 pair can never represent the same logical certificate, so
    // reject the mismatch before the fingerprint compare to give the caller a
    // precise error instead of a vague "fingerprints differ".
    let orig_version: KeyVersion = orig_primary.version();
    let update_version: KeyVersion = update_primary.version();
    if orig_version != update_version {
        return Err(Error::KeyVersionMismatch {
            existing: orig_version,
            incoming: update_version,
        });
    }

    let fp1 = fingerprint_to_hex(orig_primary);
    let fp2 = fingerprint_to_hex(update_primary);
    if fp1 != fp2 {
        return Err(Error::InvalidInput(format!(
            "Key fingerprints do not match: {} vs {}",
            fp1, fp2
        )));
    }

    if !key_material_matches(orig_primary, update_primary) {
        return Err(Error::InvalidInput(
            "Primary key parameters do not match despite identical fingerprint".to_string(),
        ));
    }

    match (orig, update) {
        (PublicOrSecret::Public(mut orig_pub), PublicOrSecret::Public(update_pub)) => {
            merge_public_key(&mut orig_pub, update_pub);
            orig_pub
                .to_bytes()
                .map(Zeroizing::new)
                .map_err(|e| Error::Crypto(e.to_string()))
        }
        (PublicOrSecret::Secret(mut orig_sec), update) => {
            merge_secret_key(&mut orig_sec, update);
            secret_key_to_bytes(&orig_sec)
        }
        (PublicOrSecret::Public(orig_pub), PublicOrSecret::Secret(update_sec)) => {
            // Upgrade: keep `orig_pub`'s existing components as the base and
            // route ALL of `update_sec`'s details, public subkeys, and secret
            // subkeys through `merge_secret_key` (which canonicalizes `orig`
            // under its own bounded budget and verifies all incoming data
            // under a separate merge-wide budget, identical to secret + secret).
            let mut merged = SignedSecretKey::new(
                update_sec.primary_key.clone(),
                orig_pub.details,
                orig_pub.public_subkeys,
                Vec::new(),
            );
            merge_secret_key(&mut merged, PublicOrSecret::Secret(update_sec));

            // Do not flip a public certificate to secret if the incoming TSK
            // carried no usable secret material at all (e.g., stub-only or
            // empty encrypted payloads with no surviving real secret subkeys).
            let any_real_secret = has_usable_secret_material(merged.primary_key.secret_params())
                || merged
                    .secret_subkeys
                    .iter()
                    .any(|sk| has_usable_secret_material(sk.key.secret_params()));
            if !any_real_secret {
                log::warn!(
                    "refusing public-to-secret upgrade for {}: incoming TSK contains no usable secret material",
                    fp1
                );
                return merged
                    .to_public_key()
                    .to_bytes()
                    .map(Zeroizing::new)
                    .map_err(|e| Error::Crypto(e.to_string()));
            }
            secret_key_to_bytes(&merged)
        }
    }
}

/// Merge a public update in place.
///
/// Guards that both primary keys share identical cryptographic material
/// (version, algorithm, creation timestamp, public parameters, and
/// fingerprint) before modifying `orig`, mirroring `rpgpie`'s
/// `Certificate::merge_cert` guard while also defending against V4 SHA-1
/// fingerprint collisions.
///
/// Pipeline:
/// 1. Canonicalize `orig` (uncapped): collapse duplicate UIDs, User
///    Attributes, and subkeys, and deduplicate within-component duplicate
///    signatures while merging safe unhashed metadata.
/// 2. Merge key details (`direct_signatures`, `revocation_signatures`,
///    `users`, `user_attributes`) via [`merge_details`], cryptographically
///    verifying incoming self-signatures/revocations (resilient to tampered
///    V4 unhashed issuers) and preserving third-party certifications on
///    verified components.
/// 3. Merge `public_subkeys` via [`merge_subkeys`], grouping duplicate
///    incoming subkey packets and signatures before verifying bindings,
///    back-signatures, RFC 9980 hash constraints, and revocations.
pub(crate) fn merge_public_key(orig: &mut SignedPublicKey, update: SignedPublicKey) {
    if !key_material_matches(&orig.primary_key, &update.primary_key) {
        log::warn!(
            "refusing to merge public key {} into {}: primary key material mismatch",
            fingerprint_to_hex(&update.primary_key),
            fingerprint_to_hex(&orig.primary_key),
        );
        return;
    }
    let mut canonical_budget = MergeVerifyBudget::new();
    canonicalize_public_key(orig, &mut canonical_budget);
    let mut budget = MergeVerifyBudget::new();
    let primary = orig.primary_key.clone();
    merge_details(&mut orig.details, update.details, &primary, &mut budget);
    merge_subkeys(
        &mut orig.public_subkeys,
        &mut Vec::new(),
        update.public_subkeys,
        None,
        &primary,
        &mut budget,
    );
}

/// True when any `IssuerFingerprint` or `IssuerKeyId` on `sig` (hashed,
/// unhashed, or V2/V3 fixed-header) matches `primary`.
///
/// Mirrors `rpgp`'s `Signature::match_identity()` check across both issuer
/// subpacket types.
fn claims_primary_issuer(sig: &Signature, primary: &PublicKey) -> bool {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    sig.issuer_fingerprint().iter().any(|fp| **fp == primary_fp)
        || sig.issuer_key_id().iter().any(|kid| **kid == primary_kid)
}

/// True when `sig` carries at least one `IssuerFingerprint` or `IssuerKeyId`
/// subpacket (or V2/V3 fixed-header issuer key ID).
fn has_any_issuer(sig: &Signature) -> bool {
    !sig.issuer_fingerprint().is_empty() || !sig.issuer_key_id().is_empty()
}

/// True when `sig` carries at least one `IssuerFingerprint` or `IssuerKeyId`
/// (hashed, unhashed, or V2/V3 fixed-header) that does not match `primary`.
fn has_non_primary_issuer_hint(sig: &Signature, primary: &PublicKey) -> bool {
    let primary_fp = primary.fingerprint();
    let primary_kid = primary.legacy_key_id();
    sig.issuer_fingerprint().iter().any(|fp| **fp != primary_fp)
        || sig.issuer_key_id().iter().any(|kid| **kid != primary_kid)
}

/// True when a duplicate-signature group `(rep, extras)` sharing identical
/// signed content may represent a third-party certification.
///
/// Rejects any signature whose authenticated (hashed or V2/V3 fixed-header)
/// issuer claims `primary` (those are forged self-certifications if primary
/// verification fails). Otherwise inspects issuer hints across `rep` and every
/// duplicate in `extras` so a damaged copy carrying `primary`'s unhashed
/// issuer (or no issuer) ahead of the clean copy cannot suppress a valid
/// legacy V4 third-party certification.
fn group_has_third_party_issuer_hint(
    rep: &Signature,
    extras: &[Signature],
    primary: &PublicKey,
) -> bool {
    if has_hashed_primary_issuer(rep, primary) {
        return false;
    }
    std::iter::once(rep)
        .chain(extras.iter())
        .any(|sig| has_non_primary_issuer_hint(sig, primary))
}

/// True when an already-stored certification clearly identifies a non-primary
/// signer without cryptographic verification: either it declares an
/// authenticated non-primary issuer, or (for legacy V4 unhashed-only
/// certifications) it carries at least one issuer hint and none of its issuer
/// hints claim `primary`.
///
/// Used when partitioning already-stored certifications so heavily cross-signed
/// legacy V4 keys (e.g., 1 self-certification plus >1,000 unhashed-issuer
/// Web-of-Trust certifications) do not exhaust the verification budget just to
/// admit a self-signature update such as an expiry renewal.
fn is_stored_non_primary_cert(sig: &Signature, primary: &PublicKey) -> bool {
    has_hashed_non_primary_issuer(sig, primary)
        || (has_any_issuer(sig) && !claims_primary_issuer(sig, primary))
}

#[cfg(test)]
std::thread_local! {
    static VERIFY_CERT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_KEY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_SUBKEY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_BACKSIG_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SUBPACKET_INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Per-merge verification budget and embedded back-signature result cache.
///
/// Enforces two nested ceilings on *non-revocation* cryptographic verifications:
/// - [`MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT`] (reset on each
///   component via [`Self::begin_component`]) so a flood on one component cannot
///   starve sibling legitimate components.
/// - [`MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE`] (monotonic for the entire
///   merge) so arbitrarily many rejected forged UIDs, User Attributes, or
///   subkeys cannot bypass CPU limits.
///
/// Embedded back-signature verification outcomes are cached by
/// `(subkey_fingerprint, signed_content)` so repeated checks across
/// sanitization, duplicate unhashed merging, invalid-backsig stripping, and
/// signing-subkey validation verify each distinct back-signature payload at
/// most once.
///
/// Verified revocations (`KeyRevocation`, `SubkeyRevocation`, `CertRevocation`)
/// never consult this budget so floods can never suppress a revocation.
struct MergeVerifyBudget {
    merge_attempts: usize,
    component_attempts: usize,
    backsig_cache: BacksigCache,
}
impl MergeVerifyBudget {
    fn new() -> Self {
        Self {
            merge_attempts: 0,
            component_attempts: 0,
            backsig_cache: BacksigCache::default(),
        }
    }

    /// Start accounting for a new logical component (direct-key signatures,
    /// one UID, one User Attribute, or one subkey), resetting only the
    /// per-component counter while preserving the merge-wide counter.
    fn begin_component(&mut self) {
        self.component_attempts = 0;
    }

    /// True while both the current component and the overall merge still have
    /// non-revocation verification budget remaining.
    fn has_non_revocation_budget(&self) -> bool {
        self.component_attempts < MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT
            && self.merge_attempts < MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE
    }

    /// Consume one non-revocation verification attempt if within both the
    /// per-component and merge-wide ceilings.
    fn try_consume_non_revocation(&mut self) -> bool {
        if !self.has_non_revocation_budget() {
            return false;
        }
        self.component_attempts += 1;
        self.merge_attempts += 1;
        true
    }

    /// Verify an embedded primary-key binding back-signature (0x19) from
    /// `subkey` over `primary`, serving cache hits in O(1) without consuming
    /// budget (even after budget exhaustion) and bounding cache misses against
    /// the shared non-revocation verification budget.
    fn verify_backsig(
        &mut self,
        primary: &PublicKey,
        subkey: &PublicSubkey,
        backsig: &Signature,
    ) -> BacksigCheck {
        let available = self.has_non_revocation_budget();
        self.backsig_cache
            .verify(primary, subkey, backsig, available, || {
                self.component_attempts += 1;
                self.merge_attempts += 1;
                #[cfg(test)]
                VERIFY_BACKSIG_CALLS.with(|c| c.set(c.get() + 1));
            })
            .unwrap_or(BacksigCheck::Invalid)
    }
}

/// Verify a direct-key signature (0x1F) or key revocation (0x20) against
/// `primary`, ignoring any tampered *unhashed* issuer subpackets.
///
/// Hashed issuer subpackets remain intact and the full cryptographic signature
/// over the primary key and hashed area is still verified against `primary`.
fn verify_key_self_sig(sig: &Signature, primary: &PublicKey) -> bool {
    #[cfg(test)]
    VERIFY_KEY_CALLS.with(|c| c.set(c.get() + 1));
    crate::internal::verify_key_self_sig(sig, primary)
}

/// Verify a subkey binding (0x18) or subkey revocation (0x28) against
/// `primary`, recording test instrumentation counters.
fn verify_subkey_sig(sig: &Signature, primary: &PublicKey, subkey_pub: &PublicSubkey) -> bool {
    #[cfg(test)]
    VERIFY_SUBKEY_CALLS.with(|c| c.set(c.get() + 1));
    crate::internal::verify_subkey_binding_sig(sig, primary, subkey_pub)
}

/// Verify a User ID / User Attribute certification or revocation against
/// `primary`, ignoring any tampered *unhashed* issuer subpackets so a forged
/// unhashed `IssuerKeyId` on a V4 self-signature cannot hide a valid
/// self-certification or revocation.
fn verify_component_certification<C>(
    sig: &Signature,
    primary: &PublicKey,
    tag: Tag,
    component: &C,
) -> bool
where
    C: Serialize + std::fmt::Debug,
{
    #[cfg(test)]
    VERIFY_CERT_CALLS.with(|c| c.set(c.get() + 1));
    crate::internal::verify_self_certification(sig, primary, tag, component)
}

/// Keep distinct signatures and combine allowed unhashed subpackets on
/// duplicates in O(M + N) time without an entry cap (used for revocations).
fn merge_signatures_with_context(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
    budget: &mut MergeVerifyBudget,
) {
    let mut index = SignedContentIndex::from_signatures(target);
    for mut upd in updates {
        let digest = signed_content_digest(&upd);
        if let Some(pos) = index.find_in_slice(target, &upd, digest) {
            merge_unhashed(&mut target[pos], &upd, ctx, budget);
        } else if sanitize_incoming_unhashed(&mut upd, ctx, budget) {
            let pos = target.len();
            target.push(upd);
            index.insert_digest(digest, pos);
        }
    }
}

/// Keep distinct signatures up to `max_entries` in O(M + N) time (still
/// merging safe unhashed metadata into already-present signatures).
fn merge_signatures_bounded(
    target: &mut Vec<Signature>,
    updates: Vec<Signature>,
    ctx: UnhashedMergeContext<'_>,
    current_count: &mut usize,
    max_entries: usize,
    budget: &mut MergeVerifyBudget,
) {
    let mut index = SignedContentIndex::from_signatures(target);
    for mut upd in updates {
        let digest = signed_content_digest(&upd);
        if let Some(pos) = index.find_in_slice(target, &upd, digest) {
            merge_unhashed(&mut target[pos], &upd, ctx, budget);
        } else if *current_count < max_entries && sanitize_incoming_unhashed(&mut upd, ctx, budget)
        {
            let pos = target.len();
            target.push(upd);
            index.insert_digest(digest, pos);
            *current_count += 1;
        }
    }
}

mod canonical;
use canonical::*;

mod components;
use components::*;

mod subkeys;
use subkeys::*;

mod index;
use index::*;

mod unhashed;
pub(crate) use unhashed::sanitize_renewal_backsig;
use unhashed::*;
