//! Key validation and algorithm policy functions.
//!
//! rpgp doesn't have a policy system like sequoia, so we implement
//! manual validation of key properties here. This includes:
//! - Key expiration and revocation checks
//! - Key flag validation
//!
//! # Revocation-signature verification
//!
//! rpgp's parser admits any packet tagged `KeyRevocation` (type 0x20),
//! `SubkeyRevocation` (0x28), or `CertRevocation` (0x30) into the
//! parsed key without cryptographically verifying the signature on it.
//! Before this module, wecanencrypt trusted those packet-type tags at
//! face value, so an attacker who could inject packets into a cert
//! (keyserver poisoning, MITM on HKP fetch, tampered file) could forge
//! a revocation that wecanencrypt would honor. See ADR 0004.
//!
//! Every revocation check in this module now verifies the signature
//! against the primary key using rpgp's `Signature::verify_key`,
//! `verify_subkey_binding`, or `verify_certification` as appropriate.

use std::time::SystemTime;

use pgp::composed::{SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey};
use pgp::packet::{Signature, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, SignedUser, Tag, Timestamp, VerifyingKey};

use crate::error::{Error, Result};

/// Purpose-specific policy for signing-capable keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SigningKeyUsage {
    /// Ordinary document, message, or detached signatures.
    DataSignature,
    /// Self-maintenance operations like extending the key's own expiry.
    KeyMaintenance,
}

/// Shared core: does any `SubkeyRevocation` packet on `signatures`
/// cryptographically verify as a binding-revocation signed by `primary`
/// over `subkey_key`?
///
/// Works for both `SignedPublicSubKey` and `SignedSecretSubKey` because
/// `verify_subkey_binding` only needs the subkey to implement
/// `KeyDetails + Serialize` - both `PublicSubkey` and `SecretSubkey` do.
fn any_verified_subkey_revocation<V, K>(
    primary: &V,
    signatures: &[Signature],
    subkey_key: &K,
) -> bool
where
    V: VerifyingKey + Serialize,
    K: KeyDetails + Serialize,
{
    signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
        .any(|sig| sig.verify_subkey_binding(primary, subkey_key).is_ok())
}

/// Check if a public subkey carries a cryptographically valid
/// self-revocation from the primary key.
pub(crate) fn is_subkey_revoked(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedPublicSubKey,
) -> bool {
    any_verified_subkey_revocation(primary, &subkey.signatures, &subkey.key)
}

/// Check if a secret subkey carries a cryptographically valid
/// self-revocation from the primary key.
///
/// The signature hash must be recomputed over the *public* subkey
/// packet (tag 14), never the secret subkey packet (tag 7). rpgp's
/// `Serialize` impls for `PublicSubkey` and `SecretSubkey` produce
/// different byte streams, so passing `&subkey.key` directly would
/// always fail verification against a signature computed by any
/// conforming implementation - including rpgp's own signing paths.
pub(crate) fn is_secret_subkey_revoked(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedSecretSubKey,
) -> bool {
    any_verified_subkey_revocation(primary, &subkey.signatures, subkey.key.public_key())
}

/// RFC 9980 section 7.2 also applies to a classical primary certifying
/// a composite encryption subkey. Inspect the bound key, not the issuer.
pub(crate) fn binding_hash_allowed(sig: &Signature, subkey: &impl KeyDetails) -> bool {
    use pgp::crypto::hash::HashAlgorithm::{Md5, Ripemd160, Sha1};
    !subkey.algorithm().is_pqc() || !matches!(sig.hash_alg(), None | Some(Md5 | Sha1 | Ripemd160))
}

/// Iterate over every `EmbeddedSignature` subpacket carried in either the
/// hashed or unhashed subpacket areas of `binding`.
///
/// Inspecting all `EmbeddedSignature` subpackets rather than stopping at the
/// first match prevents an unhashed or earlier hashed forged
/// `EmbeddedSignature` from shadowing a legitimate primary-key binding
/// back-signature (type 0x19).
pub(crate) fn subkey_binding_embedded_signatures(
    binding: &Signature,
) -> impl Iterator<Item = &Signature> {
    binding.config().into_iter().flat_map(|config| {
        config
            .hashed_subpackets()
            .chain(config.unhashed_subpackets())
            .filter_map(|sp| match &sp.data {
                pgp::packet::SubpacketData::EmbeddedSignature(backsig) => Some(backsig.as_ref()),
                _ => None,
            })
    })
}

/// Maximum embedded back-signature cryptographic verification attempts allowed
/// across a single subkey expiry renewal call (software or smartcard).
///
/// Bounds worst-case CPU work against caller-supplied certificates whose
/// unhashed `EmbeddedSignature` subpackets carry repeated or distinct bogus
/// back-signatures, while allowing valid back-signatures across multiple
/// renewed subkeys (including those preceded by a small number of invalid
/// hashed or unhashed entries).
pub(crate) const MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS: usize = 32;

#[cfg(test)]
std::thread_local! {
    static RENEWAL_BACKSIG_VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_renewal_backsig_verify_calls() {
    RENEWAL_BACKSIG_VERIFY_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn renewal_backsig_verify_calls() -> usize {
    RENEWAL_BACKSIG_VERIFY_CALLS.with(|c| c.get())
}

enum RenewalBacksigError {
    Invalid(pgp::errors::Error),
    CachedInvalid,
    BudgetExhausted,
}

type RenewalBacksigCache =
    std::collections::HashMap<(pgp::types::Fingerprint, [u8; 32]), Vec<(Signature, bool)>>;

/// Shared per-renewal verification budget and duplicate cache for embedded
/// primary-key binding back-signatures (type 0x19), shared across both
/// software (`update_subkeys_expiry`) and smartcard
/// (`update_subkeys_expiry_on_card`) renewal paths.
pub(crate) struct RenewalBacksigBudget {
    remaining_attempts: usize,
    /// Cache by signed content; unauthenticated inner unhashed metadata must
    /// not turn one bogus back-signature into many verification attempts.
    cache: RenewalBacksigCache,
    /// Subkey fingerprints that already have at least one cached-valid
    /// back-signature in `cache`. Allows O(1) short-circuiting after budget
    /// exhaustion when no cached-valid entry exists for a subkey, avoiding
    /// serializing/hashing thousands of remaining bogus unhashed entries.
    cached_valid_subkeys: std::collections::HashSet<pgp::types::Fingerprint>,
}

impl RenewalBacksigBudget {
    pub(crate) fn new(max_attempts: usize) -> Self {
        Self {
            remaining_attempts: max_attempts,
            cache: std::collections::HashMap::new(),
            cached_valid_subkeys: std::collections::HashSet::new(),
        }
    }

    fn has_cached_valid(&self, subkey_fp: &pgp::types::Fingerprint) -> bool {
        self.cached_valid_subkeys.contains(subkey_fp)
    }

    fn verify(
        &mut self,
        primary: &pgp::packet::PublicKey,
        subkey: &pgp::packet::PublicSubkey,
        backsig: &Signature,
    ) -> std::result::Result<(), RenewalBacksigError> {
        let subkey_fp = subkey.fingerprint();
        if self.remaining_attempts == 0 && !self.has_cached_valid(&subkey_fp) {
            return Err(RenewalBacksigError::BudgetExhausted);
        }
        let cache_key = (
            subkey_fp.clone(),
            crate::keyring::signed_content_digest(backsig),
        );
        if let Some(entries) = self.cache.get(&cache_key) {
            if let Some((_, cached_ok)) = entries
                .iter()
                .find(|(cached, _)| crate::keyring::same_signed_content(cached, backsig))
            {
                return if *cached_ok {
                    Ok(())
                } else {
                    Err(RenewalBacksigError::CachedInvalid)
                };
            }
        }
        if self.remaining_attempts == 0 {
            return Err(RenewalBacksigError::BudgetExhausted);
        }
        self.remaining_attempts -= 1;
        #[cfg(test)]
        RENEWAL_BACKSIG_VERIFY_CALLS.with(|c| c.set(c.get() + 1));
        // rPGP consults issuer hints during verification. Strip unauthenticated
        // hints so variants with identical signed content have one outcome.
        let normalized = crate::keyring::strip_all_unhashed_checked(backsig)
            .ok_or(RenewalBacksigError::CachedInvalid)?;
        let ok = normalized.verify_primary_key_binding(subkey, primary);
        self.cache
            .entry(cache_key)
            .or_default()
            .push((normalized, ok.is_ok()));
        match ok {
            Ok(()) => {
                self.cached_valid_subkeys.insert(subkey_fp);
                Ok(())
            }
            Err(err) => Err(RenewalBacksigError::Invalid(err)),
        }
    }
}

/// Select a cryptographically verified embedded primary-key binding
/// back-signature (type 0x19) from `binding` (scanning both hashed and
/// unhashed subpacket areas) under the shared finite `budget`.
///
/// - Returns `Ok(Some(backsig))` if a valid back-signature verifies within
///   budget (or hits a cached-valid entry).
/// - Returns `Ok(None)` if `binding` carries no `EmbeddedSignature` subpackets
///   at all (normal for encryption/authentication subkeys).
/// - Fails closed (`Err`) if `binding` carries one or more `EmbeddedSignature`
///   subpackets and none verify within the remaining budget.
pub(crate) fn select_verified_renewal_backsig<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &pgp::packet::PublicSubkey,
    binding: &'a Signature,
    budget: &mut RenewalBacksigBudget,
) -> Result<Option<&'a Signature>> {
    let subkey_fp = subkey.fingerprint();
    let mut first_err = None;
    let mut saw_invalid = false;
    let mut budget_exhausted = false;

    for backsig in subkey_binding_embedded_signatures(binding) {
        match budget.verify(primary, subkey, backsig) {
            Ok(()) => return Ok(Some(backsig)),
            Err(RenewalBacksigError::Invalid(err)) => {
                saw_invalid = true;
                first_err.get_or_insert(err);
            }
            Err(RenewalBacksigError::CachedInvalid) => {
                saw_invalid = true;
            }
            Err(RenewalBacksigError::BudgetExhausted) => {
                budget_exhausted = true;
                if !budget.has_cached_valid(&subkey_fp) {
                    break;
                }
            }
        }
    }

    if let Some(err) = first_err {
        Err(err.into())
    } else if budget_exhausted {
        Err(Error::Crypto(
            "Subkey embedded back-signature verification budget exhausted".into(),
        ))
    } else if saw_invalid {
        Err(Error::Crypto(
            "Subkey embedded back-signature verification failed".into(),
        ))
    } else {
        Ok(None)
    }
}

/// Maximum embedded back-signature cryptographic verification attempts allowed
/// across a single operation (including every candidate subkey and every
/// message signature in verification, or every subkey in key selection,
/// parsing, and keystore indexing).
///
/// Bounds worst-case CPU work against untrusted certificates that stuff many
/// invalid `EmbeddedSignature` subpackets into a signing-subkey binding while
/// allowing valid back-signatures that follow a small number of earlier
/// invalid hashed or unhashed entries.
pub(crate) const MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS: usize = 32;

#[cfg(all(test, feature = "card"))]
std::thread_local! {
    static POLICY_BACKSIG_VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, feature = "card"))]
pub(crate) fn reset_policy_backsig_verify_calls() {
    POLICY_BACKSIG_VERIFY_CALLS.with(|calls| calls.set(0));
}

#[cfg(all(test, feature = "card"))]
pub(crate) fn policy_backsig_verify_calls() -> usize {
    POLICY_BACKSIG_VERIFY_CALLS.with(|calls| calls.get())
}

/// Return the first embedded primary-key binding back-signature (type 0x19)
/// on `binding` (scanning both hashed and unhashed subpacket areas) that
/// cryptographically verifies from `subkey_key` over `primary`, decrementing
/// `remaining_attempts` before each cryptographic verification and failing
/// closed (`None`) once the budget reaches zero.
///
/// Unlike `rpgp`'s `Signature::embedded_signature()`, which returns only the
/// first `EmbeddedSignature` subpacket regardless of validity, this helper
/// inspects entries across both areas so an invalid earlier `EmbeddedSignature`
/// (including one inside the hashed subpacket area that unhashed sanitization
/// cannot remove) cannot shadow a valid back-signature, while bounding
/// worst-case CPU work against untrusted certificates that prepend many
/// invalid unhashed back-signatures.
pub(crate) fn verified_subkey_backsig_budgeted<'a, K>(
    primary: &pgp::packet::PublicKey,
    subkey_key: &K,
    binding: &'a Signature,
    remaining_attempts: &mut usize,
) -> Option<&'a Signature>
where
    K: VerifyingKey + Serialize,
{
    for backsig in subkey_binding_embedded_signatures(binding) {
        if *remaining_attempts == 0 {
            return None;
        }
        *remaining_attempts -= 1;
        #[cfg(all(test, feature = "card"))]
        POLICY_BACKSIG_VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
        if binding_hash_allowed(backsig, subkey_key)
            && crate::keyring::strip_all_unhashed_checked(backsig).is_some_and(|normalized| {
                normalized
                    .verify_primary_key_binding(subkey_key, primary)
                    .is_ok()
            })
        {
            return Some(backsig);
        }
    }
    None
}

/// Check whether a verified `SubkeyBinding` satisfies RFC 4880 §5.2.3.26 /
/// RFC 9580 §5.2.3.34: whenever `KeyFlags::sign` is set, the binding MUST
/// carry a cryptographically verified embedded primary-key binding
/// back-signature (type 0x19) from `subkey_key` over `primary`.
///
/// Non-signing bindings (encryption-only, authentication-only, etc.) do not
/// require a back-signature and return `true`.
pub(crate) fn subkey_binding_satisfies_backsig_budgeted<K>(
    primary: &pgp::packet::PublicKey,
    subkey_key: &K,
    binding: &Signature,
    remaining_attempts: &mut usize,
) -> bool
where
    K: VerifyingKey + Serialize,
{
    !subkey_binding_can_sign(binding)
        || verified_subkey_backsig_budgeted(primary, subkey_key, binding, remaining_attempts)
            .is_some()
}

/// Share binding policy between key selection, metadata and renewal.
pub(crate) fn most_recent_verified_subkey_binding<'a, K>(
    primary: &pgp::packet::PublicKey,
    signatures: &'a [Signature],
    subkey_key: &K,
) -> Option<&'a Signature>
where
    K: pgp::types::KeyDetails + pgp::ser::Serialize,
{
    signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
        .filter(|sig| binding_hash_allowed(sig, subkey_key))
        .filter(|sig| sig.verify_subkey_binding(primary, subkey_key).is_ok())
        .max_by_key(|sig| sig.created().map(|t| t.as_secs()).unwrap_or(0))
}

/// Find the most recent cryptographically verified binding signature for a
/// public subkey.
pub(crate) fn most_recent_verified_binding_sig<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
) -> Option<&'a pgp::packet::Signature> {
    most_recent_verified_subkey_binding(primary, &subkey.signatures, &subkey.key)
}

/// Find the most recent cryptographically verified binding signature for a
/// public subkey, additionally requiring a verified primary-key binding
/// back-signature (type 0x19) when the latest binding grants signing use.
///
/// Evaluates the back-signature requirement against the *latest* verified
/// binding only so an older binding cannot supply a missing back-signature.
pub(crate) fn most_recent_verified_binding_sig_with_backsig_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    remaining_attempts: &mut usize,
) -> Option<&'a pgp::packet::Signature> {
    let binding = most_recent_verified_binding_sig(primary, subkey)?;
    if !subkey_binding_satisfies_backsig_budgeted(primary, &subkey.key, binding, remaining_attempts)
    {
        return None;
    }
    Some(binding)
}

/// Find the most recent cryptographically verified binding signature for a
/// secret subkey.
pub(crate) fn most_recent_verified_secret_binding_sig<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedSecretSubKey,
) -> Option<&'a pgp::packet::Signature> {
    most_recent_verified_subkey_binding(primary, &subkey.signatures, subkey.key.public_key())
}

/// Check whether a verified subkey binding signature grants signing use.
pub(crate) fn subkey_binding_can_sign(binding: &Signature) -> bool {
    binding.key_flags().sign()
}

/// Check whether a verified subkey binding signature grants encryption use.
pub(crate) fn subkey_binding_can_encrypt(binding: &Signature) -> bool {
    let flags = binding.key_flags();
    flags.encrypt_comms() || flags.encrypt_storage()
}

/// Check whether a verified subkey binding signature grants authentication use.
pub(crate) fn subkey_binding_can_authenticate(binding: &Signature) -> bool {
    binding.key_flags().authentication()
}

/// Compute the expiration time described by a verified subkey binding.
pub(crate) fn subkey_binding_expiration_time(
    binding: &Signature,
    subkey: &SignedPublicSubKey,
) -> Option<SystemTime> {
    let creation_time: SystemTime = subkey.key.created_at().into();
    subkey_binding_expiration_from_creation(binding, creation_time)
}

fn subkey_binding_expiration_from_creation(
    binding: &Signature,
    creation_time: SystemTime,
) -> Option<SystemTime> {
    binding
        .key_expiration_time()
        .and_then(|v| v.as_secs())
        .map(|s| creation_time + std::time::Duration::from_secs(s.into()))
}

fn subkey_binding_is_expired_from_creation(binding: &Signature, creation_time: SystemTime) -> bool {
    subkey_binding_expiration_from_creation(binding, creation_time)
        .is_some_and(|expiry| expiry < SystemTime::now())
}

/// Return the most recent verified binding only if the subkey is usable
/// under the current revocation, expiration, and signing back-signature
/// policy, using a caller-supplied back-signature attempt budget.
pub(crate) fn verified_usable_subkey_binding_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    allow_expired: bool,
    remaining_attempts: &mut usize,
) -> Option<&'a Signature> {
    verified_usable_subkey_binding_matching_budgeted(
        primary,
        subkey,
        allow_expired,
        remaining_attempts,
        |_| true,
    )
}

/// Filter the latest cryptographically verified binding before spending the
/// embedded back-signature budget. In particular, a signing-only RSA subkey
/// must not exhaust the budget ahead of an encryption-capable subkey.
pub(crate) fn verified_usable_subkey_binding_matching_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    allow_expired: bool,
    remaining_attempts: &mut usize,
    matches_usage: impl FnOnce(&Signature) -> bool,
) -> Option<&'a Signature> {
    let binding = most_recent_verified_binding_sig(primary, subkey)?;

    if !matches_usage(binding) {
        return None;
    }

    if is_subkey_revoked(primary, subkey) {
        return None;
    }

    let creation_time: SystemTime = subkey.key.created_at().into();
    if !allow_expired && subkey_binding_is_expired_from_creation(binding, creation_time) {
        return None;
    }

    if !subkey_binding_satisfies_backsig_budgeted(primary, &subkey.key, binding, remaining_attempts)
    {
        return None;
    }

    Some(binding)
}

/// Return the most recent verified binding only if the secret subkey is usable
/// under the current revocation, expiration, and signing back-signature
/// policy, using a caller-supplied back-signature attempt budget.
pub(crate) fn verified_usable_secret_subkey_binding_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedSecretSubKey,
    allow_expired: bool,
    remaining_attempts: &mut usize,
) -> Option<&'a Signature> {
    verified_usable_secret_subkey_binding_matching_budgeted(
        primary,
        subkey,
        allow_expired,
        remaining_attempts,
        |_| true,
    )
}

/// Secret-key counterpart of the filtered public binding check.
pub(crate) fn verified_usable_secret_subkey_binding_matching_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedSecretSubKey,
    allow_expired: bool,
    remaining_attempts: &mut usize,
    matches_usage: impl FnOnce(&Signature) -> bool,
) -> Option<&'a Signature> {
    let binding = most_recent_verified_secret_binding_sig(primary, subkey)?;

    if !matches_usage(binding) {
        return None;
    }

    if is_secret_subkey_revoked(primary, subkey) {
        return None;
    }

    let creation_time: SystemTime = subkey.key.created_at().into();
    if !allow_expired && subkey_binding_is_expired_from_creation(binding, creation_time) {
        return None;
    }

    if !subkey_binding_satisfies_backsig_budgeted(
        primary,
        subkey.key.public_key(),
        binding,
        remaining_attempts,
    ) {
        return None;
    }

    Some(binding)
}

/// Check if a subkey has the signing capability flag in its most recent
/// verified binding signature AND carries a cryptographically verified
/// primary-key binding back-signature (type 0x19) from the subkey over the
/// primary key, using a caller-supplied back-signature attempt budget.
///
/// Per RFC 4880 §5.2.3.3 & §5.2.3.26 (RFC 9580 §5.2.3.34), the most recent
/// binding signature is authoritative for subkey key flags, and any
/// signing-capable subkey binding must be countersigned by the subkey itself
/// to prevent cross-key subkey spoofing.
pub(crate) fn can_subkey_sign_budgeted(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedPublicSubKey,
    remaining_attempts: &mut usize,
) -> bool {
    let Some(binding) = most_recent_verified_binding_sig(primary, subkey) else {
        return false;
    };
    subkey_binding_can_sign(binding)
        && verified_subkey_backsig_budgeted(primary, &subkey.key, binding, remaining_attempts)
            .is_some()
}

fn is_certification_signature(sig: &pgp::packet::Signature) -> bool {
    matches!(
        sig.typ(),
        Some(SignatureType::CertGeneric)
            | Some(SignatureType::CertPersona)
            | Some(SignatureType::CertCasual)
            | Some(SignatureType::CertPositive)
    )
}

/// Signature lifetimes start at signature creation, independently of key expiry.
fn signature_window(sig: &Signature) -> Option<std::ops::Range<i64>> {
    let start = i64::from(sig.created()?.as_secs());
    let end = sig
        .signature_expiration_time()
        .and_then(|duration| duration.as_secs())
        .map_or(i64::MAX, |seconds| start + i64::from(seconds));
    Some(start..end)
}

fn is_signature_live_at(sig: &Signature, at: Timestamp) -> bool {
    signature_window(sig).is_some_and(|window| window.contains(&i64::from(at.as_secs())))
}

/// Verify a direct-key signature (0x1F) or key revocation (0x20) against
/// `primary`, ignoring tampered *unhashed* issuer hints while keeping
/// authenticated hashed issuer subpackets and cryptographic verification intact.
pub(crate) fn verify_key_self_sig(sig: &Signature, primary: &pgp::packet::PublicKey) -> bool {
    if !crate::keyring::has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_key(primary).is_ok();
    }
    crate::keyring::strip_all_unhashed_checked(sig)
        .is_some_and(|normalized| normalized.verify_key(primary).is_ok())
}

/// Verify a UID or User Attribute self-certification or self-revocation
/// against `primary`, ignoring tampered *unhashed* issuer hints while keeping
/// authenticated hashed issuer subpackets and cryptographic verification intact.
pub(crate) fn verify_self_certification<C>(
    sig: &Signature,
    primary: &pgp::packet::PublicKey,
    tag: Tag,
    component: &C,
) -> bool
where
    C: Serialize,
{
    if !crate::keyring::has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_certification(primary, tag, component).is_ok();
    }
    crate::keyring::strip_all_unhashed_checked(sig).is_some_and(|normalized| {
        normalized
            .verify_certification(primary, tag, component)
            .is_ok()
    })
}

/// A live self-certification must cover this exact User ID and primary key.
pub(crate) fn is_live_uid_certification(
    primary: &pgp::packet::PublicKey,
    user: &SignedUser,
    sig: &Signature,
    at: Timestamp,
) -> bool {
    is_certification_signature(sig)
        && is_signature_live_at(sig, at)
        && verify_self_certification(sig, primary, Tag::UserId, &user.id)
}

/// For each distinct raw UID, return the most recent cryptographically verified
/// self-certification live at `at`.
fn live_verified_v4_uid_certs_at<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Vec<&'a Signature> {
    let mut latest_by_uid: std::collections::HashMap<&[u8], (Timestamp, &'a Signature)> =
        std::collections::HashMap::new();
    for user in &details.users {
        for sig in &user.signatures {
            if !is_live_uid_certification(primary, user, sig, at) {
                continue;
            }
            let Some(created) = sig.created() else {
                continue;
            };
            latest_by_uid
                .entry(user.id.id())
                .and_modify(|(prev_created, prev_sig)| {
                    if created >= *prev_created {
                        *prev_created = created;
                        *prev_sig = sig;
                    }
                })
                .or_insert((created, sig));
        }
    }
    latest_by_uid.into_values().map(|(_, sig)| sig).collect()
}

/// Old V6 certificates can carry both the provisional, non-expiring
/// signature and a finite expiry issued in the same second. Resolve ties
/// conservatively, independently of packet order and unhashed metadata.
pub(crate) fn direct_signature_order(sig: &Signature) -> impl Ord {
    let expiry = sig.key_expiration_time().and_then(|d| d.as_secs());
    let flags = sig.key_flags();
    (
        sig.created(),
        expiry.map(std::cmp::Reverse),
        !flags.sign(),
        !flags.certify(),
    )
}

/// Select the newest verified direct-key self-signature live at the reference time.
/// Signature expiration is relative to the signature's own creation time
/// (RFC 9580 section 5.2.3.18), independently of key expiration.
fn verified_direct_signature<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<&'a Signature> {
    details
        .direct_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key))
        .filter(|sig| is_signature_live_at(sig, at))
        .filter(|sig| verify_key_self_sig(sig, primary))
        .max_by_key(|sig| direct_signature_order(sig))
}

/// Select the newest verified direct-key self-signature to renew:
/// prefer a signature live at `at`; if all have expired, fall back
/// to the newest verified direct-key self-signature overall so
/// owner-authorized renewal can re-sign an expired certificate.
pub(crate) fn authoritative_direct_signature<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<&'a Signature> {
    verified_direct_signature(primary, details, at).or_else(|| {
        details
            .direct_signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::Key))
            .filter(|sig| verify_key_self_sig(sig, primary))
            .max_by_key(|sig| direct_signature_order(sig))
    })
}

/// Decryption of previously received ciphertexts must keep working after a
/// V6 direct-key self-signature expires, while still rejecting V6 certificates
/// that have no cryptographically verified direct-key self-signature at all.
pub(crate) fn validate_direct_signature_for_decryption(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
) -> Result<()> {
    if primary.version() == KeyVersion::V6
        && authoritative_direct_signature(primary, details, Timestamp::now()).is_none()
    {
        return Err(Error::InvalidInput(
            "V6 certificate lacks a valid direct-key self-signature".into(),
        ));
    }
    Ok(())
}

/// Require a live primary certificate before exposing keys for new SSH,
/// encryption, network discovery, or card upload operations. A missing live
/// self-signature is not the same as a live signature with no key expiration.
/// Historical decryption uses the separate policy.
pub(crate) fn validate_live_public_primary(key: &SignedPublicKey) -> Result<()> {
    if is_primary_key_revoked(key) {
        return Err(Error::KeyRevoked);
    }
    validate_data_signing_at(&key.primary_key, &key.details, SystemTime::now())
}

pub(crate) fn validate_live_secret_primary(key: &SignedSecretKey) -> Result<()> {
    if is_primary_secret_key_revoked(key) {
        return Err(Error::KeyRevoked);
    }
    validate_data_signing_at(
        key.primary_key.public_key(),
        &key.details,
        SystemTime::now(),
    )
}

fn can_details_sign_at(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> bool {
    if primary.version() == KeyVersion::V6 {
        return verified_direct_signature(primary, details, at)
            .is_some_and(|sig| sig.key_flags().sign());
    }
    live_verified_v4_uid_certs_at(primary, details, at)
        .into_iter()
        .any(|sig| sig.key_flags().sign())
}

/// Read signing permission from the verified V6 direct-key signature
/// or the most recent live verified V4 self-certification on each user ID.
pub(crate) fn can_details_sign(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
) -> bool {
    can_details_sign_at(primary, details, Timestamp::now())
}

/// Check if primary key can sign (has signing flag).
///
/// Convenience wrapper over [`can_details_sign`] for `SignedPublicKey`.
pub(crate) fn can_primary_sign(key: &SignedPublicKey) -> bool {
    can_details_sign(&key.primary_key, &key.details)
}

/// Check if a secret primary key can sign (has signing flag).
pub(crate) fn can_secret_primary_sign(key: &SignedSecretKey) -> bool {
    can_details_sign(key.primary_key.public_key(), &key.details)
}

/// Check if primary key has the certify flag on the most recent
/// live self-signature.
///
/// Per RFC 4880 §5.2.3.3, only the most recent valid self-signature is
/// authoritative for key flags.
///
/// Used by card operations: a Certify-capable primary key can produce
/// signatures when explicitly uploaded to the card's signing slot.
#[cfg(feature = "card")]
pub(crate) fn can_primary_certify(key: &SignedPublicKey) -> bool {
    let at = Timestamp::now();
    if key.primary_key.version() == KeyVersion::V6 {
        return verified_direct_signature(&key.primary_key, &key.details, at)
            .is_some_and(|sig| sig.key_flags().certify());
    }
    live_verified_v4_uid_certs_at(&key.primary_key, &key.details, at)
        .into_iter()
        .any(|sig| sig.key_flags().certify())
}

/// Check if the primary key is revoked by a cryptographically valid
/// self-signature.
pub(crate) fn is_primary_key_revoked(key: &SignedPublicKey) -> bool {
    verified_primary_revocation(key).is_some()
}

/// Check if the primary key of a secret key is revoked by a
/// cryptographically valid self-signature.
pub(crate) fn is_primary_secret_key_revoked(key: &SignedSecretKey) -> bool {
    let primary_pub = key.primary_key.public_key();
    key.details
        .revocation_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::KeyRevocation))
        .any(|sig| verify_key_self_sig(sig, primary_pub))
}

/// Signing permissions on a non-revoked certificate. Individual subkeys
/// must still pass their own binding and revocation checks.
#[derive(PartialEq, Eq)]
pub(crate) enum VerificationScope {
    PrimaryAndSubkeys,
    SubkeysOnly,
}

/// Evaluate V6 metadata at the data signature's hashed creation time.
/// Later changes to the direct signature must not alter historical flags.
pub(crate) fn verification_scope(
    key: &SignedPublicKey,
    sig: &Signature,
) -> Option<VerificationScope> {
    if is_primary_key_revoked(key) {
        return None;
    }
    let primary_can_sign = if key.primary_key.version() == KeyVersion::V6 {
        verified_direct_signature(&key.primary_key, &key.details, sig.created()?)?
            .key_flags()
            .sign()
    } else {
        can_primary_sign(key)
            || sig
                .created()
                .is_some_and(|at| can_details_sign_at(&key.primary_key, &key.details, at))
    };
    Some(if primary_can_sign {
        VerificationScope::PrimaryAndSubkeys
    } else {
        VerificationScope::SubkeysOnly
    })
}

/// Key validity is relative to primary creation, independently of the
/// lifetime of the self-signature containing it.
pub(crate) fn primary_expiration_from_signature(
    primary: &pgp::packet::PublicKey,
    sig: &Signature,
) -> Option<SystemTime> {
    let duration = sig.key_expiration_time()?.as_secs()?;
    Some(SystemTime::from(primary.created_at()) + std::time::Duration::from_secs(duration.into()))
}

/// Verified V4 expiry candidates in descending priority, with half-open
/// validity windows in Unix seconds. Parsing and keystore summaries must
/// agree even when a certification starts or expires after import.
///
/// A UID that has never specified a key lifetime contributes no window.
/// Its self-certification can still be live when all expiry windows have ended.
pub(crate) fn v4_expiry_windows<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
) -> Vec<(&'a Signature, std::ops::Range<i64>)> {
    let mut certifications = Vec::new();
    for user in &details.users {
        for sig in &user.signatures {
            let Some(window) = signature_window(sig) else {
                continue;
            };
            if is_certification_signature(sig)
                && verify_self_certification(sig, primary, Tag::UserId, &user.id)
            {
                certifications.push((window, user.id.id(), sig));
            }
        }
    }

    // Process oldest first. On ties, a finite lifetime wins over removal,
    // with shorter lifetimes preferred as for V6 direct signatures.
    certifications.sort_by_key(|(window, _, sig)| {
        let expiry = sig.key_expiration_time().and_then(|d| d.as_secs());
        (window.start, expiry.map(std::cmp::Reverse))
    });

    // Identical UID packets share history, even when merge left them split.
    // An omission can clear an expiry only while an earlier explicit setting
    // on that UID is still live. A new UID alone cannot clear another's expiry.
    let mut explicit_until = std::collections::HashMap::new();
    let mut windows = Vec::new();
    for (mut window, uid, sig) in certifications {
        if sig.key_expiration_time().is_some() {
            let latest_end = explicit_until.entry(uid).or_insert(window.end);
            *latest_end = (*latest_end).max(window.end);
        } else {
            let Some(&until) = explicit_until.get(uid) else {
                continue;
            };
            window.end = window.end.min(until);
        }
        if !window.is_empty() {
            windows.push((sig, window));
        }
    }
    windows.reverse();

    // A UID with no expiry history must not mask a direct-key or User
    // Attribute self-signature. Keep an actual UID removal ahead of both.
    let direct = details
        .direct_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key) && verify_key_self_sig(sig, primary));
    let attributes = details.user_attributes.iter().flat_map(|attr| {
        attr.signatures.iter().filter(move |sig| {
            is_certification_signature(sig)
                && verify_self_certification(sig, primary, Tag::UserAttribute, &attr.attr)
        })
    });
    let fallback_start = windows.len();
    windows.extend(
        direct
            .chain(attributes)
            .filter_map(|sig| Some((sig, signature_window(sig)?))),
    );
    windows[fallback_start..].sort_by_key(|(sig, _)| {
        std::cmp::Reverse((
            sig.typ() == Some(SignatureType::Key),
            direct_signature_order(sig),
        ))
    });
    windows
}

/// Select the highest-priority verified V4 expiry source live at `at`.
fn v4_expiry_certification_at<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<&'a Signature> {
    let at = i64::from(at.as_secs());
    v4_expiry_windows(primary, details)
        .into_iter()
        .find_map(|(sig, window)| window.contains(&at).then_some(sig))
}

/// Select the V4 self-signature that supplies the key lifetime for a new UID.
///
/// A live expiry window takes priority. If no window covers `at` but a verified
/// UID self-certification is live, return `None` so the new UID carries no expiry.
/// Only when no verified self-signature is live may the new UID inherit the
/// last effective lifetime. Historical signatures cannot authorize signing.
pub(crate) fn v4_expiry_for_maintenance<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<&'a Signature> {
    let at_secs = i64::from(at.as_secs());
    let windows = v4_expiry_windows(primary, details);
    if let Some((sig, _)) = windows.iter().find(|(_, window)| window.contains(&at_secs)) {
        return Some(sig);
    }

    // The highest-priority window ending last was effective just before
    // expiry. Keep the first on ties, including an intentional removal.
    let (historical, _) = windows
        .into_iter()
        .filter(|(_, window)| window.end <= at_secs)
        .min_by_key(|(_, window)| std::cmp::Reverse(window.end))?;

    live_verified_v4_uid_certs_at(primary, details, at)
        .is_empty()
        .then_some(historical)
}

fn primary_expiration_from_details_at(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<SystemTime> {
    let sig = if primary.version() == KeyVersion::V6 {
        verified_direct_signature(primary, details, at)?
    } else {
        v4_expiry_certification_at(primary, details, at)?
    };
    primary_expiration_from_signature(primary, sig)
}

/// Compute primary-key expiration from key details and creation time.
///
/// This is the single source of truth for primary-key expiry metadata.
/// Callers authorizing new operations must also require a live self-signature
/// through [`validate_live_public_primary`] or [`validate_live_secret_primary`].
/// Both `SignedPublicKey` and `SignedSecretKey` share `details: SignedKeyDetails`,
/// so callers can pass `&key.details` regardless of key type.
///
/// V6 uses the latest verified direct-key signature. V4 prefers UID expiry
/// history, then direct-key signatures, then User Attribute certifications.
pub(crate) fn primary_expiration_from_details(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
) -> Option<SystemTime> {
    primary_expiration_from_details_at(primary, details, Timestamp::now())
}

enum PrimarySigningAuthority {
    /// A live verified self-signature exists, with an optional key expiry.
    Live(Option<SystemTime>),
    /// No live verified self-signature exists at the reference time.
    Missing,
}

fn primary_signing_authority_at(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> PrimarySigningAuthority {
    let sig = match primary.version() {
        KeyVersion::V6 => verified_direct_signature(primary, details, at),
        KeyVersion::V4 => {
            let expiry = v4_expiry_certification_at(primary, details, at);
            // A plain UID can establish authority without setting a lifetime.
            if expiry.is_none() && !live_verified_v4_uid_certs_at(primary, details, at).is_empty() {
                return PrimarySigningAuthority::Live(None);
            }
            expiry
        }
        _ => None,
    };
    let Some(sig) = sig else {
        return PrimarySigningAuthority::Missing;
    };
    PrimarySigningAuthority::Live(primary_expiration_from_signature(primary, sig))
}

fn validate_data_signing_at(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    now: SystemTime,
) -> Result<()> {
    let at = Timestamp::try_from(now).unwrap_or_else(|_| Timestamp::now());
    match primary_signing_authority_at(primary, details, at) {
        PrimarySigningAuthority::Missing => {
            let msg = if primary.version() == KeyVersion::V6 {
                "V6 certificate lacks a valid direct-key self-signature"
            } else {
                "V4 certificate lacks a valid self-signature"
            };
            Err(Error::InvalidInput(msg.into()))
        }
        PrimarySigningAuthority::Live(Some(exp)) if exp < now => Err(Error::KeyExpired),
        PrimarySigningAuthority::Live(_) => Ok(()),
    }
}

/// Validate whether the primary of a public key may be used for a
/// specific signing purpose.
#[cfg(feature = "card")]
pub(crate) fn validate_public_signing_usage(
    key: &SignedPublicKey,
    usage: SigningKeyUsage,
) -> Result<()> {
    if is_primary_key_revoked(key) {
        return Err(Error::KeyRevoked);
    }

    if matches!(usage, SigningKeyUsage::DataSignature) {
        validate_data_signing_at(&key.primary_key, &key.details, SystemTime::now())?;
    }

    Ok(())
}

/// Validate whether the primary of a secret key may be used for a
/// specific signing purpose.
pub(crate) fn validate_secret_signing_usage(
    key: &SignedSecretKey,
    usage: SigningKeyUsage,
) -> Result<()> {
    if is_primary_secret_key_revoked(key) {
        return Err(Error::KeyRevoked);
    }

    if matches!(usage, SigningKeyUsage::DataSignature) {
        validate_data_signing_at(
            key.primary_key.public_key(),
            &key.details,
            SystemTime::now(),
        )?;
    }

    Ok(())
}

/// Validate whether the primary key of a public key may be used for a
/// specific signing purpose.
#[cfg(feature = "card")]
pub(crate) fn validate_primary_key_signing_usage(
    key: &SignedPublicKey,
    usage: SigningKeyUsage,
) -> Result<()> {
    validate_public_signing_usage(key, usage)
}

/// Get the expiration time for a key from the most recent self-signature.
///
/// Convenience wrapper over [`primary_expiration_from_details`] for `SignedPublicKey`.
pub(crate) fn get_key_expiration(key: &SignedPublicKey) -> Option<SystemTime> {
    primary_expiration_from_details(&key.primary_key, &key.details)
}

/// Return the first primary-key revocation signature that cryptographically
/// verifies against the primary key, or `None` if no such signature exists.
///
/// rpgp's parser accepts any packet tagged `KeyRevocation` into
/// `SignedKeyDetails::revocation_signatures` without verifying it (see
/// `composed/signed_key/key_parser.rs`). Callers that need a trustworthy
/// revocation verdict must verify the signature themselves - which is what
/// this helper does: it filters `revocation_signatures` to `KeyRevocation`
/// packets, then calls `Signature::verify_key` against the primary key and
/// returns the first one that passes.
///
/// This only covers self-revocations (primary revoking itself). Designated-
/// revoker signatures are not consulted; supporting them would require
/// resolving the designated-revoker subpacket against an external keyring.
pub(crate) fn verified_primary_revocation(
    key: &SignedPublicKey,
) -> Option<&pgp::packet::Signature> {
    key.details
        .revocation_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::KeyRevocation))
        .find(|sig| verify_key_self_sig(sig, &key.primary_key))
}

/// Return the first `CertRevocation` signature on `user` that
/// cryptographically verifies as a self-revocation of the UID by
/// `primary`.
///
/// Mirrors [`verified_primary_revocation`] for UID certifications. rpgp
/// parses any `CertRevocation` packet into `SignedUser::signatures`
/// without verifying it, so trusting the packet-type tag alone lets an
/// attacker with packet-injection capability forge a UID revocation.
pub(crate) fn verified_user_id_revocation<'a>(
    primary: &pgp::packet::PublicKey,
    user: &'a SignedUser,
) -> Option<&'a pgp::packet::Signature> {
    user.signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::CertRevocation))
        .find(|sig| verify_self_certification(sig, primary, Tag::UserId, &user.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_key, CipherSuite, SubkeyFlags};
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{ExpirationDuration, Password};
    use std::num::NonZeroU32;
    use std::time::Duration;

    #[test]
    fn v4_expiry_respects_half_open_signature_windows_and_uid_isolation() {
        const START: u32 = 1_700_000_000;
        let created_time = jiff::Timestamp::from_second(i64::from(START - 100)).unwrap();
        let generated = create_key(
            "",
            &["Alice <alice@example.org>", "Alice <work@example.org>"],
            CipherSuite::Cv25519,
            Some(created_time),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        let mut key = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let cert = |uid: usize, offset: u32, sig_lifetime: Option<u32>, key_expiry: Option<u32>| {
            let mut cfg = SignatureConfig::from_key(
                &mut rand::rng(),
                &key.primary_key,
                SignatureType::CertPositive,
            )
            .unwrap();
            let duration =
                |seconds| ExpirationDuration::from_secs(NonZeroU32::new(seconds).unwrap());
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    START + offset,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    key.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            if let Some(seconds) = sig_lifetime {
                cfg.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::SignatureExpirationTime(duration(seconds)))
                        .unwrap(),
                );
            }
            if let Some(seconds) = key_expiry {
                cfg.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::KeyExpirationTime(duration(seconds)))
                        .unwrap(),
                );
            }
            cfg.sign_certification(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &key.details.users[uid].id,
            )
            .unwrap()
        };

        // UID 0 has an explicit expiry valid on [10, 60) and a later removal valid on [20, 100).
        // UID 1 has an explicit expiry valid on [15, ∞).
        // Once UID 0's explicit certification expires at 60, UID 0's still-live omission
        // must stop clearing UID 1's active expiry.
        let sigs0 = vec![
            cert(0, 10, Some(50), Some(3_600)),
            cert(0, 20, Some(80), None),
        ];
        let sigs1 = vec![cert(1, 15, None, Some(7_200))];
        key.details.users[0].signatures = sigs0;
        key.details.users[1].signatures = sigs1;

        let primary = key.primary_key.public_key();
        let expected_exp = |secs: u32| {
            Some(SystemTime::from(primary.created_at()) + Duration::from_secs(secs.into()))
        };

        for (offset, expected) in [
            (9, None),
            (10, expected_exp(3_600)),
            (14, expected_exp(3_600)),
            (15, expected_exp(7_200)),
            (19, expected_exp(7_200)),
            (20, None),
            (59, None),
            (60, expected_exp(7_200)),
            (100, expected_exp(7_200)),
        ] {
            assert_eq!(
                primary_expiration_from_details_at(
                    primary,
                    &key.details,
                    Timestamp::from_secs(START + offset)
                ),
                expected,
                "unexpected expiry at offset {offset}"
            );
        }
    }

    #[test]
    fn v4_data_signing_rejects_missing_or_expired_final_self_certification() {
        const START: u32 = 1_700_000_000;
        let created_time = jiff::Timestamp::from_second(i64::from(START - 100)).unwrap();
        let generated = create_key(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519,
            Some(created_time),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        let mut key = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let mut flags = pgp::packet::KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(true);

        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &key.primary_key,
            SignatureType::CertPositive,
        )
        .unwrap();
        let duration = |seconds| ExpirationDuration::from_secs(NonZeroU32::new(seconds).unwrap());
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                START + 10,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                key.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            Subpacket::regular(SubpacketData::KeyExpirationTime(duration(3_600))).unwrap(),
            Subpacket::regular(SubpacketData::SignatureExpirationTime(duration(7_200))).unwrap(),
        ];
        let cert = cfg
            .sign_certification(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &key.details.users[0].id,
            )
            .unwrap();
        key.details.users[0].signatures = vec![cert];

        let primary = key.primary_key.public_key();
        let at_sys = |offset: u32| SystemTime::from(Timestamp::from_secs(START + offset));

        // Before self-certification creation: no live authority.
        assert!(!can_details_sign_at(
            primary,
            &key.details,
            Timestamp::from_secs(START + 9)
        ));
        assert!(matches!(
            validate_data_signing_at(primary, &key.details, at_sys(9)),
            Err(Error::InvalidInput(_))
        ));

        // While self-certification is live and key is unexpired: allowed.
        assert!(can_details_sign_at(
            primary,
            &key.details,
            Timestamp::from_secs(START + 10)
        ));
        assert!(validate_data_signing_at(primary, &key.details, at_sys(10)).is_ok());

        // Key lifetime (START - 100 + 3600 = START + 3500) elapsed while cert is still live.
        assert!(can_details_sign_at(
            primary,
            &key.details,
            Timestamp::from_secs(START + 3_501)
        ));
        assert!(matches!(
            validate_data_signing_at(primary, &key.details, at_sys(3_501)),
            Err(Error::KeyExpired)
        ));

        // Final self-certification expires at START + 7210: must remain rejected
        // rather than falling back to unlimited expiry.
        assert!(!can_details_sign_at(
            primary,
            &key.details,
            Timestamp::from_secs(START + 7_210)
        ));
        assert!(matches!(
            validate_data_signing_at(primary, &key.details, at_sys(7_210)),
            Err(Error::InvalidInput(_))
        ));
    }
}
