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

/// Verify a subkey binding (0x18) or subkey revocation (0x28) against
/// `primary` and `subkey_key`, ignoring tampered *unhashed* issuer hints
/// while keeping authenticated hashed issuer subpackets and cryptographic
/// verification intact.
///
/// rPGP 0.23.0 currently verifies the binding without consulting issuer
/// hints. Normalize conflicting unhashed hints here as defense in depth so
/// this policy stays consistent if the dependency starts checking them.
pub(crate) fn verify_subkey_binding_sig<K>(
    sig: &Signature,
    primary: &pgp::packet::PublicKey,
    subkey_key: &K,
) -> bool
where
    K: KeyDetails + Serialize,
{
    if !crate::internal::has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_subkey_binding(primary, subkey_key).is_ok();
    }
    crate::internal::strip_all_unhashed_checked(sig).is_some_and(|normalized| {
        normalized
            .verify_subkey_binding(primary, subkey_key)
            .is_ok()
    })
}

/// Shared core: does any `SubkeyRevocation` packet on `signatures`
/// cryptographically verify as a binding-revocation signed by `primary`
/// over `subkey_key`?
///
/// Works for both `SignedPublicSubKey` and `SignedSecretSubKey` because
/// `verify_subkey_binding` only needs the subkey to implement
/// `KeyDetails + Serialize` - both `PublicSubkey` and `SecretSubkey` do.
pub(crate) fn any_verified_subkey_revocation<K>(
    primary: &pgp::packet::PublicKey,
    signatures: &[Signature],
    subkey_key: &K,
) -> bool
where
    K: KeyDetails + Serialize,
{
    signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
        .any(|sig| verify_subkey_binding_sig(sig, primary, subkey_key))
}

/// Check if a public subkey carries a cryptographically valid
/// self-revocation from the primary key.
pub(crate) fn is_subkey_revoked(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedPublicSubKey,
) -> bool {
    any_verified_subkey_revocation(primary, &subkey.signatures, &subkey.key)
}

/// Verify a subkey's revocations under the caller's shared work limit.
/// Exhaustion is an error: an unchecked revocation must never be treated as
/// proof that the subkey is unrevoked.
pub(crate) fn is_subkey_revoked_budgeted(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedPublicSubKey,
    budget: &mut PolicyVerifyBudget,
) -> Result<bool> {
    for sig in subkey
        .signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
    {
        if budget.revocation_attempts == 0 {
            return Err(Error::InvalidInput(
                "OpenPGP subkey revocation verification budget exhausted".into(),
            ));
        }
        budget.revocation_attempts -= 1;
        if verify_subkey_binding_sig(sig, primary, &subkey.key) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Bound primary revocation checks in message verification. The caller caches
/// this verdict for the certificate across all co-signatures.
fn is_primary_key_revoked_budgeted(
    key: &SignedPublicKey,
    budget: &mut PolicyVerifyBudget,
) -> Result<bool> {
    for sig in key
        .details
        .revocation_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::KeyRevocation))
    {
        if budget.revocation_attempts == 0 {
            return Err(Error::InvalidInput(
                "OpenPGP primary revocation verification budget exhausted".into(),
            ));
        }
        budget.revocation_attempts -= 1;
        if verify_key_self_sig(sig, &key.primary_key) {
            return Ok(true);
        }
    }
    Ok(false)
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

/// Outcome of checking an embedded primary-key binding back-signature (0x19).
///
/// Separating [`BacksigCheck::BudgetExhausted`] from [`BacksigCheck::Invalid`]
/// keeps incoming admission fail-closed while ensuring cleanup of already-stored
/// unhashed subpackets never removes a valid stored back-signature simply
/// because an update exhausted the merge-wide verification budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BacksigCheck {
    Valid,
    Invalid,
    BudgetExhausted,
}

/// Cache key identifying an embedded back-signature verification context:
/// the signing subkey's fingerprint paired with the back-signature's
/// signed-content SHA-256 digest.
type BacksigCacheKey = (pgp::types::Fingerprint, [u8; 32]);

/// Cached embedded back-signature verification outcomes keyed by
/// [`BacksigCacheKey`], storing unhashed-stripped signatures for exact
/// [`same_signed_content`] confirmation on bucket hits.
type BacksigEntries = std::collections::HashMap<BacksigCacheKey, Vec<(Signature, bool)>>;

/// A cache belongs to one primary key. Always check exact signed content on
/// digest hits, and charge the caller's own budget only for fresh attempts.
#[derive(Default)]
pub(crate) struct BacksigCache {
    entries: BacksigEntries,
    valid: std::collections::HashSet<pgp::types::Fingerprint>,
    checked: std::collections::HashSet<pgp::types::Fingerprint>,
}

fn normalized_backsig(backsig: &Signature, subkey: &impl KeyDetails) -> Option<Signature> {
    if !binding_hash_allowed(backsig, subkey) {
        return None;
    }
    crate::internal::strip_all_unhashed_checked(backsig)
}

impl BacksigCache {
    pub(crate) fn verify(
        &mut self,
        primary: &pgp::packet::PublicKey,
        subkey: &pgp::packet::PublicSubkey,
        backsig: &Signature,
        available: bool,
        charge: impl FnOnce(),
    ) -> pgp::errors::Result<BacksigCheck> {
        let fp = subkey.fingerprint();
        if !available && !self.checked.contains(&fp) {
            return Ok(BacksigCheck::BudgetExhausted);
        }
        let key = (fp.clone(), crate::internal::signed_content_digest(backsig));
        if let Some((_, valid)) = self.entries.get(&key).and_then(|entries| {
            entries
                .iter()
                .find(|(cached, _)| crate::internal::same_signed_content(cached, backsig))
        }) {
            return Ok(if *valid {
                BacksigCheck::Valid
            } else {
                BacksigCheck::Invalid
            });
        }
        if !available {
            return Ok(BacksigCheck::BudgetExhausted);
        }
        let Some(normalized) = normalized_backsig(backsig, subkey) else {
            return Ok(BacksigCheck::Invalid);
        };
        // A policy rejection requires no cryptographic verification.
        charge();
        let result = normalized.verify_primary_key_binding(subkey, primary);
        self.checked.insert(fp.clone());
        self.entries
            .entry(key)
            .or_default()
            .push((normalized, result.is_ok()));
        result?;
        self.valid.insert(fp);
        Ok(BacksigCheck::Valid)
    }
}

/// One budget covers all public and secret subkeys in a renewal.
pub(crate) struct RenewalBacksigBudget {
    remaining_attempts: usize,
    cache: BacksigCache,
}

impl RenewalBacksigBudget {
    pub(crate) fn new(max_attempts: usize) -> Self {
        Self {
            remaining_attempts: max_attempts,
            cache: BacksigCache::default(),
        }
    }

    fn has_cached_valid(&self, fp: &pgp::types::Fingerprint) -> bool {
        self.cache.valid.contains(fp)
    }

    fn verify(
        &mut self,
        primary: &pgp::packet::PublicKey,
        subkey: &pgp::packet::PublicSubkey,
        backsig: &Signature,
    ) -> pgp::errors::Result<BacksigCheck> {
        if self.remaining_attempts == 0 && !self.has_cached_valid(&subkey.fingerprint()) {
            return Ok(BacksigCheck::BudgetExhausted);
        }
        self.cache.verify(
            primary,
            subkey,
            backsig,
            self.remaining_attempts > 0,
            || {
                self.remaining_attempts -= 1;
                #[cfg(test)]
                RENEWAL_BACKSIG_VERIFY_CALLS.with(|c| c.set(c.get() + 1));
            },
        )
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
            Ok(BacksigCheck::Valid) => return Ok(Some(backsig)),
            Err(err) => {
                saw_invalid = true;
                first_err.get_or_insert(err);
            }
            Ok(BacksigCheck::Invalid) => {
                saw_invalid = true;
            }
            Ok(BacksigCheck::BudgetExhausted) => {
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

/// Choose the representation of a verified binding that carries a valid
/// back-signature, sharing renewal's own verification cache and attempt limit.
pub(crate) fn equivalent_binding_for_renewal<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &pgp::packet::PublicSubkey,
    signatures: &'a [Signature],
    binding: &'a Signature,
    budget: &mut RenewalBacksigBudget,
) -> Result<&'a Signature> {
    if !subkey_binding_can_sign(binding) {
        return Ok(binding);
    }
    let mut first_error = None;
    for candidate in signatures
        .iter()
        .filter(|candidate| crate::internal::same_signed_content(binding, candidate))
    {
        match select_verified_renewal_backsig(primary, subkey, candidate, budget) {
            Ok(Some(_)) => return Ok(candidate),
            Ok(None) => {}
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error
        .unwrap_or_else(|| Error::Crypto("No verified back-signature for subkey renewal".into())))
}

/// A retained binding created in this second wins a same-second tie when it
/// has a shorter lifetime. Wait for the next clock second so the new binding
/// signature is strictly newer and already effective when returned. The caller
/// may still choose a past key expiration to retire a subkey. A future binding
/// cannot be superseded by a currently live signature, so fail instead of
/// waiting for it.
pub(crate) fn renewal_binding_timestamp_after(binding: &Signature) -> Result<Timestamp> {
    let created = binding
        .created()
        .ok_or_else(|| Error::Crypto("Binding lacks a creation time".into()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let now = Timestamp::now();
        if now > created {
            return Ok(now);
        }
        if now < created || std::time::Instant::now() >= deadline {
            return Err(Error::InvalidInput(
                "Clock did not advance beyond the existing subkey binding".into(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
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

/// Separate limits for outer binding verification and embedded back-signature
/// verification. Callers share one instance across every candidate subkey and
/// every data signature in an operation. The outer limit accommodates the
/// 256-subkey keyring cap plus several historical bindings per subkey.
pub(crate) const MAX_POLICY_BINDING_VERIFY_ATTEMPTS: usize = 1_024;

/// Shared across every data signature and candidate key in one message.
pub(crate) const MAX_POLICY_DATA_VERIFY_ATTEMPTS: usize = 512;
pub(crate) const MAX_POLICY_REVOCATION_VERIFY_ATTEMPTS: usize = 1_024;
/// Shared across cached primary policy timestamps in one message.
pub(crate) const MAX_POLICY_PRIMARY_VERIFY_ATTEMPTS: usize = 1_024;

pub(crate) struct PolicyVerifyBudget {
    pub(crate) binding_attempts: usize,
    pub(crate) backsig_attempts: usize,
    data_attempts: usize,
    revocation_attempts: usize,
    primary_attempts: usize,
}

impl PolicyVerifyBudget {
    pub(crate) fn take_data_attempt(&mut self) -> bool {
        if self.data_attempts == 0 {
            return false;
        }
        self.data_attempts -= 1;
        true
    }
}

impl Default for PolicyVerifyBudget {
    fn default() -> Self {
        Self {
            binding_attempts: MAX_POLICY_BINDING_VERIFY_ATTEMPTS,
            backsig_attempts: MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS,
            data_attempts: MAX_POLICY_DATA_VERIFY_ATTEMPTS,
            revocation_attempts: MAX_POLICY_REVOCATION_VERIFY_ATTEMPTS,
            primary_attempts: MAX_POLICY_PRIMARY_VERIFY_ATTEMPTS,
        }
    }
}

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
        let Some(normalized) = normalized_backsig(backsig, subkey_key) else {
            continue;
        };
        *remaining_attempts -= 1;
        #[cfg(all(test, feature = "card"))]
        POLICY_BACKSIG_VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
        if normalized
            .verify_primary_key_binding(subkey_key, primary)
            .is_ok()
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
fn subkey_binding_satisfies_backsig_budgeted<K>(
    primary: &pgp::packet::PublicKey,
    subkey_key: &K,
    binding: &Signature,
    budget: &mut PolicyVerifyBudget,
) -> bool
where
    K: VerifyingKey + Serialize,
{
    if !subkey_binding_can_sign(binding) {
        return true;
    }
    verified_subkey_backsig_budgeted(primary, subkey_key, binding, &mut budget.backsig_attempts)
        .is_some()
}

/// Deterministic tie-breaker for subkey binding signatures issued in the same
/// second, independent of packet order and unhashed metadata. Mirrors
/// [`direct_signature_order`]: prefers a finite shorter key lifetime and
/// conservative (fewer) key capability flags on same-second ties.
pub(crate) fn subkey_binding_order(sig: &Signature) -> impl Ord {
    let expiry = sig.key_expiration_time().and_then(|d| d.as_secs());
    let flags = sig.key_flags();
    (
        sig.created(),
        expiry.map(std::cmp::Reverse),
        !flags.sign(),
        !(flags.encrypt_comms() || flags.encrypt_storage()),
        !flags.authentication(),
        crate::internal::signed_content_digest(sig),
    )
}

/// Select the newest cryptographically verified `SubkeyBinding` signature
/// live at `at` (checking `SignatureCreationTime` and `SignatureExpirationTime`,
/// RFC 4880 §5.2.3.10 / RFC 9580 §5.2.3.18), with deterministic tie-breaking
/// and a caller-shared cryptographic verification budget.
pub(crate) fn live_verified_subkey_binding_at<'a, K>(
    primary: &pgp::packet::PublicKey,
    signatures: &'a [Signature],
    subkey_key: &K,
    at: Timestamp,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature>
where
    K: pgp::types::KeyDetails + pgp::ser::Serialize + VerifyingKey,
{
    select_verified_subkey_binding(primary, signatures, subkey_key, at, false, budget)
}

fn select_verified_subkey_binding<'a, K>(
    primary: &pgp::packet::PublicKey,
    signatures: &'a [Signature],
    subkey_key: &K,
    at: Timestamp,
    allow_historical: bool,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature>
where
    K: pgp::types::KeyDetails + pgp::ser::Serialize + VerifyingKey,
{
    if budget.binding_attempts == 0 {
        return None;
    }
    let mut candidates: Vec<_> = signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
        .filter(|sig| binding_hash_allowed(sig, subkey_key))
        .filter(|sig| sig.created().is_some_and(|created| created <= at))
        .filter(|sig| allow_historical || is_signature_live_at(sig, at))
        .map(|sig| {
            (
                (is_signature_live_at(sig, at), subkey_binding_order(sig)),
                sig,
            )
        })
        .collect();
    // Cache the authenticated digest once per candidate; hashing it during
    // every sort comparison would amplify attacker-supplied large signatures.
    candidates.sort_unstable_by(|left, right| right.0.cmp(&left.0));
    // Verify newest eligible candidates first. A valid latest binding can be
    // selected without spending attempts on older packet history.
    for (_, sig) in candidates {
        if budget.binding_attempts == 0 {
            break;
        }
        budget.binding_attempts -= 1;
        if verify_subkey_binding_sig(sig, primary, subkey_key) {
            return Some(sig);
        }
    }
    None
}

/// A back-signature can be carried in any copy of the selected authenticated
/// binding. Defer this scan until the caller has filtered out irrelevant
/// subkeys, so signing-only keys cannot spend encryption/authentication budget.
pub(crate) fn equivalent_binding_with_valid_backsig_budgeted<'a, K>(
    primary: &pgp::packet::PublicKey,
    signatures: &'a [Signature],
    binding: &'a Signature,
    subkey_key: &K,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature>
where
    K: VerifyingKey + Serialize,
{
    if !subkey_binding_can_sign(binding) {
        return Some(binding);
    }
    signatures.iter().find(|candidate| {
        crate::internal::same_signed_content(binding, candidate)
            && subkey_binding_satisfies_backsig_budgeted(primary, subkey_key, candidate, budget)
    })
}

/// Share binding policy between key selection, metadata and renewal.
///
/// Prefers the newest verified `SubkeyBinding` live at the current time.
/// If every binding signature has expired, falls back to the newest verified
/// non-future binding (`created <= now`) so historical decryption, expired-key
/// metadata display, VKS lookup refresh, keystore indexing, and owner-authorized
/// renewal continue to work. Future-dated bindings are never selected. Every
/// candidate verification consumes the caller's binding budget.
pub(crate) fn most_recent_verified_subkey_binding<'a, K>(
    primary: &pgp::packet::PublicKey,
    signatures: &'a [Signature],
    subkey_key: &K,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature>
where
    K: pgp::types::KeyDetails + pgp::ser::Serialize + VerifyingKey,
{
    select_verified_subkey_binding(
        primary,
        signatures,
        subkey_key,
        Timestamp::now(),
        true,
        budget,
    )
}

/// Find the most recent cryptographically verified binding signature for a
/// public subkey.
pub(crate) fn most_recent_verified_binding_sig<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a pgp::packet::Signature> {
    most_recent_verified_subkey_binding(primary, &subkey.signatures, &subkey.key, budget)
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
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a pgp::packet::Signature> {
    let binding = most_recent_verified_binding_sig(primary, subkey, budget)?;
    equivalent_binding_with_valid_backsig_budgeted(
        primary,
        &subkey.signatures,
        binding,
        &subkey.key,
        budget,
    )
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

/// KeyExpirationTime is measured from the subkey packet's creation, not the
/// binding signature's creation. Its validity interval is half-open.
fn subkey_binding_key_live_at(
    binding: &Signature,
    creation_time: SystemTime,
    at: Timestamp,
) -> bool {
    let at: SystemTime = at.into();
    at >= creation_time
        && subkey_binding_expiration_from_creation(binding, creation_time)
            .is_none_or(|expiry| at < expiry)
}

/// Return the most recent verified binding only if the subkey is usable
/// under the current revocation, expiration, and signing back-signature
/// policy, using caller-supplied outer binding and back-signature budgets.
pub(crate) fn verified_usable_subkey_binding_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    allow_expired: bool,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature> {
    verified_usable_subkey_binding_matching_budgeted(primary, subkey, allow_expired, budget, |_| {
        true
    })
}

/// Filter the latest cryptographically verified binding before spending the
/// embedded back-signature budget. In particular, a signing-only RSA subkey
/// must not exhaust that budget ahead of an encryption-capable subkey.
pub(crate) fn verified_usable_subkey_binding_matching_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedPublicSubKey,
    allow_expired: bool,
    budget: &mut PolicyVerifyBudget,
    matches_usage: impl FnOnce(&Signature) -> bool,
) -> Option<&'a Signature> {
    usable_binding(
        primary,
        &subkey.key,
        &subkey.signatures,
        allow_expired,
        budget,
        matches_usage,
    )
}

/// Signature input must always use the public packet, including for a secret subkey.
fn usable_binding<'a>(
    primary: &pgp::packet::PublicKey,
    key: &pgp::packet::PublicSubkey,
    signatures: &'a [Signature],
    allow_expired: bool,
    budget: &mut PolicyVerifyBudget,
    matches_usage: impl FnOnce(&Signature) -> bool,
) -> Option<&'a Signature> {
    let now = Timestamp::now();
    let binding = if allow_expired {
        most_recent_verified_subkey_binding(primary, signatures, key, budget)?
    } else {
        live_verified_subkey_binding_at(primary, signatures, key, now, budget)?
    };

    if !matches_usage(binding) {
        return None;
    }

    if any_verified_subkey_revocation(primary, signatures, key) {
        return None;
    }

    let creation_time: SystemTime = key.created_at().into();
    if !allow_expired && !subkey_binding_key_live_at(binding, creation_time, now) {
        return None;
    }

    equivalent_binding_with_valid_backsig_budgeted(primary, signatures, binding, key, budget)
}

/// Return the most recent verified binding only if the secret subkey is usable
/// under the current revocation, expiration, and signing back-signature
/// policy, using caller-supplied outer binding and back-signature budgets.
pub(crate) fn verified_usable_secret_subkey_binding_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedSecretSubKey,
    allow_expired: bool,
    budget: &mut PolicyVerifyBudget,
) -> Option<&'a Signature> {
    verified_usable_secret_subkey_binding_matching_budgeted(
        primary,
        subkey,
        allow_expired,
        budget,
        |_| true,
    )
}

/// Secret-key counterpart of the filtered public binding check.
pub(crate) fn verified_usable_secret_subkey_binding_matching_budgeted<'a>(
    primary: &pgp::packet::PublicKey,
    subkey: &'a SignedSecretSubKey,
    allow_expired: bool,
    budget: &mut PolicyVerifyBudget,
    matches_usage: impl FnOnce(&Signature) -> bool,
) -> Option<&'a Signature> {
    usable_binding(
        primary,
        subkey.key.public_key(),
        &subkey.signatures,
        allow_expired,
        budget,
        matches_usage,
    )
}

/// Check if a subkey has the signing capability flag in a live verified
/// binding signature AND carries a cryptographically verified primary-key
/// binding back-signature (type 0x19) from the subkey over the primary key,
/// using caller-supplied outer binding and back-signature attempt budgets.
///
/// A data signature's creation time selects its authoritative binding. Renewal
/// retains old bindings so current flags cannot authorize older signatures.
pub(crate) fn can_subkey_sign_at_budgeted(
    primary: &pgp::packet::PublicKey,
    subkey: &SignedPublicSubKey,
    sig_created: Option<Timestamp>,
    budget: &mut PolicyVerifyBudget,
) -> bool {
    let at = sig_created.unwrap_or_else(Timestamp::now);
    let Some(binding) =
        live_verified_subkey_binding_at(primary, &subkey.signatures, &subkey.key, at, budget)
    else {
        return false;
    };
    let creation_time: SystemTime = subkey.key.created_at().into();
    subkey_binding_key_live_at(binding, creation_time, at)
        && subkey_binding_can_sign(binding)
        && equivalent_binding_with_valid_backsig_budgeted(
            primary,
            &subkey.signatures,
            binding,
            &subkey.key,
            budget,
        )
        .is_some()
}

/// Excludes UID revocations, which rPGP's `is_certification` also includes.
pub(crate) fn is_certification_signature(sig: &pgp::packet::Signature) -> bool {
    matches!(
        sig.typ(),
        Some(SignatureType::CertGeneric)
            | Some(SignatureType::CertPersona)
            | Some(SignatureType::CertCasual)
            | Some(SignatureType::CertPositive)
    )
}

/// A split UID packet may carry only a revocation. Renewal uses this check to
/// decide which packets receive a new certification; the grouped UID state
/// supplies the authoritative template for every packet that does.
fn uid_packet_has_verified_certification(
    primary: &pgp::packet::PublicKey,
    user: &SignedUser,
) -> bool {
    user.signatures.iter().any(|sig| {
        is_certification_signature(sig)
            && verify_self_certification(sig, primary, Tag::UserId, &user.id)
    })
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
    if !crate::internal::has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_key(primary).is_ok();
    }
    crate::internal::strip_all_unhashed_checked(sig)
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
    if !crate::internal::has_non_matching_unhashed_issuer(sig, primary) {
        return sig.verify_certification(primary, tag, component).is_ok();
    }
    crate::internal::strip_all_unhashed_checked(sig).is_some_and(|normalized| {
        normalized
            .verify_certification(primary, tag, component)
            .is_ok()
    })
}

/// Deterministic tie-breaker for same-second UID self-certifications,
/// resolving ties conservatively without depending on packet order.
pub(crate) fn uid_self_cert_order(sig: &Signature) -> impl Ord {
    let expiry = sig.key_expiration_time().and_then(|d| d.as_secs());
    let flags = sig.key_flags();
    (
        sig.created(),
        expiry.map(std::cmp::Reverse),
        !flags.sign(),
        !flags.certify(),
        !sig.is_primary(),
    )
}

/// Verified certification and revocation state shared by all packets with the
/// same raw User ID. A later self-certification can reactivate a revoked UID.
#[derive(Default)]
pub(crate) struct VerifiedUidState<'a> {
    latest_cert: Option<&'a Signature>,
    latest_live_cert: Option<&'a Signature>,
    latest_revocation: Option<&'a Signature>,
}

impl<'a> VerifiedUidState<'a> {
    pub(crate) fn is_revoked(&self) -> bool {
        let Some(revocation) = self.latest_revocation else {
            return false;
        };
        let Some(certification) = self.latest_cert else {
            return true;
        };
        revocation
            .created()
            .is_none_or(|revoked_at| certification.created().is_none_or(|at| at <= revoked_at))
    }

    pub(crate) fn live_cert(&self) -> Option<&'a Signature> {
        self.latest_live_cert.filter(|certification| {
            self.latest_revocation.is_none_or(|revocation| {
                revocation.created().is_some_and(|revoked_at| {
                    certification.created().is_some_and(|at| at > revoked_at)
                })
            })
        })
    }

    pub(crate) fn revocation(&self) -> Option<&'a Signature> {
        self.is_revoked()
            .then_some(self.latest_revocation)
            .flatten()
    }

    pub(crate) fn certification(&self) -> Option<&'a Signature> {
        self.latest_cert
    }
}

/// Renew only packets that carry their own verified self-certification. The
/// template comes from the grouped UID state, so duplicate packets cannot
/// restore superseded flags or preferences.
pub(crate) fn uid_renewal_template<'a>(
    primary: &pgp::packet::PublicKey,
    user: &SignedUser,
    state: Option<&VerifiedUidState<'a>>,
) -> Option<&'a Signature> {
    let state = state?;
    if state.is_revoked() || !uid_packet_has_verified_certification(primary, user) {
        return None;
    }
    state.live_cert().or_else(|| state.certification())
}

type UidStates<'a> = std::collections::HashMap<&'a [u8], VerifiedUidState<'a>>;

fn verified_uid_signatures<'a, 'p>(
    primary: &'p pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    through: Option<Timestamp>,
) -> impl Iterator<Item = (&'a [u8], &'a Signature)> + use<'a, 'p> {
    details.users.iter().flat_map(move |user| {
        user.signatures.iter().filter_map(move |sig| {
            if !is_certification_signature(sig) && sig.typ() != Some(SignatureType::CertRevocation)
            {
                return None;
            }
            if through.is_some_and(|at| sig.created().is_some_and(|created| created > at)) {
                return None;
            }
            verify_self_certification(sig, primary, Tag::UserId, &user.id)
                .then_some((user.id.id(), sig))
        })
    })
}

/// The summary needs a single consistent observation time and one verification
/// per UID signature, even though V4 expiry depends on the entire UID history.
pub(crate) struct VerifiedCert<'a> {
    pub(crate) uids: UidStates<'a>,
    pub(crate) can_sign: bool,
    pub(crate) expiration: Option<SystemTime>,
}

impl<'a> VerifiedCert<'a> {
    pub(crate) fn at(key: &'a SignedPublicKey, at: Timestamp) -> Self {
        let primary = &key.primary_key;
        let details = &key.details;
        if primary.version() == KeyVersion::V6 {
            let direct = verified_direct_signature(primary, details, at);
            return Self {
                uids: verified_uid_states_at(primary, details, at),
                can_sign: direct.is_some_and(|sig| sig.key_flags().sign()),
                expiration: direct.and_then(|sig| primary_expiration_from_signature(primary, sig)),
            };
        }
        let signatures: Vec<_> = verified_uid_signatures(primary, details, None).collect();
        let uids = uid_states(signatures.iter().copied(), at);
        let can_sign = uids
            .values()
            .filter_map(|state| state.live_cert())
            .any(|sig| sig.key_flags().sign());
        let expiration = v4_windows_from_verified(primary, details, signatures)
            .into_iter()
            .find(|(_, w)| w.contains(&i64::from(at.as_secs())))
            .and_then(|(sig, _)| primary_expiration_from_signature(primary, sig));
        Self {
            uids,
            can_sign,
            expiration,
        }
    }
}

/// Group verified self-certifications and revocations across duplicate UID
/// packets. Future revocations are ineffective at `at`; undated verified
/// revocations take precedence over every dated certification.
pub(crate) fn verified_uid_states_at<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> UidStates<'a> {
    uid_states(verified_uid_signatures(primary, details, Some(at)), at)
}

fn uid_states<'a>(
    signatures: impl Iterator<Item = (&'a [u8], &'a Signature)>,
    at: Timestamp,
) -> UidStates<'a> {
    let mut states = UidStates::new();
    for (id, sig) in signatures {
        if sig.created().is_some_and(|created| created > at) {
            continue;
        }
        let state = states.entry(id).or_default();
        if sig.typ() == Some(SignatureType::CertRevocation) {
            if state.latest_revocation.is_none_or(|previous| {
                match (sig.created(), previous.created()) {
                    (None, Some(_)) => true,
                    (Some(new), Some(old)) => new > old,
                    _ => false,
                }
            }) {
                state.latest_revocation = Some(sig);
            }
        } else if sig.created().is_some() {
            if state
                .latest_cert
                .is_none_or(|previous| uid_self_cert_order(sig) > uid_self_cert_order(previous))
            {
                state.latest_cert = Some(sig);
            }
            if is_signature_live_at(sig, at)
                && state
                    .latest_live_cert
                    .is_none_or(|previous| uid_self_cert_order(sig) > uid_self_cert_order(previous))
            {
                state.latest_live_cert = Some(sig);
            }
        }
    }
    states
}

/// Choose a display UID from currently live verified self-certifications.
/// Prefer the first live primary claim in packet order, then the first live
/// UID. Duplicate packets share the same verified state.
#[cfg(feature = "keystore")]
pub(crate) fn summary_primary_uid_at<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Option<&'a [u8]> {
    let states = verified_uid_states_at(primary, details, at);
    details
        .users
        .iter()
        .find(|user| {
            states
                .get(user.id.id())
                .and_then(|state| state.live_cert())
                .is_some_and(Signature::is_primary)
        })
        .or_else(|| {
            details.users.iter().find(|user| {
                states
                    .get(user.id.id())
                    .and_then(|state| state.live_cert())
                    .is_some()
            })
        })
        .map(|user| user.id.id())
}

/// For each distinct non-revoked raw UID, return the most recent
/// cryptographically verified self-certification live at `at`.
///
/// UIDs with a verified `CertRevocation` (effective at or before `at`, and at
/// least as recent as the UID's latest live self-certification) are excluded
/// so a revoked UID cannot grant primary signing or certification flags.
fn live_verified_v4_uid_certs_at<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> Vec<&'a Signature> {
    verified_uid_states_at(primary, details, at)
        .into_values()
        .filter_map(|state| state.live_cert())
        .collect()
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
/// to the newest verified non-future direct-key self-signature so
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
            .filter(|sig| sig.created().is_some_and(|created| created <= at))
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
    validate_signing_usage(
        &key.primary_key,
        &key.details,
        SigningKeyUsage::DataSignature,
    )
}

pub(crate) fn validate_live_secret_primary(key: &SignedSecretKey) -> Result<()> {
    validate_secret_signing_usage(key, SigningKeyUsage::DataSignature)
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

fn can_details_certify_at(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    at: Timestamp,
) -> bool {
    if primary.version() == KeyVersion::V6 {
        return verified_direct_signature(primary, details, at)
            .is_some_and(|sig| sig.key_flags().certify());
    }
    live_verified_v4_uid_certs_at(primary, details, at)
        .into_iter()
        .any(|sig| sig.key_flags().certify())
}

/// Check if a secret primary key has the certify flag on the most recent
/// live self-signature.
pub(crate) fn can_secret_primary_certify(key: &SignedSecretKey) -> bool {
    can_details_certify_at(key.primary_key.public_key(), &key.details, Timestamp::now())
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
    can_details_certify_at(&key.primary_key, &key.details, Timestamp::now())
}

/// Check if the primary key is revoked by a cryptographically valid
/// self-signature.
pub(crate) fn is_primary_key_revoked(key: &SignedPublicKey) -> bool {
    verified_primary_revocation(key).is_some()
}

/// Signing permissions on a non-revoked certificate. Individual subkeys
/// must still pass their own binding and revocation checks.
#[derive(PartialEq, Eq)]
pub(crate) enum VerificationScope {
    PrimaryAndSubkeys,
    SubkeysOnly,
}

/// A certificate's revocation state is fixed during one verification call;
/// signing flags also depend on the data signature's creation time.
#[derive(Default)]
pub(crate) struct PrimaryVerificationCache {
    revoked: Option<bool>,
    signing_at: std::collections::HashMap<u32, Option<bool>>,
}

fn primary_signing_at_budgeted(
    key: &SignedPublicKey,
    at: Timestamp,
    budget: &mut PolicyVerifyBudget,
    cache: &mut PrimaryVerificationCache,
) -> Result<Option<bool>> {
    if let Some(&cached) = cache.signing_at.get(&at.as_secs()) {
        return Ok(cached);
    }
    let candidates = if key.primary_key.version() == KeyVersion::V6 {
        key.details
            .direct_signatures
            .iter()
            .filter(|sig| sig.typ() == Some(SignatureType::Key) && is_signature_live_at(sig, at))
            .count()
    } else {
        key.details
            .users
            .iter()
            .flat_map(|user| &user.signatures)
            .filter(|sig| {
                is_certification_signature(sig) || sig.typ() == Some(SignatureType::CertRevocation)
            })
            .filter(|sig| sig.created().is_none_or(|created| created <= at))
            .count()
    };
    if candidates > budget.primary_attempts {
        return Err(Error::InvalidInput(
            "OpenPGP primary signing policy verification budget exhausted".into(),
        ));
    }
    budget.primary_attempts -= candidates;
    let allowed = if key.primary_key.version() == KeyVersion::V6 {
        verified_direct_signature(&key.primary_key, &key.details, at)
            .map(|direct| direct.key_flags().sign())
    } else {
        Some(can_details_sign_at(&key.primary_key, &key.details, at))
    };
    cache.signing_at.insert(at.as_secs(), allowed);
    Ok(allowed)
}

/// Evaluate data-signature liveness and certificate signing scope.
///
/// Rejects expired or future-dated data signatures (RFC 4880 §5.2.3.10 /
/// RFC 9580 §5.2.3.18) as well as revoked primary certificates. For V6
/// certificates, evaluates the direct-key signature at the data signature's
/// hashed creation time so later changes do not alter historical flags.
pub(crate) fn verification_scope(
    key: &SignedPublicKey,
    sig: &Signature,
    budget: &mut PolicyVerifyBudget,
    cache: &mut PrimaryVerificationCache,
) -> Result<Option<VerificationScope>> {
    let now = Timestamp::now();
    if !is_signature_live_at(sig, now) {
        return Ok(None);
    }
    let revoked = match cache.revoked {
        Some(revoked) => revoked,
        None => {
            let revoked = is_primary_key_revoked_budgeted(key, budget)?;
            cache.revoked = Some(revoked);
            revoked
        }
    };
    if revoked {
        return Ok(None);
    }
    let Some(created) = sig.created() else {
        return Ok(None);
    };
    let primary_can_sign = if key.primary_key.version() == KeyVersion::V6 {
        let Some(can_sign) = primary_signing_at_budgeted(key, created, budget, cache)? else {
            return Ok(None);
        };
        can_sign
    } else {
        primary_signing_at_budgeted(key, now, budget, cache)?.unwrap_or(false)
            || primary_signing_at_budgeted(key, created, budget, cache)?.unwrap_or(false)
    };
    Ok(Some(if primary_can_sign {
        VerificationScope::PrimaryAndSubkeys
    } else {
        VerificationScope::SubkeysOnly
    }))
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

/// Hash User Attributes by their wire content while confirming exact equality
/// on hash collisions, matching keyring canonicalization.
#[derive(PartialEq, Eq)]
struct AttributeIdentity<'a>(&'a pgp::packet::UserAttribute);

impl std::hash::Hash for AttributeIdentity<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&crate::internal::user_attribute_digest(self.0));
    }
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
    v4_windows_from_verified(
        primary,
        details,
        verified_uid_signatures(primary, details, None),
    )
}

fn v4_windows_from_verified<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
    signatures: impl IntoIterator<Item = (&'a [u8], &'a Signature)>,
) -> Vec<(&'a Signature, std::ops::Range<i64>)> {
    let mut certifications = Vec::new();
    let mut revocations: std::collections::HashMap<&[u8], Vec<i64>> = Default::default();
    let mut undated_revocations = std::collections::HashSet::new();
    for (uid, sig) in signatures {
        if sig.typ() == Some(SignatureType::CertRevocation) {
            if let Some(created) = sig.created() {
                revocations
                    .entry(uid)
                    .or_default()
                    .push(i64::from(created.as_secs()));
            } else {
                undated_revocations.insert(uid);
            }
        } else if let Some(window) = signature_window(sig) {
            certifications.push((window, uid, sig));
        }
    }
    for times in revocations.values_mut() {
        times.sort_unstable();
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
        if undated_revocations.contains(uid) {
            continue;
        }
        if let Some(times) = revocations.get(uid) {
            // End this certification at the first verified revocation issued
            // after it. A strictly later certification begins a new window.
            let first = times.partition_point(|&revoked_at| revoked_at < window.start);
            if let Some(&revoked_at) = times.get(first) {
                window.end = window.end.min(revoked_at);
            }
        }
        if window.is_empty() {
            continue;
        }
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

    // User Attributes can also supply V4 expiry. Group duplicate attribute
    // packets by signed content so a revocation on a separate packet ends the
    // matching certification's window.
    let mut attribute_revocations: std::collections::HashMap<
        AttributeIdentity<'a>,
        (Vec<i64>, bool),
    > = std::collections::HashMap::new();
    for attribute in &details.user_attributes {
        let mut times = Vec::new();
        let mut undated = false;
        for sig in &attribute.signatures {
            if sig.typ() == Some(SignatureType::CertRevocation)
                && verify_self_certification(sig, primary, Tag::UserAttribute, &attribute.attr)
            {
                if let Some(created) = sig.created() {
                    times.push(i64::from(created.as_secs()));
                } else {
                    undated = true;
                }
            }
        }
        if times.is_empty() && !undated {
            continue;
        }
        let entry = attribute_revocations
            .entry(AttributeIdentity(&attribute.attr))
            .or_default();
        entry.0.extend(times);
        entry.1 |= undated;
    }
    for (times, _) in attribute_revocations.values_mut() {
        times.sort_unstable();
    }

    // A UID with no expiry history must not mask a direct-key or User
    // Attribute self-signature. Keep an actual UID removal ahead of both.
    let direct = details
        .direct_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key) && verify_key_self_sig(sig, primary));
    let mut attribute_windows = Vec::new();
    for attribute in &details.user_attributes {
        let revocations = attribute_revocations.get(&AttributeIdentity(&attribute.attr));
        for sig in &attribute.signatures {
            if !is_certification_signature(sig)
                || !verify_self_certification(sig, primary, Tag::UserAttribute, &attribute.attr)
            {
                continue;
            }
            let Some(mut window) = signature_window(sig) else {
                continue;
            };
            if let Some((times, undated)) = revocations {
                if *undated {
                    continue;
                }
                let first = times.partition_point(|&revoked_at| revoked_at < window.start);
                if let Some(&revoked_at) = times.get(first) {
                    window.end = window.end.min(revoked_at);
                }
            }
            if !window.is_empty() {
                attribute_windows.push((sig, window));
            }
        }
    }
    let fallback_start = windows.len();
    windows.extend(direct.filter_map(|sig| Some((sig, signature_window(sig)?))));
    windows.extend(attribute_windows);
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

/// Self-maintenance can renew an expired key, but never a revoked one.
fn validate_signing_usage(
    primary: &pgp::packet::PublicKey,
    details: &pgp::composed::SignedKeyDetails,
    usage: SigningKeyUsage,
) -> Result<()> {
    if primary_revocation(primary, details).is_some() {
        return Err(Error::KeyRevoked);
    }
    if usage == SigningKeyUsage::DataSignature {
        validate_data_signing_at(primary, details, SystemTime::now())?;
    }
    Ok(())
}

pub(crate) fn validate_secret_signing_usage(
    key: &SignedSecretKey,
    usage: SigningKeyUsage,
) -> Result<()> {
    validate_signing_usage(key.primary_key.public_key(), &key.details, usage)
}

#[cfg(feature = "card")]
pub(crate) fn validate_primary_key_signing_usage(
    key: &SignedPublicKey,
    usage: SigningKeyUsage,
) -> Result<()> {
    validate_signing_usage(&key.primary_key, &key.details, usage)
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
    primary_revocation(&key.primary_key, &key.details)
}

fn primary_revocation<'a>(
    primary: &pgp::packet::PublicKey,
    details: &'a pgp::composed::SignedKeyDetails,
) -> Option<&'a Signature> {
    details
        .revocation_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::KeyRevocation))
        .find(|sig| verify_key_self_sig(sig, primary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_key, create_key_simple, CipherSuite, SubkeyFlags};
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{ExpirationDuration, Password};
    use std::num::NonZeroU32;
    use std::time::Duration;

    #[cfg(feature = "pqc")]
    #[test]
    fn rejected_backsig_hashes_leave_an_attempt_for_the_valid_signature() {
        let generated =
            crate::create_key_v6_simple("", &["Alice"], CipherSuite::MlDsa65Ed25519).unwrap();
        let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let cert = secret.to_public_key();
        let (subkey, valid) = cert
            .public_subkeys
            .iter()
            .find_map(|sub| {
                sub.signatures
                    .iter()
                    .flat_map(subkey_binding_embedded_signatures)
                    .next()
                    .map(|sig| (&sub.key, sig))
            })
            .unwrap();
        let mut config = valid.config().unwrap().clone();
        config.hash_alg = pgp::crypto::hash::HashAlgorithm::Sha1;
        let rejected = Signature::from_config(
            config,
            valid.signed_hash_value().unwrap(),
            valid.signature().unwrap().clone(),
        )
        .unwrap();

        // A binding may carry its back-signature in the unhashed area.
        let primary = &cert.primary_key;
        let mut binding = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap()
        .sign_subkey_binding(&secret.primary_key, primary, &Password::empty(), subkey)
        .unwrap();
        for sig in [&rejected, &rejected, valid] {
            let embedded = SubpacketData::EmbeddedSignature(Box::new(sig.clone()));
            binding
                .unhashed_subpacket_push(Subpacket::regular(embedded).unwrap())
                .unwrap();
        }
        // Renewal and merge share a cache. Ordinary verification has its own budget.
        let mut budget = RenewalBacksigBudget::new(1);
        assert_eq!(
            select_verified_renewal_backsig(primary, subkey, &binding, &mut budget).unwrap(),
            Some(valid)
        );
        assert_eq!(budget.remaining_attempts, 0);
        let mut attempts = 1;
        assert_eq!(
            verified_subkey_backsig_budgeted(primary, subkey, &binding, &mut attempts),
            Some(valid)
        );
        assert_eq!(attempts, 0);
    }

    #[test]
    fn uid_renewal_skips_packets_without_verified_self_certification() {
        let generated = create_key_simple("", &["Alice <alice@example.org>"]).unwrap();
        let secret = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        let mut public = secret.to_public_key();
        let active = public.details.users[0].clone();
        let duplicate_without_cert = SignedUser::new(active.id.clone(), Vec::new());
        let unrelated_uid = pgp::packet::UserId::from_str(
            pgp::types::PacketHeaderVersion::New,
            "Uncertified <none@example.org>",
        )
        .unwrap();
        let unrelated_without_cert = SignedUser::new(unrelated_uid, Vec::new());
        public.details.users.push(duplicate_without_cert);
        public.details.users.push(unrelated_without_cert);

        let states = verified_uid_states_at(&public.primary_key, &public.details, Timestamp::now());
        assert!(uid_renewal_template(
            &public.primary_key,
            &public.details.users[0],
            states.get(active.id.id())
        )
        .is_some());
        assert!(uid_renewal_template(
            &public.primary_key,
            &public.details.users[1],
            states.get(active.id.id())
        )
        .is_none());
        assert!(uid_renewal_template(
            &public.primary_key,
            &public.details.users[2],
            states.get(public.details.users[2].id.id())
        )
        .is_none());
    }

    #[test]
    fn binding_selection_uses_one_budget_across_repeated_scans() {
        let now = Timestamp::now().as_secs();
        let created = jiff::Timestamp::from_second(i64::from(now - 3_600)).unwrap();
        let generated = |email| {
            create_key(
                "",
                &[email],
                CipherSuite::Cv25519,
                Some(created),
                None,
                None,
                SubkeyFlags::encryption_only(),
                true,
                true,
            )
            .unwrap()
        };
        let owner =
            crate::internal::parse_secret_key(&generated("owner@example.org").secret_key).unwrap();
        let foreign =
            crate::internal::parse_secret_key(&generated("foreign@example.org").secret_key)
                .unwrap();
        let subkey = owner.to_public_key().public_subkeys[0].key.clone();
        let sign = |signer: &pgp::packet::SecretKey, at| {
            let mut cfg =
                SignatureConfig::from_key(&mut rand::rng(), signer, SignatureType::SubkeyBinding)
                    .unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    at,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint())).unwrap(),
            ];
            cfg.sign_subkey_binding(signer, signer.public_key(), &Password::empty(), &subkey)
                .unwrap()
        };
        let valid = sign(&owner.primary_key, now - 120);
        let forged = sign(&foreign.primary_key, now - 60);

        for reverse in [false, true] {
            let mut signatures = vec![valid.clone()];
            signatures.extend(std::iter::repeat_n(
                forged.clone(),
                MAX_POLICY_BINDING_VERIFY_ATTEMPTS - 1,
            ));
            if reverse {
                signatures.reverse();
            }
            let mut budget = PolicyVerifyBudget::default();
            assert!(most_recent_verified_subkey_binding(
                owner.primary_key.public_key(),
                &signatures,
                &subkey,
                &mut budget,
            )
            .is_some());
            assert_eq!(budget.binding_attempts, 0);
            assert_eq!(budget.backsig_attempts, MAX_POLICY_BACKSIG_VERIFY_ATTEMPTS);

            signatures.push(forged.clone());
            let mut budget = PolicyVerifyBudget::default();
            assert!(most_recent_verified_subkey_binding(
                owner.primary_key.public_key(),
                &signatures,
                &subkey,
                &mut budget,
            )
            .is_none());
            assert_eq!(budget.binding_attempts, 0);
            // A second co-signature scan cannot start a fresh verification run.
            assert!(most_recent_verified_subkey_binding(
                owner.primary_key.public_key(),
                &signatures,
                &subkey,
                &mut budget,
            )
            .is_none());
            assert_eq!(budget.binding_attempts, 0);
        }
    }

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
                VerifiedCert::at(&key.to_public_key(), Timestamp::from_secs(START + offset))
                    .expiration,
                expected,
                "unexpected expiry at offset {offset}"
            );
        }
    }

    #[test]
    fn v4_attribute_expiry_stops_at_split_revocation_and_later_recertification() {
        use pgp::packet::UserAttribute;
        use pgp::types::SignedUserAttribute;

        const START: u32 = 1_700_000_000;
        let created = jiff::Timestamp::from_second(i64::from(START - 100)).unwrap();
        let generated = create_key(
            "",
            &["Alice <alice@example.org>"],
            CipherSuite::Cv25519,
            Some(created),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        let mut key = crate::internal::parse_secret_key(&generated.secret_key).unwrap();
        key.details.users.clear();
        let attr = UserAttribute::new_image(vec![1, 2, 3, 4].into()).unwrap();
        let sign = |typ, at, lifetime| {
            let mut cfg =
                SignatureConfig::from_key(&mut rand::rng(), &key.primary_key, typ).unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    at,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    key.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            if let Some(seconds) = lifetime {
                cfg.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::KeyExpirationTime(
                        ExpirationDuration::from_secs(NonZeroU32::new(seconds).unwrap()),
                    ))
                    .unwrap(),
                );
            }
            cfg.sign_certification(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::empty(),
                Tag::UserAttribute,
                &attr,
            )
            .unwrap()
        };
        let old = SignedUserAttribute::new(
            attr.clone(),
            vec![sign(SignatureType::CertPositive, START + 10, Some(3_600))],
        );
        let revoked = SignedUserAttribute::new(
            attr.clone(),
            vec![sign(SignatureType::CertRevocation, START + 20, None)],
        );
        let renewed = SignedUserAttribute::new(
            attr.clone(),
            vec![sign(SignatureType::CertPositive, START + 30, Some(7_200))],
        );
        let primary = key.primary_key.public_key();
        let expected = |seconds: u32| {
            Some(SystemTime::from(primary.created_at()) + Duration::from_secs(seconds.into()))
        };

        for renewed_first in [false, true] {
            key.details.user_attributes = if renewed_first {
                vec![renewed.clone(), old.clone(), revoked.clone()]
            } else {
                vec![old.clone(), revoked.clone(), renewed.clone()]
            };
            for (offset, expiry) in [
                (15, expected(3_600)),
                (20, None),
                (29, None),
                (30, expected(7_200)),
            ] {
                assert_eq!(
                    VerifiedCert::at(&key.to_public_key(), Timestamp::from_secs(START + offset))
                        .expiration,
                    expiry,
                    "wrong attribute expiry at offset {offset}, renewed_first={renewed_first}"
                );
            }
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
