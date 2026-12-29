//! Expiry signatures shared by software and smart-card signers.
use pgp::composed::SignedKeyDetails;
use pgp::packet::{
    PublicKey, PublicSubkey, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use pgp::types::{
    ExpirationDuration, KeyDetails, KeyVersion, Password, SignedUser, SigningKey, Timestamp,
};
use rand::rng;

use crate::error::{Error, Result};
use crate::internal::{
    any_verified_subkey_revocation, authoritative_direct_signature, equivalent_binding_for_renewal,
    fingerprint_to_hex, is_certification_signature, keyid_to_hex,
    most_recent_verified_subkey_binding, renewal_binding_timestamp_after,
    select_verified_renewal_backsig, subkey_binding_can_sign, subkey_matches_fingerprint_selector,
    uid_renewal_template, verified_uid_states_at, verify_self_certification, RenewalBacksigBudget,
    MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS,
};

/// The software API takes an absolute deadline. Card callers supply seconds
/// from the signature time, which may advance during same-second renewal.
#[derive(Clone, Copy)]
pub(crate) enum Expiry {
    At(jiff::Timestamp),
    #[cfg(feature = "card")]
    After(u64),
}

impl Expiry {
    fn duration(self, created: Timestamp, _now: Timestamp) -> Result<ExpirationDuration> {
        match self {
            Self::At(at) => expiration_duration(created, at),
            #[cfg(feature = "card")]
            Self::After(seconds) => {
                let elapsed = _now.as_secs().saturating_sub(created.as_secs());
                ExpirationDuration::try_from(std::time::Duration::from_secs(
                    u64::from(elapsed).saturating_add(seconds),
                ))
                .map_err(|e| Error::InvalidInput(e.to_string()))
            }
        }
    }
}

pub(crate) fn expiration_duration(
    created: Timestamp,
    expiry: jiff::Timestamp,
) -> Result<pgp::types::ExpirationDuration> {
    let created = crate::internal::system_time_to_datetime(created.into());
    let duration = std::time::Duration::try_from(expiry - created)
        .map_err(|_| Error::InvalidInput("Expiry time must be after key creation time".into()))?;
    pgp::types::ExpirationDuration::try_from(duration)
        .map_err(|e| Error::InvalidInput(e.to_string()))
}

/// Preserve authenticated preferences and flags. Rebuild issuer hints and
/// replace embedded binding signatures only after independent verification.
pub(crate) fn rebuild_expiry_subpackets(
    existing: &SignatureConfig,
    primary: &impl KeyDetails,
    now: Timestamp,
    expiry: ExpirationDuration,
) -> Result<(Vec<Subpacket>, Vec<Subpacket>)> {
    let mut hashed = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(now))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
        Subpacket::regular(SubpacketData::KeyExpirationTime(expiry))?,
    ];
    hashed.extend(
        existing
            .hashed_subpackets()
            .filter(|sp| match sp.data {
                SubpacketData::SignatureCreationTime(_)
                | SubpacketData::IssuerFingerprint(_)
                | SubpacketData::SignatureExpirationTime(_)
                | SubpacketData::KeyExpirationTime(_) => false,
                SubpacketData::EmbeddedSignature(_) => {
                    existing.typ() != SignatureType::SubkeyBinding
                }
                _ => true,
            })
            .cloned(),
    );
    let mut unhashed = Vec::new();
    if primary.version() <= KeyVersion::V4 {
        unhashed.push(Subpacket::regular(SubpacketData::IssuerKeyId(
            primary.legacy_key_id(),
        ))?);
    }
    Ok((hashed, unhashed))
}

pub(crate) fn subkey_renewal_subpackets(
    primary: &pgp::packet::PublicKey,
    subkey: &pgp::packet::PublicSubkey,
    existing_binding: &Signature,
    now: Timestamp,
    expiry_duration: pgp::types::ExpirationDuration,
    backsig_budget: &mut RenewalBacksigBudget,
) -> Result<(Vec<Subpacket>, Vec<Subpacket>)> {
    use pgp::ser::Serialize as _;

    let existing_config = existing_binding.config().ok_or_else(|| {
        Error::Crypto("Cannot read existing binding signature config".to_string())
    })?;

    let (mut new_hashed_subpackets, unhashed) =
        rebuild_expiry_subpackets(existing_config, primary, now, expiry_duration)?;

    if let Some(backsig) =
        select_verified_renewal_backsig(primary, subkey, existing_binding, backsig_budget)?
    {
        let hashed_bytes: usize = new_hashed_subpackets.iter().map(|sp| sp.write_len()).sum();
        let max_hashed_bytes = if primary.version() <= KeyVersion::V4 {
            u16::MAX as usize
        } else {
            u32::MAX as usize
        };
        let sanitized = crate::merge::sanitize_renewal_backsig(
            backsig,
            subkey,
            max_hashed_bytes.saturating_sub(hashed_bytes),
        )
        .ok_or_else(|| Error::Crypto("Cannot sanitize renewal back-signature".into()))?;
        new_hashed_subpackets.push(
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(sanitized)))
                .map_err(|e| Error::Crypto(e.to_string()))?,
        );
    } else if subkey_binding_can_sign(existing_binding) {
        return Err(Error::Crypto(
            "Signing subkey binding is missing a valid primary-key binding back-signature".into(),
        ));
    }

    Ok((new_hashed_subpackets, unhashed))
}

/// Select subkeys using their public packets even when the secret packet is present.
/// Check every selected revocation before prompting for a card PIN.
pub(crate) fn renew_subkeys<'a, S: SigningKey>(
    primary: &PublicKey,
    subkeys: impl Iterator<Item = (&'a PublicSubkey, &'a mut Vec<Signature>)>,
    selectors: Option<&[String]>,
    expiry: Expiry,
    signer: impl FnOnce() -> Result<S>,
    password: &Password,
) -> Result<()> {
    let mut selected = Vec::new();
    for (key, signatures) in subkeys {
        if selectors.is_some_and(|fps| {
            !subkey_matches_fingerprint_selector(&fingerprint_to_hex(key), &keyid_to_hex(key), fps)
        }) {
            continue;
        }
        if any_verified_subkey_revocation(primary, signatures, key) {
            return Err(Error::KeyRevoked);
        }
        selected.push((key, signatures));
    }
    let signer = signer()?;
    let mut budget = Default::default();
    let mut backsigs = RenewalBacksigBudget::new(MAX_RENEWAL_BACKSIG_VERIFY_ATTEMPTS);
    for (key, signatures) in selected {
        let Some(binding) =
            most_recent_verified_subkey_binding(primary, signatures, key, &mut budget)
        else {
            // Software historically leaves unbound subkeys untouched.
            #[cfg(feature = "card")]
            if matches!(expiry, Expiry::After(_)) {
                return Err(Error::Crypto(
                    "No verified binding signature found for subkey".into(),
                ));
            }
            continue;
        };
        let binding =
            equivalent_binding_for_renewal(primary, key, signatures, binding, &mut backsigs)?;
        let now = renewal_binding_timestamp_after(binding)?;
        let duration = expiry.duration(key.created_at(), now)?;
        let mut config =
            SignatureConfig::from_key(&mut rng(), &signer, SignatureType::SubkeyBinding)?;
        (config.hashed_subpackets, config.unhashed_subpackets) =
            subkey_renewal_subpackets(primary, key, binding, now, duration, &mut backsigs)?;
        let sig = config.sign_subkey_binding(&signer, primary, password, key)?;
        signatures.insert(0, sig);
    }
    Ok(())
}

pub(crate) fn primary_renewal_template<'a>(
    primary: &PublicKey,
    details: &'a SignedKeyDetails,
    now: &mut Timestamp,
) -> Result<Option<&'a Signature>> {
    let mut template = authoritative_direct_signature(primary, details, *now);
    if primary.version() != KeyVersion::V6 {
        return Ok(template);
    }
    let Some(existing) = template else {
        return Err(Error::InvalidInput(
            "V6 certificate lacks a verified direct-key self-signature".into(),
        ));
    };
    if existing.created() == Some(*now) {
        let next = std::time::SystemTime::from(*now) + std::time::Duration::from_secs(1);
        if let Ok(delay) = next.duration_since(std::time::SystemTime::now()) {
            std::thread::sleep(delay.min(std::time::Duration::from_secs(1)));
        }
        let previous = *now;
        *now = Timestamp::now();
        if *now <= previous {
            return Err(Error::InvalidInput(
                "Clock did not advance for V6 renewal".into(),
            ));
        }
        template = authoritative_direct_signature(primary, details, *now);
    }
    template.map(Some).ok_or_else(|| {
        Error::InvalidInput("V6 renewal requires a verified direct-key self-signature".into())
    })
}

/// Preserve each API's historical packet order.
pub(crate) fn add_direct_renewal(history: &mut Vec<Signature>, sig: Signature, expiry: Expiry) {
    match expiry {
        Expiry::At(_) => history.push(sig),
        #[cfg(feature = "card")]
        Expiry::After(_) => history.insert(0, sig),
    }
}

pub(crate) fn uid_signatures_with_renewal(
    primary: &pgp::packet::PublicKey,
    user: &pgp::types::SignedUser,
    renewal: Signature,
) -> Vec<Signature> {
    let mut signatures = vec![renewal];
    for existing in &user.signatures {
        // rPGP includes CertRevocation in `is_certification`, so use the
        // narrower predicate to retain revocations on reactivated UIDs.
        let is_verified_self_cert = is_certification_signature(existing)
            && verify_self_certification(existing, primary, pgp::types::Tag::UserId, &user.id);
        if !is_verified_self_cert {
            signatures.push(existing.clone());
        }
    }
    signatures
}

/// Replace the provisional signature during generation. For published keys
/// retain direct-key history and advance the V6 timestamp before re-signing.
pub(crate) fn renew_primary(
    primary: &PublicKey,
    details: &mut SignedKeyDetails,
    signer: &impl SigningKey,
    password: &Password,
    expiry: Expiry,
    initial: bool,
) -> Result<()> {
    let mut now = Timestamp::now();
    let template = if initial {
        authoritative_direct_signature(primary, details, now)
    } else {
        primary_renewal_template(primary, details, &mut now)?
    };
    let duration = expiry.duration(primary.created_at(), now)?;
    let config_for = |sig: &Signature| -> Result<SignatureConfig> {
        let old = sig
            .config()
            .ok_or_else(|| Error::Crypto("Cannot read self-signature config".into()))?;
        let mut config = SignatureConfig::from_key(&mut rng(), signer, old.typ())?;
        (config.hashed_subpackets, config.unhashed_subpackets) =
            rebuild_expiry_subpackets(old, primary, now, duration)?;
        Ok(config)
    };
    if let Some(template) = template {
        let sig = config_for(template)?.sign_key(signer, password, primary)?;
        if initial {
            details.direct_signatures.clear();
        }
        add_direct_renewal(&mut details.direct_signatures, sig, expiry);
    } else if primary.version() == KeyVersion::V6 {
        return Err(Error::InvalidInput(
            "V6 renewal requires a verified direct-key self-signature".into(),
        ));
    }
    let states = verified_uid_states_at(primary, details, now);
    let mut users = Vec::with_capacity(details.users.len());
    for user in &details.users {
        let state = states.get(user.id.id());
        let Some(template) = uid_renewal_template(primary, user, state) else {
            users.push(user.clone());
            continue;
        };
        let sig = config_for(template)?.sign_certification(
            signer,
            primary,
            password,
            pgp::types::Tag::UserId,
            &user.id,
        )?;
        users.push(SignedUser::new(
            user.id.clone(),
            uid_signatures_with_renewal(primary, user, sig),
        ));
    }
    details.users = users;
    Ok(())
}
