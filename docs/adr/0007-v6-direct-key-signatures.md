# ADR 0007 - Verify V6 direct-key signatures before using keys

## Status

Accepted

## Date

2026-12-20

## Context

The V4 primary signing check reads key flags from verified user ID
certifications. rPGP puts V6 primary flags on the direct-key signature.
A valid signing primary without a signing subkey could therefore produce
`NoSigningSubkey`. The same mismatch could hide primary expiration.
RFC 9980 signature algorithms require V6 keys, so this affects every
post-quantum signing suite.

## Decision

Follow [RFC 9580 section 5.2.3.10](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.10).
For V6, verify direct-key signatures of type 0x1F against the primary
and select the newest verified signature by creation time. Read signing
and certification flags and key expiration from that signature. An absent
expiration on the newest signature clears an older expiration.

Initial issuance replaces the builder's provisional direct signature.
Renewal keeps the published history. A renewal in the same second as
its predecessor waits for the next whole second so both merge directions
agree. For existing signatures tied on creation time, prefer the earliest
finite key expiry, then signatures without signing and certification
permissions, in that order.

Card primary renewal uses the same live verified direct-key template and
whole-second wait. It rejects a V6 certificate without a verified direct-key
self-signature before contacting the card, since renewing user ID certificates
cannot establish V6 primary expiry. The renewed certificate retains every
published direct-key signature, including historical and future-dated entries.
Card data signatures use the signing key's V4 or V6 packet format and include
an unhashed legacy issuer key ID only for V4. Card decryption follows the
historical direct-key validation rule used by software decryption.

Require a verified direct-key signature for V6 software message operations,
including operations using a subkey. Keep parsing available for inspection.
For new operations, V4 certificates also require a live verified primary
self-signature. An expired final self-certification does not become an
unlimited-lifetime key merely because expiry metadata is absent. Apply this
rule to encryption, SSH, network discovery, and card upload, while keeping
historical decryption and owner-authorized renewal available.
Use the same primary and subkey authorization checks for verification
inside an encrypted message as for a detached signature. Preserve the V4
user ID policy and the ability to verify historical signatures after key
expiration.

## Consequences

An incomplete V6 certificate or one with only another key's direct
signature cannot authorize operations. A caller must obtain the complete
certificate. Signature verification adds public-key operations to key
selection. Message operations verify the supplied certificate on every call.

Keystore schema v5 records the validity windows and primary expiration
of verified V6 direct signatures in policy order. Summary queries select
the first live window at read time. Upgrading a store backfills these
windows from the stored certificates. Reimport replaces all windows in
the same transaction as the key. V4 summaries retain their static expiry.

If a build without `pqc` cannot verify a V6 primary during the upgrade,
the store keeps the previous summary expiry and records the fingerprint
for retry. Opening the store with `pqc` enabled rebuilds those windows
and clears the pending entries in one transaction. Stores upgraded by
earlier v5 builds recover missing windows on first open. Message
operations continue to verify the supplied certificate independently.

Regression tests cover primary signing without a signing subkey, a
certification-only primary, missing and unrelated direct signatures,
expiry renewal, revocation, and the published V6 certificate from
[RFC 9980 Appendix A.3](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.3).
