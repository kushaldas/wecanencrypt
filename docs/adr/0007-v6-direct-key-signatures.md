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

Require a verified direct-key signature for V6 software message operations,
including operations using a subkey. Keep parsing available for inspection.
Use the same primary and subkey authorization checks for verification
inside an encrypted message as for a detached signature. Preserve the V4
user ID policy and the ability to verify historical signatures after key
expiration.

## Consequences

An incomplete V6 certificate or one with only another key's direct
signature cannot authorize operations. A caller must obtain the complete
certificate. Signature verification adds public-key operations to key
selection. The library stores no verification result across calls because
each call accepts a fresh certificate which may contain updates.

Regression tests cover primary signing without a signing subkey, a
certification-only primary, missing and unrelated direct signatures,
expiry renewal, revocation, and the published V6 certificate from
[RFC 9980 Appendix A.3](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.3).
