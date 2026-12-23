# ADR 0008 - Preserve revocations during key merges

## Status

Accepted

## Date

2026-12-23

## Context

[ADR 0002](0002-key-merge-semantics.md) describes deduplicating signatures
by their cryptographic signature value. Two copies of a revocation can
share that value even if one has a damaged creation time in its hashed
subpackets. If the damaged copy arrives first, deduplication can discard
the valid copy before the verification required by
[ADR 0004](0004-verified-revocation-signatures.md).

A similar loss can occur during DANE discovery. The first OPENPGPKEY
record can contain an older certificate and a later record can carry
its revocation. A later record can also supply a live replacement key
for the same address.

## Decision

This decision supersedes only the signature deduplication rule in ADR 0002.
For each key component, combine unhashed subpackets only when the signature
value, digest prefix, signature type, public-key and hash algorithms,
version-specific data and hashed subpackets all match. For unknown
signature formats, require equality of the complete parsed packets.
Keep distinct signatures so the verifier can evaluate each one.

For WKD and DANE email lookups, group certificates by primary fingerprint
and merge all copies before checking revocations and selecting the first
live match. Parse each OPENPGPKEY record in the DNS answer separately.
If UDP returns a truncated answer, use the complete TCP answer. Reject
a truncated TCP answer.

## Consequences

A valid key or User ID revocation survives either merge order. A merged
certificate can contain more signature packets, and verification may
need to examine more candidates. The verification rules in ADR 0004
remain unchanged.

Regression tests cover damaged and valid revocations in both orders,
distinct digest prefixes, and merging unhashed metadata. Loopback DNS
tests cover revocation updates and live replacement keys over UDP and
TCP.
