# ADR 0011: Signature Lifetimes, Bounded Decompression, and Verification Policy Hardening

## Status

Accepted

## Date

2026-12-25

## Context

Following [ADR 0009](0009-hardened-key-merge-verification.md) (key-merge
hardening) and the signing-subkey back-signature / `KeyStore` subkey-index
hardening in PR #47, a review of the remaining core OpenPGP policy,
verification, decryption, encryption, and key-management audit findings
identified five areas where `wecanencrypt` relied on incomplete `rpgp`
guarantees or overly permissive checks:

1. **Unchecked signature lifetimes and revoked V4 UIDs (F-04).**
   - `pgp 0.23.x` (`rpgp`) verifies signature cryptography without checking
     `SignatureExpirationTime` or future-dated `SignatureCreationTime`
     (RFC 4880 §5.2.3.10 / RFC 9580 §5.2.3.18).
   - `most_recent_verified_subkey_binding` accepted expired and future-dated
     `SubkeyBinding` signatures without liveness checks, used no deterministic
     same-second tie-breaker (making selection packet-order dependent), and
     called `Signature::verify_subkey_binding` directly without stripping
     unauthenticated foreign unhashed issuer hints.
   - Data-signature verification (`verify_bytes*`, `verify_file*`,
     `decrypt_and_verify*`) never checked `SignatureExpirationTime` or
     future-dated creation timestamps on data signatures.
   - `live_verified_v4_uid_certs_at` did not exclude User IDs carrying a
     verified `CertRevocation` (0x30), allowing a revoked UID's
     self-certification to continue granting primary `Sign` or `Certify`
     capabilities.

2. **Unbounded decompression bombs (F-05).**
   - Software decryption (`decrypt_with_key`, `decrypt_and_verify`), smartcard
     decryption (`decrypt_bytes_on_card`, `decrypt_and_verify_on_card`), and
     inline verification (`verify_inline_signed`) unwrapped only a single
     compression layer and drained payloads into memory via unbounded
     `Message::as_data_vec()`. A few-kilobyte compressed payload could expand
     to gigabytes and trigger an OOM crash.

3. **Single-signature inline verification (F-18).**
   - `verify_inline_message` inspected only `reader.signature(0)?` via
     `Message::verify`, failing on co-signed inline messages whenever the
     target signer was not at signature index `0` (unlike
     `decrypt::inspect_inner_signatures`, which iterates all signatures).

4. **SEIPD v2 framing with V4 recipients (F-19).**
   - `encrypt_bytes_to_multiple_seipd_v2` (and its wrappers `encrypt_bytes_v2`
     and `encrypt_bytes_to_multiple_v2`) discarded the recipient version
     returned by `collect_encryption_keys`, emitting RFC-non-compliant
     V3 PKESK + SEIPD v2 messages for V4 recipients (contradicting
     [ADR 0003](0003-v6-key-support.md)).

5. **External certification & subkey renewal selector hardening (F-21 / F-07).**
   - `certify_key` checked general data-signing liveness rather than the
     primary key's `Certify` flag and did not reject revoked target
     certificates.
   - `update_subkeys_expiry` and `update_subkeys_expiry_on_card` matched
     subkeys with `subkey_fp.contains(fp) || fp.contains(&subkey_fp)`,
     causing empty strings (`""`) to match every subkey and short substrings
     to match unintended subkeys, and did not reject renewing revoked subkeys.

Separately, classical weak hash algorithms (MD5, SHA-1, RIPEMD-160 — audit
item F-03) were reviewed and **deliberately kept allowed** for classical
signatures because downstream deployments still need to build and interoperate
with legacy machines and historical keys. The RFC 9980 §7.2 digest restriction
for post-quantum subkeys (`binding_hash_allowed`) remains strictly enforced.

## Decision

### 1. Subkey-binding liveness, tie-breaking, and unhashed-issuer resilience

In `src/internal/policy.rs`:

- **`verify_subkey_binding_sig`** mirrors `verify_key_self_sig` and
  `verify_self_certification`: if an attacker attaches a foreign unhashed
  issuer hint, it verifies a normalized copy with unhashed subpackets stripped
  so unauthenticated hints cannot hide valid bindings or subkey revocations.
- **`subkey_binding_order`** provides a deterministic, packet-order-independent
  tie-breaker for same-second bindings mirroring `direct_signature_order`:
  higher creation time wins; on ties, finite shorter key lifetimes and
  conservative (fewer) capability flags win. An authenticated signed-content
  digest breaks remaining ties, and equivalent signed-content copies are
  searched together for an unhashed back-signature.
- **`live_verified_subkey_binding_at`** filters verified bindings by
  `binding_hash_allowed` and `is_signature_live_at(sig, at)` (half-open
  `[created, created + sig_expiry)`).
- **`most_recent_verified_subkey_binding`** prefers the latest live binding at
  `now` and falls back to the latest verified non-future binding
  (`created <= now`) only when all bindings have expired. Future-dated
  bindings are never selected.
- **`PolicyVerifyBudget`** shares a 1,024-attempt outer `SubkeyBinding` limit,
  a separate 32-attempt embedded back-signature limit, a 1,024-attempt
  primary and subkey revocation limit, a 1,024-attempt primary signing-policy
  limit, and a 512-attempt data-signature limit across all candidate subkeys
  and co-signatures in one operation. The binding selector verifies eligible
  packets newest first and fails closed at the limit. Message verification
  caches primary and subkey revocation results and
  primary signing policy by timestamp across co-signatures. Verification inside
  encrypted messages uses certificate content and subkey fingerprint as the
  cache key.
- **Usability split:**
  - New operations (`allow_expired = false`: encryption, signing, SSH,
    available-subkey listing, card upload) require
    `live_verified_subkey_binding_at(..., now)` so expired or future-dated
    bindings cannot authorize new operations or override an earlier live
    binding.
  - Historical decryption, `allow_expired = true` inspection, VKS lookup
    refresh, keystore indexing, and owner-authorized renewal continue to use
    `most_recent_verified_subkey_binding` so expired keys remain decryptable
    and renewable.
- **`can_subkey_sign_at_budgeted`** checks the binding live at the data
  signature's creation time, including the binding's `KeyExpirationTime`
  measured from the subkey packet's creation. Software and card renewal retain
  older binding packets, so a newer Sign binding cannot authorize an older
  signature that was made under an authentication-only or expired binding.
  Renewals use a creation time strictly after the selected prior binding,
  making the new lifetime effective even when renewal starts in the same
  clock second. An explicit expiry update may still retire a subkey by setting
  its key expiration in the past.

### 2. Data-signature liveness across all verification paths

`verification_scope(key, sig)` enforces `is_signature_live_at(sig, now)`
before authorizing either primary or subkey verification. Because detached,
cleartext, inline, `decrypt_and_verify`, and `decrypt_and_verify_on_card` all
route through `verification_scope`, expired and future-dated data signatures
(and signatures missing `SignatureCreationTime`) are rejected uniformly.

### 3. Revoked V4 User ID exclusion

`verified_uid_states_at` groups verified certifications and revocations by raw
UID bytes across **all** `SignedUser` packets. A revocation at or after the
latest certification disables that UID; a strictly newer self-certification
re-activates it. Undated verified revocations take precedence. Same-second
certification ties use `uid_self_cert_order` conservatively. Primary signing
and certification flags, parsed UID metadata, network email matching, and
Autocrypt export use this state. A reactivated UID has no current revocation
time. New UID preferences and flags come from a live non-revoked UID when
available. Software and card primary-expiry renewal leave revoked UIDs
unchanged and use the grouped live certification as the template for each
packet with a verified self-certification.
Packets without their own verified self-certification are preserved by both
software and card renewal. Card data signing requires the primary Sign flag;
the Certify flag remains valid for key maintenance. Keystore import and schema
v9 choose a display UID from currently live verified self-certifications,
preferring a live primary claim and excluding revoked first packets. Schema
v10 refreshes the same cache for stores already upgraded to the earlier v9.

`v4_expiry_windows` ends each UID certification window at the first verified
revocation at or after its creation, including revocations on a separate UID
packet. User Attribute windows follow the same rule across duplicate attribute
packets. A newer certification starts a new window. This prevents a revoked
sole UID with an explicit future key expiry from continuing to authorize
encryption or signing-subkey use. Keystore schema v9 rebuilds stored V4 expiry
windows and V4/V6 subkey indexes under the current policy, clearing stale
static expiry values for parseable keys.

### 4. Bounded decompression across software and smartcard paths

In `src/internal/helpers.rs`:

- **`decompress_message_bounded`** unwraps nested OpenPGP Compressed Data
  packets up to `MAX_COMPRESSION_LAYERS = 8`, rejecting deeper nesting with
  `Error::InvalidInput`. Each decoded layer is limited to 64 MiB and scanned
  for at most 512 signature packets and 4,096 total packets before rPGP parses
  and retains metadata. A bounded streaming scan then consumes allowed trailing
  packets in every enclosing reader, rejects unexpected packets, and validates
  SEIPD v2 final authentication tags before the decoded bytes are reparsed.
- **`check_message_input_metadata`** applies the same signature-packet count
  to outer binary and armored inline messages before parsing.
- **`MAX_DECOMPRESSED_MESSAGE_BYTES = 64 MiB`** caps decompressed payload
  expansion (matching the network response limit in `src/network.rs`).
  `message_payload_limit(was_compressed, input_len)` applies the 64 MiB cap
  for compressed inputs while allowing uncompressed inputs already resident in
  memory (`input_len.max(64 MiB)`).
- **`read_message_bounded`** uses `std::io::Read::take(max_bytes + 1)` across
  `decrypt_with_key`, `decrypt_and_verify`, `decrypt_bytes_on_card`,
  `decrypt_and_verify_on_card`, and `verify_inline_signed`.
- **`drain_message_bounded`** drains inline messages through an 8 KiB stack
  buffer for `verify_bytes` so boolean verification avoids buffering up to
  64 MiB in memory while enforcing the same limit.

### 5. Multi-signature inline verification

`verify_inline_message` iterates `0..reader.num_signatures()?`, calling
`reader.signature(index)?` and `message.verify_nested_explicit(index, ...)`
with shared back-signature and data-signature attempt budgets across all
signatures and candidate subkeys, achieving parity with
`decrypt::inspect_inner_signatures`.

### 6. V6-only enforcement for explicit SEIPD v2 APIs

`encrypt_bytes_to_multiple_seipd_v2` (and its wrappers `encrypt_bytes_v2` and
`encrypt_bytes_to_multiple_v2`) verifies `version == KeyVersion::V6` and
returns `Error::KeyVersionMismatch { existing: KeyVersion::V6, incoming: version }`
for non-V6 recipients.

### 7. Certification capability and subkey selector validation

- `certify_key` checks `can_secret_primary_certify` (both V4 and V6) in
  addition to primary liveness, and rejects revoked target certificates with
  `Error::KeyRevoked`.
- `normalize_subkey_fingerprint_selectors` and
  `subkey_matches_fingerprint_selector` (shared between
  `update_subkeys_expiry` and `update_subkeys_expiry_on_card`, validated
  before card I/O) accept only 16-hex-char long key IDs or full 40/64-hex-char
  fingerprints (ignoring whitespace and optional `0x` prefix). Both renewal
  paths reject revoked subkeys with `Error::KeyRevoked`.

## Consequences

### Positive

- Expired or future-dated subkey bindings and data signatures cannot silently
  pass policy or override live bindings across any verification, encryption,
  signing, SSH, or card path.
- Revoking a V4 certificate's only User ID removes its signing, certification,
  and expiry authority even across split duplicate UID packets.
- Small crafted compressed messages cannot trigger OOM crashes on software or
  smartcard decryption or inline verification.
- Co-signed inline messages work for every signer regardless of signature
  index, and explicit SEIPD v2 APIs enforce RFC 9580 packet-version pairing.
- Malformed or empty subkey selectors fail fast before mutating keys or
  touching smartcard hardware.

### Negative / Compatibility Notes

- Callers passing subkey selectors shorter than a 16-hex-character long key ID
  (such as 8-character short key IDs) to `update_subkeys_expiry` or
  `update_subkeys_expiry_on_card` now receive `Error::InvalidInput`.
- Callers calling `encrypt_bytes_v2` / `encrypt_bytes_to_multiple_v2` /
  `encrypt_bytes_to_multiple_seipd_v2` with V4 keys now receive
  `Error::KeyVersionMismatch` (use `encrypt_bytes` /
  `encrypt_bytes_to_multiple` for automatic V4/V6 dispatch).
- Compressed OpenPGP messages whose uncompressed payload exceeds 64 MiB are
  rejected with `Error::InvalidInput`.
- Classical weak hashes (MD5, SHA-1, RIPEMD-160) remain accepted intentionally
  for legacy compatibility; only RFC 9980 PQC bindings enforce digest strength.

## References

- RFC 4880 §5.2.3.10, §5.2.3.26; RFC 9580 §5.1.2, §5.2.3.18, §5.2.3.34, §5.3.2
- [ADR 0001: RFC 4880 Latest Self-Signature Wins](0001-rfc4880-latest-self-signature-wins.md)
- [ADR 0003: V6 (RFC 9580) Key Support](0003-v6-key-support.md)
- [ADR 0004: Verified Revocation Signatures](0004-verified-revocation-signatures.md)
- [ADR 0007: V6 Direct-Key Signatures](0007-v6-direct-key-signatures.md)
- [ADR 0009: Hardened Key-Merge Verification](0009-hardened-key-merge-verification.md)
- Regression suite: `tests/policy_verification_hardening_tests.rs`
