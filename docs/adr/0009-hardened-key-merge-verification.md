# ADR 0009: Hardened Key-Merge Verification, Unhashed Sanitization, and Resource Bounds

## Status

Accepted

## Date

2026-12-23

## Context

[ADR 0002](0002-key-merge-semantics.md) introduced the single secret-aware
`merge_keys(key_data, update_data)` entry point, and
[ADR 0008](0008-preserve-revocations-during-key-merges.md) strengthened
signature deduplication so damaged revocations cannot shadow valid ones.

A security audit of `src/keyring.rs` against the pinned `pgp 0.23.1` (`rpgp`)
implementation identified seven defects in how `merge_keys`,
`merge_public_key`, `merge_secret_key`, and `merge_unhashed` handled
untrusted update certificates:

1. **Asymmetric verification in `(public, secret)` merges (KM-1).**
   OpenPGP primary fingerprints hash only public key parameters, never secret
   key material. In the `(false, true)` arm of `merge_keys`, the incoming TSK
   became the base `SignedSecretKey` verbatim without verifying any of its
   `secret_subkeys` bindings, and a stub-only or empty-encrypted TSK could
   flip a stored public key to `is_secret = true`. Primary keys were also
   matched only by hex fingerprint rather than full public-key parameters.

2. **Unverified packet admission in public and secret merges (KM-2).**
   `merge_public_subkeys`, the `src_pub_subkeys` loop in `merge_secret_key`,
   and `merge_details` appended incoming public subkeys, User IDs, User
   Attributes, direct-key signatures, and revocations without verifying them
   against the primary key. Downstream consumers — including `KeyStore` UID
   and subkey indexing, `KeyInfo.user_ids[].is_primary`, and card expiry
   renewal — were exposed to attacker-injected components.

3. **Positional unhashed subpacket insertion and back-signature shadowing
   (KM-3).** `merge_unhashed` inserted incoming unhashed subpackets at their
   source index via `unhashed_subpacket_insert(pos, sp)` and ignored errors.
   Because `rpgp`'s `Signature::embedded_signature()` returns the *first*
   `EmbeddedSignature` found in the unhashed area, prepending a bogus
   `EmbeddedSignature` at index 0 shadowed a legitimate unhashed back-signature
   (RFC 4880 §5.2.3.26), breaking `verify_bindings`, `update_subkeys_expiry`,
   and VKS subkey lookups. Arbitrary unhashed `IssuerFingerprint`,
   `IssuerKeyId`, and security-critical subpackets could also be injected, and
   `pos > target.len()` silently dropped valid trailing subpackets.

4. **All-or-nothing `SignedSecretSubKey::verify_bindings` (KM-4).**
   `rpgp`'s `verify_bindings` fails if *any* signature on a subkey fails to
   verify, so a single corrupted or forged extra signature caused a legitimate
   incoming secret subkey to be dropped. Conversely, a subkey with only a
   `SubkeyRevocation` and no `SubkeyBinding` passed `verify_bindings`, and
   `verify_bindings` did not enforce RFC 9980 §7.2 (`binding_hash_allowed`)
   for classical primaries binding composite PQC subkeys.

5. **Unbounded merge growth and CPU amplification (KM-5).**
   No caps bounded incoming UIDs, User Attributes, subkeys, signatures per
   component, or unhashed subpackets per signature, enabling certificate
   flooding and quadratic merge / repeated signature-verification DoS.

6. **Duplicate component split and GNU dummy stubs (KM-6).**
   Pre-existing duplicate UIDs, duplicate subkeys, or subkeys present in both
   `public_subkeys` and `secret_subkeys` were never canonicalized. In
   `(secret, secret)` merges, keeping `orig`'s secret packet unconditionally
   prevented upgrading a GNU dummy stub (`S2K` type 101, `"GNU"` payload —
   e.g. offline primaries from `gpg --export-secret-subkeys` or smart-card
   stubs) when real secret material arrived in `update`.

7. **Double parsing and `eprintln!` in library code (KM-7).**
   Secret inputs were parsed twice (`parse_key` then `parse_secret_key`), and
   warnings were written directly to `stderr` via `eprintln!` instead of
   `log::warn!`.

## Decision

We retain the **single public entry point**
`merge_keys(key_data: &[u8], update_data: &[u8]) -> Result<Zeroizing<Vec<u8>>>`
(preserving API compatibility with ADR 0002) and harden all four dispatch
branches plus the internal `merge_public_key` helper used by WKD and DANE.

### 1. Single-pass parsing and exact primary key matching

`merge_keys` parses each input once into `ParsedKey::Public | ParsedKey::Secret`.
Before merging, both primaries must match on:

1. `KeyVersion` (`Error::KeyVersionMismatch` on mismatch, per ADR 0003),
2. primary fingerprint (`Error::InvalidInput` on mismatch, per ADR 0002), and
3. full primary public-key parameters (`version`, `algorithm`, `created_at`,
   `legacy_v3_expiration_days`, `public_params`), providing defense-in-depth
   against V4 SHA-1 fingerprint collisions.

### 2. Symmetric verification across `(public, secret)` and all other branches

In `(ParsedKey::Public(orig_pub), ParsedKey::Secret(update_sec))`:

- `orig_pub` is canonicalized and kept as the base for `details` and
  `public_subkeys`, combined with `update_sec.primary_key` and an empty
  `secret_subkeys` vector.
- All components of `update_sec` (`details`, `public_subkeys`, and
  `secret_subkeys`) are then routed through `merge_secret_key`, applying the
  exact same cryptographic verification as `(secret, secret)`.
- If the resulting `SignedSecretKey` carries **no usable secret material** on
  either the primary key or any surviving verified secret subkey (e.g., only
  GNU dummy stubs or empty encrypted secret payloads), `merge_keys` refuses
  to promote the key to secret and serializes the merged public key instead.
  Legitimate offline-primary TSKs (GNU dummy primary + at least one real
  verified secret subkey) continue to upgrade as expected.

**Trust-boundary note:** Because OpenPGP encrypts secret key packets under a
passphrase not supplied to `merge_keys`, no single-entry-point merge without
a passphrase can prove possession of a passphrase-locked incoming secret key.
Callers merging updates from untrusted remote sources where a public key must
never upgrade to secret should strip secret packets first (as `network.rs`
already does by parsing `SignedPublicKey`).

### 3. Cryptographic admission rules for incoming components and signatures

All incoming components and signatures in `merge_public_key` and
`merge_secret_key` are filtered against the primary public key:

- **Direct-key signatures (0x1F):** admit only signatures that verify via
  `verify_key(primary)`.
- **Primary revocations (0x20):** admit only signatures that verify via
  `verify_key(primary)`.
- **User IDs and User Attributes:**
  - A *new* UID or User Attribute is admitted only if it carries at least one
    cryptographically verified self-certification (`0x10..=0x13`).
  - `CertRevocation` (0x30) signatures are admitted only when
    `verify_certification(primary, ...)` succeeds.
  - Self-certifications are admitted when `verify_certification` succeeds;
    forged certifications claiming the primary as issuer or carrying no
    issuer metadata are dropped.
  - Third-party certifications (types `0x10..=0x13` with a non-primary
    issuer) are preserved on verified UIDs / User Attributes. When a
    duplicate-signature group has no hashed primary issuer, issuer hints are
    inspected across all copies in the group so a damaged earlier duplicate
    carrying the primary's unhashed issuer cannot cause order-dependent
    rejection of a valid legacy V4 third-party certification.
- **Public and secret subkeys:**
  - Must match the primary key's `KeyVersion` (RFC 9580 §10.1.1) and, when
    updating an existing subkey fingerprint, must match its public parameters.
  - Incoming signatures are verified individually (replacing all-or-nothing
    `verify_bindings`): each `SubkeyBinding` (0x18) must satisfy
    `binding_hash_allowed` (RFC 9980 §7.2), `verify_subkey_binding`, and —
    when `key_flags().sign()` is set — carry at least one cryptographically
    verified primary-key binding back-signature (`0x19`) checked across all
    hashed and unhashed `EmbeddedSignature` subpackets (continuing cache
    lookups for cached-valid back-signatures even after verification budget
    exhaustion, and enforcing a shared per-lookup verification budget on
    untrusted VKS keyserver responses). Each `SubkeyRevocation` (0x28) must
    satisfy `verify_subkey_binding`.
  - At operation time, candidate selection checks the latest verified
    binding's required key flags before spending the embedded back-signature
    budget. RSA signing-only subkeys can pass an algorithm-level encryption
    check, but they must not consume the budget ahead of an eligible
    encryption or authentication subkey. This applies to software encryption,
    SSH authentication, key availability queries, and card upload selection.
  - A *new* public or secret subkey is admitted only if at least one verified
    `SubkeyBinding` survives filtering (a revocation-only subkey is not
    admitted as new). A single forged extra signature alongside a valid
    binding is stripped rather than causing the subkey to be dropped.

### 4. Append-only allowlisted unhashed subpacket merging and first-seen sanitization

Both duplicate-signature merging (`merge_unhashed`, using append-only
`unhashed_subpacket_push`) and first-seen signature admission
(`sanitize_incoming_unhashed`) enforce the same unhashed subpacket policy:

- **Back-signature protection:** `EmbeddedSignature` is accepted only on
  `SubkeyBinding` signatures after cached, budgeted
  `verify_primary_key_binding` succeeds, is prioritized ahead of optional
  metadata so stuffed optional subpackets cannot evict a required
  back-signature, and has its **own unauthenticated unhashed subpacket area
  sanitized and bounded** (keeping valid subkey issuers and allowlisted
  metadata while stripping nested `EmbeddedSignature`s and exempting only the
  raw cryptographic signature material needed for large PQC algorithms such as
  SLH-DSA from the 16-KiB per-subpacket metadata cap). Any invalid unhashed
  `EmbeddedSignature` on either `orig` or `update` is stripped so both merge
  orders recover the valid back-signature.
  Software and card subkey expiry renewal use the same inner sanitizer before
  moving a verified back-signature into the new binding's hashed area. Their
  shared verification budget caches by signed content, so unauthenticated
  inner metadata variants do not consume additional verification attempts.
  The sanitizer also respects the remaining V4 hashed-area space after
  preserving the renewal's other hashed metadata.
- **Issuer spoofing protection:** On verified self-signatures, subkey
  signatures, back-signatures, and third-party certifications with a hashed
  issuer, `IssuerFingerprint` and `IssuerKeyId` are only kept/added when
  absent (at most one per kind) and consistent with the authenticated signer.
  On legacy V4 third-party certifications carrying *no* hashed issuer subpackets,
  conflicting primary issuers are stripped while up to 8 distinct non-primary
  unhashed issuer hints per kind (`IssuerFingerprint` and `IssuerKeyId`) are
  retained across sanitization and duplicate merging so a wrong non-primary
  hint on an earlier duplicate cannot break `rpgp`'s `match_identity()` for
  the genuine signer.
- **Allowlist & cumulative byte limits:** Only benign unhashed metadata
  (`PolicyURI`, `PreferredKeyServer`, `Notation`, `SignersUserID`, plus
  validated issuer and back-signature subpackets above) is retained;
  security-critical subpackets (`KeyFlags`, `KeyExpirationTime`,
  `SignatureCreationTime`, `IsPrimary`, `RevocationKey`, etc.) are stripped
  from the unhashed area. Both sanitization and duplicate merging enforce a
  version-specific cumulative unhashed-area byte cap (`u16::MAX` = 65,535 bytes
  for V4 so V4 serialization never overflows its 16-bit length field; 512 KiB
  for V6), evicting trailing optional metadata before essential subpackets.
  Verified revocations are always admitted even when their optional unhashed
  metadata must be trimmed.

### 5. Resource caps with uncapped verified revocations

Incoming components and signatures are bounded to prevent certificate
flooding:

For duplicate UID and subkey signatures, the merge builds one membership
index for each stored unhashed area and batches metadata from every copy
into one sanitized merge. An oversized stored signature therefore does not
trigger a new index build for every duplicate copy, including copies with
disallowed unhashed metadata.

- Max UIDs per key: `256`
- Max User Attributes per key: `64` (grouped in O(N) via serialized-content
  digest indexing)
- Max subkeys per key: `256`
- Max self-signatures per component: `512`
- Max third-party certifications per UID / User Attribute: `4,096` (counted
  independently of self-signatures so heavily cross-signed keys such as Linux
  kernel developers and keysigning-party certificates with >1,000 third-party
  signatures are preserved)
- Max non-revocation verification attempts: `1,024` per component and `4,096`
  shared across an entire merge (covering direct-key signatures, UID/User
  Attribute certifications, stored candidate-self recounts, subkey bindings,
  and embedded back-signatures even across rejected components). Stored
  certifications that clearly identify a non-primary signer (hashed or
  unhashed-only legacy V4) are partitioned in O(M) without verification so
  self-signature updates (such as expiry renewals) on heavily cross-signed
  keys (>1,000 legacy third-party certifications) never exhaust the
  verification budget just to recount third-party certifications.
- Max unhashed subpackets per signature: `32` (max `16 KiB` per optional
  subpacket; cumulative max `65,535` bytes for V4 and `512 KiB` for V6)

Verified self-revocations (`KeyRevocation`, `SubkeyRevocation`,
`CertRevocation`) **bypass all signature caps and non-revocation verification
budgets**, preserving ADR 0008's guarantee that a valid revocation can never be
crowded out by a flood of forged components, third-party certifications, or
bindings. During subkey promotion from `public_subkeys` to `secret_subkeys`,
already-stored `prior_sigs` are preserved first so the cap applies only to
incoming additions, and if promotion fails (for example, when an existing
public signing subkey lacks a valid back-signature), filtered signature changes
including verified `SubkeyRevocation`s are written back to the existing public
subkey before rejecting promotion. Incoming duplicate UIDs, User Attributes,
and duplicate signatures sharing identical signed content are collapsed before
verification so repeated component packets do not trigger redundant
cryptographic checks.

### 6. Canonicalization and GNU dummy stub upgrades

Before merging, `orig` is canonicalized to collapse duplicate UIDs, duplicate
User Attributes, duplicate subkeys, and any subkey duplicated across both
`public_subkeys` and `secret_subkeys`. When matching secret packets exist on
both sides in `(secret, secret)` merges, real secret material replaces a GNU
dummy stub (or empty encrypted payload), while a stub never overwrites real
secret material.

### 7. Structured logging

Library warnings in `src/keyring.rs` use `log::warn!` instead of `eprintln!`.

## Consequences

### Positive

- Preserves the single `merge_keys` entry point and zero breaking API changes
  for existing callers.
- Closes unverified secret-subkey injection in `(public, secret)` merges and
  unverified public-subkey / UID / revocation injection across all branches.
- Eliminates unhashed `EmbeddedSignature` back-signature shadowing in both
  merge orders and prevents silent subpacket loss when source indices exceed
  target length.
- Prevents a single extra corrupted/forged signature from dropping a valid
  incoming secret subkey, while enforcing RFC 9980 §7.2 hash rules.
- Bounds memory and verification-CPU amplification without ever allowing
  third-party certification floods to suppress verified revocations.
- Enables clean upgrades from `gpg --export-secret-subkeys` / card stubs when
  full secret backups are merged.

### Negative / Trade-offs

- Merge performs additional public-key verifications proportional to the
  incoming update's signatures (bounded by the new caps).
- Because `merge_keys` remains a single secret-aware entry point without a
  passphrase parameter, callers ingesting untrusted remote updates that must
  never upgrade a public key to secret still need to parse/strip to public
  key bytes beforehand.
- Third-party designated-revoker signatures continue to be dropped on merge,
  consistent with ADR 0004.

## Alternatives Considered

### Split `merge_keys` into `merge_public_keys` and `merge_secret_keys`

Mirrors Sequoia (`Cert::merge_public` / `Cert::merge_public_and_secret`) and
would prevent accidental public→secret upgrades at the type level. Deferred
to keep the single public `merge_keys` entry point requested by downstream
consumers; the internal `merge_public_key` already enforces public-only
merging for WKD and DANE.

## References

- [ADR 0002](0002-key-merge-semantics.md): Secret-Key-Aware OpenPGP Key Merging
- [ADR 0003](0003-v6-key-support.md): V6 (RFC 9580) Key Support
- [ADR 0004](0004-verified-revocation-signatures.md): Cryptographic Verification of Revocation Signatures
- [ADR 0006](0006-rfc9980-software-key-suites.md): RFC 9980 Software Key Suites
- [ADR 0007](0007-v6-direct-key-signatures.md): Verify V6 Direct-Key Signatures Before Using Keys
- [ADR 0008](0008-preserve-revocations-during-key-merges.md): Preserve Revocations During Key Merges
- [ADR 0010](0010-canonical-key-merge-and-rpgpie-alignment.md): Canonical Key-Merge Pipeline, V4 Unhashed-Issuer Resilience, and Alignment with `rpgpie`
- RFC 4880 §5.2.3.26 / RFC 9580 §5.2.3.34: Embedded Primary Key Binding Signatures
- RFC 9980 §7.2: Hash Algorithm Requirements for Post-Quantum Bindings
