# ADR 0010: Canonical Key-Merge Pipeline, V4 Unhashed-Issuer Resilience, and Alignment with `rpgpie`

## Status

Accepted

## Date

2026-12-24

## Context

`wecanencrypt::merge_keys` (and its internal public-only counterpart
`merge_public_key`) evolved across three prior decisions:

- [ADR 0002](0002-key-merge-semantics.md): single secret-aware `merge_keys`
  dispatch matrix across all four `(public|secret, public|secret)` branches.
- [ADR 0008](0008-preserve-revocations-during-key-merges.md): deduplicating
  signatures by full signed content (`same_signed_content`) rather than raw
  signature bytes alone so a damaged hashed subpacket cannot shadow a valid
  revocation.
- [ADR 0009](0009-hardened-key-merge-verification.md): merge-time
  cryptographic verification, append-only allowlisted unhashed subpacket
  merging, GNU dummy stub upgrades, and per-certificate / per-component
  resource bounds with uncapped verified revocations.

A follow-up audit comparing `src/keyring.rs` against `rpgpie` (`src/merge.rs`,
`src/signature.rs`, `src/util.rs`, `src/checked.rs`) and exercising adversarial
V4 and split-packet certificates identified seven defects where merge-time
verification, capping, or canonicalization either lost legitimate OpenPGP data
or diverged unsafely from canonical merge semantics:

1. **Tampered V4 unhashed issuers hid valid key and component signatures.**
   Older V4 signatures often carry `IssuerKeyId` (and optionally
   `IssuerFingerprint`) *only* in the unhashed subpacket area. In `pgp 0.23.1`
   (`rpgp`), `Signature::verify_key` and `Signature::verify_certification` call
   `match_identity()` across *both* hashed and unhashed subpackets. Replacing
   an unhashed `IssuerKeyId` with a non-matching key ID caused `verify_key` and
   `verify_certification` to fail even though the cryptographic signature over
   the hashed area remained valid:
   - If a damaged duplicate preceded the valid copy in `update`,
     `group_by_signed_content` chose the damaged copy as the representative and
     dropped valid direct signatures, key revocations, and UID / User Attribute
     revocations (or misclassified self-certifications as third-party).
   - If a damaged copy was already stored in `orig`, `merge_unhashed` saw an
     existing `IssuerKeyId` slot (`has_issuer_kid == true`), refused to append
     the valid issuer from `update`, and never stripped the bogus unhashed
     issuer.
2. **Canonicalization capped already-stored duplicate subkey bindings.**
   `canonicalize_public_subkeys` and `canonicalize_secret_key` folded duplicate
   already-stored subkey entries through `merge_subkey_signatures`, which
   enforces `MAX_SELF_SIGNATURES_PER_COMPONENT` (512). A stored certificate
   split across two subkey packets holding 512 older bindings and a 513th newer
   binding lost the 513th stored binding during canonicalization, violating ADR
   0009's rule that caps apply only to *incoming* additions.
3. **Single-pass `merge_unhashed` let optional metadata block back-signatures.**
   While `sanitize_incoming_unhashed` used two-pass priority for first-seen
   signatures, `merge_unhashed` iterated `source.unhashed_subpackets` in a
   single pass and stopped at `MAX_UNHASHED_SUBPACKETS_PER_SIG` (32). When an
   existing signing-subkey binding lacked its back-signature (with either 0 or
   32 stored `PolicyURI`s) and an incoming duplicate placed 32+ optional
   `PolicyURI`s ahead of the valid `EmbeddedSignature`, the back-signature was
   never merged.
4. **Un-grouped incoming subkey packets could drop verified revocations.**
   Unlike incoming UIDs and User Attributes (which were grouped before
   verification), incoming `public_subkeys` and `secret_subkeys` were processed
   packet-by-packet. If an incoming update split a new subkey across two
   packets — a verified `SubkeyRevocation` first (or in `public_subkeys`) and a
   verified `SubkeyBinding` second (or in `secret_subkeys`) — the revocation
   packet failed `!has_subkey_binding` and was dropped before the binding
   admitted the subkey as unrevoked.
5. **Within-component duplicate signatures in `orig` were not canonicalized.**
   `rpgpie::util::canonicalize` deduplicates duplicate signatures inside every
   component (`revocation_signatures`, `direct_signatures`, subkeys, UIDs, and
   User Attributes). `wecanencrypt` only collapsed duplicate component packets
   and left duplicate signatures within a single component unmerged.
6. **`canonicalize_details` folded stored duplicate UIDs/User Attributes as
   `ThirdParty`.** Folding duplicate stored UIDs without checking `primary`
   prevented repairing bogus unhashed issuers on stored duplicate
   self-signatures.
7. **`merge_public_key` lacked a primary key match guard.** Unlike
   `rpgpie::Certificate::merge_cert` (which guards `orig.fingerprint() !=
   update.fingerprint()`), `merge_public_key` relied entirely on callers (such
   as `src/network.rs`) to verify primary key equality.

## Decision

We standardize `src/keyring.rs` on a six-stage merge pipeline that preserves
all security properties of ADRs 0002, 0008, and 0009 while closing every
correctness gap identified against `rpgpie`.

### Merge Pipeline Overview

```
key_data, update_data
  │
  ▼  Stage 1: Parse & Primary Identity Guard
  ├─ Single-pass parse into ParsedKey::{Public, Secret}
  ├─ Require matching KeyVersion (Error::KeyVersionMismatch)
  ├─ Require matching primary fingerprint (Error::InvalidInput)
  └─ Require exact primary key_material_matches (Error::InvalidInput)
     (merge_public_key repeats key_material_matches as defense-in-depth)
  │
  ▼  Stage 2: Dispatch & Base Setup
  ├─ (Public, Public) → merge_public_key
  ├─ (Secret, Public) → merge_secret_key(orig, Public(update))
  ├─ (Public, Secret) → canonicalize orig_pub, seed SignedSecretKey with
  │                     update.primary_key + orig_pub details/public_subkeys,
  │                     route ALL of update through merge_secret_key;
  │                     downgrade back to public bytes if no usable secret
  │                     material survives on primary or any secret subkey
  └─ (Secret, Secret) → merge_secret_key(orig, Secret(update))
  │
  ▼  Stage 3: Uncapped Canonicalization of `orig` (aligns with rpgpie)
  ├─ Collapse duplicate UIDs, User Attributes, public subkeys, secret subkeys
  ├─ Fold public_subkeys already present in secret_subkeys into secret_subkeys
  ├─ Prefer usable secret packets over GNU dummy stubs
  └─ Deduplicate within-component duplicate signatures (same_signed_content)
     merging safe unhashed subpackets with NO incoming count caps applied
  │
  ▼  Stage 4: Key Details Merge (`merge_details`)
  ├─ Direct-key signatures (0x1F) & Key revocations (0x20):
  │   group by same_signed_content → verify ignoring unhashed issuers →
  │   repair damaged stored matches or admit verified new (revocations uncapped)
  └─ User IDs & User Attributes:
      collapse duplicate incoming components → group sigs by same_signed_content
      → skip re-verifying unchanged stored sigs → repair damaged stored self-sigs
      → classify new sigs (self-cert / self-revocation / third-party) →
      admit new components only with >= 1 verified self-cert (revocations uncapped)
  │
  ▼  Stage 5: Unified Subkey Grouping & Admission
  ├─ Reject version mismatches (RFC 9580 §10.1.1) and param mismatches
  ├─ Group all incoming public_subkeys + secret_subkeys by fingerprint
  │   (combining split revocation + binding packets, preferring usable secret)
  ├─ Group incoming subkey signatures by same_signed_content, sanitize and
  │   combine unhashed subpackets BEFORE checking signing-subkey back-signatures
  ├─ Verify SubkeyBinding (RFC 9980 hash policy + primary verify + back-sig)
  │   and SubkeyRevocation individually
  └─ Update existing subkey, promote public → secret (retaining all prior_sigs
      before capping incoming additions), or admit new subkey iff >= 1 verified
      SubkeyBinding survives and subkey cap allows (revocations uncapped)
  │
  ▼  Stage 6: Two-Pass Append-Only Unhashed Merge (`merge_unhashed`)
  ├─ Strip bogus unhashed issuers (on PrimarySelf/Subkey) and invalid unhashed
  │   EmbeddedSignature (on SubkeyBinding) from target
  ├─ Pass 1 (essential): admit verified EmbeddedSignature (exempt from 16 KiB
  │   limit for PQC) and valid missing IssuerFingerprint / IssuerKeyId,
  │   evicting trailing non-essential target subpackets if needed to stay <= 32
  └─ Pass 2 (optional): append allowlisted benign metadata (PolicyURI,
      PreferredKeyServer, Notation, SignersUserID, <= 16 KiB) while len < 32
```

### Detailed Rules

#### 1. V4 Unhashed-Issuer Resilience

Helper functions `verify_key_self_sig` and `verify_component_certification`
check whether `sig` carries any *unhashed* `IssuerFingerprint` or `IssuerKeyId`
subpacket that does not match `primary`. When none is present (the common case,
including all V6 signatures and clean V4 signatures), verification runs directly
without cloning. When a mismatched unhashed issuer is present, verification
runs on a temporary clone with only the mismatched *unhashed* issuer subpackets
removed:

- Hashed issuer subpackets are never modified.
- Full cryptographic verification against `primary` is always performed, so a
  forged or third-party signature still fails and its original packet is never
  mutated.
- Once verified as a primary self-signature or revocation, both
  `sanitize_incoming_unhashed` and `merge_unhashed` strip any non-matching
  unhashed issuer subpackets and admit `primary`'s valid issuer subpacket from
  any matching duplicate, ensuring downstream `verify_key` /
  `verify_certification` calls succeed.

#### 2. Uncapped Canonicalization of Stored Data

`canonicalize_public_key` and `canonicalize_secret_key` fold duplicate stored
components and run within-component signature deduplication
(`dedup_key_signatures`, `dedup_component_signatures`,
`dedup_subkey_signatures`) without enforcing `MAX_SELF_SIGNATURES_PER_COMPONENT`
or `MAX_THIRD_PARTY_CERTS_PER_COMPONENT`. Already-stored bindings (even beyond
512) are never dropped, while within-component duplicate signatures are unified
just like `rpgpie::util::canonicalize`. When `orig` contains no duplicate
signatures, `dedup_component_signatures` performs zero cryptographic
verifications; when duplicates exist, each retained signature's self-signature
classification is cached per signed content and canonicalization uses its own
bounded `MergeVerifyBudget` separate from incoming update verification so
stored duplicates can never starve admission of valid incoming components.

#### 3. Two-Pass Priority, Inner Back-Signature Sanitization, and Cumulative Byte Limits in `merge_unhashed`

`merge_unhashed` matches the two-pass priority policy of
`sanitize_incoming_unhashed` and enforces both the 32-subpacket count cap and a
version-specific cumulative unhashed-area byte limit (`u16::MAX` = 65,535 bytes
for V4 signatures so `rpgp` V4 serialization never overflows its 16-bit length
field; 512 KiB for V6):

1. Clean invalid unhashed back-signatures (on `SubkeyBinding`, using the shared
   back-signature cache/budget and leaving already-stored uncached
   back-signatures untouched if budget is exhausted), sanitize any bloated
   stored back-signatures, and strip non-matching unhashed issuers (on
   `PrimarySelf` / `Subkey`) or conflicting third-party unhashed issuers from
   `target` using O(N) tail-pop rebuilds (never quadratic interior vector
   removals). When classification of an already-stored signature cannot run
   because the non-revocation budget is exhausted, the stored signature is
   preserved completely untouched rather than being misclassified as
   `ThirdParty`.
2. **Pass 1:** Collect essential subpackets from `source` (verified
   `EmbeddedSignature` on `SubkeyBinding`, deduplicated by `same_signed_content`
   with its own unauthenticated unhashed area sanitized and bounded so only raw
   cryptographic signature material for PQC is exempt from the 16-KiB limit;
   plus valid `IssuerFingerprint` / `IssuerKeyId` hints — at most 1 per missing
   kind when an authenticated signer is known, or up to 8 distinct non-primary
   hints per kind on unhashed-only legacy V4 third-party certifications so an
   earlier duplicate with a wrong non-primary issuer cannot hide the genuine
   signer from `rpgp`'s `match_identity()`). If pushing an essential subpacket
   would exceed either `MAX_UNHASHED_SUBPACKETS_PER_SIG` (32) or the
   version-specific cumulative byte cap, evict trailing non-essential
   subpackets from `target` first.
3. **Pass 2:** Append allowlisted optional metadata (`PolicyURI`,
   `PreferredKeyServer`, `Notation`, `SignersUserID`, each `<= 16 KiB`) only
   while both `target.unhashed_subpackets.len() < 32` and cumulative serialized
   length stays within the version-specific byte cap.

#### 4. Unified Incoming Subkey Grouping, O(N) Indexing, & Shared Verification Budgets

Both `merge_public_subkeys` and `merge_secret_key` group incoming subkey
packets by fingerprint in O(N) (`HashMap<Fingerprint, usize>`) before filtering
signatures, and incoming User Attributes are grouped and matched in O(N) via a
serialized-content SHA-256 digest index (`UserAttributeIndex`, confirming exact
`PartialEq` equality on bucket hits and skipping brand-new attributes
immediately when `MAX_USER_ATTRIBUTES_PER_KEY` is already reached):

- In `merge_secret_key`, incoming `public_subkeys` and `secret_subkeys` are
  merged into a single `GroupedIncomingSubkey` list per fingerprint, preferring
  usable secret key material over GNU dummy stubs and rejecting public-parameter
  mismatches. When promotion of an existing public subkey to `secret_subkeys`
  fails (for example, because its signing binding lacks a valid back-signature),
  filtered signature changes—including verified `SubkeyRevocation`s—are written
  back to the existing public subkey before rejecting promotion.
- Signature grouping (`group_by_signed_content`) and lookup against stored
  signatures use `SignedContentIndex`, keyed by a SHA-256 digest of every
  field compared by `same_signed_content` (confirmed with exact
  `same_signed_content` equality on bucket hits). This eliminates quadratic
  `O(N^2)` signature-comparison amplification across all components.
- For already-existing subkeys (`merge_into_existing_subkey`), incoming groups
  matching a stored signature skip outer `verify_subkey_binding` calls (0 outer
  verifications on unchanged repeats) while still merging safe unhashed
  metadata and cryptographically verifying any incoming `EmbeddedSignature`
  back-signatures through a shared cache and verification budget
  (`MergeVerifyBudget`).
- Non-revocation cryptographic verification attempts (direct-key signatures,
  UID/User Attribute certifications, subkey bindings, and embedded
  back-signatures across sanitization, duplicate merging, and invalid-backsig
  stripping) are bounded by both
  `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_COMPONENT` (1,024) and a shared
  merge-wide `MAX_NON_REVOCATION_VERIFY_ATTEMPTS_PER_MERGE` (4,096) ceiling so
  arbitrarily many rejected forged components cannot bypass CPU bounds.
  Incoming primary-claiming certifications are verified ahead of legacy V4
  unhashed-only third-party certifications, and already-stored non-primary
  certifications are partitioned in O(M) without verification so self-signature
  updates (such as expiry renewals) on heavily cross-signed legacy keys do not
  exhaust the verification budget. New component count caps
  (`MAX_UIDS_PER_KEY`, `MAX_USER_ATTRIBUTES_PER_KEY`, `MAX_SUBKEYS_PER_KEY`)
  are checked *before* verifying signatures on unadmittable new components.
  Verified revocations (`KeyRevocation`, `SubkeyRevocation`, `CertRevocation`)
  remain completely independent of both admission caps and non-revocation
  verification budgets.
- As a result, a split update carrying a `SubkeyRevocation` on one subkey
  packet and a `SubkeyBinding` on another (or across `public_subkeys` and
  `secret_subkeys`) retains both the binding and the revocation, and flooding
  thousands of distinct forged components or non-revocation signatures cannot
  cause quadratic comparisons or unbounded public-key verification work.

#### 5. Primary Key Guard in `merge_public_key`

`merge_public_key` checks `key_material_matches(&orig.primary_key,
&update.primary_key)` and returns early with a `log::warn!` on mismatch,
protecting internal callers such as `src/network.rs` against accidental
cross-key merges.

### Comparison with `rpgpie`

| Behavior | `rpgpie` (`Certificate::merge` / `Tsk::merge`) | `wecanencrypt` (`merge_keys` / `merge_public_key`) | Rationale |
| --- | --- | --- | --- |
| Primary mismatch | Silently ignores mismatched cert (`merge_cert`) | `merge_keys` returns `KeyVersionMismatch` / `InvalidInput`; `merge_public_key` logs and returns | Explicit error for callers + defense-in-depth against V4 SHA-1 collisions |
| Secret key combinations | `pub+pub` (`Certificate::merge`) and `sec+pub` (`Tsk::merge`) | All 4 (`pub+pub`, `sec+pub`, `pub+sec`, `sec+sec`), GNU stub upgrades, stub-only upgrade refusal | Required for keystore re-import & backup reconciliation (ADR 0002, ADR 0009) |
| Signature deduplication key | `signature_bytes_eq` (raw signature bytes only) | `same_signed_content` (signature + digest prefix + type + alg + version + hashed subpackets) | Prevents damaged hashed subpackets from shadowing valid revocations (ADR 0008) |
| Cryptographic verification | Deferred to `Checked::new` (except bare revocations) | Verified on admission during merge (incl. RFC 9980 hash policy & back-sigs) | Prevents unverified components from entering keystore indexes or being selected (ADR 0009) |
| V4 tampered unhashed issuer | Unconditional unhashed merge lets `match_identity` find valid copy | Verified ignoring mismatched unhashed issuers; bogus unhashed issuers stripped and repaired | Preserves V4 compatibility without allowing unhashed issuer spoofing |
| Unhashed subpacket merge | Positional `unhashed_subpacket_insert(pos, sp)` (unbounded; `FIXME` on out-of-bounds) | Two-pass append-only allowlisted `unhashed_subpacket_push` (cap 32, 16 KiB optional; essential eviction) | Eliminates back-signature shadowing and out-of-bounds drops while keeping bounded size |
| Canonicalization | Deduplicates within-component duplicate signatures (no component dedup) | Collapses duplicate components *and* deduplicates within-component duplicate signatures (uncapped) | Order-independent canonical state without dropping stored bindings |
| Resource bounds | Unbounded | Caps incoming UIDs (256), UAs (64), subkeys (256), self-sigs (512), third-party certs (4,096); revocations uncapped | DoS protection against certificate flooding while preserving heavily cross-signed keys (>1,000 third-party certs) and revocations (ADR 0009) |
| Bare revocation certificate (`gpg --gen-revoke`) | Supported via `CertificateInfo::Revocation(Signature)` | Not accepted by `merge_keys` (returns `Error::Parse`) | Deliberate API boundary: `merge_keys` merges two transferable keys; standalone revocation import can be added separately if needed |

## Consequences

### Positive

- Valid V4 direct-key signatures, key revocations, and User ID / User Attribute
  certifications and revocations can no longer be hidden or left unverified by
  a tampered unhashed `IssuerKeyId` / `IssuerFingerprint`.
- Folding already-stored duplicate subkey packets preserves all stored bindings
  even past the 512 incoming cap.
- Repairing a signing subkey binding via a duplicate incoming packet preserves
  the verified back-signature even when optional metadata fills the 32-subpacket
  unhashed area on either side.
- Split incoming subkey packets (including revocation in `public_subkeys` and
  binding in `secret_subkeys`) can no longer drop a verified `SubkeyRevocation`.
- Within-component duplicate signatures in `orig` are canonicalized consistently
  with `rpgpie::util::canonicalize`.
- `merge_public_key` enforces primary key equality directly.

### Negative / Trade-offs

- Bare revocation certificates (`Packet::Signature` without a primary key
  packet) remain outside `merge_keys`; callers needing `gpg --gen-revoke`
  ingestion would need a dedicated helper or future extension.
- Extremely large keysigning-party certificates with more than 4,096
  third-party certifications per UID remain bounded at 4,096 incoming
  third-party certifications per component per ADR 0009 (while allowing kernel
  developers and other keys with 1,000+ third-party certifications).

## References

- [ADR 0002](0002-key-merge-semantics.md): Secret-Key-Aware OpenPGP Key Merging
- [ADR 0008](0008-preserve-revocations-during-key-merges.md): Preserve Revocations During Key Merges
- [ADR 0009](0009-hardened-key-merge-verification.md): Hardened Key-Merge Verification, Unhashed Sanitization, and Resource Bounds
- `rpgpie` `src/merge.rs`, `src/signature.rs`, `src/util.rs`, `src/checked.rs`
- `pgp` (`rpgp` 0.23.1) `Signature::match_identity`, `verify_key`, `verify_certification`
