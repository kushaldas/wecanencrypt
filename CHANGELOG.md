# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.20.1] - 2026-12-30

### Security

- Reject control characters in the `get_ssh_pubkey` comment with
  `Error::InvalidInput` (`F-15`). A line break in the comment, for example
  from an imported User ID, could add another key to an `authorized_keys`
  file. Callers that pass User IDs should remove control characters first.

### Added

- `verify_bytes_detached_signer` and `verify_bytes_cleartext_signer` return
  the fingerprint of the key that verified a signature. Callers no longer
  need to rely on issuer subpackets, which can name an unrelated key, to
  report or authorize a signer. Both apply the existing revocation, signature
  lifetime, signing capability, and back-signature checks. The cleartext
  function rejects other message types and text around the signed block.

## [0.20.0] - 2026-12-29

### Security

- Harden network key discovery (`F-09`, `F-10`):
  - Connect DANE UDP sockets to the target resolver address (binding IPv4 or
    IPv6 to match), validate transaction ID, `Response` message type, opcode,
    and question section on both UDP and TCP DNS answers, set EDNS0 `DO` and
    query `AD` bits, add TCP/UDP write timeouts, and bracket IPv6 resolver
    addresses properly from `/etc/resolv.conf`, `scutil`, and PowerShell.
  - Require direct HTTPS connections for WKD (`fetch_key_by_email`) and
    its redirects. Reject non-global IP literals and DNS answers containing
    non-global addresses. Connect using the checked addresses without a
    second lookup or a system proxy. Reject embedded credentials,
    `localhost`, and more than five redirects.
  - Require `https://` for remote VKS keyserver URLs (permitting plaintext
    `http://` only for loopback hosts such as `127.0.0.1`, `::1`, and
    `localhost`).
- Harden smart-card decryption (`F-08`), upload (`F-13`), multi-card selection
  (`F-14`), and PIN-retry error reporting (`F-20`):
  - Verify the RFC 4880/9580 2-byte session-key checksum in constant time for
    RSA and ECDH on-card decryption, pad short RSA MPI ciphertexts to the
    modulus width, wrap card-decrypted secrets in `Zeroizing`, and collapse
    ciphertext-dependent decryption errors to a uniform `"Decryption failed"`
    error to prevent RSA PKCS#1 v1.5 padding/checksum oracles while preserving
    PIN, reader, and resource-limit errors in both card decryption APIs.
  - Delegate native X25519 on-card session-key unwrapping to
    `pgp::crypto::x25519::derive_session_key` (fixing RFC 9580 §5.1.6 / §11.5
    HKDF IKM, AES-128-KW KEK length, and V6/V3 framing without a 2-byte
    checksum) and drop the unused `aes`, `aes-kw`, `hkdf`, and `digest`
    dependencies from the `card` feature.
  - Left-zero-pad short RSA CRT components during smart-card upload instead of
    underflowing `split_at`.
  - Select PC/SC smart cards by `ident` in a single pass via
    `Card::<Open>::open_by_ident` + `into_backend`, eliminating the two-pass
    enumeration TOCTOU race.
  - Report the card's remaining PIN retries and blocked status during PIN
    verification and updates to touch policy, cardholder name, and public
    key URL.
- Require a cryptographically verified embedded primary-key binding
  back-signature (type `0x19`, RFC 4880 §5.2.3.26 / RFC 9580 §5.2.3.34) on
  signing-capable subkey bindings across verification (`verify_*`,
  `decrypt_and_verify`), signing, SSH signing-key export, key parsing,
  subkey expiry renewal, card signing/upload, and keystore indexing, with a
  finite per-operation verification budget across all hashed and unhashed
  `EmbeddedSignature` subpackets. Bound outer subkey-binding verification with
  a separate shared attempt budget, including co-signed message scans.
- Harden `KeyStore` subkey indexing against cross-key subkey hijacking:
  migrate the `subkeys` table (schema v8, `20261224`) from global
  `subkey_fingerprint UNIQUE` to `UNIQUE(fingerprint, subkey_fingerprint)`
  with a dedicated `idx_subkeys_subkey_fingerprint` index, index only
  cryptographically verified subkey bindings (including signing
  back-signatures), repair/re-index existing stores on upgrade, and add
  `KeyStore::find_all_by_key_id` and `KeyStore::find_all_by_subkey_fingerprint`
  with deterministic primary/signing-first ordering.
- Evaluate the latest binding across duplicate subkey packets, ignore
  unauthenticated unhashed issuer hints when verifying self-signatures and
  back-signatures, and share one verification budget across all candidates and
  message signatures. Classify verified dual-use bindings as signing keys in
  both metadata and the index, preserve authentication-subkey upload and
  historical expired-key decryption on smartcards, and queue unsupported V6
  certificates (including hybrid V6 PQC signing subkeys) for later PQC-enabled
  subkey re-indexing.
- Refresh stored V4/V6 revocation and expiry summaries during the v8 subkey
  migration, select the card's actual decryption key after subkey rotation,
  and reuse the authentication upload verification budget on signing fallback.
- Queue opaque V6 PQC encryption subkeys for later reindexing. Validate primary
  key liveness for SSH, encryption, and card upload; validate primary card slot
  algorithms; preserve historical card decryption after subkey revocation; and
  use V6 signature packets for V6 card signing keys.
- Reject V4 certificates with no live primary self-signature on new encryption,
  SSH, network discovery, and card upload operations. Share one back-signature
  verification budget across every recipient and signer in software and card
  sign-and-encrypt operations, including visible and hidden recipient lists.
- Check the latest verified subkey binding's required key flags before spending
  the shared back-signature budget, so signing-only RSA subkeys cannot block
  encryption, authentication, or card decryption-slot selection.
- Derive the primary User ID flag from the latest live verified self-certification.
- Enforce `SignatureExpirationTime` and reject future-dated creation timestamps
  on both subkey bindings and data signatures across detached, cleartext,
  inline, and `decrypt_and_verify` paths, with deterministic same-second
  subkey-binding tie-breaking, while preserving historical decryption,
  historical signature verification, and owner-authorized renewal.
- Exclude revoked V4 User IDs (including revocations on split duplicate UID
  packets) from signing, certification, and expiry authority, and revoked User
  Attributes from expiry authority. Refresh existing keystore expiry windows
  in schema v9, alongside V4/V6 subkey indexes under the updated binding
  policy. Parsed UID metadata, new UID preferences, network email matching,
  and Autocrypt export use the same verified UID state. Reactivated UIDs no
  longer report a current revocation time. Software and card primary-expiry
  renewal preserve revoked UIDs and copy the grouped live certification for
  each active UID packet. Card subkey renewal rejects revoked selections
  before opening the card. V6 direct-key renewal ignores future signatures.
- Keep unrelated uncertified UID packets during card primary renewal, cache a
  live verified display UID on keystore import and upgrade (including existing
  v9 stores in schema v10), and require the Sign flag for card-backed data
  signatures made by a primary key.
- Bound decompressed message payload size (64 MiB cap) and compression nesting
  depth across software decryption, smartcard decryption, and inline
  verification to prevent decompression-bomb OOM DoS. Limit decoded packet
  bytes and signature metadata before parsing compressed layers. Finalize
  enclosing readers to reject trailing packets and invalid SEIPD v2 tags.
- Verify all signatures on co-signed inline OpenPGP messages instead of only
  signature index `0`, sharing back-signature and data-signature verification
  budgets across all candidates. Retain binding history during software and
  card renewal so historical signatures use their creation-time authority.
- Reject V4 recipients with `Error::KeyVersionMismatch` in `encrypt_bytes_v2`,
  `encrypt_bytes_to_multiple_v2`, and `encrypt_bytes_to_multiple_seipd_v2` per
  RFC 9580 §5.1.2 / §5.3.2.
- Require the primary `Certify` key flag and reject revoked target certificates
  in `certify_key`; reject empty, short, or non-hex subkey fingerprint
  selectors and revoked subkeys in `update_subkeys_expiry` and
  `update_subkeys_expiry_on_card`.
- Apply the same binding hash requirements and handling of unhashed issuer
  hints to embedded back-signatures during merge, renewal and verification.
- Use authenticated OpenPGP card transactions for admin writes and uploads
  so the card library applies its PIN derivation and field validation.

### Fixed

- VKS, WKD and DANE email lookups require a matching, live, self-certified
  User ID and preserve the complete certificate, including signed expiry
  information on other User IDs. They reject revoked identities and revoked
  or expired primary keys.
- VKS rejects multiple certificates in a response and uses the selected
  server's verified email endpoint without following redirects. WKD and
  DANE merge copies of the same primary key before checking revocations.
- Preserve valid key and User ID revocations when merging a copy with
  damaged signed metadata but the same signature value.
- Check every OPENPGPKEY record in UDP and TCP answers so later records
  can revoke an earlier key or supply a live replacement.
- Encode email addresses in VKS paths and WKD queries so characters such
  as `+`, `/` and `#` reach the server intact.
- VKS lookups accept V4 and V6 subkey fingerprints and long key IDs only
  when the primary key signed the subkey binding. Signing subkeys must
  also provide a valid embedded signature binding them to that primary.
  Fingerprint and key ID lookups continue to work without User IDs.
- Distinguish missing keys from rate limits and other HTTP errors. Enforce
  the HTTP response limit while reading, even without a content length.
- Export all public certificates in one ASCII armor block so keyring
  readers can recover every key from a multi-key export.

### Changed

- Use the `pgp` parsers and signing defaults across software and card
  operations. Ed448 uses SHA3-512 and Brainpool P-384 uses SHA-384 by
  default. Omit CRC24 on V6 signatures and SEIPD v2 messages.
- Share signing, encryption, signature verification and expiry renewal
  across backends. Generate expiring keys in memory and reuse verified
  User ID signatures when computing certificate summaries.
- Split certificate merging into focused modules and share the handling
  of duplicate subkeys and unsigned signature metadata.
- Stream file operations through readers and writers. File verification
  and decryption use temporary storage to check the same input they parse.
  Stage output until signing, encryption or authentication succeeds.
- Initialize new keystores directly at schema v10 and share index refresh
  and summary queries with existing stores.
- Optimize the crypto dependencies used by debug and test builds to keep V6
  key generation and adversarial signature tests responsive.
- Raise the HTTP key response limit from 10 MiB to 64 MiB to accommodate
  large ASCII-armored V6 post-quantum certificates.

## [0.19.1] - 2026-12-21

### Fixed

- Merging V4 certificates now preserves expiry removal regardless of merge
  order, even when the same User ID appears in multiple packets. Expired
  and future-dated self-certifications no longer override a current expiry.
- `add_uid` no longer restores an expired certification's key lifetime while
  another verified User ID remains live without an expiry. When all verified
  self-signatures have expired, it preserves the last effective key lifetime.
- V4 data signing now requires a live, verified self-signature. Signing
  subkeys remain usable without a User ID when the certificate has a valid
  direct-key self-signature or User Attribute self-certification.
- The keystore refreshes cached V4 expirations on upgrade and keeps key
  summaries current as self-certifications take effect or expire.

## [0.19.0] - 2026-12-21

### Fixed

- `add_uid` preserves verified V4 key flags, expiry, features and algorithm
  preferences in Autocrypt exports for newly added addresses.


### Added

- The opt-in `pqc` feature supports all seven RFC 9980 algorithms in
  software. `draft-pqc` remains an alias. Five V6 signature suites and one
  V4/V6 hybrid encryption suite are available through `CipherSuite`.
- Key inspection and storage identify composite and SLH-DSA algorithms.
  `SigningPublicKey::Pqc` carries complete public signing parameters.

### Changed

- Update the re-exported `pgp` crate to 0.23.0 and align RustCrypto and
  rand dependencies. Consumers sharing rPGP types should update together.
  See [dependency compatibility](docs/ecosystem.md).

### Fixed

- Use verified V6 direct-key signatures for primary flags and expiry.
  Reject incomplete V6 certificates for message operations.
- Apply certificate revocation and signing permissions when verifying
  signatures inside encrypted messages.
- Software and smartcard cleartext signing now require valid UTF-8 and
  remove one optional leading UTF-8 byte order mark. Invalid UTF-8,
  including BOM-marked UTF-16 from Windows PowerShell 5.1, returns
  `Error::InvalidInput`. Binary and detached signatures still cover the
  original bytes.

## [0.18.0] - 2026-12-10

### Breaking changes

- Key creation, expiry updates, parsed key metadata, and keystore records now use
  `jiff::Timestamp` in place of `chrono::DateTime<Utc>`. Pass
  `jiff::Timestamp::now()` for the current time or parse an RFC 3339 string.
  Existing keystore timestamps remain readable.

### Changed

- Update rPGP to 0.22 and rusqlite to 0.43.

## [0.17.0] - 2026-11-07

### Changed

- Upgrade rPGP to 0.21.0 and map the existing `draft-pqc` feature to
  upstream `pqc` (RFC 9980).
- Upgrade compatible dependencies, including rusqlite 0.41, hickory-proto
  0.26, openpgp-card 0.7, aes 0.9, aes-kw 0.3, sha1 0.11, and
  hex-literal 1.1. Adapt card signing, key upload, DNS parsing, and AES-KW
  calls to the new APIs. Keep the digest-carrying `CardHash` variants as a
  local type after upstream removed its `Hash` type.

## [0.16.3] - 2026-07-09

### Security

- Public subkey binding signatures are now cryptographically verified
  against the certificate primary key before their key flags or
  expiration metadata are trusted. This prevents attacker-spliced
  encryption subkeys from receiving ciphertext and prevents attacker
  signing subkeys from verifying as the victim certificate. Encryption,
  verification, available-subkey summaries, and card signing lookup now
  share the verified-binding policy. Regression tests cover both
  tampered-certificate cases and positive controls for legitimate
  encryption and signature verification.
- Card key upload auto-selection now applies the same verified usable
  secret-subkey policy before selecting signing or decryption key
  material for upload. Revoked or expired subkeys are skipped instead
  of being provisioned onto a card and later rejected by the rest of
  the library. Regression tests cover expired signing and encryption
  subkeys.
- Signature verification now rejects signing-subkey signatures when
  the containing primary certificate has a verified revocation.
  Regression tests cover detached, inline, cleartext, and extract
  verification through the public API.
- Signing and SSH helper selection now consistently uses the latest
  verified subkey binding when evaluating signing and authentication
  key flags. Regression tests cover newer bindings that remove those
  roles while stale historical bindings remain on the key.
- Expiry maintenance now refreshes only user IDs and subkeys that
  already have verified owner self-certifications or primary-issued
  subkey bindings. This prevents unverified metadata introduced by a
  public-key merge from being upgraded into fresh owner signatures.
  Regression tests cover poisoned merged user IDs and public subkeys.
- Forced-primary signing and primary-key signature verification now
  require a verified primary self-certification with the signing flag.
  Certify-only primaries can no longer create or verify data signatures
  through policy-aware signing and verification helpers. Regression
  tests cover forced signing rejection and detached, inline, and
  cleartext verification rejection.

### Fixed

- A subkey binding `KeyExpirationTime` value of zero seconds is now
  treated as "does not expire" instead of being reported as an
  expiration at the subkey creation time. Regression tests cover a
  verified binding with an explicit zero-second expiration.

### Documentation

- Expanded public API rustdoc with clearer module guidance and examples
  for parsing, keyring, encryption/decryption, signing/verification,
  network lookup, SSH helpers, key management, keystore operations, and
  smart-card helpers.

## [0.16.2] - 2026-06-22

A single data-integrity fix: re-importing an already-stored key no
longer destroys that key's hardware-card associations.

### Fixed

- `KeyStore::import_key` now updates an existing `keys` row in place
  (SQLite UPSERT, `ON CONFLICT(fingerprint) DO UPDATE`) instead of
  `INSERT OR REPLACE`. REPLACE deletes the conflicting row before
  re-inserting it, and with `PRAGMA foreign_keys = ON` that implicit
  delete fired `card_keys`' `ON DELETE CASCADE`, silently wiping a
  key's card linkage on every re-import. `user_ids` and `subkeys`
  were unaffected only because `import_key` explicitly rebuilds them;
  `card_keys` has no such rebuild and was the casualty. Reported as
  tumpa-cli#32 - `tcli card link` followed by
  `gpg --export | tcli import -` (even on the "Unchanged - no new
  data" path) lost the association and forced a re-link. Pinned with
  `test_reimport_preserves_card_keys`. See ADR 0005.

## [0.16.1] - 2026-05-25

Two outgoing-mail primitives the Tumpa Mail extension needs (Autocrypt
minimised public-key export + throw-keyid recipients for Bcc), plus a
new admin-authorized user-PIN reset for OpenPGP cards that works even
when PW1 is blocked.

### Added

- `export_public_for_autocrypt(key_data, addr)` -- minimised
  transferable-public-key export per the Autocrypt Level 1 spec
  (https://autocrypt.org/level1.html#openpgp-based-key-data). Returns
  binary OpenPGP bytes the caller base64-encodes into the `keydata=`
  attribute of the outbound `Autocrypt:` header. Accepts either public
  or secret key input. Output contains the primary key packet, exactly
  one User ID matching `addr` (case-insensitive on local and domain
  parts), the subkey packets with only their self-signatures, and the
  primary's own revocation/direct signatures. User Attribute packets,
  non-matching UIDs, and third-party certifications are stripped --
  Autocrypt is per-address and the header rides on every outbound mail,
  so size discipline matters and the social graph from third-party
  certs would leak otherwise. Errors with `Error::InvalidInput` if no
  UID matches `addr`. Round-trip, multi-UID strip, case-insensitive
  match, secret-to-public extraction, and third-party-cert strip
  pinned with unit tests.

- `sign_and_encrypt_to_multiple_with_hidden(signer_secret,
  signer_password, visible_recipients, hidden_recipients, plaintext,
  armor)` -- single-pass sign-then-encrypt where hidden recipients get
  a PKESK with the recipient key id blanked to the all-zero wildcard
  (RFC 4880 throw-keyid via rpgp's `encrypt_to_key_anonymous`).
  Visible recipients get a normal PKESK. All recipients receive the
  same ciphertext and decrypt to the same plaintext.
- `encrypt_bytes_to_multiple_with_hidden(visible_recipients,
  hidden_recipients, plaintext, armor)` -- the no-signer variant of
  the same primitive.
- `card::sign_and_encrypt_to_multiple_on_card_with_hidden(...)` --
  card-backed variant for OpenPGP smartcards (Nitrokey 3, YubiKey).

- `card::reset_user_pin(admin_pin, new_pin, ident)` -- admin-authorized
  user-PIN reset for OpenPGP cards. Issues `RESET RETRY COUNTER` (PW1,
  P1=02) after verifying the admin PIN in the same transaction, which
  both sets a new user PIN and resets the user-PIN error counter back
  to its limit. Use this whenever the user PIN is forgotten or blocked
  (retry counter == 0); unlike `change_user_pin`, it does not need the
  old user PIN and works even when PW1 is fully blocked. Implemented
  via openpgp-card's `to_admin_card(...).reset_user_pin(new)` so the
  admin verification and reset happen in a single APDU sequence, and
  available to both PCSC (`card-pcsc`) and external (`card-external`)
  card transports.

### Fixed

- `card::sign_and_encrypt_to_multiple_on_card_with_hidden` validates
  the recipient lists BEFORE any card I/O, so an empty-empty call or a
  V4/V6 cross-list split returns `Error::InvalidInput` /
  `Error::KeyVersionMismatch` cleanly instead of an opaque card-comm
  error when no card is plugged in.

### Notes

- At least one recipient (visible OR hidden) must be supplied to the
  `*_with_hidden` calls; empty-empty is rejected. V4/V6 version-mix is
  validated across the combined recipient set, matching the rule for
  `encrypt_bytes_to_multiple`.
- `change_user_pin(old_user_pin, new_pin, ident)` is unchanged; it
  still issues `CHANGE REFERENCE DATA` (PW1), which requires the
  current user PIN and decrements PW1's retry counter on failure.
  Callers exposing an admin-authorized "Change User PIN" flow should
  use `reset_user_pin` instead -- routing such a flow through
  `change_user_pin` with the admin PIN as `old_pin` quietly blocks
  PW1 after three attempts.

## [0.15.0] - 2026-05-02

Pre-op passphrase verification primitive for daemons that broker
secrets into `wecanencrypt` (the tumpa-cli agent and Tumpa Mail XPC
service): a way to confirm a freshly-typed passphrase before
broadcasting it as cached, without spending a real sign or decrypt
round-trip.

### Added

- `verify_software_passphrase(secret_key, password)` - parses the
  secret-key bytes and runs `SignedSecretKey::primary_key.unlock`
  with a no-op closure. Returns `Ok(())` when the passphrase decrypts
  the primary secret packet; `Error::Parse` for non-OpenPGP input,
  `Error::Crypto` for a wrong passphrase or a corrupted key. The S2K
  KDF and secret-packet decryption do run - they're what proves the
  passphrase correct - but no signature is produced and no message
  data is decrypted.

## [0.14.2] - 2026-04-27

Mail-extension Phase 0: primitives the upcoming `Tumpa Mail.app` macOS
extension needs to handle PGP/MIME outgoing and incoming mail.

### Added

- `decrypt_and_verify(secret_key, ciphertext, password, resolve_signer)`
  - single-pass decrypt + inner-signature verify for sign-then-encrypt
  payloads. The `resolve_signer` closure receives uppercase-hex issuer
  ids (40-char fingerprints and/or 16-char key ids) and returns
  optional signer cert bytes. Result variants
  (`DecryptVerifySignature::Unsigned / Good / Bad / UnknownKey`) map
  cleanly to PGP/MIME UI states.
- `sign_bytes_detached_with_hash(secret_key, data, password, hash_algo)`
  - detached sign with optional hash override. Returns
  `DetachedSignOutput { armored, hash_algorithm }`. Callers building
  `multipart/signed` parts use `hash_algorithm` to fill the `micalg`
  parameter (RFC 3156).
- `sign_and_encrypt_to_multiple(signer_secret, signer_password,
  recipient_keys, plaintext, armor)` - single-pass sign-then-encrypt
  to one or more recipients. Auto-routes to SEIPDv1 (V4) or SEIPDv2
  (V6) recipients, matching `encrypt_bytes_to_multiple`.
- `HashAlgorithm` re-exported at the crate root.

### Notes

- `sign_bytes_detached` and `sign_bytes_detached_with_primary_key`
  delegate to `sign_bytes_detached_with_hash` with `hash_algo = None`;
  behavior unchanged.
- Detached signing does not normalize line endings - CRLF input is
  signed verbatim, as required by RFC 3156. Regression test added.

## [0.10.0] - 2026-04-16

First release since `0.9.0`. Major theme: make terminology unambiguous
and harden the key-merge logic so re-importing secret keys no longer
drops secret material.

Throughout this release, "certificate" as a synonym for an OpenPGP
key bundle has been replaced with "key". The term "certification" is
now reserved exclusively for the RFC 4880 signature type that certifies
a UID or subkey.

### Changed (breaking)

- Renamed public types and functions that used `certificate` / `cert`
  as a synonym for an OpenPGP key bundle:
  - `CertificateInfo` → `KeyInfo`.
  - `parse_cert_bytes` → `parse_key_bytes`; `parse_cert_file` →
    `parse_key_file`.
  - `KeyStore` methods: `import_cert` → `import_key`,
    `import_cert_file` → `import_key_file`, `export_cert` →
    `export_key`, `export_cert_armored` → `export_key_armored`,
    `get_cert_info` → `get_key_info`, `get_cert` → `get_key`,
    `delete_cert` → `delete_key`, `list_certs` → `list_keys`,
    `update_cert` → `update_key`.
  - Parameter names standardised: `cert_data` → `key_data`,
    `signer_cert` → `signer_key`, `recipient_cert(s)` →
    `recipient_key(s)`, `secret_cert` → `secret_key`, `public_cert`
    → `public_key`.
  - `Error::Parse` messages and `Error::MissingSecretKey` now say
    "Key" instead of "Certificate".
- `merge_keys` signature change:
  - Dropped the `force: bool` parameter; fingerprint mismatch is now
    always an `Error::InvalidInput`.
  - Return type changed from `Result<Vec<u8>>` to
    `Result<Zeroizing<Vec<u8>>>` so serialized secret bytes are
    scrubbed on drop. `Zeroizing<Vec<u8>>` derefs to `&[u8]`, so
    most existing callers work unchanged.
- Keystore SQLite schema bumped to **v3** (version code `20260416`):
  - Table `certificates` is renamed to `keys`.
  - Column `cert_data` is renamed to `key_data`.
  - Index `idx_certificates_is_secret` is replaced by
    `idx_keys_is_secret`.
  - Existing v1 / v2 keystores auto-migrate on open. Downgrade is
    one-way and requires manual SQL. Any legacy johnnycanencrypt
    `keys` table (and its `uid*` helpers) is dropped during
    migration - nothing in this codebase read it.

### Fixed

- `merge_keys` no longer drops secret key material when merging a
  secret key onto a stored public key, or when absorbing a new
  secret subkey whose public form was already present
  (commits `d791aa2`, `7a40d2b`).
- Preserve public-side subkey signatures (binding signatures,
  revocations, third-party certifications) during secret-subkey
  promotion, so revoked subkeys stay revoked after a merge.

### Security

- Unknown / tampered secret subkeys in an incoming secret-key update
  are rejected at merge time via
  `SignedSecretSubKey::verify_bindings` instead of being silently
  absorbed. A crafted update can no longer inject an arbitrary
  "secret subkey" under a primary fingerprint the victim already
  trusts.
- Secret-bearing output from `merge_keys` is zeroized on drop.

### Changed

- Bumped `rusqlite` from 0.32 → 0.39.
- Bumped `reqwest` from 0.12 → 0.13.

### Docs

- New ADR 0002 describing the secret-aware merge semantics
  (dispatch matrix, binding-verification policy, signature
  preservation splice, worked examples).
- README, features.md, tests.md, plan.md, SECURITY_AUDIT.md, and the
  internal differential-review documents updated to use "key"
  consistently; "certification" is reserved for the signature type.

## [0.9.0]

Prior release. See the git tag `v0.9.0` for history prior to this
changelog.
