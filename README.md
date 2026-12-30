# wecanencrypt

Simple Rust OpenPGP library for encryption, signing, and key management, built
on top of [rpgp](https://github.com/rpgp/rpgp) (pgp v0.23).

## Features

- **Key Generation** supports V4 and V6 OpenPGP keys, including optional [post-quantum suites](#post-quantum-openpgp).
- **Encryption/Decryption**: Encrypt to one or multiple recipients, automatically using SEIPD v1 for V4 recipients and SEIPD v2 AEAD for V6 recipients; reject legacy SED by default
- **Signing/Verification**: Inline, cleartext, and detached signatures with subkey preference; verification filters to signing-capable subkeys only
- **Key Merging**: Proper packet-level merge with signature deduplication, following the rpgpie/rsop algorithm
- **Key Management**: Update expiration (primary and per-subkey), add/revoke UIDs, revoke keys, change passwords, third-party certification (4 levels)
- **Key Parsing**: Parse keys, extract subkey info, query available subkeys by capability
- **Keyring Support**: Parse and export GPG keyrings containing multiple keys
- **SSH Key Export**: Convert OpenPGP authentication keys to SSH public key format (Ed25519, RSA, ECDSA)
- **Network Operations**: Fetch keys via WKD (Web Key Directory) and VKS keyservers
- **DNS DANE**: Fetch keys via OPENPGPKEY DNS records (RFC 7929)
- **KeyStore**: SQLite-backed key storage with search, card-key associations, and management capabilities
- **Smart Card Support**: Upload keys to YubiKey/OpenPGP cards, sign and decrypt on-card, discover which cards hold keys for a given key, configure touch policies

## Cipher Suites

V6 key generation supports **13 suites**. Seven classical suites are available
without extra features. Enabling `pqc` adds [six more suites](#post-quantum-openpgp)
with hybrid encryption. Each suite pairs a signing and certification algorithm
with an encryption algorithm.

### Classical suites

| Suite | Key versions | Signing and certification | Encryption | Speed |
| --- | --- | --- | --- | --- |
| `Cv25519` (default) | V4 only | EdDSA Legacy | ECDH Curve25519Legacy | Fast |
| `Cv25519Modern` | V4, V6 | Ed25519 (RFC 9580) | X25519 | Fast |
| `Cv448Modern` | V4, V6 | Ed448 (RFC 9580) | X448 | Fast |
| `NistP256` | V4, V6 | ECDSA P-256 | ECDH P-256 | Fast |
| `NistP384` | V4, V6 | ECDSA P-384 | ECDH P-384 | Fast |
| `NistP521` | V4, V6 | ECDSA P-521 | ECDH P-521 | Fast |
| `Rsa2k` | V4, V6 | RSA 2048-bit | RSA 2048-bit | Slow |
| `Rsa4k` | V4, V6 | RSA 4096-bit | RSA 4096-bit | Very slow |

## Usage

`create_key_simple` generates a V4 key with the legacy `Cv25519` suite.

```rust
use wecanencrypt::{create_key_simple, encrypt_bytes, decrypt_bytes, get_pub_key};

let key = create_key_simple("passphrase", &["Alice <alice@example.com>"])?;
let public_key = get_pub_key(&key.secret_key)?;

// Encrypt data
let plaintext = b"Hello, World!";
let encrypted = encrypt_bytes(public_key.as_bytes(), plaintext, true)?;

// Decrypt data
let decrypted = decrypt_bytes(&key.secret_key, &encrypted, "passphrase")?;
assert_eq!(decrypted, plaintext);
```

### Generate a V6 key

Pass a suite explicitly to `create_key_v6_simple`. For Curve25519, choose
`Cv25519Modern`. The helper creates a certification-only primary key and
separate signing, encryption and authentication subkeys, all V6.

```rust
use wecanencrypt::{create_key_v6_simple, CipherSuite};

let key = create_key_v6_simple(
    "passphrase",
    &["Alice <alice@example.org>"],
    CipherSuite::Cv25519Modern,
)?;
```

Use `create_key_v6` to customize subkeys and expiration dates. If your
application lets users select a suite, check `suite.is_allowed_for_v6()`
before offering it.

## Post-quantum OpenPGP

Enable the `pqc` feature to use any of these six suites with the same V6
helpers. The first five provide post-quantum signatures. The migration suite
`Ed25519MlKem768` keeps classical Ed25519 signatures and requires a hybrid
encryption subkey. It also works with V4 via `create_key`.

| Suite | Key versions | Signing and certification | Encryption |
| --- | --- | --- | --- |
| `MlDsa65Ed25519` | V6 only | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 |
| `MlDsa87Ed448` | V6 only | ML-DSA-87+Ed448 | ML-KEM-1024+X448 |
| `SlhDsaShake128s` | V6 only | SLH-DSA-SHAKE-128s | ML-KEM-768+X25519 |
| `SlhDsaShake128f` | V6 only | SLH-DSA-SHAKE-128f | ML-KEM-768+X25519 |
| `SlhDsaShake256s` | V6 only | SLH-DSA-SHAKE-256s | ML-KEM-1024+X448 |
| `Ed25519MlKem768` | V4, V6 | Ed25519 (classical) | ML-KEM-768+X25519 |

Both peers need [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html)
support. SLH-DSA signatures are large and can take time to generate.

```rust
use wecanencrypt::{
    create_key_v6_simple, decrypt_bytes, encrypt_bytes, sign_bytes_detached,
    verify_bytes_detached, CipherSuite,
};

let key = create_key_v6_simple(
    "passphrase",
    &["Alice <alice@example.org>"],
    CipherSuite::MlDsa65Ed25519,
)?;
let public = key.public_key.as_bytes();
let data = b"hello";
let signature = sign_bytes_detached(&key.secret_key, data, "passphrase")?;
assert!(verify_bytes_detached(public, data, signature.as_bytes())?);
let encrypted = encrypt_bytes(public, data, false)?;
assert_eq!(decrypt_bytes(&key.secret_key, &encrypted, "passphrase")?, data);
```

Encryption includes every usable encryption subkey. For post-quantum
confidentiality, check that all recipients use only composite encryption
subkeys, including hidden recipients. SSH and OpenPGP-card operations
cannot use these new algorithms. See [ADR 0006](docs/adr/0006-rfc9980-software-key-suites.md)
and [ADR 0007](docs/adr/0007-v6-direct-key-signatures.md) for the suite
choices and V6 certificate checks.

## Identifying the signer

Use `verify_bytes_detached_signer` or `verify_bytes_cleartext_signer` when you
need to know which key made a signature. They return the fingerprint of the
key that verified it, or `None` if the signature is not valid. When a subkey
signed, this is the subkey fingerprint.

```rust
if let Some(fingerprint) = verify_bytes_detached_signer(public, data, signature)? {
    println!("signed by {fingerprint}");
}
```

Do not take the signer from the issuer subpackets in a signature. They are
hints, and can name a key that did not make the signature.

`get_ssh_pubkey` returns `Error::InvalidInput` if the comment contains control
characters. Clean User IDs from imported keys before using them as comments.

## Cleartext signing on Windows

Software and smartcard cleartext signing require valid UTF-8. Both paths
remove one optional leading UTF-8 byte order mark (BOM). Invalid UTF-8
returns `Error::InvalidInput` before signing.

Windows PowerShell 5.1 writes BOM-marked UTF-16LE when you redirect text
with `>`. Save the file as UTF-8 before cleartext signing. To sign the
original file without changing its encoding or line endings, use a
detached signature.

## V4 and V6 Encryption

The default `encrypt_bytes` and `encrypt_bytes_to_multiple` helpers inspect the
recipient certificates. V4 recipient lists use SEIPD v1 (RFC 4880,
integrity-protected with MDC). V6 recipient lists use SEIPD v2 (RFC 9580 AEAD).
Mixed V4/V6 recipient lists are rejected.

The explicit v2 helpers remain available when a caller wants to request the V6
packet shape directly:

```rust
use wecanencrypt::encrypt_bytes_v2;

let encrypted = encrypt_bytes_v2(public_key.as_bytes(), plaintext, true)?;
```

## Key Merging

Merge updated keys (e.g., after fetching from a keyserver) with proper
signature deduplication:

```rust
use wecanencrypt::merge_keys;

let merged = merge_keys(&original_key, &updated_key)?;
```

The merge handles direct key signatures, revocation signatures, subkeys,
user IDs, user attributes, and their associated signatures. It combines
unhashed subpackets only when the signature value, digest prefix and signed
metadata match. This preserves a valid revocation even when another copy
has damaged signed metadata. See
[ADR 0008](docs/adr/0008-preserve-revocations-during-key-merges.md)
for the merge and lookup rules.

## Smart Card Usage

Desktop card discovery uses the `card-pcsc` feature. The lower-level `card`
feature contains transport-independent OpenPGP-card logic but cannot enumerate
or acquire a card on its own. Mobile or custom transports should use
`card-external` and register a backend provider.

```rust
use wecanencrypt::card::{
    is_card_connected, get_card_details, find_cards_for_key,
    upload_key_to_card, set_touch_mode, KeySlot, TouchMode, CardKeySlot,
};

// Check for connected card
if is_card_connected() {
    let info = get_card_details(None)?;
    println!("Card serial: {}", info.serial_number);

    // Upload a key to the signing slot (last arg selects a specific card;
    // `None` picks the first enumerated card - see "Multi-card selection").
    let secret_key = std::fs::read("secret.asc")?;
    upload_key_to_card(&secret_key, b"password", CardKeySlot::Signing, b"12345678", None)?;

    // Find which cards hold keys for a given key
    let public_key = std::fs::read("pubkey.asc")?;
    let matches = find_cards_for_key(&public_key)?;
    for m in &matches {
        println!("Card {} has {} matching slots", m.card.ident, m.matching_slots.len());
    }

    // Configure touch policy (YubiKey 4.2+)
    // Warning: TouchMode::Fixed is permanent and cannot be changed!
    set_touch_mode(KeySlot::Signature, TouchMode::Fixed, b"12345678", None)?;
    set_touch_mode(KeySlot::Encryption, TouchMode::Fixed, b"12345678", None)?;
    set_touch_mode(KeySlot::Authentication, TouchMode::On, b"12345678", None)?;
}
```

### Multi-card selection

With `card-pcsc`, every card operation that targets a specific card/reader takes a trailing
`ident: Option<&str>` parameter. Pass `None` for the first enumerated card,
or `Some("MANUFACTURER:SERIAL")` (e.g. `"000F:CB9A5355"` for a Nitrokey 3)
to target a specific card when several are attached. The enumeration
helpers `is_card_connected()`, `list_all_cards()`, and `find_cards_for_key()`
scan across all readers and don't take an ident. Use `list_all_cards()` to
discover idents.

### Nitrokey 3 support

Nitrokey 3 runs [opcard-rs](https://github.com/Nitrokey/opcard-rs) rather
than the YubiKey OpenPGP applet, so its algorithm allowlist differs. As of
Nitrokey 3 firmware bundling opcard v1.7.0, the supported operations are:

| Slot operation | Default build | SE050 build (3A Mini / 3C NFC) |
|---|---|---|
| Import (key loading) | P-256, RSA-2048/3072/4096, X25519, Ed25519 | All default + P-384, P-521, Brainpool P256/384/512, secp256k1 |
| On-card generation | P-256, RSA-2048, X25519, Ed25519 | Same as import above |

**Not supported on any Nitrokey 3 variant:**
- Legacy `Cv25519` (EdDSALegacy + ECDH on Curve25519, RFC 4880). Uploading a
  legacy CV25519 subkey returns APDU `6A80` ("Incorrect parameters in the
  command data field"). Generate keys with the `Cv25519Modern` suite for
  native Ed25519 / X25519 (RFC 9580) instead.
- Ed448 / X448
- Post-quantum suites (ML-DSA, ML-KEM, SLH-DSA)

The firmware version reported via GET DATA (e.g. `3.4`) is the OpenPGP
applet version from opcard, not the host firmware version.

## Fetching public keys

With the default `network` feature, choose the directory explicitly.

```rust
use wecanencrypt::{
    fetch_key_by_email, fetch_key_by_email_from_keyserver, fetch_key_by_fingerprint,
};

let wkd = fetch_key_by_email("alice@example.org")?;
let vks = fetch_key_by_email_from_keyserver("alice@example.org", None)?;
let updated = fetch_key_by_fingerprint("A4F388BBB194925AE301F844C52B42177857DD79", None)?;
```

Passing `None` selects [keys.openpgp.org](https://keys.openpgp.org/about/api/).
Its VKS email endpoint publishes an address only after the owner verifies it.
A custom VKS must be trusted to enforce that policy. The response carries no
separate proof of mailbox control. WKD relies on the email domain's publication
policy. Neither lookup falls back to the other.

WKD connects directly over HTTPS and ignores system proxy settings.
For both the initial lookup and each redirect, WKD rejects non-global IP
literals and DNS answers that contain any non-global address. It uses the
checked addresses to connect and keeps the original hostname for TLS.

Email lookups through VKS, WKD and DANE require a matching User ID with a
current self-certification and no verified self-revocation. They exclude
revoked or expired primary keys. The returned certificate keeps all User IDs
and signatures because a different User ID can carry the primary key's
expiration. Only the requested address is checked by the lookup.

VKS lookups reject responses containing multiple certificates. WKD and
DANE combine copies of the same primary fingerprint before checking
revocations and selecting a match. DANE checks every OPENPGPKEY record
in the DNS answer, including after a TCP retry. Compare the fingerprint
with a trusted source before relying on a newly discovered key.

For refreshes, prefer a known full fingerprint. VKS accepts V4 and V6
fingerprints and 16-digit hexadecimal key IDs for primary keys and bound
subkeys. If the latest verified binding grants signing use, the lookup also
checks the subkey's embedded signature over the primary key and subkey.
These lookups can retrieve revocations and certificates without User IDs.
A VKS HTTP 404 returns `Error::KeyNotFound`. Other HTTP failures return
`Error::Network` with the status. Back off after HTTP 429.

WKD and VKS accept responses up to 64 MiB, including ASCII armor. Enable
the `pqc` feature to process V6 post-quantum certificates.

## DNS DANE Key Discovery

Fetch OpenPGP keys published in DNS via OPENPGPKEY records ([RFC 7929](https://datatracker.ietf.org/doc/html/rfc7929)):

```rust
use wecanencrypt::fetch_key_by_email_from_dane;

// Uses the system DNS resolver by default
let key = fetch_key_by_email_from_dane("user@example.com", None)?;

// Or specify a resolver explicitly
let key = fetch_key_by_email_from_dane("user@example.com", Some("8.8.8.8:53"))?;
```

## Security Policy

The library enforces RFC 4880 section 5.2.3.3: when multiple self-signatures
exist on a component (User ID or subkey), only the most recent one (by creation
timestamp) is authoritative for key flags, expiration, and preferences. This
matters after key merges where old and new self-signatures coexist.

See [docs/adr/0001-rfc4880-latest-self-signature-wins.md](docs/adr/0001-rfc4880-latest-self-signature-wins.md) for details.

Release history lives in [CHANGELOG.md](CHANGELOG.md).

Other policy decisions:
- Symmetric algorithm allowlist per RFC 9580 section 9.3 (AES, Twofish, Camellia only)
- Legacy SED packets (no integrity protection) rejected by default; opt-in via `decrypt_bytes_legacy`
- Revoked keys rejected for signing and verification; expired keys can still verify old signatures
- Secret key material wrapped in `Zeroizing<Vec<u8>>` for secure memory erasure

## Running Tests

### RFC 9980 algorithms and interoperability

```bash
cargo test --locked --release --features pqc --test pqc
```

### Run all tests in the tests/ directory

```bash
cargo test --features card-pcsc --test '*'
```

Or run specific test files:

```bash
# Individual test files
cargo test --features card-pcsc --test integration_tests
cargo test --features card-pcsc --test keystore_tests
cargo test --features card-pcsc --test fixture_tests
```

Or combine them:

```bash
cargo test --features card-pcsc --test integration_tests --test keystore_tests --test fixture_tests
```

### Smart Card Tests

Smart card tests require a physical YubiKey or compatible OpenPGP smart card. These tests are ignored by default:

```bash
cargo test --features card-pcsc --test card_tests -- --ignored --test-threads=1
```

Note: Card tests automatically reset the card to factory defaults before each test.

## Optional Features

- `keystore` (default): SQLite-backed key storage with card-key associations
- `network` (default): WKD and VKS key fetching
- `card`: Transport-agnostic OpenPGP-card logic; no runtime transport by itself
- `card-pcsc`: Desktop PC/SC smart-card support (requires `libpcsclite-dev` on Linux)
- `card-external`: Mobile or custom smart-card backend provider
- `dane`: DNS DANE OPENPGPKEY key discovery (RFC 7929)
- `pqc` enables RFC 9980 post-quantum software keys.
- `draft-pqc` remains a compatibility alias for `pqc`.

`card::CardHash` retains its digest-carrying variants (for example,
`CardHash::SHA256([u8; 32])`) and is now defined by this library rather than
re-exported from openpgp-card.

## Release

GitHub publishing is wired through the tag-driven workflow in `.github/workflows/publish.yml`.

Before tagging a release, run:

```bash
cargo fmt --check
cargo clippy --all-targets --features card-pcsc -- -D warnings
cargo test --features card-pcsc --test '*'
cargo test --features dane --lib
cargo test --locked --no-default-features --features dane --test network_dane
cargo publish --dry-run
```

Update the crate version in `Cargo.toml` and `Cargo.lock`, and move the
unreleased notes into a dated section such as `## [0.20.0] - 2026-12-28`
in `CHANGELOG.md`. Push the release commit and then the matching tag
(for example, `v0.20.0`).

The publish workflow checks the tag and release notes, runs
`cargo publish --locked --dry-run`, and publishes to crates.io using trusted
publishing. After publication succeeds, a separate job creates a published
GitHub release with the matching changelog section and marks it as latest.
If only the GitHub release job fails, rerun the failed job from the Actions UI.

The repository must be configured as a trusted publisher in crates.io before the first tagged release, with the GitHub Actions environment set to `release` to match `.github/workflows/publish.yml`.

The docs.rs build includes `keystore`, `network`, `card`, `dane`, and `pqc`.

## License

MIT
