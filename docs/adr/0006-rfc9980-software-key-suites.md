# ADR 0006 - RFC 9980 software key suites

## Status

Accepted

## Date

2026-12-20

## Context

The old `draft-pqc` feature enabled packet support in rPGP. Callers still
had to leave the public key-generation API to create a post-quantum
certificate. A certificate needs a signing primary and can have several
subkeys with different purposes. An ML-KEM key alone cannot certify a
user ID or bind a subkey.

## Decision

Expose [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) through the
opt-in `pqc` feature. Keep `draft-pqc` as an alias. Existing defaults stay
unchanged. Use rPGP for key generation, packet encoding, component
verification, session key encapsulation and decapsulation.

The following pairings are library choices. Each requested signing or
authentication subkey gets its own key pair using the primary algorithm.

| CipherSuite | Primary and signing algorithm | Encryption subkey | Versions |
| --- | --- | --- | --- |
| `MlDsa65Ed25519` | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 | V6 |
| `MlDsa87Ed448` | ML-DSA-87+Ed448 | ML-KEM-1024+X448 | V6 |
| `SlhDsaShake128s` | SLH-DSA-SHAKE-128s | ML-KEM-768+X25519 | V6 |
| `SlhDsaShake128f` | SLH-DSA-SHAKE-128f | ML-KEM-768+X25519 | V6 |
| `SlhDsaShake256s` | SLH-DSA-SHAKE-256s | ML-KEM-1024+X448 | V6 |
| `Ed25519MlKem768` | Ed25519 | ML-KEM-768+X25519 | V4 and V6 |

[Section 4.3.2](https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2)
permits ML-KEM-768+X25519 in V4. The migration suite requires an encryption
subkey because its signatures remain classical. Reject incompatible
versions and missing mandatory subkeys before generating key material.

Advertise AES-256 and AES-256 with OCB on these certificates. Keep the
existing automatic SEIPD selection by recipient version. V4 messages
addressed to any ML-KEM subkey require AES-128, AES-192 or AES-256
because they use v3 public-key encrypted session key packets.
rPGP chooses
SHA3-256 or SHA3-512 for RFC 9980 signatures. Reject explicit signature
digests shorter than 256 bits and reject subkey bindings using MD5,
SHA-1 or RIPEMD-160 over RFC 9980 subkeys, including bindings by a
classical primary. See [sections 5 through 7](https://www.rfc-editor.org/rfc/rfc9980.html#section-5).

## Consequences

- Applications must enable the feature and select a suite. Exhaustive
  matches on `CipherSuite` and `SigningPublicKey` need the new cases when
  the feature is enabled. The published documentation includes them.
- `KeyAlgorithm` identifies each packet's exact algorithm. The bit length
  counts all encoded public parameter bytes times eight. It cannot be used
  to compare security levels.
- `get_signing_pubkey` exports the entire signing key. Neither the SSH agent
  nor the current OpenPGP-card interface accepts the RFC 9980 algorithms.
  A composite key must never be split for these interfaces.
- Old peers may lack support even for the migration suite. Encryption
  includes every usable recipient encryption subkey. A message with any
  classical recipient lacks post-quantum confidentiality, as described in
  [section 8.1](https://www.rfc-editor.org/rfc/rfc9980.html#section-8.1).
- SLH-DSA signatures are large and signing is CPU-intensive. Run
  `cargo test --locked --release --features pqc --test pqc` to exercise
  every suite and the published Appendix A.3 interoperability vectors.
