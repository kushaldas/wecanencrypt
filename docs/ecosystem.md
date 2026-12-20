# Rust dependency compatibility

As of 2026-12-20, wecanencrypt uses rPGP (`pgp`) 0.23.0. Its declared
minimum Rust version is 1.89. The crate re-exports rPGP as
`wecanencrypt::pgp`. Applications passing packet, algorithm or trait types
across the API should use that re-export or align their own `pgp` version
with 0.23.

| Dependency | Locked version | Shared API |
| --- | --- | --- |
| rand | 0.10.5 | Cryptographic generators used by rPGP |
| rsa | 0.10.0 | RSA components for SSH signing and card provisioning |
| ed25519-dalek | 3.0.0 | Signing keys from OpenPGP packets |
| p256 | 0.14.0 | SEC1 point encoding and SSH signatures |
| p384 | 0.14.0 | SEC1 point encoding and SSH signatures |
| p521 | 0.14.1 | SEC1 point encoding and SSH signatures |

Update these dependencies together when the RustCrypto types in rPGP
change. SSH and card operations share the RSA key conversion helper.
The card code also uses hkdf 0.13 and sha2 0.11.

Enabling rPGP's `pqc` feature provides its RFC 9980 implementation. The lockfile
resolves ml-dsa 0.1.3, ml-kem 0.3.8, and slh-dsa 0.2.0. The earlier ml-dsa
0.0.4 was affected by
[RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html).
The updated graph needs none of the previous cargo-audit exceptions.
Check it with `cargo audit --deny warnings`.

## Update and verification

After the rPGP update, `cargo outdated --depth 1` reported one newer direct
dependency. The independent SQLite update from rusqlite 0.43.0 to 0.44.0
can be evaluated separately. The current version works with rPGP 0.23.

The compatible lockfile refresh included block-buffer 0.12.3, aws-lc-rs
1.20.0, rustls 0.23.49, hyper-rustls 0.27.11, tokio 1.54.2, socket2 0.6.7,
tracing 0.1.45, libc 0.2.192, and build-tool updates. The complete set is
in the Cargo.lock diff. The all-features release tests passed on Linux.
`cargo audit --deny warnings` exited successfully with the updated lockfile.

For the public API and compatibility decisions see
[ADR 0006](adr/0006-rfc9980-software-key-suites.md) and
[ADR 0007](adr/0007-v6-direct-key-signatures.md).
