# Rust dependency compatibility

As of 2026-12-09, six direct dependencies have newer major or pre-1.0 minor
releases. The published `pgp` 0.22.0 API uses the versions in the middle
column. Updating these crates independently fails to compile at the points
where we pass types or traits across the rPGP boundary.

| Dependency | Resolved | Latest | Shared API |
| --- | --- | --- | --- |
| rand | 0.8.8 | 0.10.5 | Random generators for rPGP key generation, encryption, and signing |
| rsa | 0.9.10 | 0.10.0 | rPGP RSA key components used by SSH and smart cards |
| ed25519-dalek | 2.2.0 | 3.0.0 | Signing keys extracted from OpenPGP packets |
| p256 | 0.13.2 | 0.14.0 | SEC1 point encoding for rPGP P-256 public keys |
| p384 | 0.13.1 | 0.14.0 | SEC1 point encoding for rPGP P-384 public keys |
| p521 | 0.13.3 | 0.14.1 | SEC1 point encoding for rPGP P-521 public keys |

Revisit these six together when rPGP publishes its RustCrypto migration.
The independent card HKDF and SHA-256 operations use hkdf 0.13 and sha2
0.11. RSA PKCS#1 v1.5 signing uses the SHA-2 types re-exported by rsa 0.9.

The lockfile update includes rPGP 0.22.0, rusqlite 0.43.0, openpgp-card
0.7.4, and hickory-proto 0.26.4. Jiff 1.1.1 replaces chrono. The remaining
four RustSec exceptions and their removal conditions are recorded in
[the audit configuration](../.cargo/audit.toml).
