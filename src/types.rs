//! Public API types.
//!
//! These structs and enums are stable summaries of OpenPGP concepts returned by
//! the functional API. They intentionally avoid exposing rPGP packet internals
//! for common application tasks such as choosing a cipher suite, displaying key
//! information, checking subkey availability, and rendering UID certification
//! metadata.

use jiff::Timestamp;
use pgp::types::KeyVersion;
use zeroize::Zeroizing;

/// Cipher suite options for key generation.
///
/// `Cv25519` is the V4-compatible default. For RFC 9580 V6 certificates, use a
/// V6-compatible suite such as `Cv25519Modern`, `Cv448Modern`, a NIST curve, or
/// RSA. [`CipherSuite::is_allowed_for_v6`] exposes that policy for callers that
/// present suite choices in a UI.
///
/// Enable `pqc` for RFC 9980. The suite selects the primary key and any
/// signing and authentication subkeys. Encryption uses a separate composite
/// ML-KEM subkey. Only the Ed25519 migration suite permits V4 among these
/// suites. Its signatures remain classical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CipherSuite {
    /// RSA with 2048-bit keys
    Rsa2k,
    /// RSA with 4096-bit keys
    Rsa4k,
    /// Curve25519 legacy format (EdDSA for signing, ECDH for encryption)
    /// This is the pre-RFC 9580 format, widely compatible.
    #[default]
    Cv25519,
    /// Modern Curve25519 (Ed25519 for signing, X25519 for encryption)
    /// RFC 9580 native format - better security properties but less compatible.
    Cv25519Modern,
    /// NIST P-256 curve (ECDSA for signing, ECDH for encryption)
    NistP256,
    /// NIST P-384 curve (ECDSA for signing, ECDH for encryption)
    NistP384,
    /// NIST P-521 curve (ECDSA for signing, ECDH for encryption)
    NistP521,
    /// Modern Curve448 (Ed448 for signing, X448 for encryption)
    /// RFC 9580 SHOULD implement - stronger security than Curve25519.
    Cv448Modern,
    /// ML-DSA-65+Ed25519 signatures and ML-KEM-768+X25519 encryption (V6).
    #[cfg(feature = "pqc")]
    MlDsa65Ed25519,
    /// ML-DSA-87+Ed448 signatures and ML-KEM-1024+X448 encryption (V6).
    #[cfg(feature = "pqc")]
    MlDsa87Ed448,
    /// SLH-DSA-SHAKE-128s signatures and ML-KEM-768+X25519 encryption (V6).
    #[cfg(feature = "pqc")]
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f signatures and ML-KEM-768+X25519 encryption (V6).
    #[cfg(feature = "pqc")]
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-256s signatures and ML-KEM-1024+X448 encryption (V6).
    #[cfg(feature = "pqc")]
    SlhDsaShake256s,
    /// Classical Ed25519 signatures with mandatory ML-KEM-768+X25519 encryption (V4 or V6).
    #[cfg(feature = "pqc")]
    Ed25519MlKem768,
}

impl std::str::FromStr for CipherSuite {
    type Err = String;

    /// Parse cipher suite from string (case-insensitive).
    ///
    /// # Example
    ///
    /// ```
    /// use std::str::FromStr;
    /// use wecanencrypt::CipherSuite;
    ///
    /// assert_eq!(CipherSuite::from_str("x25519").unwrap(), CipherSuite::Cv25519Modern);
    /// assert!("not-a-suite".parse::<CipherSuite>().is_err());
    /// ```
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "rsa2k" | "rsa2048" => Ok(CipherSuite::Rsa2k),
            "rsa4k" | "rsa4096" => Ok(CipherSuite::Rsa4k),
            "cv25519" | "curve25519" | "ed25519" | "ed25519legacy" => Ok(CipherSuite::Cv25519),
            "cv25519modern" | "curve25519modern" | "x25519" => Ok(CipherSuite::Cv25519Modern),
            "nistp256" | "p256" | "secp256r1" => Ok(CipherSuite::NistP256),
            "nistp384" | "p384" | "secp384r1" => Ok(CipherSuite::NistP384),
            "nistp521" | "p521" | "secp521r1" => Ok(CipherSuite::NistP521),
            "cv448modern" | "curve448modern" | "x448" | "ed448" => Ok(CipherSuite::Cv448Modern),
            #[cfg(feature = "pqc")]
            "ml-dsa-65+ed25519" | "mldsa65ed25519" => Ok(CipherSuite::MlDsa65Ed25519),
            #[cfg(feature = "pqc")]
            "ml-dsa-87+ed448" | "mldsa87ed448" => Ok(CipherSuite::MlDsa87Ed448),
            #[cfg(feature = "pqc")]
            "slh-dsa-shake-128s" | "slhdsashake128s" => Ok(CipherSuite::SlhDsaShake128s),
            #[cfg(feature = "pqc")]
            "slh-dsa-shake-128f" | "slhdsashake128f" => Ok(CipherSuite::SlhDsaShake128f),
            #[cfg(feature = "pqc")]
            "slh-dsa-shake-256s" | "slhdsashake256s" => Ok(CipherSuite::SlhDsaShake256s),
            #[cfg(feature = "pqc")]
            "ed25519/ml-kem-768+x25519" | "ed25519mlkem768" => Ok(CipherSuite::Ed25519MlKem768),
            _ => Err(format!("unknown cipher suite: {}", s)),
        }
    }
}

impl CipherSuite {
    /// Whether this cipher suite is permitted for use with V6 (RFC 9580) keys.
    ///
    /// RFC 9580 §9.2 forbids `Ed25519Legacy` and `ECDH(Curve25519)` under V6, so
    /// the legacy [`CipherSuite::Cv25519`] variant (which maps to those types) is
    /// rejected. All other suites, including the RFC 9980 suites, allow V6.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::CipherSuite;
    ///
    /// assert!(!CipherSuite::Cv25519.is_allowed_for_v6());
    /// assert!(CipherSuite::Cv25519Modern.is_allowed_for_v6());
    /// ```
    pub fn is_allowed_for_v6(&self) -> bool {
        !matches!(self, CipherSuite::Cv25519)
    }

    /// Whether this suite may be used by [`crate::create_key`] for V4 keys.
    ///
    /// RFC 9980 allows ML-KEM-768+X25519 in V4, but all its signature
    /// algorithms require V6.
    pub fn is_allowed_for_v4(&self) -> bool {
        !self.primary_key_type().to_alg().is_pqc()
    }

    /// Get a human-readable name for the cipher suite.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::CipherSuite;
    ///
    /// assert_eq!(CipherSuite::Rsa4k.name(), "RSA 4096");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            CipherSuite::Rsa2k => "RSA 2048",
            CipherSuite::Rsa4k => "RSA 4096",
            CipherSuite::Cv25519 => "Curve25519 (Legacy)",
            CipherSuite::Cv25519Modern => "Curve25519 (Modern)",
            CipherSuite::NistP256 => "NIST P-256",
            CipherSuite::NistP384 => "NIST P-384",
            CipherSuite::NistP521 => "NIST P-521",
            CipherSuite::Cv448Modern => "Curve448 (Modern)",
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa65Ed25519 => "ML-DSA-65+Ed25519",
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa87Ed448 => "ML-DSA-87+Ed448",
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            #[cfg(feature = "pqc")]
            CipherSuite::Ed25519MlKem768 => "Ed25519/ML-KEM-768+X25519",
        }
    }
}

/// Structured classification of an OpenPGP public-key algorithm.
///
/// The existing `algorithm: String` fields on [`KeyInfo`] / [`SubkeyInfo`]
/// collapse related algorithms (`EdDSALegacy` and `Ed25519` both render as
/// `"EdDSA"`; every ECDH flavor renders as `"ECDH"` regardless of curve).
/// `KeyAlgorithm` disambiguates:
///
/// | Variant             | OpenPGP mapping                                   |
/// |---------------------|---------------------------------------------------|
/// | `Rsa`               | RSA / RSAEncrypt / RSASign                        |
/// | `Dsa`               | DSA                                               |
/// | `Elgamal`           | Elgamal                                           |
/// | `EdDsaLegacy`       | EdDSALegacy - v4 Ed25519 (`CipherSuite::Cv25519`) |
/// | `Ed25519`           | Ed25519 - RFC 9580 (`CipherSuite::Cv25519Modern`) |
/// | `Ed448`             | Ed448 - RFC 9580 (`CipherSuite::Cv448Modern`)     |
/// | `EcdhCurve25519`    | ECDH over Curve25519 (`CipherSuite::Cv25519`)     |
/// | `X25519`            | X25519 - RFC 9580 (`CipherSuite::Cv25519Modern`)  |
/// | `X448`              | X448 - RFC 9580 (`CipherSuite::Cv448Modern`)      |
/// | `EcdhNist`          | ECDH over NIST P-256 / P-384 / P-521              |
/// | `EcdhBrainpool`     | ECDH over Brainpool 256 / 384 / 512               |
/// | `Ecdsa`             | ECDSA over any NIST / secp256k1 / brainpool curve |
/// | RFC 9980 variants | Exact ML-DSA, SLH-DSA or ML-KEM algorithm with `pqc` |
/// | `Unknown`           | Anything wecanencrypt does not classify           |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA public-key algorithm.
    Rsa,
    /// DSA signing algorithm.
    Dsa,
    /// Elgamal encryption algorithm.
    Elgamal,
    /// Legacy EdDSA key, typically V4 Ed25519.
    EdDsaLegacy,
    /// RFC 9580 Ed25519 key.
    Ed25519,
    /// RFC 9580 Ed448 key.
    Ed448,
    /// RFC 9980 ML-DSA-65+Ed25519 signature key.
    #[cfg(feature = "pqc")]
    MlDsa65Ed25519,
    /// RFC 9980 ML-DSA-87+Ed448 signature key.
    #[cfg(feature = "pqc")]
    MlDsa87Ed448,
    /// RFC 9980 SLH-DSA-SHAKE-128s signature key.
    #[cfg(feature = "pqc")]
    SlhDsaShake128s,
    /// RFC 9980 SLH-DSA-SHAKE-128f signature key.
    #[cfg(feature = "pqc")]
    SlhDsaShake128f,
    /// RFC 9980 SLH-DSA-SHAKE-256s signature key.
    #[cfg(feature = "pqc")]
    SlhDsaShake256s,
    /// RFC 9980 ML-KEM-768+X25519 encryption key.
    #[cfg(feature = "pqc")]
    MlKem768X25519,
    /// RFC 9980 ML-KEM-1024+X448 encryption key.
    #[cfg(feature = "pqc")]
    MlKem1024X448,
    /// Legacy ECDH over Curve25519.
    EcdhCurve25519,
    /// RFC 9580 X25519 encryption key.
    X25519,
    /// RFC 9580 X448 encryption key.
    X448,
    /// ECDH over a NIST curve.
    EcdhNist,
    /// ECDH over a Brainpool curve.
    EcdhBrainpool,
    /// ECDSA signing key.
    Ecdsa,
    /// Algorithm that wecanencrypt does not classify.
    Unknown,
}

impl KeyAlgorithm {
    /// Human-readable label matching wecanencrypt's cipher-suite vocabulary.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::KeyAlgorithm;
    ///
    /// assert_eq!(KeyAlgorithm::X25519.name(), "X25519");
    /// assert_eq!(KeyAlgorithm::EcdhCurve25519.to_string(), "ECDH/Curve25519");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            KeyAlgorithm::Rsa => "RSA",
            KeyAlgorithm::Dsa => "DSA",
            KeyAlgorithm::Elgamal => "Elgamal",
            KeyAlgorithm::EdDsaLegacy => "EdDSALegacy",
            KeyAlgorithm::Ed25519 => "Ed25519",
            KeyAlgorithm::Ed448 => "Ed448",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa65Ed25519 => "ML-DSA-65+Ed25519",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa87Ed448 => "ML-DSA-87+Ed448",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlKem768X25519 => "ML-KEM-768+X25519",
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlKem1024X448 => "ML-KEM-1024+X448",
            KeyAlgorithm::EcdhCurve25519 => "ECDH/Curve25519",
            KeyAlgorithm::X25519 => "X25519",
            KeyAlgorithm::X448 => "X448",
            KeyAlgorithm::EcdhNist => "ECDH/NIST",
            KeyAlgorithm::EcdhBrainpool => "ECDH/Brainpool",
            KeyAlgorithm::Ecdsa => "ECDSA",
            KeyAlgorithm::Unknown => "Unknown",
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Flags indicating which subkeys to generate or operate on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubkeyFlags {
    /// Generate/use encryption subkey
    pub encryption: bool,
    /// Generate/use signing subkey
    pub signing: bool,
    /// Generate/use authentication subkey
    pub authentication: bool,
}

impl SubkeyFlags {
    /// Create flags with all subkeys enabled.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::SubkeyFlags;
    ///
    /// let flags = SubkeyFlags::all();
    /// assert!(flags.encryption && flags.signing && flags.authentication);
    /// ```
    pub fn all() -> Self {
        Self {
            encryption: true,
            signing: true,
            authentication: true,
        }
    }

    /// Create flags with only encryption enabled.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::SubkeyFlags;
    ///
    /// let flags = SubkeyFlags::encryption_only();
    /// assert!(flags.encryption);
    /// assert!(!flags.signing);
    /// ```
    pub fn encryption_only() -> Self {
        Self {
            encryption: true,
            signing: false,
            authentication: false,
        }
    }

    /// Create flags with only signing enabled.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::SubkeyFlags;
    ///
    /// let flags = SubkeyFlags::signing_only();
    /// assert!(flags.signing);
    /// assert!(!flags.encryption);
    /// ```
    pub fn signing_only() -> Self {
        Self {
            encryption: false,
            signing: true,
            authentication: false,
        }
    }

    /// Create flags from a bitmask (1=encryption, 2=signing, 4=authentication).
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::SubkeyFlags;
    ///
    /// let flags = SubkeyFlags::from_bitmask(0b101);
    /// assert!(flags.encryption);
    /// assert!(!flags.signing);
    /// assert!(flags.authentication);
    /// ```
    pub fn from_bitmask(mask: u8) -> Self {
        Self {
            encryption: (mask & 1) != 0,
            signing: (mask & 2) != 0,
            authentication: (mask & 4) != 0,
        }
    }

    /// Convert to bitmask representation.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::SubkeyFlags;
    ///
    /// assert_eq!(SubkeyFlags::all().to_bitmask(), 0b111);
    /// assert_eq!(SubkeyFlags::signing_only().to_bitmask(), 0b010);
    /// ```
    pub fn to_bitmask(&self) -> u8 {
        let mut mask = 0u8;
        if self.encryption {
            mask |= 1;
        }
        if self.signing {
            mask |= 2;
        }
        if self.authentication {
            mask |= 4;
        }
        mask
    }
}

impl Default for SubkeyFlags {
    fn default() -> Self {
        Self::all()
    }
}

/// The type/purpose of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// Key can be used for encryption
    Encryption,
    /// Key can be used for signing
    Signing,
    /// Key can be used for authentication
    Authentication,
    /// Key can be used for certification (primary keys)
    Certification,
    /// Unknown or unrecognized key type
    Unknown,
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyType::Encryption => write!(f, "encryption"),
            KeyType::Signing => write!(f, "signing"),
            KeyType::Authentication => write!(f, "authentication"),
            KeyType::Certification => write!(f, "certification"),
            KeyType::Unknown => write!(f, "unknown"),
        }
    }
}

/// Information about a subkey.
#[derive(Debug, Clone)]
pub struct SubkeyInfo {
    /// Short key ID (last 16 hex characters of fingerprint)
    pub key_id: String,
    /// Full fingerprint as hex string
    pub fingerprint: String,
    /// When the subkey was created
    pub creation_time: Timestamp,
    /// When the subkey expires (None if never)
    pub expiration_time: Option<Timestamp>,
    /// The purpose of this subkey
    pub key_type: KeyType,
    /// Whether this subkey has been revoked
    pub is_revoked: bool,
    /// Algorithm name (e.g., "RSA", "EdDSA", "ECDH"). Prefer
    /// [`algorithm_detail`](Self::algorithm_detail) for a disambiguated form.
    pub algorithm: String,
    /// Disambiguated algorithm classification. Unlike `algorithm`, this
    /// distinguishes `EdDSALegacy` from `Ed25519`, `ECDH/Curve25519` from
    /// `ECDH/NIST`, and so on.
    pub algorithm_detail: KeyAlgorithm,
    /// Key size in bits (e.g., 4096 for RSA, 256 for Curve25519)
    /// For RFC 9980 keys this measures encoded public parameters in bits,
    /// including both components of composite keys. It does not measure security strength.
    pub bit_length: usize,
    /// OpenPGP key packet version (V4 per RFC 4880, V6 per RFC 9580).
    pub key_version: KeyVersion,
}

/// Parsed OpenPGP key information.
#[derive(Debug, Clone)]
pub struct KeyInfo {
    /// List of User IDs associated with this key
    pub user_ids: Vec<UserIDInfo>,
    /// Primary key fingerprint as hex string
    pub fingerprint: String,
    /// Short key ID (last 16 hex characters)
    pub key_id: String,
    /// Whether this key contains secret key material
    pub is_secret: bool,
    /// When the key was created
    pub creation_time: Timestamp,
    /// When the key expires (None if never)
    pub expiration_time: Option<Timestamp>,
    /// Whether the primary key can sign
    pub can_primary_sign: bool,
    /// Whether the key has been revoked
    pub is_revoked: bool,
    /// When the key was revoked (if revoked)
    pub revocation_time: Option<Timestamp>,
    /// Information about all subkeys
    pub subkeys: Vec<SubkeyInfo>,
    /// OpenPGP key packet version of the primary key (V4 per RFC 4880, V6 per RFC 9580).
    pub key_version: KeyVersion,
    /// Disambiguated algorithm classification of the **primary key**. See
    /// [`KeyAlgorithm`] for how this differs from a plain `"EdDSA"` string.
    pub primary_algorithm_detail: KeyAlgorithm,
}

/// Detailed cipher information for a key component.
#[derive(Debug, Clone)]
pub struct KeyCipherDetails {
    /// Fingerprint of this key/subkey
    pub fingerprint: String,
    /// Algorithm name
    pub algorithm: String,
    /// Key size in bits
    /// For RFC 9980 keys this measures encoded public parameters in bits,
    /// including both components of composite keys. It does not measure security strength.
    pub bit_length: usize,
}

/// Lightweight view of a key suitable for list rendering. Populated
/// entirely from normalized SQL columns (schema v4+), with no OpenPGP
/// parse on the hot path. See [`crate::KeyStore::list_keys_summary`] and
/// [`crate::KeyStore::get_key_summary`].
#[derive(Debug, Clone)]
pub struct KeySummary {
    /// Primary key fingerprint (hex).
    pub fingerprint: String,
    /// Whether this key contains secret key material.
    pub is_secret: bool,
    /// Display UID chosen from live verified self-certifications when the key
    /// was last imported or its policy cache was rebuilt. For current UID
    /// validity, use `KeyStore::get_key_info`.
    pub primary_uid: Option<String>,
    /// All UIDs associated with this key, in insertion order.
    pub user_ids: Vec<UserIdSummary>,
    /// All subkeys (plus the primary), with cached algorithm info.
    pub subkeys: Vec<SubkeySummary>,
    /// Creation time of the cert's primary key.
    pub creation_time: Option<Timestamp>,
    /// Expiry from the primary key's self-signature (None = never).
    pub expiration_time: Option<Timestamp>,
    /// True if a primary-key revocation signature is present.
    pub is_revoked: bool,
    /// Time the primary key was revoked (if revoked).
    pub revocation_time: Option<Timestamp>,
}

/// One UID in a [`KeySummary`]. This is deliberately thinner than
/// [`UserIDInfo`] - it carries only what the SQL `user_ids` table
/// caches (no revocation status, no third-party certifications),
/// because callers who need those details already know to call
/// [`crate::KeyStore::get_key_info`] / [`crate::KeyStore::get_key`].
#[derive(Debug, Clone)]
pub struct UserIdSummary {
    /// Raw UID string (e.g. `"Alice <alice@example.com>"`).
    pub uid: String,
    /// Parsed email address if one could be extracted, else None.
    pub email: Option<String>,
}

/// One (primary or subkey) entry in a [`KeySummary`].
#[derive(Debug, Clone)]
pub struct SubkeySummary {
    /// Subkey fingerprint (hex). For the primary this equals
    /// [`KeySummary::fingerprint`].
    pub fingerprint: String,
    /// Short key ID (last 16 hex characters).
    pub key_id: String,
    /// Role tag: `"encryption" | "signing" | "authentication" |
    /// "certification" | "unknown"`. Cached on the `subkeys.key_type`
    /// column.
    pub key_type: String,
    /// Algorithm label (e.g. `"RSA"`, `"EdDSA"`, `"ECDH"`). May be
    /// NULL on pre-v4 rows if the backfill couldn't parse the blob.
    pub algorithm: Option<String>,
    /// Bit length. Same NULL caveat as `algorithm`.
    pub bit_length: Option<usize>,
}

/// Result of key generation.
///
/// The `secret_key` field is wrapped in `Zeroizing` to ensure the secret
/// key material is securely erased from memory when dropped.
#[derive(Debug)]
pub struct GeneratedKey {
    /// ASCII-armored public key
    pub public_key: String,
    /// Binary secret key data (passphrase-encrypted OpenPGP format, zeroized on drop)
    pub secret_key: Zeroizing<Vec<u8>>,
    /// Key fingerprint as hex string
    pub fingerprint: String,
}

/// Certification types for key signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CertificationType {
    /// Generic certification (0x10)
    Generic = 0,
    /// Persona certification - no verification done (0x11)
    Persona = 1,
    /// Casual certification - some verification (0x12)
    Casual = 2,
    /// Positive certification - thorough verification (0x13)
    Positive = 3,
}

impl CertificationType {
    /// Convert to the OpenPGP signature type value.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::CertificationType;
    ///
    /// assert_eq!(CertificationType::Positive.to_signature_type(), 0x13);
    /// ```
    pub fn to_signature_type(self) -> u8 {
        match self {
            CertificationType::Generic => 0x10,
            CertificationType::Persona => 0x11,
            CertificationType::Casual => 0x12,
            CertificationType::Positive => 0x13,
        }
    }
}

/// RSA public key components for external verification.
#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    /// Modulus as hex string
    pub n: String,
    /// Public exponent as hex string
    pub e: String,
}

/// Public key for signing verification (algorithm-specific).
#[derive(Debug, Clone)]
pub enum SigningPublicKey {
    /// Complete RFC 9980 signing parameters in OpenPGP wire order.
    /// Composite ML-DSA keys include both components.
    #[cfg(feature = "pqc")]
    Pqc {
        /// The signature algorithm that defines the parameter encoding.
        algorithm: KeyAlgorithm,
        /// Uppercase hex of the public parameters without a packet header.
        public: String,
    },
    /// RSA signing key
    Rsa(RsaPublicKey),
    /// Ed25519 signing key
    Ed25519 {
        /// Public key bytes as hex string
        public: String,
    },
    /// ECDSA signing key
    Ecdsa {
        /// Curve name (e.g., "nistp256", "nistp384")
        curve: String,
        /// Public point as hex string
        point: String,
    },
}

/// Information about a certification on a User ID.
#[derive(Debug, Clone, PartialEq)]
pub struct UIDCertification {
    /// Type of certification: "generic", "persona", "casual", "positive"
    pub certification_type: String,
    /// Creation time of the certification signature
    pub creation_time: Option<Timestamp>,
    /// Issuers of this certification as (type, value) pairs
    /// where type is "fingerprint" or "keyid"
    pub issuers: Vec<(String, String)>,
}

/// Information about a User ID on a key.
#[derive(Debug, Clone, PartialEq)]
pub struct UserIDInfo {
    /// The full UID string (e.g., "Name <email@example.com>")
    pub value: String,
    /// Whether this UID has been revoked
    pub revoked: bool,
    /// Whether this is the primary UID (per RFC 9580 Primary User ID subpacket)
    pub is_primary: bool,
    /// When the UID was revoked (from the revocation signature's creation time)
    pub revocation_time: Option<Timestamp>,
    /// Certifications on this UID by other keys
    pub certifications: Vec<UIDCertification>,
}

/// Information about an available (valid, non-expired, non-revoked) subkey.
#[derive(Debug, Clone)]
pub struct AvailableSubkey {
    /// Full fingerprint as hex string
    pub fingerprint: String,
    /// Short key ID (last 16 hex characters)
    pub key_id: String,
    /// When the subkey was created
    pub creation_time: Timestamp,
    /// When the subkey expires (None if never)
    pub expiration_time: Option<Timestamp>,
    /// The purpose of this subkey
    pub key_type: KeyType,
    /// Algorithm name
    pub algorithm: String,
    /// Key size in bits
    /// For RFC 9980 keys this measures encoded public parameters in bits,
    /// including both components of composite keys. It does not measure security strength.
    pub bit_length: usize,
}

// rpgp type conversions

impl CipherSuite {
    /// Get the rpgp KeyType for the primary key (signing/certification).
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::CipherSuite;
    ///
    /// let _primary_type = CipherSuite::Cv25519Modern.primary_key_type();
    /// ```
    pub fn primary_key_type(&self) -> pgp::composed::KeyType {
        match self {
            CipherSuite::Rsa2k => pgp::composed::KeyType::Rsa(2048),
            CipherSuite::Rsa4k => pgp::composed::KeyType::Rsa(4096),
            CipherSuite::Cv25519 => pgp::composed::KeyType::Ed25519Legacy,
            CipherSuite::Cv25519Modern => pgp::composed::KeyType::Ed25519,
            CipherSuite::NistP256 => {
                pgp::composed::KeyType::ECDSA(pgp::crypto::ecc_curve::ECCCurve::P256)
            }
            CipherSuite::NistP384 => {
                pgp::composed::KeyType::ECDSA(pgp::crypto::ecc_curve::ECCCurve::P384)
            }
            CipherSuite::NistP521 => {
                pgp::composed::KeyType::ECDSA(pgp::crypto::ecc_curve::ECCCurve::P521)
            }
            CipherSuite::Cv448Modern => pgp::composed::KeyType::Ed448,
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa65Ed25519 => pgp::composed::KeyType::MlDsa65Ed25519,
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa87Ed448 => pgp::composed::KeyType::MlDsa87Ed448,
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake128s => pgp::composed::KeyType::SlhDsaShake128s,
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake128f => pgp::composed::KeyType::SlhDsaShake128f,
            #[cfg(feature = "pqc")]
            CipherSuite::SlhDsaShake256s => pgp::composed::KeyType::SlhDsaShake256s,
            #[cfg(feature = "pqc")]
            CipherSuite::Ed25519MlKem768 => pgp::composed::KeyType::Ed25519,
        }
    }

    /// Get the rpgp KeyType for encryption subkeys.
    ///
    /// # Example
    ///
    /// ```
    /// use wecanencrypt::CipherSuite;
    ///
    /// let _encryption_type = CipherSuite::Cv25519Modern.encryption_key_type();
    /// ```
    pub fn encryption_key_type(&self) -> pgp::composed::KeyType {
        match self {
            CipherSuite::Rsa2k => pgp::composed::KeyType::Rsa(2048),
            CipherSuite::Rsa4k => pgp::composed::KeyType::Rsa(4096),
            CipherSuite::Cv25519 => {
                pgp::composed::KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::Curve25519Legacy)
            }
            CipherSuite::Cv25519Modern => pgp::composed::KeyType::X25519,
            CipherSuite::NistP256 => {
                pgp::composed::KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::P256)
            }
            CipherSuite::NistP384 => {
                pgp::composed::KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::P384)
            }
            CipherSuite::NistP521 => {
                pgp::composed::KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::P521)
            }
            CipherSuite::Cv448Modern => pgp::composed::KeyType::X448,
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa65Ed25519
            | CipherSuite::SlhDsaShake128s
            | CipherSuite::SlhDsaShake128f
            | CipherSuite::Ed25519MlKem768 => pgp::composed::KeyType::MlKem768X25519,
            #[cfg(feature = "pqc")]
            CipherSuite::MlDsa87Ed448 | CipherSuite::SlhDsaShake256s => {
                pgp::composed::KeyType::MlKem1024X448
            }
        }
    }
}
