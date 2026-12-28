//! Network key discovery helpers.
//!
//! With the `network` feature, this module can fetch public certificates via
//! Web Key Directory (WKD) and common keyserver endpoints. With the `dane`
//! feature, it can query DNS OPENPGPKEY records. Returned bytes are parsed
//! before success is reported, so callers receive data that rPGP accepts as an
//! OpenPGP certificate.
//!
//! These functions perform blocking network I/O. Use them from a blocking
//! worker thread when integrating with async applications.

use crate::error::{Error, Result};
use crate::internal::{extract_uid_email, verified_uid_states_at};
#[cfg(feature = "network")]
use crate::internal::{
    fingerprint_to_hex, keyid_to_hex, most_recent_verified_binding_sig_with_backsig_budgeted,
};
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Timestamp};

/// Bound the HTTP body including ASCII armor. V6 PQC certificates can
/// accumulate large signatures across subkey renewals and certifications.
#[cfg(feature = "network")]
const MAX_KEY_RESPONSE_SIZE: u64 = 64 * 1024 * 1024;

/// rPGP iterates certificates inside one armor block. Reject trailing data
/// so a second block cannot hide an update outside that iterator.
fn public_certificates(
    bytes: &[u8],
) -> Result<(impl Iterator<Item = Result<SignedPublicKey>> + '_, bool)> {
    let (keys, headers) = SignedPublicKey::from_reader_many(bytes)?;
    if headers.is_some() {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::Parse("Invalid public key armor".into()))?;
        if !matches!(text.split_once("-----END PGP PUBLIC KEY BLOCK-----"), Some((_, rest)) if rest.trim().is_empty())
        {
            return Err(Error::Parse("Expected one public key armor block".into()));
        }
    }
    Ok((
        keys.map(|key| {
            let mut key = key.map_err(Error::from)?;
            crate::internal::fold_public_subkeys(&mut key);
            Ok(key)
        }),
        headers.is_some(),
    ))
}

/// A directory can supply multiple certificates. Combine all updates for
/// each primary before checking revocations or deciding which key to return.
fn directory_email_key(bodies: impl IntoIterator<Item = Vec<u8>>, email: &str) -> Result<Vec<u8>> {
    let mut positions = std::collections::HashMap::new();
    let mut certificates = Vec::new();
    // Each DNS record is a separate packet stream. WKD supplies one keyring.
    for body in bodies {
        let (keys, armored) = public_certificates(&body)?;
        for key in keys {
            let key = key?;
            let index = *positions
                .entry(key.primary_key.fingerprint())
                .or_insert(certificates.len());
            if let Some((existing, _)) = certificates.get_mut(index) {
                crate::keyring::merge_public_key(existing, key);
            } else {
                certificates.push((key, armored));
            }
        }
    }
    let (key, armored) = certificates
        .into_iter()
        .find(|(key, _)| matches_email(key, email))
        .ok_or_else(|| Error::KeyNotFound(format!("No verified User ID for {email}")))?;
    encode_public_key(&key, armored)
}

/// Check the requested binding without pruning other User IDs. On V4 keys
/// another User ID's self-certification can determine the primary expiry.
fn matches_email(key: &SignedPublicKey, email: &str) -> bool {
    let primary = &key.primary_key;
    if crate::internal::validate_live_public_primary(key).is_err() {
        return false;
    }
    let uid_states = verified_uid_states_at(primary, &key.details, Timestamp::now());
    key.details.users.iter().any(|user| {
        let Ok(uid) = std::str::from_utf8(user.id.id()) else {
            return false;
        };
        !uid.chars().any(char::is_control)
            && uid.matches('<').count() <= 1
            && extract_uid_email(uid).is_some_and(|addr| addr.eq_ignore_ascii_case(email))
            && uid_states
                .get(user.id.id())
                .is_some_and(|state| state.live_cert().is_some())
    })
}

/// Preserve the transport format while returning only the checked public key.
fn encode_public_key(key: &SignedPublicKey, armored: bool) -> Result<Vec<u8>> {
    if armored {
        Ok(key.to_armored_bytes(None.into())?)
    } else {
        Ok(key.to_bytes()?)
    }
}

/// Maximum number of HTTPS redirects followed during a WKD lookup.
#[cfg(feature = "network")]
const MAX_WKD_REDIRECTS: usize = 5;

/// Return true if `ip` is loopback, private, link-local, unspecified, or
/// otherwise not globally routable (used to block WKD SSRF redirects).
#[cfg(feature = "network")]
fn is_non_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                // 192.0.0.0/24 except the PCP and TURN anycast addresses.
                || (octets[..3] == [192, 0, 0] && !matches!(octets[3], 9 | 10))
                || matches!(octets, [198, 18 | 19, ..]) // 198.18.0.0/15 benchmarking
                || octets[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_global_ip(std::net::IpAddr::V4(v4));
            }
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local
                || segments[..3] == [0x64, 0xff9b, 1] // 64:ff9b:1::/48 local-use translation
                || segments[..4] == [0x100, 0, 0, 0] // 100::/64 discard-only
                || segments[..4] == [0x100, 0, 0, 1] // 100:0:0:1::/64 dummy IPv6
                || segments[0] == 0x5f00 // 5f00::/16 SRv6 SIDs
                || segments[..3] == [0x2001, 2, 0] // 2001:2::/48 benchmarking
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x3fff && segments[1] < 0x1000) // 3fff::/20 documentation
        }
    }
}

/// Return true if `url` points at a loopback host (`127.0.0.0/8`, `::1`,
/// IPv4-mapped loopback, or `localhost`).
#[cfg(feature = "network")]
fn is_loopback_host(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    let normalized = host.trim_end_matches('.');
    normalized.eq_ignore_ascii_case("localhost")
}

/// Check both initial URLs and redirects. The connector skips DNS for IP literals.
#[cfg(feature = "network")]
fn validate_wkd_target(
    url: &reqwest::Url,
    previous_count: usize,
) -> std::result::Result<(), &'static str> {
    // reqwest includes the initial URL, so the first redirect has count 1.
    if previous_count > MAX_WKD_REDIRECTS {
        return Err("too many WKD redirects");
    }
    if url.scheme() != "https" {
        return Err("WKD target must use HTTPS");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("WKD target must not contain credentials");
    }
    let Some(host) = url.host_str() else {
        return Err("WKD target missing host");
    };
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        if is_non_global_ip(ip) {
            return Err("WKD request to non-global IP address is forbidden");
        }
        return Ok(());
    }
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost")
        || normalized
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost"))
    {
        return Err("WKD request to localhost is forbidden");
    }
    Ok(())
}

#[cfg(feature = "network")]
fn wkd_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match validate_wkd_target(attempt.url(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    })
}

/// Validate the entire answer before reqwest can try any of its addresses.
/// The connector receives those same addresses, with no second DNS lookup.
#[cfg(feature = "network")]
struct WkdResolver<F>(F);

#[cfg(feature = "network")]
impl<F, Fut> reqwest::dns::Resolve for WkdResolver<F>
where
    F: Fn(reqwest::dns::Name) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send + 'static,
{
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let lookup = (self.0)(name);
        Box::pin(async move {
            let addresses = lookup.await?;
            if addresses.is_empty() || addresses.iter().any(|addr| is_non_global_ip(addr.ip())) {
                return Err("WKD requires exclusively global DNS addresses".into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(feature = "network")]
async fn lookup_wkd_host(name: reqwest::dns::Name) -> std::io::Result<Vec<std::net::SocketAddr>> {
    // Let reqwest supply the port from the original HTTPS URL.
    Ok(tokio::net::lookup_host((name.as_str(), 0)).await?.collect())
}

#[cfg(feature = "network")]
fn wkd_client<F>(resolver: WkdResolver<F>) -> Result<reqwest::blocking::Client>
where
    WkdResolver<F>: reqwest::dns::Resolve + 'static,
{
    reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // A proxy could resolve the destination independently of our resolver.
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(resolver))
        .redirect(wkd_redirect_policy())
        .build()
        .map_err(|e| Error::Network(e.to_string()))
}

#[cfg(feature = "network")]
fn fetch_wkd_urls(urls: &[String], email: &str) -> Result<Vec<u8>> {
    let client = wkd_client(WkdResolver(lookup_wkd_host))?;
    let mut last_error = None;

    for url in urls {
        let url =
            reqwest::Url::parse(url).map_err(|_| Error::InvalidInput("Invalid WKD URL".into()))?;
        if let Err(reason) = validate_wkd_target(&url, 0) {
            last_error = Some(reason.to_string());
            continue;
        }
        match client.get(url).send() {
            Ok(response) if response.status() == reqwest::StatusCode::OK => {
                return directory_email_key([read_response_limited(response)?], email);
            }
            Ok(response) if response.status() == reqwest::StatusCode::NOT_FOUND => {}
            Ok(response) => {
                last_error = Some(format!("WKD lookup failed (HTTP {})", response.status()))
            }
            Err(err) => last_error = Some(err.without_url().to_string()),
        }
    }

    match last_error {
        Some(message) => Err(Error::Network(message)),
        None => Err(Error::KeyNotFound(format!("No WKD key for {email}"))),
    }
}

/// Fetch a key from Web Key Directory (WKD) by email address.
///
/// WKD is a standard for distributing OpenPGP keys via HTTPS. It uses the
/// domain from the email address to construct URLs where keys can be found.
/// Initial requests and redirects use direct HTTPS connections without system
/// proxies. WKD rejects non-global IP literals and DNS answers containing any
/// non-global address.
///
/// # Arguments
/// * `email` - Email address to look up
///
/// # Returns
/// The complete matching certificate, including its other User IDs. Copies
/// with the same primary fingerprint are merged before validation.
/// WKD relies on the domain's publication policy for mailbox ownership.
///
/// # Errors
/// Returns an error for invalid input, network or parsing failures, or
/// when no live, verified match is available.
///
/// # Example
/// ```no_run
/// use wecanencrypt::fetch_key_by_email;
///
/// let key = fetch_key_by_email("user@example.com").unwrap();
/// println!("Fetched {} bytes", key.len());
/// ```
#[cfg(feature = "network")]
pub fn fetch_key_by_email(email: &str) -> Result<Vec<u8>> {
    let (local, domain) = parse_email(email)?;

    // Try advanced method first, then direct method
    let urls = wkd_urls(&local, &domain);
    fetch_wkd_urls(&urls, email)
}

/// Fetch a public certificate by primary or bound subkey fingerprint via VKS.
///
/// # Arguments
/// * `fingerprint` - The key fingerprint (40 or 64 hex characters)
/// * `keyserver` - Optional keyserver URL (defaults to keys.openpgp.org)
///
/// # Returns
/// The matching certificate, including updates without User IDs. A signing
/// subkey must also have signed a binding to the returned primary key.
///
/// # Errors
/// Invalid identifiers return [`Error::InvalidInput`]. A missing or mismatched
/// key returns [`Error::KeyNotFound`]. HTTP failures other than 404 return
/// [`Error::Network`] with the status. Malformed or multiple certificates fail parsing.
///
/// # Example
/// ```no_run
/// use wecanencrypt::fetch_key_by_fingerprint;
///
/// let key = fetch_key_by_fingerprint(
///     "A4F388BBB194925AE301F844C52B42177857DD79",
///     None,
/// ).unwrap();
/// println!("Fetched {} bytes", key.len());
/// ```
#[cfg(feature = "network")]
pub fn fetch_key_by_fingerprint(fingerprint: &str, keyserver: Option<&str>) -> Result<Vec<u8>> {
    fetch_by_identifier(fingerprint, keyserver, Identifier::Fingerprint)
}

/// Fetch a public certificate by primary or bound subkey long key ID via VKS.
///
/// # Arguments
/// * `key_id` - The key ID (16 hex characters)
/// * `keyserver` - Optional keyserver URL (defaults to keys.openpgp.org)
///
/// # Returns
/// The matching certificate, including updates without User IDs. A signing
/// subkey must also have signed a binding to the returned primary key.
///
/// # Errors
/// Invalid identifiers return [`Error::InvalidInput`]. A missing or mismatched
/// key returns [`Error::KeyNotFound`]. HTTP failures other than 404 return
/// [`Error::Network`] with the status. Malformed or multiple certificates fail parsing.
///
/// # Example
/// ```no_run
/// use wecanencrypt::fetch_key_by_keyid;
///
/// let key = fetch_key_by_keyid("7857DD79C52B4217", None).unwrap();
/// println!("Fetched {} bytes", key.len());
/// ```
#[cfg(feature = "network")]
pub fn fetch_key_by_keyid(key_id: &str, keyserver: Option<&str>) -> Result<Vec<u8>> {
    fetch_by_identifier(key_id, keyserver, Identifier::KeyId)
}

#[cfg(feature = "network")]
enum Identifier {
    Fingerprint,
    KeyId,
}

#[cfg(feature = "network")]
impl Identifier {
    fn matches(&self, key: &impl pgp::types::KeyDetails, id: &str) -> bool {
        match self {
            Self::Fingerprint => fingerprint_to_hex(key) == id,
            Self::KeyId => keyid_to_hex(key) == id,
        }
    }
}

/// Test alias for the shared embedded back-signature limit used by VKS lookup.
///
/// Bounds worst-case CPU work against attacker-controlled keyserver responses
/// that prepend many invalid unhashed `EmbeddedSignature` subpackets (or
/// repeat matching subkey packets), while still allowing valid back-signatures
/// that follow a small number of earlier invalid hashed or unhashed entries.
#[cfg(all(test, feature = "network"))]
const MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS: usize = 32;

/// Require a signing subkey's back signature on the latest verified binding.
/// An older binding cannot supply a missing back signature.
///
/// Inspects `EmbeddedSignature` subpackets across both hashed and unhashed
/// areas via [`crate::internal::verified_subkey_backsig_budgeted`] using a
/// shared per-lookup policy budget for outer bindings and back-signatures.
/// Exhaustion fails closed for an untrusted keyserver response.
#[cfg(feature = "network")]
fn has_verified_lookup_binding(
    primary: &pgp::packet::PublicKey,
    subkey: &pgp::composed::SignedPublicSubKey,
    budget: &mut crate::internal::PolicyVerifyBudget,
) -> bool {
    most_recent_verified_binding_sig_with_backsig_budgeted(primary, subkey, budget).is_some()
}

/// A server may return the primary certificate for a subkey lookup. Require
/// a verified binding even for refreshes of expired or revoked subkeys.
#[cfg(feature = "network")]
fn fetch_by_identifier(input: &str, keyserver: Option<&str>, kind: Identifier) -> Result<Vec<u8>> {
    let id = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    let endpoint = match kind {
        Identifier::Fingerprint if matches!(id.len(), 40 | 64) => "by-fingerprint",
        Identifier::KeyId if id.len() == 16 => "by-keyid",
        _ => return Err(Error::InvalidInput("Invalid VKS identifier length".into())),
    };
    if !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidInput(
            "Expected a hexadecimal VKS identifier".into(),
        ));
    }
    let id = id.to_ascii_uppercase();
    let (key, armored) = vks_get(keyserver, endpoint, &id)?;
    let primary = &key.primary_key;
    let mut policy_budget = crate::internal::PolicyVerifyBudget::default();
    if !kind.matches(primary, &id)
        && !key.public_subkeys.iter().any(|subkey| {
            kind.matches(&subkey.key, &id)
                && has_verified_lookup_binding(primary, subkey, &mut policy_budget)
        })
    {
        return Err(Error::KeyNotFound(format!(
            "Certificate does not match {id}"
        )));
    }
    encode_public_key(&key, armored)
}

/// Fetch a key from a VKS keyserver by email address.
///
/// This queries keyservers that implement the VKS (Verifying Key Server)
/// protocol, such as keys.openpgp.org, using the `/vks/v1/by-email/` endpoint.
///
/// Unlike [`fetch_key_by_email`] which uses WKD (querying the email domain),
/// this function queries a centralized keyserver directly.
///
/// # Arguments
/// * `email` - Email address to look up
/// * `keyserver` - Optional keyserver URL (defaults to keys.openpgp.org)
///
/// # Returns
/// The complete public certificate with a live self-certification for this
/// address. The selected VKS must be trusted to verify mailbox control.
/// This function never falls back to another lookup method.
///
/// # Errors
/// Returns [`Error::InvalidInput`] for malformed addresses, [`Error::KeyNotFound`]
/// for HTTP 404 or no verified match, and [`Error::Network`] for other HTTP
/// failures including 429 and 5xx. Malformed or multiple certificates fail parsing.
///
/// # Example
/// ```no_run
/// use wecanencrypt::fetch_key_by_email_from_keyserver;
///
/// let key = fetch_key_by_email_from_keyserver("user@example.com", None).unwrap();
/// println!("Fetched {} bytes", key.len());
/// ```
#[cfg(feature = "network")]
pub fn fetch_key_by_email_from_keyserver(email: &str, keyserver: Option<&str>) -> Result<Vec<u8>> {
    parse_email(email)?;
    let (key, armored) = vks_get(keyserver, "by-email", email)?;
    if !matches_email(&key, email) {
        return Err(Error::KeyNotFound(format!(
            "No verified User ID for {email}"
        )));
    }
    encode_public_key(&key, armored)
}

/// Encode the query as one URI component, even for addresses with +, / or #.
#[cfg(feature = "network")]
fn encode_component(value: &str) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    const RESERVED: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(value, RESERVED).to_string()
}

/// Validate a VKS base URL: require HTTPS for all remote keyservers, permitting
/// plaintext HTTP only for loopback hosts (`127.0.0.0/8`, `::1`, `localhost`).
#[cfg(feature = "network")]
fn validate_vks_base_url(server: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(server)
        .map_err(|_| Error::InvalidInput("Invalid VKS server URL".into()))?;
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(Error::InvalidInput("Invalid VKS base URL".into()));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(&url) => Ok(url),
        "http" => Err(Error::InvalidInput(
            "VKS server URL must use HTTPS (plaintext HTTP is only permitted for loopback hosts)"
                .into(),
        )),
        _ => Err(Error::InvalidInput("Expected an HTTPS VKS base URL".into())),
    }
}

/// Keep lookups on the chosen VKS endpoint. A redirect could bypass the
/// server's by-email publication policy or disclose the query elsewhere.
#[cfg(feature = "network")]
fn vks_get(
    keyserver: Option<&str>,
    endpoint: &str,
    value: &str,
) -> Result<(SignedPublicKey, bool)> {
    let server = keyserver.unwrap_or("https://keys.openpgp.org");
    let mut url = validate_vks_base_url(server)?;
    url.set_path(&format!(
        "{}/vks/v1/{endpoint}/{}",
        url.path().trim_end_matches('/'),
        encode_component(value)
    ));
    let response = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .and_then(|client| client.get(url).send())
        .map_err(|e| Error::Network(e.without_url().to_string()))?;

    let status = response.status();
    match status {
        reqwest::StatusCode::OK => {
            let bytes = read_response_limited(response)?;
            let (mut keys, armored) = public_certificates(&bytes)?;
            let key = keys
                .next()
                .ok_or_else(|| Error::Parse("Empty VKS response".into()))??;
            if keys.next().is_some() {
                return Err(Error::Parse("Expected exactly one VKS certificate".into()));
            }
            Ok((key, armored))
        }
        reqwest::StatusCode::NOT_FOUND => Err(Error::KeyNotFound(format!("No key for {value}"))),
        reqwest::StatusCode::TOO_MANY_REQUESTS => {
            Err(Error::Network(format!("VKS rate limited (HTTP {status})")))
        }
        _ => Err(Error::Network(format!("VKS lookup failed (HTTP {status})"))),
    }
}

/// Enforce the limit while reading, including responses without Content-Length.
#[cfg(feature = "network")]
fn read_response_limited(response: reqwest::blocking::Response) -> Result<Vec<u8>> {
    let length = response.content_length();
    read_key_body(response, length, MAX_KEY_RESPONSE_SIZE)
}

#[cfg(feature = "network")]
fn read_key_body(mut body: impl std::io::Read, length: Option<u64>, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let too_large = || Error::Network(format!("Key response exceeds {limit} bytes"));
    if length.is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    let read_error = |e: std::io::Error| Error::Network(e.to_string());
    body.by_ref()
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    // Probe separately so an oversized body cannot double the Vec for one byte.
    if bytes.len() as u64 == limit && body.read(&mut [0]).map_err(read_error)? != 0 {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Require a bare address and keep URI delimiters out of the WKD host.
fn parse_email(email: &str) -> Result<(String, String)> {
    let invalid = || Error::InvalidInput("Expected a bare email address".into());
    let (local, domain) = email.split_once('@').ok_or_else(invalid)?;
    if local.is_empty()
        || local.contains(['<', '>'])
        || email.chars().any(|c| c.is_whitespace() || c.is_control())
        || domain.split('.').any(|label| {
            label.is_empty() || !label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
    {
        return Err(invalid());
    }
    Ok((local.to_lowercase(), domain.to_lowercase()))
}

/// Generate WKD URLs for a given email address.
/// Returns both advanced and direct method URLs.
#[cfg(feature = "network")]
fn wkd_urls(local: &str, domain: &str) -> Vec<String> {
    use sha1::{Digest, Sha1};

    // Z-base32 encoding for WKD
    let hash = {
        let mut hasher = Sha1::new();
        hasher.update(local.as_bytes());
        let result = hasher.finalize();
        zbase32_encode(&result)
    };

    let local = encode_component(local);
    vec![
        // Advanced method
        format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local}",
            domain = domain,
            hash = hash,
            local = local
        ),
        // Direct method
        format!(
            "https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local}",
            domain = domain,
            hash = hash,
            local = local
        ),
    ]
}

/// Z-base32 encoding (used by WKD).
#[cfg(feature = "network")]
fn zbase32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits_in_buffer += 8;

        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let index = ((buffer >> bits_in_buffer) & 0x1f) as usize;
            result.push(ALPHABET[index] as char);
        }
    }

    if bits_in_buffer > 0 {
        let index = ((buffer << (5 - bits_in_buffer)) & 0x1f) as usize;
        result.push(ALPHABET[index] as char);
    }

    result
}

// --- DANE OPENPGPKEY (RFC 7929) support ---

/// Construct the OPENPGPKEY DNS name for an email address per RFC 7929.
///
/// Takes the local part of the email, SHA-256 hashes it, truncates to
/// 28 octets (224 bits), hex-encodes (56 chars), and prepends to
/// `_openpgpkey.<domain>`.
#[cfg(feature = "dane")]
fn openpgpkey_name(local: &str, domain: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(local.as_bytes());
    let hash = hasher.finalize();
    // Truncate to first 28 octets (224 bits) per RFC 7929 Section 3
    let truncated = &hash[..28];
    let hex = hex::encode(truncated);
    format!("{}._openpgpkey.{}", hex, domain)
}

/// Format a raw resolver IP or socket address as a valid `SocketAddr` string
/// (defaulting to port 53 and properly bracketing IPv6 addresses).
#[cfg(feature = "dane")]
fn format_resolver_addr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.to_string());
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, 53).to_string());
    }
    None
}

/// Parse the first usable nameserver from `/etc/resolv.conf` content.
#[cfg(feature = "dane")]
fn parse_resolv_conf_resolver(contents: &str) -> Option<String> {
    for line in contents.lines() {
        let line = line.trim();
        if !line.starts_with('#') && line.starts_with("nameserver") {
            if let Some(addr) = line.split_whitespace().nth(1) {
                if let Some(formatted) = format_resolver_addr(addr) {
                    return Some(formatted);
                }
            }
        }
    }
    None
}

/// Get the system's configured DNS resolver address.
///
/// Reads the system DNS configuration in a platform-appropriate way:
/// - Linux/macOS: parses `/etc/resolv.conf`
/// - macOS fallback: queries `scutil --dns`
/// - Windows: queries `PowerShell Get-DnsClientServerAddress`
/// - Fallback: `1.1.1.1:53`
#[cfg(feature = "dane")]
fn get_system_resolver() -> String {
    // Linux & macOS: /etc/resolv.conf is authoritative.
    // VPN clients (Mullvad, WireGuard, etc.) update this file when active.
    #[cfg(unix)]
    {
        if let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") {
            if let Some(resolved) = parse_resolv_conf_resolver(&contents) {
                return resolved;
            }
        }
    }

    // macOS fallback: if /etc/resolv.conf is empty or missing,
    // query scutil which reflects the live system DNS config
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("scutil").arg("--dns").output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("nameserver[") {
                    // Format: "nameserver[0] : 10.64.0.1" or "nameserver[0] : 2001:4860:4860::8888"
                    if let Some((_, addr)) = trimmed.split_once(':') {
                        if let Some(formatted) = format_resolver_addr(addr) {
                            return formatted;
                        }
                    }
                }
            }
        }
    }

    // Windows: read DNS from PowerShell
    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = std::process::Command::new("powershell")
            .args([
                "-Command",
                "(Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -First 1).ServerAddresses[0]",
            ])
            .output()
        {
            let addr = String::from_utf8_lossy(&output.stdout);
            if let Some(formatted) = format_resolver_addr(&addr) {
                return formatted;
            }
        }
    }

    // Ultimate fallback
    "1.1.1.1:53".to_string()
}

/// Verify that a DNS response matches our query transaction ID, message type,
/// opcode, and question section (name, `OPENPGPKEY` type, and `IN` class).
#[cfg(feature = "dane")]
fn validate_dns_response(
    response: &hickory_proto::op::Message,
    expected_id: u16,
    expected_name: &hickory_proto::rr::Name,
) -> Result<()> {
    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::{DNSClass, RecordType};

    if response.metadata.id != expected_id {
        return Err(Error::Network(
            "DNS response transaction ID does not match query".into(),
        ));
    }
    if response.metadata.message_type != MessageType::Response {
        return Err(Error::Network(
            "DNS packet is not a valid response message".into(),
        ));
    }
    if response.metadata.op_code != OpCode::Query {
        return Err(Error::Network("Unexpected DNS response opcode".into()));
    }
    if response.queries.len() != 1 {
        return Err(Error::Network(
            "DNS response question count does not match query".into(),
        ));
    }
    let question = &response.queries[0];
    if question.name() != expected_name
        || question.query_type() != RecordType::OPENPGPKEY
        || question.query_class() != DNSClass::IN
    {
        return Err(Error::Network(
            "DNS response question does not match query".into(),
        ));
    }
    Ok(())
}

/// Send a DNS query over UDP, falling back to TCP if the response is truncated.
#[cfg(feature = "dane")]
fn dns_query(name: &str, resolver: &str) -> Result<Vec<Vec<u8>>> {
    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use hickory_proto::serialize::binary::BinDecodable;
    use std::net::{SocketAddr, UdpSocket};
    use std::str::FromStr;
    use std::time::Duration;

    let mut dns_name = Name::from_str(name)
        .map_err(|e| Error::Network(format!("Invalid DNS name '{}': {}", name, e)))?;
    dns_name.set_fqdn(true);

    // Build the query message with DNSSEC DO/AD bits set (RFC 6840 §5.7)
    let tx_id = rand::random::<u16>();
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.metadata.authentic_data = true;

    let mut query = Query::new();
    query.set_name(dns_name.clone());
    query.set_query_type(RecordType::OPENPGPKEY);
    msg.add_query(query);

    // Add EDNS(0) OPT record for larger UDP buffer and DNSSEC OK (DO) flag
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    edns.set_version(0);
    edns.set_dnssec_ok(true);
    msg.set_edns(edns);

    let wire = msg
        .to_vec()
        .map_err(|e| Error::Network(format!("Failed to serialize DNS query: {}", e)))?;

    let resolver_addr: SocketAddr = resolver
        .parse()
        .map_err(|e| Error::Network(format!("Invalid resolver address '{}': {}", resolver, e)))?;

    // Bind matching IPv4/IPv6 family and connect() to the resolver so the OS
    // kernel filters out UDP datagrams from any other source address/port.
    let bind_addr = match resolver_addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| Error::Network(format!("Failed to bind UDP socket: {}", e)))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| Error::Network(format!("Failed to set socket read timeout: {}", e)))?;
    socket
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| Error::Network(format!("Failed to set socket write timeout: {}", e)))?;
    socket
        .connect(resolver_addr)
        .map_err(|e| Error::Network(format!("Failed to connect UDP socket: {}", e)))?;
    socket
        .send(&wire)
        .map_err(|e| Error::Network(format!("Failed to send DNS query: {}", e)))?;

    let mut buf = vec![0u8; 65535];
    let len = socket
        .recv(&mut buf)
        .map_err(|e| Error::Network(format!("Failed to receive DNS response: {}", e)))?;
    let mut response = Message::from_bytes(&buf[..len])
        .map_err(|e| Error::Network(format!("Failed to parse DNS response: {}", e)))?;
    validate_dns_response(&response, tx_id, &dns_name)?;

    // Check if truncated - retry over TCP
    if response.metadata.truncation {
        response = dns_query_tcp(resolver_addr, &wire)?;
        validate_dns_response(&response, tx_id, &dns_name)?;
        if response.metadata.truncation {
            return Err(Error::Network("Truncated DNS response over TCP".into()));
        }
    }

    if !response.metadata.authentic_data {
        log::debug!(
            "DANE OPENPGPKEY response for {} did not set DNSSEC AD flag",
            name
        );
    }

    // Check response code
    match response.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => {
            return Err(Error::KeyNotFound(format!(
                "No OPENPGPKEY DNS record found for {}",
                name
            )));
        }
        code => {
            return Err(Error::Network(format!(
                "DNS query failed with response code: {}",
                code
            )));
        }
    }

    let mut records = Vec::new();
    for record in response.answers {
        if let hickory_proto::rr::RData::OPENPGPKEY(key) = record.data {
            records.push(key.public_key);
        }
    }
    if records.is_empty() {
        return Err(Error::KeyNotFound(format!(
            "No OPENPGPKEY record in DNS response for {name}"
        )));
    }
    Ok(records)
}

/// TCP fallback for truncated DNS responses.
#[cfg(feature = "dane")]
fn dns_query_tcp(
    resolver_addr: std::net::SocketAddr,
    wire: &[u8],
) -> Result<hickory_proto::op::Message> {
    use hickory_proto::op::Message;
    use hickory_proto::serialize::binary::BinDecodable;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let wire_len = u16::try_from(wire.len())
        .map_err(|_| Error::Network("DNS query exceeds maximum TCP message size".into()))?;
    let mut stream = TcpStream::connect_timeout(&resolver_addr, Duration::from_secs(10))
        .map_err(|e| Error::Network(format!("TCP connection to DNS resolver failed: {}", e)))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| Error::Network(format!("Failed to set TCP read timeout: {}", e)))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| Error::Network(format!("Failed to set TCP write timeout: {}", e)))?;

    // TCP DNS: 2-byte length prefix
    let len_bytes = wire_len.to_be_bytes();
    stream
        .write_all(&len_bytes)
        .map_err(|e| Error::Network(format!("Failed to write DNS query length: {}", e)))?;
    stream
        .write_all(wire)
        .map_err(|e| Error::Network(format!("Failed to write DNS query: {}", e)))?;

    // Read 2-byte response length
    let mut resp_len_buf = [0u8; 2];
    stream
        .read_exact(&mut resp_len_buf)
        .map_err(|e| Error::Network(format!("Failed to read DNS response length: {}", e)))?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;

    // Read response
    let mut resp_buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_buf)
        .map_err(|e| Error::Network(format!("Failed to read DNS response: {}", e)))?;

    Message::from_bytes(&resp_buf)
        .map_err(|e| Error::Network(format!("Failed to parse DNS response: {}", e)))
}

/// Fetch an OpenPGP key via DNS DANE OPENPGPKEY record (RFC 7929).
///
/// Checks all OPENPGPKEY records (TYPE 61) in the DNS answer, merging copies
/// of each primary key before checking revocations and selecting a match.
/// The local part of the email is SHA-256 hashed and truncated per RFC 7929
/// to construct the DNS query name.
///
/// # Arguments
///
/// * `email` - Email address to look up
/// * `dns_resolver` - Optional DNS resolver address (e.g. "8.8.8.8:53").
///   If `None`, uses the system's configured DNS resolver (from `/etc/resolv.conf`
///   on Linux/macOS, or platform-appropriate method on Windows).
///
/// Returns the complete certificate after checking for a live self-certified
/// User ID matching the address.
///
/// # Errors
/// Invalid addresses, DNS errors, malformed certificates and missing or
/// unverified bindings fail the lookup.
///
/// # DNSSEC
///
/// This function does not perform local DNSSEC validation. For production use,
/// ensure the DNS resolver performs DNSSEC validation. The system resolver or
/// well-known public resolvers (1.1.1.1, 8.8.8.8) typically validate DNSSEC.
///
/// # Example
///
/// ```no_run
/// use wecanencrypt::fetch_key_by_email_from_dane;
///
/// // Use system DNS resolver
/// let key = fetch_key_by_email_from_dane("user@example.com", None).unwrap();
///
/// // Use a specific DNS resolver
/// let key = fetch_key_by_email_from_dane("user@example.com", Some("8.8.8.8:53")).unwrap();
/// ```
#[cfg(feature = "dane")]
pub fn fetch_key_by_email_from_dane(email: &str, dns_resolver: Option<&str>) -> Result<Vec<u8>> {
    let (local, domain) = parse_email(email)?;
    let name = openpgpkey_name(&local, &domain);

    let resolver = match dns_resolver {
        Some(r) => r.to_string(),
        None => get_system_resolver(),
    };

    let records = dns_query(&name, &resolver)?;
    directory_email_key(records, email)
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "network", feature = "dane"))]
    use super::*;

    #[test]
    #[cfg(feature = "network")]
    fn test_zbase32_encode() {
        // Test vector from the WKD specification
        let input = b"test";
        let encoded = zbase32_encode(input);
        assert!(!encoded.is_empty());
    }

    #[test]
    fn directory_checks_all_copies_for_revocations_in_either_order() {
        use crate::{create_key_simple, get_pub_key, revoke_key, revoke_uid};
        let email = "alice@example.org";
        let alice = create_key_simple("", &[email]).unwrap();
        let binary = |armor: &str| {
            SignedPublicKey::from_reader_single(armor.as_bytes())
                .unwrap()
                .0
                .to_bytes()
                .unwrap()
        };
        let original = binary(&alice.public_key);
        let other = binary(
            &create_key_simple("", &["bob@example.org"])
                .unwrap()
                .public_key,
        );
        let multiple = [&other[..], &original[..], &original[..]].concat();
        assert_eq!(directory_email_key([multiple], email).unwrap(), original);
        for revoked in [
            revoke_uid(&alice.secret_key, email, "").unwrap(),
            revoke_key(&alice.secret_key, "").unwrap(),
        ] {
            let update = binary(&get_pub_key(&revoked).unwrap());
            for data in [
                [&original[..], &other[..], &update[..]].concat(),
                [&update[..], &other[..], &original[..]].concat(),
            ] {
                assert!(matches!(
                    directory_email_key([data], email),
                    Err(Error::KeyNotFound(_))
                ));
            }
        }
    }

    #[test]
    fn directory_keeps_valid_revocations_with_the_same_signature_value() {
        use crate::{create_key_simple, get_pub_key, revoke_key, revoke_uid};
        use pgp::packet::{Signature, SignatureType, Subpacket, SubpacketData};

        let email = "alice@example.org";
        let alice = create_key_simple("", &[email]).unwrap();
        for revoked in [
            revoke_uid(&alice.secret_key, email, "").unwrap(),
            revoke_key(&alice.secret_key, "").unwrap(),
        ] {
            let public = get_pub_key(&revoked).unwrap();
            let mut key = SignedPublicKey::from_reader_single(public.as_bytes())
                .unwrap()
                .0;
            let valid = key.to_bytes().unwrap();
            let details = &mut key.details;
            let sig = details
                .revocation_signatures
                .iter_mut()
                .chain(&mut details.users[0].signatures)
                .find(|s| {
                    matches!(
                        s.typ(),
                        Some(SignatureType::KeyRevocation | SignatureType::CertRevocation)
                    )
                })
                .unwrap();

            // Change the signed creation time but keep the original signature value.
            let mut config = sig.config().unwrap().clone();
            config.hashed_subpackets[0] = Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(1),
            ))
            .unwrap();
            *sig = Signature::from_config(
                config,
                sig.signed_hash_value().unwrap(),
                sig.signature().unwrap().clone(),
            )
            .unwrap();
            let invalid = key.to_bytes().unwrap();
            assert!(directory_email_key([invalid.clone()], email).is_ok());
            for data in [
                [invalid.as_slice(), valid.as_slice()].concat(),
                [valid.as_slice(), invalid.as_slice()].concat(),
            ] {
                assert!(matches!(
                    directory_email_key([data], email),
                    Err(Error::KeyNotFound(_))
                ));
            }
        }
    }

    #[test]
    fn directory_accepts_later_uid_recertification_across_split_packets() {
        use crate::{create_key, CipherSuite, SubkeyFlags};
        use pgp::composed::SignedSecretKey;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{Password, SignedUser, Tag};

        let email = "alice@example.org";
        let now = Timestamp::now().as_secs();
        let created = jiff::Timestamp::from_second(i64::from(now - 300)).unwrap();
        let generated = create_key(
            "",
            &[email],
            CipherSuite::Cv25519,
            Some(created),
            None,
            None,
            SubkeyFlags::encryption_only(),
            true,
            true,
        )
        .unwrap();
        let secret = SignedSecretKey::from_bytes(generated.secret_key.as_slice()).unwrap();
        let uid = secret.details.users[0].id.clone();
        let sign = |typ, at| {
            let mut cfg =
                SignatureConfig::from_key(&mut rand::rng(), &secret.primary_key, typ).unwrap();
            cfg.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    at,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    secret.primary_key.fingerprint(),
                ))
                .unwrap(),
            ];
            cfg.sign_certification(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &uid,
            )
            .unwrap()
        };
        let revocation = sign(SignatureType::CertRevocation, now - 60);
        let renewal = sign(SignatureType::CertPositive, now - 30);

        for renewal_first in [false, true] {
            let mut public = secret.to_public_key();
            let old = public.details.users[0].clone();
            let revoked = SignedUser::new(uid.clone(), vec![revocation.clone()]);
            let renewed = SignedUser::new(uid.clone(), vec![renewal.clone()]);
            public.details.users = if renewal_first {
                vec![renewed, old, revoked]
            } else {
                vec![old, revoked, renewed]
            };
            assert!(matches_email(&public, email));
            let bytes = public.to_bytes().unwrap();
            assert!(directory_email_key([bytes], email).is_ok());
        }
    }

    #[test]
    fn test_parse_email() {
        let (local, domain) = parse_email("user@example.com").unwrap();
        assert_eq!(local, "user");
        assert_eq!(domain, "example.com");

        assert!(parse_email("invalid").is_err());
    }

    #[test]
    #[cfg(feature = "network")]
    fn test_wkd_urls() {
        let urls = wkd_urls("test", "example.com");
        assert_eq!(urls.len(), 2);
        assert!(urls[0].contains("openpgpkey.example.com"));
        assert!(urls[1].contains("example.com/.well-known"));
        for url in wkd_urls("a+b&c", "example.com") {
            assert!(url.ends_with("?l=a%2Bb%26c"));
        }
    }

    #[cfg(feature = "network")]
    #[test]
    fn response_size_limit_checks_headers_and_streams() {
        let data = b"abcde";
        assert_eq!(read_key_body(&data[..4], None, 4).unwrap(), b"abcd");
        for length in [None, Some(3), Some(5)] {
            let mut reader = std::io::Cursor::new(data);
            let error = read_key_body(&mut reader, length, 4).unwrap_err();
            assert!(matches!(error, Error::Network(msg) if msg.contains("exceeds")));
            // An excessive declared length must fail before reading any bytes.
            assert_eq!(reader.position(), if length == Some(5) { 0 } else { 5 });
        }
    }

    #[cfg(feature = "network")]
    #[test]
    fn lookup_rejects_newer_split_binding_without_backsig() {
        use pgp::composed::SignedPublicSubKey;
        use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{KeyDetails, Password, Timestamp};

        let now_secs = Timestamp::now().as_secs();
        let created = jiff::Timestamp::from_second(i64::from(now_secs - 120)).unwrap();
        let alice = crate::create_key(
            "",
            &["alice@example.org"],
            crate::CipherSuite::Cv25519,
            Some(created),
            None,
            None,
            crate::SubkeyFlags::all(),
            true,
            true,
        )
        .unwrap();
        let secret = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let mut public = secret.to_public_key();
        let sign_idx = public
            .public_subkeys
            .iter()
            .position(|sk| sk.signatures.iter().any(|sig| sig.key_flags().sign()))
            .unwrap();
        let sign_subkey = public.public_subkeys[sign_idx].key.clone();
        let valid_backsig = public.public_subkeys[sign_idx]
            .signatures
            .iter()
            .flat_map(crate::internal::subkey_binding_embedded_signatures)
            .next()
            .cloned()
            .unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);

        // Make the original valid binding (with back-signature) strictly older
        // than `now_secs` so the newer live binding (without back-signature)
        // supersedes it without using a future-dated timestamp.
        let mut older_cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        older_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                now_secs - 60,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        ];
        public.public_subkeys[sign_idx].signatures = vec![older_cfg
            .sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                &sign_subkey,
            )
            .unwrap()];

        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &secret.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                now_secs,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let newer = cfg
            .sign_subkey_binding(
                &secret.primary_key,
                secret.primary_key.public_key(),
                &Password::empty(),
                &sign_subkey,
            )
            .unwrap();
        let duplicate = SignedPublicSubKey::new(sign_subkey.clone(), vec![newer]);

        for newer_first in [false, true] {
            let mut cert = public.clone();
            if newer_first {
                cert.public_subkeys.insert(sign_idx, duplicate.clone());
            } else {
                cert.public_subkeys.push(duplicate.clone());
            }
            let bytes = cert.to_bytes().unwrap();
            let (mut parsed, _) = public_certificates(&bytes).unwrap();
            let parsed = parsed.next().unwrap().unwrap();
            let subkey = parsed
                .public_subkeys
                .iter()
                .find(|sk| sk.key == sign_subkey)
                .unwrap();
            let mut budget = crate::internal::PolicyVerifyBudget::default();
            assert!(!has_verified_lookup_binding(
                &parsed.primary_key,
                subkey,
                &mut budget,
            ));
        }
    }

    #[cfg(feature = "network")]
    #[test]
    fn lookup_binding_accepts_valid_backsig_after_invalid_hashed_entry() {
        use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{KeyDetails, Password, Timestamp};

        let alice = crate::create_key_simple("", &["alice@example.org"]).unwrap();
        let mallory = crate::create_key_simple("", &["mallory@evil.example"]).unwrap();
        let alice_sec = crate::internal::parse_secret_key(&alice.secret_key).unwrap();
        let mallory_sec = crate::internal::parse_secret_key(&mallory.secret_key).unwrap();

        let sign_idx = alice_sec
            .secret_subkeys
            .iter()
            .position(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("alice has signing subkey");
        let alice_sign = &alice_sec.secret_subkeys[sign_idx];
        let mallory_sign = mallory_sec
            .secret_subkeys
            .iter()
            .find(|sk| sk.signatures.iter().any(|s| s.key_flags().sign()))
            .expect("mallory has signing subkey");

        let valid_backsig = alice_sign
            .key
            .sign_primary_key_binding(
                &mut rand::rng(),
                alice_sec.primary_key.public_key(),
                &Password::empty(),
            )
            .unwrap();
        let bogus_backsig = mallory_sign
            .key
            .sign_primary_key_binding(
                &mut rand::rng(),
                mallory_sec.primary_key.public_key(),
                &Password::empty(),
            )
            .unwrap();

        let mut flags = KeyFlags::default();
        flags.set_sign(true);

        // Binding whose hashed subpackets put the invalid EmbeddedSignature FIRST
        // and the valid back-signature SECOND.
        let mut cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &alice_sec.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                bogus_backsig.clone(),
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig))).unwrap(),
        ];
        let binding_with_valid_second = cfg
            .sign_subkey_binding(
                &alice_sec.primary_key,
                alice_sec.primary_key.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();

        let mut subkey_pub = alice_sec.to_public_key().public_subkeys[sign_idx].clone();
        subkey_pub.signatures = vec![binding_with_valid_second];
        let mut budget = crate::internal::PolicyVerifyBudget::default();
        assert!(
            has_verified_lookup_binding(
                alice_sec.primary_key.public_key(),
                &subkey_pub,
                &mut budget
            ),
            "VKS subkey lookup must accept a valid back-signature following an invalid hashed entry"
        );
        assert_eq!(
            budget.backsig_attempts,
            MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS - 2,
            "lookup must charge exactly 2 back-signature attempts (1 invalid + 1 valid)"
        );

        // Binding with ONLY the invalid hashed EmbeddedSignature must still be rejected.
        let mut bad_cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &alice_sec.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        bad_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                bogus_backsig.clone(),
            )))
            .unwrap(),
        ];
        let binding_only_invalid = bad_cfg
            .sign_subkey_binding(
                &alice_sec.primary_key,
                alice_sec.primary_key.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();
        subkey_pub.signatures = vec![binding_only_invalid];
        let mut budget_bad = crate::internal::PolicyVerifyBudget::default();
        assert!(
            !has_verified_lookup_binding(
                alice_sec.primary_key.public_key(),
                &subkey_pub,
                &mut budget_bad
            ),
            "VKS subkey lookup must reject a signing binding whose only hashed back-signature is invalid"
        );

        // Flood protection: a valid unhashed back-signature placed AFTER
        // `MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS` invalid unhashed entries must
        // fail closed at the lookup budget rather than verifying all entries,
        // while a valid entry placed within budget succeeds.
        let mut bare_cfg = SignatureConfig::from_key(
            &mut rand::rng(),
            &alice_sec.primary_key,
            SignatureType::SubkeyBinding,
        )
        .unwrap();
        bare_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice_sec.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let bare_binding = bare_cfg
            .sign_subkey_binding(
                &alice_sec.primary_key,
                alice_sec.primary_key.public_key(),
                &Password::empty(),
                alice_sign.key.public_key(),
            )
            .unwrap();
        let valid_backsig_2 = alice_sign
            .key
            .sign_primary_key_binding(
                &mut rand::rng(),
                alice_sec.primary_key.public_key(),
                &Password::empty(),
            )
            .unwrap();

        // Within budget: (MAX - 1) invalid entries followed by 1 valid entry -> accepted.
        let mut within_budget_binding = bare_binding.clone();
        for _ in 0..(MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS - 1) {
            within_budget_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                        bogus_backsig.clone(),
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        within_budget_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                    valid_backsig_2.clone(),
                )))
                .unwrap(),
            )
            .unwrap();
        subkey_pub.signatures = vec![within_budget_binding];
        let mut budget_within = crate::internal::PolicyVerifyBudget::default();
        assert!(
            has_verified_lookup_binding(
                alice_sec.primary_key.public_key(),
                &subkey_pub,
                &mut budget_within
            ),
            "valid back-signature on the final budgeted attempt must still be accepted"
        );
        assert_eq!(budget_within.backsig_attempts, 0);

        // Over budget: `MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS` invalid entries
        // followed by a valid entry (and 100 more) must fail closed at 0 budget.
        let mut flooded_binding = bare_binding;
        for _ in 0..MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS {
            flooded_binding
                .unhashed_subpacket_push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(
                        bogus_backsig.clone(),
                    )))
                    .unwrap(),
                )
                .unwrap();
        }
        flooded_binding
            .unhashed_subpacket_push(
                Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(valid_backsig_2)))
                    .unwrap(),
            )
            .unwrap();
        subkey_pub.signatures = vec![flooded_binding];
        let mut budget_flood = crate::internal::PolicyVerifyBudget::default();
        assert!(
            !has_verified_lookup_binding(
                alice_sec.primary_key.public_key(),
                &subkey_pub,
                &mut budget_flood
            ),
            "lookup must fail closed once MAX_LOOKUP_BACKSIG_VERIFY_ATTEMPTS is exhausted"
        );
        assert_eq!(budget_flood.backsig_attempts, 0);
    }

    #[test]
    #[cfg(feature = "dane")]
    fn test_openpgpkey_name() {
        // Verify the OPENPGPKEY DNS name construction per RFC 7929
        let name = openpgpkey_name("user", "example.com");
        // SHA-256("user") truncated to 28 octets, hex-encoded = 56 hex chars
        assert!(name.ends_with("._openpgpkey.example.com"));
        let hash_part = name.split("._openpgpkey.").next().unwrap();
        assert_eq!(
            hash_part.len(),
            56,
            "Hash should be 56 hex chars (28 octets)"
        );
        // Verify it's valid hex
        assert!(hash_part.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    #[cfg(feature = "dane")]
    fn test_openpgpkey_name_case_insensitive() {
        // Local part is already lowercased by parse_email
        let name1 = openpgpkey_name("user", "example.com");
        let name2 = openpgpkey_name("user", "example.com");
        assert_eq!(name1, name2);
    }

    #[test]
    #[cfg(feature = "dane")]
    fn test_dane_invalid_email() {
        use crate::error::Error;
        let result = fetch_key_by_email_from_dane("invalid", None);
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::InvalidInput(_) => {}
            other => panic!("Expected InvalidInput, got: {}", other),
        }
    }

    #[test]
    #[cfg(feature = "dane")]
    fn test_get_system_resolver() {
        let resolver = get_system_resolver();
        assert!(
            resolver.parse::<std::net::SocketAddr>().is_ok(),
            "Resolver should parse as SocketAddr: {}",
            resolver
        );
        assert!(
            resolver.ends_with(":53"),
            "Resolver should use port 53: {}",
            resolver
        );
    }

    #[test]
    #[cfg(feature = "dane")]
    fn format_resolver_addr_brackets_ipv6_and_parses_resolv_conf() {
        assert_eq!(
            format_resolver_addr("1.1.1.1").as_deref(),
            Some("1.1.1.1:53")
        );
        assert_eq!(format_resolver_addr("::1").as_deref(), Some("[::1]:53"));
        assert_eq!(
            format_resolver_addr("2001:4860:4860::8888").as_deref(),
            Some("[2001:4860:4860::8888]:53")
        );
        assert_eq!(
            format_resolver_addr("[::1]:5353").as_deref(),
            Some("[::1]:5353")
        );
        assert_eq!(format_resolver_addr("not-an-ip"), None);

        assert_eq!(
            parse_resolv_conf_resolver(
                "# comment\nsearch example.org\nnameserver ::1\nnameserver 1.1.1.1\n"
            )
            .as_deref(),
            Some("[::1]:53")
        );
        assert_eq!(
            parse_resolv_conf_resolver("nameserver bogus\nnameserver 9.9.9.9\n").as_deref(),
            Some("9.9.9.9:53")
        );
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_redirect_policy_allows_public_https_and_blocks_downgrades_and_ssrf() {
        let allowed = [
            "https://wkd.provider.example/.well-known/openpgpkey/example.org/hu/abc",
            "https://93.184.216.34/.well-known/openpgpkey/hu/abc",
            "https://192.0.0.9/",
            "https://192.0.0.10/",
            "https://[::ffff:192.0.0.9]/",
            "https://[::ffff:192.0.0.10]/",
            "https://198.17.255.255/",
            "https://198.20.0.0/",
            "https://[64:ff9b:0:ffff:ffff:ffff:ffff:ffff]/",
            "https://[64:ff9b:2::]/",
            "https://[2001:3::1]/",
            "https://[3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/",
            "https://[3fff:1000::]/",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/.well-known/openpgpkey/hu/abc",
        ];
        for raw in allowed {
            let url = reqwest::Url::parse(raw).unwrap();
            assert!(
                validate_wkd_target(&url, 1).is_ok(),
                "expected allowed WKD redirect: {raw}"
            );
        }

        let blocked = [
            "http://openpgpkey.example.com/.well-known/openpgpkey/hu/abc",
            "ftp://openpgpkey.example.com/key",
            "https://user:pass@wkd.example.com/key",
            "https://127.0.0.1/.well-known/openpgpkey/hu/abc",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/internal",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/cgnat",
            "https://192.0.0.8/",
            "https://192.0.0.11/",
            "https://192.0.0.255/",
            "https://198.18.0.0/",
            "https://198.19.255.255/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fec0::1]/",
            "https://[feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/",
            "https://[64:ff9b:1::]/",
            "https://[64:ff9b:1:ffff:ffff:ffff:ffff:ffff]/",
            "https://[2001:2::1]/",
            "https://[2001:2:0:ffff:ffff:ffff:ffff:ffff]/",
            "https://[3fff::]/",
            "https://[3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff]/",
            "https://[100::1]/",
            "https://[100::ffff:ffff:ffff:ffff]/",
            "https://[fc00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:192.0.0.8]/",
            "https://[::ffff:198.19.0.1]/",
            "https://localhost/key",
            "https://sub.localhost./key",
        ];
        for raw in blocked {
            let url = reqwest::Url::parse(raw).unwrap();
            assert!(
                validate_wkd_target(&url, 1).is_err(),
                "expected blocked WKD redirect: {raw}"
            );
        }
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_redirect_limit_allows_five_hops_and_rejects_the_sixth() {
        let url = reqwest::Url::parse("https://wkd.example.org/key").unwrap();
        assert_eq!(validate_wkd_target(&url, 5), Ok(()));
        assert_eq!(validate_wkd_target(&url, 6), Err("too many WKD redirects"));
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_resolver_returns_only_the_checked_answer_and_rechecks_each_lookup() {
        use reqwest::dns::Resolve;
        use std::net::SocketAddr;

        let public: SocketAddr = "93.184.216.34:0".parse().unwrap();
        let public_v6: SocketAddr = "[2606:2800:220:1:248:1893:25c8:1946]:0".parse().unwrap();
        let private: SocketAddr = "10.0.0.1:0".parse().unwrap();
        let answer = std::sync::Mutex::new(vec![public, public_v6]);
        let resolver = WkdResolver(|_| std::future::ready(Ok(answer.lock().unwrap().clone())));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let resolve = || runtime.block_on(resolver.resolve("wkd.example.org".parse().unwrap()));
        assert_eq!(resolve().unwrap().collect::<Vec<_>>(), [public, public_v6]);
        for blocked in [
            vec![private],
            vec![public, private],
            vec![private, public_v6],
            vec!["[::1]:0".parse().unwrap()],
            vec!["[::ffff:127.0.0.1]:0".parse().unwrap()],
            vec![],
        ] {
            *answer.lock().unwrap() = blocked.clone();
            assert!(resolve().is_err(), "unexpectedly accepted {blocked:?}");
        }
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_rejects_initial_non_global_literals_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("https://{}/wkd", listener.local_addr().unwrap());
        assert!(matches!(
            fetch_wkd_urls(&[url], "alice@example.org"),
            Err(Error::Network(message)) if message.contains("non-global")
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[cfg(feature = "network")]
    fn accept_wkd_client(
        listener: &std::net::TcpListener,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        use std::io::ErrorKind;
        use std::time::{Duration, Instant};

        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false)?;
                    socket.set_read_timeout(Some(timeout))?;
                    socket.set_write_timeout(Some(timeout))?;
                    return Ok(socket);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_listener_times_out_without_a_client() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let err = accept_wkd_client(&listener, std::time::Duration::from_millis(10)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[cfg(feature = "network")]
    fn wkd_redirect_error(client: &reqwest::blocking::Client, location: &str) -> reqwest::Error {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/wkd", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut socket = accept_wkd_client(&listener, std::time::Duration::from_secs(5))
                    .expect("waiting for WKD request");
                let mut lines = BufReader::new(&socket).lines();
                for line in &mut lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(
                    socket,
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            });
            // Only the test's origin skips the initial HTTPS and IP checks.
            let err = client.get(url).send().unwrap_err();
            server.join().unwrap();
            err
        })
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_client_refuses_http_downgrade_and_loopback_redirects() {
        let client = wkd_client(WkdResolver(lookup_wkd_host)).unwrap();
        for location in [
            "http://openpgpkey.example.org/downgraded",
            "https://127.0.0.1/ssrf",
            "https://169.254.169.254/latest/meta-data/",
        ] {
            let err = wkd_redirect_error(&client, location);
            assert!(
                err.is_redirect(),
                "expected redirect rejection for {location}: {err:?}"
            );
        }
    }

    #[test]
    #[cfg(feature = "network")]
    fn wkd_client_blocks_resolved_loopback_before_connecting_on_first_request_and_redirect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (sender, calls) = std::sync::mpsc::channel();
        let client = wkd_client(WkdResolver(move |name: reqwest::dns::Name| {
            sender.send(name.as_str().to_owned()).unwrap();
            std::future::ready(Ok(vec![addr]))
        }))
        .unwrap();
        let url = format!("https://wkd.example.org:{}/key", addr.port());
        assert!(client.get(&url).send().unwrap_err().is_dns());
        assert!(wkd_redirect_error(&client, &url).is_dns());
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), ["wkd.example.org"; 2]);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    #[cfg(feature = "network")]
    fn vks_base_url_requires_https_except_loopback() {
        for ok in [
            "https://keys.openpgp.org",
            "https://vks.example.org:8443/prefix",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
        ] {
            assert!(
                validate_vks_base_url(ok).is_ok(),
                "expected allowed VKS URL: {ok}"
            );
        }

        for bad in [
            "http://keys.openpgp.org",
            "http://192.168.1.10:8080",
            "http://10.0.0.5",
            "ftp://keys.openpgp.org",
            "https://user:pass@keys.openpgp.org",
            "https://keys.openpgp.org?q=1",
            "https://keys.openpgp.org#frag",
        ] {
            assert!(
                matches!(validate_vks_base_url(bad), Err(Error::InvalidInput(_))),
                "expected rejected VKS URL: {bad}"
            );
        }
    }
}
