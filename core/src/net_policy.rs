//! Strict HTTPS allowlist and SSRF / DNS-rebinding policy guard (Milestone 5C).
//!
//! All external RSS/Atom feed URLs and redirect hops must pass through this
//! module before any network I/O is attempted:
//! - Only `https://` URLs are permitted (`http://`, `file://`, `ftp://`,
//!   `javascript:`, `data:`, and backslashes are rejected).
//! - Embedded `user:pass@` credentials and `@` authority tricks are rejected.
//! - Domains must match [`FeedPolicyConfig::allowed_domains`] (exact or subdomain).
//! - Raw private, loopback, link-local, unspecified, multicast, CGNAT, and
//!   documentation IPs (IPv4, IPv6, and IPv4-mapped IPv6) are blocked.
//! - [`validate_resolved_addrs`] guards against DNS-rebinding by rejecting any
//!   resolved socket address pointing to a blocked IP range.
//! - [`validate_redirect_hop`] re-validates every HTTP redirect location against
//!   the full scheme, credential, IP, and domain allowlist rules.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Default maximum feed response size (`512 KiB`).
pub const DEFAULT_MAX_FEED_BYTES: usize = 512 * 1024;
/// Default feed fetch timeout (`5_000 ms`).
pub const DEFAULT_FEED_TIMEOUT_MS: u64 = 5_000;
/// Sensible default public-news domains for [`FeedPolicyConfig::default`].
pub const DEFAULT_ALLOWED_FEED_DOMAINS: &[&str] = &[
    "feeds.bbci.co.uk",
    "feeds.npr.org",
    "rss.nytimes.com",
    "feeds.arstechnica.com",
    "news.ycombinator.com",
    "www.thehindu.com",
    "www.livemint.com",
    "apnews.com",
    "www.reuters.com",
];

/// Policy configuration governing allowed external feed domains and resource caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedPolicyConfig {
    pub allowed_domains: Vec<String>,
    pub max_response_bytes: usize,
    pub timeout_ms: u64,
}

impl FeedPolicyConfig {
    /// Builds a configuration with explicit `allowed_domains` and default limits.
    pub fn with_allowed_domains<I, S>(domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_domains: domains.into_iter().map(Into::into).collect(),
            max_response_bytes: DEFAULT_MAX_FEED_BYTES,
            timeout_ms: DEFAULT_FEED_TIMEOUT_MS,
        }
    }
}

impl Default for FeedPolicyConfig {
    fn default() -> Self {
        Self::with_allowed_domains(DEFAULT_ALLOWED_FEED_DOMAINS.iter().copied())
    }
}

/// Canonicalized, policy-validated HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedUrl {
    pub normalized_url: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Error returned when a URL, redirect target, or resolved IP violates SSRF policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetPolicyError {
    InvalidUrl(String),
    DisallowedScheme(String),
    EmbeddedCredentials,
    DomainNotAllowed(String),
    BlockedIpAddress(String),
    EmptyResolvedAddresses,
}

impl fmt::Display for NetPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid feed URL: {msg}"),
            Self::DisallowedScheme(scheme) => {
                write!(
                    f,
                    "disallowed URL scheme '{scheme}'; only https:// is allowed"
                )
            }
            Self::EmbeddedCredentials => {
                f.write_str("URLs with embedded user:pass@ credentials are prohibited")
            }
            Self::DomainNotAllowed(host) => {
                write!(f, "domain '{host}' is not in the configured feed allowlist")
            }
            Self::BlockedIpAddress(ip) => {
                write!(f, "blocked non-public or disallowed IP address '{ip}'")
            }
            Self::EmptyResolvedAddresses => {
                f.write_str("DNS resolution returned no socket addresses")
            }
        }
    }
}

impl std::error::Error for NetPolicyError {}

/// Returns `true` if `ip` belongs to a loopback, private, link-local,
/// unspecified, multicast, CGNAT, documentation, or reserved address range.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    let is_this_network = a == 0; // 0.0.0.0/8 (RFC 1122 "this network")
    let is_cgnat = a == 100 && (b & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_benchmarking = a == 198 && (b & 0b1111_1110) == 18; // 198.18.0.0/15
    let is_ietf_protocol = a == 192 && b == 0 && c == 0; // 192.0.0.0/24
    let is_future_reserved = a >= 240; // 240.0.0.0/4 + broadcast

    is_this_network
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_benchmarking
        || is_ietf_protocol
        || is_future_reserved
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let segments = v6.segments();
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    let is_discard_only =
        segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
    let is_nat64_well_known = segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;
    let is_nat64_local = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;

    if v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || is_documentation
        || is_site_local
        || is_discard_only
        || is_nat64_well_known
        || is_nat64_local
    {
        return true;
    }

    if segments[0] == 0x2002 {
        let embedded = Ipv4Addr::from((u32::from(segments[1]) << 16) | u32::from(segments[2]));
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }

    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    if let Some(compat) = v6.to_ipv4() {
        return is_blocked_ipv4(compat);
    }

    false
}

/// Validates an external RSS/Atom feed URL against scheme, credential, IP, and
/// domain-allowlist rules.
pub fn validate_feed_url(
    raw_url: &str,
    config: &FeedPolicyConfig,
) -> Result<ValidatedUrl, NetPolicyError> {
    if raw_url.is_empty() {
        return Err(NetPolicyError::InvalidUrl(
            "URL must not be empty".to_string(),
        ));
    }
    if raw_url != raw_url.trim()
        || raw_url
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(NetPolicyError::InvalidUrl(
            "URL contains whitespace or control characters".to_string(),
        ));
    }
    if raw_url.contains('\\') {
        return Err(NetPolicyError::InvalidUrl(
            "URL must not contain backslashes".to_string(),
        ));
    }

    let scheme_sep = raw_url
        .find("://")
        .or_else(|| raw_url.find(':'))
        .ok_or_else(|| NetPolicyError::InvalidUrl("missing URL scheme".to_string()))?;

    let scheme = &raw_url[..scheme_sep];
    if !scheme.eq_ignore_ascii_case("https") || !raw_url[scheme_sep..].starts_with("://") {
        return Err(NetPolicyError::DisallowedScheme(
            scheme.to_ascii_lowercase(),
        ));
    }

    let after_scheme = &raw_url[scheme_sep + 3..];
    // Strip optional `#fragment` before authority/path parsing.
    let without_fragment = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(before, _)| before);

    let authority_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = &without_fragment[..authority_end];
    let rest = &without_fragment[authority_end..];

    if authority.is_empty() {
        return Err(NetPolicyError::InvalidUrl("missing URL host".to_string()));
    }
    if authority.contains('@') {
        return Err(NetPolicyError::EmbeddedCredentials);
    }

    let (host, port) = parse_authority(authority)?;
    let path_and_query = if rest.is_empty() {
        "/".to_string()
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };

    // Block raw IP literals (v4, v6, and obfuscated numeric/hex/octal notations).
    if let Some(ip) = parse_ip_literal(&host) {
        if is_blocked_ip(ip) {
            return Err(NetPolicyError::BlockedIpAddress(ip.to_string()));
        }
        return Err(NetPolicyError::DomainNotAllowed(host));
    }
    if is_obfuscated_ip_host(&host) {
        return Err(NetPolicyError::BlockedIpAddress(host));
    }

    validate_domain_syntax(&host)?;

    if !is_domain_allowlisted(&host, &config.allowed_domains) {
        return Err(NetPolicyError::DomainNotAllowed(host));
    }

    let normalized_url = if port == 443 {
        format!("https://{host}{path_and_query}")
    } else {
        format!("https://{host}:{port}{path_and_query}")
    };

    Ok(ValidatedUrl {
        normalized_url,
        host,
        port,
        path_and_query,
    })
}

/// Validates every resolved socket address from DNS lookup to defend against
/// DNS-rebinding attacks targeting loopback, private, link-local, or multicast IPs.
pub fn validate_resolved_addrs(addrs: &[SocketAddr]) -> Result<(), NetPolicyError> {
    if addrs.is_empty() {
        return Err(NetPolicyError::EmptyResolvedAddresses);
    }

    for addr in addrs {
        let ip = addr.ip();
        if is_blocked_ip(ip) {
            return Err(NetPolicyError::BlockedIpAddress(ip.to_string()));
        }
    }

    Ok(())
}

/// Re-validates an HTTP redirect `Location` target against the full policy.
///
/// Relative paths (`/atom.xml`) are resolved against `current_url`, protocol-relative
/// (`//example.com/...`) targets are upgraded to `https://` before validation,
/// and absolute URLs must independently satisfy [`validate_feed_url`].
pub fn validate_redirect_hop(
    current_url: &ValidatedUrl,
    location_header: &str,
    config: &FeedPolicyConfig,
) -> Result<ValidatedUrl, NetPolicyError> {
    let trimmed = location_header.trim();
    if trimmed.is_empty() {
        return Err(NetPolicyError::InvalidUrl(
            "empty redirect Location header".to_string(),
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("//") {
        return validate_feed_url(&format!("https://{rest}"), config);
    }

    if trimmed.starts_with('/') {
        let authority = if current_url.port == 443 {
            current_url.host.clone()
        } else {
            format!("{}:{}", current_url.host, current_url.port)
        };
        return validate_feed_url(&format!("https://{authority}{trimmed}"), config);
    }

    validate_feed_url(trimmed, config)
}

fn parse_authority(authority: &str) -> Result<(String, u16), NetPolicyError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close_idx = rest.find(']').ok_or_else(|| {
            NetPolicyError::InvalidUrl("unclosed IPv6 bracket in host".to_string())
        })?;
        let ipv6_str = &rest[..close_idx];
        let after_bracket = &rest[close_idx + 1..];

        let port = if after_bracket.is_empty() {
            443
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(NetPolicyError::InvalidUrl(
                "unexpected characters after IPv6 host".to_string(),
            ));
        };

        if Ipv6Addr::from_str(ipv6_str).is_err() {
            return Err(NetPolicyError::InvalidUrl(format!(
                "invalid IPv6 literal '{ipv6_str}'"
            )));
        }
        return Ok((ipv6_str.to_ascii_lowercase(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(NetPolicyError::InvalidUrl(
            "malformed brackets in URL authority".to_string(),
        ));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.contains(':') {
                return Err(NetPolicyError::InvalidUrl(
                    "unbracketed IPv6 host".to_string(),
                ));
            }
            if host.is_empty() {
                return Err(NetPolicyError::InvalidUrl("missing URL host".to_string()));
            }
            Ok((host.to_ascii_lowercase(), parse_port(port_str)?))
        }
        None => Ok((authority.to_ascii_lowercase(), 443)),
    }
}

fn parse_port(port_str: &str) -> Result<u16, NetPolicyError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetPolicyError::InvalidUrl(
            "invalid TCP port in URL".to_string(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| NetPolicyError::InvalidUrl("TCP port out of range".to_string()))?;
    if port == 0 {
        return Err(NetPolicyError::InvalidUrl(
            "TCP port 0 is invalid".to_string(),
        ));
    }
    Ok(port)
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    if let Ok(v4) = Ipv4Addr::from_str(host) {
        return Some(IpAddr::V4(v4));
    }
    if let Ok(v6) = Ipv6Addr::from_str(host) {
        return Some(IpAddr::V6(v6));
    }
    None
}

fn is_obfuscated_ip_host(host: &str) -> bool {
    // Reject single decimal/octal/hex integer hosts (e.g., 2130706433, 0x7f000001),
    // shorthand dotted forms (127.1), and mixed octal/hex dotted quads (0177.0.0.1).
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }

    labels.iter().all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex_digits) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex_digits.is_empty() && hex_digits.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn validate_domain_syntax(host: &str) -> Result<(), NetPolicyError> {
    if host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return Err(NetPolicyError::InvalidUrl(format!(
            "invalid domain name '{host}'"
        )));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetPolicyError::InvalidUrl(format!(
                "invalid domain label in '{host}'"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(NetPolicyError::InvalidUrl(format!(
                "domain label cannot start or end with '-' in '{host}'"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(NetPolicyError::InvalidUrl(format!(
                "disallowed character in domain '{host}'"
            )));
        }
    }
    Ok(())
}

fn is_domain_allowlisted(host: &str, allowed_domains: &[String]) -> bool {
    allowed_domains.iter().any(|raw_allowed| {
        let allowed = raw_allowed.trim().to_ascii_lowercase();
        if allowed.is_empty() || allowed.contains('*') || validate_domain_syntax(&allowed).is_err()
        {
            return false;
        }
        host == allowed || host.ends_with(&format!(".{allowed}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> FeedPolicyConfig {
        FeedPolicyConfig {
            allowed_domains: vec!["feeds.bbci.co.uk".to_string(), "python.org".to_string()],
            max_response_bytes: DEFAULT_MAX_FEED_BYTES,
            timeout_ms: DEFAULT_FEED_TIMEOUT_MS,
        }
    }

    #[test]
    fn accepts_exact_and_subdomain_https_urls() {
        let cfg = sample_config();

        let exact = validate_feed_url("HTTPS://feeds.bbci.co.uk/news/rss.xml", &cfg)
            .expect("exact allowlisted HTTPS domain should succeed");
        assert_eq!(exact.host, "feeds.bbci.co.uk");
        assert_eq!(exact.port, 443);
        assert_eq!(
            exact.normalized_url,
            "https://feeds.bbci.co.uk/news/rss.xml"
        );

        let sub = validate_feed_url("https://blog.python.org/feeds/posts/default", &cfg)
            .expect("subdomain of allowlisted domain should succeed");
        assert_eq!(sub.host, "blog.python.org");
    }

    #[test]
    fn rejects_non_https_schemes_and_credentials() {
        let cfg = sample_config();

        for bad_scheme in [
            "http://feeds.bbci.co.uk/news/rss.xml",
            "file:///C:/Windows/System32/drivers/etc/hosts",
            "ftp://feeds.bbci.co.uk/file",
            "javascript:alert(1)",
            "data:text/plain,hello",
        ] {
            assert!(matches!(
                validate_feed_url(bad_scheme, &cfg),
                Err(NetPolicyError::DisallowedScheme(_))
            ));
        }

        assert_eq!(
            validate_feed_url("https://user:pass@feeds.bbci.co.uk/news/rss.xml", &cfg),
            Err(NetPolicyError::EmbeddedCredentials)
        );
        assert_eq!(
            validate_feed_url("https://feeds.bbci.co.uk@127.0.0.1/news", &cfg),
            Err(NetPolicyError::EmbeddedCredentials)
        );
    }

    #[test]
    fn blocks_private_loopback_link_local_and_ipv6_ssrf_targets() {
        let cfg = sample_config();

        for ip_url in [
            "https://127.0.0.1/rss.xml",
            "https://10.0.0.1/rss.xml",
            "https://172.16.0.5/rss.xml",
            "https://192.168.1.10/rss.xml",
            "https://169.254.169.254/latest/meta-data/",
            "https://0.0.0.0/rss.xml",
            "https://[::1]/rss.xml",
            "https://[fc00::1]/rss.xml",
            "https://[fe80::1]/rss.xml",
            "https://[::ffff:127.0.0.1]/rss.xml",
            "https://[2002:7f00:0001::]/rss.xml",
            "https://2130706433/rss.xml",
            "https://0177.0.0.1/rss.xml",
            "https://127.1/rss.xml",
            "https://0x7f.0.0.1/rss.xml",
        ] {
            assert!(
                matches!(
                    validate_feed_url(ip_url, &cfg),
                    Err(NetPolicyError::BlockedIpAddress(_))
                ),
                "expected BlockedIpAddress for {ip_url}"
            );
        }
    }

    #[test]
    fn default_config_includes_public_news_domains_and_blocks_suffix_spoofs() {
        let default_cfg = FeedPolicyConfig::default();
        assert!(!default_cfg.allowed_domains.is_empty());
        assert!(validate_feed_url("https://feeds.bbci.co.uk/news/rss.xml", &default_cfg).is_ok());
        assert!(matches!(
            validate_feed_url("https://evilbbci.co.uk/news/rss.xml", &default_cfg),
            Err(NetPolicyError::DomainNotAllowed(_))
        ));
    }

    #[test]
    fn detects_dns_rebinding_and_disallowed_redirects() {
        let cfg = sample_config();
        let current = validate_feed_url("https://python.org/feed.xml", &cfg)
            .expect("initial URL should pass");

        let public_addr: SocketAddr = "151.101.1.63:443".parse().unwrap();
        let rebind_addr: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert!(validate_resolved_addrs(&[public_addr]).is_ok());
        assert!(matches!(
            validate_resolved_addrs(&[public_addr, rebind_addr]),
            Err(NetPolicyError::BlockedIpAddress(_))
        ));
        assert_eq!(
            validate_resolved_addrs(&[]),
            Err(NetPolicyError::EmptyResolvedAddresses)
        );

        assert!(validate_redirect_hop(&current, "/atom.xml", &cfg).is_ok());
        assert!(
            validate_redirect_hop(&current, "https://evil.example.com/feed.xml", &cfg).is_err()
        );
        assert!(validate_redirect_hop(&current, "http://python.org/feed.xml", &cfg).is_err());
        assert!(validate_redirect_hop(&current, "https://127.0.0.1/feed.xml", &cfg).is_err());
    }
}
