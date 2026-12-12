//! Outbound URL SSRF protection with DNS-rebinding TOCTOU mitigation (N6).
//!
//! Protects all server-side outbound HTTP fetches targeting admin-configured or
//! discovery-supplied URLs (webhooks, sync `oauth.provision` hooks, dynamic OIDC
//! discovery/JWKS/token/userinfo endpoints):
//! - Enforces `https` in production (`http`/`https` otherwise) and rejects embedded credentials.
//! - Rejects any URL whose literal IP or DNS-resolved IP set contains **any** disallowed
//!   non-public address (loopback, RFC 1918, link-local / cloud IMDS, CGNAT, `0.0.0.0/8`,
//!   benchmarking `198.18.0.0/15`, multicast, broadcast, reserved, IPv6 ULA, NAT64 `64:ff9b::/96`,
//!   and IPv4-mapped / IPv4-compatible / 6to4 IPv6 encodings).
//! - Installs [`SsrfSafeDnsResolver`] + `reqwest::redirect::Policy::none()` on the shared
//!   `outbound_http_client` so DNS resolution and IP filtering happen atomically inside the
//!   connector (closing the DNS-rebinding TOCTOU window) and `3xx` redirects to internal
//!   addresses are never followed.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// Async host-lookup abstraction allowing deterministic stub injection in DNS-rebinding tests.
pub type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

pub trait HostResolver: Send + Sync {
    fn lookup(&self, host: String, port: u16) -> LookupFuture;
}

/// Default production resolver backed by `tokio::net::lookup_host`.
pub struct SystemHostResolver;

impl HostResolver for SystemHostResolver {
    fn lookup(&self, host: String, port: u16) -> LookupFuture {
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host.as_str(), port)).await?;
            Ok(iter.collect())
        })
    }
}

/// Returns `true` if `v4` belongs to any private, loopback, link-local/IMDS, CGNAT,
/// unspecified, benchmarking, multicast, broadcast, or reserved IPv4 range.
pub fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    o[0] == 0
        // 10.0.0.0/8 (RFC 1918)
        || o[0] == 10
        // 100.64.0.0/10 (RFC 6598 CGNAT)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local / cloud IMDS)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (RFC 2544 benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Multicast (224.0.0.0/4), broadcast (255.255.255.255), reserved (240.0.0.0/4)
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] >= 240
}

/// Returns `true` if `v6` belongs to any private, loopback, unspecified, link-local,
/// ULA, multicast, NAT64, or IPv4-embedded disallowed IPv6 range.
pub fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d)
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_disallowed_ipv4(mapped);
    }
    let segs = v6.segments();
    // IPv4-compatible (::a.b.c.d, first 96 bits zero)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let compat = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_disallowed_ipv4(compat);
    }
    // Unique Local Address (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local unicast (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // NAT64 well-known prefix (64:ff9b::/96) and local-use prefix (64:ff9b:1::/48)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001) {
        return true;
    }
    // 6to4 (2002::/16) embedding a disallowed IPv4 address
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        if is_disallowed_ipv4(embedded) {
            return true;
        }
    }
    false
}

/// Returns `true` if `ip` is disallowed for outbound SSRF-protected requests.
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

/// Validate a browser-redirect URL (such as SAML `idp_sso_url` or OIDC `authorization_endpoint`)
/// for safe HTTP(S) scheme and absence of embedded credentials without performing DNS resolution.
pub fn validate_browser_redirect_url(raw_url: &str, require_https: bool) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URL '{trimmed}': {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if !require_https => {}
        "http" => {
            return Err("HTTPS is required for outbound URLs in production.".into());
        }
        other => {
            return Err(format!("Unsupported URL scheme '{other}'."));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Outbound URLs must not contain embedded credentials.".into());
    }
    if parsed.host_str().is_none() {
        return Err("Outbound URL must specify a host.".into());
    }
    Ok(parsed)
}

/// Synchronously validate URL syntax, scheme, absence of embedded credentials, and IP literals
/// (without triggering a separate DNS lookup so the connector's [`SsrfSafeDnsResolver`] performs
/// the single authoritative resolution with zero TOCTOU gap).
pub fn validate_outbound_url_syntax(
    raw_url: &str,
    require_https: bool,
    allow_private: bool,
) -> Result<Url, String> {
    let parsed = validate_browser_redirect_url(raw_url, require_https)?;
    if !allow_private {
        match parsed.host() {
            Some(Host::Ipv4(v4)) if is_disallowed_ipv4(v4) => {
                return Err(format!(
                    "Outbound URL targets disallowed private/internal IP '{v4}'."
                ));
            }
            Some(Host::Ipv6(v6)) if is_disallowed_ipv6(v6) => {
                return Err(format!(
                    "Outbound URL targets disallowed private/internal IP '{v6}'."
                ));
            }
            Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
                return Err("Outbound URL targets disallowed loopback host 'localhost'.".into());
            }
            None => return Err("Outbound URL must specify a host.".into()),
            _ => {}
        }
    }
    Ok(parsed)
}

/// Validate an outbound URL including DNS resolution, returning the parsed [`Url`] together
/// with all vetted [`SocketAddr`]s. Rejects if **any** resolved IP is disallowed.
pub async fn validate_outbound_url(
    raw_url: &str,
    require_https: bool,
    allow_private: bool,
) -> Result<(Url, Vec<SocketAddr>), String> {
    validate_outbound_url_with_resolver(raw_url, require_https, allow_private, &SystemHostResolver)
        .await
}

/// Same as [`validate_outbound_url`] with an injectable [`HostResolver`] for unit tests.
pub async fn validate_outbound_url_with_resolver(
    raw_url: &str,
    require_https: bool,
    allow_private: bool,
    resolver: &dyn HostResolver,
) -> Result<(Url, Vec<SocketAddr>), String> {
    let parsed = validate_outbound_url_syntax(raw_url, require_https, allow_private)?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Outbound URL missing port.".to_string())?;

    match parsed.host() {
        Some(Host::Ipv4(v4)) => Ok((parsed, vec![SocketAddr::new(IpAddr::V4(v4), port)])),
        Some(Host::Ipv6(v6)) => Ok((parsed, vec![SocketAddr::new(IpAddr::V6(v6), port)])),
        Some(Host::Domain(domain)) => {
            let addrs = resolver
                .lookup(domain.to_string(), port)
                .await
                .map_err(|e| format!("Failed to resolve outbound host '{domain}': {e}"))?;
            if addrs.is_empty() {
                return Err(format!(
                    "Outbound host '{domain}' resolved to no addresses."
                ));
            }
            if !allow_private {
                if let Some(bad) = addrs.iter().find(|a| is_disallowed_ip(a.ip())) {
                    return Err(format!(
                        "Outbound host '{domain}' resolves to disallowed private/internal IP '{}'.",
                        bad.ip()
                    ));
                }
            }
            Ok((parsed, addrs))
        }
        None => Err("Outbound URL must specify a host.".into()),
    }
}

/// Filtering `reqwest::dns::Resolve` implementation that validates every resolved IP
/// atomically at connect time, rejecting the resolution if **any** IP is disallowed.
pub struct SsrfSafeDnsResolver {
    allow_private: bool,
    inner: Arc<dyn HostResolver>,
}

impl SsrfSafeDnsResolver {
    pub fn system(allow_private: bool) -> Self {
        Self {
            allow_private,
            inner: Arc::new(SystemHostResolver),
        }
    }

    pub fn with_resolver(allow_private: bool, inner: Arc<dyn HostResolver>) -> Self {
        Self {
            allow_private,
            inner,
        }
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        let inner = self.inner.clone();
        Box::pin(async move {
            let addrs = inner
                .lookup(host.clone(), 0)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("Outbound host '{host}' resolved to no addresses."),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !allow_private {
                if let Some(bad) = addrs.iter().find(|a| is_disallowed_ip(a.ip())) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF guard blocked disallowed IP '{}' for host '{host}'.",
                            bad.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Build the dedicated SSRF-protected outbound HTTP client:
/// - No automatic redirects (`redirect::Policy::none()`)
/// - Connect-time DNS filtering via [`SsrfSafeDnsResolver`] (zero DNS-rebinding TOCTOU)
pub fn build_outbound_http_client(
    allow_private: bool,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    build_outbound_http_client_with_resolver(allow_private, timeout, Arc::new(SystemHostResolver))
}

/// Same as [`build_outbound_http_client`] with an injectable [`HostResolver`].
///
/// Explicitly calls `.no_proxy()` so environment proxies (`HTTP_PROXY` / `HTTPS_PROXY` /
/// `ALL_PROXY`) cannot shift target hostname resolution to the proxy and bypass
/// [`SsrfSafeDnsResolver`].
pub fn build_outbound_http_client_with_resolver(
    allow_private: bool,
    timeout: Duration,
    resolver: Arc<dyn HostResolver>,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SsrfSafeDnsResolver::with_resolver(
            allow_private,
            resolver,
        )))
        .build()
        .map_err(|e| format!("Outbound HTTP client init failed: {e}"))
}

/// Build a single-use no-redirect `reqwest::Client` pinned to pre-vetted `SocketAddr`s
/// returned by [`validate_outbound_url`], guaranteeing zero second DNS lookups.
///
/// Explicitly calls `.no_proxy()` so environment proxies cannot override the pinned
/// target addresses and bypass SSRF validation.
pub fn build_pinned_outbound_client(
    host: &str,
    vetted_addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, vetted_addrs)
        .build()
        .map_err(|e| format!("Pinned outbound HTTP client init failed: {e}"))
}
