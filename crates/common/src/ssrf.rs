//! Shared SSRF CIDR, IP, domain, and strict HTTPS URL/port validator (`crates/common`).

use core::fmt;
use core::str::FromStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::{Host, Url};

use crate::error::DomainError;

const MAX_URL_BYTES: usize = 2048;

/// Errors returned by SSRF URL syntax, port, scheme, and IP/domain validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SsrfValidationError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("outbound target blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
}

impl From<SsrfValidationError> for DomainError {
    fn from(err: SsrfValidationError) -> Self {
        Self::InvalidInput(err.to_string())
    }
}

/// Validated outbound URL with normalized host, non-zero port, authority string, and optional literal IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub ip: Option<IpAddr>,
}

/// Parsed IPv4 (`/0..=32`) or IPv6 (`/0..=128`) CIDR block for configurable private-network exceptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    /// Parses `"10.0.0.0/8"`, `"fd12::/64"`, or a bare IP `"10.1.2.3"` (normalized to `/32` or `/128`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CIDR must not be empty".to_owned());
        }
        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        if addr_part.is_empty() {
            return Err(format!("missing IP address in CIDR '{trimmed}'"));
        }
        let addr: IpAddr = addr_part
            .parse()
            .map_err(|err| format!("invalid IP address in CIDR '{trimmed}': {err}"))?;
        let max_prefix: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix_len = match prefix_part {
            Some(p) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid prefix length in CIDR '{trimmed}'"));
                }
                p.parse::<u8>()
                    .map_err(|err| format!("invalid prefix length in CIDR '{trimmed}': {err}"))?
            }
            None => max_prefix,
        };
        if prefix_len > max_prefix {
            return Err(format!(
                "CIDR prefix length {prefix_len} exceeds max {max_prefix} in '{trimmed}'"
            ));
        }
        Ok(Self { addr, prefix_len })
    }

    /// Returns `true` if `ip` (including IPv4-mapped IPv6 `::ffff:0:0/96`) falls inside this CIDR.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => ipv4_cidr_contains(net, self.prefix_len, cand),
            (IpAddr::V6(net), IpAddr::V6(cand)) => ipv6_cidr_contains(net, self.prefix_len, cand),
            (IpAddr::V4(net), IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|mapped| ipv4_cidr_contains(net, self.prefix_len, mapped)),
            (IpAddr::V6(net), IpAddr::V4(v4)) => {
                net.to_ipv4_mapped().is_some()
                    && ipv6_cidr_contains(net, self.prefix_len, v4.to_ipv6_mapped())
            }
        }
    }
}

fn ipv4_cidr_contains(net: Ipv4Addr, prefix_len: u8, cand: Ipv4Addr) -> bool {
    let mask = if prefix_len == 0 {
        0_u32
    } else {
        !0_u32 << (32 - u32::from(prefix_len))
    };
    (u32::from(net) & mask) == (u32::from(cand) & mask)
}

fn ipv6_cidr_contains(net: Ipv6Addr, prefix_len: u8, cand: Ipv6Addr) -> bool {
    let mask = if prefix_len == 0 {
        0_u128
    } else {
        !0_u128 << (128 - u32::from(prefix_len))
    };
    (u128::from(net) & mask) == (u128::from(cand) & mask)
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for IpCidr {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for IpCidr {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for IpCidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Returns `true` when `ip` is blocked under strict SSRF rules.
///
/// Unconditionally blocks loopback, IMDS/link-local (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`,
/// including AWS IPv6 IMDS `fd00:ec2::254`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), CGNAT (`100.64.0.0/10`),
/// unspecified, multicast, broadcast, documentation/benchmarking/reserved, Teredo (`2001::/32`), and 6to4 (`2002::/16`).
/// RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) is blocked unless matched by `allowed_private`.
pub fn is_ssrf_blocked_ip(ip: IpAddr, allowed_private: &[IpCidr]) -> bool {
    is_ssrf_blocked_ip_inner(ip, allowed_private, false)
}

/// Test-only helper allowing loopback targets (`127.0.0.0/8`, `::1`) while keeping all metadata/ULA/NAT64/CGNAT blocks intact.
#[cfg(any(test, feature = "test-support"))]
pub fn is_ssrf_blocked_ip_allowing_loopback_for_test(
    ip: IpAddr,
    allowed_private: &[IpCidr],
) -> bool {
    is_ssrf_blocked_ip_inner(ip, allowed_private, true)
}

fn is_ssrf_blocked_ip_inner(ip: IpAddr, allowed_private: &[IpCidr], allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, None, allowed_private, allow_loopback),
        IpAddr::V6(v6) => is_blocked_ipv6(v6, allowed_private, allow_loopback),
    }
}

fn is_blocked_ipv4(
    v4: Ipv4Addr,
    orig_v6: Option<Ipv6Addr>,
    allowed_private: &[IpCidr],
    allow_loopback: bool,
) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    let is_ietf_prot = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
    let is_test_net_1 = oct[0] == 192 && oct[1] == 0 && oct[2] == 2;
    let is_bench = oct[0] == 198 && (oct[1] & 0xfe) == 18;
    let is_test_net_2 = oct[0] == 198 && oct[1] == 51 && oct[2] == 100;
    let is_test_net_3 = oct[0] == 203 && oct[1] == 0 && oct[2] == 113;

    // Unconditional blocks execute BEFORE `allowed_private` so poisoned allowlists never expose metadata/CGNAT.
    if oct[0] == 0
        || v4.is_link_local()
        || is_cgnat
        || v4.is_multicast()
        || oct[0] >= 240
        || is_ietf_prot
        || is_test_net_1
        || is_bench
        || is_test_net_2
        || is_test_net_3
    {
        return true;
    }

    if v4.is_private() {
        let allowed = allowed_private.iter().any(|cidr| {
            cidr.contains(IpAddr::V4(v4)) || orig_v6.is_some_and(|v6| cidr.contains(IpAddr::V6(v6)))
        });
        return !allowed;
    }

    false
}

fn is_blocked_ipv6(v6: Ipv6Addr, allowed_private: &[IpCidr], allow_loopback: bool) -> bool {
    if v6.is_unspecified() {
        return true;
    }
    if v6.is_loopback() {
        return !allow_loopback;
    }
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped_v4, Some(v6), allowed_private, allow_loopback);
    }

    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (::/96) and IPv4-translated SIIT (::ffff:0:0:0/96).
    if segs[0..6] == [0, 0, 0, 0, 0, 0]
        || (segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0)
    {
        let embedded = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
        return is_blocked_ipv4(embedded, Some(v6), allowed_private, allow_loopback);
    }

    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_ula = (segs[0] & 0xfe00) == 0xfc00; // Includes AWS IPv6 IMDS fd00:ec2::254.
    let is_nat64_wkp = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_6to4 = segs[0] == 0x2002;
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;

    is_link_local
        || is_ula
        || is_nat64_wkp
        || is_nat64_local
        || v6.is_multicast()
        || is_teredo
        || is_6to4
        || is_doc
}

/// Returns `true` for internal/local hostnames blocked by SSRF policy (`localhost`, `*.local`, `*.internal`, `*.svc`).
pub fn is_blocked_domain(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || is_loopback_domain(&lower)
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".svc")
}

/// Returns `true` when `host` matches Kubernetes' canonical in-cluster service DNS hostnames.
pub fn is_in_cluster_k8s_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "kubernetes.default.svc" || lower == "kubernetes.default.svc.cluster.local"
}

fn is_loopback_domain(lower_no_trailing_dot: &str) -> bool {
    matches!(
        lower_no_trailing_dot,
        "localhost"
            | "localhost.localdomain"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
    ) || lower_no_trailing_dot.ends_with(".localhost")
}

/// Validates an outbound HTTPS URL, optional port allowlist, userinfo rejection, and literal IP/domain SSRF rules.
pub fn validate_https_url_and_port(
    raw: &str,
    allowed_ports: Option<&[u16]>,
) -> Result<ValidatedUrl, SsrfValidationError> {
    validate_url_inner(raw, allowed_ports, &[], false, false, false)
}

/// Validates an outbound HTTPS URL while permitting specified RFC1918 CIDRs (`allowed_private`).
pub fn validate_https_url_with_allowed_private(
    raw: &str,
    allowed_ports: Option<&[u16]>,
    allowed_private: &[IpCidr],
) -> Result<ValidatedUrl, SsrfValidationError> {
    validate_url_inner(raw, allowed_ports, allowed_private, false, false, false)
}

/// Validates a Kubernetes API server HTTPS endpoint, permitting `kubernetes.default.svc(.cluster.local)` on `:443`/`:6443` exclusively when `allow_in_cluster_k8s` is `true` (`agent_tunnel` mode).
pub fn validate_k8s_https_url(
    raw: &str,
    allow_in_cluster_k8s: bool,
    allowed_private: &[IpCidr],
) -> Result<ValidatedUrl, SsrfValidationError> {
    validate_url_inner(
        raw,
        None,
        allowed_private,
        false,
        false,
        allow_in_cluster_k8s,
    )
}

/// Wire-level URL validation for `K8sApiProxyRequest`: enforces HTTPS (or loopback HTTP under `test-support`),
/// `:443`/`:6443` for in-cluster Kubernetes DNS, and strict anti-IMDS/anti-localhost hygiene while
/// permitting operator-configured private CIDRs (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) already validated at cluster registration.
pub(crate) fn validate_k8s_proxy_target_url(
    raw: &str,
) -> Result<ValidatedUrl, SsrfValidationError> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    const TUNNEL_PRIVATE_CIDRS: [IpCidr; 4] = [
        IpCidr {
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 8,
        },
        IpCidr {
            addr: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
            prefix_len: 12,
        },
        IpCidr {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
            prefix_len: 16,
        },
        IpCidr {
            addr: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
            prefix_len: 7,
        },
    ];
    validate_url_inner(raw, None, &TUNNEL_PRIVATE_CIDRS, true, false, true)
}

/// Validates an outbound URL allowing plain `http://` only when explicitly enabled, while enforcing CIDR/SSRF blocks.
pub fn validate_http_or_https_url_with_allowed_private(
    raw: &str,
    allowed_ports: Option<&[u16]>,
    allowed_private: &[IpCidr],
    allow_insecure_http: bool,
) -> Result<ValidatedUrl, SsrfValidationError> {
    validate_url_inner(
        raw,
        allowed_ports,
        allowed_private,
        false,
        allow_insecure_http,
        false,
    )
}

/// Test-only helper allowing `http://` exclusively for loopback test targets (`127.0.0.0/8`, `::1`, `localhost`).
#[cfg(any(test, feature = "test-support"))]
pub fn validate_url_allowing_http_loopback_for_test(
    raw: &str,
    allowed_ports: Option<&[u16]>,
    allowed_private: &[IpCidr],
) -> Result<ValidatedUrl, SsrfValidationError> {
    validate_url_inner(raw, allowed_ports, allowed_private, true, false, false)
}

fn validate_url_inner(
    raw: &str,
    allowed_ports: Option<&[u16]>,
    allowed_private: &[IpCidr],
    allow_http_loopback: bool,
    allow_insecure_http: bool,
    allow_in_cluster_k8s: bool,
) -> Result<ValidatedUrl, SsrfValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES || trimmed.chars().any(char::is_control)
    {
        return Err(SsrfValidationError::InvalidUrl(
            "URL must be 1..=2048 printable characters".to_owned(),
        ));
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority_part = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority_part.contains('@') {
            return Err(SsrfValidationError::SsrfBlocked(
                "URL userinfo credentials are forbidden".to_owned(),
            ));
        }
    }

    let url = Url::parse(trimmed)
        .map_err(|err| SsrfValidationError::InvalidUrl(format!("malformed URL: {err}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfValidationError::SsrfBlocked(
            "URL userinfo credentials are forbidden".to_owned(),
        ));
    }

    let allow_test_loopback = cfg!(any(test, feature = "test-support")) && allow_http_loopback;
    match url.scheme() {
        "https" => {}
        "http" if allow_test_loopback || allow_insecure_http => {}
        other => {
            return Err(SsrfValidationError::SsrfBlocked(format!(
                "URL scheme '{other}' is not permitted"
            )));
        }
    }

    let host_parsed = url
        .host()
        .ok_or_else(|| SsrfValidationError::InvalidUrl("URL is missing a host".to_owned()))?;
    let port = url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| SsrfValidationError::InvalidUrl("URL port is missing or zero".to_owned()))?;
    if let Some(ports) = allowed_ports
        && !ports.contains(&port)
    {
        return Err(SsrfValidationError::SsrfBlocked(format!(
            "port {port} is not permitted"
        )));
    }

    let (host, ip, is_loopback_target) = match host_parsed {
        Host::Domain(dom) => {
            if let Ok(parsed_ip) = dom.parse::<IpAddr>() {
                if is_ssrf_blocked_ip_inner(parsed_ip, allowed_private, allow_test_loopback) {
                    return Err(SsrfValidationError::SsrfBlocked(format!(
                        "IP address {parsed_ip} is blocked by SSRF policy"
                    )));
                }
                (dom.to_owned(), Some(parsed_ip), is_loopback_ip(parsed_ip))
            } else {
                let lower = dom.trim_end_matches('.').to_ascii_lowercase();
                let loopback_dom = is_loopback_domain(&lower);
                let in_cluster_k8s = allow_in_cluster_k8s && is_in_cluster_k8s_host(&lower);
                if in_cluster_k8s && port != 443 && port != 6443 {
                    return Err(SsrfValidationError::SsrfBlocked(format!(
                        "in-cluster Kubernetes endpoint port {port} must be 443 or 6443"
                    )));
                }
                if !(in_cluster_k8s || (allow_test_loopback && loopback_dom))
                    && is_blocked_domain(dom)
                {
                    return Err(SsrfValidationError::SsrfBlocked(format!(
                        "internal hostname '{dom}' is blocked"
                    )));
                }
                (dom.to_owned(), None, loopback_dom)
            }
        }
        Host::Ipv4(v4) => {
            let cand = IpAddr::V4(v4);
            if is_ssrf_blocked_ip_inner(cand, allowed_private, allow_test_loopback) {
                return Err(SsrfValidationError::SsrfBlocked(format!(
                    "IP address {v4} is blocked by SSRF policy"
                )));
            }
            (v4.to_string(), Some(cand), v4.is_loopback())
        }
        Host::Ipv6(v6) => {
            let cand = IpAddr::V6(v6);
            if is_ssrf_blocked_ip_inner(cand, allowed_private, allow_test_loopback) {
                return Err(SsrfValidationError::SsrfBlocked(format!(
                    "IPv6 address {v6} is blocked by SSRF policy"
                )));
            }
            (v6.to_string(), Some(cand), is_loopback_ip(cand))
        }
    };

    if url.scheme() == "http"
        && !allow_insecure_http
        && !(allow_test_loopback && is_loopback_target)
    {
        return Err(SsrfValidationError::SsrfBlocked(
            "plain http:// is restricted to loopback test targets".to_owned(),
        ));
    }

    let authority = match host_parsed {
        Host::Ipv6(_) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    };

    Ok(ValidatedUrl {
        url,
        host,
        port,
        authority,
        ip,
    })
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Validates every resolved socket address against SSRF policy (failing closed on empty results).
pub fn validate_resolved_addrs(
    addrs: &[std::net::SocketAddr],
    allowed_private: &[IpCidr],
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    validate_resolved_addrs_inner(addrs, allowed_private, false)
}

/// Test-only variant allowing loopback (`127.0.0.0/8`, `::1`) socket addresses while keeping private/IMDS blocks intact.
#[cfg(any(test, feature = "test-support"))]
pub fn validate_resolved_addrs_allowing_loopback_for_test(
    addrs: &[std::net::SocketAddr],
    allowed_private: &[IpCidr],
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    validate_resolved_addrs_inner(addrs, allowed_private, true)
}

/// Synchronously resolves `(host, port)` and validates every returned address against SSRF policy.
pub fn resolve_and_validate_host(
    host: &str,
    port: u16,
    allowed_private: &[IpCidr],
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    resolve_and_validate_host_inner(host, port, allowed_private, false)
}

/// Test-only host resolution allowing loopback (`127.0.0.0/8`, `::1`) while enforcing all other SSRF rules.
#[cfg(any(test, feature = "test-support"))]
pub fn resolve_and_validate_host_allowing_loopback_for_test(
    host: &str,
    port: u16,
    allowed_private: &[IpCidr],
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    resolve_and_validate_host_inner(host, port, allowed_private, true)
}

/// Test-only validator requiring `https://` while allowing loopback targets for deterministic TLS probing.
#[cfg(any(test, feature = "test-support"))]
pub fn validate_https_url_allowing_loopback_for_test(
    raw: &str,
    allowed_ports: Option<&[u16]>,
    allowed_private: &[IpCidr],
) -> Result<ValidatedUrl, SsrfValidationError> {
    let parsed = validate_url_inner(raw, allowed_ports, allowed_private, true, false, false)?;
    if parsed.url.scheme() != "https" {
        return Err(SsrfValidationError::InvalidUrl(
            "URL scheme must be https".to_owned(),
        ));
    }
    Ok(parsed)
}

fn resolve_and_validate_host_inner(
    host: &str,
    port: u16,
    allowed_private: &[IpCidr],
    allow_loopback_for_test: bool,
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    use std::net::ToSocketAddrs;

    if port == 0 {
        return Err(SsrfValidationError::InvalidUrl(
            "port must be non-zero".to_owned(),
        ));
    }
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return validate_resolved_addrs_inner(
            &[std::net::SocketAddr::new(ip, port)],
            allowed_private,
            allow_loopback_for_test,
        );
    }
    if !(allow_loopback_for_test && is_loopback_domain(&clean_host.to_ascii_lowercase()))
        && is_blocked_domain(clean_host)
    {
        return Err(SsrfValidationError::SsrfBlocked(format!(
            "domain {clean_host} is blocked by SSRF policy"
        )));
    }
    let addrs: Vec<std::net::SocketAddr> = (clean_host, port)
        .to_socket_addrs()
        .map_err(|err| SsrfValidationError::InvalidUrl(format!("DNS lookup failed: {err}")))?
        .collect();
    validate_resolved_addrs_inner(&addrs, allowed_private, allow_loopback_for_test)
}

fn validate_resolved_addrs_inner(
    addrs: &[std::net::SocketAddr],
    allowed_private: &[IpCidr],
    allow_loopback_for_test: bool,
) -> Result<Vec<std::net::SocketAddr>, SsrfValidationError> {
    if addrs.is_empty() {
        return Err(SsrfValidationError::InvalidUrl(
            "DNS lookup returned zero addresses".to_owned(),
        ));
    }
    for addr in addrs {
        if is_ssrf_blocked_ip_inner(addr.ip(), allowed_private, allow_loopback_for_test) {
            return Err(SsrfValidationError::SsrfBlocked(format!(
                "resolved IP {} is blocked by SSRF policy",
                addr.ip()
            )));
        }
    }
    Ok(addrs.to_vec())
}

/// Canonical RFC 6454 HTTP(S) origin with lowercased scheme/host and resolved default port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

/// Parses an `http://` or `https://` URL/origin into a canonical `(scheme, host, port)` tuple.
/// Rejects control chars, non-http(s) schemes, userinfo (`user:pass@`), missing hosts, port `0`, and invalid URLs.
pub fn parse_canonical_origin(raw: &str) -> Result<CanonicalOrigin, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES || trimmed.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidInput("invalid origin URL".to_owned()));
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(DomainError::InvalidInput(
                "origin URL must not contain userinfo".to_owned(),
            ));
        }
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| DomainError::InvalidInput("invalid origin URL".to_owned()))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(DomainError::InvalidInput(
            "origin scheme must be http or https".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::InvalidInput(
            "origin URL must not contain userinfo".to_owned(),
        ));
    }
    let host_str = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| DomainError::InvalidInput("origin URL missing host".to_owned()))?;
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p > 0)
        .ok_or_else(|| DomainError::InvalidInput("origin URL missing valid port".to_owned()))?;
    Ok(CanonicalOrigin {
        scheme,
        host: host_str.to_ascii_lowercase(),
        port,
    })
}

/// Fail-closed origin comparison returning `false` on any parse error or `(scheme, host, port)` mismatch.
pub fn origins_match(a: &str, b: &str) -> bool {
    matches!(
        (parse_canonical_origin(a), parse_canonical_origin(b)),
        (Ok(oa), Ok(ob)) if oa == ob
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_test_helper_and_http_loopback_work_only_for_loopback() -> Result<(), String> {
        for loopback in ["127.0.0.1", "::1"] {
            let ip: IpAddr = loopback.parse().map_err(|e| format!("{e}"))?;
            assert!(is_ssrf_blocked_ip(ip, &[]));
            assert!(!is_ssrf_blocked_ip_allowing_loopback_for_test(ip, &[]));
        }
        for imds in ["169.254.169.254", "fd00:ec2::254"] {
            let ip: IpAddr = imds.parse().map_err(|e| format!("{e}"))?;
            assert!(is_ssrf_blocked_ip_allowing_loopback_for_test(ip, &[]));
        }
        for (url, exp) in [
            ("http://127.0.0.1:9000/bucket", "127.0.0.1:9000"),
            ("http://[::1]:9000/bucket", "[::1]:9000"),
        ] {
            let ok = validate_url_allowing_http_loopback_for_test(url, None, &[])
                .map_err(|e| e.to_string())?;
            assert_eq!(ok.authority, exp);
        }
        for bad in ["http://169.254.169.254/latest", "http://example.com/hook"] {
            assert!(validate_url_allowing_http_loopback_for_test(bad, None, &[]).is_err());
        }
        assert!(validate_https_url_and_port("https://example.com\t/hook", None).is_err());

        let cidr_10 = [IpCidr::parse("10.0.0.0/8")?];
        let ok_priv = validate_https_url_with_allowed_private(
            "https://10.0.0.5:6443/api",
            Some(&[6443]),
            &cidr_10,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(ok_priv.port, 6443);
        assert!(
            validate_https_url_with_allowed_private(
                "https://169.254.169.254/latest",
                None,
                &cidr_10,
            )
            .is_err()
        );
        Ok(())
    }
}
