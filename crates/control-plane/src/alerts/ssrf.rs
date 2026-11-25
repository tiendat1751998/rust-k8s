//! SSRF URL/IP validation policy blocking loopback, cloud metadata, CGNAT, link-local, and mapped IPv6.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use reqwest::Url;
use thiserror::Error;

#[cfg(any(test, feature = "test-support"))]
use crate::config::DEFAULT_TELEGRAM_API_BASE_URL;
use crate::config::IpCidr;

pub const DEFAULT_NOTIFIER_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_NOTIFIER_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_URL_BYTES: usize = 2048;

/// Errors produced during outbound URL validation, DNS IP-pinning, or HTTP notification delivery.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotifierError {
    #[error("invalid notification URL: {0}")]
    InvalidUrl(String),
    #[error("outbound target blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    #[error("DNS resolution failed: {0}")]
    DnsFailed(String),
    #[error("HTTP redirect blocked by SSRF policy (status {0})")]
    RedirectBlocked(u16),
    #[error("notification endpoint returned HTTP {status}")]
    HttpStatus { status: u16 },
    #[error("outbound notification transport failure: {0}")]
    Transport(String),
    #[error("notification endpoint response exceeded {MAX_NOTIFIER_RESPONSE_BYTES} bytes")]
    ResponseTooLarge,
    #[error("invalid notification payload: {0}")]
    InvalidPayload(String),
}

/// Security and timeout policy controlling outbound HTTP notifications.
#[derive(Debug, Clone)]
pub struct NotifierConfig {
    pub allow_http: bool,
    pub allow_loopback: bool,
    pub allow_private_cidrs: Vec<IpCidr>,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub telegram_api_base: String,
}

impl NotifierConfig {
    pub fn production(allow_private_cidrs: Vec<IpCidr>, telegram_api_base: String) -> Self {
        Self {
            allow_http: false,
            allow_loopback: false,
            allow_private_cidrs,
            request_timeout: DEFAULT_NOTIFIER_TIMEOUT,
            max_response_bytes: MAX_NOTIFIER_RESPONSE_BYTES,
            telegram_api_base,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(allow_private_cidrs: Vec<IpCidr>) -> Self {
        Self {
            allow_http: true,
            allow_loopback: true,
            allow_private_cidrs,
            request_timeout: DEFAULT_NOTIFIER_TIMEOUT,
            max_response_bytes: MAX_NOTIFIER_RESPONSE_BYTES,
            telegram_api_base: DEFAULT_TELEGRAM_API_BASE_URL.to_owned(),
        }
    }
}

pub(crate) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) fn validate_url_syntax(
    raw_url: &str,
    config: &NotifierConfig,
) -> Result<Url, NotifierError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
        return Err(NotifierError::InvalidUrl(
            "URL must be between 1 and 2048 characters".to_owned(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| NotifierError::InvalidUrl(format!("malformed URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NotifierError::SsrfBlocked(
            "URL userinfo credentials are forbidden".to_owned(),
        ));
    }

    let scheme_ok = if config.allow_http {
        matches!(parsed.scheme(), "https" | "http")
    } else {
        parsed.scheme() == "https"
    };
    if !scheme_ok {
        return Err(NotifierError::SsrfBlocked(format!(
            "URL scheme '{}' is not permitted",
            parsed.scheme()
        )));
    }

    let Some(host) = parsed.host_str() else {
        return Err(NotifierError::InvalidUrl(
            "URL is missing a host".to_owned(),
        ));
    };
    if host.is_empty() || parsed.port_or_known_default().is_none() {
        return Err(NotifierError::InvalidUrl(
            "URL host or port is missing".to_owned(),
        ));
    }

    let clean_host = strip_ipv6_brackets(host);
    if clean_host.parse::<IpAddr>().is_err() && !config.allow_loopback {
        let lower = clean_host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
        {
            return Err(NotifierError::SsrfBlocked(format!(
                "internal hostname '{clean_host}' is blocked"
            )));
        }
    }

    Ok(parsed)
}

/// Checks if `ip` is disallowed under SSRF policy (metadata, link-local, `0.0.0.0/8`, `::`, CGNAT, multicast, mapped IPv6).
pub fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool, allow_private_cidrs: &[IpCidr]) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4, allow_loopback, allow_private_cidrs),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ipv4(mapped_v4, allow_loopback, allow_private_cidrs);
            }
            let segs = v6.segments();
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let compat_v4 = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
                return is_disallowed_ipv4(compat_v4, allow_loopback, allow_private_cidrs);
            }
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                let nat64_v4 = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
                return is_disallowed_ipv4(nat64_v4, allow_loopback, allow_private_cidrs);
            }
            if v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (!allow_loopback && v6.is_loopback())
            {
                return true;
            }
            if (segs[0] & 0xfe00) == 0xfc00 {
                return !allow_private_cidrs
                    .iter()
                    .any(|c| c.contains(IpAddr::V6(v6)));
            }
            false
        }
    }
}

fn is_disallowed_ipv4(v4: Ipv4Addr, allow_loopback: bool, allow_private_cidrs: &[IpCidr]) -> bool {
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    let is_reserved_or_this = oct[0] == 0 || oct[0] >= 240;

    if is_reserved_or_this
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || is_cgnat
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (!allow_loopback && v4.is_loopback())
    {
        return true;
    }

    if v4.is_private() {
        return !allow_private_cidrs
            .iter()
            .any(|c| c.contains(IpAddr::V4(v4)));
    }
    false
}
