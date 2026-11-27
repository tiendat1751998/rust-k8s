//! Alert notification channel validation, secret redaction, preservation, and outbound SSRF URL/IP policy.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use common::ErrorCode;
use reqwest::Url;
use thiserror::Error;

#[cfg(any(test, feature = "test-support"))]
use crate::config::DEFAULT_TELEGRAM_API_BASE_URL;
use crate::config::IpCidr;
use crate::error::AppError;

const MAX_NOTIFY_CHANNELS: usize = 16;
const MAX_CHANNEL_URL_BYTES: usize = 2048;
const MAX_CHANNEL_SECRET_LEN: usize = 512;
const MAX_TELEGRAM_CHAT_ID_LEN: usize = 128;
const MAX_TELEGRAM_TOKEN_LEN: usize = 256;

pub const DEFAULT_NOTIFIER_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_NOTIFIER_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_URL_BYTES: usize = 2048;

pub(crate) fn mask_channel_secret(_raw: &str) -> String {
    "[CONFIGURED]".to_owned()
}

pub(crate) fn is_masked_secret_placeholder(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "[CONFIGURED]" || trimmed == "[REDACTED]" || trimmed.starts_with("****")
}

/// Redacts inline channel credentials (`secret`, `bot_token`) before exposing alert rules via HTTP DTOs.
pub fn redact_notify_channels(channels: &serde_json::Value) -> serde_json::Value {
    let Some(arr) = channels.as_array() else {
        return channels.clone();
    };
    let redacted = arr
        .iter()
        .map(|entry| match entry {
            serde_json::Value::Object(map) => {
                let mut masked = map.clone();
                for key in ["secret", "bot_token"] {
                    if let Some(val) = masked.get_mut(key)
                        && !val.is_null()
                    {
                        let replacement = match val.as_str() {
                            Some(raw) => mask_channel_secret(raw),
                            None => "[REDACTED]".to_owned(),
                        };
                        *val = serde_json::Value::String(replacement);
                    }
                }
                serde_json::Value::Object(masked)
            }
            _ => entry.clone(),
        })
        .collect();
    serde_json::Value::Array(redacted)
}

/// Restores stored inline channel secrets when a rule update submits a masked placeholder unchanged.
pub fn merge_preserved_channel_secrets(
    existing: &serde_json::Value,
    mut incoming: serde_json::Value,
) -> Result<serde_json::Value, AppError> {
    let Some(inc_arr) = incoming.as_array_mut() else {
        return Ok(incoming);
    };
    let existing_arr = existing.as_array().map(Vec::as_slice).unwrap_or(&[]);

    for entry in inc_arr.iter_mut() {
        let Some(map) = entry.as_object_mut() else {
            continue;
        };
        let kind = map
            .get("kind")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let (secret_key, id_key, id_val) = match kind {
            "webhook" => (
                "secret",
                "url",
                map.get("url").and_then(|v| v.as_str()).map(str::trim),
            ),
            "telegram" => (
                "bot_token",
                "chat_id",
                map.get("chat_id").and_then(|v| v.as_str()).map(str::trim),
            ),
            _ => continue,
        };

        let Some(submitted) = map.get(secret_key).and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_masked_secret_placeholder(submitted) {
            continue;
        }
        let submitted_trimmed = submitted.trim();
        let Some(expected_id) = id_val.filter(|s| !s.is_empty()) else {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("masked {secret_key} placeholder requires matching channel identifier"),
            ));
        };

        let preserved = existing_arr.iter().find_map(|prev| {
            let prev_obj = prev.as_object()?;
            let prev_kind = prev_obj
                .get("kind")
                .and_then(|v| v.as_str())
                .map(str::trim)?;
            let prev_id = prev_obj
                .get(id_key)
                .and_then(|v| v.as_str())
                .map(str::trim)?;
            if prev_kind != kind || prev_id != expected_id {
                return None;
            }
            let prev_secret = prev_obj
                .get(secret_key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            if submitted_trimmed == "[CONFIGURED]"
                || submitted_trimmed == "[REDACTED]"
                || submitted_trimmed == mask_channel_secret(prev_secret)
            {
                Some(prev_secret.to_owned())
            } else {
                None
            }
        });

        let Some(restored) = preserved else {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "masked {secret_key} placeholder has no matching stored secret to preserve"
                ),
            ));
        };
        map.insert(secret_key.to_owned(), serde_json::Value::String(restored));
    }

    Ok(incoming)
}

pub(crate) fn validate_webhook_url_str(raw_url: &str) -> Result<String, AppError> {
    let trimmed_url = raw_url.trim();
    if trimmed_url.is_empty() || trimmed_url.len() > MAX_CHANNEL_URL_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook URL must be 1..=2048 bytes",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed_url)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid webhook URL syntax"))?;
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
        || parsed.port_or_known_default().is_none()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook URL must use http/https without userinfo",
        ));
    }
    Ok(trimmed_url.to_owned())
}

pub(crate) fn validate_webhook_secret_str(raw_secret: &str) -> Result<String, AppError> {
    let secret = raw_secret.trim();
    if is_masked_secret_placeholder(secret) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook 'secret' must not use a redacted placeholder",
        ));
    }
    if secret.chars().count() > MAX_CHANNEL_SECRET_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook 'secret' exceeds maximum length of 512 characters",
        ));
    }
    Ok(secret.to_owned())
}

pub(crate) fn validate_telegram_chat_id_str(raw_chat: &str) -> Result<String, AppError> {
    let chat_id = raw_chat.trim();
    if chat_id.is_empty() || chat_id.chars().count() > MAX_TELEGRAM_CHAT_ID_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram 'chat_id' must be 1..=128 characters",
        ));
    }
    Ok(chat_id.to_owned())
}

pub(crate) fn validate_telegram_bot_token_str(raw_tok: &str) -> Result<String, AppError> {
    let tok = raw_tok.trim();
    if tok.is_empty() || tok.chars().count() > MAX_TELEGRAM_TOKEN_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram 'bot_token' must be 1..=256 characters",
        ));
    }
    if is_masked_secret_placeholder(tok) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram 'bot_token' must not use a redacted placeholder",
        ));
    }
    if tok
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram 'bot_token' contains invalid URL or whitespace characters",
        ));
    }
    Ok(tok.to_owned())
}

fn validate_webhook_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let Some(raw_url) = map.get("url").and_then(|v| v.as_str()) else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook channel object must include string field 'url'",
        ));
    };
    validate_webhook_url_str(raw_url)?;
    if let Some(secret_val) = map.get("secret")
        && !secret_val.is_null()
    {
        let Some(raw_secret) = secret_val.as_str() else {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "webhook channel 'secret' must be a string",
            ));
        };
        validate_webhook_secret_str(raw_secret)?;
    }
    Ok(())
}

fn validate_telegram_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let Some(raw_chat) = map.get("chat_id").and_then(|v| v.as_str()) else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram channel object must include string field 'chat_id'",
        ));
    };
    validate_telegram_chat_id_str(raw_chat)?;
    if let Some(tok_val) = map.get("bot_token")
        && !tok_val.is_null()
    {
        let Some(raw_tok) = tok_val.as_str() else {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "telegram channel 'bot_token' must be a string",
            ));
        };
        validate_telegram_bot_token_str(raw_tok)?;
    }
    Ok(())
}

pub(crate) fn validate_notify_channels(channels: &serde_json::Value) -> Result<(), AppError> {
    let Some(arr) = channels.as_array() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "notify_channels must be a JSON array",
        ));
    };
    if arr.len() > MAX_NOTIFY_CHANNELS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "notify_channels exceeds maximum of 16 channels",
        ));
    }
    for entry in arr {
        match entry {
            serde_json::Value::String(kind) => {
                if !matches!(kind.trim(), "webhook" | "telegram") {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("unsupported notify channel '{kind}'"),
                    ));
                }
            }
            serde_json::Value::Object(map) => {
                let kind = map.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "webhook" => validate_webhook_channel_obj(map)?,
                    "telegram" => validate_telegram_channel_obj(map)?,
                    _ => {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            "channel object kind must be 'webhook' or 'telegram'",
                        ));
                    }
                }
            }
            _ => {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "notify_channels entries must be channel names or objects",
                ));
            }
        }
    }
    Ok(())
}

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
