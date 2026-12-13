//! Alert notification channel validation, secret redaction, preservation, and outbound SSRF URL/IP policy.

use std::net::IpAddr;
use std::time::Duration;

use common::ErrorCode;
use reqwest::Url;
use thiserror::Error;

use crate::alerts::smtp::{
    MAX_SMTP_PASSWORD_LEN, MAX_SMTP_RECIPIENTS, MAX_SMTP_USERNAME_LEN, SmtpTlsMode,
    ensure_no_crlf_or_ctl, validate_email_addr, validate_smtp_host, validate_smtp_port,
};
#[cfg(any(test, feature = "test-support"))]
use crate::config::{DEFAULT_PAGERDUTY_EVENTS_API_URL, DEFAULT_TELEGRAM_API_BASE_URL};
use crate::config::{
    DISCORD_LEGACY_WEBHOOK_URL_PREFIX, DISCORD_WEBHOOK_URL_PREFIX, IpCidr, SLACK_WEBHOOK_URL_PREFIX,
};
use crate::error::AppError;

const MAX_NOTIFY_CHANNELS: usize = 16;
const MAX_CHANNEL_URL_BYTES: usize = 2048;
const MAX_CHANNEL_SECRET_LEN: usize = 512;
const MAX_TELEGRAM_CHAT_ID_LEN: usize = 128;
const MAX_TELEGRAM_TOKEN_LEN: usize = 256;
const MIN_PAGERDUTY_ROUTING_KEY_LEN: usize = 8;
const MAX_PAGERDUTY_ROUTING_KEY_LEN: usize = 128;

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

/// Redacts inline channel credentials (`secret`, `bot_token`, `webhook_url`, `smtp_password`, `routing_key`, and Slack/Discord `url`) before exposing alert rules via HTTP DTOs.
pub fn redact_notify_channels(channels: &serde_json::Value) -> serde_json::Value {
    let Some(arr) = channels.as_array() else {
        return channels.clone();
    };
    let redacted = arr
        .iter()
        .map(|entry| match entry {
            serde_json::Value::Object(map) => {
                let mut masked = map.clone();
                let mask_url = matches!(
                    masked.get("kind").and_then(|v| v.as_str()).map(str::trim),
                    Some("slack" | "discord")
                );
                for key in [
                    "secret",
                    "bot_token",
                    "webhook_url",
                    "smtp_password",
                    "routing_key",
                ] {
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
                if mask_url
                    && let Some(val) = masked.get_mut("url")
                    && !val.is_null()
                {
                    let replacement = match val.as_str() {
                        Some(raw) => mask_channel_secret(raw),
                        None => "[REDACTED]".to_owned(),
                    };
                    *val = serde_json::Value::String(replacement);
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
            "slack" | "discord" => {
                let sk = if map.contains_key("webhook_url") {
                    "webhook_url"
                } else {
                    "url"
                };
                (sk, "kind", Some(kind))
            }
            "email" => (
                "smtp_password",
                "smtp_host",
                map.get("smtp_host").and_then(|v| v.as_str()).map(str::trim),
            ),
            "pagerduty" => ("routing_key", "kind", Some(kind)),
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

/// Validates an official Slack Incoming Webhook URL (`https://hooks.slack.com/services/...`).
pub fn validate_slack_webhook_url_str(raw_url: &str) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if is_masked_secret_placeholder(trimmed) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "slack webhook_url must not use a redacted placeholder",
        ));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_CHANNEL_URL_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "slack webhook_url must be 1..=2048 bytes",
        ));
    }
    if !trimmed.starts_with(SLACK_WEBHOOK_URL_PREFIX)
        || trimmed.len() <= SLACK_WEBHOOK_URL_PREFIX.len()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "slack webhook_url must start with https://hooks.slack.com/services/",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid slack webhook URL syntax"))?;
    let path_segments: Vec<&str> = parsed.path().trim_start_matches('/').split('/').collect();
    let valid_path = path_segments.len() == 4
        && path_segments[0] == "services"
        && path_segments[1..].iter().all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || trimmed.contains("..")
        || parsed.host_str() != Some("hooks.slack.com")
        || !valid_path
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "slack webhook_url must target https://hooks.slack.com/services/<T>/<B>/<token> without port, query, fragment, or traversal",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates an official Discord Incoming Webhook URL (`https://discord.com/api/webhooks/...` or `https://discordapp.com/api/webhooks/...`).
pub fn validate_discord_webhook_url_str(raw_url: &str) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if is_masked_secret_placeholder(trimmed) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "discord webhook_url must not use a redacted placeholder",
        ));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_CHANNEL_URL_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "discord webhook_url must be 1..=2048 bytes",
        ));
    }
    let valid_prefix = (trimmed.starts_with(DISCORD_WEBHOOK_URL_PREFIX)
        && trimmed.len() > DISCORD_WEBHOOK_URL_PREFIX.len())
        || (trimmed.starts_with(DISCORD_LEGACY_WEBHOOK_URL_PREFIX)
            && trimmed.len() > DISCORD_LEGACY_WEBHOOK_URL_PREFIX.len());
    if !valid_prefix {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "discord webhook_url must start with https://discord.com/api/webhooks/ or https://discordapp.com/api/webhooks/",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid discord webhook URL syntax",
        )
    })?;
    let path_segments: Vec<&str> = parsed.path().trim_start_matches('/').split('/').collect();
    let valid_path = path_segments.len() == 4
        && path_segments[0] == "api"
        && path_segments[1] == "webhooks"
        && !path_segments[2].is_empty()
        && path_segments[2].bytes().all(|b| b.is_ascii_digit())
        && !path_segments[3].is_empty()
        && path_segments[3]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || trimmed.contains("..")
        || !matches!(parsed.host_str(), Some("discord.com" | "discordapp.com"))
        || !valid_path
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "discord webhook_url must target https://discord.com/api/webhooks/<id>/<token> without port, query, fragment, or traversal",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_smtp_password_str(raw_pass: &str) -> Result<String, AppError> {
    ensure_no_crlf_or_ctl(raw_pass, "smtp_password")?;
    let trimmed = raw_pass.trim();
    if is_masked_secret_placeholder(trimmed) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_password must not use a redacted placeholder",
        ));
    }
    if trimmed.len() > MAX_SMTP_PASSWORD_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_password exceeds maximum length of 512 bytes",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_smtp_username_str(raw_user: &str) -> Result<String, AppError> {
    ensure_no_crlf_or_ctl(raw_user, "smtp_username")?;
    let trimmed = raw_user.trim();
    if trimmed.len() > MAX_SMTP_USERNAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_username exceeds maximum length of 256 bytes",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_to_emails_list(raw_list: &[String]) -> Result<Vec<String>, AppError> {
    if raw_list.is_empty() || raw_list.len() > MAX_SMTP_RECIPIENTS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("to_emails must contain 1..={MAX_SMTP_RECIPIENTS} recipients"),
        ));
    }
    let mut out = Vec::with_capacity(raw_list.len());
    for item in raw_list {
        out.push(validate_email_addr(item, "to_emails")?);
    }
    Ok(out)
}

fn validate_slack_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let raw_url = map
        .get("webhook_url")
        .or_else(|| map.get("url"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "slack channel object must include string field 'webhook_url'",
            )
        })?;
    validate_slack_webhook_url_str(raw_url)?;
    Ok(())
}

fn validate_discord_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let raw_url = map
        .get("webhook_url")
        .or_else(|| map.get("url"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "discord channel object must include string field 'webhook_url'",
            )
        })?;
    validate_discord_webhook_url_str(raw_url)?;
    Ok(())
}

fn validate_email_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let host = map
        .get("smtp_host")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "email channel object must include string field 'smtp_host'",
            )
        })?;
    validate_smtp_host(host)?;

    let port_u64 = map
        .get("smtp_port")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "email channel object must include integer field 'smtp_port'",
            )
        })?;
    let port = u16::try_from(port_u64).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "smtp_port must be one of 25, 465, 587, or 2525",
        )
    })?;
    validate_smtp_port(port)?;

    let tls_raw = map
        .get("smtp_tls_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("starttls");
    SmtpTlsMode::parse(tls_raw)?;

    if let Some(u) = map.get("smtp_username").and_then(|v| v.as_str()) {
        validate_smtp_username_str(u)?;
    }
    if let Some(p_val) = map.get("smtp_password")
        && !p_val.is_null()
    {
        let p = p_val.as_str().ok_or_else(|| {
            AppError::new(ErrorCode::InvalidInput, "smtp_password must be a string")
        })?;
        validate_smtp_password_str(p)?;
    }
    let from = map
        .get("from_email")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "email channel object must include string field 'from_email'",
            )
        })?;
    validate_email_addr(from, "from_email")?;

    let to_arr = map
        .get("to_emails")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "email channel object must include array field 'to_emails'",
            )
        })?;
    let mut to_list = Vec::with_capacity(to_arr.len());
    for entry in to_arr {
        let s = entry.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "to_emails entries must be email address strings",
            )
        })?;
        to_list.push(s.to_owned());
    }
    validate_to_emails_list(&to_list)?;
    Ok(())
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

/// Validates a PagerDuty Events API v2 `routing_key` (8..=128 ASCII alphanumeric/`-`/`_` chars).
pub fn validate_pagerduty_routing_key_str(raw_key: &str) -> Result<String, AppError> {
    let trimmed = raw_key.trim();
    if is_masked_secret_placeholder(trimmed) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "pagerduty routing_key must not use a redacted placeholder",
        ));
    }
    let len = trimmed.len();
    if !(MIN_PAGERDUTY_ROUTING_KEY_LEN..=MAX_PAGERDUTY_ROUTING_KEY_LEN).contains(&len)
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "pagerduty routing_key must be {MIN_PAGERDUTY_ROUTING_KEY_LEN}..={MAX_PAGERDUTY_ROUTING_KEY_LEN} ASCII alphanumeric, '-', or '_' characters"
            ),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_pagerduty_channel_obj(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    let raw_key = map
        .get("routing_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "pagerduty channel object must include string field 'routing_key'",
            )
        })?;
    validate_pagerduty_routing_key_str(raw_key)?;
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
                if !matches!(
                    kind.trim(),
                    "webhook" | "telegram" | "slack" | "discord" | "email" | "pagerduty"
                ) {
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
                    "slack" => validate_slack_channel_obj(map)?,
                    "discord" => validate_discord_channel_obj(map)?,
                    "email" => validate_email_channel_obj(map)?,
                    "pagerduty" => validate_pagerduty_channel_obj(map)?,
                    _ => {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            "channel object kind must be 'webhook', 'telegram', 'slack', 'discord', 'email', or 'pagerduty'",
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
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback: bool,
    pub allow_private_cidrs: Vec<IpCidr>,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub telegram_api_base: String,
    pub pagerduty_events_api_url: String,
}

impl NotifierConfig {
    pub fn production(
        allow_private_cidrs: Vec<IpCidr>,
        telegram_api_base: String,
        pagerduty_events_api_url: String,
    ) -> Self {
        Self {
            allow_http: false,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback: false,
            allow_private_cidrs,
            request_timeout: DEFAULT_NOTIFIER_TIMEOUT,
            max_response_bytes: MAX_NOTIFIER_RESPONSE_BYTES,
            telegram_api_base,
            pagerduty_events_api_url,
        }
    }

    pub(crate) const fn allows_loopback(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.allow_loopback
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            false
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
            pagerduty_events_api_url: DEFAULT_PAGERDUTY_EVENTS_API_URL.to_owned(),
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
    if clean_host.parse::<IpAddr>().is_err()
        && !config.allows_loopback()
        && common::ssrf::is_blocked_domain(clean_host)
    {
        return Err(NotifierError::SsrfBlocked(format!(
            "internal hostname '{clean_host}' is blocked"
        )));
    }

    Ok(parsed)
}

/// Checks if `ip` is disallowed under strict SSRF policy by delegating directly to
/// `common::ssrf::is_ssrf_blocked_ip` (covering IPv6 SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b:1::/48`,
/// Teredo `2001::/32`, 6to4 `2002::/16`, and unconditional ULA `fc00::/7` / `fd00:ec2::254`).
pub fn is_disallowed_ip(ip: IpAddr, _allow_loopback: bool, allow_private_cidrs: &[IpCidr]) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if _allow_loopback {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(
            ip,
            allow_private_cidrs,
        );
    }
    common::ssrf::is_ssrf_blocked_ip(ip, allow_private_cidrs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pagerduty_channel_validation_masking_and_secret_preservation() {
        let synth_key = format!("{}{}", concat!("pd_key_", "alpha_"), "0123456789abcdef");

        assert!(validate_notify_channels(&serde_json::json!(["pagerduty"])).is_ok());
        let ch = serde_json::json!([{ "kind": "pagerduty", "routing_key": synth_key }]);
        assert!(validate_notify_channels(&ch).is_ok());

        for bad in [
            serde_json::json!([{ "kind": "pagerduty" }]),
            serde_json::json!([{ "kind": "pagerduty", "routing_key": "" }]),
            serde_json::json!([{ "kind": "pagerduty", "routing_key": "[CONFIGURED]" }]),
            serde_json::json!([{ "kind": "pagerduty", "routing_key": "bad key\r\n" }]),
            serde_json::json!([{ "kind": "pagerduty", "routing_key": "short" }]),
        ] {
            assert!(
                validate_notify_channels(&bad).is_err(),
                "expected rejection for {bad}"
            );
        }

        let redacted = redact_notify_channels(&ch);
        assert_eq!(redacted[0]["routing_key"], "[CONFIGURED]");

        let preserved = merge_preserved_channel_secrets(&ch, redacted).unwrap();
        assert_eq!(preserved[0]["routing_key"], synth_key);
    }
}
