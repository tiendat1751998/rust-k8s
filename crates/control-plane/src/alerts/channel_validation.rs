//! Alert notification channel validation, secret redaction, and update preservation helpers.

use common::ErrorCode;

use crate::error::AppError;

const MAX_NOTIFY_CHANNELS: usize = 16;
const MAX_CHANNEL_URL_BYTES: usize = 2048;
const MAX_CHANNEL_SECRET_LEN: usize = 512;
const MAX_TELEGRAM_CHAT_ID_LEN: usize = 128;
const MAX_TELEGRAM_TOKEN_LEN: usize = 256;

pub(crate) fn mask_channel_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() >= 8 {
        let tail: String = trimmed
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("****{tail}")
    } else {
        "[REDACTED]".to_owned()
    }
}

pub(crate) fn is_masked_secret_placeholder(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "[REDACTED]" || trimmed.starts_with("****")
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
            if submitted_trimmed == "[REDACTED]"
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
