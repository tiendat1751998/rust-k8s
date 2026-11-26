//! `enc:`-prefixed JSONB secret encryption/decryption helpers for `workspaces.settings` and `alert_rules.notify_channels`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::{ErrorCode, WorkspaceId};
use zeroize::Zeroizing;

use super::EnvelopeCipher;
use crate::error::AppError;

/// Prefix identifying encrypted `v2` envelope secrets stored inside JSONB string fields.
pub const JSON_SECRET_PREFIX: &str = "enc:";

const SETTINGS_SECRET_FIELDS: [(&str, &str); 2] = [
    ("webhook_secret", "ws_settings.webhook_secret"),
    ("telegram_bot_token", "ws_settings.telegram_bot_token"),
];

const CHANNEL_SECRET_FIELDS: [(&str, &str); 2] = [
    ("secret", "alert_channel.secret"),
    ("bot_token", "alert_channel.bot_token"),
];

pub fn is_encrypted_json_secret(raw: &str) -> bool {
    raw.trim_start().starts_with(JSON_SECRET_PREFIX)
}

pub async fn encrypt_json_secret(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    purpose: &str,
    plaintext: &str,
) -> Result<String, AppError> {
    let sealed = cipher
        .encrypt(workspace_id, purpose, plaintext.as_bytes())
        .await?;
    Ok(format!(
        "{JSON_SECRET_PREFIX}{}",
        BASE64.encode(&sealed.ciphertext)
    ))
}

pub async fn decrypt_json_secret(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    purpose: &str,
    stored: &str,
) -> Result<Zeroizing<String>, AppError> {
    let trimmed = stored.trim();
    if let Some(b64) = trimmed.strip_prefix(JSON_SECRET_PREFIX) {
        let raw_blob = BASE64.decode(b64.trim()).map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "invalid base64 in encrypted JSONB secret",
            )
        })?;
        let plain_bytes = cipher.decrypt(workspace_id, purpose, &raw_blob).await?;
        let plain_str = String::from_utf8(plain_bytes.to_vec()).map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "decrypted JSONB secret is not valid UTF-8",
            )
        })?;
        return Ok(Zeroizing::new(plain_str));
    }
    // Transparent legacy plaintext compatibility; next write re-encrypts as `enc:...`.
    Ok(Zeroizing::new(trimmed.to_owned()))
}

pub async fn encrypt_settings_secrets(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    settings: &mut serde_json::Value,
) -> Result<(), AppError> {
    let Some(map) = settings.as_object_mut() else {
        return Ok(());
    };
    for (field, purpose) in SETTINGS_SECRET_FIELDS {
        let plain_opt = map
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(plain) = plain_opt {
            let enc = encrypt_json_secret(cipher, workspace_id, purpose, &plain).await?;
            map.insert(field.to_owned(), serde_json::Value::String(enc));
        }
    }
    Ok(())
}

pub async fn decrypt_settings_secrets(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    settings: &serde_json::Value,
) -> Result<serde_json::Value, AppError> {
    let mut cloned = settings.clone();
    let Some(map) = cloned.as_object_mut() else {
        return Ok(cloned);
    };
    for (field, purpose) in SETTINGS_SECRET_FIELDS {
        if let Some(raw) = map
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        {
            let plain = decrypt_json_secret(cipher, workspace_id, purpose, &raw).await?;
            map.insert(
                field.to_owned(),
                serde_json::Value::String(plain.to_string()),
            );
        }
    }
    Ok(cloned)
}

pub async fn encrypt_notify_channels_secrets(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    channels: &mut serde_json::Value,
) -> Result<(), AppError> {
    let Some(arr) = channels.as_array_mut() else {
        return Ok(());
    };
    for entry in arr {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        for (field, purpose) in CHANNEL_SECRET_FIELDS {
            if let Some(plain) = obj
                .get(field)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            {
                let enc = encrypt_json_secret(cipher, workspace_id, purpose, &plain).await?;
                obj.insert(field.to_owned(), serde_json::Value::String(enc));
            }
        }
    }
    Ok(())
}

pub async fn decrypt_notify_channels_secrets(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    channels: &serde_json::Value,
) -> Result<serde_json::Value, AppError> {
    let mut cloned = channels.clone();
    let Some(arr) = cloned.as_array_mut() else {
        return Ok(cloned);
    };
    for entry in arr {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        for (field, purpose) in CHANNEL_SECRET_FIELDS {
            if let Some(raw) = obj
                .get(field)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            {
                let plain = decrypt_json_secret(cipher, workspace_id, purpose, &raw).await?;
                obj.insert(
                    field.to_owned(),
                    serde_json::Value::String(plain.to_string()),
                );
            }
        }
    }
    Ok(cloned)
}
