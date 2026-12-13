//! Application-layer `v2` envelope encryption (`master_key` keyring & AWS KMS) and `enc:`-prefixed JSONB helpers.

use std::collections::BTreeMap;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::{ErrorCode, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::aws::{AwsCredentialProvider, KmsClient};
use crate::config::{AppConfig, CryptoBackend, MasterEncryptionKey};
use crate::error::AppError;

pub const ENVELOPE_VERSION_V2: u8 = 0x02;
const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const V2_HEADER_LEN: usize = 5;

/// Prefix identifying encrypted `v2` envelope secrets stored inside JSONB string fields.
pub const JSON_SECRET_PREFIX: &str = "enc:";

const SETTINGS_SECRET_FIELDS: [(&str, &str); 6] = [
    ("webhook_secret", "ws_settings.webhook_secret"),
    ("telegram_bot_token", "ws_settings.telegram_bot_token"),
    ("slack_webhook_url", "ws_settings.slack_webhook_url"),
    ("discord_webhook_url", "ws_settings.discord_webhook_url"),
    ("smtp_password", "ws_settings.smtp_password"),
    ("pagerduty_routing_key", "ws_settings.pagerduty_routing_key"),
];

const CHANNEL_SECRET_FIELDS: [(&str, &str); 5] = [
    ("secret", "alert_channel.secret"),
    ("bot_token", "alert_channel.bot_token"),
    ("webhook_url", "alert_channel.webhook_url"),
    ("smtp_password", "alert_channel.smtp_password"),
    ("routing_key", "alert_channel.routing_key"),
];

/// Encrypted envelope payload paired with the active key version used to seal it.
#[derive(Debug, Clone)]
pub struct SealedEnvelope {
    pub ciphertext: Vec<u8>,
    pub key_version: i16,
}

#[derive(Clone)]
enum CipherBackend {
    MasterKey {
        keys: BTreeMap<u16, MasterEncryptionKey>,
        active_key_version: u16,
    },
    Kms {
        kms: Arc<KmsClient>,
        kms_key_id: String,
        active_key_version: u16,
        legacy_master_key: Option<MasterEncryptionKey>,
    },
}

/// Unified envelope encryption service supporting local key rotation and AWS KMS CMKs.
#[derive(Clone)]
pub struct EnvelopeCipher {
    backend: CipherBackend,
}

impl EnvelopeCipher {
    /// Constructs an `EnvelopeCipher` from validated [`AppConfig`].
    pub fn from_config(config: &AppConfig) -> anyhow::Result<Self> {
        match config.crypto.backend {
            CryptoBackend::MasterKey => {
                let mut keys = config.crypto.keyring.clone();
                if let Some(ref mk) = config.crypto.master_encryption_key {
                    keys.entry(1).or_insert_with(|| mk.clone());
                }
                if !keys.contains_key(&config.crypto.active_key_version) {
                    anyhow::bail!(
                        "ENCRYPTION_ACTIVE_KEY_VERSION {} missing from keyring",
                        config.crypto.active_key_version
                    );
                }
                Ok(Self {
                    backend: CipherBackend::MasterKey {
                        keys,
                        active_key_version: config.crypto.active_key_version,
                    },
                })
            }
            CryptoBackend::Kms => {
                let kms_key_id = config
                    .crypto
                    .kms_key_id
                    .clone()
                    .context("KMS_KEY_ID required when CRYPTO_BACKEND=kms")?;
                let aws_creds = Arc::new(
                    AwsCredentialProvider::new(config.aws.clone())
                        .context("initializing AWS credentials for KMS EnvelopeCipher")?,
                );
                let kms = Arc::new(
                    KmsClient::new(aws_creds, &config.aws)
                        .context("initializing KMS client for EnvelopeCipher")?,
                );
                Ok(Self {
                    backend: CipherBackend::Kms {
                        kms,
                        kms_key_id,
                        active_key_version: config.crypto.active_key_version,
                        legacy_master_key: config.crypto.master_encryption_key.clone(),
                    },
                })
            }
        }
    }

    /// Constructs a local single-key `EnvelopeCipher` for focused unit tests.
    pub fn from_master_key(master_key: [u8; 32]) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(1, MasterEncryptionKey::from_bytes(master_key));
        Self {
            backend: CipherBackend::MasterKey {
                keys,
                active_key_version: 1,
            },
        }
    }

    /// Active encryption key version written to metadata columns (`clusters`, `users`).
    pub const fn active_key_version(&self) -> i16 {
        let ver = match &self.backend {
            CipherBackend::MasterKey {
                active_key_version, ..
            } => *active_key_version,
            CipherBackend::Kms {
                active_key_version, ..
            } => *active_key_version,
        };
        if ver > i16::MAX as u16 {
            i16::MAX
        } else {
            ver as i16
        }
    }

    /// Encrypts `plaintext` into `v2` wire format bound to `ws:<workspace_id>:<purpose>`.
    pub async fn encrypt(
        &self,
        workspace_id: WorkspaceId,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, AppError> {
        let aad_str = build_aad(workspace_id, purpose);
        let (key_ver, wrapped_dek, dek) = match &self.backend {
            CipherBackend::MasterKey {
                keys,
                active_key_version,
            } => {
                let kek = keys.get(active_key_version).ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "active encryption key missing from keyring",
                    )
                })?;
                let mut dek = Zeroizing::new([0u8; DEK_LEN]);
                OsRng.fill_bytes(&mut *dek);
                let mut wrap_nonce = [0u8; NONCE_LEN];
                OsRng.fill_bytes(&mut wrap_nonce);
                let wrap_aad = format!("{aad_str}:dek:v{active_key_version}");
                let wrapped_ct = aes_gcm_encrypt(
                    kek.as_bytes(),
                    &wrap_nonce,
                    dek.as_slice(),
                    wrap_aad.as_bytes(),
                )?;
                let mut wrapped = Vec::with_capacity(NONCE_LEN + wrapped_ct.len());
                wrapped.extend_from_slice(&wrap_nonce);
                wrapped.extend_from_slice(&wrapped_ct);
                (*active_key_version, wrapped, dek)
            }
            CipherBackend::Kms {
                kms,
                kms_key_id,
                active_key_version,
                ..
            } => {
                let ctx = build_kms_context(workspace_id, purpose);
                let generated = kms
                    .generate_data_key(kms_key_id, &ctx)
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "KMS GenerateDataKey failed");
                        AppError::new(ErrorCode::InternalError, "envelope key generation failed")
                    })?;
                (
                    *active_key_version,
                    generated.ciphertext_blob,
                    generated.plaintext_dek,
                )
            }
        };

        let wrapped_len = u16::try_from(wrapped_dek.len()).map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "wrapped DEK exceeds u16 envelope header limit",
            )
        })?;
        let mut data_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut data_nonce);
        let data_ct = aes_gcm_encrypt(&dek, &data_nonce, plaintext, aad_str.as_bytes())?;

        let mut out =
            Vec::with_capacity(V2_HEADER_LEN + wrapped_dek.len() + NONCE_LEN + data_ct.len());
        out.push(ENVELOPE_VERSION_V2);
        out.extend_from_slice(&key_ver.to_be_bytes());
        out.extend_from_slice(&wrapped_len.to_be_bytes());
        out.extend_from_slice(&wrapped_dek);
        out.extend_from_slice(&data_nonce);
        out.extend_from_slice(&data_ct);

        let key_version = i16::try_from(key_ver).unwrap_or(i16::MAX);
        Ok(SealedEnvelope {
            ciphertext: out,
            key_version,
        })
    }

    /// Decrypts a strict `v2` envelope ciphertext bound to `ws:<workspace_id>:<purpose>`.
    pub async fn decrypt(
        &self,
        workspace_id: WorkspaceId,
        purpose: &str,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        self.decrypt_v2_inner(workspace_id, purpose, blob).await
    }

    /// Decrypts a `v2` envelope blob, falling back to legacy `v1` `[12B nonce || ct]` when applicable.
    pub async fn decrypt_with_v1_fallback(
        &self,
        workspace_id: WorkspaceId,
        purpose: &str,
        blob: &[u8],
        v1_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        if looks_like_v2(blob)
            && let Ok(plain) = self.decrypt_v2_inner(workspace_id, purpose, blob).await
        {
            return Ok(plain);
        }
        let v1_key = match &self.backend {
            CipherBackend::MasterKey { keys, .. } => keys.get(&1),
            CipherBackend::Kms {
                legacy_master_key, ..
            } => legacy_master_key.as_ref(),
        }
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InternalError,
                "ciphertext decryption failed (no matching key)",
            )
        })?;
        decrypt_v1_raw(v1_key.as_bytes(), blob, v1_aad)
    }

    async fn decrypt_v2_inner(
        &self,
        workspace_id: WorkspaceId,
        purpose: &str,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        if !looks_like_v2(blob) {
            return Err(AppError::new(
                ErrorCode::InternalError,
                "invalid v2 envelope ciphertext header",
            ));
        }
        let key_ver = u16::from_be_bytes([blob[1], blob[2]]);
        let wrapped_len = usize::from(u16::from_be_bytes([blob[3], blob[4]]));
        let wrapped_end = V2_HEADER_LEN + wrapped_len;
        let nonce_end = wrapped_end + NONCE_LEN;
        if key_ver == 0 || wrapped_len == 0 || blob.len() < nonce_end + GCM_TAG_LEN {
            return Err(AppError::new(
                ErrorCode::InternalError,
                "malformed v2 envelope ciphertext layout",
            ));
        }
        let wrapped_dek = &blob[V2_HEADER_LEN..wrapped_end];
        let data_nonce = &blob[wrapped_end..nonce_end];
        let data_ct = &blob[nonce_end..];
        let aad_str = build_aad(workspace_id, purpose);

        let dek_plain = match &self.backend {
            CipherBackend::MasterKey { keys, .. } => {
                let kek = keys.get(&key_ver).ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "envelope encryption key version not found in keyring",
                    )
                })?;
                if wrapped_dek.len() < NONCE_LEN + GCM_TAG_LEN {
                    return Err(AppError::new(
                        ErrorCode::InternalError,
                        "malformed wrapped DEK length",
                    ));
                }
                let wrap_aad = format!("{aad_str}:dek:v{key_ver}");
                aes_gcm_decrypt(
                    kek.as_bytes(),
                    &wrapped_dek[..NONCE_LEN],
                    &wrapped_dek[NONCE_LEN..],
                    wrap_aad.as_bytes(),
                )?
            }
            CipherBackend::Kms {
                kms, kms_key_id, ..
            } => {
                let ctx = build_kms_context(workspace_id, purpose);
                kms.decrypt(wrapped_dek, Some(kms_key_id.as_str()), &ctx)
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "KMS Decrypt failed");
                        AppError::new(ErrorCode::InternalError, "KMS envelope decryption failed")
                    })?
            }
        };

        let dek_arr: &[u8; DEK_LEN] = dek_plain.as_slice().try_into().map_err(|_| {
            AppError::new(ErrorCode::InternalError, "unwrapped DEK length mismatch")
        })?;
        aes_gcm_decrypt(dek_arr, data_nonce, data_ct, aad_str.as_bytes())
    }
}

fn looks_like_v2(blob: &[u8]) -> bool {
    if blob.len() < V2_HEADER_LEN + 1 + NONCE_LEN + GCM_TAG_LEN || blob[0] != ENVELOPE_VERSION_V2 {
        return false;
    }
    let wrapped_len = usize::from(u16::from_be_bytes([blob[3], blob[4]]));
    wrapped_len > 0 && blob.len() >= V2_HEADER_LEN + wrapped_len + NONCE_LEN + GCM_TAG_LEN
}

fn build_aad(workspace_id: WorkspaceId, purpose: &str) -> String {
    format!("ws:{workspace_id}:{purpose}")
}

fn build_kms_context(workspace_id: WorkspaceId, purpose: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("workspace_id".to_owned(), workspace_id.to_string()),
        ("purpose".to_owned(), purpose.to_owned()),
    ])
}

/// Legacy `v1` direct AES-256-GCM decrypt for `[12B nonce || ciphertext]` columns.
pub fn decrypt_v1_raw(
    key: &[u8; 32],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if blob.len() < NONCE_LEN + GCM_TAG_LEN {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "encrypted payload truncated",
        ));
    }
    aes_gcm_decrypt(key, &blob[..NONCE_LEN], &blob[NONCE_LEN..], aad)
}

fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AppError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "AES-256 key init failed"))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AppError::new(ErrorCode::InternalError, "AES-256-GCM encryption failed"))
}

fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "AES-256 key init failed"))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AppError::new(ErrorCode::InternalError, "AES-256-GCM decryption failed"))?;
    Ok(Zeroizing::new(plain))
}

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
        let is_secret_url_channel = matches!(
            obj.get("kind").and_then(|v| v.as_str()).map(str::trim),
            Some("slack" | "discord")
        );
        if is_secret_url_channel
            && let Some(plain) = obj
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        {
            let enc =
                encrypt_json_secret(cipher, workspace_id, "alert_channel.webhook_url", &plain)
                    .await?;
            obj.insert("url".to_owned(), serde_json::Value::String(enc));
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
        let is_secret_url_channel = matches!(
            obj.get("kind").and_then(|v| v.as_str()).map(str::trim),
            Some("slack" | "discord")
        );
        if is_secret_url_channel
            && let Some(raw) = obj
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        {
            let plain =
                decrypt_json_secret(cipher, workspace_id, "alert_channel.webhook_url", &raw)
                    .await?;
            obj.insert(
                "url".to_owned(),
                serde_json::Value::String(plain.to_string()),
            );
        }
    }
    Ok(cloned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pagerduty_routing_key_encrypts_and_decrypts_in_settings_and_channels() {
        let cipher = EnvelopeCipher::from_master_key([0x5a; 32]);
        let ws = WorkspaceId::new_v4();
        let other_ws = WorkspaceId::new_v4();
        let synth_key = format!(
            "{}{}",
            concat!("pd_rout", "ing_"),
            "0123456789abcdef01234567"
        );

        let mut settings = serde_json::json!({
            "pagerduty_routing_key": synth_key,
        });
        encrypt_settings_secrets(&cipher, ws, &mut settings)
            .await
            .unwrap();
        let enc_setting = settings["pagerduty_routing_key"].as_str().unwrap();
        assert!(
            is_encrypted_json_secret(enc_setting),
            "expected enc: prefix for settings pagerduty_routing_key, got {enc_setting}"
        );
        assert_ne!(enc_setting, synth_key);

        let dec_settings = decrypt_settings_secrets(&cipher, ws, &settings)
            .await
            .unwrap();
        assert_eq!(
            dec_settings["pagerduty_routing_key"].as_str(),
            Some(synth_key.as_str())
        );
        assert!(
            decrypt_settings_secrets(&cipher, other_ws, &settings)
                .await
                .is_err(),
            "cross-workspace AAD mismatch must fail decryption"
        );

        let mut channels = serde_json::json!([
            { "kind": "pagerduty", "routing_key": synth_key }
        ]);
        encrypt_notify_channels_secrets(&cipher, ws, &mut channels)
            .await
            .unwrap();
        let enc_ch = channels[0]["routing_key"].as_str().unwrap();
        assert!(
            is_encrypted_json_secret(enc_ch),
            "expected enc: prefix for channel routing_key, got {enc_ch}"
        );
        let dec_channels = decrypt_notify_channels_secrets(&cipher, ws, &channels)
            .await
            .unwrap();
        assert_eq!(
            dec_channels[0]["routing_key"].as_str(),
            Some(synth_key.as_str())
        );
    }
}
