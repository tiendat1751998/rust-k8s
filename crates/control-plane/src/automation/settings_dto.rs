//! DTOs and secret-safe serde helpers for workspace settings (`/api/v1/settings`).

use core::fmt;

use common::WorkspaceId;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize};

use crate::config::RetentionConfig;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionPolicySummary {
    pub raw_metrics_days: u16,
    pub metrics_1m_days: u16,
    pub audit_events_days: u16,
}

impl RetentionPolicySummary {
    pub fn from_config(retention: &RetentionConfig) -> Self {
        Self {
            raw_metrics_days: u16::try_from(retention.raw_metrics_days).unwrap_or(u16::MAX),
            metrics_1m_days: u16::try_from(retention.metrics_1m_days).unwrap_or(u16::MAX),
            audit_events_days: u16::try_from(retention.audit_events_days).unwrap_or(u16::MAX),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkspaceSettingsDto {
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub x25519_public_key: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_secret_masked: Option<String>,
    pub telegram_bot_token_masked: Option<String>,
    pub telegram_chat_id: Option<String>,
    #[serde(default)]
    pub require_mfa: bool,
    #[serde(default)]
    pub require_four_eyes: bool,
    pub retention: RetentionPolicySummary,
    pub slo_target_pct: f64,
    pub slo_window_days: i64,
}

fn deserialize_double_option_str<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

fn deserialize_double_option_secret<'de, D>(
    deserializer: D,
) -> Result<Option<Option<SecretString>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<SecretString>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkspaceSettingsRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub x25519_public_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub webhook_url: Option<Option<String>>,
    #[serde(
        default,
        alias = "webhook_secret_masked",
        deserialize_with = "deserialize_double_option_secret"
    )]
    pub webhook_secret: Option<Option<SecretString>>,
    #[serde(
        default,
        alias = "telegram_bot_token_masked",
        deserialize_with = "deserialize_double_option_secret"
    )]
    pub telegram_bot_token: Option<Option<SecretString>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub telegram_chat_id: Option<Option<String>>,
    #[serde(default)]
    pub require_mfa: Option<bool>,
    #[serde(default)]
    pub require_four_eyes: Option<bool>,
    #[serde(default)]
    pub slo_target_pct: Option<f64>,
    #[serde(default)]
    pub slo_window_days: Option<i64>,
}

impl fmt::Debug for UpdateWorkspaceSettingsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateWorkspaceSettingsRequest")
            .field("name", &self.name)
            .field("x25519_public_key", &self.x25519_public_key)
            .field("webhook_url", &self.webhook_url)
            .field(
                "webhook_secret",
                &self
                    .webhook_secret
                    .as_ref()
                    .map(|inner| inner.as_ref().map(|_| "[REDACTED]")),
            )
            .field(
                "telegram_bot_token",
                &self
                    .telegram_bot_token
                    .as_ref()
                    .map(|inner| inner.as_ref().map(|_| "[REDACTED]")),
            )
            .field("telegram_chat_id", &self.telegram_chat_id)
            .field("require_mfa", &self.require_mfa)
            .field("require_four_eyes", &self.require_four_eyes)
            .field("slo_target_pct", &self.slo_target_pct)
            .field("slo_window_days", &self.slo_window_days)
            .finish()
    }
}
