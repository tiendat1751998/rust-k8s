//! Extended workspace notification channel helpers (Slack, Discord, pure-Rust SMTP) for `workspaces.settings`.
//!
//! Keeps secret-masking, `FOR UPDATE` secret preservation, and strict validation cleanly separated
//! from `automation/settings.rs`. NEVER exposes raw Slack/Discord webhook URLs or `smtp_password`.

#![forbid(unsafe_code)]

use common::ErrorCode;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::alerts::channels::{
    mask_channel_secret, validate_discord_webhook_url_str, validate_pagerduty_routing_key_str,
    validate_slack_webhook_url_str, validate_smtp_password_str, validate_smtp_username_str,
    validate_to_emails_list,
};
use crate::alerts::smtp::{
    SmtpTlsMode, validate_email_addr, validate_smtp_host, validate_smtp_port,
};
use crate::automation::dispatch::{non_empty_str, resolve_masked_secret};
use crate::error::AppError;

pub(crate) fn deserialize_double_option_u16<'de, D>(
    deserializer: D,
) -> Result<Option<Option<u16>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<u16>::deserialize(deserializer).map(Some)
}

pub(crate) fn deserialize_double_option_vec_str<'de, D>(
    deserializer: D,
) -> Result<Option<Option<Vec<String>>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<String>>::deserialize(deserializer).map(Some)
}

/// Sanitized Slack, Discord, and Email/SMTP fields projected into `WorkspaceSettingsDto`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaskedExtendedChannels {
    pub slack_webhook_url_masked: Option<String>,
    pub discord_webhook_url_masked: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_tls_mode: Option<String>,
    pub smtp_username: Option<String>,
    pub smtp_password_masked: Option<String>,
    pub smtp_from_email: Option<String>,
    pub smtp_to_emails: Vec<String>,
    pub pagerduty_routing_key_masked: Option<String>,
}

/// Incoming optional Slack/Discord/SMTP fields borrowed from `UpdateWorkspaceSettingsRequest`.
pub struct ExtendedChannelInputs<'a> {
    pub slack_webhook_url: Option<Option<&'a SecretString>>,
    pub discord_webhook_url: Option<Option<&'a SecretString>>,
    pub smtp_host: Option<Option<&'a str>>,
    pub smtp_port: Option<Option<u16>>,
    pub smtp_tls_mode: Option<Option<&'a str>>,
    pub smtp_username: Option<Option<&'a str>>,
    pub smtp_password: Option<Option<&'a SecretString>>,
    pub smtp_from_email: Option<Option<&'a str>>,
    pub smtp_to_emails: Option<Option<&'a [String]>>,
}

/// Projects `workspaces.settings.pagerduty_routing_key` into a masked placeholder without exposing raw secrets.
pub fn mask_pagerduty_routing_key(settings: &Value) -> Option<String> {
    non_empty_str(settings.get("pagerduty_routing_key")).map(|s| mask_channel_secret(&s))
}

/// Projects raw/decrypted `workspaces.settings` JSONB into masked extended channel fields.
pub fn mask_extended_channels(settings: &Value) -> MaskedExtendedChannels {
    let slack_webhook_url_masked =
        non_empty_str(settings.get("slack_webhook_url")).map(|s| mask_channel_secret(&s));
    let discord_webhook_url_masked =
        non_empty_str(settings.get("discord_webhook_url")).map(|s| mask_channel_secret(&s));
    let smtp_password_masked =
        non_empty_str(settings.get("smtp_password")).map(|s| mask_channel_secret(&s));
    let pagerduty_routing_key_masked = mask_pagerduty_routing_key(settings);
    let smtp_port = settings
        .get("smtp_port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok());
    let smtp_to_emails = settings
        .get("smtp_to_emails")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    MaskedExtendedChannels {
        slack_webhook_url_masked,
        discord_webhook_url_masked,
        smtp_host: non_empty_str(settings.get("smtp_host")),
        smtp_port,
        smtp_tls_mode: non_empty_str(settings.get("smtp_tls_mode")),
        smtp_username: non_empty_str(settings.get("smtp_username")),
        smtp_password_masked,
        smtp_from_email: non_empty_str(settings.get("smtp_from_email")),
        smtp_to_emails,
        pagerduty_routing_key_masked,
    }
}

/// Validates and merges `pagerduty_routing_key` into `workspaces.settings` with masked-secret preservation.
pub fn merge_pagerduty_channel(
    map: &mut Map<String, Value>,
    pagerduty_routing_key: Option<Option<&SecretString>>,
) -> Result<(), AppError> {
    let prev_pd = non_empty_str(map.get("pagerduty_routing_key"));
    let next_pd = resolve_masked_secret(
        prev_pd.as_deref(),
        pagerduty_routing_key,
        prev_pd.is_some(),
        false,
        "pagerduty_routing_key",
        validate_pagerduty_routing_key_str,
    )?;
    set_opt_str(map, "pagerduty_routing_key", next_pd);
    Ok(())
}

fn set_opt_str(map: &mut Map<String, Value>, key: &str, val: Option<String>) {
    match val {
        Some(v) => {
            map.insert(key.to_owned(), Value::String(v));
        }
        None => {
            map.remove(key);
        }
    }
}

/// Validates and merges Slack, Discord, and Email/SMTP channel fields into `workspaces.settings`.
pub fn merge_extended_channels(
    map: &mut Map<String, Value>,
    inputs: ExtendedChannelInputs<'_>,
) -> Result<(), AppError> {
    let prev_slack = non_empty_str(map.get("slack_webhook_url"));
    let next_slack = resolve_masked_secret(
        prev_slack.as_deref(),
        inputs.slack_webhook_url,
        prev_slack.is_some(),
        false,
        "slack_webhook_url",
        validate_slack_webhook_url_str,
    )?;
    set_opt_str(map, "slack_webhook_url", next_slack);

    let prev_discord = non_empty_str(map.get("discord_webhook_url"));
    let next_discord = resolve_masked_secret(
        prev_discord.as_deref(),
        inputs.discord_webhook_url,
        prev_discord.is_some(),
        false,
        "discord_webhook_url",
        validate_discord_webhook_url_str,
    )?;
    set_opt_str(map, "discord_webhook_url", next_discord);

    let prev_host = non_empty_str(map.get("smtp_host"));
    let next_host = match inputs.smtp_host {
        None => prev_host.clone(),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(validate_smtp_host(raw)?),
    };
    set_opt_str(map, "smtp_host", next_host.clone());

    match inputs.smtp_port {
        None => {}
        Some(None) => {
            map.remove("smtp_port");
        }
        Some(Some(p)) => {
            let valid = validate_smtp_port(p)?;
            map.insert("smtp_port".to_owned(), serde_json::json!(valid));
        }
    }

    match inputs.smtp_tls_mode {
        None => {}
        Some(None) => {
            map.remove("smtp_tls_mode");
        }
        Some(Some(raw)) if raw.trim().is_empty() => {
            map.remove("smtp_tls_mode");
        }
        Some(Some(raw)) => {
            let mode = SmtpTlsMode::parse(raw)?;
            map.insert(
                "smtp_tls_mode".to_owned(),
                Value::String(mode.as_str().to_owned()),
            );
        }
    }

    let next_user = match inputs.smtp_username {
        None => non_empty_str(map.get("smtp_username")),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(validate_smtp_username_str(raw)?),
    };
    set_opt_str(map, "smtp_username", next_user);

    let prev_pass = non_empty_str(map.get("smtp_password"));
    let next_pass = resolve_masked_secret(
        prev_pass.as_deref(),
        inputs.smtp_password,
        next_host.is_some(),
        next_host != prev_host,
        "smtp_password",
        validate_smtp_password_str,
    )?;
    set_opt_str(map, "smtp_password", next_pass);

    let next_from = match inputs.smtp_from_email {
        None => non_empty_str(map.get("smtp_from_email")),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(validate_email_addr(raw, "smtp_from_email")?),
    };
    set_opt_str(map, "smtp_from_email", next_from);

    match inputs.smtp_to_emails {
        None => {}
        Some(None) | Some(Some([])) => {
            map.remove("smtp_to_emails");
        }
        Some(Some(list)) => {
            let clean = validate_to_emails_list(list)?;
            map.insert("smtp_to_emails".to_owned(), serde_json::json!(clean));
        }
    }

    // If smtp_host was cleared explicitly, drop orphan smtp_port/tls_mode/from/to so config stays clean.
    if next_host.is_none() && inputs.smtp_host.is_some() {
        for key in [
            "smtp_port",
            "smtp_tls_mode",
            "smtp_username",
            "smtp_password",
            "smtp_from_email",
            "smtp_to_emails",
        ] {
            map.remove(key);
        }
    } else if next_host.is_some() && map.get("smtp_port").is_none() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_port (25, 465, 587, or 2525) is required when smtp_host is configured",
        ));
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pagerduty_settings_channel_masks_preserves_and_clears() {
        let synth_key = format!("{}{}", concat!("pd_ws_", "routing_"), "a1b2c3d4e5f60718");
        let mut map = Map::new();
        let secret = SecretString::from(synth_key.clone());

        merge_pagerduty_channel(&mut map, Some(Some(&secret))).unwrap();
        assert_eq!(
            map.get("pagerduty_routing_key").and_then(Value::as_str),
            Some(synth_key.as_str())
        );

        let masked = mask_extended_channels(&Value::Object(map.clone()));
        assert_eq!(
            masked.pagerduty_routing_key_masked.as_deref(),
            Some("[CONFIGURED]")
        );

        let placeholder = SecretString::from("[CONFIGURED]".to_owned());
        merge_pagerduty_channel(&mut map, Some(Some(&placeholder))).unwrap();
        assert_eq!(
            map.get("pagerduty_routing_key").and_then(Value::as_str),
            Some(synth_key.as_str())
        );

        merge_pagerduty_channel(&mut map, Some(None)).unwrap();
        assert!(map.get("pagerduty_routing_key").is_none());
    }
}
