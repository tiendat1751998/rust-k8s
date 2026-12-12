//! Workspace settings handlers (`GET/PUT /api/v1/settings`) with masked secret responses & `FOR UPDATE` preservation.

use core::fmt;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse;
use common::{Capability, ErrorCode, GovernanceMode, WorkspaceId};
use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{PgConnection, PgPool, Row};

use crate::alerts::channels::{
    mask_channel_secret, validate_telegram_bot_token_str, validate_telegram_chat_id_str,
    validate_webhook_secret_str, validate_webhook_url_str,
};
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_SETTINGS_SECURITY_DOWNGRADE, GovernanceApprovalAudit, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx, count_active_workspace_admins,
    count_active_workspace_admins_in_tx,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::automation::dispatch::{non_empty_str, resolve_masked_secret};
use crate::automation::settings_channels::{
    ExtendedChannelInputs, deserialize_double_option_u16, deserialize_double_option_vec_str,
    mask_extended_channels, merge_extended_channels,
};
use crate::backups::validate_x25519_public_key;
use crate::config::{AuthConfig, RetentionConfig, SloConfig, WorkspaceDefaultsConfig};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::{AppConfig, AppState};

const MAX_WORKSPACE_NAME_LEN: usize = 120;

pub const MIN_STEP_UP_TTL_SECS: u64 = 15;
pub const MAX_STEP_UP_TTL_SECS: u64 = 900;
pub const MIN_WS_TICKET_TTL_SECS: u64 = 10;
pub const MAX_WS_TICKET_TTL_SECS: u64 = 300;
pub const MIN_MFA_CHALLENGE_TTL_SECS: i64 = 60;
pub const MAX_MFA_CHALLENGE_TTL_SECS: i64 = 900;
pub const MIN_MFA_ENROLL_TTL_SECS: i64 = 60;
pub const MAX_MFA_ENROLL_TTL_SECS: i64 = 3_600;
pub const MIN_ENROLL_TOKEN_TTL_SECS: i64 = 60;
pub const MAX_ENROLL_TOKEN_TTL_SECS: i64 = 86_400;
pub const MIN_APPROVAL_TTL_SECS: i64 = 60;
pub const MAX_APPROVAL_TTL_SECS: i64 = 86_400;
pub const MIN_INVITE_TTL_SECS: i64 = 60;
pub const MAX_INVITE_TTL_SECS: i64 = 2_592_000;
pub const MIN_PLAYBOOK_COOLDOWN_SECS: i32 = 60;
pub const MAX_PLAYBOOK_COOLDOWN_SECS: i32 = 86_400;
pub const MIN_TERMINAL_IDLE_TIMEOUT_SECS: u64 = 30;
pub const MIN_TERMINAL_MAX_DURATION_SECS: u64 = 60;
pub const MAX_TERMINAL_SECS: u64 = 86_400;
pub const MIN_AUDIT_RETENTION_DAYS: i64 = 1;
pub const MAX_AUDIT_RETENTION_DAYS: i64 = 3_650;

/// Effective workspace security/operational policy resolved from Tier-3 `workspaces.settings` + Tier-2 `AppConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveWorkspacePolicy {
    pub require_mfa: bool,
    pub require_four_eyes: bool,
    pub step_up_ttl_secs: u64,
    pub ws_ticket_ttl_secs: u64,
    pub mfa_challenge_ttl_secs: i64,
    pub mfa_enroll_ttl_secs: i64,
    pub enroll_token_ttl_secs: i64,
    pub approval_ttl_secs: i64,
    pub invite_ttl_secs: i64,
    pub api_key_default_ttl_days: i64,
    pub playbook_default_cooldown_secs: i32,
    pub terminal_idle_timeout_secs: u64,
    pub terminal_max_duration_secs: u64,
    pub audit_retention_days: i64,
}

impl EffectiveWorkspacePolicy {
    /// Resolves effective policy by layering Tier-3 `workspaces.settings` overrides onto Tier-2 [`AppConfig`].
    pub fn resolve(settings: &serde_json::Value, config: &AppConfig) -> Self {
        Self::resolve_parts(
            settings,
            &config.auth,
            &config.workspace_defaults,
            &config.retention,
            config.terminal.idle_timeout.as_secs(),
            config.terminal.max_duration.as_secs(),
            config.require_four_eyes_default,
        )
    }

    fn resolve_parts(
        settings: &serde_json::Value,
        auth: &AuthConfig,
        defaults: &WorkspaceDefaultsConfig,
        retention: &RetentionConfig,
        default_terminal_idle_secs: u64,
        default_terminal_max_secs: u64,
        require_four_eyes_default: bool,
    ) -> Self {
        let (require_mfa, require_four_eyes) = security_flags(settings, require_four_eyes_default);
        let step_up_ttl_secs = json_u64_in_range(
            settings,
            "step_up_ttl_secs",
            MIN_STEP_UP_TTL_SECS,
            MAX_STEP_UP_TTL_SECS,
        )
        .unwrap_or(auth.step_up_ttl_secs);
        let ws_ticket_ttl_secs = json_u64_in_range(
            settings,
            "ws_ticket_ttl_secs",
            MIN_WS_TICKET_TTL_SECS,
            MAX_WS_TICKET_TTL_SECS,
        )
        .unwrap_or(auth.ws_ticket_ttl_secs);
        let mfa_challenge_ttl_secs = json_i64_in_range(
            settings,
            "mfa_challenge_ttl_secs",
            MIN_MFA_CHALLENGE_TTL_SECS,
            MAX_MFA_CHALLENGE_TTL_SECS,
        )
        .unwrap_or(auth.mfa_challenge_ttl_secs);
        let mfa_enroll_ttl_secs = json_i64_in_range(
            settings,
            "mfa_enroll_ttl_secs",
            MIN_MFA_ENROLL_TTL_SECS,
            MAX_MFA_ENROLL_TTL_SECS,
        )
        .unwrap_or(auth.mfa_enroll_ttl_secs);
        let enroll_token_ttl_secs = json_i64_in_range(
            settings,
            "enroll_token_ttl_secs",
            MIN_ENROLL_TOKEN_TTL_SECS,
            MAX_ENROLL_TOKEN_TTL_SECS,
        )
        .unwrap_or(defaults.enroll_token_ttl_secs);
        let approval_ttl_secs = json_i64_in_range(
            settings,
            "approval_ttl_secs",
            MIN_APPROVAL_TTL_SECS,
            MAX_APPROVAL_TTL_SECS,
        )
        .unwrap_or(defaults.approval_default_ttl_secs);
        let invite_ttl_secs = json_i64_in_range(
            settings,
            "invite_ttl_secs",
            MIN_INVITE_TTL_SECS,
            MAX_INVITE_TTL_SECS,
        )
        .unwrap_or(defaults.invite_default_ttl_secs);
        let api_key_max = auth.api_key_max_ttl_days.max(1);
        let api_key_default_ttl_days =
            json_i64_in_range(settings, "api_key_default_ttl_days", 1, api_key_max)
                .unwrap_or_else(|| auth.api_key_default_ttl_days.clamp(1, api_key_max));
        let playbook_default_cooldown_secs = json_i64_in_range(
            settings,
            "playbook_default_cooldown_secs",
            i64::from(MIN_PLAYBOOK_COOLDOWN_SECS),
            i64::from(MAX_PLAYBOOK_COOLDOWN_SECS),
        )
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(defaults.playbook_default_cooldown_secs);
        let terminal_idle_timeout_secs = json_u64_in_range(
            settings,
            "terminal_idle_timeout_secs",
            MIN_TERMINAL_IDLE_TIMEOUT_SECS,
            MAX_TERMINAL_SECS,
        )
        .unwrap_or_else(|| {
            default_terminal_idle_secs.clamp(MIN_TERMINAL_IDLE_TIMEOUT_SECS, MAX_TERMINAL_SECS)
        });
        let raw_max_duration = json_u64_in_range(
            settings,
            "terminal_max_duration_secs",
            MIN_TERMINAL_MAX_DURATION_SECS,
            MAX_TERMINAL_SECS,
        )
        .unwrap_or_else(|| {
            default_terminal_max_secs.clamp(MIN_TERMINAL_MAX_DURATION_SECS, MAX_TERMINAL_SECS)
        });
        let terminal_max_duration_secs = raw_max_duration.max(terminal_idle_timeout_secs);
        let audit_retention_days = json_i64_in_range(
            settings,
            "audit_retention_days",
            MIN_AUDIT_RETENTION_DAYS,
            MAX_AUDIT_RETENTION_DAYS,
        )
        .unwrap_or_else(|| {
            retention
                .audit_events_days
                .clamp(MIN_AUDIT_RETENTION_DAYS, MAX_AUDIT_RETENTION_DAYS)
        });

        Self {
            require_mfa,
            require_four_eyes,
            step_up_ttl_secs,
            ws_ticket_ttl_secs,
            mfa_challenge_ttl_secs,
            mfa_enroll_ttl_secs,
            enroll_token_ttl_secs,
            approval_ttl_secs,
            invite_ttl_secs,
            api_key_default_ttl_days,
            playbook_default_cooldown_secs,
            terminal_idle_timeout_secs,
            terminal_max_duration_secs,
            audit_retention_days,
        }
    }
}

/// Loads effective workspace policy from `workspaces.settings` inside an RLS-scoped transaction.
pub async fn load_effective_workspace_policy_for_state(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<EffectiveWorkspacePolicy, AppError> {
    load_effective_workspace_policy(&state.pool, &state.config, workspace_id).await
}

/// Loads effective workspace policy from `workspaces.settings` inside an RLS-scoped transaction.
pub async fn load_effective_workspace_policy(
    pool: &PgPool,
    config: &AppConfig,
    workspace_id: WorkspaceId,
) -> Result<EffectiveWorkspacePolicy, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let policy = load_effective_workspace_policy_in_tx(&mut tx, config, workspace_id).await?;
    tx.commit().await?;
    Ok(policy)
}

/// Loads effective workspace policy inside an active PostgreSQL transaction.
pub async fn load_effective_workspace_policy_in_tx(
    tx: &mut PgConnection,
    config: &AppConfig,
    workspace_id: WorkspaceId,
) -> Result<EffectiveWorkspacePolicy, AppError> {
    let settings: sqlx::types::Json<serde_json::Value> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace not found"))?;
    Ok(EffectiveWorkspacePolicy::resolve(&settings.0, config))
}

fn json_u64_in_range(settings: &serde_json::Value, key: &str, min: u64, max: u64) -> Option<u64> {
    settings
        .get(key)
        .and_then(|v| v.as_u64())
        .filter(|v| (min..=max).contains(v))
}

fn json_i64_in_range(settings: &serde_json::Value, key: &str, min: i64, max: i64) -> Option<i64> {
    settings
        .get(key)
        .and_then(|v| v.as_i64())
        .filter(|v| (min..=max).contains(v))
}

/// Resolves effective `(slo_target_pct, slo_window_days)` from `workspaces.settings` JSONB with [`SloConfig`] defaults.
pub(crate) fn extract_effective_slo(
    settings: &serde_json::Value,
    defaults: &SloConfig,
) -> (f64, i64) {
    let target = settings
        .get("slo_target_pct")
        .and_then(|v| v.as_f64())
        .filter(|&v| v.is_finite() && v > 0.0 && v <= 100.0)
        .unwrap_or(defaults.default_target_pct);
    let window = settings
        .get("slo_window_days")
        .and_then(|v| v.as_i64())
        .filter(|&d| (1..=365).contains(&d))
        .unwrap_or(defaults.window_days);
    (target, window)
}

/// Converts raw `workspaces.settings` JSONB into [`WorkspaceSettingsDto`], masking all secrets.
#[cfg(any(test, feature = "test-support"))]
pub fn mask_workspace_settings(
    workspace_id: WorkspaceId,
    name: &str,
    settings: &serde_json::Value,
    retention: &RetentionConfig,
    slo: &SloConfig,
) -> WorkspaceSettingsDto {
    mask_workspace_settings_with_defaults(workspace_id, name, settings, retention, slo, false)
}

/// Converts raw `workspaces.settings` JSONB into [`WorkspaceSettingsDto`] with workspace-default flags.
#[cfg(any(test, feature = "test-support"))]
pub fn mask_workspace_settings_with_defaults(
    workspace_id: WorkspaceId,
    name: &str,
    settings: &serde_json::Value,
    retention: &RetentionConfig,
    slo: &SloConfig,
    require_four_eyes_default: bool,
) -> WorkspaceSettingsDto {
    let policy = EffectiveWorkspacePolicy::resolve_parts(
        settings,
        &AuthConfig::for_test(),
        &WorkspaceDefaultsConfig::for_test(),
        retention,
        600,
        1_800,
        require_four_eyes_default,
    );
    mask_workspace_settings_with_policy(workspace_id, name, settings, retention, slo, &policy)
}

/// Converts raw `workspaces.settings` JSONB into [`WorkspaceSettingsDto`] using an effective [`EffectiveWorkspacePolicy`].
pub fn mask_workspace_settings_with_policy(
    workspace_id: WorkspaceId,
    name: &str,
    settings: &serde_json::Value,
    retention: &RetentionConfig,
    slo: &SloConfig,
    policy: &EffectiveWorkspacePolicy,
) -> WorkspaceSettingsDto {
    let webhook_secret_masked =
        non_empty_str(settings.get("webhook_secret")).map(|s| mask_channel_secret(&s));
    let telegram_bot_token_masked =
        non_empty_str(settings.get("telegram_bot_token")).map(|s| mask_channel_secret(&s));
    let ext = mask_extended_channels(settings);
    let (slo_target_pct, slo_window_days) = extract_effective_slo(settings, slo);
    WorkspaceSettingsDto {
        workspace_id,
        name: name.to_owned(),
        x25519_public_key: non_empty_str(settings.get("x25519_public_key")),
        webhook_url: non_empty_str(settings.get("webhook_url")),
        webhook_secret_masked,
        telegram_bot_token_masked,
        telegram_chat_id: non_empty_str(settings.get("telegram_chat_id")),
        slack_webhook_url_masked: ext.slack_webhook_url_masked,
        discord_webhook_url_masked: ext.discord_webhook_url_masked,
        smtp_host: ext.smtp_host,
        smtp_port: ext.smtp_port,
        smtp_tls_mode: ext.smtp_tls_mode,
        smtp_username: ext.smtp_username,
        smtp_password_masked: ext.smtp_password_masked,
        smtp_from_email: ext.smtp_from_email,
        smtp_to_emails: ext.smtp_to_emails,
        require_mfa: policy.require_mfa,
        require_four_eyes: policy.require_four_eyes,
        governance_mode: GovernanceMode::TeamFourEyes,
        active_admin_count: 0,
        retention: RetentionPolicySummary::from_config(retention),
        slo_target_pct,
        slo_window_days,
        step_up_ttl_secs: policy.step_up_ttl_secs,
        ws_ticket_ttl_secs: policy.ws_ticket_ttl_secs,
        mfa_challenge_ttl_secs: policy.mfa_challenge_ttl_secs,
        mfa_enroll_ttl_secs: policy.mfa_enroll_ttl_secs,
        enroll_token_ttl_secs: policy.enroll_token_ttl_secs,
        approval_ttl_secs: policy.approval_ttl_secs,
        invite_ttl_secs: policy.invite_ttl_secs,
        api_key_default_ttl_days: policy.api_key_default_ttl_days,
        playbook_default_cooldown_secs: policy.playbook_default_cooldown_secs,
        terminal_idle_timeout_secs: policy.terminal_idle_timeout_secs,
        terminal_max_duration_secs: policy.terminal_max_duration_secs,
        audit_retention_days: policy.audit_retention_days,
    }
}

/// Validates and merges incoming settings updates with default Tier-2 limits.
#[cfg(any(test, feature = "test-support"))]
pub fn merge_settings_json(
    existing: &serde_json::Value,
    req: &UpdateWorkspaceSettingsRequest,
) -> Result<serde_json::Value, AppError> {
    let auth = AuthConfig::for_test();
    merge_settings_json_with_bounds(existing, req, auth.api_key_max_ttl_days, 600, 1_800)
}

/// Validates and merges incoming settings updates with Tier-2 bounds from [`AppConfig`].
pub fn merge_settings_json_with_config(
    existing: &serde_json::Value,
    req: &UpdateWorkspaceSettingsRequest,
    config: &AppConfig,
) -> Result<serde_json::Value, AppError> {
    merge_settings_json_with_bounds(
        existing,
        req,
        config.auth.api_key_max_ttl_days,
        config.terminal.idle_timeout.as_secs(),
        config.terminal.max_duration.as_secs(),
    )
}

fn merge_settings_json_with_bounds(
    existing: &serde_json::Value,
    req: &UpdateWorkspaceSettingsRequest,
    api_key_max_ttl_days: i64,
    default_terminal_idle_secs: u64,
    default_terminal_max_secs: u64,
) -> Result<serde_json::Value, AppError> {
    let mut map = existing.as_object().cloned().unwrap_or_default();
    let prev_url = non_empty_str(map.get("webhook_url"));
    let prev_secret = non_empty_str(map.get("webhook_secret"));
    let prev_chat = non_empty_str(map.get("telegram_chat_id"));
    let prev_tok = non_empty_str(map.get("telegram_bot_token"));

    match &req.x25519_public_key {
        None => {}
        Some(None) => {
            map.remove("x25519_public_key");
        }
        Some(Some(raw)) if raw.trim().is_empty() => {
            map.remove("x25519_public_key");
        }
        Some(Some(raw)) => {
            let valid_hex = validate_x25519_public_key(raw)?;
            map.insert(
                "x25519_public_key".to_owned(),
                serde_json::Value::String(valid_hex),
            );
        }
    }

    let next_url = match &req.webhook_url {
        None => prev_url.clone(),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(validate_webhook_url_str(raw)?),
    };
    let next_secret = resolve_masked_secret(
        prev_secret.as_deref(),
        req.webhook_secret.as_ref().map(|o| o.as_ref()),
        next_url.is_some(),
        next_url != prev_url,
        "webhook_secret",
        validate_webhook_secret_str,
    )?;

    let next_chat = match &req.telegram_chat_id {
        None => prev_chat.clone(),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(validate_telegram_chat_id_str(raw)?),
    };
    let next_tok = resolve_masked_secret(
        prev_tok.as_deref(),
        req.telegram_bot_token.as_ref().map(|o| o.as_ref()),
        next_chat.is_some(),
        next_chat != prev_chat,
        "telegram_bot_token",
        validate_telegram_bot_token_str,
    )?;

    set_opt_json(&mut map, "webhook_url", next_url);
    set_opt_json(&mut map, "webhook_secret", next_secret);
    set_opt_json(&mut map, "telegram_chat_id", next_chat);
    set_opt_json(&mut map, "telegram_bot_token", next_tok);
    merge_extended_channels(
        &mut map,
        ExtendedChannelInputs {
            slack_webhook_url: req.slack_webhook_url.as_ref().map(|o| o.as_ref()),
            discord_webhook_url: req.discord_webhook_url.as_ref().map(|o| o.as_ref()),
            smtp_host: req.smtp_host.as_ref().map(|o| o.as_deref()),
            smtp_port: req.smtp_port,
            smtp_tls_mode: req.smtp_tls_mode.as_ref().map(|o| o.as_deref()),
            smtp_username: req.smtp_username.as_ref().map(|o| o.as_deref()),
            smtp_password: req.smtp_password.as_ref().map(|o| o.as_ref()),
            smtp_from_email: req.smtp_from_email.as_ref().map(|o| o.as_deref()),
            smtp_to_emails: req.smtp_to_emails.as_ref().map(|o| o.as_deref()),
        },
    )?;

    if let Some(require_mfa) = req.require_mfa {
        map.insert("require_mfa".to_owned(), serde_json::json!(require_mfa));
    }
    if let Some(require_four_eyes) = req.require_four_eyes {
        map.insert(
            "require_four_eyes".to_owned(),
            serde_json::json!(require_four_eyes),
        );
    }

    if let Some(target_pct) = req.slo_target_pct {
        if !target_pct.is_finite() || target_pct <= 0.0 || target_pct > 100.0 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "slo_target_pct must be finite in (0.0, 100.0]",
            ));
        }
        map.insert("slo_target_pct".to_owned(), serde_json::json!(target_pct));
    }
    if let Some(window_days) = req.slo_window_days {
        if !(1..=365).contains(&window_days) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "slo_window_days must be between 1 and 365",
            ));
        }
        map.insert("slo_window_days".to_owned(), serde_json::json!(window_days));
    }

    validate_insert_u64(
        &mut map,
        "step_up_ttl_secs",
        req.step_up_ttl_secs,
        MIN_STEP_UP_TTL_SECS,
        MAX_STEP_UP_TTL_SECS,
    )?;
    validate_insert_u64(
        &mut map,
        "ws_ticket_ttl_secs",
        req.ws_ticket_ttl_secs,
        MIN_WS_TICKET_TTL_SECS,
        MAX_WS_TICKET_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "mfa_challenge_ttl_secs",
        req.mfa_challenge_ttl_secs,
        MIN_MFA_CHALLENGE_TTL_SECS,
        MAX_MFA_CHALLENGE_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "mfa_enroll_ttl_secs",
        req.mfa_enroll_ttl_secs,
        MIN_MFA_ENROLL_TTL_SECS,
        MAX_MFA_ENROLL_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "enroll_token_ttl_secs",
        req.enroll_token_ttl_secs,
        MIN_ENROLL_TOKEN_TTL_SECS,
        MAX_ENROLL_TOKEN_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "approval_ttl_secs",
        req.approval_ttl_secs,
        MIN_APPROVAL_TTL_SECS,
        MAX_APPROVAL_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "invite_ttl_secs",
        req.invite_ttl_secs,
        MIN_INVITE_TTL_SECS,
        MAX_INVITE_TTL_SECS,
    )?;
    validate_insert_i64(
        &mut map,
        "api_key_default_ttl_days",
        req.api_key_default_ttl_days,
        1,
        api_key_max_ttl_days.max(1),
    )?;
    validate_insert_i32(
        &mut map,
        "playbook_default_cooldown_secs",
        req.playbook_default_cooldown_secs,
        MIN_PLAYBOOK_COOLDOWN_SECS,
        MAX_PLAYBOOK_COOLDOWN_SECS,
    )?;
    validate_insert_u64(
        &mut map,
        "terminal_idle_timeout_secs",
        req.terminal_idle_timeout_secs,
        MIN_TERMINAL_IDLE_TIMEOUT_SECS,
        MAX_TERMINAL_SECS,
    )?;
    validate_insert_u64(
        &mut map,
        "terminal_max_duration_secs",
        req.terminal_max_duration_secs,
        MIN_TERMINAL_MAX_DURATION_SECS,
        MAX_TERMINAL_SECS,
    )?;
    if req.terminal_idle_timeout_secs.is_some() || req.terminal_max_duration_secs.is_some() {
        let preview = serde_json::Value::Object(map.clone());
        let next_idle = json_u64_in_range(
            &preview,
            "terminal_idle_timeout_secs",
            MIN_TERMINAL_IDLE_TIMEOUT_SECS,
            MAX_TERMINAL_SECS,
        )
        .unwrap_or_else(|| {
            default_terminal_idle_secs.clamp(MIN_TERMINAL_IDLE_TIMEOUT_SECS, MAX_TERMINAL_SECS)
        });
        let next_max = json_u64_in_range(
            &preview,
            "terminal_max_duration_secs",
            MIN_TERMINAL_MAX_DURATION_SECS,
            MAX_TERMINAL_SECS,
        )
        .unwrap_or_else(|| {
            default_terminal_max_secs.clamp(MIN_TERMINAL_MAX_DURATION_SECS, MAX_TERMINAL_SECS)
        });
        if next_max < next_idle {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "terminal_max_duration_secs must be >= terminal_idle_timeout_secs",
            ));
        }
    }
    validate_insert_i64(
        &mut map,
        "audit_retention_days",
        req.audit_retention_days,
        MIN_AUDIT_RETENTION_DAYS,
        MAX_AUDIT_RETENTION_DAYS,
    )?;

    Ok(serde_json::Value::Object(map))
}

fn validate_insert_u64(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    val: Option<u64>,
    min: u64,
    max: u64,
) -> Result<(), AppError> {
    if let Some(v) = val {
        if !(min..=max).contains(&v) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("{key} must be between {min} and {max}"),
            ));
        }
        map.insert(key.to_owned(), serde_json::json!(v));
    }
    Ok(())
}

fn validate_insert_i64(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    val: Option<i64>,
    min: i64,
    max: i64,
) -> Result<(), AppError> {
    if let Some(v) = val {
        if !(min..=max).contains(&v) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("{key} must be between {min} and {max}"),
            ));
        }
        map.insert(key.to_owned(), serde_json::json!(v));
    }
    Ok(())
}

fn validate_insert_i32(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    val: Option<i32>,
    min: i32,
    max: i32,
) -> Result<(), AppError> {
    if let Some(v) = val {
        if !(min..=max).contains(&v) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("{key} must be between {min} and {max}"),
            ));
        }
        map.insert(key.to_owned(), serde_json::json!(v));
    }
    Ok(())
}

fn set_opt_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    val: Option<String>,
) {
    match val {
        Some(v) => {
            map.insert(key.to_owned(), serde_json::Value::String(v));
        }
        None => {
            map.remove(key);
        }
    }
}

/// `GET /api/v1/settings` (`admin`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_settings(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    let row = sqlx::query("SELECT name, settings, governance_mode FROM workspaces WHERE id = $1")
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace not found"))?;
    let name: String = row.try_get("name")?;
    let settings: sqlx::types::Json<serde_json::Value> = row.try_get("settings")?;
    let governance_mode: GovernanceMode = row.try_get::<String, _>("governance_mode")?.parse()?;
    let active_admin_count = count_active_workspace_admins(&state.pool, ws.workspace_id).await?;
    let policy = EffectiveWorkspacePolicy::resolve(&settings.0, &state.config);
    let mut dto = mask_workspace_settings_with_policy(
        ws.workspace_id,
        &name,
        &settings.0,
        &state.config.retention,
        &state.config.slo,
        &policy,
    );
    dto.governance_mode = governance_mode;
    dto.active_admin_count = active_admin_count;
    Ok(ok_json(&req_id, dto))
}

/// `PUT /api/v1/settings` (`settings:manage` / `admin`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn update_settings(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<UpdateWorkspaceSettingsRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(row) = sqlx::query(
        "SELECT name, settings, governance_mode, updated_at FROM workspaces WHERE id = $1",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    };
    let init_admin_count = count_active_workspace_admins_in_tx(&mut tx, ws.workspace_id).await?;
    tx.commit().await?;

    let cur_name: String = row.try_get("name")?;
    let cur_settings: sqlx::types::Json<serde_json::Value> = row.try_get("settings")?;
    let init_mode: GovernanceMode = row.try_get::<String, _>("governance_mode")?.parse()?;
    let prev_updated_at: chrono::DateTime<chrono::Utc> = row.try_get("updated_at")?;

    let init_policy = EffectiveWorkspacePolicy::resolve(&cur_settings.0, &state.config);
    let init_gov_downgrade = init_mode == GovernanceMode::TeamFourEyes
        && req.governance_mode == Some(GovernanceMode::SoloDevops);
    let init_four_eyes_downgrade =
        init_policy.require_four_eyes && req.require_four_eyes == Some(false);
    let init_other_downgrade = (init_policy.require_mfa && req.require_mfa == Some(false))
        || request_has_ttl_or_retention_downgrade(&init_policy, &req);
    let init_downgrade = init_gov_downgrade || init_four_eyes_downgrade || init_other_downgrade;
    let init_single_admin_unblock = init_admin_count <= 1
        && (init_gov_downgrade || init_four_eyes_downgrade)
        && !init_other_downgrade;
    let ws_target = ws.workspace_id.to_string();
    let peeked_step_up = if init_downgrade {
        Some(
            StepUpVerified::peek_for_governance_transition(
                &state,
                &headers,
                &auth,
                ws,
                Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_target)),
                init_single_admin_unblock,
            )
            .await?,
        )
    } else {
        None
    };

    let next_name = match req.name.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > MAX_WORKSPACE_NAME_LEN
                || trimmed.chars().any(char::is_control)
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "workspace name must be 1..=120 non-control characters",
                ));
            }
            trimmed.to_owned()
        }
        None => cur_name,
    };
    let plain_settings =
        crate::crypto::decrypt_settings_secrets(&state.crypto, ws.workspace_id, &cur_settings.0)
            .await?;
    let mut next_settings = merge_settings_json_with_config(&plain_settings, &req, &state.config)?;
    crate::crypto::encrypt_settings_secrets(&state.crypto, ws.workspace_id, &mut next_settings)
        .await?;

    // Strict total lock order: (1) workspaces FOR UPDATE -> (2) change_requests -> (3) audit_chain_state.
    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(locked_row) = sqlx::query(
        "SELECT settings, governance_mode, updated_at FROM workspaces WHERE id = $1 FOR UPDATE",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx2)
    .await?
    else {
        tx2.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    };
    let locked_updated_at: chrono::DateTime<chrono::Utc> = locked_row.try_get("updated_at")?;
    if locked_updated_at != prev_updated_at {
        tx2.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "workspace settings were concurrently modified; reload and retry",
        ));
    }
    let locked_settings: sqlx::types::Json<serde_json::Value> = locked_row.try_get("settings")?;
    let cur_mode: GovernanceMode = locked_row
        .try_get::<String, _>("governance_mode")?
        .parse()?;
    let next_mode = req.governance_mode.unwrap_or(cur_mode);
    let active_admin_count = count_active_workspace_admins_in_tx(&mut tx2, ws.workspace_id).await?;
    let cur_policy = EffectiveWorkspacePolicy::resolve(&locked_settings.0, &state.config);
    let next_policy = EffectiveWorkspacePolicy::resolve(&next_settings, &state.config);
    let is_gov_downgrade =
        cur_mode == GovernanceMode::TeamFourEyes && next_mode == GovernanceMode::SoloDevops;
    let is_four_eyes_downgrade = cur_policy.require_four_eyes && !next_policy.require_four_eyes;
    let is_other_downgrade = (cur_policy.require_mfa && !next_policy.require_mfa)
        || has_ttl_or_retention_downgrade(&cur_policy, &next_policy);
    let is_downgrade = is_gov_downgrade || is_four_eyes_downgrade || is_other_downgrade;
    let single_admin_unblock = active_admin_count <= 1
        && (is_gov_downgrade || is_four_eyes_downgrade)
        && !is_other_downgrade;
    let peeked_totp = peeked_step_up.is_some_and(|s| s.used_totp);

    let four_eyes_audit: Option<GovernanceApprovalAudit> = if !is_downgrade || single_admin_unblock
    {
        None
    } else {
        let payload_sha256 = canonical_payload_sha256(&build_security_downgrade_payload_with_mode(
            &cur_policy,
            &next_policy,
            cur_mode,
            next_mode,
        ));
        if is_gov_downgrade {
            Some(GovernanceApprovalAudit::Consumed(
                consume_mandatory_four_eyes_defer_audit_in_tx(
                    &mut tx2,
                    ws.workspace_id,
                    auth.user_id,
                    req_id.as_uuid(),
                    ip_addr,
                    &headers,
                    ACTION_SETTINGS_SECURITY_DOWNGRADE,
                    &ws_target,
                    &payload_sha256,
                    peeked_totp,
                )
                .await?,
            ))
        } else if cur_policy.require_four_eyes {
            consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx2,
                &state,
                ws.workspace_id,
                auth.user_id,
                ws.role,
                auth.session_id.is_some(),
                req_id.as_uuid(),
                ip_addr,
                &headers,
                ACTION_SETTINGS_SECURITY_DOWNGRADE,
                &ws_target,
                &payload_sha256,
                peeked_totp,
            )
            .await?
        } else {
            None
        }
    };

    let step_up_used = if is_downgrade {
        StepUpVerified::consume_for_governance_transition(
            &state,
            &headers,
            &auth,
            ws,
            Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_target)),
            single_admin_unblock,
        )
        .await?
        .used_totp
    } else {
        false
    };

    sqlx::query(
        "UPDATE workspaces SET name = $2, settings = $3, governance_mode = $4, updated_at = now() \
         WHERE id = $1 AND updated_at = $5",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&next_name)
    .bind(sqlx::types::Json(&next_settings))
    .bind(next_mode.as_str())
    .bind(prev_updated_at)
    .execute(&mut *tx2)
    .await?;

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx2, state.audit_chain_key.as_bytes())
            .await?;
    }
    if next_mode != cur_mode {
        record_audit_event(
            &mut tx2,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ws.workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: step_up_used,
                action: "settings.governance_mode_changed",
                target_type: "workspace",
                target_id: &ws_target,
                metadata: serde_json::json!({
                    "previous_mode": cur_mode.as_str(),
                    "governance_mode": next_mode.as_str(),
                    "active_admin_count": active_admin_count,
                }),
                ip_addr,
            },
        )
        .await?;
    }
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up_used,
            action: "settings.updated",
            target_type: "workspace",
            target_id: &ws_target,
            metadata: serde_json::json!({
                "name_updated": req.name.is_some(),
                "security_downgrade": is_downgrade,
                "governance_mode": next_mode.as_str(),
                "has_x25519_public_key": next_settings.get("x25519_public_key").is_some(),
                "has_webhook_url": next_settings.get("webhook_url").is_some(),
                "has_webhook_secret": next_settings.get("webhook_secret").is_some(),
                "has_telegram": next_settings.get("telegram_bot_token").is_some()
                    && next_settings.get("telegram_chat_id").is_some(),
            }),
            ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    let mut dto = mask_workspace_settings_with_policy(
        ws.workspace_id,
        &next_name,
        &next_settings,
        &state.config.retention,
        &state.config.slo,
        &next_policy,
    );
    dto.governance_mode = next_mode;
    dto.active_admin_count = active_admin_count;
    Ok(ok_json(&req_id, dto))
}

fn request_has_ttl_or_retention_downgrade(
    cur: &EffectiveWorkspacePolicy,
    req: &UpdateWorkspaceSettingsRequest,
) -> bool {
    req.step_up_ttl_secs
        .is_some_and(|v| v > cur.step_up_ttl_secs)
        || req
            .ws_ticket_ttl_secs
            .is_some_and(|v| v > cur.ws_ticket_ttl_secs)
        || req
            .mfa_challenge_ttl_secs
            .is_some_and(|v| v > cur.mfa_challenge_ttl_secs)
        || req
            .mfa_enroll_ttl_secs
            .is_some_and(|v| v > cur.mfa_enroll_ttl_secs)
        || req
            .enroll_token_ttl_secs
            .is_some_and(|v| v > cur.enroll_token_ttl_secs)
        || req.invite_ttl_secs.is_some_and(|v| v > cur.invite_ttl_secs)
        || req
            .api_key_default_ttl_days
            .is_some_and(|v| v > cur.api_key_default_ttl_days)
        || req
            .terminal_idle_timeout_secs
            .is_some_and(|v| v > cur.terminal_idle_timeout_secs)
        || req
            .terminal_max_duration_secs
            .is_some_and(|v| v > cur.terminal_max_duration_secs)
        || req
            .audit_retention_days
            .is_some_and(|v| v < cur.audit_retention_days)
}

#[cfg(test)]
fn request_looks_like_downgrade(
    cur: &EffectiveWorkspacePolicy,
    req: &UpdateWorkspaceSettingsRequest,
) -> bool {
    (cur.require_four_eyes && req.require_four_eyes == Some(false))
        || (cur.require_mfa && req.require_mfa == Some(false))
        || request_has_ttl_or_retention_downgrade(cur, req)
}

fn has_ttl_or_retention_downgrade(
    cur: &EffectiveWorkspacePolicy,
    next: &EffectiveWorkspacePolicy,
) -> bool {
    next.step_up_ttl_secs > cur.step_up_ttl_secs
        || next.ws_ticket_ttl_secs > cur.ws_ticket_ttl_secs
        || next.mfa_challenge_ttl_secs > cur.mfa_challenge_ttl_secs
        || next.mfa_enroll_ttl_secs > cur.mfa_enroll_ttl_secs
        || next.enroll_token_ttl_secs > cur.enroll_token_ttl_secs
        || next.invite_ttl_secs > cur.invite_ttl_secs
        || next.api_key_default_ttl_days > cur.api_key_default_ttl_days
        || next.terminal_idle_timeout_secs > cur.terminal_idle_timeout_secs
        || next.terminal_max_duration_secs > cur.terminal_max_duration_secs
        || next.audit_retention_days < cur.audit_retention_days
}

#[cfg(test)]
fn policy_is_security_downgrade(
    cur: &EffectiveWorkspacePolicy,
    next: &EffectiveWorkspacePolicy,
) -> bool {
    (cur.require_four_eyes && !next.require_four_eyes)
        || (cur.require_mfa && !next.require_mfa)
        || has_ttl_or_retention_downgrade(cur, next)
}

#[cfg(test)]
fn build_security_downgrade_payload(
    cur: &EffectiveWorkspacePolicy,
    next: &EffectiveWorkspacePolicy,
) -> serde_json::Value {
    build_security_downgrade_payload_with_mode(
        cur,
        next,
        GovernanceMode::TeamFourEyes,
        GovernanceMode::TeamFourEyes,
    )
}

fn build_security_downgrade_payload_with_mode(
    cur: &EffectiveWorkspacePolicy,
    next: &EffectiveWorkspacePolicy,
    cur_mode: GovernanceMode,
    next_mode: GovernanceMode,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let gov_downgrade =
        cur_mode == GovernanceMode::TeamFourEyes && next_mode == GovernanceMode::SoloDevops;
    let ttl_or_ret = has_ttl_or_retention_downgrade(cur, next) || gov_downgrade;
    if gov_downgrade {
        map.insert(
            "governance_mode".to_owned(),
            serde_json::json!(next_mode.as_str()),
        );
    }
    if next.require_four_eyes != cur.require_four_eyes || !ttl_or_ret {
        map.insert(
            "require_four_eyes".to_owned(),
            serde_json::json!(next.require_four_eyes),
        );
    }
    if next.require_mfa != cur.require_mfa || !ttl_or_ret {
        map.insert(
            "require_mfa".to_owned(),
            serde_json::json!(next.require_mfa),
        );
    }
    for (key, relaxed, val) in [
        (
            "step_up_ttl_secs",
            next.step_up_ttl_secs > cur.step_up_ttl_secs,
            serde_json::json!(next.step_up_ttl_secs),
        ),
        (
            "ws_ticket_ttl_secs",
            next.ws_ticket_ttl_secs > cur.ws_ticket_ttl_secs,
            serde_json::json!(next.ws_ticket_ttl_secs),
        ),
        (
            "mfa_challenge_ttl_secs",
            next.mfa_challenge_ttl_secs > cur.mfa_challenge_ttl_secs,
            serde_json::json!(next.mfa_challenge_ttl_secs),
        ),
        (
            "mfa_enroll_ttl_secs",
            next.mfa_enroll_ttl_secs > cur.mfa_enroll_ttl_secs,
            serde_json::json!(next.mfa_enroll_ttl_secs),
        ),
        (
            "enroll_token_ttl_secs",
            next.enroll_token_ttl_secs > cur.enroll_token_ttl_secs,
            serde_json::json!(next.enroll_token_ttl_secs),
        ),
        (
            "invite_ttl_secs",
            next.invite_ttl_secs > cur.invite_ttl_secs,
            serde_json::json!(next.invite_ttl_secs),
        ),
        (
            "api_key_default_ttl_days",
            next.api_key_default_ttl_days > cur.api_key_default_ttl_days,
            serde_json::json!(next.api_key_default_ttl_days),
        ),
        (
            "terminal_idle_timeout_secs",
            next.terminal_idle_timeout_secs > cur.terminal_idle_timeout_secs,
            serde_json::json!(next.terminal_idle_timeout_secs),
        ),
        (
            "terminal_max_duration_secs",
            next.terminal_max_duration_secs > cur.terminal_max_duration_secs,
            serde_json::json!(next.terminal_max_duration_secs),
        ),
        (
            "audit_retention_days",
            next.audit_retention_days < cur.audit_retention_days,
            serde_json::json!(next.audit_retention_days),
        ),
    ] {
        if relaxed {
            map.insert(key.to_owned(), val);
        }
    }
    serde_json::Value::Object(map)
}

fn security_flags(settings: &serde_json::Value, four_eyes_default: bool) -> (bool, bool) {
    let mfa = settings
        .get("require_mfa")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let four_eyes = settings
        .get("require_four_eyes")
        .and_then(|v| v.as_bool())
        .unwrap_or(four_eyes_default);
    (mfa, four_eyes)
}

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
    pub slack_webhook_url_masked: Option<String>,
    #[serde(default)]
    pub discord_webhook_url_masked: Option<String>,
    #[serde(default)]
    pub smtp_host: Option<String>,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_tls_mode: Option<String>,
    #[serde(default)]
    pub smtp_username: Option<String>,
    #[serde(default)]
    pub smtp_password_masked: Option<String>,
    #[serde(default)]
    pub smtp_from_email: Option<String>,
    #[serde(default)]
    pub smtp_to_emails: Vec<String>,
    #[serde(default)]
    pub require_mfa: bool,
    #[serde(default)]
    pub require_four_eyes: bool,
    #[serde(default)]
    pub governance_mode: GovernanceMode,
    #[serde(default)]
    pub active_admin_count: i64,
    pub retention: RetentionPolicySummary,
    pub slo_target_pct: f64,
    pub slo_window_days: i64,
    #[serde(default)]
    pub step_up_ttl_secs: u64,
    #[serde(default)]
    pub ws_ticket_ttl_secs: u64,
    #[serde(default)]
    pub mfa_challenge_ttl_secs: i64,
    #[serde(default)]
    pub mfa_enroll_ttl_secs: i64,
    #[serde(default)]
    pub enroll_token_ttl_secs: i64,
    #[serde(default)]
    pub approval_ttl_secs: i64,
    #[serde(default)]
    pub invite_ttl_secs: i64,
    #[serde(default)]
    pub api_key_default_ttl_days: i64,
    #[serde(default)]
    pub playbook_default_cooldown_secs: i32,
    #[serde(default)]
    pub terminal_idle_timeout_secs: u64,
    #[serde(default)]
    pub terminal_max_duration_secs: u64,
    #[serde(default)]
    pub audit_retention_days: i64,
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

#[derive(Default, Deserialize)]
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
    #[serde(
        default,
        alias = "slack_webhook_url_masked",
        deserialize_with = "deserialize_double_option_secret"
    )]
    pub slack_webhook_url: Option<Option<SecretString>>,
    #[serde(
        default,
        alias = "discord_webhook_url_masked",
        deserialize_with = "deserialize_double_option_secret"
    )]
    pub discord_webhook_url: Option<Option<SecretString>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub smtp_host: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_u16")]
    pub smtp_port: Option<Option<u16>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub smtp_tls_mode: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub smtp_username: Option<Option<String>>,
    #[serde(
        default,
        alias = "smtp_password_masked",
        deserialize_with = "deserialize_double_option_secret"
    )]
    pub smtp_password: Option<Option<SecretString>>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub smtp_from_email: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_vec_str")]
    pub smtp_to_emails: Option<Option<Vec<String>>>,
    #[serde(default)]
    pub require_mfa: Option<bool>,
    #[serde(default)]
    pub require_four_eyes: Option<bool>,
    #[serde(default)]
    pub governance_mode: Option<GovernanceMode>,
    #[serde(default)]
    pub slo_target_pct: Option<f64>,
    #[serde(default)]
    pub slo_window_days: Option<i64>,
    #[serde(default)]
    pub step_up_ttl_secs: Option<u64>,
    #[serde(default)]
    pub ws_ticket_ttl_secs: Option<u64>,
    #[serde(default)]
    pub mfa_challenge_ttl_secs: Option<i64>,
    #[serde(default)]
    pub mfa_enroll_ttl_secs: Option<i64>,
    #[serde(default)]
    pub enroll_token_ttl_secs: Option<i64>,
    #[serde(default)]
    pub approval_ttl_secs: Option<i64>,
    #[serde(default)]
    pub invite_ttl_secs: Option<i64>,
    #[serde(default)]
    pub api_key_default_ttl_days: Option<i64>,
    #[serde(default)]
    pub playbook_default_cooldown_secs: Option<i32>,
    #[serde(default)]
    pub terminal_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub terminal_max_duration_secs: Option<u64>,
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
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
            .field("governance_mode", &self.governance_mode)
            .field("slo_target_pct", &self.slo_target_pct)
            .field("slo_window_days", &self.slo_window_days)
            .field("step_up_ttl_secs", &self.step_up_ttl_secs)
            .field("ws_ticket_ttl_secs", &self.ws_ticket_ttl_secs)
            .field("mfa_challenge_ttl_secs", &self.mfa_challenge_ttl_secs)
            .field("mfa_enroll_ttl_secs", &self.mfa_enroll_ttl_secs)
            .field("enroll_token_ttl_secs", &self.enroll_token_ttl_secs)
            .field("approval_ttl_secs", &self.approval_ttl_secs)
            .field("invite_ttl_secs", &self.invite_ttl_secs)
            .field("api_key_default_ttl_days", &self.api_key_default_ttl_days)
            .field(
                "playbook_default_cooldown_secs",
                &self.playbook_default_cooldown_secs,
            )
            .field(
                "terminal_idle_timeout_secs",
                &self.terminal_idle_timeout_secs,
            )
            .field(
                "terminal_max_duration_secs",
                &self.terminal_max_duration_secs,
            )
            .field("audit_retention_days", &self.audit_retention_days)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_policy_resolves_defaults_and_overrides_with_clamps() {
        let mut auth = AuthConfig::for_test();
        auth.api_key_max_ttl_days = 180;
        let defaults = WorkspaceDefaultsConfig::for_test();
        let retention = RetentionConfig::for_test();

        let empty = EffectiveWorkspacePolicy::resolve_parts(
            &serde_json::json!({}),
            &auth,
            &defaults,
            &retention,
            600,
            1_800,
            true,
        );
        assert!(empty.require_four_eyes);
        assert!(!empty.require_mfa);
        assert_eq!(empty.step_up_ttl_secs, 30);
        assert_eq!(empty.ws_ticket_ttl_secs, 30);
        assert_eq!(empty.mfa_challenge_ttl_secs, 300);
        assert_eq!(empty.mfa_enroll_ttl_secs, 600);
        assert_eq!(empty.enroll_token_ttl_secs, 900);
        assert_eq!(empty.approval_ttl_secs, 900);
        assert_eq!(empty.invite_ttl_secs, 604_800);
        assert_eq!(empty.api_key_default_ttl_days, 90);
        assert_eq!(empty.playbook_default_cooldown_secs, 300);
        assert_eq!(empty.terminal_idle_timeout_secs, 600);
        assert_eq!(empty.terminal_max_duration_secs, 1_800);
        assert_eq!(empty.audit_retention_days, 365);

        // Overrides apply, api_key_default_ttl_days respects max, max_duration >= idle_timeout
        let overridden = EffectiveWorkspacePolicy::resolve_parts(
            &serde_json::json!({
                "require_mfa": true,
                "step_up_ttl_secs": 45,
                "api_key_default_ttl_days": 300,
                "terminal_idle_timeout_secs": 900,
                "terminal_max_duration_secs": 500,
                "audit_retention_days": 90,
            }),
            &auth,
            &defaults,
            &retention,
            600,
            1_800,
            false,
        );
        assert!(overridden.require_mfa);
        assert_eq!(overridden.step_up_ttl_secs, 45);
        assert_eq!(overridden.api_key_default_ttl_days, 90); // 300 exceeds max 180 -> falls back to clamped default
        assert_eq!(overridden.terminal_idle_timeout_secs, 900);
        assert_eq!(overridden.terminal_max_duration_secs, 900);
        assert_eq!(overridden.audit_retention_days, 90);
    }

    #[test]
    fn merge_settings_validates_bounds_and_downgrade_detection() -> Result<(), String> {
        let existing = serde_json::json!({ "terminal_idle_timeout_secs": 600 });
        let invalid_idle = UpdateWorkspaceSettingsRequest {
            terminal_idle_timeout_secs: Some(29),
            ..Default::default()
        };
        assert_eq!(
            merge_settings_json(&existing, &invalid_idle).map_err(|e| e.code()),
            Err(ErrorCode::InvalidInput)
        );

        let inverted_terminal = UpdateWorkspaceSettingsRequest {
            terminal_max_duration_secs: Some(300),
            ..Default::default()
        };
        assert_eq!(
            merge_settings_json(&existing, &inverted_terminal).map_err(|e| e.code()),
            Err(ErrorCode::InvalidInput)
        );

        let exceeding_key_max = UpdateWorkspaceSettingsRequest {
            api_key_default_ttl_days: Some(366),
            ..Default::default()
        };
        assert_eq!(
            merge_settings_json(&existing, &exceeding_key_max).map_err(|e| e.code()),
            Err(ErrorCode::InvalidInput)
        );

        let auth = AuthConfig::for_test();
        let defaults = WorkspaceDefaultsConfig::for_test();
        let retention = RetentionConfig::for_test();
        let cur = EffectiveWorkspacePolicy::resolve_parts(
            &serde_json::json!({ "require_mfa": true, "audit_retention_days": 180 }),
            &auth,
            &defaults,
            &retention,
            600,
            1_800,
            true,
        );
        let tighten = UpdateWorkspaceSettingsRequest {
            step_up_ttl_secs: Some(15),
            audit_retention_days: Some(365),
            ..Default::default()
        };
        assert!(!request_looks_like_downgrade(&cur, &tighten));

        let relax_ttl = UpdateWorkspaceSettingsRequest {
            step_up_ttl_secs: Some(60),
            ..Default::default()
        };
        assert!(request_looks_like_downgrade(&cur, &relax_ttl));

        let lower_ret = UpdateWorkspaceSettingsRequest {
            audit_retention_days: Some(90),
            ..Default::default()
        };
        assert!(request_looks_like_downgrade(&cur, &lower_ret));

        let ops_only = UpdateWorkspaceSettingsRequest {
            approval_ttl_secs: Some(3_600),
            playbook_default_cooldown_secs: Some(1_200),
            ..Default::default()
        };
        assert!(!request_looks_like_downgrade(&cur, &ops_only));
        let ops_merged =
            merge_settings_json(&serde_json::json!({ "require_mfa": true }), &ops_only)
                .map_err(|e| format!("operational defaults succeed without downgrade: {e:?}"))?;
        let next_ops = EffectiveWorkspacePolicy::resolve_parts(
            &ops_merged,
            &auth,
            &defaults,
            &retention,
            600,
            1_800,
            true,
        );
        assert!(!policy_is_security_downgrade(&cur, &next_ops));

        for (label, req) in [
            (
                "require_four_eyes",
                UpdateWorkspaceSettingsRequest {
                    require_four_eyes: Some(false),
                    ..Default::default()
                },
            ),
            (
                "require_mfa",
                UpdateWorkspaceSettingsRequest {
                    require_mfa: Some(false),
                    ..Default::default()
                },
            ),
            (
                "step_up_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    step_up_ttl_secs: Some(60),
                    ..Default::default()
                },
            ),
            (
                "ws_ticket_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    ws_ticket_ttl_secs: Some(60),
                    ..Default::default()
                },
            ),
            (
                "mfa_challenge_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    mfa_challenge_ttl_secs: Some(600),
                    ..Default::default()
                },
            ),
            (
                "mfa_enroll_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    mfa_enroll_ttl_secs: Some(900),
                    ..Default::default()
                },
            ),
            (
                "enroll_token_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    enroll_token_ttl_secs: Some(1_800),
                    ..Default::default()
                },
            ),
            (
                "invite_ttl_secs",
                UpdateWorkspaceSettingsRequest {
                    invite_ttl_secs: Some(1_209_600),
                    ..Default::default()
                },
            ),
            (
                "api_key_default_ttl_days",
                UpdateWorkspaceSettingsRequest {
                    api_key_default_ttl_days: Some(180),
                    ..Default::default()
                },
            ),
            (
                "terminal_idle_timeout_secs",
                UpdateWorkspaceSettingsRequest {
                    terminal_idle_timeout_secs: Some(900),
                    ..Default::default()
                },
            ),
            (
                "terminal_max_duration_secs",
                UpdateWorkspaceSettingsRequest {
                    terminal_max_duration_secs: Some(3_600),
                    ..Default::default()
                },
            ),
            (
                "audit_retention_days",
                UpdateWorkspaceSettingsRequest {
                    audit_retention_days: Some(90),
                    ..Default::default()
                },
            ),
        ] {
            assert!(
                request_looks_like_downgrade(&cur, &req),
                "expected request_looks_like_downgrade for {label}"
            );
            let merged = merge_settings_json(
                &serde_json::json!({ "require_mfa": true, "audit_retention_days": 180 }),
                &req,
            )
            .map_err(|e| format!("merge_settings_json failed for {label}: {e:?}"))?;
            let next = EffectiveWorkspacePolicy::resolve_parts(
                &merged, &auth, &defaults, &retention, 600, 1_800, true,
            );
            assert!(
                policy_is_security_downgrade(&cur, &next),
                "expected policy_is_security_downgrade for {label}"
            );
            let payload = build_security_downgrade_payload(&cur, &next);
            assert!(
                payload.get(label).is_some(),
                "expected payload field for {label}"
            );
        }
        Ok(())
    }
}
