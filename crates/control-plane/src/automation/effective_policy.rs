//! Effective Tier-3 workspace policy resolution layered onto Tier-2 [`AppConfig`].

use common::{ErrorCode, WorkspaceId};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use crate::config::{AuthConfig, RetentionConfig, SloConfig, WorkspaceDefaultsConfig};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::{AppConfig, AppState};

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

    pub(super) fn resolve_parts(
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

pub(super) fn json_u64_in_range(
    settings: &serde_json::Value,
    key: &str,
    min: u64,
    max: u64,
) -> Option<u64> {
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

pub(super) fn security_flags(
    settings: &serde_json::Value,
    four_eyes_default: bool,
) -> (bool, bool) {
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
