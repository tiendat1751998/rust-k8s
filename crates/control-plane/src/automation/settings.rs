//! Workspace settings handlers (`GET/PUT /api/v1/settings`) with masked secret responses & `FOR UPDATE` preservation.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use common::{ErrorCode, WorkspaceId};
use sqlx::Row;

use crate::AppState;
use crate::alerts::channel_validation::{
    mask_channel_secret, validate_telegram_bot_token_str, validate_telegram_chat_id_str,
    validate_webhook_secret_str, validate_webhook_url_str,
};
use crate::alerts::rule_validation::map_json_rejection;
use crate::approvals::{
    ACTION_SETTINGS_SECURITY_DOWNGRADE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::automation::channel_test::{non_empty_str, resolve_masked_secret};
use crate::backups::validate_x25519_public_key;
use crate::config::{RetentionConfig, SloConfig};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

pub use super::settings_dto::{
    RetentionPolicySummary, UpdateWorkspaceSettingsRequest, WorkspaceSettingsDto,
};

const MAX_WORKSPACE_NAME_LEN: usize = 120;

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
pub fn mask_workspace_settings_with_defaults(
    workspace_id: WorkspaceId,
    name: &str,
    settings: &serde_json::Value,
    retention: &RetentionConfig,
    slo: &SloConfig,
    require_four_eyes_default: bool,
) -> WorkspaceSettingsDto {
    let webhook_secret_masked =
        non_empty_str(settings.get("webhook_secret")).map(|s| mask_channel_secret(&s));
    let telegram_bot_token_masked =
        non_empty_str(settings.get("telegram_bot_token")).map(|s| mask_channel_secret(&s));
    let require_mfa = settings
        .get("require_mfa")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let require_four_eyes = settings
        .get("require_four_eyes")
        .and_then(|v| v.as_bool())
        .unwrap_or(require_four_eyes_default);
    let (slo_target_pct, slo_window_days) = extract_effective_slo(settings, slo);
    WorkspaceSettingsDto {
        workspace_id,
        name: name.to_owned(),
        x25519_public_key: non_empty_str(settings.get("x25519_public_key")),
        webhook_url: non_empty_str(settings.get("webhook_url")),
        webhook_secret_masked,
        telegram_bot_token_masked,
        telegram_chat_id: non_empty_str(settings.get("telegram_chat_id")),
        require_mfa,
        require_four_eyes,
        retention: RetentionPolicySummary::from_config(retention),
        slo_target_pct,
        slo_window_days,
    }
}

/// Validates and merges incoming settings updates with existing `workspaces.settings` JSONB.
pub fn merge_settings_json(
    existing: &serde_json::Value,
    req: &UpdateWorkspaceSettingsRequest,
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

    Ok(serde_json::Value::Object(map))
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
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let row = sqlx::query("SELECT name, settings FROM workspaces WHERE id = $1")
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace not found"))?;
    let name: String = row.try_get("name")?;
    let settings: sqlx::types::Json<serde_json::Value> = row.try_get("settings")?;
    Ok(ok_json(
        &req_id,
        mask_workspace_settings_with_defaults(
            ws.workspace_id,
            &name,
            &settings.0,
            &state.config.retention,
            &state.config.slo,
            state.config.require_four_eyes_default,
        ),
    ))
}

/// `PUT /api/v1/settings` (`admin`).
#[tracing::instrument(skip(state, headers, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn update_settings(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    headers: HeaderMap,
    payload: Result<Json<UpdateWorkspaceSettingsRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(row) = sqlx::query("SELECT name, settings, updated_at FROM workspaces WHERE id = $1")
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    };
    tx.commit().await?;

    let cur_name: String = row.try_get("name")?;
    let cur_settings: sqlx::types::Json<serde_json::Value> = row.try_get("settings")?;
    let prev_updated_at: chrono::DateTime<chrono::Utc> = row.try_get("updated_at")?;

    let (init_mfa, init_four_eyes) =
        security_flags(&cur_settings.0, state.config.require_four_eyes_default);
    let init_downgrade = (init_four_eyes && req.require_four_eyes == Some(false))
        || (init_mfa && req.require_mfa == Some(false));
    let ws_target = ws.workspace_id.to_string();
    if init_downgrade {
        StepUpVerified::peek_for_action_from_headers(
            &state.ephemeral_tokens,
            &headers,
            auth.user_id,
            ws.workspace_id,
            Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_target)),
        )
        .await?;
    }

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
    let mut next_settings = merge_settings_json(&plain_settings, &req)?;
    crate::crypto::encrypt_settings_secrets(&state.crypto, ws.workspace_id, &mut next_settings)
        .await?;

    // Strict total lock order: (1) workspaces FOR UPDATE -> (2) change_requests -> (3) audit_chain_state.
    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(locked_row) =
        sqlx::query("SELECT settings, updated_at FROM workspaces WHERE id = $1 FOR UPDATE")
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
    let (cur_mfa, cur_four_eyes) =
        security_flags(&locked_settings.0, state.config.require_four_eyes_default);
    let is_downgrade = (cur_four_eyes && req.require_four_eyes == Some(false))
        || (cur_mfa && req.require_mfa == Some(false));

    let four_eyes_audit = if is_downgrade {
        if cur_four_eyes {
            let next_four_eyes = req.require_four_eyes.unwrap_or(cur_four_eyes);
            let next_mfa = req.require_mfa.unwrap_or(cur_mfa);
            let payload_sha256 = canonical_payload_sha256(&serde_json::json!({
                "require_four_eyes": next_four_eyes,
                "require_mfa": next_mfa,
            }));
            consume_four_eyes_defer_audit_in_tx(
                &mut tx2,
                &state,
                ws.workspace_id,
                auth.user_id,
                req_id.as_uuid(),
                ip_addr,
                &headers,
                ACTION_SETTINGS_SECURITY_DOWNGRADE,
                &ws_target,
                &payload_sha256,
                true,
            )
            .await?
        } else {
            None
        }
    } else {
        None
    };

    if is_downgrade {
        StepUpVerified::consume_for_action_from_headers(
            &state.ephemeral_tokens,
            &headers,
            auth.user_id,
            ws.workspace_id,
            Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_target)),
        )
        .await?;
    }

    sqlx::query(
        "UPDATE workspaces SET name = $2, settings = $3, updated_at = now() \
         WHERE id = $1 AND updated_at = $4",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&next_name)
    .bind(sqlx::types::Json(&next_settings))
    .bind(prev_updated_at)
    .execute(&mut *tx2)
    .await?;

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx2, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: is_downgrade,
            action: "settings.updated",
            target_type: "workspace",
            target_id: &ws_target,
            metadata: serde_json::json!({
                "name_updated": req.name.is_some(),
                "security_downgrade": is_downgrade,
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

    Ok(ok_json(
        &req_id,
        mask_workspace_settings_with_defaults(
            ws.workspace_id,
            &next_name,
            &next_settings,
            &state.config.retention,
            &state.config.slo,
            state.config.require_four_eyes_default,
        ),
    ))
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
