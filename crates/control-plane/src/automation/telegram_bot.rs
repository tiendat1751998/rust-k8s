//! Workspace Telegram user binding and interactive 4-Eyes inline callback webhook (`M6-A`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use common::{Capability, ErrorCode, UserId, WorkspaceId};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::NotifierClient;
use crate::alerts::notifiers::load_workspace_telegram_credentials;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::service::map_change_request_row;
use crate::approvals::{
    ACTION_MEMBER_BIND_TELEGRAM, ApprovalActionStatus, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_TELEGRAM_CALLBACK_DATA_BYTES: usize = 64;
const HEADER_TELEGRAM_SECRET_TOKEN: &str = "x-telegram-bot-api-secret-token";
const MAX_TELEGRAM_WEBHOOK_BODY_BYTES: usize = 64 * 1024;
const APPROVAL_COLUMNS: &str = "id, workspace_id, action_kind, target_id, payload_sha256, \
    requested_by, approved_by, status, reason, created_at, decided_at, expires_at";

#[derive(Debug, Clone, Serialize)]
pub struct TelegramMemberDto {
    pub user_id: UserId,
    pub email: String,
    pub display_name: String,
    pub role: WorkspaceRole,
    pub is_active: bool,
    pub telegram_user_id: Option<i64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct BindTelegramMemberRequest {
    pub telegram_user_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct TelegramWebhookUpdate {
    #[serde(default)]
    update_id: Option<i64>,
    #[serde(default)]
    callback_query: Option<TelegramCallbackQuery>,
}

#[derive(Debug, Deserialize)]
struct TelegramCallbackQuery {
    id: String,
    from: TelegramCallbackUser,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramCallbackUser {
    id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackDecision {
    Approve,
    Reject,
}

impl CallbackDecision {
    const fn next_status(self) -> &'static str {
        match self {
            Self::Approve => "approved",
            Self::Reject => "rejected",
        }
    }

    const fn audit_action(self) -> &'static str {
        match self {
            Self::Approve => "approval.approved",
            Self::Reject => "approval.rejected",
        }
    }

    const fn ack_text(self) -> &'static str {
        match self {
            Self::Approve => "Approved",
            Self::Reject => "Rejected",
        }
    }
}

fn parse_callback_data(raw: &str) -> Result<(CallbackDecision, WorkspaceId, Uuid), AppError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_TELEGRAM_CALLBACK_DATA_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "callback_data exceeds 64-byte Telegram limit",
        ));
    }
    let mut parts = trimmed.split(':');
    let op_str = parts
        .next()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing callback action"))?;
    let ws_str = parts
        .next()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing callback workspace_id"))?;
    let id_str = parts
        .next()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing callback approval_id"))?;
    if parts.next().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "unexpected extra fields in callback_data",
        ));
    }

    let decision = match op_str {
        "a" => CallbackDecision::Approve,
        "r" => CallbackDecision::Reject,
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "callback action must be 'a' or 'r'",
            ));
        }
    };
    let ws_bytes = URL_SAFE_NO_PAD.decode(ws_str).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid base64url workspace ID in callback_data",
        )
    })?;
    let ws_uuid = Uuid::from_slice(&ws_bytes).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid workspace UUID length in callback_data",
        )
    })?;
    let id_bytes = URL_SAFE_NO_PAD.decode(id_str).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid base64url approval ID in callback_data",
        )
    })?;
    let approval_id = Uuid::from_slice(&id_bytes).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid approval UUID length in callback_data",
        )
    })?;
    Ok((decision, WorkspaceId::from_uuid(ws_uuid), approval_id))
}

fn verify_telegram_secret_header(expected: &str, headers: &HeaderMap) -> bool {
    let Some(provided) = headers
        .get(HEADER_TELEGRAM_SECRET_TOKEN)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    expected.as_bytes().ct_eq(provided.trim().as_bytes()).into()
}

fn ensure_active_workspace_admin(is_active: bool, raw_role: &str) -> Result<(), AppError> {
    if !is_active || WorkspaceRole::from_db_str(raw_role).ok() != Some(WorkspaceRole::Admin) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "only active workspace admins may decide 4-eyes approvals via Telegram",
        ));
    }
    Ok(())
}

/// `GET /api/v1/automation/telegram/members` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_telegram_members(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::SettingsManage, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT m.user_id, u.email, u.display_name, m.role, u.is_active, m.telegram_user_id, m.created_at \
         FROM workspace_members m \
         JOIN users u ON u.id = m.user_id \
         WHERE m.workspace_id = $1 \
         ORDER BY m.created_at ASC, m.user_id ASC",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(TelegramMemberDto {
            user_id: UserId::from_uuid(row.try_get("user_id")?),
            email: row.try_get("email")?,
            display_name: row.try_get("display_name")?,
            role: WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?,
            is_active: row.try_get("is_active")?,
            telegram_user_id: row.try_get("telegram_user_id")?,
            created_at: row.try_get("created_at")?,
        });
    }
    Ok(ok_json(&req_id, out))
}

/// `PUT /api/v1/automation/telegram/members/{user_id}` (`admin` + Step-Up `member.bind_telegram`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, target_user_id = %target_uid))]
pub async fn bind_telegram_member(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(target_uid): Path<Uuid>,
    payload: Result<Json<BindTelegramMemberRequest>, JsonRejection>,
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
    if let Some(tg_id) = req.telegram_user_id
        && tg_id <= 0
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "telegram_user_id must be a positive integer",
        ));
    }

    let uid_str = target_uid.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_MEMBER_BIND_TELEGRAM, &uid_str)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let cross_member_audit = if target_uid != auth.user_id.as_uuid() {
        let payload_sha256 = canonical_payload_sha256(&json!({
            "user_id": target_uid,
            "telegram_user_id": req.telegram_user_id,
        }));
        Some(
            consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                ws.workspace_id,
                auth.user_id,
                ws.role,
                auth.session_id.is_some(),
                req_id.as_uuid(),
                ip_addr,
                &headers,
                ACTION_MEMBER_BIND_TELEGRAM,
                &uid_str,
                &payload_sha256,
                peeked.used_totp,
            )
            .await?,
        )
    } else {
        None
    };

    let updated_row = sqlx::query(
        "UPDATE workspace_members \
         SET telegram_user_id = $3 \
         WHERE workspace_id = $1 AND user_id = $2 \
         RETURNING user_id, role, telegram_user_id, created_at",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_uid)
    .bind(req.telegram_user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace member not found"))?;

    let user_row = sqlx::query("SELECT email, display_name, is_active FROM users WHERE id = $1")
        .bind(target_uid)
        .fetch_one(&mut *tx)
        .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_MEMBER_BIND_TELEGRAM, &uid_str)),
    )
    .await?;

    if let Some(approval_audit) = cross_member_audit {
        approval_audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }

    let dto = TelegramMemberDto {
        user_id: UserId::from_uuid(updated_row.try_get("user_id")?),
        email: user_row.try_get("email")?,
        display_name: user_row.try_get("display_name")?,
        role: WorkspaceRole::from_db_str(&updated_row.try_get::<String, _>("role")?)?,
        is_active: user_row.try_get("is_active")?,
        telegram_user_id: updated_row.try_get("telegram_user_id")?,
        created_at: updated_row.try_get("created_at")?,
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: if dto.telegram_user_id.is_some() {
                "member.telegram_bound"
            } else {
                "member.telegram_unbound"
            },
            target_type: "workspace_member",
            target_id: &uid_str,
            metadata: json!({ "telegram_user_id": dto.telegram_user_id }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// Fail-closed `POST /api/v1/automation/telegram/webhook` (`X-Telegram-Bot-Api-Secret-Token` + admin RBAC + 4-Eyes).
#[tracing::instrument(skip(state, headers, body))]
pub async fn handle_telegram_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    state.ingress_rl.check_telegram_webhook(ip_addr)?;
    let expected_secret = state
        .config
        .telegram_webhook_secret_token
        .as_ref()
        .map(|s| s.expose_secret().trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::service_unavailable("TELEGRAM_WEBHOOK_SECRET_TOKEN is not configured")
        })?;

    if !verify_telegram_secret_header(expected_secret, &headers) {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid Telegram webhook secret token",
        ));
    }

    if body.len() > MAX_TELEGRAM_WEBHOOK_BODY_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "Telegram webhook payload exceeds {MAX_TELEGRAM_WEBHOOK_BODY_BYTES} byte limit"
            ),
        ));
    }

    let update: TelegramWebhookUpdate = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Telegram webhook JSON: {err}"),
        )
    })?;

    let cb = update.callback_query.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "Telegram update does not contain callback_query",
        )
    })?;
    if cb.from.id <= 0 || cb.id.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid Telegram callback_query sender or id",
        ));
    }
    let data = cb.data.as_deref().ok_or_else(|| {
        AppError::new(ErrorCode::InvalidInput, "callback_query missing data field")
    })?;
    let (decision, ws_id, approval_id) = parse_callback_data(data)?;

    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let bound_row = sqlx::query(
        "SELECT m.user_id, m.role, u.is_active \
         FROM workspace_members m \
         JOIN users u ON u.id = m.user_id \
         WHERE m.workspace_id = $1 AND m.telegram_user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(cb.from.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::Forbidden,
            "Telegram user is not bound to any member of this workspace",
        )
    })?;

    let actor_uid = UserId::from_uuid(bound_row.try_get("user_id")?);
    let raw_role: String = bound_row.try_get("role")?;
    let is_active: bool = bound_row.try_get("is_active")?;
    ensure_active_workspace_admin(is_active, &raw_role)?;

    let existing = sqlx::query(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM change_requests \
         WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    ))
    .bind(approval_id)
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "approval request not found"))?;

    let dto = map_change_request_row(&existing)?;
    if dto.status != ApprovalActionStatus::Pending {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("approval request is already {}", dto.status.as_str()),
        ));
    }
    if dto.expires_at <= Utc::now() {
        sqlx::query(
            "UPDATE change_requests SET status = 'expired', decided_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(approval_id)
        .bind(ws_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request has expired",
        ));
    }
    if dto.requested_by == actor_uid {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "4-eyes approval forbids deciding your own change request",
        ));
    }

    let updated = sqlx::query(&format!(
        "UPDATE change_requests \
         SET status = $3, approved_by = $4, decided_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND status = 'pending' \
         RETURNING {APPROVAL_COLUMNS}"
    ))
    .bind(approval_id)
    .bind(ws_id.as_uuid())
    .bind(decision.next_status())
    .bind(actor_uid.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let updated_dto = map_change_request_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
            actor_user_id: Some(actor_uid),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: decision.audit_action(),
            target_type: "change_request",
            target_id: &updated_dto.id.to_string(),
            metadata: json!({
                "action_kind": updated_dto.action_kind,
                "target_id": updated_dto.target_id,
                "requested_by": updated_dto.requested_by,
                "approved_by": actor_uid,
                "channel": "telegram",
                "telegram_user_id": cb.from.id,
                "telegram_update_id": update.update_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    if let Some((bot_token, _chat_id)) = load_workspace_telegram_credentials(&state, ws_id).await {
        let notifier = NotifierClient::from_config_for_trusted_telegram(&state.config);
        if let Err(err) = notifier
            .answer_telegram_callback_query(&bot_token, &cb.id, decision.ack_text())
            .await
        {
            tracing::warn!(
                workspace_id = %ws_id,
                approval_id = %approval_id,
                error = %err,
                "best-effort Telegram answerCallbackQuery failed"
            );
        }
    }

    Ok(ok_json(&req_id, updated_dto))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_callback_data_accepts_approve_and_reject_and_blocks_malformed() {
        let ws = WorkspaceId::new_v4();
        let req = Uuid::new_v4();
        let compact_approve =
            crate::alerts::notifiers::encode_telegram_callback_data(true, ws, req);
        let compact_reject =
            crate::alerts::notifiers::encode_telegram_callback_data(false, ws, req);
        assert!(compact_approve.len() <= MAX_TELEGRAM_CALLBACK_DATA_BYTES);
        assert!(compact_reject.len() <= MAX_TELEGRAM_CALLBACK_DATA_BYTES);
        assert_eq!(
            parse_callback_data(&compact_approve).ok(),
            Some((CallbackDecision::Approve, ws, req))
        );
        assert_eq!(
            parse_callback_data(&compact_reject).ok(),
            Some((CallbackDecision::Reject, ws, req))
        );

        // Over-64-byte legacy uncompressed callback_data is rejected.
        assert!(parse_callback_data(&format!("approve:{ws}:{req}")).is_err());
        assert!(parse_callback_data(&format!("x:{ws}:{req}")).is_err());
        assert!(parse_callback_data("a:bad").is_err());
        assert!(parse_callback_data(&format!("{compact_approve}:extra")).is_err());
    }

    #[test]
    fn constant_time_secret_verification_rejects_missing_or_wrong_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut h = HeaderMap::new();
        assert!(!verify_telegram_secret_header("top-secret", &h));
        h.insert(HEADER_TELEGRAM_SECRET_TOKEN, "wrong".parse()?);
        assert!(!verify_telegram_secret_header("top-secret", &h));
        h.insert(HEADER_TELEGRAM_SECRET_TOKEN, "top-secret".parse()?);
        assert!(verify_telegram_secret_header("top-secret", &h));
        Ok(())
    }

    #[test]
    fn active_workspace_admin_check_allows_only_active_admin() {
        assert!(ensure_active_workspace_admin(true, "admin").is_ok());

        for (is_active, role) in [
            (false, "admin"),
            (true, "operator"),
            (true, "viewer"),
            (true, ""),
            (true, "ADMIN"),
            (true, "superadmin"),
        ] {
            let err_code = ensure_active_workspace_admin(is_active, role)
                .err()
                .map(|e| e.code());
            assert_eq!(err_code, Some(ErrorCode::Forbidden));
        }
    }
}
