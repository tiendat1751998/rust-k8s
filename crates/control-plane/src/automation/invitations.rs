//! Non-enumerating workspace invitations (`POST /api/v1/members/invite`, `POST /api/v1/invitations/accept`).

use core::fmt;
use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{Capability, ErrorCode, UserId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_MEMBER_INVITE_ADMIN, GovernanceApprovalAudit, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, parse_optional_workspace_header,
};
use crate::automation::load_effective_workspace_policy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const INVITE_TOKEN_PREFIX: &str = "k8si_";
const INVITE_SECRET_HEX_LEN: usize = 64;
const MIN_INVITE_TTL_SECS: i64 = 60;
const MAX_INVITE_TTL_SECS: i64 = 30 * 86_400;

/// `POST /api/v1/members/invite` (`iam:manage` / `admin`) — Always returns `202 Accepted` without probing `users` or leaking PII.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn invite_member(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<InviteMemberRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy: iam_policy,
        headers,
    } = ctx;
    iam_policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    if req.role != WorkspaceRole::Viewer {
        iam_policy.require_workspace_admin()?;
    } else {
        iam_policy.require_delegatable_legacy_role(WorkspaceRole::Viewer)?;
    }
    let email = normalize_invite_email(&req.email)?;
    let policy =
        load_effective_workspace_policy(&state.pool, &state.config, ws.workspace_id).await?;
    let ttl = req.expires_in_secs.unwrap_or(policy.invite_ttl_secs);
    if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&ttl) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expires_in_secs must be between 60 and 2592000",
        ));
    }
    let is_admin_invite = req.role == WorkspaceRole::Admin;
    let peeked_step_up = if is_admin_invite {
        Some(
            StepUpVerified::peek_with_governance(
                &state,
                &headers,
                &auth,
                ws,
                Some((ACTION_MEMBER_INVITE_ADMIN, &email)),
            )
            .await?,
        )
    } else {
        None
    };
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl);

    let raw_token = generate_invite_token(ws.workspace_id);
    let token_hash: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let email_sha256 = hex::encode(Sha256::digest(email.as_bytes()));

    // Total lock order: (1) workspace_invitations -> (2) change_requests -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let invitation_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_invitations (workspace_id, email, role, token_hash, invited_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&email)
    .bind(req.role.as_str())
    .bind(token_hash.as_slice())
    .bind(auth.user_id.as_uuid())
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;

    let (four_eyes_audit, step_up_used) = if is_admin_invite {
        let payload_sha256 = canonical_payload_sha256(&json!({ "email": &email, "role": "admin" }));
        let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            &state,
            ws.workspace_id,
            auth.user_id,
            ws.role,
            auth.session_id.is_some(),
            req_id.as_uuid(),
            ip_addr,
            &headers,
            ACTION_MEMBER_INVITE_ADMIN,
            &email,
            &payload_sha256,
            peeked_step_up.is_some_and(|s| s.used_totp),
        )
        .await?;
        let step_up = StepUpVerified::consume_with_governance(
            &state,
            &headers,
            &auth,
            ws,
            Some((ACTION_MEMBER_INVITE_ADMIN, &email)),
        )
        .await?;
        (audit, step_up.used_totp)
    } else {
        (None, false)
    };

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up_used,
            action: "workspace_member.invited",
            target_type: "workspace_invitation",
            target_id: &invitation_id.to_string(),
            metadata: json!({
                "role": req.role.as_str(),
                "email_sha256": email_sha256,
                "expires_at": expires_at,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &req_id,
            InviteMemberResponse {
                invited: true,
                invitation_id,
                workspace_id: ws.workspace_id,
                role: req.role,
                expires_at,
                token: raw_token,
            },
        ),
    ))
}

/// `POST /api/v1/invitations/accept` (authenticated user) — Consumes single-use invite matching caller email.
#[tracing::instrument(skip(state, headers, payload), fields(user_id = %auth.user_id))]
pub async fn accept_invitation(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    headers: HeaderMap,
    payload: Result<Json<AcceptInvitationRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    if auth.session_id.is_none() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "API keys cannot accept workspace invitations",
        ));
    }
    let req = map_json_rejection(payload)?;
    let Some((ws_id, token_hash)) = parse_invite_token(req.token.expose_secret()) else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "invalid or expired workspace invitation",
        ));
    };
    if let Some(hdr_ws) = parse_optional_workspace_header(&headers)?
        && hdr_ws != ws_id
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "invalid or expired workspace invitation",
        ));
    }

    let user_row = sqlx::query("SELECT email, is_active FROM users WHERE id = $1")
        .bind(auth.user_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "authenticated user not found"))?;
    let is_active: bool = user_row.try_get("is_active")?;
    if !is_active {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "user account is disabled",
        ));
    }
    let user_email: String = user_row.try_get("email")?;

    // Total lock order: (1) workspaces -> (2) workspace_invitations/workspace_members -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let ws_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(ws_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if ws_locked.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "invalid or expired workspace invitation",
        ));
    }
    let inv_row = sqlx::query(
        "SELECT id, email, role, expires_at, accepted_at \
         FROM workspace_invitations \
         WHERE workspace_id = $1 AND token_hash = $2 FOR UPDATE",
    )
    .bind(ws_id.as_uuid())
    .bind(token_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(inv) = inv_row else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "invalid or expired workspace invitation",
        ));
    };
    let inv_id: Uuid = inv.try_get("id")?;
    let inv_email: String = inv.try_get("email")?;
    let role = WorkspaceRole::from_db_str(&inv.try_get::<String, _>("role")?)?;
    let expires_at: DateTime<Utc> = inv.try_get("expires_at")?;
    let accepted_at: Option<DateTime<Utc>> = inv.try_get("accepted_at")?;

    if accepted_at.is_some()
        || expires_at <= Utc::now()
        || !inv_email.trim().eq_ignore_ascii_case(user_email.trim())
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "invalid or expired workspace invitation",
        ));
    }

    let existing_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(ws_id.as_uuid())
    .bind(auth.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if existing_role.is_some() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "user is already a member of this workspace",
        ));
    }

    sqlx::query("UPDATE workspace_invitations SET accepted_at = now() WHERE id = $1")
        .bind(inv_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, $3)")
        .bind(ws_id.as_uuid())
        .bind(auth.user_id.as_uuid())
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "workspace_member.invitation_accepted",
            target_type: "workspace_invitation",
            target_id: &inv_id.to_string(),
            metadata: json!({ "role": role.as_str(), "user_id": auth.user_id }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        AcceptInvitationResponse {
            accepted: true,
            workspace_id: ws_id,
            user_id: auth.user_id,
            role,
        },
    ))
}

/// Blocks uninvited `add_member` calls by non-superadmins so unaffiliated users cannot be force-joined.
pub(crate) async fn ensure_direct_member_add_allowed(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    is_superadmin: bool,
    target_email: &str,
) -> Result<(), AppError> {
    if is_superadmin {
        return Ok(());
    }
    let has_accepted_invite: bool = sqlx::query_scalar(
        "SELECT EXISTS(\
            SELECT 1 FROM workspace_invitations \
            WHERE workspace_id = $1 AND lower(email) = lower($2) AND accepted_at IS NOT NULL\
         )",
    )
    .bind(workspace_id.as_uuid())
    .bind(target_email.trim())
    .fetch_one(&mut **tx)
    .await?;
    if !has_accepted_invite {
        return Err(uninvited_cross_tenant_err());
    }
    Ok(())
}

pub(crate) fn uninvited_cross_tenant_err() -> AppError {
    AppError::new(
        ErrorCode::Forbidden,
        "cross-tenant or uninvited account requires a workspace invitation",
    )
}

/// Consumes 4-Eyes (governance-aware) and Step-Up AFTER domain mutations, returning `(deferred_audit, used_totp)`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_admin_role_guards_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    auth: &AuthUser,
    ws: WorkspaceContext,
    action_kind: &str,
    target_id: &str,
    payload_sha256: &[u8; 32],
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    peeked_used_totp: bool,
) -> Result<(Option<GovernanceApprovalAudit>, bool), AppError> {
    let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        state,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        request_id,
        ip_addr,
        headers,
        action_kind,
        target_id,
        payload_sha256,
        peeked_used_totp,
    )
    .await?;
    let step_up = StepUpVerified::consume_with_governance(
        state,
        headers,
        auth,
        ws,
        Some((action_kind, target_id)),
    )
    .await?;
    Ok((audit, step_up.used_totp))
}

/// Consumes mandatory 4-Eyes (governance-aware) and Step-Up AFTER admin demotion/removal mutations.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_mandatory_admin_role_guards_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    auth: &AuthUser,
    ws: WorkspaceContext,
    action_kind: &str,
    target_id: &str,
    payload_sha256: &[u8; 32],
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    peeked_used_totp: bool,
) -> Result<(GovernanceApprovalAudit, bool), AppError> {
    let audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        request_id,
        ip_addr,
        headers,
        action_kind,
        target_id,
        payload_sha256,
        peeked_used_totp,
    )
    .await?;
    let step_up = StepUpVerified::consume_with_governance(
        state,
        headers,
        auth,
        ws,
        Some((action_kind, target_id)),
    )
    .await?;
    Ok((audit, step_up.used_totp))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteMemberRequest {
    pub email: String,
    pub role: WorkspaceRole,
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
}

/// Uniform `202 Accepted` response returned without querying `users` or leaking cross-tenant PII.
#[derive(Clone, Serialize)]
pub struct InviteMemberResponse {
    pub invited: bool,
    pub invitation_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub role: WorkspaceRole,
    pub expires_at: DateTime<Utc>,
    pub token: String,
}

impl fmt::Debug for InviteMemberResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteMemberResponse")
            .field("invited", &self.invited)
            .field("invitation_id", &self.invitation_id)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("expires_at", &self.expires_at)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitationRequest {
    pub token: SecretString,
}

impl fmt::Debug for AcceptInvitationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInvitationRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct AcceptInvitationResponse {
    pub accepted: bool,
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub role: WorkspaceRole,
}

pub(crate) fn generate_invite_token(workspace_id: WorkspaceId) -> String {
    let mut secret_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    format!(
        "{INVITE_TOKEN_PREFIX}{}_{}",
        workspace_id.as_uuid(),
        hex::encode(secret_bytes)
    )
}

pub(crate) fn parse_invite_token(raw: &str) -> Option<(WorkspaceId, [u8; 32])> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix(INVITE_TOKEN_PREFIX)?;
    let (ws_str, hex_secret) = rest.split_once('_')?;
    if ws_str.len() != 36 || hex_secret.len() != INVITE_SECRET_HEX_LEN {
        return None;
    }
    if !hex_secret
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let workspace_id = ws_str.parse::<WorkspaceId>().ok()?;
    let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
    Some((workspace_id, digest))
}

pub(crate) fn normalize_invite_email(raw: &str) -> Result<String, AppError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || !normalized.contains('@')
        || normalized
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invite email must be a valid email address",
        ));
    }
    Ok(normalized)
}
