//! Workspace-scoped API key lifecycle handlers (`GET`, `POST`, `DELETE /api/v1/auth/api-keys`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    Capability, ErrorCode, IpCidr, MAX_TOKEN_GRACE_SECS, MIN_TOKEN_GRACE_SECS, UserId, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::types::ipnet::IpNet;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_APIKEY_CREATE, ACTION_APIKEY_ROTATE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, generate_opaque_token, sha256_hex,
};
use crate::automation::load_effective_workspace_policy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_API_KEY_LIST: i64 = 100;
const MAX_LABEL_LEN: usize = 128;
const MAX_ALLOWED_CIDRS: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApiKeyRequest {
    pub label: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub max_role: Option<WorkspaceRole>,
    #[serde(default)]
    pub allowed_cidrs: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct ApiKeySummary {
    pub id: Uuid,
    pub label: String,
    pub user_id: UserId,
    pub workspace_id: WorkspaceId,
    pub key_preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_role: Option<WorkspaceRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_cidrs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotated_from_id: Option<Uuid>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct CreatedApiKeyResponse {
    pub id: Uuid,
    pub label: String,
    pub api_key: String,
    pub workspace_id: WorkspaceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_role: Option<WorkspaceRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_cidrs: Option<Vec<String>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl core::fmt::Debug for CreatedApiKeyResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CreatedApiKeyResponse")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("api_key", &"[REDACTED]")
            .field("workspace_id", &self.workspace_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `GET /api/v1/auth/api-keys` (`admin`) — Lists masked workspace-scoped API keys.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_api_keys(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;

    let rows = sqlx::query(
        "SELECT id, user_id, workspace_id, token_hash, label, max_role, allowed_cidrs, \
                rotated_from_id, last_used_at, expires_at, revoked_at, created_at \
         FROM auth_sessions \
         WHERE workspace_id = $1 AND token_kind = 'api_key' \
         ORDER BY created_at DESC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_API_KEY_LIST)
    .fetch_all(&state.pool)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let token_hash: String = row.try_get("token_hash")?;
        let suffix = token_hash.get(..6).unwrap_or("000000");
        let max_role = row
            .try_get::<Option<String>, _>("max_role")?
            .map(|r| WorkspaceRole::from_db_str(&r))
            .transpose()?;
        let allowed_cidrs = row
            .try_get::<Option<Vec<IpNet>>, _>("allowed_cidrs")?
            .map(|nets| nets.into_iter().map(|n| n.to_string()).collect());
        items.push(ApiKeySummary {
            id: row.try_get("id")?,
            label: row
                .try_get::<Option<String>, _>("label")?
                .unwrap_or_else(|| "unnamed-key".to_owned()),
            user_id: UserId::from_uuid(row.try_get("user_id")?),
            workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
            key_preview: format!("k8s_••••{suffix}"),
            max_role,
            allowed_cidrs,
            rotated_from_id: row.try_get("rotated_from_id")?,
            last_used_at: row.try_get("last_used_at")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        });
    }

    Ok(ok_json(&req_id, items))
}

/// `POST /api/v1/auth/api-keys` (`admin` + interactive session + Step-Up + 4-Eyes) — Issues a workspace-scoped API key, returning raw secret once.
#[tracing::instrument(skip(state, ctx, payload_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_api_key(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload_res: Result<Json<CreateApiKeyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    if ctx.auth.session_id.is_none() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "interactive user session required to create API keys",
        ));
    }
    let payload = map_json_rejection(payload_res)?;

    let label = payload.label.trim();
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "API key label must be between 1 and 128 characters",
        ));
    }

    let (allowed_nets, allowed_strs): (Option<Vec<IpNet>>, Option<Vec<String>>) =
        match payload.allowed_cidrs {
            None => (None, None),
            Some(list) if list.is_empty() => (None, None),
            Some(list) => {
                if list.len() > MAX_ALLOWED_CIDRS {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("allowed_cidrs accepts at most {MAX_ALLOWED_CIDRS} entries"),
                    ));
                }
                let mut nets = Vec::with_capacity(list.len());
                let mut strs = Vec::with_capacity(list.len());
                for raw in list {
                    let parsed = IpCidr::parse(&raw)
                        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
                    let net = IpNet::new(parsed.addr, parsed.prefix_len).map_err(|err| {
                        AppError::new(ErrorCode::InvalidInput, format!("invalid CIDR: {err}"))
                    })?;
                    strs.push(net.to_string());
                    nets.push(net);
                }
                strs.sort();
                strs.dedup();
                (Some(nets), Some(strs))
            }
        };

    let policy =
        load_effective_workspace_policy(&state.pool, &state.config, ctx.ws.workspace_id).await?;
    let max_days = state.config.auth.api_key_max_ttl_days.max(1);
    let default_days = policy.api_key_default_ttl_days.clamp(1, max_days);
    let now = Utc::now();
    let max_expiry = now + ChronoDuration::days(max_days);
    let expires_at = payload
        .expires_at
        .unwrap_or_else(|| now + ChronoDuration::days(default_days));
    if expires_at <= now || expires_at > max_expiry {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("API key expires_at must be in the future and at most {max_days} days out"),
        ));
    }

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_APIKEY_CREATE, label)),
    )
    .await?;

    let max_role_str = payload.max_role.map(WorkspaceRole::as_str);
    let approval_sha = canonical_payload_sha256(&serde_json::json!({
        "label": label,
        "expires_at": payload.expires_at.map(|ts| ts.to_rfc3339()),
        "max_role": max_role_str,
        "allowed_cidrs": allowed_strs,
    }));

    let raw_key = generate_opaque_token("k8s_");
    let token_hash = sha256_hex(&raw_key);
    let key_id = Uuid::new_v4();

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_APIKEY_CREATE,
        label,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "create_api_key 4-eyes rollback failed");
            }
            return Err(err);
        }
    };
    let step_up = match StepUpVerified::consume_with_governance_in_tx(
        &mut tx,
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_APIKEY_CREATE, label)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "create_api_key step-up rollback failed");
            }
            return Err(err);
        }
    };

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, label, max_role, allowed_cidrs, expires_at) \
         VALUES ($1, $2, $3, 'api_key', $4, $5, $6, $7, $8) \
         RETURNING created_at",
    )
    .bind(key_id)
    .bind(ctx.auth.user_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(label)
    .bind(max_role_str)
    .bind(allowed_nets.as_deref())
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "auth.api_key.created",
            target_type: "api_key",
            target_id: &key_id.to_string(),
            metadata: serde_json::json!({
                "label": label,
                "max_role": max_role_str,
                "allowed_cidrs": allowed_strs,
                "expires_at": expires_at,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        ok_json(
            &ctx.req_id,
            CreatedApiKeyResponse {
                id: key_id,
                label: label.to_owned(),
                api_key: raw_key,
                workspace_id: ctx.ws.workspace_id,
                max_role: payload.max_role,
                allowed_cidrs: allowed_strs,
                expires_at,
                created_at,
            },
        ),
    ))
}

/// `DELETE /api/v1/auth/api-keys/{id}` (`admin`) — Revokes a workspace-scoped API key.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, key_id = %id))]
pub async fn revoke_api_key(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing: Option<(Uuid, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT user_id, revoked_at FROM auth_sessions \
         WHERE id = $1 AND workspace_id = $2 AND token_kind = 'api_key' \
         FOR UPDATE",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some((key_owner_raw, revoked_at)) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "API key not found"));
    };
    let key_owner_uid = UserId::from_uuid(key_owner_raw);

    let revoked_session_id: Option<Uuid> = if revoked_at.is_none() {
        let updated_id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE id = $1 AND revoked_at IS NULL \
             RETURNING id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ws.workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: false,
                action: "auth.api_key.revoked",
                target_type: "api_key",
                target_id: &id.to_string(),
                metadata: serde_json::json!({}),
                ip_addr,
            },
        )
        .await?;
        updated_id
    } else {
        None
    };
    tx.commit().await?;

    if let Some(revoked_id) = revoked_session_id {
        state
            .active_ws
            .cancel_session(key_owner_uid, Some(revoked_id));
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            crate::SystemEvent::AuthSessionRevoked {
                user_id: key_owner_uid,
                session_id: Some(revoked_id),
            },
        )
        .await;
    }

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": id, "revoked": true }),
    ))
}

const DEFAULT_APIKEY_ROTATE_GRACE_SECS: u64 = 3_600;

const fn default_apikey_grace_secs() -> u64 {
    DEFAULT_APIKEY_ROTATE_GRACE_SECS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateApiKeyRequest {
    #[serde(default = "default_apikey_grace_secs")]
    pub grace_secs: u64,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct RotatedApiKeyResponse {
    pub id: Uuid,
    pub rotated_from_id: Uuid,
    pub label: String,
    pub api_key: String,
    pub workspace_id: WorkspaceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_role: Option<WorkspaceRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_cidrs: Option<Vec<String>>,
    pub grace_secs: u64,
    pub grace_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl core::fmt::Debug for RotatedApiKeyResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotatedApiKeyResponse")
            .field("id", &self.id)
            .field("rotated_from_id", &self.rotated_from_id)
            .field("label", &self.label)
            .field("api_key", &"[REDACTED]")
            .field("workspace_id", &self.workspace_id)
            .field("grace_expires_at", &self.grace_expires_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /api/v1/auth/api-keys/{id}/rotate` (`admin`) — Issues a rotated successor API key while
/// capping the predecessor key's validity to `now + grace_secs` (`60..=86400s`), enforcing `LES-012`
/// Step-Up (`apikey.rotate`) and 4-Eyes (`ACTION_APIKEY_ROTATE`).
#[tracing::instrument(skip(state, ctx, payload_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, key_id = %id))]
pub async fn rotate_api_key(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload_res: Result<Json<RotateApiKeyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let target_binding = id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_APIKEY_ROTATE, &target_binding)),
    )
    .await?;

    let payload = map_json_rejection(payload_res)?;
    if !(MIN_TOKEN_GRACE_SECS..=MAX_TOKEN_GRACE_SECS).contains(&payload.grace_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("grace_secs must be between {MIN_TOKEN_GRACE_SECS} and {MAX_TOKEN_GRACE_SECS}"),
        ));
    }
    let grace_secs_i64 = i64::try_from(payload.grace_secs)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid grace_secs"))?;

    let policy =
        load_effective_workspace_policy(&state.pool, &state.config, ctx.ws.workspace_id).await?;
    let max_days = state.config.auth.api_key_max_ttl_days.max(1);
    let default_days = policy.api_key_default_ttl_days.clamp(1, max_days);
    let now = Utc::now();
    let max_expiry = now + ChronoDuration::days(max_days);
    let new_expires_at = payload
        .expires_at
        .unwrap_or_else(|| now + ChronoDuration::days(default_days));
    if new_expires_at <= now || new_expires_at > max_expiry {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("API key expires_at must be in the future and at most {max_days} days out"),
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT user_id, label, max_role, allowed_cidrs, expires_at, revoked_at \
         FROM auth_sessions \
         WHERE id = $1 AND workspace_id = $2 AND user_id = $3 AND token_kind = 'api_key' \
         FOR UPDATE",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(ctx.auth.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "API key not found"));
    };

    let old_owner_uid = UserId::from_uuid(row.try_get("user_id")?);
    let old_label: Option<String> = row.try_get("label")?;
    let max_role_raw: Option<String> = row.try_get("max_role")?;
    let allowed_nets: Option<Vec<IpNet>> = row.try_get("allowed_cidrs")?;
    let old_expires_at: DateTime<Utc> = row.try_get("expires_at")?;
    let old_revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;

    if old_revoked_at.is_some() || old_expires_at <= now {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cannot rotate an already revoked or expired API key",
        ));
    }

    let approval_sha = canonical_payload_sha256(&serde_json::json!({
        "api_key_id": id,
        "grace_secs": payload.grace_secs,
        "expires_at": payload.expires_at.map(|ts| ts.to_rfc3339()),
    }));
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_APIKEY_ROTATE,
        &target_binding,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let new_key_id = Uuid::new_v4();
    let raw_key = generate_opaque_token("k8s_");
    let token_hash = sha256_hex(&raw_key);
    let grace_deadline = now + ChronoDuration::seconds(grace_secs_i64);
    let grace_expires_at = old_expires_at.min(grace_deadline);
    let label = old_label.unwrap_or_else(|| "rotated-key".to_owned());
    let max_role = match max_role_raw.as_deref() {
        Some(raw) => Some(raw.parse::<WorkspaceRole>()?),
        None => None,
    };

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, label, max_role, allowed_cidrs, \
          expires_at, rotated_from_id) \
         VALUES ($1, $2, $3, 'api_key', $4, $5, $6, $7, $8, $9) \
         RETURNING created_at",
    )
    .bind(new_key_id)
    .bind(old_owner_uid.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(&label)
    .bind(max_role_raw.as_deref())
    .bind(allowed_nets.as_deref())
    .bind(new_expires_at)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE auth_sessions SET expires_at = LEAST(expires_at, $1) \
         WHERE id = $2 AND workspace_id = $3 AND token_kind = 'api_key'",
    )
    .bind(grace_deadline)
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_APIKEY_ROTATE, &target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let allowed_strs: Option<Vec<String>> =
        allowed_nets.map(|nets| nets.iter().map(ToString::to_string).collect());

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "apikey.rotate",
            target_type: "api_key",
            target_id: &target_binding,
            metadata: serde_json::json!({
                "new_key_id": new_key_id,
                "grace_secs": payload.grace_secs,
                "grace_expires_at": grace_expires_at,
                "new_expires_at": new_expires_at,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        RotatedApiKeyResponse {
            id: new_key_id,
            rotated_from_id: id,
            label,
            api_key: raw_key,
            workspace_id: ctx.ws.workspace_id,
            max_role,
            allowed_cidrs: allowed_strs,
            grace_secs: payload.grace_secs,
            grace_expires_at,
            expires_at: new_expires_at,
            created_at,
        },
    ))
}
