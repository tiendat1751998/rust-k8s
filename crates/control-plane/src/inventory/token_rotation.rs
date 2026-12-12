//! Stage 3 M5 Zero-Downtime Dual-Hash Agent Token Grace Rotation (`/api/v1/hosts/{id}/rotate-token` & `/revoke-prev-token`).

#![deny(unsafe_code)]

use core::fmt;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::redactor::InStreamRedactor;
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, MAX_TOKEN_GRACE_SECS, MIN_TOKEN_GRACE_SECS,
    NodeId, RotateAgentTokenRequest, WorkspaceId,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_ROTATE_TOKEN, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole, sha256_hex};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::event_bus::publish_system_event;
use crate::http::ok_json;
use crate::inventory::tokens::generate_agent_token;
use crate::workloads::rbac_scope::RequestAuditCtx;

const DEFAULT_GRACE_SECS: u64 = 3_600;
const PUSH_ROTATE_TIMEOUT: Duration = Duration::from_secs(5);

const fn default_grace_secs() -> u64 {
    DEFAULT_GRACE_SECS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateHostTokenHttpRequest {
    #[serde(default = "default_grace_secs")]
    pub grace_secs: u64,
}

#[derive(Serialize)]
pub struct RotateHostTokenResponse {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub agent_token: String,
    pub grace_secs: u64,
    pub prev_token_expires_at: DateTime<Utc>,
    pub pushed_to_agent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_message: Option<String>,
}

impl fmt::Debug for RotateHostTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateHostTokenResponse")
            .field("node_id", &self.node_id)
            .field("workspace_id", &self.workspace_id)
            .field("agent_token", &"[REDACTED]")
            .field("grace_secs", &self.grace_secs)
            .field("prev_token_expires_at", &self.prev_token_expires_at)
            .field("pushed_to_agent", &self.pushed_to_agent)
            .finish()
    }
}

/// `POST /api/v1/hosts/{id}/rotate-token` (`admin`) — Issues a new edge agent token while keeping the
/// previous active token hash valid inside `prev_agent_token_hash` for `grace_secs` (`60..=86400s`),
/// enforcing `LES-012` Step-Up + 4-Eyes and pushing `AgentCommand::RotateAgentToken` post-commit.
#[tracing::instrument(skip(state, ctx, payload_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, raw_node_id = %raw_id))]
pub async fn rotate_host_token(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload_res: Result<Json<RotateHostTokenHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::HostsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    let target_binding = node_id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_ROTATE_TOKEN, &target_binding)),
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

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT hostname, agent_token_hash FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(node_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };
    let hostname: String = row.try_get("hostname")?;

    let approval_sha = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "grace_secs": payload.grace_secs,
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
        ACTION_HOST_ROTATE_TOKEN,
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

    let new_token = generate_agent_token(ctx.ws.workspace_id);
    let new_hash = sha256_hex(&new_token);
    let grace_expires_at = Utc::now() + ChronoDuration::seconds(grace_secs_i64);

    sqlx::query(
        "UPDATE nodes \
         SET prev_agent_token_hash = agent_token_hash, \
             prev_token_expires_at = $1, \
             agent_token_hash = $2, \
             updated_at = now() \
         WHERE id = $3 AND workspace_id = $4",
    )
    .bind(grace_expires_at)
    .bind(&new_hash)
    .bind(node_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_ROTATE_TOKEN, &target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "host.rotate_token",
            target_type: "node",
            target_id: &target_binding,
            metadata: json!({
                "hostname": hostname,
                "grace_secs": payload.grace_secs,
                "prev_token_expires_at": grace_expires_at,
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

    // Strictly post-commit: best-effort push new token to connected agent over encrypted tunnel.
    let cmd = AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
        new_token: SecretString::from(new_token.clone()),
        grace_secs: payload.grace_secs,
    });
    let (pushed_to_agent, push_message) = match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, PUSH_ROTATE_TIMEOUT)
        .await
    {
        Ok(AgentResponse::AgentTokenRotated(ack)) => (ack.applied, Some(ack.message)),
        Ok(AgentResponse::Error { message, .. }) => {
            (false, Some(InStreamRedactor::redact_str(&message)))
        }
        Ok(_) => (
            false,
            Some("unexpected tunnel response for RotateAgentToken".to_owned()),
        ),
        Err(err) => (false, Some(InStreamRedactor::redact_str(err.message()))),
    };

    Ok(ok_json(
        &ctx.req_id,
        RotateHostTokenResponse {
            node_id,
            workspace_id: ctx.ws.workspace_id,
            agent_token: new_token,
            grace_secs: payload.grace_secs,
            prev_token_expires_at: grace_expires_at,
            pushed_to_agent,
            push_message,
        },
    ))
}

/// `POST /api/v1/hosts/{id}/revoke-prev-token` (`admin`) — Immediately clears the rotated previous agent token hash.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, raw_node_id = %raw_id))]
pub async fn revoke_prev_host_token(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::HostsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    let target_binding = node_id.to_string();

    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("host.revoke_prev_token", &target_binding)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT prev_agent_token_hash FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(node_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };
    let prev_hash: Option<String> = row.try_get("prev_agent_token_hash")?;

    sqlx::query(
        "UPDATE nodes \
         SET prev_agent_token_hash = NULL, prev_token_expires_at = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(node_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("host.revoke_prev_token", &target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "host.revoke_prev_token",
            target_type: "node",
            target_id: &target_binding,
            metadata: json!({ "had_prev_token": prev_hash.is_some() }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    if let Some(revoked_hash) = prev_hash.as_deref() {
        if let Err(err) = state
            .tunnel_hub
            .disconnect_node_for_revoked_bearer_checked(ctx.ws.workspace_id, node_id, revoked_hash)
            .await
        {
            tracing::warn!(
                workspace_id = %ctx.ws.workspace_id,
                %node_id,
                error = ?err,
                "failed fencing active tunnel for revoked previous agent token"
            );
        }
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            crate::SystemEvent::AgentPrevTokenRevoked {
                workspace_id: ctx.ws.workspace_id,
                node_id,
                revoked_token_digest: revoked_hash.to_owned(),
            },
        )
        .await;
    }

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "node_id": node_id,
            "revoked": true,
            "had_prev_token": prev_hash.is_some(),
        }),
    ))
}
