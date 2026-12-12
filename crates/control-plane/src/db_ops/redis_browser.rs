//! Interactive Redis 8 Workbench REST handlers (`/api/v1/hosts/{id}/db/redis/{keys,key,mutate}`).
//!
//! NEVER logs, serializes into audit metadata, or leaks `credentials` or `RedisMutateKey.value`.

#![forbid(unsafe_code)]

use core::fmt;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_REDIS_BROWSE_COUNT, DbConnectionCredentials,
    DbEngine, DbTargetSpec, MAX_REDIS_GET_ITEMS, NodeId, RedisBrowseKeysRequest,
    RedisGetKeyRequest, RedisMutateAction, RedisMutateKeyRequest,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_REDIS_MUTATE, canonical_payload_sha256};
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::consume_db_mandatory_gov_in_tx;
use crate::db_ops::pg_inspector::{map_host_db_agent_err, resolve_host_db_target_and_creds};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

fn default_match_pattern() -> String {
    "*".to_owned()
}

const fn default_browse_count() -> u16 {
    DEFAULT_REDIS_BROWSE_COUNT
}

const fn default_max_items() -> u16 {
    MAX_REDIS_GET_ITEMS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRedisBrowseKeysRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub cursor: u64,
    #[serde(default = "default_match_pattern")]
    pub pattern: String,
    #[serde(default = "default_browse_count")]
    pub count: u16,
}

impl fmt::Debug for HostRedisBrowseKeysRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRedisBrowseKeysRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("cursor", &self.cursor)
            .field("pattern", &self.pattern)
            .field("count", &self.count)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRedisGetKeyRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub key: String,
    #[serde(default = "default_max_items")]
    pub max_items: u16,
}

impl fmt::Debug for HostRedisGetKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRedisGetKeyRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("key", &self.key)
            .field("max_items", &self.max_items)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRedisMutateKeyRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub key: String,
    pub action: RedisMutateAction,
    #[serde(default)]
    pub value: Option<SecretString>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

impl fmt::Debug for HostRedisMutateKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRedisMutateKeyRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("key", &self.key)
            .field("action", &self.action)
            .field("has_value", &self.value.is_some())
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// `POST /api/v1/hosts/{id}/db/redis/keys` (`viewer+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn browse_redis_keys(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostRedisBrowseKeysRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::RedisRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Redis,
        Capability::RedisRead,
        WorkspaceRole::Viewer,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = RedisBrowseKeysRequest {
        target,
        credentials: credentials.clone(),
        cursor: req.cursor,
        pattern: req.pattern,
        count: req.count,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::RedisBrowseKeys(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::RedisKeysBrowsed(res) => Ok(ok_json(&ctx.req_id, res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/redis/key` (`viewer+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn get_redis_key(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostRedisGetKeyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::RedisRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Redis,
        Capability::RedisRead,
        WorkspaceRole::Viewer,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = RedisGetKeyRequest {
        target,
        credentials: credentials.clone(),
        key: req.key,
        max_items: req.max_items,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::RedisGetKey(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::RedisKeyValue(res) => Ok(ok_json(&ctx.req_id, *res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/redis/mutate` (`admin` + Step-Up + 4-Eyes + audit; NEVER logs `value`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn mutate_redis_key(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostRedisMutateKeyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::RedisWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Redis,
        Capability::RedisWrite,
        WorkspaceRole::Admin,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let value_sha256 = req
        .value
        .as_ref()
        .map(|v| hex::encode(Sha256::digest(v.expose_secret().as_bytes())));
    let value_for_scrub = req.value.clone();
    let redis_db = target.redis_db;
    let target_sha256 = crate::db_ops::compute_db_target_sha256(node_id, &target);
    let key_name = req.key.clone();
    let action = req.action;
    let ttl_secs = req.ttl_secs;

    let wire = RedisMutateKeyRequest {
        target,
        credentials: credentials.clone(),
        key: req.key,
        action,
        value: req.value,
        ttl_secs,
    };
    wire.validate()?;

    let target_binding = format!("{node_id}:{key_name}");
    let payload_sha = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "redis_db": redis_db,
        "key": &key_name,
        "action": action,
        "value_sha256": &value_sha256,
        "ttl_secs": ttl_secs,
        "target_sha256": &target_sha256,
    }));
    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (step_up_used, approval_audit) = match consume_db_mandatory_gov_in_tx(
        &mut tx1,
        &state,
        &ctx,
        ACTION_REDIS_MUTATE,
        &target_binding,
        &payload_sha,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };
    let gov_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx1, state.audit_chain_key.as_bytes())
        .await?;
    tx1.commit().await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::RedisMutateKey(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::RedisKeyMutated(res) => {
            let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ctx.ws.workspace_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: step_up_used,
                    action: "db.redis.mutated",
                    target_type: "host_redis",
                    target_id: &target_binding,
                    metadata: json!({
                        "node_id": node_id,
                        "redis_db": redis_db,
                        "key": res.key,
                        "action": res.action,
                        "applied": res.applied,
                        "affected_count": res.affected_count,
                        "ttl_secs": res.ttl_secs,
                        "value_sha256": value_sha256,
                        "governance_mode": gov_mode.as_str(),
                    }),
                    ip_addr: ctx.ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Ok(ok_json(&ctx.req_id, res))
        }
        AgentResponse::Error { code, message } => {
            let scrubbed_msg = match value_for_scrub
                .as_ref()
                .map(|s| s.expose_secret())
                .filter(|s| !s.is_empty())
            {
                Some(secret_val) => message.replace(secret_val, "[REDACTED]"),
                None => message,
            };
            Err(map_host_db_agent_err(
                code,
                &scrubbed_msg,
                Some(&credentials),
            ))
        }
        other => Err(unexpected_resp_err(other)),
    }
}
