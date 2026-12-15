//! Interactive Redis 8 6-Structure Deep Studio REST handlers (`/api/v1/hosts/{id}/db/redis/{keys,key,mutate,diagnostics}`).
//!
//! NEVER logs, serializes into audit metadata, or leaks `credentials`, `RedisMutateKey.value`, or `stream_fields` values.

#![forbid(unsafe_code)]

use core::fmt;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_REDIS_BROWSE_COUNT,
    DEFAULT_REDIS_SLOWLOG_COUNT, DbConnectionCredentials, DbEngine, DbTargetSpec, ErrorCode,
    MAX_REDIS_GET_ITEMS, NodeId, RedisBrowseKeysRequest, RedisGetKeyRequest,
    RedisInspectDiagnosticsRequest, RedisMutateAction, RedisMutateKeyRequest,
    RedisStreamMutationField,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_REDIS_MUTATE, canonical_payload_sha256};
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::consume_db_mandatory_gov_in_tx;
use crate::db_ops::pg_inspector::{
    DbConnWritePolicy, map_host_db_agent_err, resolve_host_db_target_and_creds,
};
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
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub list_offset: u64,
    #[serde(default)]
    pub field_pattern: Option<String>,
    #[serde(default)]
    pub stream_start: Option<String>,
    #[serde(default)]
    pub stream_end: Option<String>,
    #[serde(default)]
    pub stream_reverse: bool,
    #[serde(default)]
    pub zset_use_scan: bool,
}

impl fmt::Debug for HostRedisGetKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRedisGetKeyRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("key", &self.key)
            .field("max_items", &self.max_items)
            .field("cursor", &self.cursor)
            .field("list_offset", &self.list_offset)
            .field("field_pattern", &self.field_pattern)
            .field("stream_start", &self.stream_start)
            .field("stream_end", &self.stream_end)
            .field("stream_reverse", &self.stream_reverse)
            .field("zset_use_scan", &self.zset_use_scan)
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
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub count: Option<i64>,
    #[serde(default)]
    pub score: Option<String>,
    #[serde(default)]
    pub stream_id: Option<String>,
    #[serde(default)]
    pub stream_fields: Option<Vec<RedisStreamMutationField>>,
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
            .field("field", &self.field)
            .field("index", &self.index)
            .field("count", &self.count)
            .field("score", &self.score)
            .field("stream_id", &self.stream_id)
            .field(
                "stream_fields_count",
                &self.stream_fields.as_ref().map(Vec::len),
            )
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRedisDiagnosticsRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub slowlog_count: Option<u16>,
}

impl fmt::Debug for HostRedisDiagnosticsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRedisDiagnosticsRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("slowlog_count", &self.slowlog_count)
            .finish()
    }
}

/// Computes canonical `value_sha256` for `db_ops.redis.mutate` 4-Eyes approval payloads:
/// - `Xadd`: `sha256_hex(compact_json([["f1","v1"],...]))`
/// - value-bearing verbs (`Set|Hset|Lpush|Rpush|Lset|Lrem|Sadd|Srem|Zadd|Zrem`): `sha256_hex(value.as_bytes())`
/// - non-value verbs (`Delete|Expire|Persist|Hdel|Xdel`): `None`
pub fn compute_redis_mutate_value_sha256(
    action: RedisMutateAction,
    value: Option<&SecretString>,
    stream_fields: Option<&[RedisStreamMutationField]>,
) -> Result<Option<String>, AppError> {
    match action {
        RedisMutateAction::Xadd => {
            let Some(fields) = stream_fields else {
                return Ok(None);
            };
            let pairs: Vec<[&str; 2]> = fields
                .iter()
                .map(|entry| [entry.field.as_str(), entry.value.expose_secret()])
                .collect();
            let compact = serde_json::to_string(&pairs).map_err(|err| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("failed to serialize stream_fields for digest: {err}"),
                )
            })?;
            Ok(Some(hex::encode(Sha256::digest(compact.as_bytes()))))
        }
        RedisMutateAction::Set
        | RedisMutateAction::Hset
        | RedisMutateAction::Lpush
        | RedisMutateAction::Rpush
        | RedisMutateAction::Lset
        | RedisMutateAction::Lrem
        | RedisMutateAction::Sadd
        | RedisMutateAction::Srem
        | RedisMutateAction::Zadd
        | RedisMutateAction::Zrem => {
            Ok(value.map(|v| hex::encode(Sha256::digest(v.expose_secret().as_bytes()))))
        }
        RedisMutateAction::Delete
        | RedisMutateAction::Expire
        | RedisMutateAction::Persist
        | RedisMutateAction::Hdel
        | RedisMutateAction::Xdel => Ok(None),
    }
}

/// Builds the canonical 4-Eyes approval JSON payload for `ACTION_REDIS_MUTATE`:
/// - Legacy `Set|Delete|Expire`: exact 7-key `v10_db_redis_mutate_set` object (100% backward compatible).
/// - New 13 verbs: exact 12-key UTF-8 alphabetical object locking all mutation parameters.
#[allow(clippy::too_many_arguments)]
pub fn build_redis_mutate_approval_payload(
    node_id: NodeId,
    redis_db: Option<u8>,
    key: &str,
    action: RedisMutateAction,
    value_sha256: Option<&str>,
    ttl_secs: Option<u64>,
    target_sha256: &str,
    field: Option<&str>,
    index: Option<i64>,
    count: Option<i64>,
    score: Option<&str>,
    stream_id: Option<&str>,
) -> Value {
    if action.is_legacy_v10_action() {
        return json!({
            "action": action,
            "key": key,
            "node_id": node_id,
            "redis_db": redis_db,
            "target_sha256": target_sha256,
            "ttl_secs": ttl_secs,
            "value_sha256": value_sha256,
        });
    }
    let effective_count = if action == RedisMutateAction::Lrem {
        Some(count.unwrap_or(1))
    } else {
        None
    };
    let effective_stream_id = match action {
        RedisMutateAction::Xadd => Some(stream_id.unwrap_or("*")),
        RedisMutateAction::Xdel => stream_id,
        _ => None,
    };
    json!({
        "action": action,
        "count": effective_count,
        "field": field,
        "index": index,
        "key": key,
        "node_id": node_id,
        "redis_db": redis_db,
        "score": score,
        "stream_id": effective_stream_id,
        "target_sha256": target_sha256,
        "ttl_secs": Value::Null,
        "value_sha256": value_sha256,
    })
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
        DbConnWritePolicy::ReadOnlyAllowed,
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
        DbConnWritePolicy::ReadOnlyAllowed,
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
        cursor: req.cursor,
        list_offset: req.list_offset,
        field_pattern: req.field_pattern,
        stream_start: req.stream_start,
        stream_end: req.stream_end,
        stream_reverse: req.stream_reverse,
        zset_use_scan: req.zset_use_scan,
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
        DbConnWritePolicy::RequireReadWrite,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let value_sha256 = compute_redis_mutate_value_sha256(
        req.action,
        req.value.as_ref(),
        req.stream_fields.as_deref(),
    )?;
    let mut secrets_for_scrub: Vec<SecretString> = Vec::new();
    if let Some(ref val) = req.value {
        secrets_for_scrub.push(val.clone());
    }
    if let Some(ref fields) = req.stream_fields {
        for entry in fields {
            secrets_for_scrub.push(entry.value.clone());
        }
    }
    let redis_db = target.redis_db;
    let target_sha256 = crate::db_ops::compute_db_target_sha256(node_id, &target);
    let key_name = req.key.clone();
    let action = req.action;
    let ttl_secs = req.ttl_secs;
    let field_clone = req.field.clone();
    let index_val = req.index;
    let count_val = req.count;
    let score_clone = req.score.clone();
    let stream_id_clone = req.stream_id.clone();

    let wire = RedisMutateKeyRequest {
        target,
        credentials: credentials.clone(),
        key: req.key,
        action,
        value: req.value,
        ttl_secs,
        field: req.field,
        index: req.index,
        count: req.count,
        score: req.score,
        stream_id: req.stream_id,
        stream_fields: req.stream_fields,
    };
    wire.validate()?;

    let target_binding = format!("{node_id}:{key_name}");
    let approval_payload = build_redis_mutate_approval_payload(
        node_id,
        redis_db,
        &key_name,
        action,
        value_sha256.as_deref(),
        ttl_secs,
        &target_sha256,
        field_clone.as_deref(),
        index_val,
        count_val,
        score_clone.as_deref(),
        stream_id_clone.as_deref(),
    );
    let payload_sha = canonical_payload_sha256(&approval_payload);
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
                        "field": field_clone,
                        "stream_entry_id": res.stream_entry_id,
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
            let mut scrubbed_msg = message;
            for sec in &secrets_for_scrub {
                let s = sec.expose_secret();
                if s.len() >= crate::db_ops::MIN_SCRUB_LEN && scrubbed_msg.contains(s) {
                    scrubbed_msg = scrubbed_msg.replace(s, "[REDACTED]");
                }
            }
            Err(map_host_db_agent_err(
                code,
                &scrubbed_msg,
                Some(&credentials),
            ))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/redis/diagnostics` (`viewer+`, `Capability::RedisRead`, uniform 403 IAM).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_redis_diagnostics(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostRedisDiagnosticsRequest>, JsonRejection>,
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
        DbConnWritePolicy::ReadOnlyAllowed,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let slowlog_count = req.slowlog_count.unwrap_or(DEFAULT_REDIS_SLOWLOG_COUNT);
    let wire = RedisInspectDiagnosticsRequest {
        target,
        credentials: credentials.clone(),
        slowlog_count,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::RedisInspectDiagnostics(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::RedisDiagnostics(res) => Ok(ok_json(&ctx.req_id, *res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}
