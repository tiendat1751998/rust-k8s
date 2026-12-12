//! PostgreSQL streaming replication HA topology, lag inspection, and 4-Eyes standby promotion (`M6-A`).

use std::collections::HashSet;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::pg_ha::{
    InspectPgReplicationRequest, MAX_PG_PROMOTE_WAIT_SECS, MAX_PG_REPLICAS,
    MIN_PG_PROMOTE_WAIT_SECS, PgReplicationSnapshot, PromotePgStandbyRequest, validate_pg_data_dir,
    validate_pg_dsn_secret_ref,
};
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, InStreamRedactor, IncidentId, NodeId,
    SecretRefName, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_PG_PROMOTE, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::event_bus::publish_system_event;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const ACTION_PG_CREATE_CLUSTER: &str = "pg.create_cluster";
const ACTION_PG_UPDATE_CLUSTER: &str = "pg.update_cluster";
const ACTION_PG_DELETE_CLUSTER: &str = "pg.delete_cluster";
const DEFAULT_MAX_LAG_BYTES: i64 = 16_777_216;
const DEFAULT_PROMOTE_WAIT_SECS: u16 = 30;
const LOCK_LEASE_BUFFER_SECS: i64 = 30;
const PROMOTE_RPC_BUFFER_SECS: u64 = 20;
const MAX_STORED_ERROR_CHARS: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct PgHaClusterDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub primary_node_id: NodeId,
    pub primary_hostname: String,
    pub standby_node_ids: Vec<NodeId>,
    pub dsn_secret_ref: String,
    pub pg_data_dir: Option<String>,
    pub max_lag_bytes: i64,
    pub status: String,
    pub last_telemetry: Option<serde_json::Value>,
    pub last_error: Option<String>,
    pub locked_until: Option<DateTime<Utc>>,
    pub checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePgHaClusterRequest {
    pub name: String,
    pub primary_node_id: NodeId,
    #[serde(default)]
    pub standby_node_ids: Vec<NodeId>,
    pub dsn_secret_ref: String,
    #[serde(default)]
    pub pg_data_dir: Option<String>,
    #[serde(default = "default_max_lag_bytes")]
    pub max_lag_bytes: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePgHaClusterRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub primary_node_id: Option<NodeId>,
    #[serde(default)]
    pub standby_node_ids: Option<Vec<NodeId>>,
    #[serde(default)]
    pub dsn_secret_ref: Option<String>,
    #[serde(default)]
    pub pg_data_dir: Option<String>,
    #[serde(default)]
    pub max_lag_bytes: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PromotePgHaClusterRequest {
    pub standby_node_id: NodeId,
    #[serde(default = "default_promote_wait_secs")]
    pub wait_secs: u16,
}

const fn default_max_lag_bytes() -> i64 {
    DEFAULT_MAX_LAG_BYTES
}

const fn default_promote_wait_secs() -> u16 {
    DEFAULT_PROMOTE_WAIT_SECS
}

fn validate_cluster_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cluster name must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_topology(
    primary_node_id: NodeId,
    standby_node_ids: &[NodeId],
    dsn_secret_ref: &str,
    pg_data_dir: Option<&str>,
    max_lag_bytes: i64,
) -> Result<(SecretRefName, Option<String>, Vec<NodeId>), AppError> {
    let parsed_secret_ref = SecretRefName::parse(dsn_secret_ref).map_err(AppError::from)?;
    validate_pg_dsn_secret_ref(&parsed_secret_ref).map_err(AppError::from)?;
    let normalized_dir = pg_data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    validate_pg_data_dir(normalized_dir.as_deref()).map_err(AppError::from)?;
    if max_lag_bytes < 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "max_lag_bytes must be >= 0",
        ));
    }
    if standby_node_ids.len() > MAX_PG_REPLICAS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("standby_node_ids exceeds limit of {MAX_PG_REPLICAS}"),
        ));
    }
    let mut seen = HashSet::with_capacity(standby_node_ids.len() + 1);
    seen.insert(primary_node_id);
    let mut deduped = Vec::with_capacity(standby_node_ids.len());
    for &node_id in standby_node_ids {
        if node_id == primary_node_id {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "primary_node_id must not appear in standby_node_ids",
            ));
        }
        if !seen.insert(node_id) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "standby_node_ids contains duplicate node IDs",
            ));
        }
        deduped.push(node_id);
    }
    Ok((parsed_secret_ref, normalized_dir, deduped))
}

fn scrub_truncated_error(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    let mut out: String = scrubbed.chars().take(MAX_STORED_ERROR_CHARS).collect();
    if out.is_empty() {
        out.push_str("unknown error");
    }
    out
}

async fn verify_nodes_owned_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    primary_node_id: NodeId,
    standby_node_ids: &[NodeId],
) -> Result<(), AppError> {
    let mut ids = Vec::with_capacity(standby_node_ids.len() + 1);
    ids.push(primary_node_id.as_uuid());
    for nid in standby_node_ids {
        ids.push(nid.as_uuid());
    }
    let found_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM nodes WHERE workspace_id = $1 AND id = ANY($2)")
            .bind(workspace_id.as_uuid())
            .bind(&ids)
            .fetch_one(&mut **tx)
            .await?;

    if usize::try_from(found_count).unwrap_or(0) != ids.len() {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "one or more PG HA nodes were not found in this workspace",
        ));
    }
    Ok(())
}

fn map_pg_ha_row(row: &sqlx::postgres::PgRow) -> Result<PgHaClusterDto, AppError> {
    let standbys: sqlx::types::Json<Vec<NodeId>> = row.try_get("standby_node_ids")?;
    let last_telemetry: Option<sqlx::types::Json<serde_json::Value>> =
        row.try_get("last_telemetry")?;
    Ok(PgHaClusterDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        primary_node_id: NodeId::from_uuid(row.try_get("primary_node_id")?),
        primary_hostname: row.try_get("primary_hostname")?,
        standby_node_ids: standbys.0,
        dsn_secret_ref: row.try_get("dsn_secret_ref")?,
        pg_data_dir: row.try_get("pg_data_dir")?,
        max_lag_bytes: row.try_get("max_lag_bytes")?,
        status: row.try_get("status")?,
        last_telemetry: last_telemetry.map(|j| j.0),
        last_error: row.try_get("last_error")?,
        locked_until: row.try_get("locked_until")?,
        checked_at: row.try_get("checked_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn fetch_cluster_dto_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    cluster_id: Uuid,
) -> Result<Option<PgHaClusterDto>, AppError> {
    let row = sqlx::query(
        "SELECT c.id, c.workspace_id, c.name, c.primary_node_id, n.hostname AS primary_hostname, \
                c.standby_node_ids, c.dsn_secret_ref, c.pg_data_dir, c.max_lag_bytes, c.status, \
                c.last_telemetry, c.last_error, c.locked_until, c.checked_at, c.created_at, c.updated_at \
         FROM pg_ha_clusters c \
         JOIN nodes n ON n.id = c.primary_node_id \
         WHERE c.id = $1 AND c.workspace_id = $2",
    )
    .bind(cluster_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;

    row.as_ref().map(map_pg_ha_row).transpose()
}

/// `GET /api/v1/hosts/pg-ha` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_pg_ha_clusters(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT c.id, c.workspace_id, c.name, c.primary_node_id, n.hostname AS primary_hostname, \
                n.cluster_id AS primary_cluster_id, \
                c.standby_node_ids, c.dsn_secret_ref, c.pg_data_dir, c.max_lag_bytes, c.status, \
                c.last_telemetry, c.last_error, c.locked_until, c.checked_at, c.created_at, c.updated_at \
         FROM pg_ha_clusters c \
         JOIN nodes n ON n.id = c.primary_node_id \
         WHERE c.workspace_id = $1 \
         ORDER BY c.created_at DESC, c.id DESC \
         LIMIT 200",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let dto = map_pg_ha_row(row)?;
        let primary_cluster = row
            .try_get::<Option<Uuid>, _>("primary_cluster_id")?
            .map(common::ClusterId::from_uuid);
        if policy.allows(
            Capability::PostgresRead,
            PolicyResource::Node {
                node_id: dto.primary_node_id,
                cluster_id: primary_cluster,
            },
            WorkspaceRole::Viewer,
        ) {
            out.push(dto);
        }
    }
    Ok(ok_json(&req_id, out))
}

/// `GET /api/v1/hosts/pg-ha/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %id))]
pub async fn get_pg_ha_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let dto = fetch_cluster_dto_in_tx(&mut tx, ws.workspace_id, id).await?;
    tx.commit().await?;
    let Some(dto) = dto else {
        if !policy.allows(
            Capability::PostgresRead,
            PolicyResource::Workspace,
            WorkspaceRole::Viewer,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for PG HA cluster",
            ));
        }
        return Err(AppError::new(
            ErrorCode::NotFound,
            "PG HA cluster not found",
        ));
    };
    policy
        .require_node_lookup(
            &state,
            Capability::PostgresRead,
            dto.primary_node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    Ok(ok_json(&req_id, dto))
}

/// `POST /api/v1/hosts/pg-ha` (`postgres:write` / `admin` + Step-Up `pg.create_cluster`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_pg_ha_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreatePgHaClusterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let name = validate_cluster_name(&req.name)?;
    let (dsn_secret_ref, pg_data_dir, standby_node_ids) = validate_topology(
        req.primary_node_id,
        &req.standby_node_ids,
        &req.dsn_secret_ref,
        req.pg_data_dir.as_deref(),
        req.max_lag_bytes,
    )?;

    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_CREATE_CLUSTER, &name)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    verify_nodes_owned_in_tx(
        &mut tx,
        ws.workspace_id,
        req.primary_node_id,
        &standby_node_ids,
    )
    .await?;

    let cluster_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pg_ha_clusters \
         (workspace_id, name, primary_node_id, standby_node_ids, dsn_secret_ref, pg_data_dir, max_lag_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING id",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&name)
    .bind(req.primary_node_id.as_uuid())
    .bind(sqlx::types::Json(&standby_node_ids))
    .bind(dsn_secret_ref.as_str())
    .bind(pg_data_dir.as_deref())
    .bind(req.max_lag_bytes)
    .fetch_one(&mut *tx)
    .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_CREATE_CLUSTER, &name)),
    )
    .await?;

    let dto = fetch_cluster_dto_in_tx(&mut tx, ws.workspace_id, cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InternalError,
                "newly created PG HA cluster missing",
            )
        })?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "pg_ha.created",
            target_type: "pg_ha_cluster",
            target_id: &cluster_id.to_string(),
            metadata: json!({
                "name": dto.name,
                "primary_node_id": dto.primary_node_id,
                "standby_node_ids": dto.standby_node_ids,
                "max_lag_bytes": dto.max_lag_bytes,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PUT /api/v1/hosts/pg-ha/{id}` (`admin` + Step-Up `pg.update_cluster`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %id))]
pub async fn update_pg_ha_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdatePgHaClusterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let cluster_id_str = id.to_string();

    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_UPDATE_CLUSTER, &cluster_id_str)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT name, primary_node_id, standby_node_ids, dsn_secret_ref, pg_data_dir, max_lag_bytes, locked_until \
         FROM pg_ha_clusters \
         WHERE id = $1 AND workspace_id = $2 \
         FOR UPDATE",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

    let locked_until: Option<DateTime<Utc>> = row.try_get("locked_until")?;
    if locked_until.is_some_and(|until| until > Utc::now()) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "PG HA cluster is locked during failover",
        ));
    }

    let cur_name: String = row.try_get("name")?;
    let cur_primary = NodeId::from_uuid(row.try_get("primary_node_id")?);
    let cur_standbys: sqlx::types::Json<Vec<NodeId>> = row.try_get("standby_node_ids")?;
    let cur_dsn: String = row.try_get("dsn_secret_ref")?;
    let cur_dir: Option<String> = row.try_get("pg_data_dir")?;
    let cur_lag: i64 = row.try_get("max_lag_bytes")?;

    let next_name = match req.name.as_deref() {
        Some(n) => validate_cluster_name(n)?,
        None => cur_name,
    };
    let next_primary = req.primary_node_id.unwrap_or(cur_primary);
    let next_standbys_raw = req.standby_node_ids.unwrap_or(cur_standbys.0);
    let next_dsn_raw = req.dsn_secret_ref.unwrap_or(cur_dsn);
    let next_dir_raw = req.pg_data_dir.or(cur_dir);
    let next_lag = req.max_lag_bytes.unwrap_or(cur_lag);

    let (next_dsn, next_dir, next_standbys) = validate_topology(
        next_primary,
        &next_standbys_raw,
        &next_dsn_raw,
        next_dir_raw.as_deref(),
        next_lag,
    )?;
    verify_nodes_owned_in_tx(&mut tx, ws.workspace_id, next_primary, &next_standbys).await?;

    sqlx::query(
        "UPDATE pg_ha_clusters \
         SET name = $3, primary_node_id = $4, standby_node_ids = $5, dsn_secret_ref = $6, \
             pg_data_dir = $7, max_lag_bytes = $8, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .bind(&next_name)
    .bind(next_primary.as_uuid())
    .bind(sqlx::types::Json(&next_standbys))
    .bind(next_dsn.as_str())
    .bind(next_dir.as_deref())
    .bind(next_lag)
    .execute(&mut *tx)
    .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_UPDATE_CLUSTER, &cluster_id_str)),
    )
    .await?;

    let dto = fetch_cluster_dto_in_tx(&mut tx, ws.workspace_id, id)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "pg_ha.updated",
            target_type: "pg_ha_cluster",
            target_id: &cluster_id_str,
            metadata: json!({
                "name": dto.name,
                "primary_node_id": dto.primary_node_id,
                "standby_node_ids": dto.standby_node_ids,
                "max_lag_bytes": dto.max_lag_bytes,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/hosts/pg-ha/{id}` (`admin` + Step-Up `pg.delete_cluster`; rejects `409 Conflict` if `locked_until` active).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %id))]
pub async fn delete_pg_ha_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let cluster_id_str = id.to_string();

    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_DELETE_CLUSTER, &cluster_id_str)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT name, locked_until FROM pg_ha_clusters \
         WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

    let locked_until: Option<DateTime<Utc>> = row.try_get("locked_until")?;
    if locked_until.is_some_and(|until| until > Utc::now()) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "PG HA cluster failover is currently in progress",
        ));
    }
    let name: String = row.try_get("name")?;

    sqlx::query("DELETE FROM pg_ha_clusters WHERE id = $1 AND workspace_id = $2")
        .bind(id)
        .bind(ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_DELETE_CLUSTER, &cluster_id_str)),
    )
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "pg_ha.deleted",
            target_type: "pg_ha_cluster",
            target_id: &cluster_id_str,
            metadata: json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, json!({ "deleted": true, "id": id })))
}

fn snapshot_max_lag_bytes(snap: &PgReplicationSnapshot) -> i64 {
    let mut max_lag = snap.replay_lag_bytes;
    for peer in &snap.replicas {
        if peer.replay_lag_bytes > max_lag {
            max_lag = peer.replay_lag_bytes;
        }
    }
    max_lag.max(0)
}

struct PgHaIncidentAlert<'a> {
    workspace_id: WorkspaceId,
    node_id: NodeId,
    fingerprint: &'a str,
    severity: AlertSeverity,
    title: &'a str,
    summary: &'a str,
    now: DateTime<Utc>,
}

async fn upsert_pg_ha_incident_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert: PgHaIncidentAlert<'_>,
) -> Result<Option<IncidentId>, AppError> {
    let row = sqlx::query(
        "INSERT INTO incidents \
         (workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
         VALUES ($1, NULL, $2, $3, $4, 'open', $5, $6, $7) \
         ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO UPDATE \
           SET severity = EXCLUDED.severity, \
               node_id = EXCLUDED.node_id, \
               title = EXCLUDED.title, \
               summary = EXCLUDED.summary \
         RETURNING id, (xmax = 0) AS inserted",
    )
    .bind(alert.workspace_id.as_uuid())
    .bind(alert.node_id.as_uuid())
    .bind(alert.fingerprint)
    .bind(alert.severity.as_str())
    .bind(alert.title)
    .bind(alert.summary)
    .bind(alert.now)
    .fetch_one(&mut **tx)
    .await?;

    let inserted: bool = row.try_get("inserted")?;
    if inserted {
        Ok(Some(IncidentId::from_uuid(row.try_get("id")?)))
    } else {
        Ok(None)
    }
}

/// `POST /api/v1/hosts/pg-ha/{id}/inspect` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %id))]
pub async fn inspect_pg_ha_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::PostgresRead, WorkspaceRole::Operator)?;

    let (name, primary_node_id, dsn_secret_ref, max_lag_bytes) = {
        let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
        let dto = fetch_cluster_dto_in_tx(&mut tx, ws.workspace_id, id).await?;
        tx.commit().await?;
        let Some(dto) = dto else {
            if !policy.allows(
                Capability::PostgresRead,
                PolicyResource::Workspace,
                WorkspaceRole::Operator,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for PG HA cluster",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "PG HA cluster not found",
            ));
        };
        (
            dto.name,
            dto.primary_node_id,
            dto.dsn_secret_ref,
            dto.max_lag_bytes,
        )
    };
    policy
        .require_node_lookup(
            &state,
            Capability::PostgresRead,
            primary_node_id,
            WorkspaceRole::Operator,
        )
        .await?;

    let parsed_secret_ref = SecretRefName::parse(&dsn_secret_ref).map_err(AppError::from)?;
    let cmd = AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
        dsn_secret_ref: parsed_secret_ref,
    });
    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws.workspace_id,
            primary_node_id,
            cmd,
            state.config.timings.pg_ha_inspect_timeout,
        )
        .await;

    let now = Utc::now();
    let (next_status, next_telemetry, next_error, lag_breach): (
        &'static str,
        Option<serde_json::Value>,
        Option<String>,
        Option<i64>,
    ) = match rpc_res {
        Ok(AgentResponse::PgReplication(snap)) => {
            let lag_bytes = snapshot_max_lag_bytes(&snap);
            let telemetry = serde_json::to_value(&snap).ok();
            if lag_bytes > max_lag_bytes {
                (
                    "degraded",
                    telemetry,
                    Some(format!(
                        "replication lag {lag_bytes} bytes exceeds max_lag_bytes {max_lag_bytes}"
                    )),
                    Some(lag_bytes),
                )
            } else {
                ("healthy", telemetry, None, None)
            }
        }
        Ok(AgentResponse::Error { message, .. }) => (
            "unreachable",
            None,
            Some(scrub_truncated_error(&message)),
            None,
        ),
        Ok(other) => (
            "unreachable",
            None,
            Some(scrub_truncated_error(&format!(
                "unexpected agent response variant: {other:?}"
            ))),
            None,
        ),
        Err(err) => (
            "unreachable",
            None,
            Some(scrub_truncated_error(err.message())),
            None,
        ),
    };

    let lag_fp = format!("pg-ha:{id}");
    let mut fired_event: Option<SystemEvent> = None;

    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    sqlx::query(
        "UPDATE pg_ha_clusters \
         SET status = CASE WHEN status = 'failover_in_progress' THEN status ELSE $3 END, \
             last_telemetry = COALESCE($4, last_telemetry), \
             last_error = $5, \
             checked_at = $6, \
             updated_at = $6 \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .bind(next_status)
    .bind(next_telemetry.map(sqlx::types::Json))
    .bind(next_error.as_deref())
    .bind(now)
    .execute(&mut *tx2)
    .await?;

    if let Some(lag_bytes) = lag_breach {
        let title = format!("PostgreSQL replication lag exceeded on {name}");
        let summary = format!(
            "Observed replay lag {lag_bytes} bytes exceeds threshold {max_lag_bytes} bytes"
        );
        if let Some(inc_id) = upsert_pg_ha_incident_in_tx(
            &mut tx2,
            PgHaIncidentAlert {
                workspace_id: ws.workspace_id,
                node_id: primary_node_id,
                fingerprint: &lag_fp,
                severity: AlertSeverity::Warning,
                title: &title,
                summary: &summary,
                now,
            },
        )
        .await?
        {
            fired_event = Some(SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id: ws.workspace_id,
                incident_id: inc_id,
                rule_id: None,
                node_id: Some(primary_node_id),
                severity: AlertSeverity::Warning,
                fingerprint: lag_fp,
            }));
        }
    } else if next_status == "healthy" {
        sqlx::query(
            "UPDATE incidents SET status = 'resolved', resolved_at = $3 \
             WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved'",
        )
        .bind(ws.workspace_id.as_uuid())
        .bind(&lag_fp)
        .bind(now)
        .execute(&mut *tx2)
        .await?;
    }

    let dto = fetch_cluster_dto_in_tx(&mut tx2, ws.workspace_id, id)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "pg_ha.inspected",
            target_type: "pg_ha_cluster",
            target_id: &id.to_string(),
            metadata: json!({
                "status": dto.status,
                "lag_breach_bytes": lag_breach,
                "last_error": dto.last_error,
            }),
            ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    if let Some(ev) = fired_event {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            ev,
        )
        .await;
    }

    Ok(ok_json(&req_id, dto))
}

/// `POST /api/v1/hosts/pg-ha/{id}/promote` (`admin` + Step-Up + mandatory 4-Eyes + CAS lease).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %id))]
pub async fn promote_pg_ha_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<PromotePgHaClusterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    if !(MIN_PG_PROMOTE_WAIT_SECS..=MAX_PG_PROMOTE_WAIT_SECS).contains(&req.wait_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "wait_secs must be between {MIN_PG_PROMOTE_WAIT_SECS} and {MAX_PG_PROMOTE_WAIT_SECS}"
            ),
        ));
    }

    let cluster_id_str = id.to_string();

    // LES-012 step 1: Peek Step-Up BEFORE TX/4-Eyes validation so 403/404/409 preserves Step-Up token.
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_PG_PROMOTE, &cluster_id_str)),
    )
    .await?;

    // LES-012 step 2: Short TX1 acquires FOR UPDATE lock, validates target & lock lease, enforces mandatory 4-Eyes, sets lease, consumes Step-Up, commits.
    let (name, old_primary_node_id, standby_node_ids, dsn_secret_ref, pg_data_dir, used_totp) = {
        let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT name, primary_node_id, standby_node_ids, dsn_secret_ref, pg_data_dir, locked_until \
             FROM pg_ha_clusters \
             WHERE id = $1 AND workspace_id = $2 \
             FOR UPDATE",
        )
        .bind(id)
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

        let name: String = row.try_get("name")?;
        let old_primary_node_id = NodeId::from_uuid(row.try_get("primary_node_id")?);
        let standbys: sqlx::types::Json<Vec<NodeId>> = row.try_get("standby_node_ids")?;
        let dsn_secret_ref: String = row.try_get("dsn_secret_ref")?;
        let pg_data_dir: Option<String> = row.try_get("pg_data_dir")?;
        let locked_until: Option<DateTime<Utc>> = row.try_get("locked_until")?;

        if !standbys.0.contains(&req.standby_node_id) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "standby_node_id is not a registered standby for this PG HA cluster",
            ));
        }

        let now = Utc::now();
        if locked_until.is_some_and(|until| until > now) {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "PG HA cluster failover lock is currently active",
            ));
        }

        let payload_sha256 = canonical_payload_sha256(&json!({
            "cluster_id": id,
            "standby_node_id": req.standby_node_id,
            "dsn_secret_ref": &dsn_secret_ref,
            "pg_data_dir": &pg_data_dir,
        }));

        let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            ws.workspace_id,
            auth.user_id,
            ws.role,
            auth.session_id.is_some(),
            req_id.as_uuid(),
            ip_addr,
            &headers,
            ACTION_PG_PROMOTE,
            &cluster_id_str,
            &payload_sha256,
            peeked.used_totp,
        )
        .await?;

        let step_up = StepUpVerified::consume_with_governance(
            &state,
            &headers,
            &auth,
            ws,
            Some((ACTION_PG_PROMOTE, &cluster_id_str)),
        )
        .await?;

        let lease_until =
            now + chrono::Duration::seconds(i64::from(req.wait_secs) + LOCK_LEASE_BUFFER_SECS);
        sqlx::query(
            "UPDATE pg_ha_clusters \
             SET locked_until = $3, status = 'failover_in_progress', last_error = NULL, updated_at = $4 \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ws.workspace_id.as_uuid())
        .bind(lease_until)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        approval_audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ws.workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: step_up.used_totp,
                action: "pg_ha.promote_started",
                target_type: "pg_ha_cluster",
                target_id: &cluster_id_str,
                metadata: json!({
                    "name": name,
                    "old_primary_node_id": old_primary_node_id,
                    "target_standby_node_id": req.standby_node_id,
                    "wait_secs": req.wait_secs,
                    "locked_until": lease_until,
                }),
                ip_addr,
            },
        )
        .await?;
        tx.commit().await?;

        (
            name,
            old_primary_node_id,
            standbys.0,
            dsn_secret_ref,
            pg_data_dir,
            step_up.used_totp,
        )
    };

    // LES-012 step 3: Dispatch TunnelHub RPC strictly OUTSIDE open DB transactions.
    let parsed_secret_ref = SecretRefName::parse(&dsn_secret_ref).map_err(AppError::from)?;
    let rpc_timeout = Duration::from_secs(u64::from(req.wait_secs) + PROMOTE_RPC_BUFFER_SECS);
    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws.workspace_id,
            req.standby_node_id,
            AgentCommand::PromotePgStandby(PromotePgStandbyRequest {
                dsn_secret_ref: parsed_secret_ref,
                pg_data_dir,
                wait_secs: req.wait_secs,
            }),
            rpc_timeout,
        )
        .await;

    // LES-012 step 4: Short post-RPC TX swaps topology + clears lock or marks degraded + opens Critical incident.
    let now = Utc::now();
    match rpc_res {
        Ok(AgentResponse::PgStandbyPromoted(mut res))
            if res.promoted && !res.post_promote_in_recovery =>
        {
            res.message = InStreamRedactor::redact_str(&res.message);
            if let Some(ref mut lsn) = res.timeline_or_lsn {
                *lsn = InStreamRedactor::redact_str(lsn);
            }
            let mut next_standbys: Vec<NodeId> = standby_node_ids
                .into_iter()
                .filter(|nid| *nid != req.standby_node_id && *nid != old_primary_node_id)
                .collect();
            next_standbys.push(old_primary_node_id);

            let telemetry = serde_json::to_value(&res).ok();
            let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
            sqlx::query(
                "UPDATE pg_ha_clusters \
                 SET primary_node_id = $3, \
                     standby_node_ids = $4, \
                     status = 'healthy', \
                     locked_until = NULL, \
                     last_error = NULL, \
                     last_telemetry = COALESCE($5, last_telemetry), \
                     checked_at = $6, \
                     updated_at = $6 \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(id)
            .bind(ws.workspace_id.as_uuid())
            .bind(req.standby_node_id.as_uuid())
            .bind(sqlx::types::Json(&next_standbys))
            .bind(telemetry.map(sqlx::types::Json))
            .bind(now)
            .execute(&mut *tx2)
            .await?;

            // Resolve any open failover failure incident now that promotion succeeded.
            sqlx::query(
                "UPDATE incidents SET status = 'resolved', resolved_at = $3 \
                 WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved'",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(format!("pg-ha:promote:{id}"))
            .bind(now)
            .execute(&mut *tx2)
            .await?;

            let dto = fetch_cluster_dto_in_tx(&mut tx2, ws.workspace_id, id)
                .await?
                .ok_or_else(|| AppError::new(ErrorCode::NotFound, "PG HA cluster not found"))?;

            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ws.workspace_id,
                    actor_user_id: Some(auth.user_id),
                    request_id: req_id.as_uuid(),
                    step_up: used_totp,
                    action: "pg_ha.promote_succeeded",
                    target_type: "pg_ha_cluster",
                    target_id: &cluster_id_str,
                    metadata: json!({
                        "name": name,
                        "old_primary_node_id": old_primary_node_id,
                        "new_primary_node_id": req.standby_node_id,
                        "standby_node_ids": dto.standby_node_ids,
                    }),
                    ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Ok(ok_json(&req_id, dto))
        }
        other => {
            let raw_err = match other {
                Ok(AgentResponse::PgStandbyPromoted(res)) => format!(
                    "standby did not leave recovery (promoted={}, post_promote_in_recovery={}, message={})",
                    res.promoted, res.post_promote_in_recovery, res.message
                ),
                Ok(AgentResponse::Error { message, .. }) => message,
                Ok(unexpected) => format!("unexpected agent response: {unexpected:?}"),
                Err(err) => err.message().to_owned(),
            };
            let scrubbed_err = scrub_truncated_error(&raw_err);
            let promote_fp = format!("pg-ha:promote:{id}");

            let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
            sqlx::query(
                "UPDATE pg_ha_clusters \
                 SET status = 'degraded', \
                     locked_until = NULL, \
                     last_error = $3, \
                     checked_at = $4, \
                     updated_at = $4 \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(id)
            .bind(ws.workspace_id.as_uuid())
            .bind(&scrubbed_err)
            .bind(now)
            .execute(&mut *tx2)
            .await?;

            let promote_title = format!("PostgreSQL standby promotion failed on {name}");
            let promote_summary = format!(
                "Standby {} promotion failed: {scrubbed_err}",
                req.standby_node_id
            );
            let inc_id_opt = upsert_pg_ha_incident_in_tx(
                &mut tx2,
                PgHaIncidentAlert {
                    workspace_id: ws.workspace_id,
                    node_id: req.standby_node_id,
                    fingerprint: &promote_fp,
                    severity: AlertSeverity::Critical,
                    title: &promote_title,
                    summary: &promote_summary,
                    now,
                },
            )
            .await?;

            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ws.workspace_id,
                    actor_user_id: Some(auth.user_id),
                    request_id: req_id.as_uuid(),
                    step_up: used_totp,
                    action: "pg_ha.promote_failed",
                    target_type: "pg_ha_cluster",
                    target_id: &cluster_id_str,
                    metadata: json!({
                        "name": name,
                        "standby_node_id": req.standby_node_id,
                        "error": scrubbed_err,
                    }),
                    ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;

            if let Some(inc_id) = inc_id_opt {
                publish_system_event(
                    &state.pool,
                    &state.event_tx,
                    state.replica_id,
                    state.config.ha.internal_mesh_secret(),
                    state.config.ha.is_cluster(),
                    SystemEvent::IncidentFired(IncidentEventPayload {
                        workspace_id: ws.workspace_id,
                        incident_id: inc_id,
                        rule_id: None,
                        node_id: Some(req.standby_node_id),
                        severity: AlertSeverity::Critical,
                        fingerprint: promote_fp,
                    }),
                )
                .await;
            }

            Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("PG standby promotion failed: {scrubbed_err}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_primary_inside_standby_list() {
        let p = NodeId::new_v4();
        let res = validate_topology(p, &[p], "env:PG_DSN", Some("/var/lib/pg"), 1024);
        assert_eq!(res.err().map(|e| e.code()), Some(ErrorCode::InvalidInput));
    }

    #[test]
    fn reject_negative_lag_and_duplicate_standby() {
        let p = NodeId::new_v4();
        let s = NodeId::new_v4();
        assert_eq!(
            validate_topology(p, &[s], "env:PG_DSN", Some("/var/lib/pg"), -1)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        assert_eq!(
            validate_topology(p, &[s, s], "env:PG_DSN", Some("/var/lib/pg"), 0)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn snapshot_lag_picks_max_peer_or_self() {
        let mut snap = PgReplicationSnapshot {
            is_in_recovery: false,
            pg_version: "16.4".to_owned(),
            current_or_receive_lsn: "0/12345678".to_owned(),
            replay_lsn: Some("0/12345000".to_owned()),
            replay_lag_bytes: 512,
            wal_receiver_status: None,
            replicas: vec![common::pg_ha::PgReplicaPeerStat {
                application_name: "st1".to_owned(),
                client_addr: None,
                state: "streaming".to_owned(),
                sync_state: "async".to_owned(),
                replay_lag_bytes: 2048,
            }],
            captured_at: Utc::now(),
        };
        assert_eq!(snapshot_max_lag_bytes(&snap), 2048);
        snap.replicas.clear();
        assert_eq!(snapshot_max_lag_bytes(&snap), 512);
    }
}
