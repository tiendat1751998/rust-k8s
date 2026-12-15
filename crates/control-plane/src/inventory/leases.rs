//! Signed Node Capability Lease CRUD handlers (`/api/v1/hosts/{id}/capability-leases*`).
//!
//! Leases are serialized per-node via `SELECT ... FROM nodes FOR UPDATE`, monotonically sequenced
//! (`lease_seq`), Ed25519-signed with the deterministic HA control-plane command key, and attached
//! automatically to outbound agent RPCs by `TunnelRpcSigner`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, CapabilityLeaseClaims, ErrorCode, MAX_NODE_LEASE_CAPABILITIES, NodeId,
    NodeLeaseCapability, NodeLeaseMode, UserId, WorkspaceId, sign_capability_lease,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_CAPABILITY_LEASE_GRANT, FourEyesGate, GovernedMutationSpec, GovernedMutationTx,
    build_node_capability_lease_grant_approval_payload,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub const MIN_LEASE_TTL_SECS: u64 = 60;
pub const MAX_JIT_LEASE_TTL_SECS: u64 = 86_400;
pub const MAX_WORKSPACE_MANAGED_LEASE_TTL_SECS: u64 = 365 * 86_400;
const MAX_LEASE_REASON_LEN: usize = 512;
const LEASE_HISTORY_LIMIT: i64 = 50;

/// Public capability lease metadata DTO returned by `GET/PUT /api/v1/hosts/{id}/capability-leases`.
#[derive(Debug, Clone, Serialize)]
pub struct NodeCapabilityLeaseDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub capabilities: Vec<NodeLeaseCapability>,
    pub lease_mode: NodeLeaseMode,
    pub reason: String,
    pub granted_by: Option<UserId>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub lease_seq: u64,
    pub active: bool,
}

/// Compact active lease summary embedded inside `HostSummaryDto` (`GET /api/v1/hosts*`).
#[derive(Debug, Clone, Serialize)]
pub struct ActiveCapabilityLeaseSummary {
    pub id: Uuid,
    pub lease_mode: NodeLeaseMode,
    pub capabilities: Vec<NodeLeaseCapability>,
    pub expires_at: DateTime<Utc>,
    pub lease_seq: u64,
}

#[derive(Debug, Serialize)]
pub struct ListNodeCapabilityLeasesResponse {
    pub node_id: NodeId,
    pub active_lease: Option<NodeCapabilityLeaseDto>,
    pub history: Vec<NodeCapabilityLeaseDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantNodeCapabilityLeaseRequest {
    pub capabilities: Vec<NodeLeaseCapability>,
    pub lease_mode: NodeLeaseMode,
    pub ttl_secs: u64,
    #[serde(default)]
    pub reason: String,
}

fn map_lease_row(row: &sqlx::postgres::PgRow) -> Result<NodeCapabilityLeaseDto, AppError> {
    let raw_caps: Vec<String> = row.try_get("capabilities")?;
    let mut capabilities = Vec::with_capacity(raw_caps.len());
    for raw in raw_caps {
        capabilities.push(raw.parse::<NodeLeaseCapability>()?);
    }
    let lease_mode: NodeLeaseMode = row.try_get::<String, _>("lease_mode")?.parse()?;
    let issued_at: DateTime<Utc> = row.try_get("issued_at")?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
    let lease_seq_i64: i64 = row.try_get("lease_seq")?;
    let lease_seq = u64::try_from(lease_seq_i64).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "corrupt lease_seq in node_capability_leases",
        )
    })?;
    let active = revoked_at.is_none() && expires_at > Utc::now();
    Ok(NodeCapabilityLeaseDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        node_id: NodeId::from_uuid(row.try_get("node_id")?),
        capabilities,
        lease_mode,
        reason: row.try_get("reason")?,
        granted_by: row
            .try_get::<Option<Uuid>, _>("granted_by")?
            .map(UserId::from_uuid),
        issued_at,
        expires_at,
        revoked_at,
        lease_seq,
        active,
    })
}

fn validate_grant_request(
    req: &GrantNodeCapabilityLeaseRequest,
) -> Result<(Vec<NodeLeaseCapability>, String), AppError> {
    if req.capabilities.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "at least one capability is required to grant a lease",
        ));
    }
    let mut dedup_by_name: BTreeSet<&'static str> = BTreeSet::new();
    for cap in &req.capabilities {
        dedup_by_name.insert(cap.as_str());
    }
    if dedup_by_name.len() > MAX_NODE_LEASE_CAPABILITIES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("lease cannot exceed {MAX_NODE_LEASE_CAPABILITIES} capabilities"),
        ));
    }
    let mut sorted_caps = Vec::with_capacity(dedup_by_name.len());
    for name in dedup_by_name {
        sorted_caps.push(name.parse::<NodeLeaseCapability>()?);
    }

    let max_ttl = match req.lease_mode {
        NodeLeaseMode::Jit => MAX_JIT_LEASE_TTL_SECS,
        NodeLeaseMode::WorkspaceManaged => MAX_WORKSPACE_MANAGED_LEASE_TTL_SECS,
    };
    if req.ttl_secs < MIN_LEASE_TTL_SECS || req.ttl_secs > max_ttl {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "ttl_secs for '{}' lease must be between {MIN_LEASE_TTL_SECS} and {max_ttl}",
                req.lease_mode.as_str()
            ),
        ));
    }

    let clean_reason = req.reason.trim();
    if clean_reason.chars().count() > MAX_LEASE_REASON_LEN
        || clean_reason.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "lease reason must be <= 512 printable characters",
        ));
    }
    Ok((sorted_caps, clean_reason.to_owned()))
}

/// `GET /api/v1/hosts/{id}/capability-leases` (`hosts:read` on node OR `settings:manage`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, node_id = %raw_id))]
pub async fn list_node_capability_leases(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    let allowed = policy
        .require_node_lookup(
            &state,
            Capability::HostsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await
        .is_ok()
        || policy
            .require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)
            .is_ok();
    if !allowed {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "missing required capability (hosts:read on node or settings:manage)",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let node_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if !node_exists {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    }

    let rows = sqlx::query(
        "SELECT id, workspace_id, node_id, capabilities, lease_mode, reason, \
                granted_by, issued_at, expires_at, revoked_at, lease_seq \
         FROM node_capability_leases \
         WHERE workspace_id = $1 AND node_id = $2 \
         ORDER BY lease_seq DESC \
         LIMIT $3",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(LEASE_HISTORY_LIMIT)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut history = Vec::with_capacity(rows.len());
    for row in rows {
        history.push(map_lease_row(&row)?);
    }
    let active_lease = history.iter().find(|l| l.active).cloned();
    Ok(ok_json(
        &req_id,
        ListNodeCapabilityLeasesResponse {
            node_id,
            active_lease,
            history,
        },
    ))
}

/// `PUT /api/v1/hosts/{id}/capability-leases` (`admin` + `hosts:write` + Step-Up + 4-Eyes `v18`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn grant_node_capability_lease(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<GrantNodeCapabilityLeaseRequest>, JsonRejection>,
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
    ctx.policy.require_workspace_admin()?;
    let req = map_json_rejection(payload)?;
    let (sorted_caps, clean_reason) = validate_grant_request(&req)?;

    let canonical_payload = build_node_capability_lease_grant_approval_payload(
        node_id,
        &sorted_caps,
        req.lease_mode,
        req.ttl_secs,
        &clean_reason,
    );
    let node_target = node_id.to_string();

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: ACTION_HOST_CAPABILITY_LEASE_GRANT,
            target_binding: &node_target,
            four_eyes: FourEyesGate::mandatory_json(&canonical_payload),
        },
    )
    .await?;

    // Serialize concurrent lease grants per node to guarantee monotonic `lease_seq`.
    let locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE")
            .bind(node_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut **gov.tx_mut())
            .await?;
    if locked.is_none() {
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    }

    let next_seq_i64: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(lease_seq), 0) + 1 \
         FROM node_capability_leases \
         WHERE workspace_id = $1 AND node_id = $2",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_one(&mut **gov.tx_mut())
    .await?;
    let lease_seq = u64::try_from(next_seq_i64).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "invalid computed lease_seq for node",
        )
    })?;

    sqlx::query(
        "UPDATE node_capability_leases \
         SET revoked_at = now() \
         WHERE workspace_id = $1 AND node_id = $2 AND revoked_at IS NULL",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .execute(&mut **gov.tx_mut())
    .await?;

    let lease_id = Uuid::new_v4();
    let issued_at_ms = Utc::now().timestamp_millis();
    let ttl_ms = i64::try_from(req.ttl_secs)
        .ok()
        .and_then(|s| s.checked_mul(1_000))
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "ttl_secs overflow"))?;
    let expires_at_ms = issued_at_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "lease expiry timestamp overflow"))?;
    // Align PostgreSQL TIMESTAMPTZ values to exact millisecond boundaries so persisted values match
    // the signed Ed25519 `issued_at_ms` / `expires_at_ms` claims bit-for-bit on readback.
    let issued_at = DateTime::from_timestamp_millis(issued_at_ms).ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "invalid lease issued_at timestamp",
        )
    })?;
    let expires_at = DateTime::from_timestamp_millis(expires_at_ms).ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "invalid lease expires_at timestamp",
        )
    })?;

    let signed = sign_capability_lease(
        &state.command_signing_key,
        &CapabilityLeaseClaims {
            lease_id,
            workspace_id: ctx.ws.workspace_id,
            node_id,
            capabilities: sorted_caps.clone(),
            issued_at_ms,
            expires_at_ms,
            lease_seq,
        },
    )?;

    let cap_strings: Vec<String> = signed
        .capabilities
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    let row = sqlx::query(
        "INSERT INTO node_capability_leases \
         (id, workspace_id, node_id, capabilities, lease_mode, reason, granted_by, \
          issued_at, expires_at, lease_seq, signature_hex) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         RETURNING id, workspace_id, node_id, capabilities, lease_mode, reason, \
                   granted_by, issued_at, expires_at, revoked_at, lease_seq",
    )
    .bind(lease_id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(&cap_strings)
    .bind(req.lease_mode.as_str())
    .bind(&clean_reason)
    .bind(ctx.auth.user_id.as_uuid())
    .bind(issued_at)
    .bind(expires_at)
    .bind(next_seq_i64)
    .bind(&signed.cp_ed25519_sig_hex)
    .fetch_one(&mut **gov.tx_mut())
    .await?;

    let dto = map_lease_row(&row)?;
    gov.commit_with_audit(
        "host.capability_lease.granted",
        "node",
        &node_target,
        json!({
            "lease_id": dto.id,
            "lease_seq": dto.lease_seq,
            "lease_mode": dto.lease_mode,
            "capabilities": dto.capabilities,
            "expires_at": dto.expires_at,
            "reason": dto.reason,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/hosts/{id}/capability-leases/{lease_id}` (`admin` + `hosts:write` + Step-Up).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, lease_id = %lease_id))]
pub async fn revoke_node_capability_lease(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, lease_id)): Path<(String, Uuid)>,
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
    ctx.policy.require_workspace_admin()?;
    let lease_target = lease_id.to_string();

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: "host.capability_lease.revoke",
            target_binding: &lease_target,
            four_eyes: FourEyesGate::None,
        },
    )
    .await?;

    let revoked_seq: Option<i64> = sqlx::query_scalar(
        "UPDATE node_capability_leases \
         SET revoked_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND node_id = $3 AND revoked_at IS NULL \
         RETURNING lease_seq",
    )
    .bind(lease_id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut **gov.tx_mut())
    .await?;

    let Some(lease_seq) = revoked_seq else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "active capability lease not found for node",
        ));
    };

    gov.commit_with_audit(
        "host.capability_lease.revoked",
        "node",
        &node_id.to_string(),
        json!({
            "lease_id": lease_id,
            "lease_seq": lease_seq,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "id": lease_id, "node_id": node_id, "revoked": true }),
    ))
}
