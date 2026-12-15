//! Connected agent telemetry & workspace-scoped host inventory CRUD handlers (`/api/v1/agents`, `/api/v1/hosts*`).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DomainError, ErrorCode, GovernanceMode, NodeId, NodeLeaseCapability,
    NodeLeaseMode, PageCursor, WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::load_workspace_governance_mode_in_tx;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::leases::ActiveCapabilityLeaseSummary;
use crate::inventory::node_state::LiveNodeTelemetry;
use crate::inventory::{NodeStatus, RuntimeKind};
use crate::workloads::rbac_scope::RequestAuditCtx;

#[derive(Debug, Deserialize)]
pub struct ListHostsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub status: Option<NodeStatus>,
    #[serde(default)]
    pub runtime_kind: Option<RuntimeKind>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub q: Option<String>,
}

/// Host summary / detail DTO merging persisted PostgreSQL state with live `TunnelHub` telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct HostSummaryDto {
    pub id: NodeId,
    pub workspace_id: WorkspaceId,
    pub cluster_id: Option<ClusterId>,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub status: NodeStatus,
    pub agent_version: Option<String>,
    pub os_arch: Option<String>,
    pub agent_shell_enabled: bool,
    pub host_shell_enabled: bool,
    pub host_shell_approved: bool,
    pub script_runner_enabled: bool,
    pub file_manager_enabled: bool,
    pub sysops_enabled: bool,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub checked_at: Option<DateTime<Utc>>,
    pub metadata: serde_json::Value,
    pub agent_x25519_pubkey_hex: Option<String>,
    pub vault_ready: bool,
    pub discovered_capabilities: serde_json::Value,
    pub mtls_subject_dn: Option<String>,
    pub active_capability_lease: Option<ActiveCapabilityLeaseSummary>,
    pub tunnel_connected: bool,
    pub tunnel_rtt_ms: Option<u32>,
    pub dropped_logs_total: Option<u64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Escapes SQL `ILIKE` special wildcard characters (`\`, `%`, `_`) safely.
pub fn escape_ilike_pattern(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len() + 2);
    out.push('%');
    for ch in trimmed.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

/// `GET /api/v1/agents` (`viewer+`) — Lists live connected agent sessions in the active workspace.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_connected_agents(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let mut agents = state
        .tunnel_hub
        .connected_agents_in_workspace(ws.workspace_id)
        .await?;
    let node_ids: Vec<NodeId> = agents.iter().map(|a| a.node_id).collect();
    let cluster_map = policy.lookup_node_clusters(&state, &node_ids).await?;
    agents.retain(|a| {
        policy.allows(
            Capability::HostsRead,
            PolicyResource::Node {
                node_id: a.node_id,
                cluster_id: cluster_map.get(&a.node_id).copied().flatten(),
            },
            WorkspaceRole::Viewer,
        )
    });
    Ok(ok_json(&req_id, agents))
}

/// `GET /api/v1/hosts` (`viewer+`) — Cursor-paginated (`limit <= 100`) workspace host list merged with live RTT.
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_hosts(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListHostsQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;

    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let sort_key = decoded.sort_key.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing hostname sort_key".to_owned())
            })?;
            Some((sort_key, decoded.id))
        }
        None => None,
    };

    let search_pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, workspace_id, cluster_id, hostname, runtime_kind, status, \
                agent_version, os_arch, host_shell_enabled, host_shell_approved, \
                script_runner_enabled, file_manager_enabled, sysops_enabled, last_heartbeat_at, \
                checked_at, metadata, agent_x25519_pubkey_hex, discovered_capabilities, \
                mtls_subject_dn, created_at, updated_at \
         FROM nodes WHERE workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(status) = query.status {
        qb.push(" AND status = ");
        qb.push_bind(status.as_str());
    }
    if let Some(kind) = query.runtime_kind {
        qb.push(" AND runtime_kind = ");
        qb.push_bind(kind.as_str());
    }
    if let Some(cid) = query.cluster_id {
        qb.push(" AND cluster_id = ");
        qb.push_bind(cid.as_uuid());
    }
    if let Some(ref pat) = search_pattern {
        qb.push(" AND hostname ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\'");
    }
    if let Some((ref cur_host, cur_id)) = cursor {
        qb.push(" AND (hostname > ");
        qb.push_bind(cur_host.as_str());
        qb.push(" OR (hostname = ");
        qb.push_bind(cur_host.as_str());
        qb.push(" AND id > ");
        qb.push_bind(cur_id);
        qb.push("))");
    }

    let fetch_limit = i64::from(limit) + 1;
    qb.push(" ORDER BY hostname ASC, id ASC LIMIT ");
    qb.push_bind(fetch_limit);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let governance_mode = load_workspace_governance_mode_in_tx(&mut tx, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    let page_node_uuids: Vec<Uuid> = rows
        .iter()
        .take(usize::from(limit))
        .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
        .collect();
    let active_leases =
        load_active_leases_map_in_tx(&mut tx, ws.workspace_id, &page_node_uuids).await?;
    tx.commit().await?;

    let live_map = state
        .tunnel_hub
        .telemetry_map_for_workspace(ws.workspace_id)
        .await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    let mut last_cursor_row: Option<(String, Uuid)> = None;
    for row in rows.into_iter().take(usize::from(limit)) {
        let node_id = NodeId::from_uuid(row.try_get("id")?);
        let live = live_map.get(&node_id).copied();
        let active_lease = active_leases.get(&node_id).cloned();
        let host = map_host_row(&row, live, governance_mode, active_lease)?;
        last_cursor_row = Some((host.hostname.clone(), host.id.as_uuid()));
        if policy.allows(
            Capability::HostsRead,
            PolicyResource::Node {
                node_id: host.id,
                cluster_id: host.cluster_id,
            },
            WorkspaceRole::Viewer,
        ) {
            items.push(host);
        }
    }

    let next_cursor = if has_more {
        last_cursor_row
            .map(|(hostname, id)| {
                PageCursor {
                    ts: None,
                    sort_key: Some(hostname),
                    id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/hosts/{id}` (`viewer+`) — Returns host hardware specs, status, and live tunnel telemetry.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, host_id = %raw_id))]
pub async fn get_host(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let governance_mode = load_workspace_governance_mode_in_tx(&mut tx, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, workspace_id, cluster_id, hostname, runtime_kind, status, \
                agent_version, os_arch, host_shell_enabled, host_shell_approved, \
                script_runner_enabled, file_manager_enabled, sysops_enabled, last_heartbeat_at, \
                checked_at, metadata, agent_x25519_pubkey_hex, discovered_capabilities, \
                mtls_subject_dn, created_at, updated_at \
         FROM nodes WHERE id = $1 AND workspace_id = $2",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let active_lease = if row.is_some() {
        load_active_leases_map_in_tx(&mut tx, ws.workspace_id, &[node_id.as_uuid()])
            .await?
            .remove(&node_id)
    } else {
        None
    };
    tx.commit().await?;

    let Some(row) = row else {
        policy.require_node(Capability::HostsRead, node_id, None, WorkspaceRole::Viewer)?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };
    let live = state
        .tunnel_hub
        .session_telemetry_in_workspace(ws.workspace_id, node_id)
        .await?;
    let host = map_host_row(&row, live, governance_mode, active_lease)?;
    policy.require_node(
        Capability::HostsRead,
        host.id,
        host.cluster_id,
        WorkspaceRole::Viewer,
    )?;
    Ok(ok_json(&req_id, host))
}

/// `DELETE /api/v1/hosts/{id}` (`hosts:write` / `admin` + `30s` `StepUpVerified`) — Closes tunnel, deletes node, writes audit row.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, host_id = %raw_id))]
pub async fn delete_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    let node_id: NodeId = raw_id.parse()?;
    policy
        .require_node_lookup(
            &state,
            Capability::HostsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    let node_target = node_id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.delete", &node_target)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let referenced_by_pg_ha: bool = sqlx::query_scalar(
        "SELECT EXISTS(\
            SELECT 1 FROM pg_ha_clusters \
            WHERE workspace_id = $1 \
              AND (primary_node_id = $2 OR standby_node_ids @> jsonb_build_array($2::text))\
        )",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if referenced_by_pg_ha {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "host is still referenced by a PostgreSQL HA cluster; remove it from PG HA first",
        ));
    }

    let deleted_hostname: Option<String> = sqlx::query_scalar(
        "DELETE FROM nodes WHERE id = $1 AND workspace_id = $2 RETURNING hostname",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(hostname) = deleted_hostname else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.delete", &node_target)),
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
            action: "host.deleted",
            target_type: "node",
            target_id: &node_id.to_string(),
            metadata: serde_json::json!({ "hostname": hostname }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    state
        .tunnel_hub
        .disconnect_node_in_workspace(ws.workspace_id, node_id)
        .await;

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": node_id, "deleted": true }),
    ))
}

async fn load_active_leases_map_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_uuids: &[Uuid],
) -> Result<HashMap<NodeId, ActiveCapabilityLeaseSummary>, AppError> {
    if node_uuids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT DISTINCT ON (node_id) id, node_id, lease_mode, capabilities, expires_at, lease_seq \
         FROM node_capability_leases \
         WHERE workspace_id = $1 AND node_id = ANY($2) \
           AND revoked_at IS NULL AND expires_at > now() \
         ORDER BY node_id, lease_seq DESC",
    )
    .bind(workspace_id.as_uuid())
    .bind(node_uuids)
    .fetch_all(&mut **tx)
    .await?;
    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        let nid = NodeId::from_uuid(row.try_get("node_id")?);
        let raw_caps: Vec<String> = row.try_get("capabilities")?;
        let mut capabilities = Vec::with_capacity(raw_caps.len());
        for raw in raw_caps {
            capabilities.push(raw.parse::<NodeLeaseCapability>()?);
        }
        let lease_mode: NodeLeaseMode = row.try_get::<String, _>("lease_mode")?.parse()?;
        let lease_seq_i64: i64 = row.try_get("lease_seq")?;
        let lease_seq = u64::try_from(lease_seq_i64).unwrap_or(0);
        out.insert(
            nid,
            ActiveCapabilityLeaseSummary {
                id: row.try_get("id")?,
                lease_mode,
                capabilities,
                expires_at: row.try_get("expires_at")?,
                lease_seq,
            },
        );
    }
    Ok(out)
}

fn map_host_row(
    row: &sqlx::postgres::PgRow,
    live: Option<LiveNodeTelemetry>,
    governance_mode: GovernanceMode,
    active_capability_lease: Option<ActiveCapabilityLeaseSummary>,
) -> Result<HostSummaryDto, AppError> {
    let node_id = NodeId::from_uuid(row.try_get("id")?);
    let cluster_id = row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    let runtime_kind = row.try_get::<String, _>("runtime_kind")?.parse()?;
    let status = row.try_get::<String, _>("status")?.parse()?;
    let metadata: sqlx::types::Json<serde_json::Value> = row.try_get("metadata")?;
    let agent_x25519_pubkey_hex: Option<String> = row.try_get("agent_x25519_pubkey_hex")?;
    let vault_ready = agent_x25519_pubkey_hex.is_some();
    let discovered_capabilities: sqlx::types::Json<serde_json::Value> =
        row.try_get("discovered_capabilities")?;
    let mtls_subject_dn: Option<String> = row.try_get("mtls_subject_dn")?;

    let db_enabled: bool = row.try_get("host_shell_enabled")?;
    let approved: bool = row.try_get("host_shell_approved")?;
    let script_runner_enabled: bool = row.try_get("script_runner_enabled")?;
    let file_manager_enabled: bool = row.try_get("file_manager_enabled")?;
    let sysops_enabled: bool = row.try_get("sysops_enabled")?;

    Ok(HostSummaryDto {
        id: node_id,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        cluster_id,
        hostname: row.try_get("hostname")?,
        runtime_kind,
        status,
        agent_version: row.try_get("agent_version")?,
        os_arch: row.try_get("os_arch")?,
        agent_shell_enabled: db_enabled,
        host_shell_enabled: db_enabled
            && (approved || governance_mode == GovernanceMode::SoloDevops),
        host_shell_approved: approved,
        script_runner_enabled,
        file_manager_enabled,
        sysops_enabled,
        last_heartbeat_at: row.try_get("last_heartbeat_at")?,
        checked_at: row.try_get("checked_at")?,
        metadata: metadata.0,
        agent_x25519_pubkey_hex,
        vault_ready,
        discovered_capabilities: discovered_capabilities.0,
        mtls_subject_dn,
        active_capability_lease,
        tunnel_connected: live.is_some_and(|l| l.connected),
        tunnel_rtt_ms: live.and_then(|l| l.rtt_ms),
        dropped_logs_total: live.map(|l| l.dropped_logs_total),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn ilike_escapes_sql_wildcards_and_backslashes() {
        assert_eq!(escape_ilike_pattern("node-01"), "%node-01%");
        assert_eq!(escape_ilike_pattern("  100%_a\\b "), "%100\\%\\_a\\\\b%");
    }
}
