//! Cluster-aware fleet telemetry queries and PostgreSQL node status persistence helpers.

use std::collections::HashMap;
use std::sync::Arc;

use common::{NodeId, TunnelHeartbeat, WorkspaceId};
use sqlx::{PgPool, Row};

use tokio::time::Instant;

use crate::db::begin_workspace_tx;
use crate::error::AppError;
#[cfg(any(test, feature = "test-support"))]
use crate::inventory::node_state::InMemoryNodeStore;
use crate::inventory::node_state::{ConnectedAgentDto, LiveNodeTelemetry};
use crate::inventory::tunnel_hub::TunnelHub;
use crate::inventory::tunnel_stream::{ActiveSession, SessionSlotGuard};
use crate::inventory::{NodeStatus, RuntimeKind};
use crate::{AppState, SystemEvent};

impl TunnelHub {
    pub fn connected_agents_for_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Vec<ConnectedAgentDto> {
        let sessions: Vec<Arc<ActiveSession>> = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .values()
                .filter(|s| s.workspace_id == workspace_id)
                .cloned()
                .collect()
        };

        let mut list = Vec::with_capacity(sessions.len());
        for s in sessions {
            let tel = s.telemetry_snapshot();
            list.push(ConnectedAgentDto {
                node_id: s.node_id,
                hostname: s.hostname.clone(),
                runtime_kind: s.runtime_kind,
                status: tel.status,
                rtt_ms: tel.rtt_ms,
                dropped_logs_total: tel.dropped_logs_total,
                host_shell_enabled: tel.host_shell_enabled,
                docker_available: tel.docker_available,
                swarm_active: tel.swarm_active,
                agent_version: tel.agent_version,
                os_arch: tel.os_arch,
                connected_at: s.connected_at,
                last_heartbeat_at: tel.last_heartbeat_at,
            });
        }
        list.sort_by(|a, b| a.hostname.cmp(&b.hostname).then(a.node_id.cmp(&b.node_id)));
        list
    }

    /// Returns connected agents across all replicas in cluster mode (or local sessions in single mode).
    pub async fn connected_agents_in_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ConnectedAgentDto>, AppError> {
        let Some(ctx) = self.cluster.get() else {
            return Ok(self.connected_agents_for_workspace(workspace_id));
        };

        let mut tx = begin_workspace_tx(&ctx.pool, workspace_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT n.id, n.hostname, n.runtime_kind, n.status, n.agent_version, n.os_arch,
                   n.last_heartbeat_at, ntr.rtt_ms, ntr.dropped_logs_total,
                   ntr.host_shell_enabled, ntr.docker_available, ntr.swarm_active,
                   ntr.connected_at
            FROM node_tunnel_routes ntr
            JOIN nodes n ON n.id = ntr.node_id AND n.workspace_id = ntr.workspace_id
            JOIN control_plane_replicas r ON r.replica_id = ntr.replica_id
            WHERE ntr.workspace_id = $1
            ORDER BY n.hostname ASC, n.id ASC
            "#,
        )
        .bind(workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ConnectedAgentDto {
                node_id: NodeId::from_uuid(row.try_get("id")?),
                hostname: row.try_get("hostname")?,
                runtime_kind: row
                    .try_get::<String, _>("runtime_kind")?
                    .parse::<RuntimeKind>()?,
                status: row.try_get::<String, _>("status")?.parse::<NodeStatus>()?,
                rtt_ms: row
                    .try_get::<Option<i32>, _>("rtt_ms")?
                    .and_then(|v| u32::try_from(v).ok()),
                dropped_logs_total: u64::try_from(row.try_get::<i64, _>("dropped_logs_total")?)
                    .unwrap_or(0),
                host_shell_enabled: row.try_get("host_shell_enabled")?,
                docker_available: Some(row.try_get("docker_available")?),
                swarm_active: Some(row.try_get("swarm_active")?),
                agent_version: row.try_get("agent_version")?,
                os_arch: row.try_get("os_arch")?,
                connected_at: row.try_get("connected_at")?,
                last_heartbeat_at: row.try_get("last_heartbeat_at")?,
            });
        }
        Ok(out)
    }

    /// Returns live telemetry keyed by `node_id` across the cluster (or local in-memory in single mode).
    pub async fn telemetry_map_for_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<HashMap<NodeId, LiveNodeTelemetry>, AppError> {
        let Some(ctx) = self.cluster.get() else {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut out = HashMap::new();
            for s in guard.values().filter(|s| s.workspace_id == workspace_id) {
                let tel = s.telemetry_snapshot();
                out.insert(
                    s.node_id,
                    LiveNodeTelemetry {
                        connected: true,
                        rtt_ms: tel.rtt_ms,
                        dropped_logs_total: tel.dropped_logs_total,
                        host_shell_enabled: tel.host_shell_enabled,
                        docker_available: tel.docker_available,
                        swarm_active: tel.swarm_active,
                    },
                );
            }
            return Ok(out);
        };

        let rows = sqlx::query(
            r#"
            SELECT ntr.node_id, ntr.rtt_ms, ntr.dropped_logs_total,
                   ntr.host_shell_enabled, ntr.docker_available, ntr.swarm_active
            FROM node_tunnel_routes ntr
            JOIN control_plane_replicas r ON r.replica_id = ntr.replica_id
            WHERE ntr.workspace_id = $1
            "#,
        )
        .bind(workspace_id.as_uuid())
        .fetch_all(&ctx.pool)
        .await?;

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let node_id = NodeId::from_uuid(row.try_get("node_id")?);
            out.insert(
                node_id,
                LiveNodeTelemetry {
                    connected: true,
                    rtt_ms: row
                        .try_get::<Option<i32>, _>("rtt_ms")?
                        .and_then(|v| u32::try_from(v).ok()),
                    dropped_logs_total: u64::try_from(row.try_get::<i64, _>("dropped_logs_total")?)
                        .unwrap_or(0),
                    host_shell_enabled: row.try_get("host_shell_enabled")?,
                    docker_available: Some(row.try_get("docker_available")?),
                    swarm_active: Some(row.try_get("swarm_active")?),
                },
            );
        }
        Ok(out)
    }

    pub async fn session_telemetry_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<Option<LiveNodeTelemetry>, AppError> {
        if let Some(local) = self.session_telemetry(workspace_id, node_id) {
            return Ok(Some(local));
        }
        let Some(ctx) = self.cluster.get() else {
            return Ok(None);
        };
        let row = sqlx::query(
            r#"
            SELECT ntr.rtt_ms, ntr.dropped_logs_total, ntr.host_shell_enabled,
                   ntr.docker_available, ntr.swarm_active
            FROM node_tunnel_routes ntr
            JOIN control_plane_replicas r ON r.replica_id = ntr.replica_id
            WHERE ntr.node_id = $1
              AND ntr.workspace_id = $2
            "#,
        )
        .bind(node_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&ctx.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        Ok(Some(LiveNodeTelemetry {
            connected: true,
            rtt_ms: r
                .try_get::<Option<i32>, _>("rtt_ms")?
                .and_then(|v| u32::try_from(v).ok()),
            dropped_logs_total: u64::try_from(r.try_get::<i64, _>("dropped_logs_total")?)
                .unwrap_or(0),
            host_shell_enabled: r.try_get::<bool, _>("host_shell_enabled")?,
            docker_available: Some(r.try_get::<bool, _>("docker_available")?),
            swarm_active: Some(r.try_get::<bool, _>("swarm_active")?),
        }))
    }

    pub fn set_host_shell_approved(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        approved: bool,
    ) {
        let session = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .get(&node_id)
                .filter(|s| s.workspace_id == workspace_id)
                .cloned()
        };
        if let Some(sess) = session {
            sess.update_telemetry(|t| {
                t.host_shell_approved = approved;
                t.host_shell_enabled = t.host_shell_reported && approved;
            });
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub async fn mark_node_online(
    pool: &PgPool,
    in_memory: Option<&InMemoryNodeStore>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<(), AppError> {
    mark_node_online_with_approval(pool, in_memory, workspace_id, node_id, hb)
        .await
        .map(|_| ())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn mark_node_online_with_approval(
    pool: &PgPool,
    in_memory: Option<&InMemoryNodeStore>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<bool, AppError> {
    if let Some(store) = in_memory {
        store.mark_online(node_id, hb);
        return Ok(store.get(node_id).is_some_and(|n| n.host_shell_approved));
    }
    mark_node_online_pg_returning_approval(pool, workspace_id, node_id, hb).await
}

/// Marks a node `'online'` in PostgreSQL with refreshed timestamps and telemetry metadata.
pub async fn mark_node_online_pg(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<(), AppError> {
    mark_node_online_pg_returning_approval(pool, workspace_id, node_id, hb)
        .await
        .map(|_| ())
}

pub(crate) async fn mark_node_online_pg_returning_approval(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<bool, AppError> {
    let host_shell = hb.map(|h| h.host_shell_enabled);
    let agent_ver = hb.map(|h| h.agent_version.as_str());
    let os_arch = hb.map(|h| h.os_arch.as_str());
    let meta = hb.and_then(|h| {
        if h.docker_available.is_some() || h.swarm_active.is_some() {
            Some(serde_json::json!({
                "docker_available": h.docker_available,
                "swarm_active": h.swarm_active,
            }))
        } else {
            None
        }
    });

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let approved: Option<bool> = sqlx::query_scalar(
        "UPDATE nodes \
         SET status = 'online', \
             last_heartbeat_at = now(), \
             checked_at = now(), \
             host_shell_enabled = COALESCE($2, host_shell_enabled), \
             agent_version = COALESCE($3, agent_version), \
             os_arch = COALESCE($4, os_arch), \
             metadata = CASE WHEN $5::jsonb IS NULL THEN metadata ELSE metadata || $5::jsonb END, \
             updated_at = now() \
         WHERE id = $1 \
         RETURNING host_shell_approved",
    )
    .bind(node_id.as_uuid())
    .bind(host_shell)
    .bind(agent_ver)
    .bind(os_arch)
    .bind(meta.map(sqlx::types::Json))
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(approved.unwrap_or(false))
}

pub(crate) async fn mark_node_status_pg(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    status: &str,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE nodes \
         SET status = $2, checked_at = now(), updated_at = now() \
         WHERE id = $1",
    )
    .bind(node_id.as_uuid())
    .bind(status)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn detach_and_release_reserved(
    state: &AppState,
    session: &ActiveSession,
    guard: SessionSlotGuard,
    stage: &str,
) {
    let detached_offline = state
        .tunnel_hub
        .detach_cluster_route_and_should_mark_offline(session)
        .await;
    tracing::warn!(
        workspace_id = %session.workspace_id,
        node_id = %session.node_id,
        detached_offline,
        stage,
        "detached revoked tunnel session"
    );
    guard.release_now();
}

pub(super) fn parse_ping_rtt_ms(epoch: Instant, payload: &[u8]) -> Option<u32> {
    let bytes: [u8; 8] = payload.try_into().ok()?;
    let sent_us = u64::from_be_bytes(bytes);
    let now_us = epoch.elapsed().as_micros() as u64;
    let rtt_ms = now_us.saturating_sub(sent_us) / 1000;
    Some(u32::try_from(rtt_ms).unwrap_or(u32::MAX))
}

pub(super) fn emit_system_event(state: &AppState, event: SystemEvent) {
    crate::ha::event_bus::spawn_publish_system_event(
        state.pool.clone(),
        state.event_tx.clone(),
        state.replica_id,
        state.config.ha.internal_mesh_shared_secret.clone(),
        state.config.ha.is_cluster(),
        event,
    );
}
