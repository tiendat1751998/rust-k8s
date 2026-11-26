//! Cluster-mode HA routing, CAS generation fencing, `:8081` mesh forwarding, and fleet queries.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{AgentCommand, AgentResponse, DomainError, ErrorCode, NodeId, WorkspaceId};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::AppError;
use crate::ha::mesh::MeshClient;
use crate::ha::{
    AttachRouteArgs, RouteHeartbeatUpdate, attach_node_route, detach_node_route, lookup_node_route,
    update_node_route_heartbeat,
};
use crate::inventory::tokens::AuthenticatedNode;
use crate::inventory::tunnel_hub::{OUTBOUND_FRAME_CAPACITY, TunnelHub};
use crate::inventory::tunnel_stream::{
    ActiveSession, AgentStreamHandle, ReservedSession, SessionSlotGuard,
};

#[derive(Clone)]
pub(super) struct ClusterMeshContext {
    pub pool: PgPool,
    pub replica_id: Uuid,
    pub internal_url: String,
    pub mesh: Arc<MeshClient>,
}

impl TunnelHub {
    /// Configures cluster-mode PG routing and signed `:8081` mesh forwarding.
    pub fn enable_cluster_mesh(
        &self,
        pool: PgPool,
        replica_id: Uuid,
        internal_url: String,
        mesh: Arc<MeshClient>,
    ) {
        let ctx = ClusterMeshContext {
            pool,
            replica_id,
            internal_url,
            mesh,
        };
        if self.cluster.set(ctx).is_err() {
            tracing::warn!("TunnelHub cluster mesh context was already initialized");
        }
    }

    /// Claims a monotonic `generation` in `node_tunnel_routes` and fences any stale replica session.
    pub(crate) async fn attach_and_fence_cluster_route(
        &self,
        node: &AuthenticatedNode,
    ) -> Result<Option<i64>, AppError> {
        let Some(ctx) = self.cluster.get() else {
            return Ok(None);
        };
        let outcome = attach_node_route(
            &ctx.pool,
            &AttachRouteArgs {
                node_id: node.node_id,
                workspace_id: node.workspace_id,
                replica_id: ctx.replica_id,
                internal_url: ctx.internal_url.clone(),
                host_shell_enabled: false,
                docker_available: false,
                swarm_active: false,
            },
        )
        .await?;

        if let Some(prev) = outcome.previous
            && prev.replica_id != ctx.replica_id
            && let Err(err) = ctx
                .mesh
                .fence_node(
                    &prev.internal_url,
                    node.workspace_id,
                    node.node_id,
                    prev.generation,
                )
                .await
        {
            tracing::warn!(
                node_id = %node.node_id,
                prev_replica_id = %prev.replica_id,
                prev_generation = prev.generation,
                error = ?err,
                "best-effort remote stale tunnel fencing failed"
            );
        }

        Ok(Some(outcome.generation))
    }

    /// Reserves a cluster tunnel slot for `generation`, atomically replacing any older local stale socket.
    pub(crate) fn reserve_session_for_cluster(
        self: &Arc<Self>,
        node: AuthenticatedNode,
        generation: i64,
        close_notify: CancellationToken,
    ) -> Result<ReservedSession, AppError> {
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY);
        let session_id = Uuid::new_v4();
        let session = Arc::new(ActiveSession::with_generation(
            session_id,
            node.node_id,
            node.workspace_id,
            node.hostname,
            node.runtime_kind,
            outbound_tx,
            close_notify,
            generation,
        ));

        let evicted = {
            let mut guard = self
                .sessions
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = guard.get(&node.node_id)
                && existing.generation() >= generation
            {
                return Err(DomainError::TunnelAlreadyActive.into());
            }
            guard.insert(node.node_id, Arc::clone(&session))
        };

        if let Some(old_session) = evicted {
            old_session.close_notify.cancel();
        }

        let guard = SessionSlotGuard::new(Arc::clone(self), node.node_id, session_id);
        Ok(ReservedSession {
            session,
            outbound_rx,
            guard,
        })
    }

    pub(crate) async fn sync_cluster_heartbeat(&self, session: &ActiveSession) {
        let Some(ctx) = self.cluster.get() else {
            return;
        };
        let generation = session.generation();
        if generation <= 0 {
            return;
        }
        let tel = session.telemetry_snapshot();
        let rtt_ms = tel.rtt_ms.map(|v| i32::try_from(v).unwrap_or(i32::MAX));
        let dropped = i64::try_from(tel.dropped_logs_total).unwrap_or(i64::MAX);
        if let Err(err) = update_node_route_heartbeat(
            &ctx.pool,
            &RouteHeartbeatUpdate {
                node_id: session.node_id,
                replica_id: ctx.replica_id,
                generation,
                rtt_ms,
                dropped_logs_total: dropped,
                host_shell_enabled: tel.host_shell_enabled,
                docker_available: tel.docker_available.unwrap_or(false),
                swarm_active: tel.swarm_active.unwrap_or(false),
            },
        )
        .await
        {
            tracing::debug!(
                node_id = %session.node_id,
                generation = generation,
                error = %err,
                "node_tunnel_routes heartbeat sync skipped"
            );
        }
    }

    /// CAS-deletes this session's `node_tunnel_routes` row; returns `false` if already taken over.
    pub(crate) async fn detach_cluster_route_and_should_mark_offline(
        &self,
        session: &ActiveSession,
    ) -> bool {
        let Some(ctx) = self.cluster.get() else {
            return true;
        };
        let generation = session.generation();
        if generation <= 0 {
            return true;
        }
        match detach_node_route(&ctx.pool, session.node_id, ctx.replica_id, generation).await {
            Ok(deleted) => deleted,
            Err(err) => {
                tracing::warn!(
                    node_id = %session.node_id,
                    generation = generation,
                    error = %err,
                    "failed CAS-deleting node_tunnel_routes row on detach"
                );
                false
            }
        }
    }

    /// Dispatches an RPC strictly to a local session on this replica (used by `:8081` mesh server).
    pub async fn dispatch_local_rpc_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        expected_generation: Option<i64>,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        let session = self.get_workspace_session(workspace_id, node_id)?;
        if let Some(expected_gen) = expected_generation
            && session.generation() != expected_gen
        {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "stale tunnel route generation on replica",
            ));
        }
        self.dispatch_rpc_on_session(&session, cmd, timeout).await
    }

    /// Opens a stream strictly against a local session on this replica (used by `:8081` mesh server).
    pub async fn open_local_stream_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        expected_generation: Option<i64>,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        let session = self.get_workspace_session(workspace_id, node_id)?;
        if let Some(expected_gen) = expected_generation
            && session.generation() != expected_gen
        {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "stale tunnel route generation on replica",
            ));
        }
        self.open_stream_on_session(&session, cmd).await
    }

    /// Fences a local tunnel session only when `workspace_id` matches and `generation <= max_generation`.
    pub async fn fence_local_node_if_generation_lte(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        max_generation: i64,
    ) -> bool {
        let session = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(&node_id).cloned()
        };
        let Some(s) = session else {
            return false;
        };
        if s.workspace_id != workspace_id || s.generation() > max_generation {
            return false;
        }
        s.close_notify.cancel();
        true
    }

    /// Staggers `Close(1001 GoingAway)` across active local agent tunnels and CAS-deletes routes.
    pub async fn drain_staggered(&self, total_stagger: Duration) {
        let sessions: Vec<Arc<ActiveSession>> = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.values().cloned().collect()
        };
        if sessions.is_empty() {
            return;
        }

        let step = if sessions.len() > 1 && !total_stagger.is_zero() {
            total_stagger / u32::try_from(sessions.len()).unwrap_or(u32::MAX)
        } else {
            Duration::ZERO
        };

        for (idx, session) in sessions.iter().enumerate() {
            if idx > 0 && !step.is_zero() {
                tokio::time::sleep(step).await;
            }
            session.drain_close.store(true, Ordering::Release);
            session.close_notify.cancel();
        }
    }

    pub(super) async fn cluster_dispatch_rpc(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        let Some(ctx) = self.cluster.get() else {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "target edge node tunnel is not connected",
            ));
        };
        let target = lookup_node_route(&ctx.pool, workspace_id, node_id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "target edge node tunnel is not connected",
                )
            })?;
        if target.replica_id == ctx.replica_id {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "target edge node tunnel is not connected on this replica",
            ));
        }
        ctx.mesh
            .send_rpc(
                &target.internal_url,
                workspace_id,
                node_id,
                target.generation,
                cmd,
                timeout,
            )
            .await
    }

    pub(super) async fn cluster_open_stream(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        let Some(ctx) = self.cluster.get() else {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "target edge node tunnel is not connected",
            ));
        };
        let target = lookup_node_route(&ctx.pool, workspace_id, node_id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "target edge node tunnel is not connected",
                )
            })?;
        if target.replica_id == ctx.replica_id {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "target edge node tunnel is not connected on this replica",
            ));
        }
        ctx.mesh
            .open_stream(
                &target.internal_url,
                workspace_id,
                node_id,
                target.generation,
                cmd,
            )
            .await
    }

    /// Workspace-scoped disconnect routing across local sessions or `:8081` replica mesh with retries.
    pub async fn disconnect_node_in_workspace_checked(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<bool, AppError> {
        let local = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .get(&node_id)
                .filter(|s| s.workspace_id == workspace_id)
                .cloned()
        };
        if let Some(s) = local {
            s.close_notify.cancel();
            return Ok(true);
        }
        let Some(ctx) = self.cluster.get() else {
            return Ok(false);
        };
        let Some(target) = lookup_node_route(&ctx.pool, workspace_id, node_id).await? else {
            return Ok(false);
        };
        if target.replica_id == ctx.replica_id {
            return Ok(false);
        }

        const RETRY_DELAYS_MS: [u64; 2] = [50, 150];
        let mut attempt = 0_usize;
        loop {
            match ctx
                .mesh
                .fence_node(
                    &target.internal_url,
                    workspace_id,
                    node_id,
                    target.generation,
                )
                .await
            {
                Ok(()) => return Ok(true),
                Err(err) if attempt < RETRY_DELAYS_MS.len() => {
                    let backoff = Duration::from_millis(RETRY_DELAYS_MS[attempt]);
                    attempt += 1;
                    tracing::warn!(
                        %workspace_id,
                        %node_id,
                        replica_id = %target.replica_id,
                        attempt,
                        error = ?err,
                        "transient :8081 mesh fence_node failed; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Best-effort workspace-scoped disconnect routing across local sessions or `:8081` replica mesh.
    pub async fn disconnect_node_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> bool {
        match self
            .disconnect_node_in_workspace_checked(workspace_id, node_id)
            .await
        {
            Ok(disconnected) => disconnected,
            Err(err) => {
                tracing::warn!(%workspace_id, %node_id, error = ?err, "mesh node disconnect failed");
                false
            }
        }
    }
}
