//! Thread-safe `TunnelHub` connection registry, RPC dispatcher, and multiplexed stream opener.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, DomainError, ErrorCode, NodeId, RpcRequest, TunnelFrame,
    WorkspaceId,
};
use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::crypto::EnvelopeCipher;
use crate::error::AppError;
use crate::ha::mesh::MeshClient;
use crate::ha::{
    AttachRouteArgs, RouteHeartbeatUpdate, attach_node_route, detach_node_route, lookup_node_route,
    update_node_route_heartbeat,
};
use crate::inventory::node_state::{HeartbeatTiming, LiveNodeTelemetry, TunnelPushEvent};
use crate::inventory::tokens::AuthenticatedNode;
use crate::inventory::tunnel_rpc_auth::TunnelRpcSigner;
use crate::inventory::tunnel_stream::{
    ActiveSession, AgentStreamHandle, ReservedSession, SessionSlotGuard,
};
use crate::observability::LatencyHistogram;

pub const OUTBOUND_FRAME_CAPACITY: usize = 64;
const STREAM_CHANNEL_CAPACITY: usize = 128;
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_RPCS: usize = 1024;
const MAX_ACTIVE_STREAMS: usize = 512;
const PUSH_BUS_CAPACITY: usize = 256;

/// Central hub managing connected edge agent tunnels, RPC dispatch, and multiplexed streams.
pub struct TunnelHub {
    pub(super) sessions: RwLock<HashMap<NodeId, Arc<ActiveSession>>>,
    timing: HeartbeatTiming,
    push_tx: broadcast::Sender<TunnelPushEvent>,
    rpc_requests_total: AtomicU64,
    rpc_timeouts_total: AtomicU64,
    rpc_latency: LatencyHistogram,
    pub(super) cluster: OnceLock<ClusterMeshContext>,
    rpc_signer: OnceLock<Arc<TunnelRpcSigner>>,
}

impl TunnelHub {
    pub fn with_timing(timing: HeartbeatTiming) -> Self {
        let (push_tx, _rx) = broadcast::channel(PUSH_BUS_CAPACITY);
        Self {
            sessions: RwLock::new(HashMap::new()),
            timing,
            push_tx,
            rpc_requests_total: AtomicU64::new(0),
            rpc_timeouts_total: AtomicU64::new(0),
            rpc_latency: LatencyHistogram::new(),
            cluster: OnceLock::new(),
            rpc_signer: OnceLock::new(),
        }
    }

    /// Enables mandatory Ed25519 command signing, active capability lease attachment,
    /// and ephemeral X25519 vault secret sealing on every outgoing RPC and stream open.
    pub fn enable_rpc_signing(
        &self,
        pool: PgPool,
        crypto: Arc<EnvelopeCipher>,
        signing_key: Arc<ed25519_dalek::SigningKey>,
    ) {
        let _already =
            self.rpc_signer
                .set(Arc::new(TunnelRpcSigner::new(pool, crypto, signing_key)));
    }

    pub fn rpc_latency(&self) -> &LatencyHistogram {
        &self.rpc_latency
    }

    pub const fn timing(&self) -> HeartbeatTiming {
        self.timing
    }

    pub fn subscribe_push_events(&self) -> broadcast::Receiver<TunnelPushEvent> {
        self.push_tx.subscribe()
    }

    pub(crate) fn publish_push_event(&self, event: TunnelPushEvent) {
        if self.push_tx.receiver_count() > 0
            && let Err(err) = self.push_tx.send(event)
        {
            tracing::trace!(error = %err, "push event broadcast had no active subscribers");
        }
    }

    pub(crate) fn reserve_session(
        self: &Arc<Self>,
        node: AuthenticatedNode,
        close_notify: CancellationToken,
        bearer_token_digest: Option<String>,
    ) -> Result<ReservedSession, AppError> {
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY);
        let session_id = Uuid::new_v4();
        let session = Arc::new(
            ActiveSession::new(
                session_id,
                node.node_id,
                node.workspace_id,
                node.hostname,
                node.runtime_kind,
                outbound_tx,
                close_notify,
            )
            .with_bearer_digest(bearer_token_digest),
        );

        {
            let mut guard = self
                .sessions
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.contains_key(&node.node_id) {
                return Err(DomainError::TunnelAlreadyActive.into());
            }
            guard.insert(node.node_id, Arc::clone(&session));
        }

        let guard = SessionSlotGuard::new(Arc::clone(self), node.node_id, session_id);
        Ok(ReservedSession {
            session,
            outbound_rx,
            guard,
        })
    }

    pub(crate) fn release_slot_if_matches(&self, node_id: NodeId, session_id: Uuid) {
        let mut guard = self
            .sessions
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.get(&node_id)
            && existing.session_id == session_id
        {
            guard.remove(&node_id);
        }
    }

    fn get_session(&self, node_id: NodeId) -> Result<Arc<ActiveSession>, AppError> {
        let guard = self
            .sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(&node_id).cloned().ok_or_else(|| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "target edge node tunnel is not connected",
            )
        })
    }

    pub(super) fn get_workspace_session(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<Arc<ActiveSession>, AppError> {
        let session = self.get_session(node_id)?;
        if session.workspace_id != workspace_id {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "node not found in workspace",
            ));
        }
        Ok(session)
    }

    /// Dispatches a compiled [`AgentCommand`] RPC to `node_id` and awaits an [`AgentResponse`].
    pub async fn dispatch_rpc(
        &self,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        let session = self.get_session(node_id)?;
        self.dispatch_rpc_on_session(&session, cmd, timeout).await
    }

    /// Workspace-isolated [`TunnelHub::dispatch_rpc`] with cluster `:8081` mesh forwarding on local miss.
    pub async fn dispatch_rpc_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        match self.get_workspace_session(workspace_id, node_id) {
            Ok(session) => self.dispatch_rpc_on_session(&session, cmd, timeout).await,
            Err(err)
                if err.status() == axum::http::StatusCode::BAD_GATEWAY
                    && self.cluster.get().is_some() =>
            {
                self.cluster_dispatch_rpc(workspace_id, node_id, cmd, timeout)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn dispatch_rpc_on_session(
        &self,
        session: &ActiveSession,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        cmd.validate()?;
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();

        let auth = match self.rpc_signer.get() {
            Some(signer) => Some(
                signer
                    .sign_command(session.workspace_id, session.node_id, &cmd)
                    .await?,
            ),
            None => None,
        };
        let rpc_id = Uuid::new_v4();
        let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: rpc_id,
            cmd,
            auth,
        })?;
        let (tx_resp, rx_resp) = oneshot::channel();
        insert_pending_rpc(session, rpc_id, tx_resp)?;

        let deadline = started + timeout;
        match tokio::time::timeout_at(deadline, session.outbound_tx.send(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                remove_pending_rpc(session, rpc_id);
                return Err(AppError::new(
                    ErrorCode::AgentUnreachable,
                    "agent tunnel disconnected before RPC dispatch",
                ));
            }
            Err(_) => {
                remove_pending_rpc(session, rpc_id);
                self.rpc_timeouts_total.fetch_add(1, Ordering::Relaxed);
                return Err(AppError::new(
                    ErrorCode::UpstreamTimeout,
                    "timed out queuing RPC to agent tunnel",
                ));
            }
        }

        let res = match tokio::time::timeout_at(deadline, rx_resp).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "agent tunnel closed while awaiting RPC response",
            )),
            Err(_) => {
                remove_pending_rpc(session, rpc_id);
                self.rpc_timeouts_total.fetch_add(1, Ordering::Relaxed);
                Err(AppError::new(
                    ErrorCode::UpstreamTimeout,
                    "agent RPC response timed out",
                ))
            }
        };
        self.rpc_latency.observe(started.elapsed());
        res
    }

    /// Opens a multiplexed bidirectional stream (`StreamLogs`, `ExecContainer`, `OpenHostPty`).
    pub async fn open_stream(
        &self,
        node_id: NodeId,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        let session = self.get_session(node_id)?;
        self.open_stream_on_session(&session, cmd).await
    }

    /// Workspace-isolated [`TunnelHub::open_stream`] verifying `node_id` belongs to `workspace_id`,
    /// forwarding over the `:8081` replica mesh in cluster mode if attached on another replica.
    pub async fn open_stream_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        match self.get_workspace_session(workspace_id, node_id) {
            Ok(session) => self.open_stream_on_session(&session, cmd).await,
            Err(err)
                if err.status() == axum::http::StatusCode::BAD_GATEWAY
                    && self.cluster.get().is_some() =>
            {
                self.cluster_open_stream(workspace_id, node_id, cmd).await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn open_stream_on_session(
        &self,
        session: &ActiveSession,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        cmd.validate()?;
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);

        let stream_id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        {
            let mut guard = session
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.len() >= MAX_ACTIVE_STREAMS {
                return Err(AppError::rate_limited(1));
            }
            guard.insert(stream_id, stream_tx);
        }

        let auth = match self.rpc_signer.get() {
            Some(signer) => match signer
                .sign_command(session.workspace_id, session.node_id, &cmd)
                .await
            {
                Ok(signed) => Some(signed),
                Err(err) => {
                    remove_active_stream(session, stream_id);
                    return Err(err);
                }
            },
            None => None,
        };

        let rpc_id = Uuid::new_v4();
        let mut frame = match TunnelFrame::encode_rpc_request(&RpcRequest {
            id: rpc_id,
            cmd,
            auth,
        }) {
            Ok(f) => f,
            Err(err) => {
                remove_active_stream(session, stream_id);
                return Err(err.into());
            }
        };
        frame.stream_id = stream_id;

        let (tx_resp, rx_resp) = oneshot::channel();
        if let Err(err) = insert_pending_rpc(session, rpc_id, tx_resp) {
            remove_active_stream(session, stream_id);
            return Err(err);
        }

        let deadline = Instant::now() + STREAM_OPEN_TIMEOUT;
        if tokio::time::timeout_at(deadline, session.outbound_tx.send(frame))
            .await
            .is_err()
        {
            remove_pending_rpc(session, rpc_id);
            remove_active_stream(session, stream_id);
            return Err(AppError::new(
                ErrorCode::UpstreamTimeout,
                "timed out sending stream open request to agent",
            ));
        }

        match tokio::time::timeout_at(deadline, rx_resp).await {
            Ok(Ok(AgentResponse::StreamOpened { .. })) => Ok(AgentStreamHandle::new(
                session.node_id,
                stream_id,
                stream_rx,
                session.outbound_tx.clone(),
                Arc::clone(&session.active_streams),
            )),
            Ok(Ok(AgentResponse::Error { code, message })) => {
                remove_active_stream(session, stream_id);
                Err(AppError::new(code, message))
            }
            Ok(Ok(_)) => {
                remove_active_stream(session, stream_id);
                Err(AppError::new(
                    ErrorCode::InternalError,
                    "agent returned non-stream response for stream open request",
                ))
            }
            Ok(Err(_)) => {
                remove_active_stream(session, stream_id);
                Err(AppError::new(
                    ErrorCode::AgentUnreachable,
                    "agent tunnel disconnected before opening stream",
                ))
            }
            Err(_) => {
                remove_pending_rpc(session, rpc_id);
                remove_active_stream(session, stream_id);
                self.rpc_timeouts_total.fetch_add(1, Ordering::Relaxed);
                Err(AppError::new(
                    ErrorCode::UpstreamTimeout,
                    "timed out awaiting stream open from agent",
                ))
            }
        }
    }

    /// Signals any active local session for `node_id` to disconnect immediately.
    pub async fn disconnect_node(&self, node_id: NodeId) -> bool {
        let session = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(&node_id).cloned()
        };
        if let Some(s) = session {
            s.close_notify.cancel();
            true
        } else {
            false
        }
    }

    pub fn is_connected_in_workspace(&self, workspace_id: WorkspaceId, node_id: NodeId) -> bool {
        let guard = self
            .sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(&node_id)
            .is_some_and(|s| s.workspace_id == workspace_id)
    }

    pub fn session_telemetry(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Option<LiveNodeTelemetry> {
        let session = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .get(&node_id)
                .filter(|s| s.workspace_id == workspace_id)
                .cloned()
        }?;
        let tel = session.telemetry_snapshot();
        Some(LiveNodeTelemetry {
            connected: true,
            rtt_ms: tel.rtt_ms,
            dropped_logs_total: tel.dropped_logs_total,
            host_shell_enabled: tel.host_shell_enabled,
            docker_available: tel.docker_available,
            swarm_active: tel.swarm_active,
        })
    }

    pub fn connected_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn rpc_requests_total(&self) -> u64 {
        self.rpc_requests_total.load(Ordering::Relaxed)
    }

    pub fn rpc_timeouts_total(&self) -> u64 {
        self.rpc_timeouts_total.load(Ordering::Relaxed)
    }
}

fn insert_pending_rpc(
    session: &ActiveSession,
    rpc_id: Uuid,
    tx_resp: oneshot::Sender<AgentResponse>,
) -> Result<(), AppError> {
    let mut guard = session
        .pending_rpcs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.len() >= MAX_PENDING_RPCS {
        return Err(AppError::rate_limited(1));
    }
    guard.insert(rpc_id, tx_resp);
    Ok(())
}

fn remove_pending_rpc(session: &ActiveSession, rpc_id: Uuid) {
    let mut guard = session
        .pending_rpcs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(&rpc_id);
}

fn remove_active_stream(session: &ActiveSession, stream_id: u64) {
    let mut guard = session
        .active_streams
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(&stream_id);
}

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
        bearer_token_digest: Option<String>,
    ) -> Result<ReservedSession, AppError> {
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY);
        let session_id = Uuid::new_v4();
        let session = Arc::new(
            ActiveSession::with_generation(
                session_id,
                node.node_id,
                node.workspace_id,
                node.hostname,
                node.runtime_kind,
                outbound_tx,
                close_notify,
                generation,
            )
            .with_bearer_digest(bearer_token_digest),
        );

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
        self.fence_local_node_if_matching(workspace_id, node_id, max_generation, None)
            .await
    }

    /// Fences a local Bearer tunnel session only when its authenticated token digest matches `bearer_digest`.
    pub async fn fence_local_node_if_bearer_digest(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        max_generation: i64,
        bearer_digest: &str,
    ) -> bool {
        self.fence_local_node_if_matching(
            workspace_id,
            node_id,
            max_generation,
            Some(bearer_digest),
        )
        .await
    }

    /// Fences a local tunnel session when `workspace_id` matches, `generation <= max_generation`,
    /// and (when provided) `bearer_token_digest` equals `required_bearer_digest`.
    pub async fn fence_local_node_if_matching(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        max_generation: i64,
        required_bearer_digest: Option<&str>,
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
        if let Some(required) = required_bearer_digest
            && s.bearer_token_digest.as_deref() != Some(required)
        {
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
        self.disconnect_node_in_workspace_impl(workspace_id, node_id, None)
            .await
    }

    /// Workspace-scoped disconnect scoped strictly to an active Bearer session matching `revoked_bearer_digest`.
    /// Leaves active `T2` or mTLS sessions untouched.
    pub async fn disconnect_node_for_revoked_bearer_checked(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        revoked_bearer_digest: &str,
    ) -> Result<bool, AppError> {
        self.disconnect_node_in_workspace_impl(workspace_id, node_id, Some(revoked_bearer_digest))
            .await
    }

    async fn disconnect_node_in_workspace_impl(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        required_bearer_digest: Option<&str>,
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
            if let Some(required) = required_bearer_digest
                && s.bearer_token_digest.as_deref() != Some(required)
            {
                return Ok(false);
            }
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
                .fence_node_with_bearer_digest(
                    &target.internal_url,
                    workspace_id,
                    node_id,
                    target.generation,
                    required_bearer_digest,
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
