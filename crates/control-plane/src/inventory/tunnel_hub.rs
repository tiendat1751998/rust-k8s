//! Thread-safe `TunnelHub` connection registry, RPC dispatcher, and multiplexed stream opener.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, DomainError, ErrorCode, NodeId, RpcRequest, TunnelFrame,
    WorkspaceId,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::AppError;
#[cfg(any(test, feature = "test-support"))]
use crate::inventory::node_state::InMemoryNodeStore;
use crate::inventory::node_state::{
    ConnectedAgentDto, HeartbeatTiming, LiveNodeTelemetry, TunnelPushEvent,
};
use crate::inventory::tokens::AuthenticatedNode;
use crate::inventory::tunnel_stream::{
    ActiveSession, AgentStreamHandle, ReservedSession, SessionSlotGuard,
};

pub const OUTBOUND_FRAME_CAPACITY: usize = 64;
const STREAM_CHANNEL_CAPACITY: usize = 128;
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_RPCS: usize = 1024;
const MAX_ACTIVE_STREAMS: usize = 512;
const PUSH_BUS_CAPACITY: usize = 256;

/// Central hub managing connected edge agent tunnels, RPC dispatch, and multiplexed streams.
pub struct TunnelHub {
    sessions: RwLock<HashMap<NodeId, Arc<ActiveSession>>>,
    timing: HeartbeatTiming,
    #[cfg(any(test, feature = "test-support"))]
    in_memory_store: Option<Arc<InMemoryNodeStore>>,
    push_tx: broadcast::Sender<TunnelPushEvent>,
    rpc_requests_total: AtomicU64,
    rpc_timeouts_total: AtomicU64,
}

impl TunnelHub {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new() -> Self {
        Self::with_timing(HeartbeatTiming::default())
    }

    pub fn with_timing(timing: HeartbeatTiming) -> Self {
        let (push_tx, _rx) = broadcast::channel(PUSH_BUS_CAPACITY);
        Self {
            sessions: RwLock::new(HashMap::new()),
            timing,
            #[cfg(any(test, feature = "test-support"))]
            in_memory_store: None,
            push_tx,
            rpc_requests_total: AtomicU64::new(0),
            rpc_timeouts_total: AtomicU64::new(0),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_in_memory(store: Arc<InMemoryNodeStore>, timing: HeartbeatTiming) -> Self {
        let mut hub = Self::with_timing(timing);
        hub.in_memory_store = Some(store);
        hub
    }

    pub const fn timing(&self) -> HeartbeatTiming {
        self.timing
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn in_memory_store(&self) -> Option<&InMemoryNodeStore> {
        self.in_memory_store.as_deref()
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
    ) -> Result<ReservedSession, AppError> {
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY);
        let session_id = Uuid::new_v4();
        let session = Arc::new(ActiveSession::new(
            session_id,
            node.node_id,
            node.workspace_id,
            node.hostname,
            node.runtime_kind,
            outbound_tx,
            close_notify,
        ));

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

    fn get_workspace_session(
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

    /// Workspace-isolated [`TunnelHub::dispatch_rpc`] verifying the live tunnel belongs to `workspace_id`.
    pub async fn dispatch_rpc_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        let session = self.get_workspace_session(workspace_id, node_id)?;
        self.dispatch_rpc_on_session(&session, cmd, timeout).await
    }

    async fn dispatch_rpc_on_session(
        &self,
        session: &ActiveSession,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        cmd.validate()?;
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);

        let rpc_id = Uuid::new_v4();
        let frame = TunnelFrame::encode_rpc_request(&RpcRequest { id: rpc_id, cmd })?;
        let (tx_resp, rx_resp) = oneshot::channel();
        insert_pending_rpc(session, rpc_id, tx_resp)?;

        let deadline = Instant::now() + timeout;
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

        match tokio::time::timeout_at(deadline, rx_resp).await {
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
        }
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

    /// Workspace-isolated [`TunnelHub::open_stream`] verifying `node_id` belongs to `workspace_id`.
    pub async fn open_stream_in_workspace(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        let session = self.get_workspace_session(workspace_id, node_id)?;
        self.open_stream_on_session(&session, cmd).await
    }

    async fn open_stream_on_session(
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

        let rpc_id = Uuid::new_v4();
        let mut frame = match TunnelFrame::encode_rpc_request(&RpcRequest { id: rpc_id, cmd }) {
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

    /// Signals any active session for `node_id` to disconnect immediately.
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

#[cfg(any(test, feature = "test-support"))]
impl Default for TunnelHub {
    fn default() -> Self {
        Self::new()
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
