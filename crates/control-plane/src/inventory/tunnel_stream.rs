//! Active session multiplexer state, slot reservation guard, and `AgentStreamHandle`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};
use common::{
    AgentResponse, DomainError, ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, NodeHealthSummary,
    NodeId, TUNNEL_PROTOCOL_VERSION, TunnelFrame, WorkspaceId,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::AppError;
use crate::inventory::node_state::StreamChunk;
use crate::inventory::tunnel_hub::TunnelHub;
use crate::inventory::{NodeStatus, RuntimeKind};

#[derive(Debug, Clone)]
pub(crate) struct SessionTelemetry {
    pub status: NodeStatus,
    pub rtt_ms: Option<u32>,
    pub dropped_logs_total: u64,
    pub host_shell_enabled: bool,
    pub host_shell_reported: bool,
    pub host_shell_approved: bool,
    pub docker_available: Option<bool>,
    pub swarm_active: Option<bool>,
    pub agent_version: Option<String>,
    pub os_arch: Option<String>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub health_summary: Option<NodeHealthSummary>,
}

pub(crate) struct ActiveSession {
    pub session_id: Uuid,
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub connected_at: DateTime<Utc>,
    pub outbound_tx: mpsc::Sender<TunnelFrame>,
    pub pending_rpcs: Mutex<HashMap<Uuid, oneshot::Sender<AgentResponse>>>,
    pub active_streams: Arc<Mutex<HashMap<u64, mpsc::Sender<StreamChunk>>>>,
    pub next_stream_id: AtomicU64,
    pub telemetry: RwLock<SessionTelemetry>,
    pub close_notify: CancellationToken,
    pub generation: AtomicI64,
    pub drain_close: AtomicBool,
    pub bearer_token_digest: Option<String>,
}

impl ActiveSession {
    pub(crate) fn new(
        session_id: Uuid,
        node_id: NodeId,
        workspace_id: WorkspaceId,
        hostname: String,
        runtime_kind: RuntimeKind,
        outbound_tx: mpsc::Sender<TunnelFrame>,
        close_notify: CancellationToken,
    ) -> Self {
        Self::with_generation(
            session_id,
            node_id,
            workspace_id,
            hostname,
            runtime_kind,
            outbound_tx,
            close_notify,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_generation(
        session_id: Uuid,
        node_id: NodeId,
        workspace_id: WorkspaceId,
        hostname: String,
        runtime_kind: RuntimeKind,
        outbound_tx: mpsc::Sender<TunnelFrame>,
        close_notify: CancellationToken,
        generation: i64,
    ) -> Self {
        let now = Utc::now();
        Self {
            session_id,
            node_id,
            workspace_id,
            hostname,
            runtime_kind,
            connected_at: now,
            outbound_tx,
            pending_rpcs: Mutex::new(HashMap::new()),
            active_streams: Arc::new(Mutex::new(HashMap::new())),
            next_stream_id: AtomicU64::new(1),
            telemetry: RwLock::new(SessionTelemetry {
                status: NodeStatus::Online,
                rtt_ms: None,
                dropped_logs_total: 0,
                host_shell_enabled: false,
                host_shell_reported: false,
                host_shell_approved: false,
                docker_available: None,
                swarm_active: None,
                agent_version: None,
                os_arch: None,
                last_heartbeat_at: Some(now),
                health_summary: None,
            }),
            close_notify,
            generation: AtomicI64::new(generation),
            drain_close: AtomicBool::new(false),
            bearer_token_digest: None,
        }
    }

    pub(crate) fn with_bearer_digest(mut self, digest: Option<String>) -> Self {
        self.bearer_token_digest = digest;
        self
    }

    pub(crate) fn generation(&self) -> i64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn telemetry_snapshot(&self) -> SessionTelemetry {
        self.telemetry
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn update_telemetry<F>(&self, f: F)
    where
        F: FnOnce(&mut SessionTelemetry),
    {
        let mut guard = self
            .telemetry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard);
    }

    pub(crate) fn resolve_rpc(&self, id: Uuid, resp: AgentResponse) -> bool {
        let tx = {
            let mut guard = self
                .pending_rpcs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&id)
        };
        match tx {
            Some(sender) => sender.send(resp).is_ok(),
            None => false,
        }
    }

    pub(crate) fn push_stream_chunk(&self, stream_id: u64, chunk: StreamChunk) {
        let close = matches!(chunk, StreamChunk::Closed);
        let sender = {
            let mut guard = self
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if close {
                guard.remove(&stream_id)
            } else {
                guard.get(&stream_id).cloned()
            }
        };
        if let Some(tx) = sender
            && let Err(err) = tx.try_send(chunk)
        {
            tracing::debug!(stream_id, error = %err, "stream consumer backpressure/closed");
        }
    }

    pub(crate) fn fail_all_pending(&self) {
        let rpcs: Vec<oneshot::Sender<AgentResponse>> = {
            let mut guard = self
                .pending_rpcs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.drain().map(|(_, tx)| tx).collect()
        };
        drop(rpcs);

        let streams: Vec<mpsc::Sender<StreamChunk>> = {
            let mut guard = self
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in streams {
            if let Err(err) = tx.try_send(StreamChunk::Closed) {
                tracing::trace!(error = %err, "stream receiver already dropped on disconnect");
            }
        }
    }
}

/// RAII reservation ensuring `TunnelHub` releases the exact `session_id` slot on upgrade/task drop.
pub(crate) struct SessionSlotGuard {
    hub: Arc<TunnelHub>,
    node_id: NodeId,
    session_id: Uuid,
    armed: bool,
}

impl SessionSlotGuard {
    pub(crate) fn new(hub: Arc<TunnelHub>, node_id: NodeId, session_id: Uuid) -> Self {
        Self {
            hub,
            node_id,
            session_id,
            armed: true,
        }
    }

    pub(crate) fn release_now(mut self) {
        self.armed = false;
        self.hub
            .release_slot_if_matches(self.node_id, self.session_id);
    }
}

impl Drop for SessionSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.hub
                .release_slot_if_matches(self.node_id, self.session_id);
        }
    }
}

pub(crate) struct ReservedSession {
    pub session: Arc<ActiveSession>,
    pub outbound_rx: mpsc::Receiver<TunnelFrame>,
    pub guard: SessionSlotGuard,
}

/// Multiplexed handle to an active agent stream (`StreamLogs`, `ExecContainer`, `OpenHostPty`).
pub struct AgentStreamHandle {
    node_id: NodeId,
    stream_id: u64,
    rx: mpsc::Receiver<StreamChunk>,
    outbound_tx: mpsc::Sender<TunnelFrame>,
    active_streams: Arc<Mutex<HashMap<u64, mpsc::Sender<StreamChunk>>>>,
    closed: bool,
}

impl AgentStreamHandle {
    pub(crate) fn new(
        node_id: NodeId,
        stream_id: u64,
        rx: mpsc::Receiver<StreamChunk>,
        outbound_tx: mpsc::Sender<TunnelFrame>,
        active_streams: Arc<Mutex<HashMap<u64, mpsc::Sender<StreamChunk>>>>,
    ) -> Self {
        Self {
            node_id,
            stream_id,
            rx,
            outbound_tx,
            active_streams,
            closed: false,
        }
    }

    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub async fn recv(&mut self) -> Option<StreamChunk> {
        self.rx.recv().await
    }

    /// Sends bidirectional `FrameKind::StreamData` bytes (e.g., PTY/exec stdin) within `1 MiB` frame cap.
    pub async fn send_data(&self, payload: Vec<u8>) -> Result<(), AppError> {
        if payload.len() > MAX_TUNNEL_FRAME_BYTES {
            return Err(DomainError::FrameTooLarge {
                size: payload.len(),
                max: MAX_TUNNEL_FRAME_BYTES,
            }
            .into());
        }
        let frame = TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: self.stream_id,
            kind: FrameKind::StreamData,
            payload,
        };
        self.outbound_tx.send(frame).await.map_err(|_| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "agent tunnel closed while writing stream frame",
            )
        })
    }

    /// Sends `FrameKind::StreamClose` and removes this stream from the session multiplexer.
    pub async fn close(mut self) -> Result<(), AppError> {
        self.closed = true;
        {
            let mut guard = self
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&self.stream_id);
        }
        let frame = TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: self.stream_id,
            kind: FrameKind::StreamClose,
            payload: Vec::new(),
        };
        self.outbound_tx.send(frame).await.map_err(|_| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "agent tunnel closed before stream close frame",
            )
        })
    }
}

impl Drop for AgentStreamHandle {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        {
            let mut guard = self
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&self.stream_id);
        }
        let frame = TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: self.stream_id,
            kind: FrameKind::StreamClose,
            payload: Vec::new(),
        };
        if let Err(err) = self.outbound_tx.try_send(frame) {
            tracing::trace!(stream_id = self.stream_id, error = %err, "stream close try_send skipped");
        }
    }
}
