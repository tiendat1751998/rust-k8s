//! Bounded, cancel-safe streaming RPC bridge (`TunnelHub` `StreamData`/`StreamClose` -> Axum SSE),
//! per-job broadcast registry (`ActiveJobStreams`), shared peer-replica PG-tail registry
//! (`SharedPgTailRegistry`), and `ActiveWsRegistry` session-revocation binding.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderName, HeaderValue};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, ErrorCode, InStreamRedactor, NodeId, STREAM_TEXT_CHUNK_MAX_BYTES, StreamFd,
    StreamOutputChunk, UserId, WorkspaceId,
};
use serde_json::Value;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth::AuthUser;
use crate::error::AppError;
use crate::inventory::stream_quota::{StreamPoolKind, StreamQuotaPermit};
use crate::inventory::{AgentStreamHandle, StreamChunk};
use crate::ws_registry::ActiveWsGuard;

const MIN_SCRUB_LITERAL_LEN: usize = 4;
const MAX_RECENT_RING_BYTES: usize = 256 * 1024;

/// Bounded per-job in-memory ring of recent chunks bridging the sub-second window between job start
/// and the first incremental PG16 flush so late-attaching SSE viewers never miss initial log lines.
struct RecentChunkRing {
    chunks: VecDeque<(usize, StreamOutputChunk)>,
    total_bytes: usize,
    max_items: usize,
}

impl RecentChunkRing {
    fn new(max_items: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            total_bytes: 0,
            max_items: max_items.max(32),
        }
    }

    fn approx_bytes(chunk: &StreamOutputChunk) -> usize {
        match chunk {
            StreamOutputChunk::Log { data, .. } => data.len(),
            StreamOutputChunk::Phase { phase, message, .. } => phase.len() + message.len(),
            StreamOutputChunk::Progress { label, .. } => label.len(),
            StreamOutputChunk::Binary { data_b64, .. } => data_b64.len(),
            StreamOutputChunk::Error { message, .. } => message.len(),
            StreamOutputChunk::Done { .. } => 128,
        }
    }

    fn push(&mut self, chunk: StreamOutputChunk) {
        let size = Self::approx_bytes(&chunk);
        self.chunks.push_back((size, chunk));
        self.total_bytes = self.total_bytes.saturating_add(size);
        while self.chunks.len() > self.max_items
            || (self.total_bytes > MAX_RECENT_RING_BYTES && self.chunks.len() > 1)
        {
            if let Some((evicted, _)) = self.chunks.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted);
            }
        }
    }

    fn chunks_after_seq(&self, min_exclusive_seq: u64) -> (Vec<StreamOutputChunk>, u64) {
        let mut out = Vec::new();
        let mut max_seq = min_exclusive_seq;
        for (_, c) in &self.chunks {
            let seq = c.seq();
            if seq == 0 || seq > min_exclusive_seq {
                max_seq = max_seq.max(seq);
                out.push(c.clone());
            }
        }
        (out, max_seq)
    }
}

/// Discriminates persistent background job streams so HA lag reconciliation queries the exact table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobStreamKind {
    DeployRelease { app_id: Uuid },
    ScriptTarget { run_id: Uuid },
}

struct JobStreamEntry {
    gen_id: u64,
    tx: broadcast::Sender<StreamOutputChunk>,
    cancel: CancellationToken,
    kind: JobStreamKind,
    last_flushed_seq: Arc<AtomicU64>,
    recent_ring: Arc<Mutex<RecentChunkRing>>,
}

/// Snapshot handle returned to SSE subscribers attaching to an active persistent background job.
pub struct JobStreamSubscription {
    pub rx: broadcast::Receiver<StreamOutputChunk>,
    last_flushed_seq: Arc<AtomicU64>,
    recent_ring: Arc<Mutex<RecentChunkRing>>,
}

impl JobStreamSubscription {
    /// Returns the highest sequence number durably committed to PostgreSQL for this job so far.
    pub fn flushed_seq(&self) -> u64 {
        self.last_flushed_seq.load(Ordering::Acquire)
    }

    /// Returns any in-memory chunks emitted with `seq > after_seq` (bridging the window before
    /// the next incremental PG16 flush) together with the updated deduplication high-water `seq`.
    pub fn buffered_after(&self, after_seq: u64) -> (Vec<StreamOutputChunk>, u64) {
        let guard = self
            .recent_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.chunks_after_seq(after_seq)
    }
}

/// Local per-replica registry of active persistent background job streams (`StreamGitDeployBuild`,
/// `StreamScriptExecution`) with bounded broadcast fan-out and HA-cancellable tokens.
pub struct ActiveJobStreams {
    entries: Mutex<HashMap<(WorkspaceId, Uuid), JobStreamEntry>>,
    next_gen: AtomicU64,
    broadcast_cap: usize,
}

impl ActiveJobStreams {
    pub fn new(broadcast_cap: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
            broadcast_cap: broadcast_cap.max(32),
        }
    }

    /// Registers `(workspace_id, job_id)` with its explicit [`JobStreamKind`] and returns an RAII
    /// [`JobStreamHandle`] that removes the entry cleanly on drop.
    pub fn register(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        job_id: Uuid,
        kind: JobStreamKind,
        parent_shutdown: &CancellationToken,
    ) -> JobStreamHandle {
        let gen_id = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let (tx, _rx) = broadcast::channel(self.broadcast_cap);
        let cancel = parent_shutdown.child_token();
        let last_flushed_seq = Arc::new(AtomicU64::new(0));
        let recent_ring = Arc::new(Mutex::new(RecentChunkRing::new(self.broadcast_cap)));
        let entry = JobStreamEntry {
            gen_id,
            tx: tx.clone(),
            cancel: cancel.clone(),
            kind,
            last_flushed_seq: Arc::clone(&last_flushed_seq),
            recent_ring: Arc::clone(&recent_ring),
        };
        {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prev) = guard.insert((workspace_id, job_id), entry) {
                prev.cancel.cancel();
            }
        }
        JobStreamHandle {
            registry: Arc::clone(self),
            workspace_id,
            job_id,
            gen_id,
            tx,
            cancel,
            last_flushed_seq,
            recent_ring,
        }
    }

    /// Subscribes an SSE viewer to an active job stream without affecting job cancellation.
    pub fn subscribe(
        &self,
        workspace_id: WorkspaceId,
        job_id: Uuid,
    ) -> Option<JobStreamSubscription> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.get(&(workspace_id, job_id))?;
        Some(JobStreamSubscription {
            rx: entry.tx.subscribe(),
            last_flushed_seq: Arc::clone(&entry.last_flushed_seq),
            recent_ring: Arc::clone(&entry.recent_ring),
        })
    }

    /// Cancels every active local job stream in `workspace_id` whose `job_id == id` or whose
    /// [`JobStreamKind::ScriptTarget`] `run_id == id`.
    pub fn cancel(&self, workspace_id: WorkspaceId, id: Uuid) -> usize {
        let tokens: Vec<CancellationToken> = {
            let guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .filter(|((ws, jid), entry)| {
                    *ws == workspace_id
                        && (*jid == id
                            || matches!(entry.kind, JobStreamKind::ScriptTarget { run_id } if run_id == id))
                })
                .map(|(_, entry)| entry.cancel.clone())
                .collect()
        };
        let count = tokens.len();
        for tok in tokens {
            tok.cancel();
        }
        count
    }

    /// Returns a snapshot of currently registered `(workspace_id, job_id, kind)` entries for HA lag reconciliation.
    pub fn active_snapshot(&self) -> Vec<(WorkspaceId, Uuid, JobStreamKind)> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .map(|((ws, jid), e)| (*ws, *jid, e.kind))
            .collect()
    }

    fn remove_if_generation(&self, workspace_id: WorkspaceId, job_id: Uuid, expected_gen: u64) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&(workspace_id, job_id))
            .is_some_and(|e| e.gen_id == expected_gen)
        {
            guard.remove(&(workspace_id, job_id));
        }
    }
}

/// RAII registration handle held by a persistent background job pump (`StreamGitDeployBuild` / `StreamScriptExecution`).
pub struct JobStreamHandle {
    registry: Arc<ActiveJobStreams>,
    workspace_id: WorkspaceId,
    job_id: Uuid,
    gen_id: u64,
    tx: broadcast::Sender<StreamOutputChunk>,
    cancel: CancellationToken,
    last_flushed_seq: Arc<AtomicU64>,
    recent_ring: Arc<Mutex<RecentChunkRing>>,
}

impl JobStreamHandle {
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn send_chunk(&self, chunk: StreamOutputChunk) {
        {
            let mut guard = self
                .recent_ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(chunk.clone());
        }
        if self.tx.receiver_count() > 0
            && let Err(err) = self.tx.send(chunk)
        {
            tracing::trace!(
                workspace_id = %self.workspace_id,
                job_id = %self.job_id,
                error = %err,
                "job stream chunk broadcast had no active SSE subscribers"
            );
        }
    }

    pub fn mark_flushed_seq(&self, seq: u64) {
        self.last_flushed_seq.fetch_max(seq, Ordering::Release);
    }
}

impl Drop for JobStreamHandle {
    fn drop(&mut self) {
        self.registry
            .remove_if_generation(self.workspace_id, self.job_id, self.gen_id);
    }
}

struct SharedPgTailEntry {
    gen_id: u64,
    tx: broadcast::Sender<StreamOutputChunk>,
    last_seq: Arc<AtomicU64>,
}

/// Deduplicates peer-replica PG16 tail polling so `N` viewers watching the same remote job share
/// a single PG16 poller/broadcaster that exits automatically when the last subscriber drops.
pub struct SharedPgTailRegistry {
    entries: Mutex<HashMap<(WorkspaceId, Uuid), SharedPgTailEntry>>,
    next_gen: AtomicU64,
    broadcast_cap: usize,
}

/// Publisher handle held by the single shared PG-tail poller task for `(workspace_id, job_id)`.
pub struct PgTailBroadcaster {
    registry: Arc<SharedPgTailRegistry>,
    key: (WorkspaceId, Uuid),
    gen_id: u64,
    tx: broadcast::Sender<StreamOutputChunk>,
    last_seq: Arc<AtomicU64>,
}

impl PgTailBroadcaster {
    /// Emits a non-terminal chunk with an assigned monotonic sequence number.
    pub fn emit_log_chunks(&self, fd: StreamFd, delta: &str) {
        for chunk in split_replay_log_chunks(fd, delta) {
            if let StreamOutputChunk::Log { data, .. } = chunk {
                let seq = self.last_seq.fetch_add(1, Ordering::AcqRel) + 1;
                if self.tx.receiver_count() > 0 {
                    let _ = self.tx.send(StreamOutputChunk::Log { seq, fd, data });
                }
            }
        }
    }

    /// Emits a terminal chunk (`Done` or `Error`) to all currently attached viewers.
    pub fn emit_terminal(&self, chunk: StreamOutputChunk) {
        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(chunk);
        }
    }

    /// Race-free exit check: acquires the registry lock, verifies `receiver_count() == 0`,
    /// removes the entry if empty, and returns `true` so the poller task exits cleanly.
    pub fn finish_if_no_receivers(&self) -> bool {
        let mut guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.tx.receiver_count() == 0 {
            if guard
                .get(&self.key)
                .is_some_and(|entry| entry.gen_id == self.gen_id)
            {
                guard.remove(&self.key);
            }
            return true;
        }
        false
    }
}

impl Drop for PgTailBroadcaster {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&self.key)
            .is_some_and(|entry| entry.gen_id == self.gen_id)
        {
            guard.remove(&self.key);
        }
    }
}

impl SharedPgTailRegistry {
    pub fn new(broadcast_cap: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
            broadcast_cap: broadcast_cap.max(32),
        }
    }

    /// Subscribes to an existing shared PG-tail broadcaster for `(workspace_id, job_id)` or
    /// creates one and invokes `spawn_poller` exactly once while holding at least 1 active receiver.
    pub fn subscribe_or_spawn<F>(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        job_id: Uuid,
        spawn_poller: F,
    ) -> (broadcast::Receiver<StreamOutputChunk>, u64)
    where
        F: FnOnce(PgTailBroadcaster),
    {
        let key = (workspace_id, job_id);
        let maybe_spawn = {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(&key) {
                let rx = existing.tx.subscribe();
                let seq = existing.last_seq.load(Ordering::Acquire);
                return (rx, seq);
            }
            let gen_id = self.next_gen.fetch_add(1, Ordering::Relaxed);
            let (tx, _unused) = broadcast::channel(self.broadcast_cap);
            let rx = tx.subscribe();
            let last_seq = Arc::new(AtomicU64::new(0));
            guard.insert(
                key,
                SharedPgTailEntry {
                    gen_id,
                    tx: tx.clone(),
                    last_seq: Arc::clone(&last_seq),
                },
            );
            (
                rx,
                PgTailBroadcaster {
                    registry: Arc::clone(self),
                    key,
                    gen_id,
                    tx,
                    last_seq,
                },
            )
        };
        spawn_poller(maybe_spawn.1);
        (maybe_spawn.0, 0)
    }

    /// Returns the number of active shared PG-tail pollers currently running on this replica.
    pub fn active_poller_count(&self) -> usize {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }
}

/// Registers an SSE stream's cancellation token in [`crate::ActiveWsRegistry`] so
/// `AuthSessionRevoked` and `UserWorkspaceAccessRevoked` immediately terminate the stream.
pub fn bind_sse_revocation(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
) -> (CancellationToken, ActiveWsGuard) {
    let cancel = state.shutdown.child_token();
    let (_stream_id, guard) = state.active_ws.register_with_session(
        workspace_id,
        auth.user_id,
        auth.ws_session_id(),
        cancel.clone(),
    );
    (cancel, guard)
}

/// Holds a live multiplexed [`AgentStreamHandle`] together with its isolated [`StreamQuotaPermit`].
/// Dropping this handle immediately triggers [`AgentStreamHandle::drop`] -> `FrameKind::StreamClose`.
pub struct BridgedAgentStream {
    handle: AgentStreamHandle,
    _permit: StreamQuotaPermit,
}

impl BridgedAgentStream {
    pub async fn recv(&mut self) -> Option<StreamChunk> {
        self.handle.recv().await
    }

    pub async fn close(self) {
        if let Err(err) = self.handle.close().await {
            tracing::trace!(error = ?err, "ephemeral agent stream close send skipped");
        }
    }
}

/// Opens a workspace-scoped agent stream using an ALREADY-acquired [`StreamQuotaPermit`]
/// (used by mutating handlers that acquire the quota permit BEFORE TX1 consumes Step-Up/4-Eyes).
pub async fn open_bridged_agent_stream_with_permit(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    cmd: AgentCommand,
    permit: StreamQuotaPermit,
) -> Result<BridgedAgentStream, AppError> {
    let handle = state
        .tunnel_hub
        .open_stream_in_workspace(workspace_id, node_id, cmd)
        .await?;
    Ok(BridgedAgentStream {
        handle,
        _permit: permit,
    })
}

/// Acquires an isolated [`StreamQuotaPermit`] (`429` when full) and opens a workspace-scoped agent
/// stream (forwarding automatically over `:8081` HA mesh when connected to a peer replica).
pub async fn open_bridged_agent_stream(
    state: &AppState,
    pool: StreamPoolKind,
    workspace_id: WorkspaceId,
    user_id: Option<UserId>,
    node_id: NodeId,
    cmd: AgentCommand,
) -> Result<BridgedAgentStream, AppError> {
    let permit = state
        .stream_quota
        .try_acquire(pool, workspace_id, user_id)?;
    open_bridged_agent_stream_with_permit(state, workspace_id, node_id, cmd, permit).await
}

/// Decodes, validates, and defense-in-depth scrubs a raw `FrameKind::StreamData` JSON payload.
pub fn decode_and_scrub_stream_chunk(
    raw: &[u8],
    scrub_literals: &[Zeroizing<String>],
) -> Result<StreamOutputChunk, AppError> {
    let chunk: StreamOutputChunk = serde_json::from_slice(raw).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid StreamOutputChunk payload: {err}"),
        )
    })?;
    chunk.validate()?;
    Ok(redact_stream_chunk(chunk, scrub_literals))
}

fn scrub_str_with_literals(raw: &str, literals: &[Zeroizing<String>]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in literals {
        let s = secret.as_str();
        if s.len() >= MIN_SCRUB_LITERAL_LEN && text.contains(s) {
            text = text.replace(s, "[REDACTED]");
        }
    }
    text
}

fn scrub_json_with_literals(val: Value, literals: &[Zeroizing<String>]) -> Value {
    match val {
        Value::String(s) => Value::String(scrub_str_with_literals(&s, literals)),
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|v| scrub_json_with_literals(v, literals))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_json_with_literals(v, literals)))
                .collect(),
        ),
        other => other,
    }
}

/// Applies `InStreamRedactor` and literal secret scrubbing across all text fields of [`StreamOutputChunk`].
pub fn redact_stream_chunk(
    chunk: StreamOutputChunk,
    literals: &[Zeroizing<String>],
) -> StreamOutputChunk {
    match chunk {
        StreamOutputChunk::Log { seq, fd, data } => StreamOutputChunk::Log {
            seq,
            fd,
            data: scrub_str_with_literals(&data, literals),
        },
        StreamOutputChunk::Phase {
            seq,
            phase,
            message,
        } => StreamOutputChunk::Phase {
            seq,
            phase,
            message: scrub_str_with_literals(&message, literals),
        },
        StreamOutputChunk::Progress {
            seq,
            current,
            total,
            label,
        } => StreamOutputChunk::Progress {
            seq,
            current,
            total,
            label: scrub_str_with_literals(&label, literals),
        },
        StreamOutputChunk::Binary { seq, data_b64 } => StreamOutputChunk::Binary { seq, data_b64 },
        StreamOutputChunk::Done {
            seq,
            exit_code,
            summary_json,
        } => StreamOutputChunk::Done {
            seq,
            exit_code,
            summary_json: summary_json.map(|v| scrub_json_with_literals(v, literals)),
        },
        StreamOutputChunk::Error { seq, code, message } => StreamOutputChunk::Error {
            seq,
            code,
            message: scrub_str_with_literals(&message, literals),
        },
    }
}

/// Maps a [`StreamOutputChunk`] to a canonical SSE [`Event`] (`event: log|phase|progress|binary|done|error`).
pub fn chunk_to_sse_event(chunk: &StreamOutputChunk) -> Event {
    let event_name = match chunk {
        StreamOutputChunk::Log { .. } => "log",
        StreamOutputChunk::Phase { .. } => "phase",
        StreamOutputChunk::Progress { .. } => "progress",
        StreamOutputChunk::Binary { .. } => "binary",
        StreamOutputChunk::Done { .. } => "done",
        StreamOutputChunk::Error { .. } => "error",
    };
    let payload = serde_json::to_string(chunk).unwrap_or_else(|_| {
        r#"{"kind":"error","seq":0,"code":"INTERNAL_ERROR","message":"failed serializing stream chunk"}"#.to_owned()
    });
    Event::default()
        .event(event_name)
        .id(chunk.seq().to_string())
        .data(payload)
}

/// Wraps an SSE event stream with `: keepalive` heartbeats, `Cache-Control: no-cache`, and `X-Accel-Buffering: no`.
pub fn build_sse_response<S>(stream: S, heartbeat: Duration) -> Response
where
    S: futures_util::Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(heartbeat).text("keepalive"))
        .into_response();
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

/// Splits a persisted UTF-8 log string into bounded `StreamOutputChunk::Log` chunks (`<= STREAM_TEXT_CHUNK_MAX_BYTES`).
pub fn split_replay_log_chunks(fd: StreamFd, text: &str) -> Vec<StreamOutputChunk> {
    if text.is_empty() {
        return Vec::new();
    }
    let scrubbed = InStreamRedactor::redact_str(text).replace('\0', "");
    let mut out = Vec::new();
    let mut rest = scrubbed.as_str();
    while !rest.is_empty() {
        let take = if rest.len() <= STREAM_TEXT_CHUNK_MAX_BYTES {
            rest.len()
        } else {
            let mut end = STREAM_TEXT_CHUNK_MAX_BYTES;
            while end > 0 && !rest.is_char_boundary(end) {
                end -= 1;
            }
            if end == 0 {
                rest.chars().next().map_or(0, char::len_utf8)
            } else {
                end
            }
        };
        if take == 0 {
            break;
        }
        out.push(StreamOutputChunk::Log {
            seq: 0,
            fd,
            data: rest[..take].to_owned(),
        });
        rest = &rest[take..];
    }
    out
}

/// Session, quota, and timeout bounds held for the entire lifetime of a replay-then-live SSE stream.
pub struct ReplaySseContext {
    pub cancel: CancellationToken,
    pub ws_guard: ActiveWsGuard,
    pub quota_permit: StreamQuotaPermit,
    pub heartbeat: Duration,
    pub idle_timeout: Duration,
    pub max_duration: Duration,
}

/// Builds a replay-then-live SSE response for a persistent background job (`StreamGitDeployBuild` /
/// `StreamScriptExecution`) or a shared peer-replica PG-tail broadcaster.
/// Dropping the returned SSE response releases the quota permit & `ActiveWsGuard` and drops ONLY
/// the broadcast receiver — never cancels the background job!
pub fn build_replay_then_live_sse(
    replay_segments: Vec<(StreamFd, String)>,
    buffered_chunks: Vec<StreamOutputChunk>,
    terminal_chunk: Option<StreamOutputChunk>,
    live_sub: Option<(broadcast::Receiver<StreamOutputChunk>, u64)>,
    ctx: ReplaySseContext,
) -> Response {
    let mut queued: VecDeque<StreamOutputChunk> = VecDeque::new();
    for (fd, seg) in replay_segments {
        queued.extend(split_replay_log_chunks(fd, &seg));
    }
    let mut saw_buffered_terminal = false;
    for chunk in buffered_chunks {
        if matches!(
            chunk,
            StreamOutputChunk::Done { .. } | StreamOutputChunk::Error { .. }
        ) {
            saw_buffered_terminal = true;
        }
        queued.push_back(chunk);
    }
    let finished = if let Some(term) = terminal_chunk {
        if !saw_buffered_terminal {
            queued.push_back(term);
        }
        true
    } else {
        saw_buffered_terminal || live_sub.is_none()
    };
    let heartbeat = ctx.heartbeat;

    struct ReplayLiveState {
        queued: VecDeque<StreamOutputChunk>,
        live: Option<(broadcast::Receiver<StreamOutputChunk>, u64)>,
        cancel: CancellationToken,
        _ws_guard: ActiveWsGuard,
        _quota_permit: StreamQuotaPermit,
        idle_timeout: Duration,
        hard_deadline: tokio::time::Instant,
        finished: bool,
    }

    let init = ReplayLiveState {
        queued,
        live: if finished { None } else { live_sub },
        cancel: ctx.cancel,
        _ws_guard: ctx.ws_guard,
        _quota_permit: ctx.quota_permit,
        idle_timeout: ctx.idle_timeout,
        hard_deadline: tokio::time::Instant::now() + ctx.max_duration,
        finished,
    };

    let stream = futures_util::stream::unfold(init, |mut st| async move {
        loop {
            if st.cancel.is_cancelled() {
                return None;
            }
            if let Some(chunk) = st.queued.pop_front() {
                return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&chunk)), st));
            }
            if st.finished {
                return None;
            }
            let (rx, snapshot_seq) = st.live.as_mut()?;
            let snapshot_seq = *snapshot_seq;
            let next_res = tokio::select! {
                biased;
                () = st.cancel.cancelled() => {
                    return None;
                }
                () = tokio::time::sleep_until(st.hard_deadline) => {
                    st.finished = true;
                    let timeout_chunk = StreamOutputChunk::Error {
                        seq: 0,
                        code: ErrorCode::UpstreamTimeout,
                        message: "stream maximum duration exceeded".to_owned(),
                    };
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
                }
                () = tokio::time::sleep(st.idle_timeout) => {
                    st.finished = true;
                    let timeout_chunk = StreamOutputChunk::Error {
                        seq: 0,
                        code: ErrorCode::UpstreamTimeout,
                        message: "stream idle timeout exceeded".to_owned(),
                    };
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
                }
                msg = rx.recv() => msg,
            };
            match next_res {
                Ok(chunk) => {
                    let is_terminal = matches!(
                        chunk,
                        StreamOutputChunk::Done { .. } | StreamOutputChunk::Error { .. }
                    );
                    if !is_terminal && chunk.seq() > 0 && chunk.seq() <= snapshot_seq {
                        continue;
                    }
                    if is_terminal {
                        st.finished = true;
                    }
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&chunk)), st));
                }
                Err(RecvError::Lagged(skipped)) => {
                    let warn = StreamOutputChunk::Log {
                        seq: 0,
                        fd: StreamFd::System,
                        data: format!(
                            "[stream consumer lagged; skipped {skipped} chunk(s) — reload persisted log for complete history]\n"
                        ),
                    };
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&warn)), st));
                }
                Err(RecvError::Closed) => {
                    return None;
                }
            }
        }
    });

    build_sse_response(stream, heartbeat)
}

/// Target scope and pool classification for opening an ephemeral SSE stream bridge.
pub struct EphemeralStreamTarget<'a> {
    pub pool: StreamPoolKind,
    pub workspace_id: WorkspaceId,
    pub auth: &'a AuthUser,
    pub node_id: NodeId,
}

/// Bridges an ephemeral streaming RPC (`StreamDockerLogs`, `StreamHostJournal`, `StreamDockerPull`,
/// `StreamComposeAction` read-only) directly into a session-bound SSE response using a pre-acquired
/// [`StreamQuotaPermit`]. Dropping the SSE client or revoking the auth session immediately drops
/// [`BridgedAgentStream`], sending `FrameKind::StreamClose` to the edge agent.
pub async fn bridge_ephemeral_command_sse_with_permit(
    state: &AppState,
    target: EphemeralStreamTarget<'_>,
    cmd: AgentCommand,
    scrub_literals: Vec<Zeroizing<String>>,
    permit: StreamQuotaPermit,
) -> Result<Response, AppError> {
    let bridged = open_bridged_agent_stream_with_permit(
        state,
        target.workspace_id,
        target.node_id,
        cmd,
        permit,
    )
    .await?;
    let (cancel, ws_guard) = bind_sse_revocation(state, target.workspace_id, target.auth);
    let max_duration = match target.pool {
        StreamPoolKind::ReadSse => state.config.stream_bridge.max_read_duration,
        StreamPoolKind::Mutation => state.config.stream_bridge.max_mutation_duration,
    };
    Ok(bridged_stream_to_sse_response(
        bridged,
        scrub_literals,
        EphemeralSseContext {
            cancel,
            ws_guard,
            heartbeat: state.config.stream_bridge.sse_heartbeat,
            idle_timeout: state.config.stream_bridge.idle_timeout,
            max_duration,
        },
    ))
}

/// Acquires an isolated [`StreamQuotaPermit`] and bridges an ephemeral streaming RPC into a
/// session-bound SSE response.
pub async fn bridge_ephemeral_command_sse(
    state: &AppState,
    target: EphemeralStreamTarget<'_>,
    cmd: AgentCommand,
    scrub_literals: Vec<Zeroizing<String>>,
) -> Result<Response, AppError> {
    let permit = state.stream_quota.try_acquire(
        target.pool,
        target.workspace_id,
        Some(target.auth.user_id),
    )?;
    bridge_ephemeral_command_sse_with_permit(state, target, cmd, scrub_literals, permit).await
}

/// Session revocation and timeout bounds held for an ephemeral agent-backed SSE stream.
pub struct EphemeralSseContext {
    pub cancel: CancellationToken,
    pub ws_guard: ActiveWsGuard,
    pub heartbeat: Duration,
    pub idle_timeout: Duration,
    pub max_duration: Duration,
}

/// Converts an already-opened [`BridgedAgentStream`] into a cancel-safe, session-bound SSE [`Response`]
/// enforcing both `idle_timeout` and a non-resetting `max_duration` wall-time ceiling.
pub fn bridged_stream_to_sse_response(
    bridged: BridgedAgentStream,
    scrub_literals: Vec<Zeroizing<String>>,
    ctx: EphemeralSseContext,
) -> Response {
    let heartbeat = ctx.heartbeat;

    struct EphemeralSseState {
        stream: Option<BridgedAgentStream>,
        scrub_literals: Vec<Zeroizing<String>>,
        cancel: CancellationToken,
        _ws_guard: ActiveWsGuard,
        idle_timeout: Duration,
        hard_deadline: tokio::time::Instant,
        finished: bool,
    }

    let init = EphemeralSseState {
        stream: Some(bridged),
        scrub_literals,
        cancel: ctx.cancel,
        _ws_guard: ctx.ws_guard,
        idle_timeout: ctx.idle_timeout,
        hard_deadline: tokio::time::Instant::now() + ctx.max_duration,
        finished: false,
    };

    let stream = futures_util::stream::unfold(init, |mut st| async move {
        loop {
            if st.finished {
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                return None;
            }
            let agent_stream = st.stream.as_mut()?;
            let next_frame = tokio::select! {
                biased;
                () = st.cancel.cancelled() => {
                    if let Some(s) = st.stream.take() {
                        s.close().await;
                    }
                    return None;
                }
                () = tokio::time::sleep_until(st.hard_deadline) => {
                    st.finished = true;
                    if let Some(s) = st.stream.take() {
                        s.close().await;
                    }
                    let timeout_chunk = StreamOutputChunk::Error {
                        seq: 0,
                        code: ErrorCode::UpstreamTimeout,
                        message: "stream maximum duration exceeded".to_owned(),
                    };
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
                }
                () = tokio::time::sleep(st.idle_timeout) => {
                    st.finished = true;
                    if let Some(s) = st.stream.take() {
                        s.close().await;
                    }
                    let timeout_chunk = StreamOutputChunk::Error {
                        seq: 0,
                        code: ErrorCode::UpstreamTimeout,
                        message: "stream idle timeout exceeded".to_owned(),
                    };
                    return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
                }
                item = agent_stream.recv() => item,
            };
            match next_frame {
                Some(StreamChunk::Data(raw)) => {
                    match decode_and_scrub_stream_chunk(&raw, &st.scrub_literals) {
                        Ok(chunk) => {
                            if matches!(
                                chunk,
                                StreamOutputChunk::Done { .. } | StreamOutputChunk::Error { .. }
                            ) {
                                st.finished = true;
                            }
                            return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&chunk)), st));
                        }
                        Err(err) => {
                            tracing::warn!(error = ?err, "dropping malformed StreamOutputChunk frame");
                            continue;
                        }
                    }
                }
                Some(StreamChunk::Closed) | None => {
                    return None;
                }
            }
        }
    });

    build_sse_response(stream, heartbeat)
}

/// Appends `addition` to `buf` up to `max_bytes` UTF-8 safely, returning `true` when truncated.
pub fn append_bounded_log(buf: &mut String, addition: &str, max_bytes: usize) -> bool {
    if addition.is_empty() {
        return false;
    }
    if buf.len() >= max_bytes {
        return true;
    }
    let remaining = max_bytes - buf.len();
    if addition.len() <= remaining {
        buf.push_str(addition);
        false
    } else {
        let mut end = remaining;
        while end > 0 && !addition.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&addition[..end]);
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;
    use crate::config::ops_stage6::StreamBridgeConfig;
    use crate::inventory::stream_quota::StreamQuotaLimiter;
    use crate::ws_registry::ActiveWsRegistry;

    fn test_quota() -> Arc<StreamQuotaLimiter> {
        Arc::new(StreamQuotaLimiter::from_config(&StreamBridgeConfig {
            sse_heartbeat: Duration::from_secs(15),
            db_flush_interval: Duration::from_secs(1),
            db_flush_bytes: 16_384,
            broadcast_cap: 64,
            max_active_bridges: 16,
            max_read_streams: 16,
            max_per_user: 8,
            max_per_workspace: 16,
            idle_timeout: Duration::from_secs(60),
            max_read_duration: Duration::from_secs(1800),
            max_mutation_duration: Duration::from_secs(3600),
        }))
    }

    #[test]
    fn redact_and_sse_framing_preserve_chunk_fields_and_scrub_secrets() {
        let secret = format!("{}{}", concat!("ghp_", "StreamBridge"), "0123456789abcdef");
        let chunk = StreamOutputChunk::Log {
            seq: 7,
            fd: StreamFd::Stdout,
            data: format!("token={secret}\n"),
        };
        let scrubbed = redact_stream_chunk(chunk, &[Zeroizing::new("custom_pw_99".to_owned())]);
        match &scrubbed {
            StreamOutputChunk::Log { seq, fd, data } => {
                assert_eq!(*seq, 7);
                assert_eq!(*fd, StreamFd::Stdout);
                assert!(!data.contains(&secret));
            }
            other => panic!("expected Log chunk, got {other:?}"),
        }

        let evt = chunk_to_sse_event(&scrubbed);
        let dbg = format!("{evt:?}");
        assert!(dbg.contains("log"));
    }

    #[tokio::test]
    async fn active_job_streams_cancel_and_replay_dedup_and_shared_pg_tail_cleanup() {
        let registry = Arc::new(ActiveJobStreams::new(64));
        let ws_reg = Arc::new(ActiveWsRegistry::new());
        let quota = test_quota();
        let ws = WorkspaceId::new_v4();
        let ws_other = WorkspaceId::new_v4();
        let user = UserId::new_v4();
        let parent_run = Uuid::new_v4();
        let target_a = Uuid::new_v4();
        let target_b = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let release_id = Uuid::new_v4();
        let shutdown = CancellationToken::new();

        let h_a = registry.register(
            ws,
            target_a,
            JobStreamKind::ScriptTarget { run_id: parent_run },
            &shutdown,
        );
        let h_b = registry.register(
            ws,
            target_b,
            JobStreamKind::ScriptTarget { run_id: parent_run },
            &shutdown,
        );
        let h_rel = registry.register(
            ws,
            release_id,
            JobStreamKind::DeployRelease { app_id },
            &shutdown,
        );
        let h_other = registry.register(
            ws_other,
            target_a,
            JobStreamKind::ScriptTarget { run_id: parent_run },
            &shutdown,
        );

        // Cross-workspace cancel must NOT cancel ws's jobs; app_id cancel must NOT cancel deploy release
        assert_eq!(registry.cancel(ws_other, parent_run), 1);
        assert!(h_other.is_cancelled());
        assert!(!h_a.is_cancelled());
        assert!(!h_b.is_cancelled());
        assert_eq!(registry.cancel(ws, app_id), 0);
        assert!(!h_rel.is_cancelled());

        // Subscribe before replay, mark seq=1 flushed, send seq=1 (skipped) + seq=2 + Done
        let sub = registry.subscribe(ws, target_a).unwrap();
        h_a.mark_flushed_seq(1);
        let snap_seq = sub.flushed_seq();
        assert_eq!(snap_seq, 1);

        h_a.send_chunk(StreamOutputChunk::Log {
            seq: 1,
            fd: StreamFd::Stdout,
            data: "persisted-dup\n".to_owned(),
        });
        h_a.send_chunk(StreamOutputChunk::Log {
            seq: 2,
            fd: StreamFd::Stdout,
            data: "live-line\n".to_owned(),
        });
        h_a.send_chunk(StreamOutputChunk::Done {
            seq: 3,
            exit_code: 0,
            summary_json: None,
        });

        let sse_cancel = shutdown.child_token();
        let (_sid, ws_guard) = ws_reg.register_with_session(ws, user, None, sse_cancel.clone());
        let permit = quota
            .try_acquire(StreamPoolKind::ReadSse, ws, Some(user))
            .unwrap();
        let resp = build_replay_then_live_sse(
            vec![(StreamFd::Stdout, "persisted-prefix\n".to_owned())],
            Vec::new(),
            None,
            Some((sub.rx, snap_seq)),
            ReplaySseContext {
                cancel: sse_cancel,
                ws_guard,
                quota_permit: permit,
                heartbeat: Duration::from_secs(15),
                idle_timeout: Duration::from_secs(60),
                max_duration: Duration::from_secs(120),
            },
        );
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            HeaderValue::from_static("no-cache")
        );
        assert_eq!(
            resp.headers().get("x-accel-buffering").unwrap(),
            HeaderValue::from_static("no")
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("event: log"), "body={text}");
        assert!(text.contains("persisted-prefix"), "body={text}");
        assert!(
            !text.contains("persisted-dup"),
            "flushed seq=1 must be deduplicated: {text}"
        );
        assert!(text.contains("live-line"), "body={text}");
        assert!(text.contains("event: done"), "body={text}");
        // SSE stream finished -> quota permit & ws_guard released automatically
        assert_eq!(quota.active_count(StreamPoolKind::ReadSse), 0);
        assert_eq!(ws_reg.active_count(), 0);

        // Dropping SSE client must NOT cancel persistent background job
        assert!(!h_a.is_cancelled());

        // Explicit cancel by parent_run cancels both targets in ws; release cancelled by release_id
        assert_eq!(registry.cancel(ws, parent_run), 2);
        assert!(h_a.is_cancelled());
        assert!(h_b.is_cancelled());
        assert_eq!(registry.cancel(ws, release_id), 1);
        assert!(h_rel.is_cancelled());
        drop((h_a, h_b, h_rel, h_other));
        assert!(registry.active_snapshot().is_empty());

        // SharedPgTailRegistry spawns exactly 1 poller for N viewers and cleans up on last drop
        let pg_tails = Arc::new(SharedPgTailRegistry::new(64));
        let remote_job = Uuid::new_v4();
        let spawn_count = Arc::new(AtomicU64::new(0));
        let mut held_broadcaster: Option<PgTailBroadcaster> = None;
        let sc1 = Arc::clone(&spawn_count);
        let (rx1, _) = pg_tails.subscribe_or_spawn(ws, remote_job, |b| {
            sc1.fetch_add(1, Ordering::Relaxed);
            held_broadcaster = Some(b);
        });
        let sc2 = Arc::clone(&spawn_count);
        let (rx2, _) = pg_tails.subscribe_or_spawn(ws, remote_job, |_b| {
            sc2.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(spawn_count.load(Ordering::Relaxed), 1);
        assert_eq!(pg_tails.active_poller_count(), 1);
        let broadcaster = held_broadcaster.unwrap();
        assert!(!broadcaster.finish_if_no_receivers());
        drop(rx1);
        assert!(!broadcaster.finish_if_no_receivers());
        drop(rx2);
        assert!(broadcaster.finish_if_no_receivers());
        assert_eq!(pg_tails.active_poller_count(), 0);
    }
}
