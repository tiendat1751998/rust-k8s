//! `[repeated xN]` storm coalescer, bounded `mpsc(512)` producer, and live `StreamLogs` fanout hub.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{
    FrameKind, LogBatchItem, LogLevel, LogStreamChunk, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
};
use memchr::memmem;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::health::AgentTelemetryState;
use crate::logs_ring::LogRingSlab;

pub const LOG_CHANNEL_CAPACITY: usize = 512;
pub const COALESCE_BURST_WINDOW: Duration = Duration::from_secs(2);
pub const COALESCE_FLUSH_TICK: Duration = Duration::from_secs(1);
const STREAM_CHUNK_MAX_ITEMS: usize = 64;
const STREAM_CHUNK_MAX_BYTES: usize = 48 * 1024;

struct PendingCoalesce {
    ts_first: DateTime<Utc>,
    ts_last: DateTime<Utc>,
    node: String,
    source: String,
    level: LogLevel,
    line: String,
    count: u64,
    window_started: Instant,
    last_activity: Instant,
}

/// Collapses consecutive identical log lines within a `2s` burst window into `<line> [repeated xN]`.
#[derive(Default)]
pub struct LogCoalescer {
    pending: Option<PendingCoalesce>,
}

impl LogCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, item: LogBatchItem, now: Instant) -> Option<LogBatchItem> {
        if let Some(ref mut cur) = self.pending
            && cur.source == item.source
            && cur.level == item.level
            && cur.line == item.line
            && now.saturating_duration_since(cur.window_started) <= COALESCE_BURST_WINDOW
        {
            cur.count = cur.count.saturating_add(1);
            cur.ts_last = item.ts;
            cur.last_activity = now;
            return None;
        }

        let flushed = self.pending.take().map(finalize_pending);
        self.pending = Some(PendingCoalesce {
            ts_first: item.ts,
            ts_last: item.ts,
            node: item.node,
            source: item.source,
            level: item.level,
            line: item.line,
            count: 1,
            window_started: now,
            last_activity: now,
        });
        flushed
    }

    pub fn flush_expired(&mut self, now: Instant) -> Option<LogBatchItem> {
        let should_flush = self.pending.as_ref().is_some_and(|p| {
            now.saturating_duration_since(p.last_activity) >= COALESCE_FLUSH_TICK
                || now.saturating_duration_since(p.window_started) >= COALESCE_BURST_WINDOW
        });
        if should_flush {
            self.pending.take().map(finalize_pending)
        } else {
            None
        }
    }

    pub fn flush_all(&mut self) -> Option<LogBatchItem> {
        self.pending.take().map(finalize_pending)
    }
}

fn finalize_pending(p: PendingCoalesce) -> LogBatchItem {
    if p.count >= 2 {
        LogBatchItem {
            ts: p.ts_last,
            node: p.node,
            source: p.source,
            level: p.level,
            line: format!("{} [repeated x{}]", p.line, p.count),
        }
    } else {
        LogBatchItem {
            ts: p.ts_first,
            node: p.node,
            source: p.source,
            level: p.level,
            line: p.line,
        }
    }
}

/// Non-blocking bounded `mpsc::channel(512)` producer incrementing `dropped_logs_total` on saturation.
#[derive(Clone)]
pub struct LogProducer {
    tx: mpsc::Sender<LogBatchItem>,
    telemetry: Arc<AgentTelemetryState>,
}

impl LogProducer {
    pub fn new(telemetry: Arc<AgentTelemetryState>) -> (Self, mpsc::Receiver<LogBatchItem>) {
        let (tx, rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        (Self { tx, telemetry }, rx)
    }

    pub fn try_send(&self, item: LogBatchItem) -> bool {
        match self.tx.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.telemetry.inc_dropped_logs(1);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

struct StreamSubscriber {
    tx: mpsc::Sender<LogBatchItem>,
    source: Option<String>,
    filter: Option<String>,
    cancel: CancellationToken,
}

/// Bounded per-stream fanout hub managing active `StreamLogs` subscribers and tunnel framing.
pub struct LogStreamHub {
    telemetry: Arc<AgentTelemetryState>,
    subscribers: Arc<Mutex<HashMap<u64, StreamSubscriber>>>,
}

impl LogStreamHub {
    pub fn new(telemetry: Arc<AgentTelemetryState>) -> Self {
        Self {
            telemetry,
            subscribers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn fanout_item(&self, item: &LogBatchItem) {
        let mut stale_ids = Vec::new();
        {
            let guard = self
                .subscribers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (&sid, sub) in guard.iter() {
                if !matches_filter(item, sub.source.as_deref(), sub.filter.as_deref()) {
                    continue;
                }
                match sub.tx.try_send(item.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.telemetry.inc_dropped_logs(1);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        stale_ids.push(sid);
                    }
                }
            }
        }
        if !stale_ids.is_empty() {
            let mut guard = self
                .subscribers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for sid in stale_ids {
                guard.remove(&sid);
            }
        }
    }

    pub fn cancel_stream(&self, stream_id: u64) {
        let guard = self
            .subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(sub) = guard.get(&stream_id) {
            sub.cancel.cancel();
        }
    }

    pub fn open_stream(
        &self,
        stream_id: u64,
        slab: Option<&Arc<Mutex<LogRingSlab>>>,
        source: Option<String>,
        filter: Option<String>,
        tail_lines: u16,
        outbound: mpsc::Sender<TunnelFrame>,
    ) {
        let initial_tail = match slab {
            Some(ring) => {
                let guard = ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.query_tail(source.as_deref(), filter.as_deref(), tail_lines)
            }
            None => Vec::new(),
        };

        let (sub_tx, mut sub_rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let cancel = CancellationToken::new();
        {
            let mut guard = self
                .subscribers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(
                stream_id,
                StreamSubscriber {
                    tx: sub_tx,
                    source,
                    filter,
                    cancel: cancel.clone(),
                },
            );
        }

        let subscribers = Arc::clone(&self.subscribers);
        let telemetry = Arc::clone(&self.telemetry);
        tokio::spawn(async move {
            let mut last_dropped = telemetry.dropped_logs_total();
            if !send_log_items(stream_id, &outbound, &cancel, initial_tail, 0).await {
                remove_subscriber(&subscribers, stream_id);
                return;
            }
            let mut drop_tick = tokio::time::interval(Duration::from_millis(100));
            drop_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = outbound.closed() => break,
                    _ = drop_tick.tick() => {
                        let cur = telemetry.dropped_logs_total();
                        let delta = cur.saturating_sub(last_dropped);
                        if delta > 0 {
                            last_dropped = cur;
                            if !send_log_items(stream_id, &outbound, &cancel, Vec::new(), delta).await {
                                break;
                            }
                        }
                    }
                    maybe_first = sub_rx.recv() => {
                        let Some(first) = maybe_first else { break; };
                        let mut batch = Vec::with_capacity(STREAM_CHUNK_MAX_ITEMS);
                        batch.push(first);
                        while batch.len() < STREAM_CHUNK_MAX_ITEMS {
                            match sub_rx.try_recv() {
                                Ok(next_item) => batch.push(next_item),
                                Err(_) => break,
                            }
                        }
                        let cur = telemetry.dropped_logs_total();
                        let delta = cur.saturating_sub(last_dropped);
                        last_dropped = cur;
                        if !send_log_items(stream_id, &outbound, &cancel, batch, delta).await {
                            break;
                        }
                    }
                }
            }

            remove_subscriber(&subscribers, stream_id);
            let close_frame = TunnelFrame {
                version: TUNNEL_PROTOCOL_VERSION,
                stream_id,
                kind: FrameKind::StreamClose,
                payload: Vec::new(),
            };
            if let Err(err) = outbound.try_send(close_frame) {
                tracing::trace!(stream_id, error = %err, "log stream close frame skipped");
            }
        });
    }
}

fn matches_filter(item: &LogBatchItem, source: Option<&str>, filter: Option<&str>) -> bool {
    if let Some(src) = source.map(str::trim).filter(|s| !s.is_empty())
        && item.source != src
    {
        return false;
    }
    if let Some(q) = filter.map(str::trim).filter(|s| !s.is_empty())
        && memmem::find(item.line.as_bytes(), q.as_bytes()).is_none()
    {
        return false;
    }
    true
}

fn remove_subscriber(subscribers: &Arc<Mutex<HashMap<u64, StreamSubscriber>>>, stream_id: u64) {
    let mut guard = subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(&stream_id);
}

async fn send_log_items(
    stream_id: u64,
    outbound: &mpsc::Sender<TunnelFrame>,
    cancel: &CancellationToken,
    items: Vec<LogBatchItem>,
    dropped: u64,
) -> bool {
    if items.is_empty() && dropped == 0 {
        return true;
    }
    let mut pending_drop = dropped;
    let mut chunk_items = Vec::new();
    let mut approx_bytes = 0usize;

    for item in items {
        let item_bytes = item.line.len() + item.source.len() + item.node.len() + 64;
        if !chunk_items.is_empty()
            && (approx_bytes + item_bytes > STREAM_CHUNK_MAX_BYTES
                || chunk_items.len() >= STREAM_CHUNK_MAX_ITEMS)
        {
            let chunk = LogStreamChunk {
                items: core::mem::take(&mut chunk_items),
                dropped: pending_drop,
            };
            pending_drop = 0;
            approx_bytes = 0;
            if !send_chunk_frame(stream_id, outbound, cancel, &chunk).await {
                return false;
            }
        }
        approx_bytes += item_bytes;
        chunk_items.push(item);
    }

    if !chunk_items.is_empty() || pending_drop > 0 {
        let chunk = LogStreamChunk {
            items: chunk_items,
            dropped: pending_drop,
        };
        return send_chunk_frame(stream_id, outbound, cancel, &chunk).await;
    }
    true
}

async fn send_chunk_frame(
    stream_id: u64,
    outbound: &mpsc::Sender<TunnelFrame>,
    cancel: &CancellationToken,
    chunk: &LogStreamChunk,
) -> bool {
    let Ok(payload) = serde_json::to_vec(chunk) else {
        tracing::error!(stream_id, "failed to serialize LogStreamChunk");
        return false;
    };
    let frame = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id,
        kind: FrameKind::StreamData,
        payload,
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = outbound.send(frame) => res.is_ok(),
    }
}
