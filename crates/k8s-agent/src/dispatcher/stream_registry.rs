//! Per-session multiplexed tunnel stream registry (`StreamData` / `StreamClose`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::{FrameKind, TunnelFrame};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct StreamEntry {
    tx: mpsc::Sender<TunnelFrame>,
    cancel: CancellationToken,
}

/// Active multiplexed stream registry scoped to one tunnel session (`StreamData` / `StreamClose`).
#[derive(Clone)]
pub struct StreamRegistry {
    streams: Arc<Mutex<HashMap<u64, StreamEntry>>>,
    session_cancel: CancellationToken,
}

impl StreamRegistry {
    pub fn new(session_cancel: CancellationToken) -> Self {
        Self {
            streams: Arc::new(Mutex::new(HashMap::new())),
            session_cancel,
        }
    }

    pub fn standalone() -> Self {
        Self::new(CancellationToken::new())
    }

    pub fn register(
        &self,
        stream_id: u64,
        capacity: usize,
    ) -> (mpsc::Receiver<TunnelFrame>, CancellationToken) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let cancel = self.session_cancel.child_token();
        let entry = StreamEntry {
            tx,
            cancel: cancel.clone(),
        };
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(stream_id, entry);
        (rx, cancel)
    }

    pub fn dispatch_inbound(&self, frame: TunnelFrame) {
        let sid = frame.stream_id;
        let entry = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if frame.kind == FrameKind::StreamClose {
                guard.remove(&sid)
            } else {
                guard.get(&sid).cloned()
            }
        };
        if let Some(entry) = entry {
            if frame.kind == FrameKind::StreamClose {
                entry.cancel.cancel();
            }
            if let Err(err) = entry.tx.try_send(frame) {
                tracing::debug!(stream_id = sid, error = %err, "dropped stream input frame");
            }
        }
    }

    pub fn remove(&self, stream_id: u64) {
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = guard.remove(&stream_id) {
            entry.cancel.cancel();
        }
    }

    pub fn close_all(&self) {
        self.session_cancel.cancel();
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, entry) in guard.drain() {
            entry.cancel.cancel();
        }
    }

    pub fn session_token(&self) -> &CancellationToken {
        &self.session_cancel
    }
}
