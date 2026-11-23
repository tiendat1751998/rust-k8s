//! `inotify`/poll log tailer with `logrotate` old-FD tail drain and bounded `mpsc(512)` forwarding.

mod tail;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::LogBatchItem;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use crate::logs_coalesce::{
    COALESCE_BURST_WINDOW, COALESCE_FLUSH_TICK, LOG_CHANNEL_CAPACITY, LogCoalescer, LogProducer,
};
use crate::logs_ring::LogRingSlab;
use tail::TailedFile;
pub use tail::{LogSourceSpec, MAX_POLL_BYTES_PER_FILE, MAX_POLL_LINES_PER_FILE, READ_CHUNK_BYTES};

/// Cross-platform log tailer preserving old-FD unread bytes across `logrotate` swaps and truncations.
pub struct LogTailWatcher {
    node_name: String,
    files: Vec<TailedFile>,
}

impl LogTailWatcher {
    pub fn new(node_name: impl Into<String>, sources: Vec<LogSourceSpec>) -> anyhow::Result<Self> {
        let mut files = Vec::with_capacity(sources.len());
        for spec in sources {
            files.push(TailedFile::new(spec)?);
        }
        Ok(Self {
            node_name: node_name.into(),
            files,
        })
    }

    /// Streams up to `256 KiB` / `512` lines per source into `sink`, returning `true` if more remain.
    pub fn poll_with(&mut self, mut sink: impl FnMut(LogBatchItem)) -> anyhow::Result<bool> {
        let mut more_pending = false;
        for tailed in &mut self.files {
            if tailed.poll_with(&self.node_name, &mut sink)? {
                more_pending = true;
            }
        }
        Ok(more_pending)
    }

    pub fn poll_lines(&mut self, out: &mut Vec<LogBatchItem>) -> anyhow::Result<bool> {
        self.poll_with(|item| out.push(item))
    }
}

/// Spawns the `inotify`/poll watcher pumping coalesced lines into `LogRingSlab` and `mpsc::channel(512)`.
pub fn spawn_log_watcher(
    node_name: String,
    sources: Vec<LogSourceSpec>,
    slab: Arc<Mutex<LogRingSlab>>,
    producer: LogProducer,
    shutdown: CancellationToken,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let mut watcher = LogTailWatcher::new(node_name, sources.clone())?;
    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(64);

    #[cfg(unix)]
    let fs_watcher = start_unix_notify_watcher(&sources, wake_tx.clone())?;
    #[cfg(not(unix))]
    let fs_watcher = Some(wake_tx);

    Ok(tokio::spawn(async move {
        let _keep_watcher = fs_watcher;
        let mut coalescer = LogCoalescer::new();
        let mut safety_tick = tokio::time::interval(Duration::from_millis(250));
        safety_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut more_pending = false;

        loop {
            let poll_now = if more_pending {
                if shutdown.is_cancelled() {
                    if let Some(item) = coalescer.flush_all() {
                        commit_item(&slab, &producer, item);
                    }
                    break;
                }
                tokio::task::yield_now().await;
                true
            } else {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        if let Some(item) = coalescer.flush_all() {
                            commit_item(&slab, &producer, item);
                        }
                        break;
                    }
                    maybe_wake = wake_rx.recv() => maybe_wake.is_some(),
                    _ = safety_tick.tick() => true,
                }
            };
            if !poll_now {
                continue;
            }
            let slab_blk = Arc::clone(&slab);
            let prod_blk = producer.clone();
            let poll_res = tokio::task::spawn_blocking(move || {
                let now = Instant::now();
                let res = watcher.poll_with(|line| {
                    if let Some(item) = coalescer.push(line, now) {
                        commit_item(&slab_blk, &prod_blk, item);
                    }
                });
                if let Some(item) = coalescer.flush_expired(Instant::now()) {
                    commit_item(&slab_blk, &prod_blk, item);
                }
                (watcher, coalescer, res)
            })
            .await;
            let (returned_watcher, returned_coalescer, res) = match poll_res {
                Ok(tuple) => tuple,
                Err(err) => {
                    tracing::error!(error = %err, "log watcher blocking task failed");
                    break;
                }
            };
            watcher = returned_watcher;
            coalescer = returned_coalescer;
            more_pending = match res {
                Ok(pending) => pending,
                Err(err) => {
                    tracing::warn!(error = %err, "log tail poll error");
                    false
                }
            };
        }
    }))
}

fn commit_item(slab: &Arc<Mutex<LogRingSlab>>, producer: &LogProducer, item: LogBatchItem) {
    {
        let mut guard = slab.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push_scrubbed(item.ts, item.level, &item.source, &item.line);
    }
    let _sent = producer.try_send(item);
}

#[cfg(unix)]
fn start_unix_notify_watcher(
    sources: &[LogSourceSpec],
    wake_tx: mpsc::Sender<()>,
) -> anyhow::Result<Option<notify::RecommendedWatcher>> {
    use std::collections::HashSet;
    use std::path::Path;

    use notify::{RecursiveMode, Watcher};
    if sources.is_empty() {
        return Ok(None);
    }
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if res.is_ok()
            && let Err(err) = wake_tx.try_send(())
        {
            tracing::trace!(error = %err, "log watcher wakeup coalesced or closed");
        }
    })?;
    let mut watched_dirs = HashSet::new();
    for spec in sources {
        let dir = spec
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if watched_dirs.insert(dir) && dir.exists() {
            watcher.watch(dir, RecursiveMode::NonRecursive)?;
        }
    }
    Ok(Some(watcher))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn poll_caps_active_slice_at_256kib_or_512_lines_and_drains_across_passes() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("k8sagents-poll-cap-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("burst.log");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            for i in 0..700usize {
                writeln!(f, "2026-11-23T08:00:00Z INFO burst-line-{i:04}").unwrap();
            }
            f.flush().unwrap();
        }
        let mut watcher = LogTailWatcher::new(
            "edge-cap-01",
            vec![LogSourceSpec {
                path: path.clone(),
                source: "docker:api".into(),
            }],
        )
        .unwrap();

        let mut pass1 = Vec::new();
        let more1 = watcher.poll_lines(&mut pass1).unwrap();
        assert!(more1);
        assert!(pass1.len() >= MAX_POLL_LINES_PER_FILE && pass1.len() < 700);

        let mut pass2 = Vec::new();
        while watcher.poll_lines(&mut pass2).unwrap() {}
        assert_eq!(pass1.len() + pass2.len(), 700);

        // Also verify 256 KiB byte cap triggers before 512 lines when lines are ~1 KiB each.
        let wide_path = dir.join("wide.log");
        {
            let mut f = std::fs::File::create(&wide_path).unwrap();
            let pad = "W".repeat(1000);
            for i in 0..350usize {
                writeln!(f, "2026-11-23T08:00:00Z INFO wide-{i:03} {pad}").unwrap();
            }
            f.flush().unwrap();
        }
        let mut wide_watcher = LogTailWatcher::new(
            "edge-cap-01",
            vec![LogSourceSpec {
                path: wide_path,
                source: "docker:api".into(),
            }],
        )
        .unwrap();
        let mut w1 = Vec::new();
        assert!(wide_watcher.poll_lines(&mut w1).unwrap());
        assert!(w1.len() < 350);
        let mut w2 = Vec::new();
        while wide_watcher.poll_lines(&mut w2).unwrap() {}
        assert_eq!(w1.len() + w2.len(), 350);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
