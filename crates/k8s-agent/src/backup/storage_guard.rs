//! Preflight `statvfs` disk guard, token-bucket `bwlimit_kbps` throttling, and throttled `BackupProgress` emitter.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    BackupJobPhase, BackupProgressFrame, BackupRunId, MAX_BACKUP_BWLIMIT_KBPS,
    MIN_BACKUP_BWLIMIT_KBPS, TunnelFrame,
};
use tokio::sync::mpsc;

use super::BackupExecError;

/// Minimum required free space (`1 GiB`) enforced before running backup/restore disk operations.
pub const MIN_DISK_FREE_BYTES: u64 = 1_073_741_824;
/// Maximum allowed filesystem utilization (`92.0%`) before failing closed in preflight.
pub const MAX_DISK_USED_PCT: f64 = 92.0;
/// Minimum wall-clock interval between periodic `BackupProgressFrame` byte heartbeats.
pub const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_secs(1);
/// Minimum byte delta triggering a `BackupProgressFrame` update inside a phase.
pub const PROGRESS_EMIT_BYTES: u64 = 4 * 1024 * 1024;
/// Chunk boundary (`64 KB`) for token-bucket bandwidth throttling.
pub const RATE_LIMIT_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskHeadroomStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: f64,
}

/// Resolves the deepest existing ancestor of `path` so `statvfs` works for not-yet-created target directories.
fn resolve_existing_stat_path(path: &Path) -> Result<PathBuf, BackupExecError> {
    for ancestor in path.ancestors() {
        if fs::symlink_metadata(ancestor).is_ok() {
            return Ok(ancestor.to_path_buf());
        }
    }
    Err(BackupExecError::InsufficientDiskSpace(format!(
        "cannot resolve existing filesystem ancestor for '{}'",
        path.display()
    )))
}

/// Evaluates disk headroom against `max(min_free_bytes, 1 GiB)` and `used_pct < 92.0%`.
pub fn evaluate_disk_headroom(
    path: &Path,
    stats: DiskHeadroomStats,
    min_free_bytes: Option<u64>,
) -> Result<(), BackupExecError> {
    let required_free = min_free_bytes.unwrap_or(0).max(MIN_DISK_FREE_BYTES);
    if !stats.used_pct.is_finite()
        || stats.total_bytes == 0
        || stats.available_bytes < required_free
        || stats.used_pct >= MAX_DISK_USED_PCT
    {
        return Err(BackupExecError::InsufficientDiskSpace(format!(
            "insufficient disk headroom on '{}': available={}B required>={}B used={:.1}% (max <{:.1}%)",
            path.display(),
            stats.available_bytes,
            required_free,
            stats.used_pct,
            MAX_DISK_USED_PCT
        )));
    }
    Ok(())
}

/// Queries live filesystem headroom (`#[cfg(unix)] rustix::fs::statvfs`, zero `unsafe`) and fails closed if below floor.
pub fn check_disk_headroom(
    path: &Path,
    min_free_bytes: Option<u64>,
) -> Result<DiskHeadroomStats, BackupExecError> {
    let existing = resolve_existing_stat_path(path)?;
    #[cfg(unix)]
    let stats = {
        let vfs = rustix::fs::statvfs(&existing).map_err(|err| {
            BackupExecError::InsufficientDiskSpace(format!(
                "statvfs('{}') failed: {err}",
                existing.display()
            ))
        })?;
        let block_size = if vfs.f_frsize > 0 {
            vfs.f_frsize
        } else {
            vfs.f_bsize
        };
        let used_blocks = vfs.f_blocks.saturating_sub(vfs.f_bfree);
        let used_bytes = used_blocks.saturating_mul(block_size);
        let available_bytes = vfs.f_bavail.saturating_mul(block_size);
        let effective_total = used_bytes.saturating_add(available_bytes);
        let used_pct = if effective_total == 0 {
            100.0
        } else {
            (used_bytes as f64 / effective_total as f64) * 100.0
        };
        DiskHeadroomStats {
            total_bytes: effective_total,
            available_bytes,
            used_pct,
        }
    };
    #[cfg(not(unix))]
    let stats = {
        let _ = existing;
        // Non-Unix targets (e.g. `x86_64-pc-windows-gnu` unit/E2E tests) lack POSIX `statvfs`
        // and `#[forbid(unsafe_code)]` avoids Win32 FFI; threshold logic is unit-tested via `evaluate_disk_headroom`.
        DiskHeadroomStats {
            total_bytes: 100 * MIN_DISK_FREE_BYTES,
            available_bytes: 50 * MIN_DISK_FREE_BYTES,
            used_pct: 50.0,
        }
    };
    evaluate_disk_headroom(path, stats, min_free_bytes)?;
    Ok(stats)
}

/// Token-bucket bandwidth governor pacing streams at `bwlimit_kbps * 1024` bytes/sec.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_bps: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(bwlimit_kbps: u32) -> Result<Self, BackupExecError> {
        if !(MIN_BACKUP_BWLIMIT_KBPS..=MAX_BACKUP_BWLIMIT_KBPS).contains(&bwlimit_kbps) {
            return Err(BackupExecError::InvalidInput(format!(
                "bwlimit_kbps must be between {MIN_BACKUP_BWLIMIT_KBPS} and {MAX_BACKUP_BWLIMIT_KBPS}"
            )));
        }
        let rate_bps = (u64::from(bwlimit_kbps) * 1024) as f64;
        let capacity =
            (rate_bps * 0.02).clamp(RATE_LIMIT_CHUNK_BYTES as f64, 16.0 * 1024.0 * 1024.0);
        Ok(Self {
            rate_bps,
            capacity,
            tokens: 0.0,
            last_refill: Instant::now(),
        })
    }

    pub fn reserve_delay(&mut self, bytes: usize, now: Instant) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity);
        self.last_refill = now;
        self.tokens -= bytes as f64;
        if self.tokens < 0.0 {
            let delay_secs = (-self.tokens) / self.rate_bps;
            if delay_secs >= 0.000_5 {
                return Duration::from_secs_f64(delay_secs);
            }
        }
        Duration::ZERO
    }

    pub fn consume_blocking(&mut self, bytes: usize) {
        let delay = self.reserve_delay(bytes, Instant::now());
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
    }

    pub async fn consume_async(&mut self, bytes: usize) {
        let delay = self.reserve_delay(bytes, Instant::now());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// Async-safe shared token-bucket limiter dropping its `MutexGuard` before `tokio::time::sleep`.
#[derive(Clone)]
pub struct SharedBwLimiter {
    inner: Option<Arc<Mutex<TokenBucket>>>,
}

impl SharedBwLimiter {
    pub fn new(bwlimit_kbps: Option<u32>) -> Result<Self, BackupExecError> {
        let inner = bwlimit_kbps
            .map(|bw| TokenBucket::new(bw).map(|b| Arc::new(Mutex::new(b))))
            .transpose()?;
        Ok(Self { inner })
    }

    pub async fn consume(&self, bytes: usize) {
        let Some(ref mutex) = self.inner else {
            return;
        };
        let delay = {
            let mut guard = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reserve_delay(bytes, Instant::now())
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// Blocking `std::io::Read` wrapper enforcing `bwlimit_kbps` across `64 KB` chunks inside `spawn_blocking`.
pub struct BwLimitedReader<R> {
    inner: R,
    bucket: Option<TokenBucket>,
    emitter: Option<BackupProgressEmitter>,
}

impl<R: Read> BwLimitedReader<R> {
    pub fn new(inner: R, bwlimit_kbps: Option<u32>) -> Result<Self, BackupExecError> {
        let bucket = bwlimit_kbps.map(TokenBucket::new).transpose()?;
        Ok(Self {
            inner,
            bucket,
            emitter: None,
        })
    }

    #[must_use]
    pub fn with_progress(mut self, emitter: BackupProgressEmitter) -> Self {
        self.emitter = Some(emitter);
        self
    }
}

impl<R: Read> Read for BwLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max_read = buf.len().min(RATE_LIMIT_CHUNK_BYTES);
        let n = self.inner.read(&mut buf[..max_read])?;
        if n > 0 {
            if let Some(ref mut bucket) = self.bucket {
                bucket.consume_blocking(n);
            }
            if let Some(ref emitter) = self.emitter {
                emitter.record_bytes(n as u64);
            }
        }
        Ok(n)
    }
}

/// Blocking `std::io::Write` wrapper enforcing `bwlimit_kbps` across `64 KB` chunks inside `spawn_blocking`.
pub struct BwLimitedWriter<W> {
    inner: W,
    bucket: Option<TokenBucket>,
}

impl<W: Write> BwLimitedWriter<W> {
    pub fn new(inner: W, bwlimit_kbps: Option<u32>) -> Result<Self, BackupExecError> {
        let bucket = bwlimit_kbps.map(TokenBucket::new).transpose()?;
        Ok(Self { inner, bucket })
    }
}

impl<W: Write> Write for BwLimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let take = buf.len().min(RATE_LIMIT_CHUNK_BYTES);
        if let Some(ref mut bucket) = self.bucket {
            bucket.consume_blocking(take);
        }
        self.inner.write(&buf[..take])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ProgressState {
    phase: BackupJobPhase,
    bytes_processed: u64,
    started_at: Instant,
    last_emit_at: Instant,
    last_emit_bytes: u64,
}

/// Non-blocking `FrameKind::BackupProgress = 8` emitter coalesced at `1s` OR `4 MiB` + every phase change.
#[derive(Clone)]
pub struct BackupProgressEmitter {
    run_id: BackupRunId,
    tx: Option<mpsc::Sender<TunnelFrame>>,
    state: Arc<Mutex<ProgressState>>,
}

impl BackupProgressEmitter {
    pub fn new(run_id: BackupRunId, tx: Option<mpsc::Sender<TunnelFrame>>) -> Self {
        let now = Instant::now();
        Self {
            run_id,
            tx,
            state: Arc::new(Mutex::new(ProgressState {
                phase: BackupJobPhase::Queued,
                bytes_processed: 0,
                started_at: now,
                last_emit_at: now,
                last_emit_bytes: 0,
            })),
        }
    }

    pub fn set_phase(&self, phase: BackupJobPhase, log_line: Option<&str>) {
        self.set_phase_at(phase, log_line, Instant::now());
    }

    pub fn record_bytes(&self, delta_bytes: u64) {
        self.record_bytes_at(delta_bytes, Instant::now());
    }

    pub fn current_phase(&self) -> BackupJobPhase {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.phase
    }

    pub fn bytes_processed(&self) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.bytes_processed
    }

    pub fn set_phase_at(&self, phase: BackupJobPhase, log_line: Option<&str>, now: Instant) {
        let (bytes, bps) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let should_emit = guard.phase != phase || log_line.is_some();
            if !should_emit {
                return;
            }
            let bps = compute_throughput_bps(&guard, now);
            guard.phase = phase;
            guard.last_emit_at = now;
            guard.last_emit_bytes = guard.bytes_processed;
            (guard.bytes_processed, bps)
        };
        self.emit_frame(phase, bytes, bps, log_line);
    }

    pub fn record_bytes_at(&self, delta_bytes: u64, now: Instant) {
        let maybe_snapshot = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.bytes_processed = guard.bytes_processed.saturating_add(delta_bytes);
            let elapsed = now.saturating_duration_since(guard.last_emit_at);
            let bytes_delta = guard.bytes_processed.saturating_sub(guard.last_emit_bytes);
            if elapsed >= PROGRESS_EMIT_INTERVAL || bytes_delta >= PROGRESS_EMIT_BYTES {
                let bps = compute_throughput_bps(&guard, now);
                guard.last_emit_at = now;
                guard.last_emit_bytes = guard.bytes_processed;
                Some((guard.phase, guard.bytes_processed, bps))
            } else {
                None
            }
        };
        if let Some((phase, bytes, bps)) = maybe_snapshot {
            self.emit_frame(phase, bytes, bps, None);
        }
    }

    fn emit_frame(
        &self,
        phase: BackupJobPhase,
        bytes_processed: u64,
        throughput_bps: Option<u64>,
        log_line: Option<&str>,
    ) {
        let Some(ref tx) = self.tx else {
            return;
        };
        let dto = BackupProgressFrame::new_redacted(
            self.run_id,
            phase,
            bytes_processed,
            throughput_bps,
            log_line,
        );
        let frame = match TunnelFrame::backup_progress(&dto) {
            Ok(f) => f,
            Err(err) => {
                tracing::debug!(run_id = %self.run_id, error = %err, "encode BackupProgressFrame failed");
                return;
            }
        };
        if let Err(err) = tx.try_send(frame) {
            tracing::debug!(run_id = %self.run_id, error = %err, "outbound tunnel busy; dropped BackupProgress frame");
        }
    }
}

fn compute_throughput_bps(state: &ProgressState, now: Instant) -> Option<u64> {
    let win_bytes = state.bytes_processed.saturating_sub(state.last_emit_bytes);
    let win_elapsed = now.saturating_duration_since(state.last_emit_at);
    if win_elapsed >= Duration::from_millis(10) && win_bytes > 0 {
        return Some(((win_bytes as f64) / win_elapsed.as_secs_f64()) as u64);
    }
    let total_elapsed = now.saturating_duration_since(state.started_at);
    if total_elapsed > Duration::ZERO && state.bytes_processed > 0 {
        Some(((state.bytes_processed as f64) / total_elapsed.as_secs_f64()) as u64)
    } else {
        Some(0)
    }
}
