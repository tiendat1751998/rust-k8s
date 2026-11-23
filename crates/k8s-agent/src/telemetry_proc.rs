//! Zero-heap-churn `/proc` and filesystem collector publishing via `tokio::sync::watch`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use chrono::{DateTime, Utc};
use common::{MetricsBatch, NodeId, NodeMetricsSample, TunnelFrame};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::health::AgentTelemetryState;

pub const DEFAULT_METRICS_INTERVAL: Duration = Duration::from_secs(15);
const SCRATCH_BUF_CAPACITY: usize = 4096;
#[cfg(unix)]
const DF_TIMEOUT: Duration = Duration::from_secs(2);

pub type DiskUsageReader = fn(&Path) -> (i64, i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuJiffies {
    pub total: u64,
    pub idle_all: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetCounters {
    rx_bytes: u64,
    tx_bytes: u64,
    sampled_at: Instant,
}

/// Reusable-buffer `/proc/{stat,meminfo,net/dev,loadavg}` collector with zero per-tick allocations.
pub struct ProcCollector {
    stat_path: PathBuf,
    meminfo_path: PathBuf,
    netdev_path: PathBuf,
    loadavg_path: PathBuf,
    disk_path: PathBuf,
    disk_reader: Option<DiskUsageReader>,
    stat_buf: String,
    meminfo_buf: String,
    netdev_buf: String,
    loadavg_buf: String,
    stat_file: Option<File>,
    meminfo_file: Option<File>,
    netdev_file: Option<File>,
    loadavg_file: Option<File>,
    prev_cpu: Option<CpuJiffies>,
    prev_net: Option<NetCounters>,
}

impl ProcCollector {
    /// Creates a new collector allocating fixed `4 KiB` scratch buffers and precomputing `/proc` paths once.
    pub fn new(proc_root: PathBuf, disk_path: PathBuf) -> Self {
        Self {
            stat_path: proc_root.join("stat"),
            meminfo_path: proc_root.join("meminfo"),
            netdev_path: proc_root.join("net").join("dev"),
            loadavg_path: proc_root.join("loadavg"),
            disk_path,
            disk_reader: None,
            stat_buf: String::with_capacity(SCRATCH_BUF_CAPACITY),
            meminfo_buf: String::with_capacity(SCRATCH_BUF_CAPACITY),
            netdev_buf: String::with_capacity(SCRATCH_BUF_CAPACITY),
            loadavg_buf: String::with_capacity(SCRATCH_BUF_CAPACITY),
            stat_file: None,
            meminfo_file: None,
            netdev_file: None,
            loadavg_file: None,
            prev_cpu: None,
            prev_net: None,
        }
    }

    /// Creates a collector with an explicit synchronous disk-usage callback for deterministic tests.
    pub fn with_disk_reader(
        proc_root: PathBuf,
        disk_path: PathBuf,
        disk_reader: DiskUsageReader,
    ) -> Self {
        let mut collector = Self::new(proc_root, disk_path);
        collector.disk_reader = Some(disk_reader);
        collector
    }

    /// Returns current heap capacities of the four reusable scratch buffers.
    pub fn buffer_capacities(&self) -> [usize; 4] {
        [
            self.stat_buf.capacity(),
            self.meminfo_buf.capacity(),
            self.netdev_buf.capacity(),
            self.loadavg_buf.capacity(),
        ]
    }

    /// Reads `/proc/*` fixtures using existing file descriptors and scratch buffers at the current timestamp.
    pub fn collect_sample(&mut self, dropped_logs_total: u64) -> anyhow::Result<NodeMetricsSample> {
        self.collect_sample_at(Utc::now(), Instant::now(), dropped_logs_total)
    }

    /// Reads `/proc/*` fixtures at explicit timestamps (deterministic unit testing without sleeping).
    pub fn collect_sample_at(
        &mut self,
        now_wall: DateTime<Utc>,
        now_mono: Instant,
        dropped_logs_total: u64,
    ) -> anyhow::Result<NodeMetricsSample> {
        read_into_buf(&self.stat_path, &mut self.stat_file, &mut self.stat_buf)
            .context("reading /proc/stat")?;
        read_into_buf(
            &self.meminfo_path,
            &mut self.meminfo_file,
            &mut self.meminfo_buf,
        )
        .context("reading /proc/meminfo")?;
        read_into_buf(
            &self.netdev_path,
            &mut self.netdev_file,
            &mut self.netdev_buf,
        )
        .context("reading /proc/net/dev")?;
        read_into_buf(
            &self.loadavg_path,
            &mut self.loadavg_file,
            &mut self.loadavg_buf,
        )
        .context("reading /proc/loadavg")?;

        let curr_cpu = parse_proc_stat_cpu(&self.stat_buf)
            .ok_or_else(|| anyhow!("missing aggregate cpu line in /proc/stat"))?;
        let cpu_pct = compute_cpu_pct(self.prev_cpu, curr_cpu);
        self.prev_cpu = Some(curr_cpu);

        let (mem_used_bytes, mem_total_bytes) = parse_proc_meminfo(&self.meminfo_buf)
            .ok_or_else(|| anyhow!("missing MemTotal in /proc/meminfo"))?;

        let (curr_rx, curr_tx) = parse_proc_net_dev(&self.netdev_buf);
        let (net_rx_bytes_sec, net_tx_bytes_sec) =
            compute_net_rates(self.prev_net, curr_rx, curr_tx, now_mono);
        self.prev_net = Some(NetCounters {
            rx_bytes: curr_rx,
            tx_bytes: curr_tx,
            sampled_at: now_mono,
        });

        let load_1m = parse_proc_loadavg(&self.loadavg_buf);
        let (disk_used_bytes, disk_total_bytes) = self
            .disk_reader
            .map_or((0, 0), |reader| reader(&self.disk_path));

        Ok(NodeMetricsSample {
            node_id: NodeId::from_uuid(Uuid::nil()),
            recorded_at: now_wall,
            cpu_pct,
            mem_used_bytes,
            mem_total_bytes,
            disk_used_bytes,
            disk_total_bytes,
            net_rx_bytes_sec,
            net_tx_bytes_sec,
            load_1m,
            dropped_logs_total,
        })
    }
}

fn read_into_buf(path: &Path, fd_slot: &mut Option<File>, buf: &mut String) -> std::io::Result<()> {
    buf.clear();
    if let Some(file) = fd_slot.as_mut() {
        if file.seek(SeekFrom::Start(0)).is_ok() && file.read_to_string(buf).is_ok() {
            return Ok(());
        }
        *fd_slot = None;
        buf.clear();
    }
    let mut file = File::open(path)?;
    file.read_to_string(buf)?;
    *fd_slot = Some(file);
    Ok(())
}

/// Parses aggregate `cpu` jiffies (`user + nice + system + idle + iowait + irq + softirq + steal`).
pub fn parse_proc_stat_cpu(content: &str) -> Option<CpuJiffies> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("cpu") {
            continue;
        }
        let mut cols = [0_u64; 8];
        let mut count = 0_usize;
        for token in parts.take(8) {
            cols[count] = token.parse::<u64>().ok()?;
            count += 1;
        }
        if count < 4 {
            return None;
        }
        let mut total = 0_u64;
        for val in cols {
            total = total.saturating_add(val);
        }
        let idle_all = cols[3].saturating_add(cols[4]);
        return Some(CpuJiffies { total, idle_all });
    }
    None
}

/// Computes delta CPU percentage safely clamped to `0.0..=100.0` (returns `0.0` on boot or zero/wrap delta).
pub fn compute_cpu_pct(prev: Option<CpuJiffies>, curr: CpuJiffies) -> f32 {
    let Some(prev) = prev else {
        return 0.0;
    };
    if curr.total <= prev.total {
        return 0.0;
    }
    let total_delta = curr.total - prev.total;
    let idle_delta = curr.idle_all.saturating_sub(prev.idle_all).min(total_delta);
    let busy_delta = total_delta - idle_delta;
    let pct = ((busy_delta as f64 / total_delta as f64) * 100.0) as f32;
    if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

/// Parses `/proc/meminfo` (`MemTotal`, `MemAvailable` with `MemFree + Buffers + Cached` fallback).
pub fn parse_proc_meminfo(content: &str) -> Option<(i64, i64)> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_available_kb: Option<u64> = None;
    let mut mem_free_kb = 0_u64;
    let mut buffers_kb = 0_u64;
    let mut cached_kb = 0_u64;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total_kb = Some(val),
            "MemAvailable:" => mem_available_kb = Some(val),
            "MemFree:" => mem_free_kb = val,
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            _ => {}
        }
    }

    let total_kb = mem_total_kb?;
    let avail_kb = mem_available_kb
        .unwrap_or_else(|| {
            mem_free_kb
                .saturating_add(buffers_kb)
                .saturating_add(cached_kb)
        })
        .min(total_kb);
    let used_kb = total_kb.saturating_sub(avail_kb);
    let used_bytes = i64::try_from(used_kb.saturating_mul(1024)).unwrap_or(i64::MAX);
    let total_bytes = i64::try_from(total_kb.saturating_mul(1024)).unwrap_or(i64::MAX);
    Some((used_bytes, total_bytes))
}

/// Parses `/proc/net/dev` summing rx and tx bytes across all non-loopback (`!= "lo"`) interfaces.
pub fn parse_proc_net_dev(content: &str) -> (u64, u64) {
    let mut rx_sum = 0_u64;
    let mut tx_sum = 0_u64;

    for line in content.lines() {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let mut cols = rest.split_whitespace();
        let Some(rx) = cols.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let Some(tx) = cols.nth(7).and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        rx_sum = rx_sum.saturating_add(rx);
        tx_sum = tx_sum.saturating_add(tx);
    }

    (rx_sum, tx_sum)
}

fn compute_net_rates(
    prev: Option<NetCounters>,
    curr_rx: u64,
    curr_tx: u64,
    now: Instant,
) -> (i64, i64) {
    let Some(prev) = prev else {
        return (0, 0);
    };
    let elapsed_secs = now.saturating_duration_since(prev.sampled_at).as_secs_f64();
    if elapsed_secs <= 0.0 || !elapsed_secs.is_finite() {
        return (0, 0);
    }
    let rx_rate = ((curr_rx.saturating_sub(prev.rx_bytes) as f64) / elapsed_secs).round();
    let tx_rate = ((curr_tx.saturating_sub(prev.tx_bytes) as f64) / elapsed_secs).round();
    (f64_to_nonneg_i64(rx_rate), f64_to_nonneg_i64(tx_rate))
}

fn f64_to_nonneg_i64(val: f64) -> i64 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= i64::MAX as f64 {
        i64::MAX
    } else {
        val as i64
    }
}

/// Parses `/proc/loadavg` 1-minute load average (`0.0` fallback on invalid/negative numbers).
pub fn parse_proc_loadavg(content: &str) -> f32 {
    content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

/// Parses POSIX `df -k -P <mount>` stdout into `(disk_used_bytes, disk_total_bytes)`.
pub fn parse_df_posix_output(stdout: &str) -> Option<(i64, i64)> {
    for line in stdout.lines().skip(1) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(pct_idx) = tokens.iter().position(|tok| {
            tok.strip_suffix('%')
                .is_some_and(|n| n.parse::<u32>().is_ok())
        }) else {
            continue;
        };
        if pct_idx < 3 {
            continue;
        }
        let total_kb = tokens[pct_idx - 3].parse::<u64>().ok()?;
        let used_kb = tokens[pct_idx - 2].parse::<u64>().ok()?;
        let used_bytes = i64::try_from(used_kb.saturating_mul(1024)).unwrap_or(i64::MAX);
        let total_bytes = i64::try_from(total_kb.saturating_mul(1024)).unwrap_or(i64::MAX);
        return Some((used_bytes, total_bytes));
    }
    None
}

#[cfg(unix)]
async fn read_disk_usage_async(disk_path: &Path) -> Option<(i64, i64)> {
    let mut cmd = tokio::process::Command::new("df");
    cmd.args(["-k", "-P"]).arg(disk_path).kill_on_drop(true);
    let output = tokio::time::timeout(DF_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_df_posix_output(&stdout)
}

#[cfg(not(unix))]
async fn read_disk_usage_async(_disk_path: &Path) -> Option<(i64, i64)> {
    None
}

/// Encodes a single `NodeMetricsSample` into a `FrameKind::MetricsBatch` wire frame.
pub(crate) fn encode_single_sample_frame(sample: NodeMetricsSample) -> Option<TunnelFrame> {
    let batch = MetricsBatch {
        samples: vec![sample],
    };
    match TunnelFrame::encode_metrics_batch(&batch) {
        Ok(frame) => Some(frame),
        Err(err) => {
            tracing::error!(error = %err, "failed to encode MetricsBatch tunnel frame");
            None
        }
    }
}

/// Spawns the `15s` `/proc` + root filesystem collector loop updating `AgentTelemetryState`'s `watch` slot.
pub fn spawn_proc_collector(
    proc_root: PathBuf,
    disk_path: PathBuf,
    telemetry: Arc<AgentTelemetryState>,
    interval_duration: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut collector = Some(ProcCollector::new(proc_root, disk_path.clone()));
        let mut tick = tokio::time::interval(interval_duration);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("agent /proc telemetry collector shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let Some(mut owned) = collector.take() else {
                        break;
                    };
                    let dropped = telemetry.dropped_logs_total();
                    let join_res = tokio::task::spawn_blocking(move || {
                        let sample_res = owned.collect_sample(dropped);
                        (owned, sample_res)
                    })
                    .await;

                    match join_res {
                        Ok((returned, Ok(mut sample))) => {
                            collector = Some(returned);
                            if let Some((used, total)) = read_disk_usage_async(&disk_path).await {
                                sample.disk_used_bytes = used;
                                sample.disk_total_bytes = total;
                            }
                            telemetry.publish_metrics_sample(sample);
                        }
                        Ok((returned, Err(err))) => {
                            collector = Some(returned);
                            tracing::warn!(error = %err, "failed to collect /proc metrics sample");
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "blocking /proc collector task panicked or cancelled");
                            break;
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn scratch_buffers_retain_initial_capacity_across_ticks() {
        let dir = std::env::temp_dir().join(format!("proc-cap-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("net")).unwrap();
        std::fs::write(dir.join("stat"), "cpu  10 0 10 80 0 0 0 0\n").unwrap();
        std::fs::write(
            dir.join("meminfo"),
            "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("net").join("dev"),
            "Inter-|\n face |\n  eth0: 10 0 0 0 0 0 0 0 20 0 0 0 0 0 0 0\n",
        )
        .unwrap();
        std::fs::write(dir.join("loadavg"), "0.25 0.20 0.15 1/100 1\n").unwrap();

        let mut collector = ProcCollector::new(dir.clone(), PathBuf::from("/"));
        let caps_before = collector.buffer_capacities();
        assert_eq!(caps_before, [SCRATCH_BUF_CAPACITY; 4]);

        for i in 0..5 {
            let _ = collector
                .collect_sample_at(Utc::now(), Instant::now() + Duration::from_secs(i), 0)
                .unwrap();
            assert_eq!(collector.buffer_capacities(), caps_before);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
