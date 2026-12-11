//! Tier-1 timing and memory-bound constants for deep Linux host telemetry collection.

use std::time::Duration;

/// Cold two-sample `/proc` CPU delta window when no warm cached sample is available (`250ms`).
pub const CPU_COLD_SAMPLE_WINDOW: Duration = Duration::from_millis(250);
/// Minimum cached sample age eligible for instant (`0ms` sleep) warm CPU delta computation (`500ms`).
pub const PREV_SAMPLE_MIN_AGE: Duration = Duration::from_millis(500);
/// Maximum cached sample age eligible for warm CPU delta computation (`30s`).
pub const PREV_SAMPLE_MAX_AGE: Duration = Duration::from_secs(30);
/// End-to-end bounded timeout for a single host deep telemetry `/proc` + `statvfs` snapshot (`8s`).
pub const HOST_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(8);
/// Per-mount timeout for NFS/SMB/CIFS `statvfs` probes so a hung share never wedges telemetry (`1s`).
pub const NETWORK_MOUNT_STATVFS_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum per-PID tick entries retained in `PrevProcSample` (`~200 KiB` bounded edge RSS).
pub const MAX_CACHED_PIDS: usize = 8_192;
/// Maximum numeric `/proc/<pid>` directories inspected during socket `inode -> PID` resolution.
pub const MAX_FD_SCAN_PROCS: usize = 2_048;
/// Maximum `/proc/<pid>/fd/*` entries inspected per process during socket `inode -> PID` resolution.
pub const MAX_FDS_PER_PROC: usize = 256;
/// Maximum concurrent async network-mount `statvfs` probes across all telemetry calls.
pub const NETWORK_MOUNT_PROBE_CONCURRENCY: usize = 4;
/// Maximum distinct inflight network mountpoints tracked by [`crate::host_telemetry::NetMountProbeLimiter`].
pub const MAX_INFLIGHT_NET_MOUNTS: usize = 64;
/// Sampling interval for periodic non-blocking heartbeat [`common::NodeHealthSummary`] updates (`30s`).
pub const HEALTH_SUMMARY_SAMPLE_INTERVAL: Duration = Duration::from_secs(30);
/// Per-probe wall-clock timeout when collecting Docker/systemd items for [`common::NodeHealthSummary`] (`2s`).
pub const HEALTH_SUMMARY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
