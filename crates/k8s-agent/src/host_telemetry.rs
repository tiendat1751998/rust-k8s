//! Deep Linux host telemetry collector (`/proc`, `statvfs`, `/sys`, and bounded one-shot Docker stats).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, HostDeepTelemetrySnapshot, HostDiskIoDto, HostListeningPortDto,
    HostMountTelemetryDto, HostNicTelemetryDto, HostProcessTelemetryDto, InStreamRedactor,
    InspectHostDeepTelemetryRequest, ListeningProto, MAX_TELEMETRY_CORES, MAX_TELEMETRY_DISK_IO,
    MAX_TELEMETRY_LISTENING_PORTS, MAX_TELEMETRY_MOUNTS, MAX_TELEMETRY_NICS,
};
#[cfg(unix)]
use common::{HostThermalZoneDto, MAX_HOST_TELEMETRY_PROCESS_LIMIT, MAX_TELEMETRY_THERMAL_ZONES};
#[cfg(unix)]
use futures_util::stream::{self, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::host_telemetry::{
    CPU_COLD_SAMPLE_WINDOW, MAX_CACHED_PIDS, MAX_FD_SCAN_PROCS, MAX_FDS_PER_PROC,
    MAX_INFLIGHT_NET_MOUNTS, NETWORK_MOUNT_PROBE_CONCURRENCY, PREV_SAMPLE_MAX_AGE,
    PREV_SAMPLE_MIN_AGE,
};
#[cfg(unix)]
use crate::config::host_telemetry::{HOST_SNAPSHOT_TIMEOUT, NETWORK_MOUNT_STATVFS_TIMEOUT};
use crate::docker_ops::DockerOps;
use crate::host_ops::{parse_os_release, parse_proc_uptime};
use crate::telemetry_proc::{CpuJiffies, compute_cpu_pct, parse_proc_stat_cpu};

const MAX_CMDLINE_BYTES: usize = 1024;
const SECTOR_BYTES: u64 = 512;
const TCP_LISTEN_STATE: u8 = 0x0A;
const UDP_BOUND_STATE: u8 = 0x07;

const PSEUDO_FS_TYPES: &[&str] = &[
    "autofs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "fuse.sshfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nsfs",
    "overlay",
    "proc",
    "pstore",
    "ramfs",
    "rpc_pipefs",
    "securityfs",
    "selinuxfs",
    "squashfs",
    "sysfs",
    "tmpfs",
    "tracefs",
];

const NETWORK_FS_TYPES: &[&str] = &["cifs", "nfs", "nfs4", "smb3"];

/// Returns `true` for network filesystem types probed behind per-mount `1s` `statvfs` timeouts.
pub fn is_network_fs_type(fs_type: &str) -> bool {
    NETWORK_FS_TYPES.contains(&fs_type)
}

/// Bounded cached `/proc` CPU and per-PID tick snapshot stored on [`crate::dispatcher::AgentDispatcher`].
#[derive(Debug, Clone)]
pub struct PrevProcSample {
    pub captured_at: Instant,
    pub agg_cpu: CpuJiffies,
    pub cores: Vec<(u16, CpuJiffies)>,
    /// Keyed by `(pid, start_time_ticks)` so PID reuse never produces bogus CPU spikes.
    pub pid_ticks: HashMap<(u32, u64), u64>,
}

/// Filesystem capacity and inode totals returned by a single `statvfs` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MountStatUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub inodes_total: u64,
    pub inodes_used: u64,
}

/// Parsed `/proc/meminfo` fields normalized to bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParsedMeminfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub buffers_bytes: u64,
    pub cached_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

/// Parsed fields from a single `/proc/<pid>/stat` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPidStat {
    pub pid: u32,
    pub name: String,
    pub state: String,
    pub ppid: u32,
    pub flags: u64,
    pub threads: u32,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub start_time_ticks: Option<u64>,
    pub rss_pages: u64,
}

/// Parses per-core `cpu<N>` jiffies lines from `/proc/stat`, sorted by core index and capped at `256`.
pub fn parse_proc_stat_cores(content: &str) -> Vec<(u16, CpuJiffies)> {
    let mut cores = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        let Some(suffix) = label.strip_prefix("cpu") else {
            continue;
        };
        if suffix.is_empty() {
            continue;
        }
        let Ok(core_id) = suffix.parse::<u16>() else {
            continue;
        };
        let mut cols = [0_u64; 8];
        let mut count = 0_usize;
        for token in parts.take(8) {
            let Ok(val) = token.parse::<u64>() else {
                break;
            };
            cols[count] = val;
            count += 1;
        }
        if count < 4 {
            continue;
        }
        let mut total = 0_u64;
        for val in cols {
            total = total.saturating_add(val);
        }
        let idle_all = cols[3].saturating_add(cols[4]);
        cores.push((core_id, CpuJiffies { total, idle_all }));
    }
    cores.sort_by_key(|(id, _)| *id);
    cores.truncate(MAX_TELEMETRY_CORES);
    cores
}

/// Computes per-core busy CPU percentages from two `/proc/stat` snapshots.
pub fn compute_per_core_pct(prev: &[(u16, CpuJiffies)], curr: &[(u16, CpuJiffies)]) -> Vec<f32> {
    let prev_map: HashMap<u16, CpuJiffies> = prev.iter().copied().collect();
    curr.iter()
        .take(MAX_TELEMETRY_CORES)
        .map(|(core_id, now)| compute_cpu_pct(prev_map.get(core_id).copied(), *now))
        .collect()
}

/// Parses `(load_1m, load_5m, load_15m)` from `/proc/loadavg` (falling back to `0.0` on invalid values).
pub fn parse_proc_loadavg(content: &str) -> (f64, f64, f64) {
    let mut parts = content.split_whitespace();
    let parse_one = |tok: Option<&str>| {
        tok.and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0)
    };
    (
        parse_one(parts.next()),
        parse_one(parts.next()),
        parse_one(parts.next()),
    )
}

/// Parses detailed memory and swap byte totals from `/proc/meminfo`.
pub fn parse_proc_meminfo(content: &str) -> ParsedMeminfo {
    let mut total_kb = 0_u64;
    let mut free_kb = 0_u64;
    let mut avail_kb: Option<u64> = None;
    let mut buffers_kb = 0_u64;
    let mut cached_kb = 0_u64;
    let mut swap_total_kb = 0_u64;
    let mut swap_free_kb = 0_u64;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kb = val,
            "MemFree:" => free_kb = val,
            "MemAvailable:" => avail_kb = Some(val),
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            "SwapTotal:" => swap_total_kb = val,
            "SwapFree:" => swap_free_kb = val,
            _ => {}
        }
    }

    let eff_avail_kb = avail_kb
        .unwrap_or_else(|| free_kb.saturating_add(buffers_kb).saturating_add(cached_kb))
        .min(total_kb);
    let used_kb = total_kb.saturating_sub(eff_avail_kb);
    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb.min(swap_total_kb));

    ParsedMeminfo {
        total_bytes: total_kb.saturating_mul(1024),
        used_bytes: used_kb.saturating_mul(1024),
        available_bytes: eff_avail_kb.saturating_mul(1024),
        buffers_bytes: buffers_kb.saturating_mul(1024),
        cached_bytes: cached_kb.saturating_mul(1024),
        swap_total_bytes: swap_total_kb.saturating_mul(1024),
        swap_used_bytes: swap_used_kb.saturating_mul(1024),
    }
}

/// Extracts CPU model string from `/proc/cpuinfo` (`model name`, ARM `Model`, or `Hardware`).
pub fn parse_proc_cpuinfo_model(content: &str) -> String {
    let mut fallback = None;
    for line in content.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        if v.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("model name") {
            return v.chars().take(128).collect();
        }
        if fallback.is_none()
            && (k.eq_ignore_ascii_case("model") || k.eq_ignore_ascii_case("hardware"))
        {
            fallback = Some(v.chars().take(128).collect());
        }
    }
    fallback.unwrap_or_default()
}

/// Parses `/proc/diskstats` into bounded block device I/O metrics (`<= 64`), skipping `loop*`/`ram*`/`zram*`.
pub fn parse_proc_diskstats(content: &str) -> Vec<HostDiskIoDto> {
    let mut out = Vec::new();
    for line in content.lines() {
        if out.len() >= MAX_TELEMETRY_DISK_IO {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 13 {
            continue;
        }
        let dev = cols[2];
        if dev.is_empty()
            || dev.starts_with("loop")
            || dev.starts_with("ram")
            || dev.starts_with("zram")
        {
            continue;
        }
        let Ok(reads_completed) = cols[3].parse::<u64>() else {
            continue;
        };
        let Ok(sectors_read) = cols[5].parse::<u64>() else {
            continue;
        };
        let Ok(writes_completed) = cols[7].parse::<u64>() else {
            continue;
        };
        let Ok(sectors_written) = cols[9].parse::<u64>() else {
            continue;
        };
        let Ok(io_ms) = cols[12].parse::<u64>() else {
            continue;
        };
        out.push(HostDiskIoDto {
            device: dev.chars().take(64).collect(),
            reads_completed,
            writes_completed,
            read_bytes: sectors_read.saturating_mul(SECTOR_BYTES),
            write_bytes: sectors_written.saturating_mul(SECTOR_BYTES),
            io_ms,
        });
    }
    out
}

/// Parses `/proc/net/dev` per-interface rx/tx counters (excluding loopback `lo`, capped at `64`).
pub fn parse_proc_net_dev(content: &str) -> Vec<HostNicTelemetryDto> {
    let mut nics = Vec::new();
    for line in content.lines() {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .take(12)
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if cols.len() < 12 {
            continue;
        }
        nics.push(HostNicTelemetryDto {
            name: name.chars().take(64).collect(),
            oper_state: "unknown".to_owned(),
            mtu: 0,
            speed_mbps: None,
            rx_bytes: cols[0],
            rx_packets: cols[1],
            rx_errs: cols[2],
            rx_drop: cols[3],
            tx_bytes: cols[8],
            tx_packets: cols[9],
            tx_errs: cols[10],
            tx_drop: cols[11],
        });
    }
    nics.sort_by(|a, b| {
        let a_veth = a.name.starts_with("veth");
        let b_veth = b.name.starts_with("veth");
        a_veth.cmp(&b_veth).then_with(|| a.name.cmp(&b.name))
    });
    nics.truncate(MAX_TELEMETRY_NICS);
    nics
}

/// Parses `/proc/net/{tcp,tcp6,udp,udp6}` listening sockets (TCP `0A`, UDP `07`), decoding hex IPv4/IPv6 + port.
pub fn parse_proc_net_listening(proto: ListeningProto, content: &str) -> Vec<HostListeningPortDto> {
    let expected_state = match proto {
        ListeningProto::Tcp | ListeningProto::Tcp6 => TCP_LISTEN_STATE,
        ListeningProto::Udp | ListeningProto::Udp6 => UDP_BOUND_STATE,
    };
    let expect_v6 = matches!(proto, ListeningProto::Tcp6 | ListeningProto::Udp6);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for line in content.lines().skip(1) {
        if out.len() >= MAX_TELEMETRY_LISTENING_PORTS {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Ok(st) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        if st != expected_state {
            continue;
        }
        let Some((hex_ip, hex_port)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(hex_port, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let Some(bind_addr) = decode_proc_hex_addr(hex_ip, expect_v6) else {
            continue;
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        if seen.insert((bind_addr.clone(), port, inode)) {
            out.push(HostListeningPortDto {
                protocol: proto,
                bind_addr,
                port,
                inode,
                pid: None,
                process_name: None,
            });
        }
    }
    out
}

fn decode_proc_hex_addr(hex_ip: &str, expect_v6: bool) -> Option<String> {
    if !expect_v6 && hex_ip.len() == 8 {
        let word = u32::from_str_radix(hex_ip, 16).ok()?;
        let ip = Ipv4Addr::from(word.to_ne_bytes());
        return Some(ip.to_string());
    }
    if expect_v6 && hex_ip.len() == 32 {
        let mut octets = [0_u8; 16];
        for idx in 0..4 {
            let chunk = &hex_ip[idx * 8..(idx + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            octets[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let ip = Ipv6Addr::from(octets);
        return Some(ip.to_string());
    }
    None
}

/// Parses one `/proc/<pid>/stat` line safely even when process `comm` contains spaces or parentheses.
pub fn parse_proc_pid_stat(line: &str) -> Option<ParsedPidStat> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = line[..open].trim().parse().ok()?;
    let name = line[open + 1..close].chars().take(128).collect();
    let rest: Vec<&str> = line[close + 1..].split_whitespace().collect();
    let state = (*rest.first()?).to_owned();
    let ppid = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let flags = rest.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);
    let utime_ticks = rest.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
    let stime_ticks = rest.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
    let threads = rest.get(17).and_then(|s| s.parse().ok()).unwrap_or(1);
    let start_time_ticks = rest.get(19).and_then(|s| s.parse().ok());
    let rss_pages = rest.get(21).and_then(|s| s.parse().ok()).unwrap_or(0);

    Some(ParsedPidStat {
        pid,
        name,
        state,
        ppid,
        flags,
        threads,
        utime_ticks,
        stime_ticks,
        start_time_ticks,
        rss_pages,
    })
}

/// Extracts real UID from `/proc/<pid>/status` (`Uid:\t<real> ...`).
pub fn parse_proc_status_uid(content: &str) -> u32 {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
        }
    }
    0
}

/// Parses real local and network filesystem mounts from `/proc/mounts`, skipping kernel pseudo
/// filesystems, deduplicating mount points, and prioritizing `/dev/*` block devices before capping at `64`.
pub fn parse_proc_mounts(content: &str) -> Vec<(String, String, String, bool)> {
    const MAX_PARSED_MOUNT_CANDIDATES: usize = 1024;
    let mut out: Vec<(String, String, String, bool)> = Vec::new();
    let mut seen_mounts = BTreeSet::new();
    for line in content.lines() {
        if out.len() >= MAX_PARSED_MOUNT_CANDIDATES {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let device = cols[0];
        let mount_point = cols[1].replace("\\040", " ");
        let fs_type = cols[2];
        let opts = cols[3];
        if PSEUDO_FS_TYPES.contains(&fs_type) || !seen_mounts.insert(mount_point.clone()) {
            continue;
        }
        let read_only = opts.split(',').any(|o| o == "ro");
        out.push((
            device.chars().take(256).collect(),
            mount_point.chars().take(256).collect(),
            fs_type.chars().take(64).collect(),
            read_only,
        ));
    }
    out.sort_by(|a, b| {
        let a_dev = a.0.starts_with("/dev/");
        let b_dev = b.0.starts_with("/dev/");
        b_dev.cmp(&a_dev).then_with(|| a.1.cmp(&b.1))
    });
    out.truncate(MAX_TELEMETRY_MOUNTS);
    out
}

/// Computes Irix-mode per-process CPU percentage `(proc_delta / total_cpu_delta) * 100.0 * logical_cores`,
/// clamped `>= 0.0` (and `<= logical_cores * 100.0`) and rounded to 1 decimal place.
pub fn compute_process_cpu_pct(
    prev_ticks: u64,
    curr_ticks: u64,
    total_cpu_delta: u64,
    logical_cores: u16,
) -> f32 {
    if total_cpu_delta == 0 || curr_ticks < prev_ticks {
        return 0.0;
    }
    let proc_delta = curr_ticks.saturating_sub(prev_ticks);
    let cores = f64::from(logical_cores.max(1));
    let raw = (proc_delta as f64 / total_cpu_delta as f64) * 100.0 * cores;
    if !raw.is_finite() || raw <= 0.0 {
        return 0.0;
    }
    let clamped = raw.min(cores * 100.0);
    let rounded = (clamped * 10.0).round() / 10.0;
    if rounded.is_finite() && rounded >= 0.0 {
        rounded as f32
    } else {
        0.0
    }
}

/// Extracts a socket inode number from a `/proc/<pid>/fd/<n>` link target (`"socket:[12345]"`).
pub fn parse_socket_inode_link(target: &str) -> Option<u64> {
    let inner = target.trim().strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok().filter(|&inode| inode > 0)
}

/// Resolves listening socket `inode`s to `(pid, process_name)` via bounded `/proc/<pid>/fd` scanning
/// (`<= 2,048` procs, `<= 256` fds/proc) with early exit as soon as all target inodes match.
pub fn resolve_socket_inodes(
    proc_root: &Path,
    target_inodes: &HashSet<u64>,
) -> HashMap<u64, (u32, String)> {
    resolve_socket_inodes_with(proc_root, target_inodes, read_fd_link_target)
}

/// Injectable variant of [`resolve_socket_inodes`] allowing deterministic cross-platform `/proc` testing.
pub fn resolve_socket_inodes_with<F>(
    proc_root: &Path,
    target_inodes: &HashSet<u64>,
    mut read_target: F,
) -> HashMap<u64, (u32, String)>
where
    F: FnMut(&Path) -> Option<String>,
{
    let mut resolved = HashMap::new();
    let target_count = target_inodes.iter().filter(|&&i| i > 0).count();
    if target_count == 0 {
        return resolved;
    }
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return resolved;
    };

    let mut scanned_procs = 0_usize;
    for entry in entries.flatten() {
        if scanned_procs >= MAX_FD_SCAN_PROCS {
            break;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        scanned_procs += 1;

        let pid_dir = entry.path();
        let Ok(fd_entries) = std::fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let mut cached_proc_name: Option<String> = None;

        for fd_entry in fd_entries.flatten().take(MAX_FDS_PER_PROC) {
            let Some(target) = read_target(&fd_entry.path()) else {
                continue;
            };
            let Some(inode) = parse_socket_inode_link(&target) else {
                continue;
            };
            if !target_inodes.contains(&inode) || resolved.contains_key(&inode) {
                continue;
            }
            let proc_name = cached_proc_name
                .get_or_insert_with(|| read_proc_name(&pid_dir))
                .clone();
            resolved.insert(inode, (pid, proc_name));
            if resolved.len() >= target_count {
                return resolved;
            }
        }
    }
    resolved
}

fn read_fd_link_target(fd_path: &Path) -> Option<String> {
    std::fs::read_link(fd_path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn read_proc_name(pid_dir: &Path) -> String {
    if let Ok(comm) = std::fs::read_to_string(pid_dir.join("comm")) {
        let cleaned: String = comm
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if let Ok(stat_raw) = std::fs::read_to_string(pid_dir.join("stat"))
        && let Some(parsed) = parse_proc_pid_stat(&stat_raw)
    {
        return parsed
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
    }
    String::new()
}

fn enrich_listening_ports_from_proc(
    proc_root: &Path,
    listening_ports: &mut [HostListeningPortDto],
) {
    let target_inodes: HashSet<u64> = listening_ports
        .iter()
        .filter(|lp| lp.inode > 0)
        .map(|lp| lp.inode)
        .collect();
    if target_inodes.is_empty() {
        return;
    }
    let resolved = resolve_socket_inodes(proc_root, &target_inodes);
    for lp in listening_ports {
        if let Some((pid, proc_name)) = resolved.get(&lp.inode) {
            lp.pid = Some(*pid);
            lp.process_name = (!proc_name.is_empty()).then(|| proc_name.clone());
        }
    }
}

/// Bounded concurrency and per-mountpoint inflight deduplication limiter for network-mount
/// `statvfs()` probes so Linux `TASK_UNINTERRUPTIBLE` (`D`-state) NFS/SMB mounts cannot leak
/// blocking threads across repeated telemetry polls.
#[derive(Debug, Clone)]
pub struct NetMountProbeLimiter {
    inflight: Arc<Mutex<HashSet<String>>>,
    slots: Arc<Semaphore>,
    max_inflight: usize,
}

impl Default for NetMountProbeLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl NetMountProbeLimiter {
    pub fn new() -> Self {
        Self::with_limits(NETWORK_MOUNT_PROBE_CONCURRENCY, MAX_INFLIGHT_NET_MOUNTS)
    }

    pub fn with_limits(max_concurrency: usize, max_inflight: usize) -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashSet::new())),
            slots: Arc::new(Semaphore::new(max_concurrency.max(1))),
            max_inflight: max_inflight.max(1),
        }
    }

    fn try_acquire(&self, mount_point: &str) -> Option<NetMountInflightGuard> {
        let permit = self.slots.clone().try_acquire_owned().ok()?;
        {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.len() >= self.max_inflight || guard.contains(mount_point) {
                return None;
            }
            guard.insert(mount_point.to_owned());
        }
        Some(NetMountInflightGuard {
            inflight: Arc::clone(&self.inflight),
            mount_point: mount_point.to_owned(),
            _permit: permit,
        })
    }
}

struct NetMountInflightGuard {
    inflight: Arc<Mutex<HashSet<String>>>,
    mount_point: String,
    _permit: OwnedSemaphorePermit,
}

impl Drop for NetMountInflightGuard {
    fn drop(&mut self) {
        let mut guard = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&self.mount_point);
    }
}

/// Probes a single mountpoint behind a per-mount timeout and [`NetMountProbeLimiter`], falling back
/// to `total_bytes = 0` in `0ms` if the mount is already inflight or all probe slots are saturated.
pub async fn probe_mount_with_timeout<F>(
    device: String,
    mount_point: String,
    fs_type: String,
    read_only: bool,
    timeout: Duration,
    limiter: &NetMountProbeLimiter,
    stat_fn: F,
) -> HostMountTelemetryDto
where
    F: FnOnce(String) -> Option<MountStatUsage> + Send + 'static,
{
    let usage = if let Some(inflight_guard) = limiter.try_acquire(&mount_point) {
        let mp_probe = mount_point.clone();
        match tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                let _guard = inflight_guard;
                stat_fn(mp_probe)
            }),
        )
        .await
        {
            Ok(Ok(Some(u))) => u,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => MountStatUsage::default(),
        }
    } else {
        MountStatUsage::default()
    };
    HostMountTelemetryDto {
        device,
        mount_point,
        fs_type,
        read_only,
        total_bytes: usage.total_bytes,
        used_bytes: usage.used_bytes,
        available_bytes: usage.available_bytes,
        inodes_total: usage.inodes_total,
        inodes_used: usage.inodes_used,
    }
}

/// Collects a bounded deep host telemetry snapshot (Linux `/proc` + `statvfs` + `/sys` + optional Docker live stats).
pub async fn inspect_host_deep_telemetry(
    req: InspectHostDeepTelemetryRequest,
    proc_root: PathBuf,
    os_release_path: PathBuf,
    page_size_bytes: u64,
    docker: &DockerOps,
    prev_sample: &Arc<Mutex<Option<PrevProcSample>>>,
    net_mount_limiter: &NetMountProbeLimiter,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    #[cfg(unix)]
    {
        let proc_limit = usize::from(req.process_limit.clamp(1, MAX_HOST_TELEMETRY_PROCESS_LIMIT));
        let mut snap = match tokio::time::timeout(
            HOST_SNAPSHOT_TIMEOUT,
            collect_proc_telemetry_snapshot(
                &proc_root,
                &os_release_path,
                page_size_bytes,
                proc_limit,
                prev_sample,
                net_mount_limiter,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(message)) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message,
                };
            }
            Err(_) => {
                return AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: "host deep telemetry collection timed out".to_owned(),
                };
            }
        };

        snap.docker_available = docker.is_available();
        if req.include_containers && snap.docker_available {
            snap.containers = docker.collect_container_live_stats().await;
        }
        snap.redact_in_place();
        match snap.validate() {
            Ok(()) => AgentResponse::HostDeepTelemetry(Box::new(snap)),
            Err(err) => AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("deep host telemetry validation failed: {err}"),
            },
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (
            proc_root,
            os_release_path,
            page_size_bytes,
            docker,
            prev_sample,
            net_mount_limiter,
        );
        AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: deep host telemetry requires Linux /proc".to_owned(),
        }
    }
}

type PidTicksMap = HashMap<(u32, u64), u64>;
type ParsedPidEntries = Vec<(PathBuf, ParsedPidStat)>;

struct RawProcSample {
    captured_at: Instant,
    agg_cpu: Option<CpuJiffies>,
    cores: Vec<(u16, CpuJiffies)>,
    pid_ticks: PidTicksMap,
    parsed_procs: ParsedPidEntries,
}

fn load_warm_prev_sample(
    cache: &Arc<Mutex<Option<PrevProcSample>>>,
    now: Instant,
) -> Option<PrevProcSample> {
    let guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let prev = guard.as_ref()?;
    let age = now.saturating_duration_since(prev.captured_at);
    if (PREV_SAMPLE_MIN_AGE..=PREV_SAMPLE_MAX_AGE).contains(&age) {
        Some(prev.clone())
    } else {
        None
    }
}

fn store_prev_sample(cache: &Arc<Mutex<Option<PrevProcSample>>>, next: PrevProcSample) {
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let should_replace = guard
        .as_ref()
        .is_none_or(|existing| next.captured_at >= existing.captured_at);
    if should_replace {
        *guard = Some(next);
    }
}

fn capture_raw_proc_sample(proc_root: &Path) -> RawProcSample {
    let captured_at = Instant::now();
    let stat_raw = std::fs::read_to_string(proc_root.join("stat")).unwrap_or_default();
    let agg_cpu = parse_proc_stat_cpu(&stat_raw);
    let cores = parse_proc_stat_cores(&stat_raw);
    let (pid_ticks, parsed_procs) = scan_pid_stats_bounded(proc_root);
    RawProcSample {
        captured_at,
        agg_cpu,
        cores,
        pid_ticks,
        parsed_procs,
    }
}

fn scan_pid_stats_bounded(proc_root: &Path) -> (PidTicksMap, ParsedPidEntries) {
    let mut pid_ticks = HashMap::new();
    let mut parsed_procs = Vec::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return (pid_ticks, parsed_procs);
    };
    for entry in entries.flatten() {
        if pid_ticks.len() >= MAX_CACHED_PIDS {
            break;
        }
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let Ok(raw) = std::fs::read_to_string(path.join("stat")) else {
            continue;
        };
        let Some(parsed) = parse_proc_pid_stat(&raw) else {
            continue;
        };
        let key = (parsed.pid, parsed.start_time_ticks.unwrap_or(0));
        pid_ticks.insert(key, parsed.utime_ticks.saturating_add(parsed.stime_ticks));
        parsed_procs.push((path, parsed));
    }
    (pid_ticks, parsed_procs)
}

/// Collects a full deep telemetry snapshot from `proc_root` using warm (`500ms..=30s`, `0ms` sleep)
/// or cold (`250ms` window) Irix CPU % deltas, bounded `/proc/<pid>/fd` socket attribution, and
/// timeout-protected NFS/SMB mount probes.
pub async fn collect_proc_telemetry_snapshot(
    proc_root: &Path,
    os_release_path: &Path,
    page_size_bytes: u64,
    process_limit: usize,
    prev_sample: &Arc<Mutex<Option<PrevProcSample>>>,
    net_mount_limiter: &NetMountProbeLimiter,
) -> Result<HostDeepTelemetrySnapshot, String> {
    let warm_prev = load_warm_prev_sample(prev_sample, Instant::now());
    let proc_s1 = proc_root.to_path_buf();
    let sample_a = tokio::task::spawn_blocking(move || capture_raw_proc_sample(&proc_s1))
        .await
        .map_err(|err| format!("host deep telemetry sample join failure: {err}"))?;

    let (prev_cores, prev_pid_ticks, total_cpu_delta, final_sample) = if let Some(prev) = warm_prev
        && let Some(curr_agg) = sample_a.agg_cpu
        && curr_agg.total > prev.agg_cpu.total
    {
        let delta = curr_agg.total.saturating_sub(prev.agg_cpu.total);
        (prev.cores, prev.pid_ticks, delta, sample_a)
    } else {
        tokio::time::sleep(CPU_COLD_SAMPLE_WINDOW).await;
        let proc_s2 = proc_root.to_path_buf();
        let sample_b = tokio::task::spawn_blocking(move || capture_raw_proc_sample(&proc_s2))
            .await
            .map_err(|err| format!("host deep telemetry second sample join failure: {err}"))?;
        let delta = match (sample_a.agg_cpu, sample_b.agg_cpu) {
            (Some(p), Some(c)) => c.total.saturating_sub(p.total),
            _ => 0,
        };
        (sample_a.cores, sample_a.pid_ticks, delta, sample_b)
    };

    if let Some(agg_cpu) = final_sample.agg_cpu {
        store_prev_sample(
            prev_sample,
            PrevProcSample {
                captured_at: final_sample.captured_at,
                agg_cpu,
                cores: final_sample.cores.clone(),
                pid_ticks: final_sample.pid_ticks,
            },
        );
    }

    let proc_dir = proc_root.to_path_buf();
    let os_rel = os_release_path.to_path_buf();
    let cpu_ctx = CpuDeltaContext {
        prev_cores,
        curr_cores: final_sample.cores,
        prev_pid_ticks,
        total_cpu_delta,
        parsed_procs: final_sample.parsed_procs,
    };

    let (mut snap, local_mounts, pending_net_mounts) = tokio::task::spawn_blocking(move || {
        assemble_proc_snapshot_blocking(&proc_dir, &os_rel, page_size_bytes, process_limit, cpu_ctx)
    })
    .await
    .map_err(|err| format!("host deep telemetry assemble join failure: {err}"))?;

    #[cfg(unix)]
    {
        let mut indexed = local_mounts;
        if !pending_net_mounts.is_empty() {
            let probed: Vec<(usize, HostMountTelemetryDto)> = stream::iter(pending_net_mounts)
                .map(|(idx, device, mount_point, fs_type, read_only)| {
                    let limiter = net_mount_limiter.clone();
                    async move {
                        let dto = probe_mount_with_timeout(
                            device,
                            mount_point,
                            fs_type,
                            read_only,
                            NETWORK_MOUNT_STATVFS_TIMEOUT,
                            &limiter,
                            |mp| statvfs_mount(&mp),
                        )
                        .await;
                        (idx, dto)
                    }
                })
                .buffer_unordered(NETWORK_MOUNT_PROBE_CONCURRENCY)
                .collect()
                .await;
            indexed.extend(probed);
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        snap.mounts = indexed.into_iter().map(|(_, m)| m).collect();
    }
    #[cfg(not(unix))]
    {
        let _ = net_mount_limiter;
        let mut indexed = local_mounts;
        for (idx, device, mount_point, fs_type, read_only) in pending_net_mounts {
            indexed.push((
                idx,
                HostMountTelemetryDto {
                    device,
                    mount_point,
                    fs_type,
                    read_only,
                    total_bytes: 0,
                    used_bytes: 0,
                    available_bytes: 0,
                    inodes_total: 0,
                    inodes_used: 0,
                },
            ));
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        snap.mounts = indexed.into_iter().map(|(_, m)| m).collect();
    }

    Ok(snap)
}

type IndexedMountEntry = (usize, HostMountTelemetryDto);
type PendingNetMount = (usize, String, String, String, bool);

struct CpuDeltaContext {
    prev_cores: Vec<(u16, CpuJiffies)>,
    curr_cores: Vec<(u16, CpuJiffies)>,
    prev_pid_ticks: PidTicksMap,
    total_cpu_delta: u64,
    parsed_procs: ParsedPidEntries,
}

fn assemble_proc_snapshot_blocking(
    proc_root: &Path,
    os_release_path: &Path,
    page_size_bytes: u64,
    process_limit: usize,
    cpu_ctx: CpuDeltaContext,
) -> (
    HostDeepTelemetrySnapshot,
    Vec<IndexedMountEntry>,
    Vec<PendingNetMount>,
) {
    let per_core_pct = compute_per_core_pct(&cpu_ctx.prev_cores, &cpu_ctx.curr_cores);
    let logical_cores = u16::try_from(cpu_ctx.curr_cores.len()).unwrap_or(u16::MAX);

    let top_processes = rank_top_processes(
        cpu_ctx.parsed_procs,
        &cpu_ctx.prev_pid_ticks,
        cpu_ctx.total_cpu_delta,
        logical_cores,
        page_size_bytes,
        process_limit,
    );

    let loadavg_raw = std::fs::read_to_string(proc_root.join("loadavg")).unwrap_or_default();
    let (load_1m, load_5m, load_15m) = parse_proc_loadavg(&loadavg_raw);
    let uptime_secs = std::fs::read_to_string(proc_root.join("uptime"))
        .map(|raw| parse_proc_uptime(&raw))
        .unwrap_or(0);
    let kernel_version = std::fs::read_to_string(proc_root.join("sys/kernel/osrelease"))
        .map(|s| s.trim().chars().take(128).collect())
        .unwrap_or_default();
    let os_pretty_name = std::fs::read_to_string(os_release_path)
        .ok()
        .and_then(|raw| parse_os_release(&raw))
        .unwrap_or_else(|| std::env::consts::OS.to_owned());
    let cpu_model = std::fs::read_to_string(proc_root.join("cpuinfo"))
        .map(|raw| parse_proc_cpuinfo_model(&raw))
        .unwrap_or_default();

    let meminfo_raw = std::fs::read_to_string(proc_root.join("meminfo")).unwrap_or_default();
    let mem = parse_proc_meminfo(&meminfo_raw);

    let (local_mounts, pending_net_mounts) = partition_proc_mounts(proc_root);
    let disk_io = std::fs::read_to_string(proc_root.join("diskstats"))
        .map(|raw| parse_proc_diskstats(&raw))
        .unwrap_or_default();
    #[cfg(unix)]
    let network_interfaces = {
        let mut nics = std::fs::read_to_string(proc_root.join("net/dev"))
            .map(|raw| parse_proc_net_dev(&raw))
            .unwrap_or_default();
        enrich_sysfs_nics(&mut nics);
        nics
    };
    #[cfg(not(unix))]
    let network_interfaces = std::fs::read_to_string(proc_root.join("net/dev"))
        .map(|raw| parse_proc_net_dev(&raw))
        .unwrap_or_default();

    let mut listening_ports = Vec::new();
    for (proto, rel_path) in [
        (ListeningProto::Tcp, "net/tcp"),
        (ListeningProto::Tcp6, "net/tcp6"),
        (ListeningProto::Udp, "net/udp"),
        (ListeningProto::Udp6, "net/udp6"),
    ] {
        if let Ok(raw) = std::fs::read_to_string(proc_root.join(rel_path)) {
            listening_ports.extend(parse_proc_net_listening(proto, &raw));
        }
    }
    listening_ports.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
    });
    listening_ports.truncate(MAX_TELEMETRY_LISTENING_PORTS);
    enrich_listening_ports_from_proc(proc_root, &mut listening_ports);

    #[cfg(unix)]
    let thermal_zones = collect_sysfs_thermal_zones();
    #[cfg(not(unix))]
    let thermal_zones = Vec::new();

    let snap = HostDeepTelemetrySnapshot {
        checked_at: Utc::now(),
        cpu_model,
        logical_cores,
        per_core_pct,
        load_1m,
        load_5m,
        load_15m,
        uptime_secs,
        kernel_version,
        os_pretty_name,
        mem_total_bytes: mem.total_bytes,
        mem_used_bytes: mem.used_bytes,
        mem_available_bytes: mem.available_bytes,
        mem_buffers_bytes: mem.buffers_bytes,
        mem_cached_bytes: mem.cached_bytes,
        swap_total_bytes: mem.swap_total_bytes,
        swap_used_bytes: mem.swap_used_bytes,
        mounts: Vec::new(),
        disk_io,
        network_interfaces,
        listening_ports,
        top_processes,
        thermal_zones,
        containers: Vec::new(),
        docker_available: false,
    };
    (snap, local_mounts, pending_net_mounts)
}

fn rank_top_processes(
    parsed_procs: Vec<(PathBuf, ParsedPidStat)>,
    prev_ticks: &HashMap<(u32, u64), u64>,
    total_cpu_delta: u64,
    logical_cores: u16,
    page_size_bytes: u64,
    limit: usize,
) -> Vec<HostProcessTelemetryDto> {
    let mut ranked = Vec::with_capacity(parsed_procs.len());
    for (path, parsed) in parsed_procs {
        let now_ticks = parsed.utime_ticks.saturating_add(parsed.stime_ticks);
        let key = (parsed.pid, parsed.start_time_ticks.unwrap_or(0));
        let cpu_pct = prev_ticks.get(&key).map_or(0.0, |&prev| {
            compute_process_cpu_pct(prev, now_ticks, total_cpu_delta, logical_cores)
        });
        let rss_bytes = parsed.rss_pages.saturating_mul(page_size_bytes);
        ranked.push((path, parsed, cpu_pct, rss_bytes));
    }

    ranked.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.1.pid.cmp(&b.1.pid))
    });
    ranked.truncate(limit);

    ranked
        .into_iter()
        .map(|(path, parsed, cpu_pct, rss_bytes)| {
            let uid = std::fs::read_to_string(path.join("status"))
                .map(|raw| parse_proc_status_uid(&raw))
                .unwrap_or(0);
            let cmdline = read_scrubbed_cmdline(&path.join("cmdline"));
            HostProcessTelemetryDto {
                pid: parsed.pid,
                uid,
                name: parsed.name,
                state: parsed.state,
                threads: parsed.threads,
                cpu_pct,
                rss_bytes,
                cmdline,
                start_time_ticks: parsed.start_time_ticks,
            }
        })
        .collect()
}

fn read_scrubbed_cmdline(path: &Path) -> String {
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_CMDLINE_BYTES as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return String::new();
    }
    let joined: String = bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    let cleaned: String = InStreamRedactor::redact_str(&joined)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_CMDLINE_BYTES)
        .collect();
    cleaned.trim().to_owned()
}

#[cfg(unix)]
fn statvfs_mount(mount_point: &str) -> Option<MountStatUsage> {
    let vfs = rustix::fs::statvfs(mount_point).ok()?;
    let bs = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    Some(MountStatUsage {
        total_bytes: vfs.f_blocks.saturating_mul(bs),
        used_bytes: vfs.f_blocks.saturating_sub(vfs.f_bfree).saturating_mul(bs),
        available_bytes: vfs.f_bavail.saturating_mul(bs),
        inodes_total: vfs.f_files,
        inodes_used: vfs.f_files.saturating_sub(vfs.f_ffree),
    })
}

fn partition_proc_mounts(proc_root: &Path) -> (Vec<IndexedMountEntry>, Vec<PendingNetMount>) {
    let Ok(raw) = std::fs::read_to_string(proc_root.join("mounts")) else {
        return (Vec::new(), Vec::new());
    };
    let mut local = Vec::new();
    let mut net = Vec::new();
    for (idx, (device, mount_point, fs_type, read_only)) in
        parse_proc_mounts(&raw).into_iter().enumerate()
    {
        if is_network_fs_type(&fs_type) {
            net.push((idx, device, mount_point, fs_type, read_only));
            continue;
        }
        #[cfg(unix)]
        {
            let Some(usage) = statvfs_mount(&mount_point) else {
                continue;
            };
            local.push((
                idx,
                HostMountTelemetryDto {
                    device,
                    mount_point,
                    fs_type,
                    read_only,
                    total_bytes: usage.total_bytes,
                    used_bytes: usage.used_bytes,
                    available_bytes: usage.available_bytes,
                    inodes_total: usage.inodes_total,
                    inodes_used: usage.inodes_used,
                },
            ));
        }
        #[cfg(not(unix))]
        {
            local.push((
                idx,
                HostMountTelemetryDto {
                    device,
                    mount_point,
                    fs_type,
                    read_only,
                    total_bytes: 0,
                    used_bytes: 0,
                    available_bytes: 0,
                    inodes_total: 0,
                    inodes_used: 0,
                },
            ));
        }
    }
    (local, net)
}

#[cfg(unix)]
fn enrich_sysfs_nics(nics: &mut [HostNicTelemetryDto]) {
    let net_root = Path::new("/sys/class/net");
    for nic in nics {
        let dir = net_root.join(&nic.name);
        if let Ok(op) = std::fs::read_to_string(dir.join("operstate")) {
            let trimmed = op.trim();
            if !trimmed.is_empty() {
                nic.oper_state = trimmed.chars().take(32).collect();
            }
        }
        if let Ok(mtu_raw) = std::fs::read_to_string(dir.join("mtu"))
            && let Ok(mtu) = mtu_raw.trim().parse::<u32>()
        {
            nic.mtu = mtu;
        }
        if let Ok(speed_raw) = std::fs::read_to_string(dir.join("speed"))
            && let Ok(speed) = speed_raw.trim().parse::<i64>()
            && speed > 0
            && let Ok(mbps) = u32::try_from(speed)
        {
            nic.speed_mbps = Some(mbps);
        }
    }
}

#[cfg(unix)]
fn collect_sysfs_thermal_zones() -> Vec<HostThermalZoneDto> {
    let mut zones = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            if zones.len() >= MAX_TELEMETRY_THERMAL_ZONES {
                break;
            }
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("thermal_zone") {
                continue;
            }
            let path = entry.path();
            let Ok(temp_raw) = std::fs::read_to_string(path.join("temp")) else {
                continue;
            };
            let Ok(millideg) = temp_raw.trim().parse::<f32>() else {
                continue;
            };
            let temp_celsius = millideg / 1000.0;
            if !temp_celsius.is_finite() || !(-100.0..=300.0).contains(&temp_celsius) {
                continue;
            }
            let label = std::fs::read_to_string(path.join("type"))
                .map(|s| s.trim().chars().take(64).collect::<String>())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.to_string_lossy().into_owned());
            zones.push(HostThermalZoneDto {
                label,
                temp_celsius,
            });
        }
    }

    if zones.is_empty()
        && let Ok(entries) = std::fs::read_dir("/sys/class/hwmon")
    {
        for entry in entries.flatten() {
            if zones.len() >= MAX_TELEMETRY_THERMAL_ZONES {
                break;
            }
            let dir = entry.path();
            let chip_name = std::fs::read_to_string(dir.join("name"))
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            for file in files.flatten() {
                if zones.len() >= MAX_TELEMETRY_THERMAL_ZONES {
                    break;
                }
                let fname = file.file_name();
                let fstr = fname.to_string_lossy();
                let Some(prefix) = fstr.strip_suffix("_input") else {
                    continue;
                };
                if !prefix.starts_with("temp") {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(file.path()) else {
                    continue;
                };
                let Ok(millideg) = raw.trim().parse::<f32>() else {
                    continue;
                };
                let temp_celsius = millideg / 1000.0;
                if !temp_celsius.is_finite() || !(-100.0..=300.0).contains(&temp_celsius) {
                    continue;
                }
                let sub_label = std::fs::read_to_string(dir.join(format!("{prefix}_label")))
                    .map(|s| s.trim().to_owned())
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| prefix.to_owned());
                let label = if chip_name.is_empty() {
                    sub_label
                } else {
                    format!("{chip_name}/{sub_label}")
                };
                zones.push(HostThermalZoneDto {
                    label: label.chars().take(64).collect(),
                    temp_celsius,
                });
            }
        }
    }
    zones
}
