//! Deep Linux host telemetry collector (`/proc`, `statvfs`, `/sys`, and bounded one-shot Docker stats).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
#[cfg(unix)]
use std::io::Read as _;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, HostDiskIoDto, HostListeningPortDto, HostNicTelemetryDto,
    InspectHostDeepTelemetryRequest, ListeningProto, MAX_TELEMETRY_CORES, MAX_TELEMETRY_DISK_IO,
    MAX_TELEMETRY_LISTENING_PORTS, MAX_TELEMETRY_MOUNTS, MAX_TELEMETRY_NICS,
};
#[cfg(unix)]
use common::{
    HostDeepTelemetrySnapshot, HostMountTelemetryDto, HostProcessTelemetryDto, HostThermalZoneDto,
    InStreamRedactor, MAX_HOST_TELEMETRY_PROCESS_LIMIT, MAX_TELEMETRY_THERMAL_ZONES,
};

use crate::docker_ops::DockerOps;
use crate::telemetry_proc::{CpuJiffies, compute_cpu_pct};

#[cfg(unix)]
const CPU_SAMPLE_WINDOW: Duration = Duration::from_millis(60); // hardcode-allow: fixed two-sample /proc/stat CPU delta window
#[cfg(unix)]
const HOST_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(8); // hardcode-allow: bounded Linux /proc + statvfs snapshot timeout
#[cfg(unix)]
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
    "cifs",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "fuse.sshfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nfs",
    "nfs4",
    "nsfs",
    "overlay",
    "proc",
    "pstore",
    "ramfs",
    "rpc_pipefs",
    "securityfs",
    "selinuxfs",
    "smb3",
    "squashfs",
    "sysfs",
    "tmpfs",
    "tracefs",
];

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

/// Parses real local filesystem mounts from `/proc/mounts`, skipping kernel pseudo/network filesystems,
/// deduplicating mount points, and prioritizing `/dev/*` block devices before capping at `64`.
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

/// Collects a bounded deep host telemetry snapshot (Linux `/proc` + `statvfs` + `/sys` + optional Docker live stats).
pub async fn inspect_host_deep_telemetry(
    req: InspectHostDeepTelemetryRequest,
    proc_root: PathBuf,
    os_release_path: PathBuf,
    page_size_bytes: u64,
    docker: &DockerOps,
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
        let blocking = tokio::time::timeout(
            HOST_SNAPSHOT_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                collect_unix_host_snapshot(
                    &proc_root,
                    &os_release_path,
                    page_size_bytes,
                    proc_limit,
                )
            }),
        )
        .await;

        let mut snap = match blocking {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("host deep telemetry task join failure: {err}"),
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
        let _ = (proc_root, os_release_path, page_size_bytes, docker);
        AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: deep host telemetry requires Linux /proc".to_owned(),
        }
    }
}

#[cfg(unix)]
fn collect_unix_host_snapshot(
    proc_root: &Path,
    os_release_path: &Path,
    page_size_bytes: u64,
    process_limit: usize,
) -> HostDeepTelemetrySnapshot {
    use crate::host_ops::{parse_os_release, parse_proc_uptime};
    use crate::telemetry_proc::parse_proc_stat_cpu;

    let stat_t1_raw = std::fs::read_to_string(proc_root.join("stat")).unwrap_or_default();
    let agg_t1 = parse_proc_stat_cpu(&stat_t1_raw);
    let cores_t1 = parse_proc_stat_cores(&stat_t1_raw);
    let pid_ticks_t1 = scan_pid_ticks(proc_root);

    std::thread::sleep(CPU_SAMPLE_WINDOW);

    let stat_t2_raw = std::fs::read_to_string(proc_root.join("stat")).unwrap_or_default();
    let agg_t2 = parse_proc_stat_cpu(&stat_t2_raw);
    let cores_t2 = parse_proc_stat_cores(&stat_t2_raw);
    let per_core_pct = compute_per_core_pct(&cores_t1, &cores_t2);
    let logical_cores = u16::try_from(cores_t2.len()).unwrap_or(u16::MAX);
    let total_cpu_delta = match (agg_t1, agg_t2) {
        (Some(p), Some(c)) => c.total.saturating_sub(p.total),
        _ => 0,
    };

    let top_processes = collect_top_processes(
        proc_root,
        &pid_ticks_t1,
        total_cpu_delta,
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

    let mounts = collect_unix_mounts(proc_root);
    let disk_io = std::fs::read_to_string(proc_root.join("diskstats"))
        .map(|raw| parse_proc_diskstats(&raw))
        .unwrap_or_default();
    let mut network_interfaces = std::fs::read_to_string(proc_root.join("net/dev"))
        .map(|raw| parse_proc_net_dev(&raw))
        .unwrap_or_default();
    enrich_sysfs_nics(&mut network_interfaces);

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

    let thermal_zones = collect_sysfs_thermal_zones();

    HostDeepTelemetrySnapshot {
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
        mounts,
        disk_io,
        network_interfaces,
        listening_ports,
        top_processes,
        thermal_zones,
        containers: Vec::new(),
        docker_available: false,
    }
}

#[cfg(unix)]
fn scan_pid_ticks(proc_root: &Path) -> HashMap<u32, u64> {
    let mut map = HashMap::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return map;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(entry.path().join("stat"))
            && let Some(parsed) = parse_proc_pid_stat(&raw)
        {
            map.insert(
                parsed.pid,
                parsed.utime_ticks.saturating_add(parsed.stime_ticks),
            );
        }
    }
    map
}

#[cfg(unix)]
fn collect_top_processes(
    proc_root: &Path,
    prev_ticks: &HashMap<u32, u64>,
    total_cpu_delta: u64,
    page_size_bytes: u64,
    limit: usize,
) -> Vec<HostProcessTelemetryDto> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut ranked = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let Ok(raw) = std::fs::read_to_string(path.join("stat")) else {
            continue;
        };
        let Some(parsed) = parse_proc_pid_stat(&raw) else {
            continue;
        };
        let now_ticks = parsed.utime_ticks.saturating_add(parsed.stime_ticks);
        let cpu_pct = match prev_ticks.get(&parsed.pid) {
            Some(&prev) if total_cpu_delta > 0 && now_ticks >= prev => {
                let delta = now_ticks.saturating_sub(prev);
                let pct = ((delta as f64 / total_cpu_delta as f64) * 100.0) as f32;
                if pct.is_finite() {
                    pct.clamp(0.0, 100.0)
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };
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

#[cfg(unix)]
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
fn collect_unix_mounts(proc_root: &Path) -> Vec<HostMountTelemetryDto> {
    let Ok(raw) = std::fs::read_to_string(proc_root.join("mounts")) else {
        return Vec::new();
    };
    let mut mounts = Vec::new();
    for (device, mount_point, fs_type, read_only) in parse_proc_mounts(&raw) {
        let Ok(vfs) = rustix::fs::statvfs(mount_point.as_str()) else {
            continue;
        };
        let bs = if vfs.f_frsize > 0 {
            vfs.f_frsize
        } else {
            vfs.f_bsize
        };
        let total_bytes = vfs.f_blocks.saturating_mul(bs);
        let used_bytes = vfs.f_blocks.saturating_sub(vfs.f_bfree).saturating_mul(bs);
        let available_bytes = vfs.f_bavail.saturating_mul(bs);
        let inodes_total = vfs.f_files;
        let inodes_used = vfs.f_files.saturating_sub(vfs.f_ffree);
        mounts.push(HostMountTelemetryDto {
            device,
            mount_point,
            fs_type,
            read_only,
            total_bytes,
            used_bytes,
            available_bytes,
            inodes_total,
            inodes_used,
        });
    }
    mounts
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
