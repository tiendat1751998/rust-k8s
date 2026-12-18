//! Bounded background host capability auto-discovery (`NodeDiscoveredCapabilities`).
//!
//! Runs periodically off the heartbeat hot path via `spawn_blocking` and publishes
//! snapshots into `AgentTelemetryState` (`tokio::sync::watch`) so heartbeat framing
//! stays lock-free and never blocks the Tokio `current_thread` runtime.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{NodeDiscoveredCapabilities, is_host_kubeconfig_https_endpoint};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::zero_ssh::{
    DEFAULT_K8S_MANIFESTS_DIR, DEFAULT_K8S_POD_LOGS_DIR, DEFAULT_KUBELET_KUBECONFIG_PATH,
    DISCOVERY_CMD_POLL_SLICE, DISCOVERY_CMD_TIMEOUT, DISCOVERY_TCP_PROBE_TIMEOUT,
    HARDENING_CHAIN_INTERNAL_SVC, HARDENING_CHAIN_K8S_PLANE, HARDENING_CHAIN_LOCAL_8765,
    HARDENING_CHAIN_SSH_22_GUARD, HARDENING_PORT_LOCAL_8765, HARDENING_PORT_SSH_22,
    HARDENING_PORTS_INTERNAL_SVC, HARDENING_PORTS_K8S_PLANE,
};
use crate::docker_ops::DockerOps;
use crate::health::AgentTelemetryState;
use crate::k8s_rescue::static_pods::detect_etcd_bbolt_corruption_in_logs;
use crate::sysops::hardening::{HARDENING_CHAIN_DOCKER_2375, HARDENING_CHAIN_REDIS_6379};
use crate::sysops::hardening_policy::has_valid_persisted_hardening_policy;
use crate::sysops::ip_banlist::count_active_ip_bans;

const MAX_PROC_NET_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROC_NET_LINES: usize = 32_768;
const MAX_KUBECONFIG_SCAN_BYTES: u64 = 512 * 1024;
const MAX_CMD_OUTPUT_BYTES: usize = 64 * 1024;

const PORT_DOCKER_TCP: u16 = 2375;
const PORT_SWARM_MGMT: u16 = 2377;
const PORT_ETCD_CLIENT: u16 = 2379;
const PORT_LOCAL_REGISTRY: u16 = 5000;
const PORT_POSTGRES: u16 = 5432;
const PORT_REDIS: u16 = 6379;
const PORT_K8S_APISERVER: u16 = 6443;

/// Parameterizable filesystem paths used by [`probe_discovered_capabilities`].
#[derive(Debug, Clone)]
pub struct DiscoveryProbePaths {
    pub proc_root: PathBuf,
    pub manifests_dir: PathBuf,
    pub kubelet_conf_path: PathBuf,
    pub admin_kubeconfig_path: PathBuf,
    pub pod_logs_dir: PathBuf,
    pub state_dir: Option<PathBuf>,
    pub run_host_commands: bool,
}

impl DiscoveryProbePaths {
    pub fn from_agent_paths(
        proc_root: PathBuf,
        admin_kubeconfig_path: PathBuf,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            proc_root,
            manifests_dir: PathBuf::from(DEFAULT_K8S_MANIFESTS_DIR),
            kubelet_conf_path: PathBuf::from(DEFAULT_KUBELET_KUBECONFIG_PATH),
            admin_kubeconfig_path,
            pod_logs_dir: PathBuf::from(DEFAULT_K8S_POD_LOGS_DIR),
            state_dir: Some(state_dir),
            run_host_commands: cfg!(target_os = "linux"),
        }
    }
}

/// Snapshot of relevant listening TCP sockets parsed from `/proc/net/tcp` and `/proc/net/tcp6`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListeningPortsSnapshot {
    pub proc_net_present: bool,
    pub docker_2375_non_loopback: bool,
    pub swarm_mgmt_2377: bool,
    pub etcd_2379_listening: bool,
    pub local_registry_5000_listening: bool,
    pub postgres_5432_listening: bool,
    pub redis_6379_listening: bool,
    pub redis_6379_non_loopback: bool,
    pub tmp_http_8765_non_loopback: bool,
    pub internal_svc_non_loopback_ports: BTreeSet<u16>,
    pub k8s_plane_non_loopback_ports: BTreeSet<u16>,
    pub ssh_22_non_loopback: bool,
    /// Non-loopback IPv6 listeners (including dual-stack `[::]`) parsed from `/proc/net/tcp6`.
    pub ipv6_non_loopback_ports: BTreeSet<u16>,
}

/// Spawns the periodic background discovery probe task (`DEFAULT_DISCOVERY_REFRESH_INTERVAL`).
///
/// Re-probes immediately whenever [`AgentTelemetryState::trigger_discovery_refresh`] is signaled
/// (e.g., immediately after `ApplyHostSecurityHardening` or `RepairEtcdDataDir`).
pub fn spawn_discovery_probe(
    paths: DiscoveryProbePaths,
    docker: DockerOps,
    telemetry: Arc<AgentTelemetryState>,
    interval: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let refresh_notify = telemetry.discovery_refresh_notifier();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let probe_paths = paths.clone();
            let (docker_available, swarm_active) = docker.status();
            let res = tokio::task::spawn_blocking(move || {
                probe_discovered_capabilities(&probe_paths, docker_available, swarm_active)
            })
            .await;

            match res {
                Ok(caps) => {
                    telemetry.set_discovered_capabilities(Some(caps));
                }
                Err(err) => {
                    tracing::debug!(error = %err, "background capability discovery join failed");
                }
            }

            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("agent capability discovery probe shutting down");
                    break;
                }
                () = refresh_notify.notified() => {
                    tracing::debug!("running immediate capability discovery refresh after mutation");
                }
                _ = ticker.tick() => {}
            }
        }
    })
}

/// Synchronously collects a bounded [`NodeDiscoveredCapabilities`] snapshot.
///
/// Intended to run on `tokio::task::spawn_blocking` (or directly in deterministic unit tests).
pub fn probe_discovered_capabilities(
    paths: &DiscoveryProbePaths,
    docker_available: bool,
    swarm_active: bool,
) -> NodeDiscoveredCapabilities {
    let apiserver_manifest = paths.manifests_dir.join("kube-apiserver.yaml");
    let etcd_manifest = paths.manifests_dir.join("etcd.yaml");
    let k8s_control_plane =
        is_regular_non_symlink(&apiserver_manifest) || is_regular_non_symlink(&etcd_manifest);
    let k8s_worker = !k8s_control_plane && is_regular_non_symlink(&paths.kubelet_conf_path);
    let kubeconfig_present = can_open_regular_non_symlink(&paths.admin_kubeconfig_path);

    let k8s_apiserver_healthy = if k8s_control_plane || kubeconfig_present {
        probe_k8s_apiserver_tcp(&paths.admin_kubeconfig_path, DISCOVERY_TCP_PROBE_TIMEOUT)
    } else {
        false
    };

    let listening = scan_listening_ports(&paths.proc_root);

    let etcd_corrupt_detected =
        if k8s_control_plane && (!listening.etcd_2379_listening || !k8s_apiserver_healthy) {
            detect_etcd_bbolt_corruption_in_logs(&paths.pod_logs_dir).is_some()
        } else {
            false
        };

    let (
        iptables_v4_rules,
        ip6tables_v6_rules,
        ufw_installed,
        ufw_active,
        ufw_status_out,
        nginx_active,
    ) = if paths.run_host_commands {
        let iptables_v4_rules = read_iptables_filter_rules();
        let ip6tables_v6_rules = read_ip6tables_filter_rules();
        let ufw_bin = find_ufw_binary();
        let ufw_installed = ufw_bin.is_some();
        let ufw_status_out = ufw_bin
            .as_deref()
            .and_then(|bin| run_bounded_cmd(bin, &["status"], DISCOVERY_CMD_TIMEOUT))
            .unwrap_or_default();
        let ufw_active = is_ufw_status_active(&ufw_status_out);
        let nginx_active = probe_nginx_active();
        (
            iptables_v4_rules,
            ip6tables_v6_rules,
            ufw_installed,
            ufw_active,
            ufw_status_out,
            nginx_active,
        )
    } else {
        (
            String::new(),
            String::new(),
            false,
            false,
            String::new(),
            false,
        )
    };

    let port_protected = |port: u16| {
        has_external_drop_for_port_dual_stack(
            port,
            &iptables_v4_rules,
            &ip6tables_v6_rules,
            &ufw_status_out,
            listening.ipv6_non_loopback_ports.contains(&port),
        )
    };

    let unauth_docker_tcp_2375 =
        listening.docker_2375_non_loopback && !port_protected(PORT_DOCKER_TCP);
    let unprotected_redis_6379 = listening.redis_6379_non_loopback && !port_protected(PORT_REDIS);
    let exposed_tmp_http_8765 =
        listening.tmp_http_8765_non_loopback && !port_protected(HARDENING_PORT_LOCAL_8765[0]);
    let unprotected_internal_service_ports: Vec<u16> = listening
        .internal_svc_non_loopback_ports
        .iter()
        .copied()
        .filter(|&port| !port_protected(port))
        .collect();
    let unprotected_k8s_control_ports: Vec<u16> = listening
        .k8s_plane_non_loopback_ports
        .iter()
        .copied()
        .filter(|&port| !port_protected(port))
        .collect();
    let ssh_port_22_unthrottled = listening.ssh_22_non_loopback
        && !has_ssh_22_bruteforce_throttle_dual_stack(
            &iptables_v4_rules,
            &ip6tables_v6_rules,
            &ufw_status_out,
            listening
                .ipv6_non_loopback_ports
                .contains(&HARDENING_PORT_SSH_22[0]),
        );
    let hardening_policy_persisted = paths
        .state_dir
        .as_deref()
        .is_some_and(has_valid_persisted_hardening_policy);
    let active_ip_bans_count = paths.state_dir.as_deref().map_or(0, count_active_ip_bans);

    let docker_swarm_manager = if listening.proc_net_present {
        swarm_active && listening.swarm_mgmt_2377
    } else {
        swarm_active
    };

    NodeDiscoveredCapabilities {
        k8s_control_plane,
        k8s_worker,
        k8s_apiserver_healthy,
        etcd_corrupt_detected,
        kubeconfig_present,
        docker_available,
        docker_swarm_manager,
        unauth_docker_tcp_2375,
        postgres_listening: listening.postgres_5432_listening,
        redis_listening: listening.redis_6379_listening,
        unprotected_redis_6379,
        nginx_active,
        ufw_installed,
        ufw_active,
        exposed_tmp_http_8765,
        unprotected_internal_service_ports,
        unprotected_k8s_control_ports,
        ssh_port_22_unthrottled,
        hardening_policy_persisted,
        local_registry_5000: listening.local_registry_5000_listening,
        active_ip_bans_count,
    }
}

/// Parses `{proc_root}/net/tcp` and `{proc_root}/net/tcp6` for LISTEN (`0A`) sockets on key ports.
pub fn scan_listening_ports(proc_root: &Path) -> ListeningPortsSnapshot {
    let mut snap = ListeningPortsSnapshot::default();
    let mut remaining = MAX_PROC_NET_LINES;

    for (rel, is_ipv6) in [("net/tcp", false), ("net/tcp6", true)] {
        if remaining == 0 {
            break;
        }
        let path = proc_root.join(rel);
        let Some(file) = open_regular_non_symlink(&path) else {
            continue;
        };
        snap.proc_net_present = true;
        let reader = BufReader::new(file.take(MAX_PROC_NET_BYTES));
        parse_proc_net_listening(reader, is_ipv6, &mut snap, &mut remaining);
    }

    snap
}

/// Parses Linux `/proc/net/tcp` or `/proc/net/tcp6` lines for LISTEN (`0A`) entries.
pub fn parse_proc_net_listening<R: BufRead>(
    reader: R,
    is_ipv6: bool,
    snap: &mut ListeningPortsSnapshot,
    remaining_lines: &mut usize,
) {
    let mut lines = reader.lines();
    if lines.next().is_none() {
        return;
    }
    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        if *remaining_lines == 0 {
            break;
        }
        *remaining_lines -= 1;

        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let Some(local_col) = cols.next() else {
            continue;
        };
        let _rem_col = cols.next();
        let Some(state_hex) = cols.next() else {
            continue;
        };
        if !state_hex.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((local_ip, port)) = parse_proc_local_addr(local_col, is_ipv6) else {
            continue;
        };
        match port {
            PORT_DOCKER_TCP if !local_ip.is_loopback() => {
                snap.docker_2375_non_loopback = true;
            }
            PORT_SWARM_MGMT => {
                snap.swarm_mgmt_2377 = true;
            }
            PORT_ETCD_CLIENT => {
                snap.etcd_2379_listening = true;
            }
            PORT_LOCAL_REGISTRY => {
                snap.local_registry_5000_listening = true;
            }
            PORT_POSTGRES => {
                snap.postgres_5432_listening = true;
            }
            PORT_REDIS => {
                snap.redis_6379_listening = true;
                if !local_ip.is_loopback() {
                    snap.redis_6379_non_loopback = true;
                }
            }
            _ => {}
        }
        if !local_ip.is_loopback() {
            if local_ip.is_ipv6() {
                snap.ipv6_non_loopback_ports.insert(port);
            }
            if port == HARDENING_PORT_LOCAL_8765[0] {
                snap.tmp_http_8765_non_loopback = true;
            }
            if HARDENING_PORTS_INTERNAL_SVC.contains(&port) {
                snap.internal_svc_non_loopback_ports.insert(port);
            }
            if HARDENING_PORTS_K8S_PLANE.contains(&port) {
                snap.k8s_plane_non_loopback_ports.insert(port);
            }
            if port == HARDENING_PORT_SSH_22[0] {
                snap.ssh_22_non_loopback = true;
            }
        }
    }
}

/// Returns `true` when IPv4 `iptables -S` (direct DROP/REJECT or jump to a dedicated chain with
/// non-loopback DROP/REJECT) or `ufw status` actively drops/rejects external traffic to `port`.
///
/// When `DOCKER-USER` exists on the host, BOTH `INPUT` and `DOCKER-USER` must guard `port`, and
/// UFW alone is NEVER counted (Docker `FORWARD -> DOCKER-USER` bypasses host UFW rules).
pub fn has_external_drop_for_port(port: u16, iptables_rules: &str, ufw_status: &str) -> bool {
    has_family_external_drop_for_port(port, iptables_rules, ufw_status, false)
}

/// Dual-stack (`iptables -S` + `ip6tables -S` + `ufw status`) external drop check for `port`.
///
/// Requires IPv4 protection AND, whenever an IPv6 non-loopback listener (including dual-stack `[::]`)
/// exists on `port`, ALSO requires IPv6 protection across `ip6tables` (`INPUT` + optional `DOCKER-USER`)
/// or UFW `(v6)` (strictly when IPv6 `DOCKER-USER` is absent).
pub fn has_external_drop_for_port_dual_stack(
    port: u16,
    iptables_v4_rules: &str,
    ip6tables_v6_rules: &str,
    ufw_status: &str,
    has_ipv6_listener: bool,
) -> bool {
    if !has_family_external_drop_for_port(port, iptables_v4_rules, ufw_status, false) {
        return false;
    }
    if has_ipv6_listener {
        return has_family_external_drop_for_port(port, ip6tables_v6_rules, ufw_status, true);
    }
    true
}

fn has_chain_in_rules(rules: &str, chain: &str) -> bool {
    rules.lines().any(|raw_line| {
        let mut tokens = raw_line.split_whitespace();
        matches!(
            (tokens.next(), tokens.next()),
            (Some("-N" | "-P" | "-A"), Some(c)) if c == chain
        )
    })
}

fn has_family_external_drop_for_port(
    port: u16,
    rules: &str,
    ufw_status: &str,
    is_ipv6: bool,
) -> bool {
    let port_str = port.to_string();
    let has_docker_user = has_chain_in_rules(rules, "DOCKER-USER");

    // Identify any custom chains (e.g. K8SAGENTS_DOCKER_2375, K8SAGENTS_REDIS_6379,
    // K8SAGENTS_INTERNAL_SVC) containing a non-loopback DROP/REJECT rule.
    let mut dropping_chains: BTreeSet<&str> = BTreeSet::new();
    for raw_line in rules.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "-A" {
            continue;
        }
        let chain = tokens[1];
        if matches!(chain, "INPUT" | "DOCKER-USER") {
            continue;
        }
        let drops_or_rejects = tokens
            .windows(2)
            .any(|w| w[0] == "-j" && matches!(w[1], "DROP" | "REJECT"));
        if !drops_or_rejects {
            continue;
        }
        let only_loopback = tokens.windows(2).enumerate().any(|(idx, w)| {
            w[0] == "-i" && w[1] == "lo" && (idx == 0 || tokens.get(idx - 1) != Some(&"!"))
        });
        if !only_loopback {
            dropping_chains.insert(chain);
        }
    }

    let mut input_protected = false;
    let mut docker_user_protected = false;
    for raw_line in rules.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "-A" {
            continue;
        }
        let chain = tokens[1];
        if !matches!(chain, "INPUT" | "DOCKER-USER") {
            continue;
        }
        let has_port = tokens
            .windows(2)
            .any(|w| w[0] == "--dport" && w[1] == port_str);
        if !has_port {
            continue;
        }
        let target = tokens
            .windows(2)
            .find_map(|w| if w[0] == "-j" { Some(w[1]) } else { None });
        let drops_or_jumps_to_drop_chain = match target {
            Some("DROP" | "REJECT") => true,
            Some(chain_name) => dropping_chains.contains(chain_name),
            None => false,
        };
        if !drops_or_jumps_to_drop_chain {
            continue;
        }
        // Ignore rules that match ONLY `-i lo` (without `! -i lo`).
        let only_loopback = tokens.windows(2).enumerate().any(|(idx, w)| {
            w[0] == "-i" && w[1] == "lo" && (idx == 0 || tokens.get(idx - 1) != Some(&"!"))
        });
        if !only_loopback {
            if chain == "INPUT" {
                input_protected = true;
            } else if chain == "DOCKER-USER" {
                docker_user_protected = true;
            }
        }
    }

    if has_docker_user {
        // Require BOTH INPUT and DOCKER-USER when Docker is present; UFW alone NEVER protects DOCKER-USER.
        return input_protected && docker_user_protected;
    }

    if input_protected {
        return true;
    }

    ufw_denies_port(port, ufw_status, is_ipv6)
}

fn ufw_denies_port(port: u16, ufw_status: &str, is_ipv6: bool) -> bool {
    if !is_ufw_status_active(ufw_status) {
        return false;
    }
    let port_str = port.to_string();
    let tcp_spec = format!("{port}/tcp");
    for line in ufw_status.lines() {
        let trimmed = line.trim();
        let Some(first_tok) = trimmed.split_whitespace().next() else {
            continue;
        };
        if first_tok != tcp_spec && first_tok != port_str {
            continue;
        }
        if trimmed.contains("(v6)") != is_ipv6 {
            continue;
        }
        if trimmed.contains(" on lo")
            || trimmed.contains("DENY OUT")
            || trimmed.contains("REJECT OUT")
        {
            continue;
        }
        if trimmed.contains("DENY IN")
            || trimmed.contains("REJECT IN")
            || trimmed
                .split_whitespace()
                .any(|tok| matches!(tok, "DENY" | "REJECT"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when IPv4 `iptables -S` (direct or dedicated chain like `K8SAGENTS_SSH_22_GUARD`)
/// or `ufw status` actively rate-limits new connections to SSH port 22.
pub fn has_ssh_22_bruteforce_throttle(iptables_rules: &str, ufw_status: &str) -> bool {
    has_family_ssh_22_throttle(iptables_rules, ufw_status, false)
}

/// Dual-stack (`iptables -S` + `ip6tables -S` + `ufw status`) SSH `:22` brute-force throttle check.
///
/// Also verifies IPv6 `K8SAGENTS_SSH_22_GUARD` (or IPv6 rate-limit / UFW `(v6) LIMIT`) whenever
/// `[::]:22` is listening OR IPv6 netfilter (`ip6tables -S INPUT`) is active on the host.
pub fn has_ssh_22_bruteforce_throttle_dual_stack(
    iptables_v4_rules: &str,
    ip6tables_v6_rules: &str,
    ufw_status: &str,
    has_ipv6_listener: bool,
) -> bool {
    if !has_family_ssh_22_throttle(iptables_v4_rules, ufw_status, false) {
        return false;
    }
    if has_ipv6_listener || has_chain_in_rules(ip6tables_v6_rules, "INPUT") {
        return has_family_ssh_22_throttle(ip6tables_v6_rules, ufw_status, true);
    }
    true
}

fn has_family_ssh_22_throttle(rules: &str, ufw_status: &str, is_ipv6: bool) -> bool {
    let mut throttling_chains: BTreeSet<&str> = BTreeSet::new();
    for raw_line in rules.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "-A" {
            continue;
        }
        let chain = tokens[1];
        let has_rate_module = tokens
            .windows(2)
            .any(|w| w[0] == "-m" && matches!(w[1], "hashlimit" | "limit" | "recent"));
        let has_drop = tokens
            .windows(2)
            .any(|w| w[0] == "-j" && matches!(w[1], "DROP" | "REJECT"));
        if chain == "INPUT" {
            let is_port_22 = tokens.windows(2).any(|w| w[0] == "--dport" && w[1] == "22");
            if is_port_22 && has_rate_module && has_drop {
                return true;
            }
        } else if has_rate_module && has_drop {
            throttling_chains.insert(chain);
        }
    }

    for raw_line in rules.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "-A" || tokens[1] != "INPUT" {
            continue;
        }
        let is_port_22 = tokens.windows(2).any(|w| w[0] == "--dport" && w[1] == "22");
        if !is_port_22 {
            continue;
        }
        if let Some(target) = tokens
            .windows(2)
            .find_map(|w| if w[0] == "-j" { Some(w[1]) } else { None })
            && throttling_chains.contains(target)
        {
            return true;
        }
    }

    if is_ufw_status_active(ufw_status) {
        for line in ufw_status.lines() {
            let trimmed = line.trim();
            let Some(first_tok) = trimmed.split_whitespace().next() else {
                continue;
            };
            if first_tok != "22/tcp" && first_tok != "22" {
                continue;
            }
            if trimmed.contains("(v6)") != is_ipv6 {
                continue;
            }
            if trimmed.split_whitespace().any(|tok| tok == "LIMIT") {
                return true;
            }
        }
    }

    false
}

/// Extracts the first validated kubeconfig `server:` `SocketAddr` from `admin.conf`, if any.
pub fn extract_kubeconfig_server_addr(kubeconfig_path: &Path) -> Option<SocketAddr> {
    let file = open_regular_non_symlink(kubeconfig_path)?;
    let mut raw = String::new();
    if file
        .take(MAX_KUBECONFIG_SCAN_BYTES)
        .read_to_string(&mut raw)
        .is_err()
    {
        return None;
    }
    extract_kubeconfig_server_addr_from_str(&raw)
}

/// Pure-Rust kubeconfig `server:` address extractor validated via [`is_host_kubeconfig_https_endpoint`].
pub fn extract_kubeconfig_server_addr_from_str(yaml: &str) -> Option<SocketAddr> {
    for line in yaml.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("server:") else {
            continue;
        };
        let value = rest
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        if !is_host_kubeconfig_https_endpoint(value) {
            continue;
        }
        let parsed = Url::parse(value).ok()?;
        let host = parsed.host_str()?.trim_matches(['[', ']']);
        let ip: IpAddr = host.parse().ok()?;
        let port = parsed.port_or_known_default().unwrap_or(PORT_K8S_APISERVER);
        return Some(SocketAddr::new(ip, port));
    }
    None
}

fn probe_k8s_apiserver_tcp(admin_kubeconfig_path: &Path, timeout: Duration) -> bool {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PORT_K8S_APISERVER);
    if TcpStream::connect_timeout(&loopback, timeout).is_ok() {
        return true;
    }
    if let Some(kc_addr) = extract_kubeconfig_server_addr(admin_kubeconfig_path)
        && kc_addr != loopback
    {
        return TcpStream::connect_timeout(&kc_addr, timeout).is_ok();
    }
    false
}

fn parse_proc_local_addr(col: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = col.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some((IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())), port));
    }
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let start = idx * 8;
        let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
        *chunk = word.to_ne_bytes();
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some((IpAddr::V4(mapped), port));
    }
    Some((IpAddr::V6(v6), port))
}

fn is_ufw_status_active(output: &str) -> bool {
    output.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.len() >= 14 && trimmed[..14].eq_ignore_ascii_case("status: active")
    })
}

const DISCOVERY_FIREWALL_CHAINS: [&str; 8] = [
    "INPUT",
    "DOCKER-USER",
    HARDENING_CHAIN_DOCKER_2375,
    HARDENING_CHAIN_REDIS_6379,
    HARDENING_CHAIN_LOCAL_8765,
    HARDENING_CHAIN_INTERNAL_SVC,
    HARDENING_CHAIN_K8S_PLANE,
    HARDENING_CHAIN_SSH_22_GUARD,
];

fn read_netfilter_filter_rules(candidates: &[&str]) -> String {
    let Some(bin) = find_first_executable(candidates) else {
        return String::new();
    };
    let Some(input_rules) = run_bounded_cmd(&bin, &["-S", "INPUT"], DISCOVERY_CMD_TIMEOUT) else {
        return String::new();
    };
    let mut out = input_rules;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for chain in &DISCOVERY_FIREWALL_CHAINS[1..] {
        if let Some(rules) = run_bounded_cmd(&bin, &["-S", chain], DISCOVERY_CMD_TIMEOUT) {
            out.push_str(&rules);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

fn read_iptables_filter_rules() -> String {
    read_netfilter_filter_rules(&[
        "/usr/sbin/iptables",
        "/sbin/iptables",
        "/usr/bin/iptables",
        "iptables",
    ])
}

fn read_ip6tables_filter_rules() -> String {
    read_netfilter_filter_rules(&[
        "/usr/sbin/ip6tables",
        "/sbin/ip6tables",
        "/usr/bin/ip6tables",
        "ip6tables",
    ])
}

fn find_ufw_binary() -> Option<String> {
    find_first_executable(&["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"])
}

fn probe_nginx_active() -> bool {
    let Some(systemctl) = find_first_executable(&[
        "/usr/bin/systemctl",
        "/bin/systemctl",
        "/usr/sbin/systemctl",
        "systemctl",
    ]) else {
        return false;
    };
    let Some(out) = run_bounded_cmd(
        &systemctl,
        &["is-active", "nginx.service"],
        DISCOVERY_CMD_TIMEOUT,
    ) else {
        return false;
    };
    out.trim().eq_ignore_ascii_case("active")
}

fn find_first_executable(candidates: &[&str]) -> Option<String> {
    for candidate in candidates {
        if candidate.contains('/') {
            let path = Path::new(candidate);
            if path.is_file() {
                return Some((*candidate).to_owned());
            }
        } else {
            return Some((*candidate).to_owned());
        }
    }
    None
}

fn run_bounded_cmd(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    // Drain stdout concurrently on a dedicated thread so >64 KiB output can never deadlock the pipe!
    let prog_name = program.to_owned();
    let reader_handle = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Err(err) = (&mut stdout)
                .take(MAX_CMD_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf)
            {
                tracing::debug!(program = %prog_name, error = %err, "failed reading discovery probe stdout");
            }
            if let Err(err) = io::copy(&mut stdout, &mut io::sink()) {
                tracing::debug!(program = %prog_name, error = %err, "failed draining excess discovery probe stdout");
            }
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Err(err) = child.kill() {
                        tracing::debug!(program, error = %err, "failed killing timed-out discovery probe");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(program, error = %err, "failed reaping timed-out discovery probe");
                    }
                    break false;
                }
                std::thread::sleep(DISCOVERY_CMD_POLL_SLICE);
            }
            Err(err) => {
                tracing::debug!(program, error = %err, "failed polling discovery probe child");
                if let Err(kill_err) = child.kill() {
                    tracing::debug!(program, error = %kill_err, "failed killing errored discovery probe");
                }
                if let Err(wait_err) = child.wait() {
                    tracing::debug!(program, error = %wait_err, "failed reaping errored discovery probe");
                }
                break false;
            }
        }
    };

    let buf = reader_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !exited_ok {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn can_open_regular_non_symlink(path: &Path) -> bool {
    open_regular_non_symlink(path).is_some()
}

#[cfg(unix)]
fn open_regular_non_symlink(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(file)
}

#[cfg(not(unix))]
fn open_regular_non_symlink(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    File::open(path).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn detects_listening_ports_and_external_firewall_drops() {
        // 00000000:0947 => 0.0.0.0:2375 LISTEN (0A)
        // 0100007F:1538 => 127.0.0.1:5432 LISTEN (0A)
        // 00000000:18EB => 0.0.0.0:6379 LISTEN (0A)
        // 00000000:0949 => 0.0.0.0:2377 LISTEN (0A)
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0947 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001\n\
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   109        0 1002\n\
   2: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   110        0 1003\n\
   3: 00000000:0949 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004\n";
        let mut snap = ListeningPortsSnapshot {
            proc_net_present: true,
            ..Default::default()
        };
        let mut rem = 64;
        parse_proc_net_listening(tcp.as_bytes(), false, &mut snap, &mut rem);
        assert!(snap.docker_2375_non_loopback);
        assert!(snap.postgres_5432_listening);
        assert!(snap.redis_6379_listening);
        assert!(snap.redis_6379_non_loopback);
        assert!(snap.swarm_mgmt_2377);
        assert!(!snap.etcd_2379_listening);

        let no_rules = "-P INPUT ACCEPT\n";
        assert!(!has_external_drop_for_port(2375, no_rules, ""));
        assert!(!has_external_drop_for_port(6379, no_rules, ""));

        let single_chain_only = "\
-N DOCKER-USER\n\
-A INPUT -i lo -p tcp -m tcp --dport 2375 -j RETURN\n\
-A INPUT ! -i lo -p tcp -m tcp --dport 2375 -j DROP\n\
-A DOCKER-USER -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j RETURN\n\
-A DOCKER-USER -p tcp -m tcp --dport 6379 -j DROP\n";
        assert!(!has_external_drop_for_port(2375, single_chain_only, ""));
        assert!(!has_external_drop_for_port(6379, single_chain_only, ""));

        let hardened = "\
-N DOCKER-USER\n\
-A INPUT ! -i lo -p tcp -m tcp --dport 2375 -j DROP\n\
-A DOCKER-USER ! -i lo -p tcp -m tcp --dport 2375 -j DROP\n\
-A INPUT -p tcp -m tcp --dport 6379 -j DROP\n\
-A DOCKER-USER -p tcp -m tcp --dport 6379 -j DROP\n";
        assert!(has_external_drop_for_port(2375, hardened, ""));
        assert!(has_external_drop_for_port(6379, hardened, ""));
    }

    #[test]
    fn probes_sandbox_control_plane_and_etcd_corruption() {
        let root = std::env::temp_dir().join(format!("disc-probe-{}", Uuid::new_v4()));
        let manifests = root.join("manifests");
        let pod_dir = root
            .join("pods")
            .join("kube-system_etcd-node60_abc123")
            .join("etcd");
        fs::create_dir_all(&manifests).unwrap();
        fs::create_dir_all(&pod_dir).unwrap();
        fs::write(manifests.join("etcd.yaml"), "kind: Pod\n").unwrap();
        fs::write(
            pod_dir.join("0.log"),
            "2026-12-15T00:00:00Z stderr F panic: freepages: failed to get all reachable pages (page 42: multiple references)\n",
        )
        .unwrap();
        let admin_conf = root.join("admin.conf");
        fs::write(
            &admin_conf,
            "apiVersion: v1\nclusters:\n- cluster:\n    server: https://10.10.10.60:6443\n",
        )
        .unwrap();

        let paths = DiscoveryProbePaths {
            proc_root: root.join("proc"),
            manifests_dir: manifests,
            kubelet_conf_path: root.join("kubelet.conf"),
            admin_kubeconfig_path: admin_conf,
            pod_logs_dir: root.join("pods"),
            state_dir: None,
            run_host_commands: false,
        };
        let caps = probe_discovered_capabilities(&paths, true, true);
        assert!(caps.k8s_control_plane);
        assert!(!caps.k8s_worker);
        assert!(caps.kubeconfig_present);
        assert!(caps.etcd_corrupt_detected);
        assert!(caps.docker_available);
        assert!(caps.docker_swarm_manager);

        let _ = fs::remove_dir_all(&root);
    }
}
