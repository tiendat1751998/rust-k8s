//! Stage 12 reboot-persistent host IP quarantine (`K8SAGENTS_IP_BANLIST`, `$AGENT_STATE_DIR/ip_banlist.json`).
//!
//! Invariants:
//! - Dedicated dual-stack chain `K8SAGENTS_IP_BANLIST` hooked at `INPUT 1` and `DOCKER-USER 1`.
//! - Strict rule ordering (`LES-037`): `-i lo -j RETURN` -> `-s <ip/32|/128> -j DROP` (before any
//!   `ESTABLISHED` rule so active attacker connections sever immediately) -> terminal `-j RETURN` (`0` `-j ACCEPT`).
//! - Fail-closed anti-lockout blocks loopback, unspecified, multicast, broadcast, link-local/IMDS,
//!   caller IP, host interface IPs (`/proc/net/{fib_trie,if_inet6}`), default gateway (`/proc/net/{route,ipv6_route}`),
//!   and control-plane tunnel peer IP.
//! - Atomic `0600` `O_NOFOLLOW` persistence with automatic rollback on netfilter sync failure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, ensure};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentResponse, ErrorCode, HARDENING_CHAIN_IP_BANLIST, HostIpBanEntryDto, IP_BANLIST_FILENAME,
    IpBanAction, MAX_IP_BANLIST_ENTRIES, MutateHostIpBanlistRequest, MutateHostIpBanlistResult,
    is_non_bannable_special_ip, normalize_ip_addr,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

use crate::config::SysOpsAgentConfig;
use crate::config::zero_ssh::{
    HARDENING_CMD_TIMEOUT, IP_BANLIST_PEER_RESOLVE_TIMEOUT, ensure_private_state_dir,
};

use super::hardening::{iptables_chain_exists, resolve_bin, run_iptables_checked};
use super::hardening_policy::open_0600_regular_nofollow_nonblock_opt;
use super::{busy_err, run_sysops_command, sanitize_single_line};

/// Persisted IP banlist schema version.
pub const IP_BANLIST_SCHEMA_VERSION: u8 = 1;

const MAX_BANLIST_FILE_BYTES: u64 = 128 * 1024;
const MAX_PROC_ROUTE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PROC_ROUTE_LINES: usize = 32_768;
const BANLIST_TMP_PREFIX: &str = ".ip_banlist.json.";

/// Parameterizable host paths and binary names used by [`mutate_host_ip_banlist_with_paths`].
#[derive(Debug, Clone)]
pub struct IpBanlistPaths {
    pub state_dir: PathBuf,
    pub proc_root: PathBuf,
    pub control_plane_url: String,
    pub iptables_bin: String,
    pub ip6tables_bin: String,
    pub skip_host_firewall_cmds: bool,
    pub extra_protected_ips: Vec<IpAddr>,
}

impl IpBanlistPaths {
    /// Production Linux host paths bound to `state_dir`, `proc_root`, and `control_plane_url`.
    pub fn default_linux(
        state_dir: PathBuf,
        proc_root: PathBuf,
        control_plane_url: String,
    ) -> Self {
        Self {
            state_dir,
            proc_root,
            control_plane_url,
            iptables_bin: resolve_bin(
                &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
                "iptables",
            ),
            ip6tables_bin: resolve_bin(
                &[
                    "/usr/sbin/ip6tables",
                    "/sbin/ip6tables",
                    "/usr/bin/ip6tables",
                ],
                "ip6tables",
            ),
            skip_host_firewall_cmds: false,
            extra_protected_ips: Vec::new(),
        }
    }
}

/// On-disk JSON payload persisted atomically at `$AGENT_STATE_DIR/ip_banlist.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedIpBanlist {
    pub schema_version: u8,
    #[serde(default)]
    pub entries: Vec<HostIpBanEntryDto>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl Default for PersistedIpBanlist {
    fn default() -> Self {
        Self {
            schema_version: IP_BANLIST_SCHEMA_VERSION,
            entries: Vec::new(),
            updated_at_ms: 0,
        }
    }
}

/// Pure deterministic rule builder for `K8SAGENTS_IP_BANLIST`.
/// Always emits: (1) `-i lo -j RETURN`, (2) `-s <ip/32 or /128> -j DROP` per active entry matching
/// the address family (before any `ESTABLISHED` rule), and (3) terminal `-j RETURN` (`0` `-j ACCEPT`).
pub fn build_ip_banlist_chain_rules(
    entries: &[HostIpBanEntryDto],
    is_ipv6: bool,
) -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = Vec::with_capacity(entries.len() + 2);
    rules.push(vec![
        "-i".to_owned(),
        "lo".to_owned(),
        "-j".to_owned(),
        "RETURN".to_owned(),
    ]);

    let mut cidrs: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        match (is_ipv6, normalize_ip_addr(entry.ip)) {
            (false, IpAddr::V4(v4)) => {
                cidrs.insert(format!("{v4}/32"));
            }
            (true, IpAddr::V6(v6)) => {
                cidrs.insert(format!("{v6}/128"));
            }
            _ => {}
        }
    }
    for cidr in cidrs {
        rules.push(vec![
            "-s".to_owned(),
            cidr,
            "-j".to_owned(),
            "DROP".to_owned(),
        ]);
    }

    rules.push(vec!["-j".to_owned(), "RETURN".to_owned()]);
    rules
}

/// Loads `$state_dir/ip_banlist.json` fail-closed (`O_NOFOLLOW`, `0600`), pruning expired entries.
pub fn load_active_ip_banlist(
    state_dir: &Path,
    now: DateTime<Utc>,
) -> anyhow::Result<Vec<HostIpBanEntryDto>> {
    let Some((persisted, _raw)) = load_persisted_ip_banlist_raw(state_dir)? else {
        return Ok(Vec::new());
    };
    Ok(prune_and_sort_entries(persisted.entries, now))
}

/// Best-effort active ban count helper used by background discovery probes and SecOps posture scans.
pub fn count_active_ip_bans(state_dir: &Path) -> u32 {
    load_active_ip_banlist(state_dir, Utc::now())
        .map(|v| u32::try_from(v.len()).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

/// Atomically persists `$state_dir/ip_banlist.json` (`0600`, `.tmp` + `sync_all` + `rename`),
/// rejecting symlinks or non-regular files at the destination path.
pub fn save_persisted_ip_banlist(
    state_dir: &Path,
    banlist: &PersistedIpBanlist,
) -> anyhow::Result<()> {
    ensure!(
        banlist.schema_version == IP_BANLIST_SCHEMA_VERSION,
        "cannot persist unsupported ip_banlist schema_version {}",
        banlist.schema_version
    );
    ensure!(
        banlist.entries.len() <= MAX_IP_BANLIST_ENTRIES,
        "cannot persist {} banlist entries (max {MAX_IP_BANLIST_ENTRIES})",
        banlist.entries.len()
    );
    let mut bytes = serde_json::to_vec_pretty(banlist).context("serializing ip_banlist.json")?;
    bytes.push(b'\n');
    save_raw_banlist_atomic(state_dir, &bytes)
}

/// Executes `MutateHostIpBanlist` with parameterizable filesystem paths & binaries (prod and tests).
pub async fn mutate_host_ip_banlist_with_paths(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    req: MutateHostIpBanlistRequest,
    allow_static_hardening: bool,
    lease_granted: bool,
    paths: &IpBanlistPaths,
) -> AgentResponse {
    if !allow_static_hardening && !lease_granted {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "host IP banlist mutation requires a signed FirewallAndHardening lease or AGENT_ALLOW_HOST_HARDENING=true".to_owned(),
        };
    }
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = Arc::clone(ufw_sem).try_acquire_owned() else {
        return busy_err("firewall");
    };

    let target_ip = normalize_ip_addr(req.ip);
    if req.action == IpBanAction::Ban
        && let Err(msg) = check_anti_lockout(target_ip, req.caller_ip, paths).await
    {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: msg,
        };
    }

    let now = Utc::now();
    let state_dir_load = paths.state_dir.clone();
    let loaded =
        match tokio::task::spawn_blocking(move || load_persisted_ip_banlist_raw(&state_dir_load))
            .await
        {
            Ok(Ok(opt)) => opt,
            Ok(Err(err)) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: sanitize_single_line(
                        &format!("failed loading ip_banlist.json: {err:#}"),
                        512,
                    ),
                };
            }
            Err(join_err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("ip_banlist load task failed: {join_err}"),
                };
            }
        };

    let (previous_raw, existing_entries) = match loaded {
        Some((persisted, raw)) => (Some(raw), persisted.entries),
        None => (None, Vec::new()),
    };

    let mut active_map: BTreeMap<String, HostIpBanEntryDto> = BTreeMap::new();
    for entry in prune_and_sort_entries(existing_entries, now) {
        let norm = normalize_ip_addr(entry.ip);
        active_map.insert(norm.to_string(), HostIpBanEntryDto { ip: norm, ..entry });
    }

    let target_key = target_ip.to_string();
    match req.action {
        IpBanAction::Ban => {
            if !active_map.contains_key(&target_key) && active_map.len() >= MAX_IP_BANLIST_ENTRIES {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "host IP banlist reached maximum capacity ({MAX_IP_BANLIST_ENTRIES} entries)"
                    ),
                };
            }
            let expires_at = req
                .ttl_secs
                .map(|secs| now + ChronoDuration::seconds(i64::from(secs)));
            let reason = req.reason.as_deref().map(|r| {
                let clean = sanitize_single_line(r, common::MAX_IP_BAN_REASON_LEN);
                if clean.is_empty() {
                    "operator quarantine".to_owned()
                } else {
                    clean
                }
            });
            active_map.insert(
                target_key,
                HostIpBanEntryDto {
                    ip: target_ip,
                    reason,
                    created_at: now,
                    expires_at,
                },
            );
        }
        IpBanAction::Unban => {
            active_map.remove(&target_key);
        }
    }

    let next_entries: Vec<HostIpBanEntryDto> = active_map.into_values().collect();
    let next_persisted = PersistedIpBanlist {
        schema_version: IP_BANLIST_SCHEMA_VERSION,
        entries: next_entries.clone(),
        updated_at_ms: now.timestamp_millis(),
    };

    let state_dir_save = paths.state_dir.clone();
    let save_res = tokio::task::spawn_blocking(move || {
        save_persisted_ip_banlist(&state_dir_save, &next_persisted)
    })
    .await;
    match save_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: sanitize_single_line(
                    &format!("failed persisting ip_banlist.json: {err:#}"),
                    512,
                ),
            };
        }
        Err(join_err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("ip_banlist save task failed: {join_err}"),
            };
        }
    }

    let chain_synced = if paths.skip_host_firewall_cmds {
        true
    } else {
        match sync_ip_banlist_netfilter(cfg, paths, &next_entries).await {
            Ok(()) => true,
            Err(sync_err) => {
                // Fail-closed atomicity: rollback ip_banlist.json to exact prior disk state.
                let rollback_dir = paths.state_dir.clone();
                if let Err(rb_err) = tokio::task::spawn_blocking(move || {
                    rollback_banlist_file(&rollback_dir, previous_raw.as_deref())
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("rollback join failed: {e}")))
                {
                    tracing::error!(
                        error = %rb_err,
                        "failed rolling back ip_banlist.json after netfilter sync error"
                    );
                }
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: sanitize_single_line(
                        &format!("failed syncing {HARDENING_CHAIN_IP_BANLIST}: {sync_err}"),
                        900,
                    ),
                };
            }
        }
    };

    let result = MutateHostIpBanlistResult {
        action: req.action,
        ip: target_ip,
        chain_synced,
        persisted: true,
        active_bans: next_entries,
    };
    if let Err(err) = result.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("IP banlist result validation failed: {err}"),
        };
    }
    AgentResponse::HostIpBanlistMutated(result)
}

/// Reconciles persisted `$AGENT_STATE_DIR/ip_banlist.json` into netfilter pre-tunnel on startup,
/// pruning any expired entries before syncing `K8SAGENTS_IP_BANLIST`.
pub async fn reconcile_persisted_ip_banlist_with_paths(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    paths: &IpBanlistPaths,
) -> Result<Option<usize>, String> {
    let _permit = Arc::clone(ufw_sem)
        .acquire_owned()
        .await
        .map_err(|_| "firewall semaphore closed".to_owned())?;

    let state_dir = paths.state_dir.clone();
    let loaded = tokio::task::spawn_blocking(move || load_persisted_ip_banlist_raw(&state_dir))
        .await
        .map_err(|err| format!("ip_banlist load task failed: {err}"))?
        .map_err(|err| format!("{err:#}"))?;

    let Some((persisted, _raw)) = loaded else {
        return Ok(None);
    };

    let now = Utc::now();
    let before_len = persisted.entries.len();
    let proc_root = paths.proc_root.clone();
    let (iface_ips, gw_ips) =
        tokio::task::spawn_blocking(move || collect_host_interface_and_gateway_ips(&proc_root))
            .await
            .map_err(|err| format!("ip_banlist anti-lockout procfs task failed: {err}"))?;
    let cp_literal_ip = extract_literal_control_plane_ip(&paths.control_plane_url);
    let extra_protected: BTreeSet<IpAddr> = paths
        .extra_protected_ips
        .iter()
        .copied()
        .map(normalize_ip_addr)
        .collect();
    let active_entries: Vec<HostIpBanEntryDto> = prune_and_sort_entries(persisted.entries, now)
        .into_iter()
        .filter(|entry| {
            let norm = normalize_ip_addr(entry.ip);
            !iface_ips.contains(&norm)
                && !gw_ips.contains(&norm)
                && cp_literal_ip != Some(norm)
                && !extra_protected.contains(&norm)
        })
        .collect();
    if active_entries.len() != before_len {
        let updated = PersistedIpBanlist {
            schema_version: IP_BANLIST_SCHEMA_VERSION,
            entries: active_entries.clone(),
            updated_at_ms: now.timestamp_millis(),
        };
        let dir_owned = paths.state_dir.clone();
        tokio::task::spawn_blocking(move || save_persisted_ip_banlist(&dir_owned, &updated))
            .await
            .map_err(|err| format!("ip_banlist prune save task failed: {err}"))?
            .map_err(|err| format!("{err:#}"))?;
    }

    if active_entries.is_empty() && before_len == 0 {
        return Ok(Some(0));
    }

    if !paths.skip_host_firewall_cmds {
        sync_ip_banlist_netfilter(cfg, paths, &active_entries).await?;
    }
    Ok(Some(active_entries.len()))
}

async fn sync_ip_banlist_netfilter(
    cfg: &SysOpsAgentConfig,
    paths: &IpBanlistPaths,
    entries: &[HostIpBanEntryDto],
) -> Result<(), String> {
    sync_family_banlist_chain(cfg, &paths.iptables_bin, entries, false).await?;

    let has_v6_entries = entries.iter().any(|e| normalize_ip_addr(e.ip).is_ipv6());
    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        sync_family_banlist_chain(cfg, &paths.ip6tables_bin, entries, true).await?;
    } else if has_v6_entries {
        return Err(
            "ip6tables INPUT chain is unavailable on this host; refusing to leave IPv6 ban unenforced"
                .to_owned(),
        );
    }
    Ok(())
}

async fn sync_family_banlist_chain(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    entries: &[HostIpBanEntryDto],
    is_ipv6: bool,
) -> Result<(), String> {
    let chain = HARDENING_CHAIN_IP_BANLIST;
    if !iptables_chain_exists(cfg, bin, chain).await {
        run_iptables_checked(cfg, bin, &["-N", chain]).await?;
    }

    let rules = build_ip_banlist_chain_rules(entries, is_ipv6);
    let expected_lines: Vec<String> = rules
        .iter()
        .map(|r| format!("-A {chain} {}", r.join(" ")))
        .collect();

    let already_exact = matches!(
        run_sysops_command(
            cfg,
            bin,
            &["-S".to_owned(), chain.to_owned()],
            &[],
            HARDENING_CMD_TIMEOUT,
        )
        .await,
        Ok(res) if res.success && chain_rules_match_exact(&res.stdout, &expected_lines)
    );

    if !already_exact {
        run_iptables_checked(cfg, bin, &["-F", chain]).await?;
        for rule in &rules {
            let mut args = Vec::with_capacity(rule.len() + 2);
            args.push("-A");
            args.push(chain);
            args.extend(rule.iter().map(String::as_str));
            run_iptables_checked(cfg, bin, &args).await?;
        }
    }

    ensure_banlist_jump_pinned_at_head(cfg, bin, "INPUT", chain).await?;
    if iptables_chain_exists(cfg, bin, "DOCKER-USER").await {
        ensure_banlist_jump_pinned_at_head(cfg, bin, "DOCKER-USER", chain).await?;
    }
    Ok(())
}

/// Inspects `iptables -S <parent>` stdout and returns `(first_rule_is_pinned_jump, matching_1based_rule_positions)`.
pub fn inspect_parent_jump_positions(
    stdout: &str,
    parent: &str,
    target_chain: &str,
) -> (bool, Vec<usize>) {
    let prefix = format!("-A {parent} ");
    let expected = format!("-A {parent} -j {target_chain}");
    let mut first_is_pinned = false;
    let mut positions = Vec::new();
    for (idx, line) in stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with(prefix.as_str()))
        .enumerate()
    {
        if line == expected {
            if idx == 0 {
                first_is_pinned = true;
            }
            positions.push(idx + 1);
        }
    }
    (first_is_pinned, positions)
}

/// Ensures `-A <parent> -j <chain>` is strictly rule #1 in `<parent>` (above `ufw-before-input` / `ESTABLISHED`).
/// When missing or drifted below position 1, inserts `-I <parent> 1 -j <chain>` FIRST (zero unprotected window)
/// and then removes every trailing duplicate rule in descending rule-number order.
async fn ensure_banlist_jump_pinned_at_head(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    parent: &str,
    chain: &str,
) -> Result<(), String> {
    let list_args = vec!["-S".to_owned(), parent.to_owned()];
    let initial = run_sysops_command(cfg, bin, &list_args, &[], HARDENING_CMD_TIMEOUT)
        .await
        .map_err(|err| err.into_err(bin).1)?;
    if !initial.success {
        let detail = if initial.stderr.trim().is_empty() {
            initial.stdout.trim()
        } else {
            initial.stderr.trim()
        };
        return Err(format!(
            "{bin} -S {parent} exited {}: {detail}",
            initial.exit_code
        ));
    }

    let (first_is_pinned, existing_positions) =
        inspect_parent_jump_positions(&initial.stdout, parent, chain);

    if first_is_pinned {
        for pos in existing_positions.into_iter().skip(1).rev() {
            let pos_str = pos.to_string();
            run_iptables_checked(cfg, bin, &["-D", parent, &pos_str]).await?;
        }
        return Ok(());
    }

    // Insert at position 1 BEFORE removing any older drifted jump rule so zero unprotected gap occurs.
    run_iptables_checked(cfg, bin, &["-I", parent, "1", "-j", chain]).await?;

    if existing_positions.is_empty() {
        return Ok(());
    }

    let post = run_sysops_command(cfg, bin, &list_args, &[], HARDENING_CMD_TIMEOUT)
        .await
        .map_err(|err| err.into_err(bin).1)?;
    if !post.success {
        let detail = if post.stderr.trim().is_empty() {
            post.stdout.trim()
        } else {
            post.stderr.trim()
        };
        return Err(format!(
            "{bin} -S {parent} after head insert exited {}: {detail}",
            post.exit_code
        ));
    }
    let (_, post_positions) = inspect_parent_jump_positions(&post.stdout, parent, chain);
    for pos in post_positions.into_iter().filter(|&p| p > 1).rev() {
        let pos_str = pos.to_string();
        run_iptables_checked(cfg, bin, &["-D", parent, &pos_str]).await?;
    }
    Ok(())
}

fn chain_rules_match_exact(stdout: &str, expected_rules: &[String]) -> bool {
    let actual: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("-A "))
        .collect();
    if actual.len() != expected_rules.len() {
        return false;
    }
    actual
        .iter()
        .zip(expected_rules.iter())
        .all(|(a, e)| a == &e.as_str())
}

/// Fail-closed edge anti-lockout check against special IPs, caller IP, host interface IPs,
/// default gateways, and control-plane tunnel peer IPs.
pub async fn check_anti_lockout(
    target_ip: IpAddr,
    caller_ip: Option<IpAddr>,
    paths: &IpBanlistPaths,
) -> Result<(), String> {
    let target = normalize_ip_addr(target_ip);
    if is_non_bannable_special_ip(target) {
        return Err(format!(
            "anti-lockout blocked banning special-use IP {target}"
        ));
    }
    if let Some(caller) = caller_ip
        && normalize_ip_addr(caller) == target
    {
        return Err(format!("anti-lockout blocked banning caller IP {target}"));
    }
    if paths
        .extra_protected_ips
        .iter()
        .any(|&p| normalize_ip_addr(p) == target)
    {
        return Err(format!(
            "anti-lockout blocked banning protected peer IP {target}"
        ));
    }

    let proc_root = paths.proc_root.clone();
    let (iface_ips, gw_ips) =
        tokio::task::spawn_blocking(move || collect_host_interface_and_gateway_ips(&proc_root))
            .await
            .map_err(|err| format!("anti-lockout procfs inspection task failed: {err}"))?;

    if iface_ips.contains(&target) {
        return Err(format!(
            "anti-lockout blocked banning host interface IP {target}"
        ));
    }
    if gw_ips.contains(&target) {
        return Err(format!(
            "anti-lockout blocked banning default gateway IP {target}"
        ));
    }

    let cp_ips = resolve_control_plane_peer_ips(&paths.control_plane_url).await?;
    if cp_ips.contains(&target) {
        return Err(format!(
            "anti-lockout blocked banning active control-plane peer IP {target}"
        ));
    }

    Ok(())
}

/// Collects `(host_interface_ips, default_gateway_ips)` from `{proc_root}/net/{fib_trie,if_inet6,route,ipv6_route}`.
pub fn collect_host_interface_and_gateway_ips(
    proc_root: &Path,
) -> (BTreeSet<IpAddr>, BTreeSet<IpAddr>) {
    let mut iface_ips = BTreeSet::new();
    let mut gw_ips = BTreeSet::new();

    if let Some(file) = open_proc_regular_nofollow(&proc_root.join("net/fib_trie")) {
        parse_proc_fib_trie_local_ips(
            BufReader::new(file.take(MAX_PROC_ROUTE_BYTES)),
            &mut iface_ips,
        );
    }
    if let Some(file) = open_proc_regular_nofollow(&proc_root.join("net/if_inet6")) {
        parse_proc_if_inet6_ips(
            BufReader::new(file.take(MAX_PROC_ROUTE_BYTES)),
            &mut iface_ips,
        );
    }
    if let Some(file) = open_proc_regular_nofollow(&proc_root.join("net/route")) {
        parse_proc_ipv4_default_gateways(
            BufReader::new(file.take(MAX_PROC_ROUTE_BYTES)),
            &mut gw_ips,
        );
    }
    if let Some(file) = open_proc_regular_nofollow(&proc_root.join("net/ipv6_route")) {
        parse_proc_ipv6_default_gateways(
            BufReader::new(file.take(MAX_PROC_ROUTE_BYTES)),
            &mut gw_ips,
        );
    }

    (iface_ips, gw_ips)
}

fn parse_proc_fib_trie_local_ips<R: BufRead>(reader: R, out: &mut BTreeSet<IpAddr>) {
    let mut last_leaf_ip: Option<Ipv4Addr> = None;
    for line in reader
        .lines()
        .take(MAX_PROC_ROUTE_LINES)
        .map_while(Result::ok)
    {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("|--") {
            let tok = rest.trim().split('/').next().unwrap_or("").trim();
            last_leaf_ip = tok.parse::<Ipv4Addr>().ok();
        } else if trimmed.starts_with("+--") || trimmed.ends_with(':') {
            last_leaf_ip = None;
        } else if trimmed.starts_with("/32")
            && trimmed.contains("LOCAL")
            && let Some(ip) = last_leaf_ip
            && !ip.is_unspecified()
        {
            out.insert(IpAddr::V4(ip));
        }
    }
}

fn parse_proc_if_inet6_ips<R: BufRead>(reader: R, out: &mut BTreeSet<IpAddr>) {
    for line in reader
        .lines()
        .take(MAX_PROC_ROUTE_LINES)
        .map_while(Result::ok)
    {
        let Some(hex_col) = line.split_whitespace().next() else {
            continue;
        };
        if let Some(v6) = parse_be_ipv6_hex(hex_col) {
            out.insert(normalize_ip_addr(IpAddr::V6(v6)));
        }
    }
}

fn parse_proc_ipv4_default_gateways<R: BufRead>(reader: R, out: &mut BTreeSet<IpAddr>) {
    let mut lines = reader.lines();
    // Skip header row (`Iface Destination Gateway Flags ...`)
    if lines.next().is_none() {
        return;
    }
    for line in lines.take(MAX_PROC_ROUTE_LINES).map_while(Result::ok) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let dest = cols[1];
        let gw = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask = cols[7];
        // Default route: dest == 0.0.0.0, mask == 0.0.0.0, RTF_GATEWAY (0x2) set.
        if dest == "00000000"
            && mask == "00000000"
            && (flags & 0x2) != 0
            && gw.len() == 8
            && let Ok(word) = u32::from_str_radix(gw, 16)
        {
            let ip = Ipv4Addr::from(word.to_ne_bytes());
            if !ip.is_unspecified() {
                out.insert(IpAddr::V4(ip));
            }
        }
    }
}

fn parse_proc_ipv6_default_gateways<R: BufRead>(reader: R, out: &mut BTreeSet<IpAddr>) {
    for line in reader
        .lines()
        .take(MAX_PROC_ROUTE_LINES)
        .map_while(Result::ok)
    {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let dest = cols[0];
        let dest_plen = cols[1];
        let next_hop = cols[4];
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        if dest.len() == 32
            && dest.bytes().all(|b| b == b'0')
            && dest_plen == "00"
            && (flags & 0x2) != 0
            && let Some(v6) = parse_be_ipv6_hex(next_hop)
            && !v6.is_unspecified()
        {
            out.insert(normalize_ip_addr(IpAddr::V6(v6)));
        }
    }
}

fn parse_be_ipv6_hex(hex_str: &str) -> Option<Ipv6Addr> {
    if hex_str.len() != 32 {
        return None;
    }
    let val = u128::from_str_radix(hex_str, 16).ok()?;
    Some(Ipv6Addr::from(val.to_be_bytes()))
}

fn extract_literal_control_plane_ip(control_plane_url: &str) -> Option<IpAddr> {
    let parsed = Url::parse(control_plane_url.trim()).ok()?;
    let raw_host = parsed.host_str()?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().ok().map(normalize_ip_addr)
}

async fn resolve_control_plane_peer_ips(
    control_plane_url: &str,
) -> Result<BTreeSet<IpAddr>, String> {
    let parsed = Url::parse(control_plane_url.trim())
        .map_err(|err| format!("anti-lockout failed parsing control_plane_url: {err}"))?;
    let raw_host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "anti-lockout control_plane_url is missing host".to_owned())?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let mut ips = BTreeSet::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        ips.insert(normalize_ip_addr(ip));
        return Ok(ips);
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = tokio::time::timeout(
        IP_BANLIST_PEER_RESOLVE_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| {
        format!(
            "anti-lockout failed resolving control-plane host '{host}' (DNS timeout); refusing IP ban"
        )
    })?
    .map_err(|err| {
        format!(
            "anti-lockout failed resolving control-plane host '{host}': {err}; refusing IP ban"
        )
    })?;
    for addr in addrs.take(16) {
        ips.insert(normalize_ip_addr(addr.ip()));
    }
    if ips.is_empty() {
        return Err(format!(
            "anti-lockout control-plane host '{host}' resolved to zero addresses; refusing IP ban"
        ));
    }
    Ok(ips)
}

fn prune_and_sort_entries(
    entries: Vec<HostIpBanEntryDto>,
    now: DateTime<Utc>,
) -> Vec<HostIpBanEntryDto> {
    let mut map: BTreeMap<String, HostIpBanEntryDto> = BTreeMap::new();
    for entry in entries {
        if entry.expires_at.is_some_and(|exp| exp <= now) {
            continue;
        }
        let norm = normalize_ip_addr(entry.ip);
        if is_non_bannable_special_ip(norm) {
            continue;
        }
        map.insert(norm.to_string(), HostIpBanEntryDto { ip: norm, ..entry });
    }
    map.into_values().take(MAX_IP_BANLIST_ENTRIES).collect()
}

fn load_persisted_ip_banlist_raw(
    state_dir: &Path,
) -> anyhow::Result<Option<(PersistedIpBanlist, Vec<u8>)>> {
    let path = state_dir.join(IP_BANLIST_FILENAME);
    let Some(file) = open_0600_regular_nofollow_nonblock_opt(&path)? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    file.take(MAX_BANLIST_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading {}", path.display()))?;
    ensure!(
        raw.len() as u64 <= MAX_BANLIST_FILE_BYTES,
        "IP banlist at {} exceeds {MAX_BANLIST_FILE_BYTES} byte cap",
        path.display()
    );
    let parsed: PersistedIpBanlist = serde_json::from_slice(&raw)
        .with_context(|| format!("invalid JSON in IP banlist {}", path.display()))?;
    ensure!(
        parsed.schema_version == IP_BANLIST_SCHEMA_VERSION,
        "unsupported ip_banlist schema_version {}",
        parsed.schema_version
    );
    Ok(Some((parsed, raw)))
}

fn rollback_banlist_file(state_dir: &Path, previous_raw: Option<&[u8]>) -> anyhow::Result<()> {
    match previous_raw {
        Some(bytes) => save_raw_banlist_atomic(state_dir, bytes),
        None => {
            let target = state_dir.join(IP_BANLIST_FILENAME);
            match fs::remove_file(&target) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => {
                    Err(err).with_context(|| format!("removing rolled-back {}", target.display()))
                }
            }
        }
    }
}

fn save_raw_banlist_atomic(state_dir: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    ensure_private_state_dir(state_dir)?;
    let target = state_dir.join(IP_BANLIST_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "refusing to overwrite symlink or non-regular file at {}",
            target.display()
        );
    }

    let tmp = state_dir.join(format!("{BANLIST_TMP_PREFIX}{}", Uuid::new_v4()));
    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)?;
        #[cfg(unix)]
        if let Ok(dir_fd) = File::open(state_dir)
            && let Err(sync_err) = dir_fd.sync_all()
        {
            tracing::debug!(
                path = %state_dir.display(),
                error = %sync_err,
                "parent dir fsync after ip_banlist.json rename failed"
            );
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        if let Err(rm_err) = fs::remove_file(&tmp)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %tmp.display(),
                error = %rm_err,
                "cleanup temp ip_banlist.json failed"
            );
        }
        return Err(err).with_context(|| format!("atomic write of {} failed", target.display()));
    }
    Ok(())
}

#[cfg(unix)]
fn open_proc_regular_nofollow(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    Some(File::from(fd))
}

#[cfg(not(unix))]
fn open_proc_regular_nofollow(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    File::open(path).ok()
}
