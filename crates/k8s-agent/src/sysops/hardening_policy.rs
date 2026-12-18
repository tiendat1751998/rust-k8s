//! Reboot-persistent host hardening policy store (`$AGENT_STATE_DIR/hardening_policy.json`, `0600`)
//! and pure Stage 11 defense-in-depth `DedicatedChainPlan` builders (IPv4 + IPv6, `INPUT` + `DOCKER-USER`).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, bail, ensure};
use common::HostSecurityHardeningRequest;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::zero_ssh::{
    HARDENING_CHAIN_INTERNAL_SVC, HARDENING_CHAIN_K8S_PLANE, HARDENING_CHAIN_LOCAL_8765,
    HARDENING_IPV6_LAN_CIDRS, HARDENING_IPV6_LOOPBACK_CIDR, HARDENING_POLICY_FILENAME,
    HARDENING_PORT_LOCAL_8765, HARDENING_PORTS_INTERNAL_SVC, HARDENING_PORTS_K8S_PLANE,
    HARDENING_RFC1918_CIDRS, HARDENING_SSH_HASHLIMIT_ABOVE, HARDENING_SSH_HASHLIMIT_BURST,
    HARDENING_SSH_HASHLIMIT_EXPIRE_MS, HARDENING_SSH_HASHLIMIT_NAME_V4,
    HARDENING_SSH_HASHLIMIT_NAME_V6, ensure_private_state_dir,
};

/// Dedicated atomic iptables/ip6tables chain guarding Docker TCP `:2375` (`lo` RETURN, then DROP).
pub const HARDENING_CHAIN_DOCKER_2375: &str = "K8SAGENTS_DOCKER_2375";
/// Dedicated atomic iptables/ip6tables chain guarding Redis `:6379` (`lo` + RFC1918 RETURN, then DROP).
pub const HARDENING_CHAIN_REDIS_6379: &str = "K8SAGENTS_REDIS_6379";

/// Persisted hardening policy schema version.
pub const HARDENING_POLICY_SCHEMA_VERSION: u8 = 1;

const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024;
const POLICY_TMP_PREFIX: &str = ".hardening_policy.json.";

/// Pure deterministic specification for a dedicated atomic hardening chain.
/// All pass-through `accept_rules` (`-j RETURN` so host UFW, fail2ban, and `DOCKER-ISOLATION` remain
/// authoritative downstream) are ALWAYS populated before `drop_rule` (`-j DROP`), and parent jumps are
/// wired only afterward via individual `-p tcp --dport <port> -j <chain_name>` rules (never `-m multiport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedicatedChainPlan {
    pub chain_name: &'static str,
    pub ports: Vec<u16>,
    pub accept_rules: Vec<Vec<String>>,
    pub drop_rule: Vec<String>,
    pub parent_chains: Vec<&'static str>,
}

/// Builds the dedicated IPv4 firewall chain plan for Docker TCP `:2375`.
pub fn build_docker_2375_chain_plan(include_docker_user: bool) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_DOCKER_2375,
        ports: vec![2375],
        accept_rules: vec![lo_return_rule()],
        drop_rule: drop_rule(),
        parent_chains: parent_chains_with_optional_docker_user(include_docker_user),
    }
}

/// Builds the dedicated IPv4 firewall chain plan for Redis `:6379` (`lo` + RFC1918 RETURN strictly before DROP).
pub fn build_redis_6379_chain_plan(include_docker_user: bool) -> DedicatedChainPlan {
    let mut accept_rules = Vec::with_capacity(1 + HARDENING_RFC1918_CIDRS.len());
    accept_rules.push(lo_return_rule());
    for cidr in HARDENING_RFC1918_CIDRS {
        accept_rules.push(source_cidr_return_rule(cidr));
    }
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_REDIS_6379,
        ports: vec![6379],
        accept_rules,
        drop_rule: drop_rule(),
        parent_chains: parent_chains_with_optional_docker_user(include_docker_user),
    }
}

/// Builds a loopback-only dedicated chain plan (used for IPv6 `:2375`/`:6379` and IPv4+IPv6 `:8765`).
pub fn build_local_only_chain_plan(
    chain_name: &'static str,
    ports: &[u16],
    include_docker_user: bool,
) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name,
        ports: ports.to_vec(),
        accept_rules: vec![lo_return_rule()],
        drop_rule: drop_rule(),
        parent_chains: parent_chains_with_optional_docker_user(include_docker_user),
    }
}

/// Builds the dedicated loopback-only chain plan for exposed `/tmp` HTTP `:8765`.
pub fn build_local_8765_chain_plan(include_docker_user: bool) -> DedicatedChainPlan {
    build_local_only_chain_plan(
        HARDENING_CHAIN_LOCAL_8765,
        &HARDENING_PORT_LOCAL_8765,
        include_docker_user,
    )
}

/// Builds the IPv4 LAN-restricted chain plan for internal services (`[5000, 4222, 8222, 5432, 6032, 6033, 6132, 6133]`).
pub fn build_internal_svc_v4_chain_plan(
    include_docker_user: bool,
    use_state_fallback: bool,
) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_INTERNAL_SVC,
        ports: HARDENING_PORTS_INTERNAL_SVC.to_vec(),
        accept_rules: lan_v4_return_rules(use_state_fallback),
        drop_rule: drop_rule(),
        parent_chains: parent_chains_with_optional_docker_user(include_docker_user),
    }
}

/// Builds the IPv6 LAN-restricted chain plan for internal services (`[5000, 4222, 8222, 5432, 6032, 6033, 6132, 6133]`).
pub fn build_internal_svc_v6_chain_plan(
    include_docker_user: bool,
    use_state_fallback: bool,
) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_INTERNAL_SVC,
        ports: HARDENING_PORTS_INTERNAL_SVC.to_vec(),
        accept_rules: lan_v6_return_rules(use_state_fallback),
        drop_rule: drop_rule(),
        parent_chains: parent_chains_with_optional_docker_user(include_docker_user),
    }
}

/// Builds the IPv4 LAN-restricted chain plan for Kubernetes control-plane & kubelet ports (`INPUT` only).
pub fn build_k8s_plane_v4_chain_plan(use_state_fallback: bool) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_K8S_PLANE,
        ports: HARDENING_PORTS_K8S_PLANE.to_vec(),
        accept_rules: lan_v4_return_rules(use_state_fallback),
        drop_rule: drop_rule(),
        parent_chains: vec!["INPUT"],
    }
}

/// Builds the IPv6 LAN-restricted chain plan for Kubernetes control-plane & kubelet ports (`INPUT` only).
pub fn build_k8s_plane_v6_chain_plan(use_state_fallback: bool) -> DedicatedChainPlan {
    DedicatedChainPlan {
        chain_name: HARDENING_CHAIN_K8S_PLANE,
        ports: HARDENING_PORTS_K8S_PLANE.to_vec(),
        accept_rules: lan_v6_return_rules(use_state_fallback),
        drop_rule: drop_rule(),
        parent_chains: vec!["INPUT"],
    }
}

/// Builds the ordered rule set for `K8SAGENTS_SSH_22_GUARD`:
/// `lo RETURN` -> `RELATED,ESTABLISHED RETURN` -> `NEW hashlimit > 12/min DROP` -> `RETURN`.
pub fn build_ssh_22_guard_rules(is_ipv6: bool, use_state_fallback: bool) -> Vec<Vec<String>> {
    let hashlimit_name = if is_ipv6 {
        HARDENING_SSH_HASHLIMIT_NAME_V6
    } else {
        HARDENING_SSH_HASHLIMIT_NAME_V4
    };
    let mut throttle_rule = if use_state_fallback {
        vec![
            "-m".to_owned(),
            "state".to_owned(),
            "--state".to_owned(),
            "NEW".to_owned(),
        ]
    } else {
        vec![
            "-m".to_owned(),
            "conntrack".to_owned(),
            "--ctstate".to_owned(),
            "NEW".to_owned(),
        ]
    };
    throttle_rule.extend([
        "-m".to_owned(),
        "hashlimit".to_owned(),
        "--hashlimit-above".to_owned(),
        HARDENING_SSH_HASHLIMIT_ABOVE.to_owned(),
        "--hashlimit-burst".to_owned(),
        HARDENING_SSH_HASHLIMIT_BURST.to_owned(),
        "--hashlimit-mode".to_owned(),
        "srcip".to_owned(),
        "--hashlimit-name".to_owned(),
        hashlimit_name.to_owned(),
        "--hashlimit-htable-expire".to_owned(),
        HARDENING_SSH_HASHLIMIT_EXPIRE_MS.to_owned(),
        "-j".to_owned(),
        "DROP".to_owned(),
    ]);

    vec![
        lo_return_rule(),
        established_related_return_rule(use_state_fallback),
        throttle_rule,
        vec!["-j".to_owned(), "RETURN".to_owned()],
    ]
}

fn parent_chains_with_optional_docker_user(include_docker_user: bool) -> Vec<&'static str> {
    let mut parents = vec!["INPUT"];
    if include_docker_user {
        parents.push("DOCKER-USER");
    }
    parents
}

fn lo_return_rule() -> Vec<String> {
    vec![
        "-i".to_owned(),
        "lo".to_owned(),
        "-j".to_owned(),
        "RETURN".to_owned(),
    ]
}

fn drop_rule() -> Vec<String> {
    vec!["-j".to_owned(), "DROP".to_owned()]
}

fn source_cidr_return_rule(cidr: &str) -> Vec<String> {
    vec![
        "-s".to_owned(),
        cidr.to_owned(),
        "-j".to_owned(),
        "RETURN".to_owned(),
    ]
}

fn established_related_return_rule(use_state_fallback: bool) -> Vec<String> {
    if use_state_fallback {
        vec![
            "-m".to_owned(),
            "state".to_owned(),
            "--state".to_owned(),
            "RELATED,ESTABLISHED".to_owned(),
            "-j".to_owned(),
            "RETURN".to_owned(),
        ]
    } else {
        vec![
            "-m".to_owned(),
            "conntrack".to_owned(),
            "--ctstate".to_owned(),
            "RELATED,ESTABLISHED".to_owned(),
            "-j".to_owned(),
            "RETURN".to_owned(),
        ]
    }
}

fn lan_v4_return_rules(use_state_fallback: bool) -> Vec<Vec<String>> {
    let mut rules = Vec::with_capacity(2 + HARDENING_RFC1918_CIDRS.len());
    rules.push(lo_return_rule());
    rules.push(established_related_return_rule(use_state_fallback));
    for cidr in HARDENING_RFC1918_CIDRS {
        rules.push(source_cidr_return_rule(cidr));
    }
    rules
}

fn lan_v6_return_rules(use_state_fallback: bool) -> Vec<Vec<String>> {
    let mut rules = Vec::with_capacity(3 + HARDENING_IPV6_LAN_CIDRS.len());
    rules.push(lo_return_rule());
    rules.push(established_related_return_rule(use_state_fallback));
    rules.push(vec![
        "-i".to_owned(),
        "lo".to_owned(),
        "-s".to_owned(),
        HARDENING_IPV6_LOOPBACK_CIDR.to_owned(),
        "-j".to_owned(),
        "RETURN".to_owned(),
    ]);
    for cidr in HARDENING_IPV6_LAN_CIDRS {
        rules.push(source_cidr_return_rule(cidr));
    }
    rules
}

/// Reboot-persistent host hardening policy stored at `$AGENT_STATE_DIR/hardening_policy.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedHardeningPolicy {
    pub schema_version: u8,
    #[serde(default)]
    pub close_docker_tcp_2375: bool,
    #[serde(default)]
    pub restrict_redis_6379_to_local_and_lan: bool,
    #[serde(default)]
    pub ensure_lan_safe_host_firewall: bool,
    #[serde(default)]
    pub lock_down_exposed_internal_services: bool,
    #[serde(default)]
    pub restrict_k8s_control_ports_to_lan: bool,
    #[serde(default)]
    pub throttle_ssh_port_22_bruteforce: bool,
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl Default for PersistedHardeningPolicy {
    fn default() -> Self {
        Self {
            schema_version: HARDENING_POLICY_SCHEMA_VERSION,
            close_docker_tcp_2375: false,
            restrict_redis_6379_to_local_and_lan: false,
            ensure_lan_safe_host_firewall: false,
            lock_down_exposed_internal_services: false,
            restrict_k8s_control_ports_to_lan: false,
            throttle_ssh_port_22_bruteforce: false,
            updated_at_ms: 0,
        }
    }
}

impl PersistedHardeningPolicy {
    /// Monotonically OR-merges enabled flags from an authorized live `ApplyHostSecurityHardening` request.
    pub fn merge_from_request(&mut self, req: &HostSecurityHardeningRequest, now_ms: i64) {
        self.schema_version = HARDENING_POLICY_SCHEMA_VERSION;
        self.close_docker_tcp_2375 |= req.close_docker_tcp_2375;
        self.restrict_redis_6379_to_local_and_lan |= req.restrict_redis_6379_to_local_and_lan;
        self.ensure_lan_safe_host_firewall |= req.ensure_lan_safe_host_firewall;
        self.lock_down_exposed_internal_services |= req.lock_down_exposed_internal_services;
        self.restrict_k8s_control_ports_to_lan |= req.restrict_k8s_control_ports_to_lan;
        self.throttle_ssh_port_22_bruteforce |= req.throttle_ssh_port_22_bruteforce;
        self.updated_at_ms = now_ms;
    }

    pub const fn any_enabled(&self) -> bool {
        self.close_docker_tcp_2375
            || self.restrict_redis_6379_to_local_and_lan
            || self.ensure_lan_safe_host_firewall
            || self.lock_down_exposed_internal_services
            || self.restrict_k8s_control_ports_to_lan
            || self.throttle_ssh_port_22_bruteforce
    }

    /// Converts the persisted policy into a live (`dry_run = false`) reconciliation request.
    pub const fn to_apply_request(&self) -> HostSecurityHardeningRequest {
        HostSecurityHardeningRequest {
            dry_run: false,
            close_docker_tcp_2375: self.close_docker_tcp_2375,
            restrict_redis_6379_to_local_and_lan: self.restrict_redis_6379_to_local_and_lan,
            ensure_lan_safe_host_firewall: self.ensure_lan_safe_host_firewall,
            lock_down_exposed_internal_services: self.lock_down_exposed_internal_services,
            restrict_k8s_control_ports_to_lan: self.restrict_k8s_control_ports_to_lan,
            throttle_ssh_port_22_bruteforce: self.throttle_ssh_port_22_bruteforce,
        }
    }
}

/// Loads `$state_dir/hardening_policy.json` fail-closed via `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// + `fstat` regular file + `0600` owner-only permissions check on Unix.
pub fn load_persisted_hardening_policy(
    state_dir: &Path,
) -> anyhow::Result<Option<PersistedHardeningPolicy>> {
    let path = state_dir.join(HARDENING_POLICY_FILENAME);
    let Some(file) = open_0600_regular_nofollow_nonblock_opt(&path)? else {
        return Ok(None);
    };
    let mut raw = String::new();
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed reading {}", path.display()))?;
    ensure!(
        raw.len() as u64 <= MAX_POLICY_FILE_BYTES,
        "hardening policy at {} exceeds {MAX_POLICY_FILE_BYTES} byte cap",
        path.display()
    );
    let parsed: PersistedHardeningPolicy = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in hardening policy {}", path.display()))?;
    ensure!(
        parsed.schema_version == HARDENING_POLICY_SCHEMA_VERSION,
        "unsupported hardening policy schema_version {}",
        parsed.schema_version
    );
    Ok(Some(parsed))
}

/// Returns `true` strictly when `$state_dir/hardening_policy.json` exists as a valid, regular,
/// `0600`, non-symlink policy with at least one enabled hardening flag.
pub fn has_valid_persisted_hardening_policy(state_dir: &Path) -> bool {
    matches!(
        load_persisted_hardening_policy(state_dir),
        Ok(Some(policy)) if policy.any_enabled()
    )
}

/// Atomically persists `$state_dir/hardening_policy.json` (`0600`, `.tmp` + `sync_all` + `rename`),
/// rejecting symlinks or non-regular files at the destination path.
pub fn save_persisted_hardening_policy(
    state_dir: &Path,
    policy: &PersistedHardeningPolicy,
) -> anyhow::Result<()> {
    ensure!(
        policy.schema_version == HARDENING_POLICY_SCHEMA_VERSION,
        "cannot persist unsupported hardening policy schema_version {}",
        policy.schema_version
    );
    ensure_private_state_dir(state_dir)?;
    let target = state_dir.join(HARDENING_POLICY_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "refusing to overwrite symlink or non-regular file at {}",
            target.display()
        );
    }

    let bytes = serde_json::to_vec_pretty(policy).context("serializing hardening_policy.json")?;
    let tmp = state_dir.join(format!("{POLICY_TMP_PREFIX}{}", Uuid::new_v4()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)?;
        #[cfg(unix)]
        if let Ok(dir_fd) = File::open(state_dir)
            && let Err(sync_err) = dir_fd.sync_all()
        {
            tracing::debug!(path = %state_dir.display(), error = %sync_err, "parent dir fsync after hardening_policy.json rename failed");
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        if let Err(rm_err) = fs::remove_file(&tmp)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %tmp.display(), error = %rm_err, "cleanup temp hardening policy failed");
        }
        return Err(err).with_context(|| format!("atomic write of {} failed", target.display()));
    }
    Ok(())
}

/// Loads any existing persisted policy, monotonically OR-merges `req`, and atomically saves it.
pub fn merge_and_save_hardening_policy(
    state_dir: &Path,
    req: &HostSecurityHardeningRequest,
    now_ms: i64,
) -> anyhow::Result<PersistedHardeningPolicy> {
    let mut policy = load_persisted_hardening_policy(state_dir)?.unwrap_or_default();
    policy.merge_from_request(req, now_ms);
    save_persisted_hardening_policy(state_dir, &policy)?;
    Ok(policy)
}

#[cfg(unix)]
pub(crate) fn open_0600_regular_nofollow_nonblock_opt(path: &Path) -> anyhow::Result<Option<File>> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;

    let fd = match openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            bail!(
                "hardening policy at {} must not be a symlink",
                path.display()
            );
        }
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed opening {}: {}",
                path.display(),
                io::Error::from_raw_os_error(err.raw_os_error())
            ));
        }
    };
    let st = fstat(&fd).map_err(|err| {
        anyhow::anyhow!(
            "failed fstat on {}: {}",
            path.display(),
            io::Error::from_raw_os_error(err.raw_os_error())
        )
    })?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "hardening policy at {} must be a regular file",
        path.display()
    );
    let mode = st.st_mode & 0o777;
    ensure!(
        (mode & 0o077) == 0,
        "hardening policy at {} has insecure mode {:03o}; require 0600",
        path.display(),
        mode
    );
    Ok(Some(File::from(fd)))
}

#[cfg(not(unix))]
pub(crate) fn open_0600_regular_nofollow_nonblock_opt(path: &Path) -> anyhow::Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            bail!("failed inspecting {}: {err}", path.display());
        }
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "hardening policy at {} must be a regular non-symlink file",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
    Ok(Some(file))
}
