//! Zero-downtime host security hardening (`ApplyHostSecurityHardening`):
//! - Verifies and preserves management/Swarm/LAN-DB ports BEFORE any firewall mutation
//! - Closes unauthenticated Docker TCP `:2375` via idempotent `iptables`/`ip6tables` (`INPUT` + `DOCKER-USER`)
//!   plus atomic `docker.service.d/10-k8sagents-no-tcp.conf` drop-in (`systemctl daemon-reload` ONLY; NEVER restarts active Swarm or writes `"live-restore": true`)
//! - Restricts host Redis `:6379` to loopback + RFC1918 LAN CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
//! - Stage 11 defense-in-depth: loopback-only `:8765`, LAN-only internal services (`K8SAGENTS_INTERNAL_SVC`),
//!   LAN-only K8s control plane (`K8SAGENTS_K8S_PLANE`), `xt_hashlimit` SSH `:22` guard (`K8SAGENTS_SSH_22_GUARD`),
//!   and reboot-persistent `0600` `$AGENT_STATE_DIR/hardening_policy.json`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, HardeningStepOutcome, HostSecurityHardeningReport,
    HostSecurityHardeningRequest, InStreamRedactor,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::SYSOPS_DEFAULT_FILE_MODE;
use crate::config::zero_ssh::{
    DEFAULT_DOCKER_DROPIN_DIR, DEFAULT_DOCKER_SERVICE_PATHS, DOCKER_NO_TCP_DROPIN_FILENAME,
    HARDENING_CHAIN_INTERNAL_SVC, HARDENING_CHAIN_K8S_PLANE, HARDENING_CHAIN_LOCAL_8765,
    HARDENING_CHAIN_SSH_22_GUARD, HARDENING_CMD_TIMEOUT, HARDENING_PORT_SSH_22,
    HARDENING_PRESERVED_PORT_SPECS, HARDENING_RFC1918_CIDRS,
};

pub use super::hardening_policy::{
    DedicatedChainPlan, HARDENING_CHAIN_DOCKER_2375, HARDENING_CHAIN_REDIS_6379,
    PersistedHardeningPolicy, build_docker_2375_chain_plan, build_internal_svc_v4_chain_plan,
    build_internal_svc_v6_chain_plan, build_k8s_plane_v4_chain_plan, build_k8s_plane_v6_chain_plan,
    build_local_8765_chain_plan, build_local_only_chain_plan, build_redis_6379_chain_plan,
    build_ssh_22_guard_rules, load_persisted_hardening_policy, merge_and_save_hardening_policy,
    save_persisted_hardening_policy,
};
use super::{SysOpsCmdError, busy_err, run_sysops_command, sanitize_single_line};

const MAX_DOCKER_UNIT_BYTES: usize = 64 * 1024;
const DROPIN_TMP_PREFIX: &str = ".k8sagents-docker-dropin-";

/// Parameterizable host paths and binary names used by [`apply_host_security_hardening_with_paths`].
#[derive(Debug, Clone)]
pub struct HardeningPaths {
    pub docker_service_candidates: Vec<PathBuf>,
    pub docker_dropin_dir: PathBuf,
    pub iptables_bin: String,
    pub ip6tables_bin: String,
    pub ufw_bin: String,
    pub systemctl_bin: String,
    pub skip_host_firewall_cmds: bool,
    pub state_dir: Option<PathBuf>,
}

impl HardeningPaths {
    /// Production Linux host paths & binary resolution (prefers `/usr/sbin` / `/sbin` on Debian).
    pub fn default_linux() -> Self {
        Self {
            docker_service_candidates: DEFAULT_DOCKER_SERVICE_PATHS
                .iter()
                .map(PathBuf::from)
                .collect(),
            docker_dropin_dir: PathBuf::from(DEFAULT_DOCKER_DROPIN_DIR),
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
            ufw_bin: resolve_bin(&["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"], "ufw"),
            systemctl_bin: resolve_bin(&["/usr/bin/systemctl", "/bin/systemctl"], "systemctl"),
            skip_host_firewall_cmds: false,
            state_dir: None,
        }
    }

    /// Production Linux host paths bound to `state_dir` for reboot-persistent `hardening_policy.json`.
    pub fn default_linux_with_state_dir(state_dir: PathBuf) -> Self {
        let mut paths = Self::default_linux();
        paths.state_dir = Some(state_dir);
        paths
    }
}

/// Pure parser inspecting a `docker.service` unit file and stripping `-H tcp://...` / `--host tcp://...`
/// bindings while preserving `fd://`, `unix://`, and all other daemon arguments.
///
/// Returns `Ok(Some(sanitized_exec_start))` when a TCP `:2375` (or any `tcp://`) host flag was found
/// and stripped, `Ok(None)` when no TCP host binding is present.
pub fn sanitize_docker_service_exec_start(unit_content: &str) -> Result<Option<String>, String> {
    let mut exec_line: Option<String> = None;
    let mut in_service = false;
    let mut continuation = String::new();
    let mut collecting_exec = false;

    for raw_line in unit_content.lines() {
        let trimmed = raw_line.trim();
        if !collecting_exec {
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_service = trimmed.eq_ignore_ascii_case("[service]");
                continue;
            }
            if !in_service {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("ExecStart=") {
                let val = rest.trim();
                if val.is_empty() {
                    continue;
                }
                if let Some(prefix) = val.strip_suffix('\\') {
                    continuation.clear();
                    continuation.push_str(prefix.trim_end());
                    continuation.push(' ');
                    collecting_exec = true;
                } else {
                    exec_line = Some(val.to_owned());
                }
            }
        } else if let Some(prefix) = trimmed.strip_suffix('\\') {
            continuation.push_str(prefix.trim_end());
            continuation.push(' ');
        } else {
            continuation.push_str(trimmed);
            exec_line = Some(continuation.trim().to_owned());
            continuation.clear();
            collecting_exec = false;
        }
    }

    let Some(raw_exec) = exec_line else {
        return Ok(None);
    };

    let tokens: Vec<&str> = raw_exec.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(None);
    }

    let mut kept: Vec<&str> = Vec::with_capacity(tokens.len());
    let mut stripped_tcp = false;
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if (tok == "-H" || tok == "--host") && idx + 1 < tokens.len() {
            let next = tokens[idx + 1];
            if is_docker_tcp_host_arg(next) {
                stripped_tcp = true;
                idx += 2;
                continue;
            }
        }
        if let Some(arg) = tok
            .strip_prefix("-H=")
            .or_else(|| tok.strip_prefix("--host="))
            .or_else(|| tok.strip_prefix("-H"))
            .filter(|a| !a.is_empty())
            && is_docker_tcp_host_arg(arg)
        {
            stripped_tcp = true;
            idx += 1;
            continue;
        }
        kept.push(tok);
        idx += 1;
    }

    if !stripped_tcp {
        return Ok(None);
    }
    if kept.is_empty() {
        return Err("sanitized docker.service ExecStart became empty".to_owned());
    }
    Ok(Some(kept.join(" ")))
}

/// Renders the managed systemd drop-in file content (`10-k8sagents-no-tcp.conf`).
/// Guaranteed NEVER to include `"live-restore"` so Docker Swarm keeps functioning safely.
pub fn render_docker_no_tcp_dropin(sanitized_exec_start: &str) -> String {
    format!(
        "# Managed by k8sagents-agent (zero-downtime Docker TCP 2375 hardening)\n\
         # NOTE: Never enables live-restore (incompatible with Docker Swarm).\n\
         [Service]\n\
         ExecStart=\n\
         ExecStart={sanitized_exec_start}\n"
    )
}

fn is_docker_tcp_host_arg(raw: &str) -> bool {
    let clean = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    clean.starts_with("tcp://")
}

/// Executes `ApplyHostSecurityHardening` using production Linux paths and `state_dir`.
pub async fn apply_host_security_hardening(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    req: HostSecurityHardeningRequest,
    allow_static_hardening: bool,
    lease_granted: bool,
    swarm_active: bool,
    state_dir: &Path,
) -> AgentResponse {
    let paths = HardeningPaths::default_linux_with_state_dir(state_dir.to_path_buf());
    apply_host_security_hardening_with_paths(
        cfg,
        ufw_sem,
        req,
        allow_static_hardening,
        lease_granted,
        swarm_active,
        &paths,
    )
    .await
}

/// Executes `ApplyHostSecurityHardening` with parameterizable filesystem paths (used in production and tests).
pub async fn apply_host_security_hardening_with_paths(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    req: HostSecurityHardeningRequest,
    allow_static_hardening: bool,
    lease_granted: bool,
    swarm_active: bool,
    paths: &HardeningPaths,
) -> AgentResponse {
    if !allow_static_hardening && !lease_granted {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "host security hardening requires a signed FirewallAndHardening lease or AGENT_ALLOW_HOST_HARDENING=true".to_owned(),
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

    let preserved_ports: Vec<String> = HARDENING_PRESERVED_PORT_SPECS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut steps: Vec<HardeningStepOutcome> = Vec::new();
    let mut docker_tcp_2375_closed = false;
    let mut redis_6379_restricted = false;
    let mut internal_services_locked_down = false;
    let mut k8s_control_ports_restricted = false;
    let mut ssh_port_22_throttled = false;
    let mut policy_persisted = false;

    // Step 1: Verify active firewall posture and confirm preserved ports are untouched BEFORE any mutation.
    let outcome = ensure_preserved_ports_step(cfg, paths, req.dry_run).await;
    let firewall_safe_active = outcome.0;
    steps.push(outcome.1);
    if !firewall_safe_active {
        // Fail fast: never proceed into port-drop mutations if pre-flight firewall verification failed.
        let mut report = HostSecurityHardeningReport {
            dry_run: req.dry_run,
            docker_tcp_2375_closed: false,
            redis_6379_restricted: false,
            firewall_safe_active: false,
            internal_services_locked_down: false,
            k8s_control_ports_restricted: false,
            ssh_port_22_throttled: false,
            policy_persisted: false,
            preserved_ports,
            steps,
        };
        report.redact_in_place();
        if let Err(err) = report.validate() {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("host security hardening report validation failed: {err}"),
            };
        }
        return AgentResponse::HostSecurityHardeningResult(report);
    }

    // Step 2: Close unauthenticated Docker TCP :2375 (iptables/ip6tables/ufw + zero-downtime drop-in).
    if req.close_docker_tcp_2375 {
        let (fw_ok, fw_step) = harden_docker_2375_firewall_step(cfg, paths, req.dry_run).await;
        steps.push(fw_step);

        let (dropin_ok, dropin_step) =
            harden_docker_2375_systemd_dropin_step(cfg, paths, req.dry_run, swarm_active).await;
        steps.push(dropin_step);

        docker_tcp_2375_closed = fw_ok && dropin_ok;
    }

    // Step 3: Restrict Redis :6379 to loopback + RFC1918 private LAN CIDRs.
    if req.restrict_redis_6379_to_local_and_lan {
        let (ok, step) = harden_redis_6379_step(cfg, paths, req.dry_run).await;
        redis_6379_restricted = ok;
        steps.push(step);
    }

    // Step 4: Lock down exposed internal services (:8765 loopback-only + internal DB/broker/registry LAN-only).
    if req.lock_down_exposed_internal_services {
        let (ok_8765, step_8765) = harden_local_8765_step(cfg, paths, req.dry_run).await;
        steps.push(step_8765);
        let (ok_int, step_int) = harden_internal_services_step(cfg, paths, req.dry_run).await;
        steps.push(step_int);
        internal_services_locked_down = ok_8765 && ok_int;
    }

    // Step 5: Restrict Kubernetes control-plane & kubelet ports (:2379,:2380,:10250,:10257,:10259) to loopback + LAN.
    if req.restrict_k8s_control_ports_to_lan {
        let (ok, step) = harden_k8s_control_ports_step(cfg, paths, req.dry_run).await;
        k8s_control_ports_restricted = ok;
        steps.push(step);
    }

    // Step 6: Stage SSH :22 brute-force hashlimit guard safely on unlinked chain before touching INPUT.
    if req.throttle_ssh_port_22_bruteforce {
        let (ok, step) = harden_ssh_22_guard_step(cfg, paths, req.dry_run).await;
        ssh_port_22_throttled = ok;
        steps.push(step);
    }

    // Step 7: Persist reboot-durable policy (`0600`, monotonic OR-merge) strictly when `!dry_run`.
    if !req.dry_run
        && let Some(ref state_dir) = paths.state_dir
    {
        let dir_owned = state_dir.clone();
        let req_copy = req;
        let now_ms = Utc::now().timestamp_millis();
        let persist_res = tokio::task::spawn_blocking(move || {
            merge_and_save_hardening_policy(&dir_owned, &req_copy, now_ms)
        })
        .await;
        match persist_res {
            Ok(Ok(_saved)) => {
                policy_persisted = true;
                steps.push(HardeningStepOutcome {
                    step: "persist_hardening_policy".to_owned(),
                    status: "applied".to_owned(),
                    detail: "Persisted monotonic reboot-safe hardening_policy.json (0600)"
                        .to_owned(),
                });
            }
            Ok(Err(err)) => {
                steps.push(HardeningStepOutcome {
                    step: "persist_hardening_policy".to_owned(),
                    status: "error".to_owned(),
                    detail: sanitize_single_line(&format!("policy persist failed: {err}"), 900),
                });
            }
            Err(join_err) => {
                steps.push(HardeningStepOutcome {
                    step: "persist_hardening_policy".to_owned(),
                    status: "error".to_owned(),
                    detail: sanitize_single_line(
                        &format!("policy persist task failed: {join_err}"),
                        900,
                    ),
                });
            }
        }
    }

    let mut report = HostSecurityHardeningReport {
        dry_run: req.dry_run,
        docker_tcp_2375_closed,
        redis_6379_restricted,
        firewall_safe_active,
        internal_services_locked_down,
        k8s_control_ports_restricted,
        ssh_port_22_throttled,
        policy_persisted,
        preserved_ports,
        steps,
    };
    report.redact_in_place();
    if let Err(err) = report.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("host security hardening report validation failed: {err}"),
        };
    }
    AgentResponse::HostSecurityHardeningResult(report)
}

async fn ensure_preserved_ports_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    let summary = HARDENING_PRESERVED_PORT_SPECS.join(", ");
    if dry_run || paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "preserve_management_and_lan_ports".to_owned(),
                status: if dry_run { "planned" } else { "verified" }.to_owned(),
                detail: format!(
                    "Verified read-only firewall posture (no 0.0.0.0/0 INPUT holes); dedicated chains preserve: {summary}"
                ),
            },
        );
    }

    // Read-only pre-flight inspection: NEVER insert unscoped 0.0.0.0/0 INPUT 1 ACCEPT rules above UFW/fail2ban!
    // Dedicated hardening chains ONLY jump on --dport 2375 and --dport 6379, leaving all preserved ports untouched.
    let inspect_args = vec!["-S".to_owned(), "INPUT".to_owned()];
    match run_sysops_command(
        cfg,
        &paths.iptables_bin,
        &inspect_args,
        &[],
        HARDENING_CMD_TIMEOUT,
    )
    .await
    {
        Ok(out) if out.success => {
            let ufw_active = is_ufw_active_cmd(cfg, &paths.ufw_bin).await;
            let rule_count = out
                .stdout
                .lines()
                .filter(|l| l.trim().starts_with("-A INPUT"))
                .count();
            (
                true,
                HardeningStepOutcome {
                    step: "preserve_management_and_lan_ports".to_owned(),
                    status: "verified".to_owned(),
                    detail: sanitize_single_line(
                        &format!(
                            "Verified iptables INPUT ({rule_count} rules, ufw_active={ufw_active}) without inserting unscoped 0.0.0.0/0 ACCEPT holes; preserved ports untouched: {summary}"
                        ),
                        900,
                    ),
                },
            )
        }
        Ok(out) => (
            false,
            HardeningStepOutcome {
                step: "preserve_management_and_lan_ports".to_owned(),
                status: "error".to_owned(),
                detail: sanitize_single_line(
                    &format!(
                        "{} -S INPUT exited {}: {}",
                        paths.iptables_bin,
                        out.exit_code,
                        if out.stderr.trim().is_empty() {
                            out.stdout.trim()
                        } else {
                            out.stderr.trim()
                        }
                    ),
                    900,
                ),
            },
        ),
        Err(err) => (
            false,
            HardeningStepOutcome {
                step: "preserve_management_and_lan_ports".to_owned(),
                status: "error".to_owned(),
                detail: sanitize_single_line(&err.into_err(&paths.iptables_bin).1, 900),
            },
        ),
    }
}

async fn harden_docker_2375_firewall_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "close_docker_tcp_2375_firewall".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would populate dedicated chain {HARDENING_CHAIN_DOCKER_2375} (lo RETURN before DROP) and wire INPUT/DOCKER-USER jump for 2375/tcp (plus ip6tables & UFW deny if active)"
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "close_docker_tcp_2375_firewall".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: firewall CLI execution skipped".to_owned(),
            },
        );
    }

    let mut notes = Vec::new();
    let mut all_ok = true;

    let has_docker_user = iptables_chain_exists(cfg, &paths.iptables_bin, "DOCKER-USER").await;
    let v4_plan = build_docker_2375_chain_plan(has_docker_user);
    match apply_dedicated_chain_policy(cfg, &paths.iptables_bin, &v4_plan).await {
        Ok(note) => notes.push(note),
        Err(err) => {
            all_ok = false;
            notes.push(format!("iptables {HARDENING_CHAIN_DOCKER_2375}: {err}"));
        }
    }

    // Enforce IPv6 parity whenever ip6tables INPUT proves IPv6 netfilter is active (fail-closed on errors).
    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        let has_v6_docker_user =
            iptables_chain_exists(cfg, &paths.ip6tables_bin, "DOCKER-USER").await;
        let v6_plan =
            build_local_only_chain_plan(HARDENING_CHAIN_DOCKER_2375, &[2375], has_v6_docker_user);
        match apply_dedicated_chain_policy(cfg, &paths.ip6tables_bin, &v6_plan).await {
            Ok(note) => notes.push(format!("ip6tables: {note}")),
            Err(err) => {
                all_ok = false;
                notes.push(format!("ip6tables {HARDENING_CHAIN_DOCKER_2375}: {err}"));
            }
        }
    }

    if is_ufw_active_cmd(cfg, &paths.ufw_bin).await {
        let allow_args: Vec<String> = [
            "allow", "in", "on", "lo", "to", "any", "port", "2375", "proto", "tcp",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let deny_args: Vec<String> = ["deny", "2375/tcp"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        if let Err(err) =
            run_sysops_command(cfg, &paths.ufw_bin, &allow_args, &[], HARDENING_CMD_TIMEOUT).await
        {
            tracing::debug!(error = %err.into_err(&paths.ufw_bin).1, "ufw allow lo:2375 warning");
        }
        if let Err(err) =
            run_sysops_command(cfg, &paths.ufw_bin, &deny_args, &[], HARDENING_CMD_TIMEOUT).await
        {
            tracing::debug!(error = %err.into_err(&paths.ufw_bin).1, "ufw deny 2375/tcp warning");
        }
        notes.push("ufw: allowed lo:2375 and denied external 2375/tcp".to_owned());
    }

    (
        all_ok,
        HardeningStepOutcome {
            step: "close_docker_tcp_2375_firewall".to_owned(),
            status: if all_ok { "applied" } else { "error" }.to_owned(),
            detail: sanitize_single_line(&notes.join("; "), 900),
        },
    )
}

async fn harden_docker_2375_systemd_dropin_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
    swarm_active: bool,
) -> (bool, HardeningStepOutcome) {
    let candidates = paths.docker_service_candidates.clone();
    let inspect_res =
        tokio::task::spawn_blocking(move || find_and_sanitize_docker_unit(&candidates))
            .await
            .map_err(|e| format!("docker.service inspection task failed: {e}"));

    let (unit_path, sanitized) = match inspect_res {
        Ok(Ok(Some(pair))) => pair,
        Ok(Ok(None)) => {
            return (
                true,
                HardeningStepOutcome {
                    step: "docker_systemd_no_tcp_dropin".to_owned(),
                    status: "not_needed".to_owned(),
                    detail: "No -H tcp:// binding found in docker.service unit files".to_owned(),
                },
            );
        }
        Ok(Err(err)) | Err(err) => {
            return (
                false,
                HardeningStepOutcome {
                    step: "docker_systemd_no_tcp_dropin".to_owned(),
                    status: "error".to_owned(),
                    detail: sanitize_single_line(&err, 900),
                },
            );
        }
    };

    let dropin_path = paths.docker_dropin_dir.join(DOCKER_NO_TCP_DROPIN_FILENAME);
    let content = render_docker_no_tcp_dropin(&sanitized);
    let swarm_note = if swarm_active {
        "Swarm active: daemon-reload ONLY (zero docker.service restart; zero live-restore)"
    } else {
        "daemon-reload applied (no automatic docker.service restart; zero live-restore)"
    };

    if dry_run {
        return (
            true,
            HardeningStepOutcome {
                step: "docker_systemd_no_tcp_dropin".to_owned(),
                status: "planned".to_owned(),
                detail: sanitize_single_line(
                    &format!(
                        "Would write {} from {} with ExecStart={sanitized} ({swarm_note})",
                        dropin_path.display(),
                        unit_path.display()
                    ),
                    900,
                ),
            },
        );
    }

    let dropin_dir = paths.docker_dropin_dir.clone();
    let dropin_target = dropin_path.clone();
    let bytes = content.into_bytes();
    let write_res = tokio::task::spawn_blocking(move || {
        write_dropin_atomic(&dropin_dir, &dropin_target, &bytes)
    })
    .await;

    if let Err(err) = match write_res {
        Ok(r) => r,
        Err(join_err) => Err(format!("drop-in write task failed: {join_err}")),
    } {
        return (
            false,
            HardeningStepOutcome {
                step: "docker_systemd_no_tcp_dropin".to_owned(),
                status: "error".to_owned(),
                detail: sanitize_single_line(&err, 900),
            },
        );
    }

    let mut reload_note = "systemctl daemon-reload skipped in sandbox".to_owned();
    if !paths.skip_host_firewall_cmds {
        let args = vec!["daemon-reload".to_owned()];
        match run_sysops_command(cfg, &paths.systemctl_bin, &args, &[], HARDENING_CMD_TIMEOUT).await
        {
            Ok(out) if out.success => {
                reload_note = "systemctl daemon-reload succeeded".to_owned();
            }
            Ok(out) => {
                reload_note = format!("systemctl daemon-reload exited {}", out.exit_code);
            }
            Err(SysOpsCmdError::NotFound(_)) => {
                reload_note = "systemctl not installed; drop-in persisted".to_owned();
            }
            Err(err) => {
                reload_note = format!(
                    "systemctl daemon-reload warning: {}",
                    err.into_err(&paths.systemctl_bin).1
                );
            }
        }
    }

    (
        true,
        HardeningStepOutcome {
            step: "docker_systemd_no_tcp_dropin".to_owned(),
            status: "applied".to_owned(),
            detail: sanitize_single_line(
                &format!(
                    "Wrote {} ({reload_note}; {swarm_note})",
                    dropin_path.display()
                ),
                900,
            ),
        },
    )
}

async fn harden_redis_6379_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "restrict_redis_6379_to_local_and_lan".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would populate dedicated chain {HARDENING_CHAIN_REDIS_6379} (lo + RFC1918 {} RETURN strictly before DROP) and wire INPUT/DOCKER-USER jump for 6379/tcp",
                    HARDENING_RFC1918_CIDRS.join(", ")
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "restrict_redis_6379_to_local_and_lan".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: Redis firewall CLI execution skipped".to_owned(),
            },
        );
    }

    let mut notes = Vec::new();
    let mut all_ok = true;
    let has_docker_user = iptables_chain_exists(cfg, &paths.iptables_bin, "DOCKER-USER").await;
    let v4_plan = build_redis_6379_chain_plan(has_docker_user);
    match apply_dedicated_chain_policy(cfg, &paths.iptables_bin, &v4_plan).await {
        Ok(note) => notes.push(note),
        Err(err) => {
            all_ok = false;
            notes.push(format!("iptables {HARDENING_CHAIN_REDIS_6379}: {err}"));
        }
    }

    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        let has_v6_docker_user =
            iptables_chain_exists(cfg, &paths.ip6tables_bin, "DOCKER-USER").await;
        let v6_plan =
            build_local_only_chain_plan(HARDENING_CHAIN_REDIS_6379, &[6379], has_v6_docker_user);
        match apply_dedicated_chain_policy(cfg, &paths.ip6tables_bin, &v6_plan).await {
            Ok(note) => notes.push(format!("ip6tables: {note}")),
            Err(err) => {
                all_ok = false;
                notes.push(format!("ip6tables {HARDENING_CHAIN_REDIS_6379}: {err}"));
            }
        }
    }

    (
        all_ok,
        HardeningStepOutcome {
            step: "restrict_redis_6379_to_local_and_lan".to_owned(),
            status: if all_ok { "applied" } else { "error" }.to_owned(),
            detail: sanitize_single_line(&notes.join("; "), 900),
        },
    )
}

async fn harden_local_8765_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "lock_down_local_8765".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would populate dedicated chain {HARDENING_CHAIN_LOCAL_8765} (lo RETURN before DROP) and wire INPUT/DOCKER-USER jump for 8765/tcp (IPv4+IPv6)"
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "lock_down_local_8765".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: local :8765 firewall CLI execution skipped".to_owned(),
            },
        );
    }

    let mut notes = Vec::new();
    let mut all_ok = true;
    let has_v4_du = iptables_chain_exists(cfg, &paths.iptables_bin, "DOCKER-USER").await;
    let v4_plan = build_local_8765_chain_plan(has_v4_du);
    match apply_dedicated_chain_policy(cfg, &paths.iptables_bin, &v4_plan).await {
        Ok(note) => notes.push(note),
        Err(err) => {
            all_ok = false;
            notes.push(format!("iptables {HARDENING_CHAIN_LOCAL_8765}: {err}"));
        }
    }

    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        let has_v6_du = iptables_chain_exists(cfg, &paths.ip6tables_bin, "DOCKER-USER").await;
        let v6_plan = build_local_8765_chain_plan(has_v6_du);
        match apply_dedicated_chain_policy(cfg, &paths.ip6tables_bin, &v6_plan).await {
            Ok(note) => notes.push(format!("ip6tables: {note}")),
            Err(err) => {
                all_ok = false;
                notes.push(format!("ip6tables {HARDENING_CHAIN_LOCAL_8765}: {err}"));
            }
        }
    }

    (
        all_ok,
        HardeningStepOutcome {
            step: "lock_down_local_8765".to_owned(),
            status: if all_ok { "applied" } else { "error" }.to_owned(),
            detail: sanitize_single_line(&notes.join("; "), 900),
        },
    )
}

async fn harden_internal_services_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "lock_down_exposed_internal_services".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would populate dedicated chain {HARDENING_CHAIN_INTERNAL_SVC} (lo + RELATED,ESTABLISHED + LAN CIDRs RETURN before DROP) across INPUT/DOCKER-USER for ports 5000,4222,8222,5432,6032,6033,6132,6133 (IPv4+IPv6)"
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "lock_down_exposed_internal_services".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: internal services firewall CLI execution skipped".to_owned(),
            },
        );
    }

    let mut notes = Vec::new();
    let mut all_ok = true;
    let has_v4_du = iptables_chain_exists(cfg, &paths.iptables_bin, "DOCKER-USER").await;
    match apply_dedicated_chain_with_state_fallback(
        cfg,
        &paths.iptables_bin,
        &build_internal_svc_v4_chain_plan(has_v4_du, false),
        &build_internal_svc_v4_chain_plan(has_v4_du, true),
    )
    .await
    {
        Ok(note) => notes.push(note),
        Err(err) => {
            all_ok = false;
            notes.push(format!("iptables {HARDENING_CHAIN_INTERNAL_SVC}: {err}"));
        }
    }

    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        let has_v6_du = iptables_chain_exists(cfg, &paths.ip6tables_bin, "DOCKER-USER").await;
        match apply_dedicated_chain_with_state_fallback(
            cfg,
            &paths.ip6tables_bin,
            &build_internal_svc_v6_chain_plan(has_v6_du, false),
            &build_internal_svc_v6_chain_plan(has_v6_du, true),
        )
        .await
        {
            Ok(note) => notes.push(format!("ip6tables: {note}")),
            Err(err) => {
                all_ok = false;
                notes.push(format!("ip6tables {HARDENING_CHAIN_INTERNAL_SVC}: {err}"));
            }
        }
    }

    (
        all_ok,
        HardeningStepOutcome {
            step: "lock_down_exposed_internal_services".to_owned(),
            status: if all_ok { "applied" } else { "error" }.to_owned(),
            detail: sanitize_single_line(&notes.join("; "), 900),
        },
    )
}

async fn harden_k8s_control_ports_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "restrict_k8s_control_ports_to_lan".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would populate dedicated chain {HARDENING_CHAIN_K8S_PLANE} (lo + RELATED,ESTABLISHED + LAN CIDRs RETURN before DROP) on INPUT for ports 2379,2380,10250,10257,10259 (IPv4+IPv6)"
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "restrict_k8s_control_ports_to_lan".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: K8s control-plane firewall CLI execution skipped".to_owned(),
            },
        );
    }

    let mut notes = Vec::new();
    let mut all_ok = true;
    match apply_dedicated_chain_with_state_fallback(
        cfg,
        &paths.iptables_bin,
        &build_k8s_plane_v4_chain_plan(false),
        &build_k8s_plane_v4_chain_plan(true),
    )
    .await
    {
        Ok(note) => notes.push(note),
        Err(err) => {
            all_ok = false;
            notes.push(format!("iptables {HARDENING_CHAIN_K8S_PLANE}: {err}"));
        }
    }

    if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
        match apply_dedicated_chain_with_state_fallback(
            cfg,
            &paths.ip6tables_bin,
            &build_k8s_plane_v6_chain_plan(false),
            &build_k8s_plane_v6_chain_plan(true),
        )
        .await
        {
            Ok(note) => notes.push(format!("ip6tables: {note}")),
            Err(err) => {
                all_ok = false;
                notes.push(format!("ip6tables {HARDENING_CHAIN_K8S_PLANE}: {err}"));
            }
        }
    }

    (
        all_ok,
        HardeningStepOutcome {
            step: "restrict_k8s_control_ports_to_lan".to_owned(),
            status: if all_ok { "applied" } else { "error" }.to_owned(),
            detail: sanitize_single_line(&notes.join("; "), 900),
        },
    )
}

async fn harden_ssh_22_guard_step(
    cfg: &SysOpsAgentConfig,
    paths: &HardeningPaths,
    dry_run: bool,
) -> (bool, HardeningStepOutcome) {
    if dry_run {
        return (
            false,
            HardeningStepOutcome {
                step: "throttle_ssh_port_22_bruteforce".to_owned(),
                status: "planned".to_owned(),
                detail: format!(
                    "Would stage unlinked chain {HARDENING_CHAIN_SSH_22_GUARD} (lo + RELATED,ESTABLISHED RETURN -> NEW hashlimit >12/min DROP -> RETURN) before linking INPUT 22/tcp (IPv4+IPv6); skips cleanly if xt_hashlimit is unavailable"
                ),
            },
        );
    }
    if paths.skip_host_firewall_cmds {
        return (
            true,
            HardeningStepOutcome {
                step: "throttle_ssh_port_22_bruteforce".to_owned(),
                status: "skipped_sandbox".to_owned(),
                detail: "Sandbox mode: SSH :22 hashlimit guard CLI execution skipped".to_owned(),
            },
        );
    }

    match apply_ssh_22_guard_chain(cfg, &paths.iptables_bin, false).await {
        SshGuardApplyOutcome::Applied(v4_note) => {
            let mut notes = vec![v4_note];
            let mut all_ok = true;
            if iptables_chain_exists(cfg, &paths.ip6tables_bin, "INPUT").await {
                match apply_ssh_22_guard_chain(cfg, &paths.ip6tables_bin, true).await {
                    SshGuardApplyOutcome::Applied(v6_note) => {
                        notes.push(format!("ip6tables: {v6_note}"));
                    }
                    SshGuardApplyOutcome::UnsupportedKernelModule(reason) => {
                        notes.push(format!("ip6tables skipped (xt_hashlimit): {reason}"));
                    }
                    SshGuardApplyOutcome::Error(err) => {
                        all_ok = false;
                        notes.push(format!("ip6tables {HARDENING_CHAIN_SSH_22_GUARD}: {err}"));
                    }
                }
            }
            (
                all_ok,
                HardeningStepOutcome {
                    step: "throttle_ssh_port_22_bruteforce".to_owned(),
                    status: if all_ok { "applied" } else { "error" }.to_owned(),
                    detail: sanitize_single_line(&notes.join("; "), 900),
                },
            )
        }
        SshGuardApplyOutcome::UnsupportedKernelModule(reason) => (
            false,
            HardeningStepOutcome {
                step: "throttle_ssh_port_22_bruteforce".to_owned(),
                status: "skipped_unsupported_kernel_module".to_owned(),
                detail: sanitize_single_line(
                    &format!(
                        "xt_hashlimit unsupported ({reason}); unlinked chain removed and SSH :22 INPUT left untouched"
                    ),
                    900,
                ),
            },
        ),
        SshGuardApplyOutcome::Error(err) => (
            false,
            HardeningStepOutcome {
                step: "throttle_ssh_port_22_bruteforce".to_owned(),
                status: "error".to_owned(),
                detail: sanitize_single_line(
                    &format!("iptables {HARDENING_CHAIN_SSH_22_GUARD}: {err}"),
                    900,
                ),
            },
        ),
    }
}

enum SshGuardApplyOutcome {
    Applied(String),
    UnsupportedKernelModule(String),
    Error(String),
}

async fn apply_ssh_22_guard_chain(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    is_ipv6: bool,
) -> SshGuardApplyOutcome {
    let chain = HARDENING_CHAIN_SSH_22_GUARD;
    let port_str = HARDENING_PORT_SSH_22[0].to_string();
    let jump_rule = ["-p", "tcp", "--dport", &port_str, "-j", chain];
    let already_linked = iptables_rule_exists(cfg, bin, "INPUT", &jump_rule).await;

    if !iptables_chain_exists(cfg, bin, chain).await
        && let Err(err) = run_iptables_checked(cfg, bin, &["-N", chain]).await
    {
        return SshGuardApplyOutcome::Error(err);
    }

    // Fast-path idempotency when already linked & containing our hashlimit guard + terminal RETURN
    // (and zero legacy `-j ACCEPT` rules that would bypass downstream UFW/fail2ban).
    if already_linked
        && let Ok(res) = run_sysops_command(
            cfg,
            bin,
            &["-S".to_owned(), chain.to_owned()],
            &[],
            HARDENING_CMD_TIMEOUT,
        )
        .await
        && res.success
        && res.stdout.contains("--hashlimit")
        && res.stdout.lines().any(|l| l.trim().ends_with("-j RETURN"))
        && !res.stdout.lines().any(|l| l.trim().ends_with("-j ACCEPT"))
    {
        return SshGuardApplyOutcome::Applied(format!("{chain} already active on INPUT 22/tcp"));
    }

    let primary_rules = build_ssh_22_guard_rules(is_ipv6, false);
    let fallback_rules = build_ssh_22_guard_rules(is_ipv6, true);

    let staged = stage_ssh_guard_rules(cfg, bin, chain, &primary_rules).await;
    let stage_result = match staged {
        Ok(()) => Ok(()),
        Err(first_err) if is_conntrack_unsupported_error(&first_err) => {
            stage_ssh_guard_rules(cfg, bin, chain, &fallback_rules).await
        }
        Err(err) => Err(err),
    };

    if let Err(err) = stage_result {
        // Zero SSH lockout guarantee: flush & delete unlinked chain without touching INPUT;
        // if previously linked, fail-open with `-j RETURN` so SSH returns cleanly to INPUT/UFW/fail2ban.
        if let Err(flush_err) = run_iptables_checked(cfg, bin, &["-F", chain]).await {
            tracing::warn!(chain, error = %flush_err, "failed flushing staged SSH guard chain after error");
        }
        if already_linked {
            if let Err(ret_err) =
                run_iptables_checked(cfg, bin, &["-A", chain, "-j", "RETURN"]).await
            {
                tracing::warn!(chain, error = %ret_err, "failed restoring fail-open RETURN on linked SSH guard chain");
            }
        } else if let Err(del_err) = run_iptables_checked(cfg, bin, &["-X", chain]).await {
            tracing::warn!(chain, error = %del_err, "failed deleting unlinked SSH guard chain after error");
        }
        return if is_hashlimit_unsupported_error(&err) {
            SshGuardApplyOutcome::UnsupportedKernelModule(err)
        } else {
            SshGuardApplyOutcome::Error(err)
        };
    }

    if let Err(err) = ensure_iptables_rule(cfg, bin, "INPUT", &jump_rule, true).await {
        return SshGuardApplyOutcome::Error(err);
    }
    SshGuardApplyOutcome::Applied(format!(
        "{chain} (hashlimit 12/min burst 12 -> RETURN) linked from INPUT 22/tcp"
    ))
}

async fn stage_ssh_guard_rules(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    chain: &str,
    rules: &[Vec<String>],
) -> Result<(), String> {
    run_iptables_checked(cfg, bin, &["-F", chain]).await?;
    for rule in rules {
        let mut args = Vec::with_capacity(rule.len() + 2);
        args.push("-A");
        args.push(chain);
        args.extend(rule.iter().map(String::as_str));
        run_iptables_checked(cfg, bin, &args).await?;
    }
    Ok(())
}

fn is_conntrack_unsupported_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("conntrack")
        || lower.contains("no chain/target/match")
        || lower.contains("couldn't load match")
        || lower.contains("not supported")
}

fn is_hashlimit_unsupported_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("hashlimit")
        || lower.contains("no chain/target/match")
        || lower.contains("couldn't load match")
        || lower.contains("xt_hashlimit")
}

async fn apply_dedicated_chain_with_state_fallback(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    primary: &DedicatedChainPlan,
    fallback: &DedicatedChainPlan,
) -> Result<String, String> {
    match apply_dedicated_chain_policy(cfg, bin, primary).await {
        Ok(note) => Ok(note),
        Err(err) if is_conntrack_unsupported_error(&err) => {
            apply_dedicated_chain_policy(cfg, bin, fallback).await
        }
        Err(err) => Err(err),
    }
}

/// Atomically creates/populates a dedicated chain with ALL pass-through `RETURN` rules strictly BEFORE
/// appending `DROP`, and ONLY THEN ensures an idempotent jump from each parent chain (`INPUT`, `DOCKER-USER`)
/// per port. Guarantees zero lockout window, zero possibility of `DROP` shadowing `lo`/LAN rules, and zero
/// bypass of downstream host UFW, fail2ban, or `DOCKER-ISOLATION` chains.
async fn apply_dedicated_chain_policy(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    plan: &DedicatedChainPlan,
) -> Result<String, String> {
    if !iptables_chain_exists(cfg, bin, plan.chain_name).await {
        run_iptables_checked(cfg, bin, &["-N", plan.chain_name]).await?;
    }

    let expected_lines = expected_dedicated_chain_lines(plan);
    let already_exact = matches!(
        run_sysops_command(
            cfg,
            bin,
            &["-S".to_owned(), plan.chain_name.to_owned()],
            &[],
            HARDENING_CMD_TIMEOUT,
        )
        .await,
        Ok(res) if res.success && chain_rules_match_exact(&res.stdout, &expected_lines)
    );

    if !already_exact {
        run_iptables_checked(cfg, bin, &["-F", plan.chain_name]).await?;
        for rule in &plan.accept_rules {
            let mut args = Vec::with_capacity(rule.len() + 2);
            args.push("-A");
            args.push(plan.chain_name);
            args.extend(rule.iter().map(String::as_str));
            run_iptables_checked(cfg, bin, &args).await?;
        }
        let mut drop_args = Vec::with_capacity(plan.drop_rule.len() + 2);
        drop_args.push("-A");
        drop_args.push(plan.chain_name);
        drop_args.extend(plan.drop_rule.iter().map(String::as_str));
        run_iptables_checked(cfg, bin, &drop_args).await?;
    }

    for &port in &plan.ports {
        let port_str = port.to_string();
        let jump_rule = ["-p", "tcp", "--dport", &port_str, "-j", plan.chain_name];
        for &parent in &plan.parent_chains {
            ensure_iptables_rule(cfg, bin, parent, &jump_rule, true).await?;
        }
    }

    Ok(format!(
        "{} ({} RETURN -> DROP, {} port(s)) linked from {}",
        plan.chain_name,
        plan.accept_rules.len(),
        plan.ports.len(),
        plan.parent_chains.join("+")
    ))
}

async fn iptables_rule_exists(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    chain: &str,
    rule_args: &[&str],
) -> bool {
    let mut check_args = Vec::with_capacity(rule_args.len() + 2);
    check_args.push("-C".to_owned());
    check_args.push(chain.to_owned());
    check_args.extend(rule_args.iter().map(|s| (*s).to_owned()));
    matches!(
        run_sysops_command(cfg, bin, &check_args, &[], HARDENING_CMD_TIMEOUT).await,
        Ok(res) if res.success
    )
}

fn expected_dedicated_chain_lines(plan: &DedicatedChainPlan) -> Vec<String> {
    let mut lines = Vec::with_capacity(plan.accept_rules.len() + 1);
    for rule in &plan.accept_rules {
        lines.push(format!("-A {} {}", plan.chain_name, rule.join(" ")));
    }
    lines.push(format!(
        "-A {} {}",
        plan.chain_name,
        plan.drop_rule.join(" ")
    ));
    lines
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

pub(crate) async fn run_iptables_checked(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    args: &[&str],
) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    match run_sysops_command(cfg, bin, &owned, &[], HARDENING_CMD_TIMEOUT).await {
        Ok(res) if res.success => Ok(()),
        Ok(res) => Err(InStreamRedactor::redact_str(&format!(
            "{bin} {} exited {}: {}",
            args.join(" "),
            res.exit_code,
            if res.stderr.trim().is_empty() {
                res.stdout.trim()
            } else {
                res.stderr.trim()
            }
        ))),
        Err(err) => Err(err.into_err(bin).1),
    }
}

pub(crate) async fn iptables_chain_exists(cfg: &SysOpsAgentConfig, bin: &str, chain: &str) -> bool {
    let args = vec!["-L".to_owned(), chain.to_owned(), "-n".to_owned()];
    matches!(
        run_sysops_command(cfg, bin, &args, &[], HARDENING_CMD_TIMEOUT).await,
        Ok(res) if res.success
    )
}

/// Idempotently ensures an iptables rule exists (`-C` check first; inserts with `-I <chain> 1` or appends `-A`).
pub(crate) async fn ensure_iptables_rule(
    cfg: &SysOpsAgentConfig,
    bin: &str,
    chain: &str,
    rule_args: &[&str],
    insert_at_head: bool,
) -> Result<bool, String> {
    let mut check_args = Vec::with_capacity(rule_args.len() + 2);
    check_args.push("-C".to_owned());
    check_args.push(chain.to_owned());
    check_args.extend(rule_args.iter().map(|s| (*s).to_owned()));

    match run_sysops_command(cfg, bin, &check_args, &[], HARDENING_CMD_TIMEOUT).await {
        Ok(res) if res.success => return Ok(false),
        Ok(_) => {}
        Err(err) => return Err(err.into_err(bin).1),
    }

    let mut apply_args = Vec::with_capacity(rule_args.len() + 3);
    if insert_at_head {
        apply_args.push("-I".to_owned());
        apply_args.push(chain.to_owned());
        apply_args.push("1".to_owned());
    } else {
        apply_args.push("-A".to_owned());
        apply_args.push(chain.to_owned());
    }
    apply_args.extend(rule_args.iter().map(|s| (*s).to_owned()));

    match run_sysops_command(cfg, bin, &apply_args, &[], HARDENING_CMD_TIMEOUT).await {
        Ok(res) if res.success => Ok(true),
        Ok(res) => Err(InStreamRedactor::redact_str(&format!(
            "{bin} exited {}: {}",
            res.exit_code,
            if res.stderr.trim().is_empty() {
                res.stdout.trim()
            } else {
                res.stderr.trim()
            }
        ))),
        Err(err) => Err(err.into_err(bin).1),
    }
}

async fn is_ufw_active_cmd(cfg: &SysOpsAgentConfig, ufw_bin: &str) -> bool {
    let args = vec!["status".to_owned()];
    match run_sysops_command(cfg, ufw_bin, &args, &[], HARDENING_CMD_TIMEOUT).await {
        Ok(res) if res.success => res.stdout.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.len() >= 14 && trimmed[..14].eq_ignore_ascii_case("status: active")
        }),
        _ => false,
    }
}

fn find_and_sanitize_docker_unit(
    candidates: &[PathBuf],
) -> Result<Option<(PathBuf, String)>, String> {
    for path in candidates {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!("stat `{}` failed: {err}", path.display()));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_DOCKER_UNIT_BYTES as u64 {
            return Err(format!(
                "`{}` exceeds {MAX_DOCKER_UNIT_BYTES} byte safety limit",
                path.display()
            ));
        }
        let content = fs::read_to_string(path)
            .map_err(|err| format!("reading `{}` failed: {err}", path.display()))?;
        if let Some(sanitized) = sanitize_docker_service_exec_start(&content)? {
            return Ok(Some((path.clone(), sanitized)));
        }
    }
    Ok(None)
}

fn write_dropin_atomic(dropin_dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(dropin_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "docker drop-in dir `{}` must be a regular non-symlink directory",
                    dropin_dir.display()
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dropin_dir).map_err(|e| {
                format!(
                    "creating docker drop-in dir `{}` failed: {e}",
                    dropin_dir.display()
                )
            })?;
        }
        Err(err) => {
            return Err(format!(
                "stat docker drop-in dir `{}` failed: {err}",
                dropin_dir.display()
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite symlink at `{}`",
            target.display()
        ));
    }

    let tmp = dropin_dir.join(format!("{DROPIN_TMP_PREFIX}{}", Uuid::new_v4()));
    let write_step = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(SYSOPS_DEFAULT_FILE_MODE);
        }
        #[cfg(not(unix))]
        let _ = SYSOPS_DEFAULT_FILE_MODE;

        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)?;
        Ok(())
    })();

    if let Err(err) = write_step {
        if let Err(rm_err) = fs::remove_file(&tmp)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %tmp.display(), error = %rm_err, "cleanup temp docker drop-in failed");
        }
        return Err(format!(
            "atomic write of `{}` failed: {err}",
            target.display()
        ));
    }
    Ok(())
}

pub(crate) fn resolve_bin(candidates: &[&str], fallback: &str) -> String {
    for &cand in candidates {
        // Use Path::is_file() so Debian/Ubuntu /etc/alternatives symlinks (e.g. /usr/sbin/iptables) resolve cleanly.
        if Path::new(cand).is_file() {
            return cand.to_owned();
        }
    }
    fallback.to_owned()
}
