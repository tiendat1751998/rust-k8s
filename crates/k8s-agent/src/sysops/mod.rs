//! Stage 5 M2 Linux System Ops facade (`HostSysOpsService`) and shell-free bounded subprocess runner.

pub mod certbot;
pub mod firewall;
pub mod hardening;
pub mod hardening_policy;
pub mod ip_banlist;
pub mod nginx;
pub mod nginx_dns;
mod nginx_fs;
mod nginx_log_parser;
pub mod nginx_parse;
pub mod nginx_traffic;
pub mod packages;
pub mod process;
pub mod schedules;
pub mod secops_scan;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::{
    AddFirewallRuleRequest, AgentResponse, ApplyHostNginxVhostRequest, DeleteFirewallRuleRequest,
    DeleteHostNginxVhostRequest, DeleteManagedCronJobRequest, ErrorCode,
    HostSecurityHardeningRequest, InStreamRedactor, InspectAuthIntrusionRadarRequest,
    InspectHostFirewallRequest, InspectHostNginxRequest, InspectHostNginxTrafficRequest,
    IssueNginxTlsCertRequest, ListHostPackagesRequest, ListHostSchedulesRequest,
    MAX_SYSOPS_OUTPUT_BYTES, MutateHostIpBanlistRequest, QueryHostNginxLogsRequest,
    ReadHostNginxVhostRequest, RefreshAptIndexRequest, SignalHostProcessRequest,
    UpgradeHostPackagesRequest, UpsertManagedCronJobRequest,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[cfg(any(test, feature = "test-support"))]
pub use crate::config::SysOpsBinOverrides;
use crate::config::sysops::SYSOPS_SAFE_LC_ALL;
#[cfg(unix)]
use crate::config::sysops::SYSOPS_SAFE_PATH_UNIX;
use crate::config::{AgentConfig, SysOpsAgentConfig};
use crate::docker_ops::DockerOps;
use crate::process_guard::StreamEmitter;

const MAX_ERR_DETAIL_BYTES: usize = 1024;

/// Cohesive edge-agent SysOps service coordinating feature gates and per-subsystem concurrency locks.
#[derive(Clone)]
pub struct HostSysOpsService {
    pub(crate) cfg: SysOpsAgentConfig,
    pub(crate) proc_root: PathBuf,
    pub(crate) root_mount: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) control_plane_url: String,
    pub(crate) allow_host_hardening: bool,
    pub(crate) apt_sem: Arc<Semaphore>,
    pub(crate) nginx_sem: Arc<Semaphore>,
    pub(crate) ufw_sem: Arc<Semaphore>,
    pub(crate) cron_sem: Arc<Semaphore>,
}

impl HostSysOpsService {
    pub fn from_agent_config(config: &AgentConfig) -> Self {
        Self {
            cfg: config.sysops.clone(),
            proc_root: config.proc_root.clone(),
            root_mount: config.root_mount.clone(),
            state_dir: config.zero_ssh.state_dir.clone(),
            control_plane_url: config.control_plane_url.clone(),
            allow_host_hardening: config.zero_ssh.allow_host_hardening,
            apt_sem: Arc::new(Semaphore::new(1)),
            nginx_sem: Arc::new(Semaphore::new(1)),
            ufw_sem: Arc::new(Semaphore::new(1)),
            cron_sem: Arc::new(Semaphore::new(1)),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_bin_overrides(&mut self, overrides: SysOpsBinOverrides) {
        self.cfg.bin_overrides = overrides;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_certbot_override(&mut self, bin: Option<String>, live_dir: Option<PathBuf>) {
        self.cfg.certbot_bin_override = bin;
        self.cfg.certbot_live_dir_override = live_dir;
    }

    pub async fn signal_process(&self, req: SignalHostProcessRequest) -> AgentResponse {
        if !self.cfg.allow_signal {
            return disabled_err("process signaling");
        }
        process::signal_host_process(&self.proc_root, req).await
    }

    pub async fn inspect_firewall(&self, _req: InspectHostFirewallRequest) -> AgentResponse {
        if !self.cfg.allow_firewall {
            return disabled_err("firewall");
        }
        firewall::inspect_host_firewall(&self.cfg).await
    }

    pub async fn add_firewall_rule(&self, req: AddFirewallRuleRequest) -> AgentResponse {
        self.add_firewall_rule_with_lease(req, false).await
    }

    pub async fn add_firewall_rule_with_lease(
        &self,
        req: AddFirewallRuleRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_firewall && !lease_granted {
            return disabled_err("firewall");
        }
        firewall::add_firewall_rule(&self.cfg, &self.ufw_sem, req).await
    }

    pub async fn delete_firewall_rule(&self, req: DeleteFirewallRuleRequest) -> AgentResponse {
        self.delete_firewall_rule_with_lease(req, false).await
    }

    pub async fn delete_firewall_rule_with_lease(
        &self,
        req: DeleteFirewallRuleRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_firewall && !lease_granted {
            return disabled_err("firewall");
        }
        firewall::delete_firewall_rule(&self.cfg, &self.ufw_sem, req).await
    }

    pub async fn apply_host_security_hardening(
        &self,
        req: HostSecurityHardeningRequest,
        lease_granted: bool,
        swarm_active: bool,
    ) -> AgentResponse {
        hardening::apply_host_security_hardening(
            &self.cfg,
            &self.ufw_sem,
            req,
            self.allow_host_hardening,
            lease_granted,
            swarm_active,
            &self.state_dir,
        )
        .await
    }

    /// Re-applies any reboot-persisted `$AGENT_STATE_DIR/hardening_policy.json` on agent startup.
    /// Logs errors cleanly and NEVER panics or aborts daemon startup on missing/corrupt policy files.
    pub async fn reconcile_persisted_hardening_on_startup(&self, swarm_active: bool) {
        let paths = hardening::HardeningPaths::default_linux_with_state_dir(self.state_dir.clone());
        match self
            .reconcile_persisted_hardening_with_paths(swarm_active, &paths)
            .await
        {
            Ok(Some(report)) => {
                tracing::info!(
                    docker_tcp_2375_closed = report.docker_tcp_2375_closed,
                    redis_6379_restricted = report.redis_6379_restricted,
                    internal_services_locked_down = report.internal_services_locked_down,
                    k8s_control_ports_restricted = report.k8s_control_ports_restricted,
                    ssh_port_22_throttled = report.ssh_port_22_throttled,
                    policy_persisted = report.policy_persisted,
                    steps = report.steps.len(),
                    "reconciled persisted host hardening policy on startup"
                );
            }
            Ok(None) => {
                tracing::debug!(
                    state_dir = %self.state_dir.display(),
                    "no persisted host hardening policy found on startup"
                );
            }
            Err(err) => {
                tracing::error!(
                    state_dir = %self.state_dir.display(),
                    error = %err,
                    "failed reconciling persisted host hardening policy on startup; continuing boot"
                );
            }
        }
    }

    /// Parameterizable startup reconciliation entrypoint used in production and isolated tests.
    pub async fn reconcile_persisted_hardening_with_paths(
        &self,
        swarm_active: bool,
        paths: &hardening::HardeningPaths,
    ) -> Result<Option<common::HostSecurityHardeningReport>, String> {
        let Some(state_dir) = paths.state_dir.clone() else {
            return Ok(None);
        };
        let loaded = tokio::task::spawn_blocking(move || {
            hardening_policy::load_persisted_hardening_policy(&state_dir)
        })
        .await
        .map_err(|err| format!("hardening policy load task failed: {err}"))?
        .map_err(|err| format!("{err:#}"))?;

        let Some(policy) = loaded else {
            return Ok(None);
        };
        if !policy.any_enabled() {
            return Ok(None);
        }

        let req = policy.to_apply_request();
        match hardening::apply_host_security_hardening_with_paths(
            &self.cfg,
            &self.ufw_sem,
            req,
            true,
            true,
            swarm_active,
            paths,
        )
        .await
        {
            AgentResponse::HostSecurityHardeningResult(report) => Ok(Some(report)),
            AgentResponse::Error { code, message } => {
                Err(format!("reconciliation returned {code}: {message}"))
            }
            other => Err(format!("unexpected reconciliation response: {other:?}")),
        }
    }

    /// Runs a read-only host CIS/runtime SecOps posture scan across SSH, sysctl, FIM, firewall, APT, and Docker.
    pub async fn scan_host_secops_posture(
        &self,
        docker: &DockerOps,
        etc_root: &Path,
    ) -> AgentResponse {
        let paths = secops_scan::SecOpsScanPaths::from_agent_roots(
            self.proc_root.clone(),
            self.root_mount.clone(),
            etc_root.to_path_buf(),
            self.state_dir.clone(),
        );
        secops_scan::scan_host_secops_posture(&self.cfg, docker, &paths).await
    }

    /// Inspects SSH/PAM auth logs (`/var/log/auth.log`, `/var/log/secure`, bounded `journalctl` fallback).
    pub async fn inspect_auth_intrusion_radar(
        &self,
        req: InspectAuthIntrusionRadarRequest,
        etc_root: &Path,
        journalctl_override: Option<&str>,
    ) -> AgentResponse {
        let mut paths = secops_scan::SecOpsScanPaths::from_agent_roots(
            self.proc_root.clone(),
            self.root_mount.clone(),
            etc_root.to_path_buf(),
            self.state_dir.clone(),
        );
        paths.journalctl_bin = journalctl_override.map(str::to_owned);
        secops_scan::inspect_auth_intrusion_radar(&self.cfg, req, &paths).await
    }

    /// Mutates the reboot-persistent host IP quarantine chain (`K8SAGENTS_IP_BANLIST`) with fail-closed anti-lockout.
    pub async fn mutate_host_ip_banlist_with_lease(
        &self,
        req: MutateHostIpBanlistRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        let paths = ip_banlist::IpBanlistPaths::default_linux(
            self.state_dir.clone(),
            self.proc_root.clone(),
            self.control_plane_url.clone(),
        );
        ip_banlist::mutate_host_ip_banlist_with_paths(
            &self.cfg,
            &self.ufw_sem,
            req,
            self.allow_host_hardening,
            lease_granted,
            &paths,
        )
        .await
    }

    /// Re-applies any reboot-persisted `$AGENT_STATE_DIR/ip_banlist.json` on agent startup pre-tunnel.
    /// Logs errors cleanly and NEVER panics or aborts daemon startup on missing/corrupt banlist files.
    pub async fn reconcile_persisted_ip_banlist_on_startup(&self) {
        let paths = ip_banlist::IpBanlistPaths::default_linux(
            self.state_dir.clone(),
            self.proc_root.clone(),
            self.control_plane_url.clone(),
        );
        match self.reconcile_persisted_ip_banlist_with_paths(&paths).await {
            Ok(Some(active_count)) => {
                tracing::info!(
                    active_bans = active_count,
                    state_dir = %self.state_dir.display(),
                    "reconciled persisted host IP banlist on startup"
                );
            }
            Ok(None) => {
                tracing::debug!(
                    state_dir = %self.state_dir.display(),
                    "no persisted host IP banlist found on startup"
                );
            }
            Err(err) => {
                tracing::error!(
                    state_dir = %self.state_dir.display(),
                    error = %err,
                    "failed reconciling persisted host IP banlist on startup; continuing boot"
                );
            }
        }
    }

    /// Parameterizable IP banlist startup reconciliation entrypoint used in prod and isolated tests.
    pub async fn reconcile_persisted_ip_banlist_with_paths(
        &self,
        paths: &ip_banlist::IpBanlistPaths,
    ) -> Result<Option<usize>, String> {
        ip_banlist::reconcile_persisted_ip_banlist_with_paths(&self.cfg, &self.ufw_sem, paths).await
    }

    pub async fn list_packages(&self, req: ListHostPackagesRequest) -> AgentResponse {
        self.list_packages_with_lease(req, false).await
    }

    pub async fn list_packages_with_lease(
        &self,
        _req: ListHostPackagesRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_apt && !lease_granted {
            return disabled_err("apt packages");
        }
        packages::list_host_packages(&self.cfg).await
    }

    pub async fn refresh_apt_index(&self, req: RefreshAptIndexRequest) -> AgentResponse {
        self.refresh_apt_index_with_lease(req, false).await
    }

    pub async fn refresh_apt_index_with_lease(
        &self,
        _req: RefreshAptIndexRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_apt && !lease_granted {
            return disabled_err("apt packages");
        }
        packages::refresh_apt_index(&self.cfg, &self.apt_sem).await
    }

    pub async fn upgrade_packages(&self, req: UpgradeHostPackagesRequest) -> AgentResponse {
        self.upgrade_packages_with_lease(req, false).await
    }

    pub async fn upgrade_packages_with_lease(
        &self,
        req: UpgradeHostPackagesRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_apt && !lease_granted {
            return disabled_err("apt packages");
        }
        packages::upgrade_host_packages(&self.cfg, &self.apt_sem, req).await
    }

    pub async fn upgrade_packages_stream(
        &self,
        req: UpgradeHostPackagesRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        self.upgrade_packages_stream_with_lease(req, emitter, cancel, false)
            .await;
    }

    pub async fn upgrade_packages_stream_with_lease(
        &self,
        req: UpgradeHostPackagesRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
        lease_granted: bool,
    ) {
        if !self.cfg.allow_apt && !lease_granted {
            emitter
                .finish_error(
                    ErrorCode::Forbidden,
                    "host sysops `apt packages` is disabled (AGENT_ENABLE_SYSOPS is false)",
                )
                .await;
            return;
        }
        packages::upgrade_host_packages_stream(&self.cfg, &self.apt_sem, req, emitter, cancel)
            .await;
    }

    pub async fn list_schedules(&self, _req: ListHostSchedulesRequest) -> AgentResponse {
        if !self.cfg.allow_cron {
            return disabled_err("schedules");
        }
        schedules::list_host_schedules(&self.cfg).await
    }

    pub async fn upsert_managed_cron(&self, req: UpsertManagedCronJobRequest) -> AgentResponse {
        if !self.cfg.allow_cron {
            return disabled_err("schedules");
        }
        schedules::upsert_managed_cron(&self.cfg, &self.cron_sem, req).await
    }

    pub async fn delete_managed_cron(&self, req: DeleteManagedCronJobRequest) -> AgentResponse {
        if !self.cfg.allow_cron {
            return disabled_err("schedules");
        }
        schedules::delete_managed_cron(&self.cfg, &self.cron_sem, req).await
    }

    pub async fn inspect_nginx(&self, _req: InspectHostNginxRequest) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx::inspect_host_nginx(&self.cfg).await
    }

    pub async fn read_nginx_vhost(&self, req: ReadHostNginxVhostRequest) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx::read_host_nginx_vhost(&self.cfg, req).await
    }

    pub async fn apply_nginx_vhost(&self, req: ApplyHostNginxVhostRequest) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx::apply_host_nginx_vhost(&self.cfg, &self.nginx_sem, req).await
    }

    pub async fn delete_nginx_vhost(&self, req: DeleteHostNginxVhostRequest) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx::delete_host_nginx_vhost(&self.cfg, &self.nginx_sem, req).await
    }

    pub async fn issue_nginx_tls_cert(&self, req: IssueNginxTlsCertRequest) -> AgentResponse {
        self.issue_nginx_tls_cert_with_lease(req, false).await
    }

    pub async fn issue_nginx_tls_cert_with_lease(
        &self,
        req: IssueNginxTlsCertRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.allow_nginx && !lease_granted {
            return disabled_err("nginx");
        }
        certbot::issue_nginx_tls_cert_with_lease(&self.cfg, &self.nginx_sem, req, lease_granted)
            .await
    }

    pub async fn inspect_nginx_traffic(
        &self,
        req: InspectHostNginxTrafficRequest,
    ) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx_traffic::inspect_host_nginx_traffic(&self.cfg, req).await
    }

    pub async fn query_nginx_logs(&self, req: QueryHostNginxLogsRequest) -> AgentResponse {
        if !self.cfg.allow_nginx {
            return disabled_err("nginx");
        }
        nginx_traffic::query_host_nginx_logs(&self.cfg, req).await
    }
}

fn disabled_err(subsystem: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::Forbidden,
        message: format!("host sysops `{subsystem}` is disabled (AGENT_ENABLE_SYSOPS is false)"),
    }
}

pub(crate) fn busy_err(subsystem: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::Conflict,
        message: format!("another `{subsystem}` operation is already in progress on this host"),
    }
}

pub(crate) struct SysOpsCmdResult {
    pub exit_code: i32,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub(crate) enum SysOpsCmdError {
    NotFound(String),
    Timeout(Duration),
    Spawn(String),
}

impl SysOpsCmdError {
    pub(crate) fn into_err(self, program: &str) -> (ErrorCode, String) {
        match self {
            Self::NotFound(msg) => (ErrorCode::AgentUnreachable, msg),
            Self::Timeout(d) => (
                ErrorCode::UpstreamTimeout,
                format!("{program} timed out after {}s", d.as_secs()),
            ),
            Self::Spawn(msg) => (
                ErrorCode::InternalError,
                truncate_utf8_bytes(&msg, MAX_ERR_DETAIL_BYTES),
            ),
        }
    }

    pub(crate) fn into_response(self, program: &str) -> AgentResponse {
        let (code, message) = self.into_err(program);
        AgentResponse::Error { code, message }
    }
}

struct TaskAbortGuard<T>(Option<JoinHandle<T>>);

impl<T> TaskAbortGuard<T> {
    async fn join(&mut self) -> Option<T> {
        match self.0.take() {
            Some(handle) => handle.await.ok(),
            None => None,
        }
    }
}

impl<T> Drop for TaskAbortGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Runs a shell-free subprocess with `.env_clear()`, minimal safe PATH/LC_ALL, `.kill_on_drop(true)`,
/// bounded `AsyncReadExt::take(MAX_SYSOPS_OUTPUT_BYTES)` stdout/stderr capture, redaction, and explicit reaping on timeout.
pub(crate) async fn run_sysops_command(
    cfg: &SysOpsAgentConfig,
    program: &str,
    args: &[String],
    extra_env: &[(&str, &str)],
    timeout: Duration,
) -> Result<SysOpsCmdResult, SysOpsCmdError> {
    if timeout.is_zero() {
        return Err(SysOpsCmdError::Timeout(timeout));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("LC_ALL", SYSOPS_SAFE_LC_ALL)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        let _ = cfg;
        cmd.env("PATH", SYSOPS_SAFE_PATH_UNIX);
    }
    #[cfg(windows)]
    {
        cmd.env("SYSTEMROOT", &cfg.windows_system_root);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(SysOpsCmdError::NotFound(format!(
                "RUNTIME_UNAVAILABLE: {program} is not installed"
            )));
        }
        Err(err) => {
            return Err(SysOpsCmdError::Spawn(InStreamRedactor::redact_str(
                &format!("failed to spawn {program}: {err}"),
            )));
        }
    };

    let mut out_task = TaskAbortGuard(Some(tokio::spawn(read_capped_pipe(child.stdout.take()))));
    let mut err_task = TaskAbortGuard(Some(tokio::spawn(read_capped_pipe(child.stderr.take()))));

    let waited = tokio::time::timeout(timeout, async {
        let exit = child.wait().await?;
        let (out_bytes, out_trunc) = out_task.join().await.unwrap_or_default();
        let (err_bytes, err_trunc) = err_task.join().await.unwrap_or_default();
        Ok::<_, std::io::Error>((exit, out_bytes, out_trunc, err_bytes, err_trunc))
    })
    .await;

    let (exit, out_bytes, out_trunc, err_bytes, err_trunc) = match waited {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            return Err(SysOpsCmdError::Spawn(InStreamRedactor::redact_str(
                &format!("{program} wait failed: {err}"),
            )));
        }
        Err(_) => {
            drop((out_task, err_task));
            if let Err(err) = child.kill().await {
                tracing::debug!(program, error = %err, "kill timed-out sysops child failed");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(program, error = %err, "reap timed-out sysops child failed");
            }
            return Err(SysOpsCmdError::Timeout(timeout));
        }
    };

    let out_raw =
        InStreamRedactor::redact_str(&String::from_utf8_lossy(&out_bytes)).replace('\0', "");
    let err_raw =
        InStreamRedactor::redact_str(&String::from_utf8_lossy(&err_bytes)).replace('\0', "");
    let (stdout, out_redacted_trunc) = cap_utf8_str(&out_raw, MAX_SYSOPS_OUTPUT_BYTES);
    let (stderr, err_redacted_trunc) = cap_utf8_str(&err_raw, MAX_SYSOPS_OUTPUT_BYTES);

    Ok(SysOpsCmdResult {
        exit_code: exit.code().unwrap_or(-1),
        success: exit.success(),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc || out_redacted_trunc || err_redacted_trunc,
    })
}

pub(super) async fn read_capped_pipe<R: AsyncRead + Unpin>(pipe: Option<R>) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let cap = MAX_SYSOPS_OUTPUT_BYTES;
    let mut buf = Vec::with_capacity(4096);
    {
        let mut limited = (&mut reader).take(cap as u64 + 1);
        if let Err(err) = limited.read_to_end(&mut buf).await {
            tracing::debug!(error = %err, "sysops command pipe read failed");
        }
    }
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
        // Drain remaining output into a fixed scratch buffer so apt-get/dpkg never receives SIGPIPE.
        let mut discard = [0u8; 8192];
        loop {
            match reader.read(&mut discard).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    (buf, truncated)
}

pub(crate) fn combine_bounded_output(stdout: &str, stderr: &str) -> (String, bool) {
    let combined = match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.to_owned(),
        (true, false) => stderr.to_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    };
    cap_utf8_str(&combined, MAX_SYSOPS_OUTPUT_BYTES)
}

pub(crate) fn cap_utf8_str(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    (truncate_utf8_bytes(s, max_bytes), true)
}

pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

pub(crate) fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = InStreamRedactor::redact_str(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_bytes(cleaned.trim(), max_bytes)
}

#[cfg(unix)]
pub(crate) fn mode_from_u32(bits: u32) -> rustix::fs::Mode {
    use rustix::fs::Mode;
    let mut m = Mode::empty();
    for (flag, val) in [
        (Mode::RUSR, 0o0400),
        (Mode::WUSR, 0o0200),
        (Mode::XUSR, 0o0100),
        (Mode::RGRP, 0o0040),
        (Mode::WGRP, 0o0020),
        (Mode::XGRP, 0o0010),
        (Mode::ROTH, 0o0004),
        (Mode::WOTH, 0o0002),
        (Mode::XOTH, 0o0001),
    ] {
        if (bits & val) != 0 {
            m |= flag;
        }
    }
    m
}
