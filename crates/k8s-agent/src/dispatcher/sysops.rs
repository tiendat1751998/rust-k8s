//! Host inspection, SysOps, Nginx/Certbot, scripts, PTY, baseline, K8s rescue/relay, and token rotation dispatch.

#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;
use std::sync::Arc;

use common::{
    AgentCommand, AgentResponse, ErrorCode, K8sRemediationAction, NodeLeaseCapability, TunnelFrame,
};
use tokio::sync::mpsc;

use crate::baseline;
use crate::host_ops;
#[cfg(any(test, feature = "test-support"))]
use crate::k8s_relay::{K8sRelayConfig, K8sRelayProxy};
use crate::pty_session::{self, PtyOpenOpts};
use crate::rpc_auth::RpcExecutionContext;
use crate::stream_dispatcher::StreamRegistry;
#[cfg(any(test, feature = "test-support"))]
use crate::sysops::SysOpsBinOverrides;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    /// Overrides the Kubernetes API relay configuration (used by isolated integration tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_k8s_relay_config(mut self, relay_cfg: K8sRelayConfig) -> Self {
        self.k8s_relay = K8sRelayProxy::new(relay_cfg);
        self
    }

    /// Overrides CLI binaries used by [`HostSysOpsService`](crate::sysops::HostSysOpsService) in isolated tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_sysops_bin_overrides(mut self, overrides: SysOpsBinOverrides) -> Self {
        self.sysops.set_bin_overrides(overrides);
        self
    }

    /// Overrides Certbot binary & live cert dir for isolated TLS issuance tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_certbot_override(mut self, bin: Option<String>, live_dir: Option<PathBuf>) -> Self {
        self.sysops.set_certbot_override(bin, live_dir);
        self
    }

    /// Overrides diagnostics root paths, loopback probe test mode, and CLI binaries for isolated tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_diagnostics_overrides(
        mut self,
        etc_root: Option<PathBuf>,
        allow_loopback_net_probe: bool,
        journalctl_bin: Option<String>,
        systemctl_bin: Option<String>,
        sysctl_bin: Option<String>,
    ) -> Self {
        if let Some(etc) = etc_root {
            self.diagnostics.set_etc_root(etc);
        }
        self.diagnostics
            .set_allow_loopback_net_probe(allow_loopback_net_probe);
        if journalctl_bin.is_some() {
            self.diagnostics.set_journalctl_override(journalctl_bin);
        }
        if systemctl_bin.is_some() {
            self.diagnostics.set_systemctl_override(systemctl_bin);
        }
        if sysctl_bin.is_some() {
            self.diagnostics.set_sysctl_override(sysctl_bin);
        }
        self
    }

    pub(super) async fn try_dispatch_sysops(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
        outbound: &mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> DispatchOutcome {
        let (docker_available, swarm_active) = self.docker.status();
        let resp = match cmd {
            AgentCommand::InspectHost {} => {
                host_ops::inspect_host(
                    self.hostname.clone(),
                    self.proc_root.clone(),
                    self.os_release_path.clone(),
                    self.started_at,
                    docker_available,
                    swarm_active,
                    self.host_shell_enabled,
                )
                .await
            }
            AgentCommand::ReadJournal { unit, lines } => {
                host_ops::read_journal_with_allowlist(&unit, lines, &self.allowed_systemd_units)
                    .await
            }
            AgentCommand::SystemdOp { unit, action } => {
                host_ops::systemd_op_with_allowlist_and_lease(
                    &unit,
                    action,
                    &self.allowed_systemd_units,
                    exec_ctx.has_capability(NodeLeaseCapability::SystemdMutate),
                )
                .await
            }
            AgentCommand::ListHostDisks {} => {
                host_ops::list_host_disks(self.proc_root.clone()).await
            }
            AgentCommand::ListHostProcesses { limit } => {
                host_ops::list_host_processes(self.proc_root.clone(), self.os_page_size, limit)
                    .await
            }
            AgentCommand::OpenHostPty { cols, rows } => {
                #[cfg(any(test, feature = "test-support"))]
                let cmd_override = self.pty_command_override.as_ref();
                #[cfg(not(any(test, feature = "test-support")))]
                let cmd_override = None;
                pty_session::open_host_pty(
                    stream_id,
                    PtyOpenOpts {
                        host_shell_enabled: self.host_shell_enabled
                            || exec_ctx.has_capability(NodeLeaseCapability::HostPty),
                        cols,
                        rows,
                        max_duration: self.pty_max_duration,
                        cmd_override,
                    },
                    outbound.clone(),
                    streams,
                )
                .await
            }
            AgentCommand::K8sApiProxy(req) => {
                self.k8s_relay
                    .execute_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::K8sLocalRelay),
                    )
                    .await
            }
            AgentCommand::CaptureHostBaseline(req) => {
                #[cfg(any(test, feature = "test-support"))]
                let systemctl_override = self.systemctl_override.as_deref();
                #[cfg(not(any(test, feature = "test-support")))]
                let systemctl_override: Option<&str> = None;
                match systemctl_override {
                    #[cfg(any(test, feature = "test-support"))]
                    Some(bin) => {
                        baseline::capture_host_baseline_with_systemctl_override(
                            req,
                            self.proc_root.clone(),
                            self.root_mount.clone(),
                            &self.allowed_systemd_units,
                            &self.docker,
                            Some(bin),
                        )
                        .await
                    }
                    _ => {
                        baseline::capture_host_baseline(
                            req,
                            self.proc_root.clone(),
                            self.root_mount.clone(),
                            &self.allowed_systemd_units,
                            &self.docker,
                        )
                        .await
                    }
                }
            }
            AgentCommand::RotateAgentToken(req) => self.live_token.rotate_command(req).await,
            AgentCommand::InspectK8sNodeHealth(req) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    let mut effective = self.k8s_rescue_overrides.clone().unwrap_or_default();
                    if effective.systemctl_bin.is_none() {
                        effective.systemctl_bin = self.systemctl_override.clone();
                    }
                    crate::k8s_rescue::inspect_k8s_node_health_with_overrides(
                        req,
                        &self.proc_root,
                        &self.root_mount,
                        &self.k8s_rescue,
                        Some(&effective),
                    )
                    .await
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    crate::k8s_rescue::inspect_k8s_node_health(
                        req,
                        &self.proc_root,
                        &self.root_mount,
                        &self.k8s_rescue,
                    )
                    .await
                }
            }
            AgentCommand::RemediateK8sNode(req) => {
                let Ok(_remediate_permit) = Arc::clone(&self.k8s_remediate_sem).try_acquire_owned()
                else {
                    return DispatchOutcome::handled(AgentResponse::Error {
                        code: ErrorCode::Conflict,
                        message: "another Kubernetes node remediation is already in progress"
                            .to_owned(),
                    });
                };
                let is_etcd_repair =
                    matches!(req.action, K8sRemediationAction::RepairEtcdDataDir { .. });
                let lease_granted =
                    exec_ctx.has_capability(NodeLeaseCapability::K8sControlPlaneRescue);
                #[cfg(any(test, feature = "test-support"))]
                let rem_resp = {
                    let mut effective = self.k8s_rescue_overrides.clone().unwrap_or_default();
                    if effective.systemctl_bin.is_none() {
                        effective.systemctl_bin = self.systemctl_override.clone();
                    }
                    crate::k8s_rescue::remediate_k8s_node_with_overrides_and_lease(
                        req,
                        &self.k8s_rescue,
                        &self.allowed_systemd_units,
                        Some(&effective),
                        lease_granted,
                        Some(&self.state_dir),
                        Some(&self.admin_kubeconfig_path),
                    )
                    .await
                };
                #[cfg(not(any(test, feature = "test-support")))]
                let rem_resp = crate::k8s_rescue::remediate_k8s_node_with_lease(
                    req,
                    &self.k8s_rescue,
                    &self.allowed_systemd_units,
                    lease_granted,
                    &self.state_dir,
                    &self.admin_kubeconfig_path,
                )
                .await;
                if is_etcd_repair && matches!(rem_resp, AgentResponse::K8sNodeRemediation(_)) {
                    self.telemetry.trigger_discovery_refresh();
                }
                rem_resp
            }
            AgentCommand::InspectHostDeepTelemetry(req) => {
                crate::host_telemetry::inspect_host_deep_telemetry(
                    req,
                    self.proc_root.clone(),
                    self.os_release_path.clone(),
                    self.os_page_size,
                    &self.docker,
                    &self.prev_proc_sample,
                    &self.net_mount_limiter,
                )
                .await
            }
            AgentCommand::ListSystemdUnits(req) => {
                crate::systemd_units::list_systemd_units(req, &self.allowed_systemd_units).await
            }
            AgentCommand::InspectK8sClusterDiscovery(req) => {
                crate::k8s_discovery::inspect_k8s_cluster_discovery(req, &self.hostname).await
            }
            AgentCommand::RunHostScript(req) => {
                self.script_runner
                    .run_script_with_lease(
                        req,
                        streams.session_token(),
                        exec_ctx.has_capability(NodeLeaseCapability::ScriptRunner),
                    )
                    .await
            }
            AgentCommand::CancelScriptRun { run_id } => self.script_runner.cancel_run(run_id),
            AgentCommand::SignalHostProcess(req) => self.sysops.signal_process(req).await,
            AgentCommand::InspectHostFirewall(req) => self.sysops.inspect_firewall(req).await,
            AgentCommand::AddFirewallRule(req) => {
                self.sysops
                    .add_firewall_rule_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening),
                    )
                    .await
            }
            AgentCommand::DeleteFirewallRule(req) => {
                self.sysops
                    .delete_firewall_rule_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening),
                    )
                    .await
            }
            AgentCommand::ListHostPackages(req) => {
                let apt_lease = exec_ctx.has_capability(NodeLeaseCapability::SystemdMutate)
                    || exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening);
                self.sysops.list_packages_with_lease(req, apt_lease).await
            }
            AgentCommand::RefreshAptIndex(req) => {
                let apt_lease = exec_ctx.has_capability(NodeLeaseCapability::SystemdMutate)
                    || exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening);
                self.sysops
                    .refresh_apt_index_with_lease(req, apt_lease)
                    .await
            }
            AgentCommand::UpgradeHostPackages(req) => {
                let apt_lease = exec_ctx.has_capability(NodeLeaseCapability::SystemdMutate)
                    || exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening);
                self.sysops
                    .upgrade_packages_with_lease(req, apt_lease)
                    .await
            }
            AgentCommand::ListHostSchedules(req) => self.sysops.list_schedules(req).await,
            AgentCommand::UpsertManagedCronJob(req) => self.sysops.upsert_managed_cron(req).await,
            AgentCommand::DeleteManagedCronJob(req) => self.sysops.delete_managed_cron(req).await,
            AgentCommand::InspectHostNginx(req) => self.sysops.inspect_nginx(req).await,
            AgentCommand::ReadHostNginxVhost(req) => self.sysops.read_nginx_vhost(req).await,
            AgentCommand::ApplyHostNginxVhost(req) => self.sysops.apply_nginx_vhost(req).await,
            AgentCommand::DeleteHostNginxVhost(req) => self.sysops.delete_nginx_vhost(req).await,
            AgentCommand::IssueNginxTlsCert(req) => {
                self.sysops
                    .issue_nginx_tls_cert_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::CertbotIssue),
                    )
                    .await
            }
            AgentCommand::InspectHostNginxTraffic(req) => {
                self.sysops.inspect_nginx_traffic(req).await
            }
            AgentCommand::QueryHostNginxLogs(req) => self.sysops.query_nginx_logs(req).await,
            AgentCommand::RunNodeNetProbe(req) => self.diagnostics.run_net_probe(req).await,
            AgentCommand::InspectTcpSocketSummary => self.diagnostics.inspect_tcp_sockets().await,
            AgentCommand::ReadKernelAndPriorityJournal(req) => {
                self.diagnostics.read_kernel_and_priority_journal(req).await
            }
            AgentCommand::InspectSysctl(req) => {
                self.diagnostics
                    .inspect_sysctl_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::SysctlWrite),
                    )
                    .await
            }
            AgentCommand::ApplySysctlDropIn(req) => {
                self.diagnostics
                    .apply_sysctl_dropin_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::SysctlWrite),
                    )
                    .await
            }
            AgentCommand::AuditHostSshAndUsers => self.diagnostics.audit_ssh_and_users().await,
            AgentCommand::ApplyHostSecurityHardening(req) => {
                let dry_run = req.dry_run;
                let res = self
                    .sysops
                    .apply_host_security_hardening(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening),
                        swarm_active,
                    )
                    .await;
                if !dry_run && matches!(res, AgentResponse::HostSecurityHardeningResult(_)) {
                    self.telemetry.trigger_discovery_refresh();
                }
                res
            }
            AgentCommand::ScanHostSecOpsPosture(_) => {
                self.sysops
                    .scan_host_secops_posture(&self.docker, self.diagnostics.etc_root())
                    .await
            }
            AgentCommand::InspectAuthIntrusionRadar(req) => {
                #[cfg(any(test, feature = "test-support"))]
                let journal_override = self.journalctl_override.as_deref();
                #[cfg(not(any(test, feature = "test-support")))]
                let journal_override: Option<&str> = None;
                self.sysops
                    .inspect_auth_intrusion_radar(
                        req,
                        self.diagnostics.etc_root(),
                        journal_override,
                    )
                    .await
            }
            AgentCommand::MutateHostIpBanlist(req) => {
                let res = self
                    .sysops
                    .mutate_host_ip_banlist_with_lease(
                        req,
                        exec_ctx.has_capability(NodeLeaseCapability::FirewallAndHardening),
                    )
                    .await;
                if matches!(res, AgentResponse::HostIpBanlistMutated(_)) {
                    self.telemetry.trigger_discovery_refresh();
                }
                res
            }
            AgentCommand::InspectDockerRegistryV2(req) => self.registry_v2.inspect(req).await,
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::{AgentDispatcher, CommandHandler};
    use crate::config::AgentConfig;
    use common::{
        AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, ErrorCode,
        PolicyId, SecretRefName,
    };
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn dispatcher_handles_inspect_and_enforces_command_guards() {
        let synthetic_token = format!("{}_{}_00", "k8sa", uuid::Uuid::new_v4());
        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", synthetic_token.as_str()),
            ("AGENT_HOSTNAME", "edge-test-01"),
        ])
        .unwrap();
        let dispatcher = AgentDispatcher::from_config(&cfg);
        let (tx, _rx) = mpsc::channel(4);

        let ok = dispatcher
            .handle_command(0, AgentCommand::InspectHost {}, tx.clone())
            .await;
        match ok {
            AgentResponse::HostInspect(info) => {
                assert_eq!(info.hostname, "edge-test-01");
                assert!(!info.host_shell_enabled);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let logs = dispatcher
            .handle_command(
                0,
                AgentCommand::QueryLogs {
                    source: None,
                    query: None,
                    limit: 10,
                    since: None,
                    until: None,
                    include_rotated: false,
                },
                tx.clone(),
            )
            .await;
        assert!(matches!(logs, AgentResponse::LogQueryResult { .. }));

        let bad_backup = dispatcher
            .handle_command(
                0,
                AgentCommand::RunBackup {
                    run_id: BackupRunId::new_v4(),
                    policy_id: PolicyId::new_v4(),
                    driver: BackupDriver::Postgres,
                    target_path_or_db: "db".into(),
                    secret_ref: SecretRefName::parse("env:BK_KEY").unwrap(),
                    x25519_public_key: "pub".into(),
                    dest_kind: BackupDestKind::LocalNfs,
                    dest_uri: "/backups".into(),
                    bwlimit_kbps: None,
                    timeout_secs: None,
                    driver_options: Default::default(),
                },
                tx.clone(),
            )
            .await;
        assert!(matches!(
            bad_backup,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));

        for (driver, target) in [
            (BackupDriver::Mysql, "db"),
            (BackupDriver::Mongodb, "db"),
            (BackupDriver::Valkey, "/var/lib/valkey/dump.rdb"),
        ] {
            let wired_resp = dispatcher
                .handle_command(
                    0,
                    AgentCommand::RunBackup {
                        run_id: BackupRunId::new_v4(),
                        policy_id: PolicyId::new_v4(),
                        driver,
                        target_path_or_db: target.into(),
                        secret_ref: SecretRefName::parse("env:BK_KEY").unwrap(),
                        x25519_public_key: "11".repeat(32),
                        dest_kind: BackupDestKind::LocalNfs,
                        dest_uri: "/backups".into(),
                        bwlimit_kbps: None,
                        timeout_secs: None,
                        driver_options: Default::default(),
                    },
                    tx.clone(),
                )
                .await;
            match wired_resp {
                AgentResponse::Error { code, message } => {
                    assert!(
                        !message.contains("Wave 6B/6C"),
                        "driver {driver:?} must no longer return pending Wave 6B/6C: {message}"
                    );
                    assert!(matches!(
                        code,
                        ErrorCode::InvalidInput | ErrorCode::Forbidden
                    ));
                }
                other => panic!("expected error for missing secret/roots, got {other:?}"),
            }
        }

        let pty_disabled = dispatcher
            .handle_command(0, AgentCommand::OpenHostPty { cols: 80, rows: 24 }, tx)
            .await;
        assert!(matches!(
            pty_disabled,
            AgentResponse::Error {
                code: ErrorCode::HostShellDisabled,
                ..
            }
        ));
    }
}
