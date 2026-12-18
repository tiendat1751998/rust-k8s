//! Stage 9 M9.3 Zero-SSH Host Diagnostics facade (`HostDiagnosticsService`).

pub mod journal_ext;
pub mod net_probe;
pub mod proc_sockets;
pub mod ssh_posture;
pub mod sysctl;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{
    AgentResponse, ApplySysctlDropInRequest, InspectSysctlRequest, KernelPriorityJournalRequest,
    NetProbeRequest,
};
use tokio::sync::Semaphore;

use crate::config::sysops::NET_PROBE_CONCURRENCY;
use crate::config::{AgentConfig, SysOpsAgentConfig};

const DEFAULT_ETC_ROOT: &str = "/etc";

/// Cohesive edge-agent service for Stage 9 M9.3 zero-SSH host diagnostics.
#[derive(Clone)]
pub struct HostDiagnosticsService {
    proc_root: PathBuf,
    etc_root: PathBuf,
    sysops_cfg: SysOpsAgentConfig,
    agent_metrics_port: u16,
    net_probe_sem: Arc<Semaphore>,
    sysctl_sem: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    allow_loopback_net_probe: bool,
    #[cfg(any(test, feature = "test-support"))]
    journalctl_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    systemctl_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    sysctl_override: Option<String>,
}

impl HostDiagnosticsService {
    pub fn from_agent_config(config: &AgentConfig) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        let systemctl_override = config.sysops.bin_overrides.systemctl_bin.clone();
        #[cfg(any(test, feature = "test-support"))]
        let sysctl_override = config.sysops.bin_overrides.sysctl_bin.clone();
        Self {
            proc_root: config.proc_root.clone(),
            etc_root: PathBuf::from(DEFAULT_ETC_ROOT),
            sysops_cfg: config.sysops.clone(),
            agent_metrics_port: config.health_bind.port(),
            net_probe_sem: Arc::new(Semaphore::new(NET_PROBE_CONCURRENCY)),
            sysctl_sem: Arc::new(Semaphore::new(1)),
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_net_probe: false,
            #[cfg(any(test, feature = "test-support"))]
            journalctl_override: None,
            #[cfg(any(test, feature = "test-support"))]
            systemctl_override,
            #[cfg(any(test, feature = "test-support"))]
            sysctl_override,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_etc_root(&mut self, etc_root: PathBuf) {
        self.etc_root = etc_root;
    }

    pub(crate) fn etc_root(&self) -> &Path {
        &self.etc_root
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_allow_loopback_net_probe(&mut self, allow: bool) {
        self.allow_loopback_net_probe = allow;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_journalctl_override(&mut self, bin: Option<String>) {
        self.journalctl_override = bin;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_systemctl_override(&mut self, bin: Option<String>) {
        self.systemctl_override = bin;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_sysctl_override(&mut self, bin: Option<String>) {
        self.sysctl_override = bin;
    }

    pub async fn run_net_probe(&self, req: NetProbeRequest) -> AgentResponse {
        let ctx = net_probe::NetProbeContext {
            sem: &self.net_probe_sem,
            agent_metrics_port: self.agent_metrics_port,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_for_test: self.allow_loopback_net_probe,
        };
        net_probe::run_node_net_probe(&ctx, req).await
    }

    pub async fn inspect_tcp_sockets(&self) -> AgentResponse {
        proc_sockets::inspect_tcp_socket_summary(&self.proc_root).await
    }

    pub async fn read_kernel_and_priority_journal(
        &self,
        req: KernelPriorityJournalRequest,
    ) -> AgentResponse {
        #[cfg(any(test, feature = "test-support"))]
        let bin = self.journalctl_override.as_deref().unwrap_or("journalctl");
        #[cfg(not(any(test, feature = "test-support")))]
        let bin = "journalctl";
        journal_ext::read_kernel_and_priority_journal(&self.sysops_cfg, req, bin).await
    }

    pub async fn inspect_sysctl(&self, req: InspectSysctlRequest) -> AgentResponse {
        self.inspect_sysctl_with_lease(req, false).await
    }

    pub async fn inspect_sysctl_with_lease(
        &self,
        req: InspectSysctlRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        sysctl::inspect_sysctl_with_lease(&self.proc_root, &self.sysops_cfg, req, lease_granted)
            .await
    }

    pub async fn apply_sysctl_dropin(&self, req: ApplySysctlDropInRequest) -> AgentResponse {
        self.apply_sysctl_dropin_with_lease(req, false).await
    }

    pub async fn apply_sysctl_dropin_with_lease(
        &self,
        req: ApplySysctlDropInRequest,
        lease_granted: bool,
    ) -> AgentResponse {
        #[cfg(any(test, feature = "test-support"))]
        let bin = self.sysctl_override.as_deref().unwrap_or("sysctl");
        #[cfg(not(any(test, feature = "test-support")))]
        let bin = "sysctl";
        sysctl::apply_sysctl_dropin_with_lease(
            &self.proc_root,
            &self.sysops_cfg,
            &self.sysctl_sem,
            req,
            bin,
            lease_granted,
        )
        .await
    }

    pub async fn audit_ssh_and_users(&self) -> AgentResponse {
        #[cfg(any(test, feature = "test-support"))]
        let bin = self.systemctl_override.as_deref().unwrap_or("systemctl");
        #[cfg(not(any(test, feature = "test-support")))]
        let bin = "systemctl";
        ssh_posture::audit_host_ssh_and_users(&self.etc_root, &self.sysops_cfg, bin).await
    }
}
