//! Closed `AgentResponse` RPC union and response payload validation.

use serde::{Deserialize, Serialize};

use crate::db_ops::{DbDumpChunkResult, DbDumpPreparedResult, DbInspectSnapshot, DbQueryOutput};
use crate::db_ops_ext::{
    DbActivityListResult, DbExplainResult, DbLocksResult, DbRestoreCommittedResult,
    DbRestoreStagedResult, DbSignalSessionResult, DbTableDetailResult, DbTablesListResult,
    RedisBrowseKeysResult, RedisDiagnosticsResult, RedisGetKeyResult, RedisMutateKeyResult,
};
use crate::devsecops::{AgentTokenRotatedAck, HostBaselineSnapshot};
use crate::docker_ops_contracts::{
    ComposeStackActionResult, CreateContainerResult, DockerContainerLiveStatsSnapshot,
    DockerNetworkDetailDto, DockerVolumeUsageReport, RecreateContainerResult,
};
use crate::docker_stacks::{
    DockerImageDto, DockerNetworkDto, DockerPruneReport, DockerStackInspectReport, DockerVolumeDto,
    validate_container_logs_response,
};
use crate::error::{DomainError, ErrorCode};
use crate::git_deploy::{GitDeployOutcome, GitDeployTeardownResult, GitManifestFetchedResult};
use crate::host_diagnostics::{
    ApplySysctlDropInResponse, DiskUsageResponse, HostSshPostureReport, InspectSysctlResponse,
    NetProbeResult, TcpSocketSummary,
};
use crate::host_files::{HostDirListing, HostFileChunk, HostFileWriteResult, HostFileWriteStaged};
use crate::host_files_ext::{
    ChmodHostPathResult, CopyHostPathResult, HostArchiveExtractedResult, HostArchiveResult,
    HostFileSearchResult, MoveHostPathResult,
};
use crate::host_hardening::HostSecurityHardeningReport;
use crate::host_telemetry::HostDeepTelemetrySnapshot;
use crate::k8s_discovery::K8sClusterDiscoverySnapshot;
use crate::k8s_relay::K8sApiProxyResponse;
use crate::k8s_rescue::{K8sNodeHealthSnapshot, K8sNodeRemediationResult};
use crate::log_archive::{LogArchiveManifestFrame, LogSourceInfoDto};
use crate::pg_ha::{PgReplicationSnapshot, PromotePgStandbyResult};
use crate::registry_v2::DockerRegistryV2Result;
use crate::script_runner::HostScriptOutcome;
use crate::secops::{
    AuthIntrusionRadarSnapshot, HostSecOpsPostureSnapshot, MutateHostIpBanlistResult,
};
use crate::swarm_ops::{
    MAX_SWARM_OPS_RESPONSE_FRAME_BYTES, MAX_SWARM_WARNING_LEN, MAX_SWARM_WARNINGS,
    ResolvedDockerVolumeMount, SwarmNodeAvailability, SwarmTaskSummary, validate_swarm_tasks,
};
use crate::sysops::{
    FirewallRuleMutated, HostFirewallSnapshot, HostNginxLogsResult, HostNginxSnapshot,
    HostNginxTrafficSnapshot, HostNginxVhostApplied, HostNginxVhostContent, HostNginxVhostDeleted,
    HostPackagesOpResult, HostPackagesSnapshot, HostProcessSignaled, HostSchedulesSnapshot,
    IssueNginxTlsCertResult, ManagedCronJobDto, NginxConfigTestFailed,
};
use crate::systemd_units::SystemdUnitsSnapshot;

use super::dtos::{
    BackupManifestInfo, DockerContainerInspect, DockerContainerSummary, HostDiskInfo,
    HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary, valid_docker_ident,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentResponse {
    CommandOk {
        message: Option<String>,
        detail: Option<serde_json::Value>,
    },
    HostInspect(HostInspectInfo),
    BackupManifest(BackupManifestInfo),
    StreamOpened {
        stream_id: u64,
    },
    LogQueryResult {
        items: Vec<LogBatchItem>,
        has_more: bool,
    },
    LogHistogramResult {
        buckets: Vec<LogHistogramBucket>,
    },
    LogSources {
        sources: Vec<LogSourceInfoDto>,
    },
    LogArchivesShipped {
        manifests: Vec<LogArchiveManifestFrame>,
    },
    DisksList {
        disks: Vec<HostDiskInfo>,
    },
    ProcessesList {
        processes: Vec<HostProcessInfo>,
    },
    ContainersList {
        docker_available: bool,
        swarm_active: bool,
        containers: Vec<DockerContainerSummary>,
    },
    ContainerInspect(DockerContainerInspect),
    SwarmServicesList {
        docker_available: bool,
        swarm_active: bool,
        services: Vec<SwarmServiceSummary>,
    },
    SwarmServiceInspect(SwarmServiceInspect),
    SwarmNodesList {
        docker_available: bool,
        swarm_active: bool,
        nodes: Vec<SwarmNodeSummary>,
    },
    DockerStackDeployed(DockerStackInspectReport),
    DockerStackInspected(DockerStackInspectReport),
    DockerStackRemoved {
        stack_name: String,
        removed_containers: u32,
        removed_networks: u32,
        removed_volumes: u32,
    },
    DockerVolumes {
        volumes: Vec<DockerVolumeDto>,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        total_count: u64,
    },
    DockerVolumeCreated(DockerVolumeDto),
    DockerVolumeRemoved {
        name: String,
    },
    DockerNetworks {
        networks: Vec<DockerNetworkDto>,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        total_count: u64,
    },
    DockerNetworkCreated(DockerNetworkDto),
    DockerNetworkRemoved {
        id_or_name: String,
    },
    DockerImages {
        images: Vec<DockerImageDto>,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        total_count: u64,
    },
    DockerImagePulled(DockerImageDto),
    DockerImageRemoved {
        image_id: String,
    },
    DockerPruned(DockerPruneReport),
    K8sApiProxied(K8sApiProxyResponse),
    HostBaseline(HostBaselineSnapshot),
    AgentTokenRotated(AgentTokenRotatedAck),
    PgReplication(PgReplicationSnapshot),
    PgStandbyPromoted(PromotePgStandbyResult),
    K8sNodeHealth(K8sNodeHealthSnapshot),
    K8sNodeRemediation(K8sNodeRemediationResult),
    HostDeepTelemetry(Box<HostDeepTelemetrySnapshot>),
    SystemdUnitsList(SystemdUnitsSnapshot),
    K8sClusterDiscovery(K8sClusterDiscoverySnapshot),
    ContainerLogs {
        container_id: String,
        lines: Vec<String>,
        truncated: bool,
    },
    HostDirListing(HostDirListing),
    HostFileChunk(HostFileChunk),
    HostFileWritten(HostFileWriteResult),
    HostFileWriteStaged(HostFileWriteStaged),
    HostScriptResult(HostScriptOutcome),
    HostProcessSignaled(HostProcessSignaled),
    HostFirewallSnapshot(HostFirewallSnapshot),
    FirewallRuleMutated(FirewallRuleMutated),
    HostPackagesSnapshot(HostPackagesSnapshot),
    HostPackagesOpResult(HostPackagesOpResult),
    HostSchedulesSnapshot(HostSchedulesSnapshot),
    ManagedCronJobDto(ManagedCronJobDto),
    HostNginxSnapshot(HostNginxSnapshot),
    HostNginxVhostContent(HostNginxVhostContent),
    HostNginxVhostApplied(HostNginxVhostApplied),
    HostNginxVhostDeleted(HostNginxVhostDeleted),
    NginxConfigTestFailed(NginxConfigTestFailed),
    ContainerCreated(CreateContainerResult),
    ContainerRecreated(RecreateContainerResult),
    ComposeStackResult(ComposeStackActionResult),
    GitDeployResult(GitDeployOutcome),
    GitManifestFetched(GitManifestFetchedResult),
    DbInspectResult(Box<DbInspectSnapshot>),
    DbQueryResult(DbQueryOutput),
    DbDumpPrepared(DbDumpPreparedResult),
    DbDumpChunk(DbDumpChunkResult),
    GitDeployTeardown(GitDeployTeardownResult),
    IssueNginxTlsCert(IssueNginxTlsCertResult),
    HostPathMoved(MoveHostPathResult),
    HostPathCopied(CopyHostPathResult),
    HostPathChmodded(ChmodHostPathResult),
    HostFilesSearched(HostFileSearchResult),
    HostArchiveCreated(HostArchiveResult),
    HostArchiveExtracted(HostArchiveExtractedResult),
    ContainerLiveStats(DockerContainerLiveStatsSnapshot),
    DockerVolumeUsage(DockerVolumeUsageReport),
    DockerNetworkDetail(DockerNetworkDetailDto),
    DbTablesList(DbTablesListResult),
    DbTableDetail(Box<DbTableDetailResult>),
    DbActivityList(DbActivityListResult),
    DbSessionSignaled(DbSignalSessionResult),
    DbRestoreStaged(DbRestoreStagedResult),
    DbRestoreCommitted(DbRestoreCommittedResult),
    RedisKeysBrowsed(RedisBrowseKeysResult),
    RedisKeyValue(Box<RedisGetKeyResult>),
    RedisKeyMutated(RedisMutateKeyResult),
    RedisDiagnostics(Box<RedisDiagnosticsResult>),
    DbExplainResult(Box<DbExplainResult>),
    DbLocksResult(Box<DbLocksResult>),
    HostNginxTraffic(Box<HostNginxTrafficSnapshot>),
    HostNginxLogs(Box<HostNginxLogsResult>),
    NodeNetProbeResult(NetProbeResult),
    TcpSocketSummary(TcpSocketSummary),
    SysctlInspection(InspectSysctlResponse),
    SysctlDropInApplied(ApplySysctlDropInResponse),
    HostSshPosture(Box<HostSshPostureReport>),
    DiskUsageReport(DiskUsageResponse),
    SwarmNodeAvailabilityUpdated {
        target_node: String,
        availability: SwarmNodeAvailability,
    },
    SwarmTasks {
        tasks: Vec<SwarmTaskSummary>,
    },
    SwarmServiceUpdated {
        service_id: String,
        #[serde(default)]
        warnings: Vec<String>,
    },
    DockerVolumeMountResolved(ResolvedDockerVolumeMount),
    HostSecurityHardeningResult(HostSecurityHardeningReport),
    HostSecOpsPosture(Box<HostSecOpsPostureSnapshot>),
    AuthIntrusionRadar(AuthIntrusionRadarSnapshot),
    HostIpBanlistMutated(MutateHostIpBanlistResult),
    DockerRegistryV2 {
        result: Box<DockerRegistryV2Result>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

pub(super) fn validate_rpc_response(resp: &AgentResponse) -> Result<(), DomainError> {
    match resp {
        AgentResponse::HostBaseline(snap) => snap.validate(),
        AgentResponse::AgentTokenRotated(ack) => ack.validate(),
        AgentResponse::PgReplication(snap) => snap.validate(),
        AgentResponse::PgStandbyPromoted(res) => res.validate(),
        AgentResponse::K8sNodeHealth(snap) => snap.validate(),
        AgentResponse::K8sNodeRemediation(res) => res.validate(),
        AgentResponse::HostDeepTelemetry(snap) => snap.validate(),
        AgentResponse::SystemdUnitsList(snap) => snap.validate(),
        AgentResponse::K8sClusterDiscovery(snap) => snap.validate(),
        AgentResponse::ContainerLogs {
            container_id,
            lines,
            ..
        } => validate_container_logs_response(container_id, lines),
        AgentResponse::HostDirListing(listing) => listing.validate(),
        AgentResponse::HostFileChunk(chunk) => chunk.validate(),
        AgentResponse::HostFileWritten(res) => res.validate(),
        AgentResponse::HostFileWriteStaged(staged) => staged.validate(),
        AgentResponse::HostScriptResult(outcome) => outcome.validate(),
        AgentResponse::HostProcessSignaled(res) => res.validate(),
        AgentResponse::HostFirewallSnapshot(snap) => snap.validate(),
        AgentResponse::FirewallRuleMutated(res) => res.validate(),
        AgentResponse::HostPackagesSnapshot(snap) => snap.validate(),
        AgentResponse::HostPackagesOpResult(res) => res.validate(),
        AgentResponse::HostSchedulesSnapshot(snap) => snap.validate(),
        AgentResponse::ManagedCronJobDto(job) => job.validate(),
        AgentResponse::HostNginxSnapshot(snap) => snap.validate(),
        AgentResponse::HostNginxVhostContent(content) => content.validate(),
        AgentResponse::HostNginxVhostApplied(applied) => applied.validate(),
        AgentResponse::HostNginxVhostDeleted(deleted) => deleted.validate(),
        AgentResponse::NginxConfigTestFailed(failed) => failed.validate(),
        AgentResponse::ContainerCreated(res) => res.validate(),
        AgentResponse::ContainerRecreated(res) => res.validate(),
        AgentResponse::ComposeStackResult(res) => res.validate(),
        AgentResponse::GitDeployResult(res) => res.validate(),
        AgentResponse::GitManifestFetched(res) => res.validate(),
        AgentResponse::DbInspectResult(snap) => snap.validate(),
        AgentResponse::DbQueryResult(res) => res.validate(),
        AgentResponse::DbDumpPrepared(res) => res.validate(),
        AgentResponse::DbDumpChunk(res) => res.validate(),
        AgentResponse::GitDeployTeardown(res) => res.validate(),
        AgentResponse::IssueNginxTlsCert(res) => res.validate(),
        AgentResponse::HostPathMoved(res) => res.validate(),
        AgentResponse::HostPathCopied(res) => res.validate(),
        AgentResponse::HostPathChmodded(res) => res.validate(),
        AgentResponse::HostFilesSearched(res) => res.validate(),
        AgentResponse::HostArchiveCreated(res) => res.validate(),
        AgentResponse::HostArchiveExtracted(res) => res.validate(),
        AgentResponse::ContainerLiveStats(res) => res.validate(),
        AgentResponse::DockerVolumeUsage(res) => res.validate(),
        AgentResponse::DockerNetworkDetail(res) => res.validate(),
        AgentResponse::DbTablesList(res) => res.validate(),
        AgentResponse::DbTableDetail(res) => res.validate(),
        AgentResponse::DbActivityList(res) => res.validate(),
        AgentResponse::DbSessionSignaled(res) => res.validate(),
        AgentResponse::DbRestoreStaged(res) => res.validate(),
        AgentResponse::DbRestoreCommitted(res) => res.validate(),
        AgentResponse::RedisKeysBrowsed(res) => res.validate(),
        AgentResponse::RedisKeyValue(res) => res.validate(),
        AgentResponse::RedisKeyMutated(res) => res.validate(),
        AgentResponse::RedisDiagnostics(res) => res.validate(),
        AgentResponse::DbExplainResult(res) => res.validate(),
        AgentResponse::DbLocksResult(res) => res.validate(),
        AgentResponse::HostNginxTraffic(snap) => snap.validate(),
        AgentResponse::HostNginxLogs(res) => res.validate(),
        AgentResponse::NodeNetProbeResult(res) => res.validate(),
        AgentResponse::TcpSocketSummary(sum) => sum.validate(),
        AgentResponse::SysctlInspection(res) => res.validate(),
        AgentResponse::SysctlDropInApplied(res) => res.validate(),
        AgentResponse::HostSshPosture(rep) => rep.validate(),
        AgentResponse::DiskUsageReport(rep) => rep.validate(),
        AgentResponse::SwarmNodeAvailabilityUpdated { target_node, .. } => {
            if !valid_docker_ident(target_node) {
                return Err(DomainError::InvalidInput(
                    "invalid swarm target_node".to_owned(),
                ));
            }
            Ok(())
        }
        AgentResponse::SwarmTasks { tasks } => validate_swarm_tasks(tasks),
        AgentResponse::SwarmServiceUpdated {
            service_id,
            warnings,
        } => {
            if !valid_docker_ident(service_id) {
                return Err(DomainError::InvalidInput(
                    "invalid swarm service_id".to_owned(),
                ));
            }
            if warnings.len() > MAX_SWARM_WARNINGS {
                return Err(DomainError::InvalidInput(format!(
                    "swarm warnings count {} exceeds maximum {MAX_SWARM_WARNINGS}",
                    warnings.len()
                )));
            }
            for warning in warnings {
                if warning.len() > MAX_SWARM_WARNING_LEN
                    || warning.contains('\0')
                    || warning.chars().any(char::is_control)
                {
                    return Err(DomainError::InvalidInput(format!(
                        "swarm warning must be <= {MAX_SWARM_WARNING_LEN} printable bytes without NUL"
                    )));
                }
            }
            let encoded_len = serde_json::to_vec(resp)
                .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
                .len();
            if encoded_len > MAX_SWARM_OPS_RESPONSE_FRAME_BYTES {
                return Err(DomainError::FrameTooLarge {
                    size: encoded_len,
                    max: MAX_SWARM_OPS_RESPONSE_FRAME_BYTES,
                });
            }
            Ok(())
        }
        AgentResponse::DockerVolumeMountResolved(res) => res.validate(),
        AgentResponse::HostSecurityHardeningResult(rep) => rep.validate(),
        AgentResponse::HostSecOpsPosture(snap) => snap.validate(),
        AgentResponse::AuthIntrusionRadar(snap) => snap.validate(),
        AgentResponse::HostIpBanlistMutated(res) => res.validate(),
        AgentResponse::DockerRegistryV2 { result } => result.validate(),
        _ => Ok(()),
    }
}
