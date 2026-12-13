//! Closed `AgentCommand` RPC union and strict `deny_unknown_fields` deserialization.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup_contracts::{BackupDriver, BackupDriverOptions};
use crate::db_ops::{
    DbDumpPrepareRequest, DbDumpReadChunkRequest, DbInspectRequest, DbQueryRequest,
};
use crate::db_ops_ext::{
    DbExplainRequest, DbInspectLocksRequest, DbInspectTableRequest, DbListActivityRequest,
    DbListTablesRequest, DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest,
    DbRestoreCommitRequest, DbSignalSessionRequest, RedisBrowseKeysRequest, RedisGetKeyRequest,
    RedisInspectDiagnosticsRequest, RedisMutateKeyRequest,
};
use crate::devsecops::{CaptureHostBaselineRequest, RotateAgentTokenRequest};
use crate::docker_ops_contracts::{
    ComposeStackActionRequest, CreateContainerRequest, PullDockerImageRequest,
    RecreateContainerRequest,
};
use crate::docker_stacks::{
    DockerStackSpec, EphemeralRegistryAuth, default_container_log_tail, default_stop_timeout_secs,
};
use crate::error::DomainError;
use crate::git_deploy::{
    GitDeployBuildRequest, GitDeployRollbackRequest, GitDeployTeardownRequest,
    GitFetchManifestRequest,
};
use crate::host_diagnostics::{
    ApplySysctlDropInRequest, DiskUsageRequest, InspectSysctlRequest, KernelPriorityJournalRequest,
    NetProbeRequest,
};
use crate::host_files::{
    AbortHostFileWriteRequest, AppendHostFileChunkRequest, BeginHostFileWriteRequest,
    CommitHostFileWriteRequest, CreateHostDirRequest, DeleteHostPathRequest, ListHostDirRequest,
    ReadHostFileChunkRequest, WriteHostFileRequest,
};
use crate::host_files_ext::{
    ChmodHostPathRequest, CompressHostPathsRequest, CopyHostPathRequest, ExtractHostArchiveRequest,
    MoveHostPathRequest, SearchHostFilesRequest,
};
use crate::host_telemetry::InspectHostDeepTelemetryRequest;
use crate::ids::{BackupRunId, PolicyId};
use crate::k8s_discovery::InspectK8sClusterDiscoveryRequest;
use crate::k8s_relay::K8sApiProxyRequest;
use crate::k8s_rescue::{InspectK8sNodeHealthRequest, RemediateK8sNodeRequest};
use crate::pg_ha::{InspectPgReplicationRequest, PromotePgStandbyRequest};
use crate::script_runner::RunHostScriptRequest;
use crate::swarm_ops::{
    DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES, SwarmNodeAvailability, UpdateSwarmServiceRequest,
};
use crate::sysops::{
    AddFirewallRuleRequest, ApplyHostNginxVhostRequest, DeleteFirewallRuleRequest,
    DeleteHostNginxVhostRequest, DeleteManagedCronJobRequest, InspectHostFirewallRequest,
    InspectHostNginxRequest, InspectHostNginxTrafficRequest, IssueNginxTlsCertRequest,
    ListHostPackagesRequest, ListHostSchedulesRequest, QueryHostNginxLogsRequest,
    ReadHostNginxVhostRequest, RefreshAptIndexRequest, SignalHostProcessRequest,
    UpgradeHostPackagesRequest, UpsertManagedCronJobRequest,
};
use crate::systemd_units::ListSystemdUnitsRequest;

use super::domain::validate_agent_command;
use super::dtos::{
    BackupDestKind, SecretRefName, SystemdAction, ValidatedUnitName, serialize_redacted,
    serialize_redacted_opt,
};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentCommand {
    InspectHost {},
    ReadJournal {
        unit: ValidatedUnitName,
        lines: u16,
    },
    StreamLogs {
        source: Option<String>,
        filter: Option<String>,
        tail_lines: u16,
    },
    QueryLogs {
        source: Option<String>,
        query: Option<String>,
        limit: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    ListLogSources,
    ShipLogArchives {
        s3_uri: String,
    },
    RestartContainer {
        container_id: String,
    },
    ScaleSwarmService {
        service_id: String,
        replicas: u16,
    },
    DrainNode {
        target_node: String,
    },
    ExecContainer {
        container_id: String,
        cmd: Vec<String>,
        cols: u16,
        rows: u16,
        #[serde(default)]
        fallback_to_sh: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
    },
    RunBackup {
        run_id: BackupRunId,
        policy_id: PolicyId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        x25519_public_key: String,
        dest_kind: BackupDestKind,
        dest_uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
    },
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: String,
        dry_run: bool,
        #[serde(serialize_with = "serialize_redacted")]
        x25519_private_key: SecretString,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            serialize_with = "serialize_redacted_opt"
        )]
        presigned_get_url: Option<SecretString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256_manifest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
    },
    OpenHostPty {
        cols: u16,
        rows: u16,
    },
    SystemdOp {
        unit: ValidatedUnitName,
        action: SystemdAction,
    },
    ListHostDisks {},
    ListHostProcesses {
        limit: u16,
    },
    ListContainers {
        all: bool,
    },
    InspectContainer {
        container_id: String,
    },
    ListSwarmServices {},
    InspectSwarmService {
        service_id: String,
    },
    ListSwarmNodes {},
    DeployDockerStack {
        stack_name: String,
        spec_sha256: String,
        spec: DockerStackSpec,
        #[serde(default)]
        registries: Vec<EphemeralRegistryAuth>,
        #[serde(default)]
        allow_existing_volumes: bool,
        #[serde(default)]
        allow_privileged_ports: bool,
    },
    InspectDockerStack {
        stack_name: String,
    },
    RemoveDockerStack {
        stack_name: String,
        #[serde(default)]
        remove_volumes: bool,
    },
    ListDockerVolumes,
    CreateDockerVolume {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerVolume {
        name: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerVolumes,
    ListDockerNetworks,
    CreateDockerNetwork {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        internal: bool,
        #[serde(default)]
        attachable: bool,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerNetwork {
        id_or_name: String,
    },
    PruneDockerNetworks,
    ListDockerImages,
    PullDockerImage {
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry: Option<EphemeralRegistryAuth>,
    },
    RemoveDockerImage {
        image_id: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerImages {
        #[serde(default)]
        dangling_only: bool,
    },
    K8sApiProxy(K8sApiProxyRequest),
    CaptureHostBaseline(CaptureHostBaselineRequest),
    RotateAgentToken(RotateAgentTokenRequest),
    InspectPgReplication(InspectPgReplicationRequest),
    PromotePgStandby(PromotePgStandbyRequest),
    InspectK8sNodeHealth(InspectK8sNodeHealthRequest),
    RemediateK8sNode(RemediateK8sNodeRequest),
    InspectHostDeepTelemetry(InspectHostDeepTelemetryRequest),
    ListSystemdUnits(ListSystemdUnitsRequest),
    InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest),
    StartContainer {
        container_id: String,
    },
    StopContainer {
        container_id: String,
        #[serde(default = "default_stop_timeout_secs")]
        timeout_secs: u16,
    },
    RemoveContainer {
        container_id: String,
        #[serde(default)]
        force: bool,
    },
    ReadContainerLogs {
        container_id: String,
        #[serde(default = "default_container_log_tail")]
        tail_lines: u16,
    },
    ListHostDir(ListHostDirRequest),
    ReadHostFileChunk(ReadHostFileChunkRequest),
    WriteHostFile(WriteHostFileRequest),
    BeginHostFileWrite(BeginHostFileWriteRequest),
    AppendHostFileChunk(AppendHostFileChunkRequest),
    CommitHostFileWrite(CommitHostFileWriteRequest),
    AbortHostFileWrite(AbortHostFileWriteRequest),
    CreateHostDir(CreateHostDirRequest),
    DeleteHostPath(DeleteHostPathRequest),
    RunHostScript(RunHostScriptRequest),
    CancelScriptRun {
        run_id: Uuid,
    },
    SignalHostProcess(SignalHostProcessRequest),
    InspectHostFirewall(InspectHostFirewallRequest),
    AddFirewallRule(AddFirewallRuleRequest),
    DeleteFirewallRule(DeleteFirewallRuleRequest),
    ListHostPackages(ListHostPackagesRequest),
    RefreshAptIndex(RefreshAptIndexRequest),
    UpgradeHostPackages(UpgradeHostPackagesRequest),
    ListHostSchedules(ListHostSchedulesRequest),
    UpsertManagedCronJob(UpsertManagedCronJobRequest),
    DeleteManagedCronJob(DeleteManagedCronJobRequest),
    InspectHostNginx(InspectHostNginxRequest),
    ReadHostNginxVhost(ReadHostNginxVhostRequest),
    ApplyHostNginxVhost(ApplyHostNginxVhostRequest),
    DeleteHostNginxVhost(DeleteHostNginxVhostRequest),
    CreateContainer(Box<CreateContainerRequest>),
    RecreateContainer(RecreateContainerRequest),
    ComposeStackAction(Box<ComposeStackActionRequest>),
    GitDeployBuild(Box<GitDeployBuildRequest>),
    GitDeployRollback(Box<GitDeployRollbackRequest>),
    GitFetchManifest(Box<GitFetchManifestRequest>),
    DbInspect(Box<DbInspectRequest>),
    DbQuery(Box<DbQueryRequest>),
    DbDumpPrepare(Box<DbDumpPrepareRequest>),
    DbDumpReadChunk(DbDumpReadChunkRequest),
    DbDumpAbort {
        dump_id: Uuid,
    },
    GitDeployTeardown(GitDeployTeardownRequest),
    IssueNginxTlsCert(IssueNginxTlsCertRequest),
    StreamGitDeployBuild(Box<GitDeployBuildRequest>),
    StreamScriptExecution(RunHostScriptRequest),
    StreamComposeAction(Box<ComposeStackActionRequest>),
    StreamDockerPull(PullDockerImageRequest),
    StreamDockerLogs {
        container_id: String,
        #[serde(default = "default_stream_docker_log_tail")]
        tail: u32,
        #[serde(default)]
        timestamps: bool,
        #[serde(default)]
        follow: bool,
    },
    StreamHostJournal {
        unit: ValidatedUnitName,
        #[serde(default = "default_stream_journal_lines")]
        lines: u32,
        #[serde(default)]
        follow: bool,
    },
    StreamAptUpgrade(UpgradeHostPackagesRequest),
    MoveHostPath(MoveHostPathRequest),
    CopyHostPath(CopyHostPathRequest),
    ChmodHostPath(ChmodHostPathRequest),
    SearchHostFiles(SearchHostFilesRequest),
    CompressHostPaths(CompressHostPathsRequest),
    ExtractHostArchive(ExtractHostArchiveRequest),
    PauseContainer {
        container_id: String,
    },
    UnpauseContainer {
        container_id: String,
    },
    InspectContainerLiveStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container_id: Option<String>,
    },
    InspectDockerVolumeUsage,
    InspectDockerNetworkDetail {
        id_or_name: String,
    },
    DbListTables(Box<DbListTablesRequest>),
    DbInspectTable(Box<DbInspectTableRequest>),
    DbListActivity(Box<DbListActivityRequest>),
    DbSignalSession(Box<DbSignalSessionRequest>),
    StreamDbDump(Box<DbDumpPrepareRequest>),
    DbRestoreBegin(Box<DbRestoreBeginRequest>),
    DbRestoreChunk(DbRestoreChunkRequest),
    DbRestoreCommit(DbRestoreCommitRequest),
    DbRestoreAbort(DbRestoreAbortRequest),
    RedisBrowseKeys(Box<RedisBrowseKeysRequest>),
    RedisGetKey(Box<RedisGetKeyRequest>),
    RedisMutateKey(Box<RedisMutateKeyRequest>),
    RedisInspectDiagnostics(Box<RedisInspectDiagnosticsRequest>),
    DbExplain(Box<DbExplainRequest>),
    DbInspectLocks(Box<DbInspectLocksRequest>),
    InspectHostNginxTraffic(InspectHostNginxTrafficRequest),
    QueryHostNginxLogs(QueryHostNginxLogsRequest),
    RunNodeNetProbe(NetProbeRequest),
    InspectTcpSocketSummary,
    ReadKernelAndPriorityJournal(KernelPriorityJournalRequest),
    InspectSysctl(InspectSysctlRequest),
    ApplySysctlDropIn(ApplySysctlDropInRequest),
    AuditHostSshAndUsers,
    AnalyzeDiskUsage(DiskUsageRequest),
    SetSwarmNodeAvailability {
        target_node: String,
        availability: SwarmNodeAvailability,
    },
    ListSwarmTasks {
        service_id: String,
    },
    UpdateSwarmService(UpdateSwarmServiceRequest),
    StreamSwarmServiceLogs {
        service_id: String,
        #[serde(default = "default_swarm_service_log_tail")]
        tail_lines: u32,
        #[serde(default)]
        follow: bool,
    },
    ResolveDockerVolumeMount {
        volume_name: String,
    },
}

const fn default_stream_docker_log_tail() -> u32 {
    200
}

const fn default_stream_journal_lines() -> u32 {
    100
}

const fn default_swarm_service_log_tail() -> u32 {
    DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES
}

#[derive(Deserialize)]
#[serde(
    remote = "AgentCommand",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum AgentCommandDef {
    InspectHost {},
    ReadJournal {
        unit: ValidatedUnitName,
        lines: u16,
    },
    StreamLogs {
        source: Option<String>,
        filter: Option<String>,
        tail_lines: u16,
    },
    QueryLogs {
        source: Option<String>,
        query: Option<String>,
        limit: u16,
        #[serde(default)]
        since: Option<DateTime<Utc>>,
        #[serde(default)]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
        #[serde(default)]
        since: Option<DateTime<Utc>>,
        #[serde(default)]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    ListLogSources,
    ShipLogArchives {
        s3_uri: String,
    },
    RestartContainer {
        container_id: String,
    },
    ScaleSwarmService {
        service_id: String,
        replicas: u16,
    },
    DrainNode {
        target_node: String,
    },
    ExecContainer {
        container_id: String,
        cmd: Vec<String>,
        cols: u16,
        rows: u16,
        #[serde(default)]
        fallback_to_sh: bool,
        #[serde(default)]
        user: Option<String>,
    },
    RunBackup {
        run_id: BackupRunId,
        policy_id: PolicyId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        x25519_public_key: String,
        dest_kind: BackupDestKind,
        dest_uri: String,
        #[serde(default)]
        bwlimit_kbps: Option<u32>,
        #[serde(default)]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
    },
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: String,
        dry_run: bool,
        x25519_private_key: SecretString,
        #[serde(default)]
        presigned_get_url: Option<SecretString>,
        #[serde(default)]
        expected_sha256_manifest: Option<String>,
        #[serde(default)]
        bwlimit_kbps: Option<u32>,
        #[serde(default)]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
    },
    OpenHostPty {
        cols: u16,
        rows: u16,
    },
    SystemdOp {
        unit: ValidatedUnitName,
        action: SystemdAction,
    },
    ListHostDisks {},
    ListHostProcesses {
        limit: u16,
    },
    ListContainers {
        all: bool,
    },
    InspectContainer {
        container_id: String,
    },
    ListSwarmServices {},
    InspectSwarmService {
        service_id: String,
    },
    ListSwarmNodes {},
    DeployDockerStack {
        stack_name: String,
        spec_sha256: String,
        spec: DockerStackSpec,
        #[serde(default)]
        registries: Vec<EphemeralRegistryAuth>,
        #[serde(default)]
        allow_existing_volumes: bool,
        #[serde(default)]
        allow_privileged_ports: bool,
    },
    InspectDockerStack {
        stack_name: String,
    },
    RemoveDockerStack {
        stack_name: String,
        #[serde(default)]
        remove_volumes: bool,
    },
    ListDockerVolumes,
    CreateDockerVolume {
        name: String,
        #[serde(default)]
        driver: Option<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerVolume {
        name: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerVolumes,
    ListDockerNetworks,
    CreateDockerNetwork {
        name: String,
        #[serde(default)]
        driver: Option<String>,
        #[serde(default)]
        internal: bool,
        #[serde(default)]
        attachable: bool,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerNetwork {
        id_or_name: String,
    },
    PruneDockerNetworks,
    ListDockerImages,
    PullDockerImage {
        image: String,
        #[serde(default)]
        registry: Option<EphemeralRegistryAuth>,
    },
    RemoveDockerImage {
        image_id: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerImages {
        #[serde(default)]
        dangling_only: bool,
    },
    K8sApiProxy(K8sApiProxyRequest),
    CaptureHostBaseline(CaptureHostBaselineRequest),
    RotateAgentToken(RotateAgentTokenRequest),
    InspectPgReplication(InspectPgReplicationRequest),
    PromotePgStandby(PromotePgStandbyRequest),
    InspectK8sNodeHealth(InspectK8sNodeHealthRequest),
    RemediateK8sNode(RemediateK8sNodeRequest),
    InspectHostDeepTelemetry(InspectHostDeepTelemetryRequest),
    ListSystemdUnits(ListSystemdUnitsRequest),
    InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest),
    StartContainer {
        container_id: String,
    },
    StopContainer {
        container_id: String,
        #[serde(default = "default_stop_timeout_secs")]
        timeout_secs: u16,
    },
    RemoveContainer {
        container_id: String,
        #[serde(default)]
        force: bool,
    },
    ReadContainerLogs {
        container_id: String,
        #[serde(default = "default_container_log_tail")]
        tail_lines: u16,
    },
    ListHostDir(ListHostDirRequest),
    ReadHostFileChunk(ReadHostFileChunkRequest),
    WriteHostFile(WriteHostFileRequest),
    BeginHostFileWrite(BeginHostFileWriteRequest),
    AppendHostFileChunk(AppendHostFileChunkRequest),
    CommitHostFileWrite(CommitHostFileWriteRequest),
    AbortHostFileWrite(AbortHostFileWriteRequest),
    CreateHostDir(CreateHostDirRequest),
    DeleteHostPath(DeleteHostPathRequest),
    RunHostScript(RunHostScriptRequest),
    CancelScriptRun {
        run_id: Uuid,
    },
    SignalHostProcess(SignalHostProcessRequest),
    InspectHostFirewall(InspectHostFirewallRequest),
    AddFirewallRule(AddFirewallRuleRequest),
    DeleteFirewallRule(DeleteFirewallRuleRequest),
    ListHostPackages(ListHostPackagesRequest),
    RefreshAptIndex(RefreshAptIndexRequest),
    UpgradeHostPackages(UpgradeHostPackagesRequest),
    ListHostSchedules(ListHostSchedulesRequest),
    UpsertManagedCronJob(UpsertManagedCronJobRequest),
    DeleteManagedCronJob(DeleteManagedCronJobRequest),
    InspectHostNginx(InspectHostNginxRequest),
    ReadHostNginxVhost(ReadHostNginxVhostRequest),
    ApplyHostNginxVhost(ApplyHostNginxVhostRequest),
    DeleteHostNginxVhost(DeleteHostNginxVhostRequest),
    CreateContainer(Box<CreateContainerRequest>),
    RecreateContainer(RecreateContainerRequest),
    ComposeStackAction(Box<ComposeStackActionRequest>),
    GitDeployBuild(Box<GitDeployBuildRequest>),
    GitDeployRollback(Box<GitDeployRollbackRequest>),
    GitFetchManifest(Box<GitFetchManifestRequest>),
    DbInspect(Box<DbInspectRequest>),
    DbQuery(Box<DbQueryRequest>),
    DbDumpPrepare(Box<DbDumpPrepareRequest>),
    DbDumpReadChunk(DbDumpReadChunkRequest),
    DbDumpAbort {
        dump_id: Uuid,
    },
    GitDeployTeardown(GitDeployTeardownRequest),
    IssueNginxTlsCert(IssueNginxTlsCertRequest),
    StreamGitDeployBuild(Box<GitDeployBuildRequest>),
    StreamScriptExecution(RunHostScriptRequest),
    StreamComposeAction(Box<ComposeStackActionRequest>),
    StreamDockerPull(PullDockerImageRequest),
    StreamDockerLogs {
        container_id: String,
        #[serde(default = "default_stream_docker_log_tail")]
        tail: u32,
        #[serde(default)]
        timestamps: bool,
        #[serde(default)]
        follow: bool,
    },
    StreamHostJournal {
        unit: ValidatedUnitName,
        #[serde(default = "default_stream_journal_lines")]
        lines: u32,
        #[serde(default)]
        follow: bool,
    },
    StreamAptUpgrade(UpgradeHostPackagesRequest),
    MoveHostPath(MoveHostPathRequest),
    CopyHostPath(CopyHostPathRequest),
    ChmodHostPath(ChmodHostPathRequest),
    SearchHostFiles(SearchHostFilesRequest),
    CompressHostPaths(CompressHostPathsRequest),
    ExtractHostArchive(ExtractHostArchiveRequest),
    PauseContainer {
        container_id: String,
    },
    UnpauseContainer {
        container_id: String,
    },
    InspectContainerLiveStats {
        #[serde(default)]
        container_id: Option<String>,
    },
    InspectDockerVolumeUsage,
    InspectDockerNetworkDetail {
        id_or_name: String,
    },
    DbListTables(Box<DbListTablesRequest>),
    DbInspectTable(Box<DbInspectTableRequest>),
    DbListActivity(Box<DbListActivityRequest>),
    DbSignalSession(Box<DbSignalSessionRequest>),
    StreamDbDump(Box<DbDumpPrepareRequest>),
    DbRestoreBegin(Box<DbRestoreBeginRequest>),
    DbRestoreChunk(DbRestoreChunkRequest),
    DbRestoreCommit(DbRestoreCommitRequest),
    DbRestoreAbort(DbRestoreAbortRequest),
    RedisBrowseKeys(Box<RedisBrowseKeysRequest>),
    RedisGetKey(Box<RedisGetKeyRequest>),
    RedisMutateKey(Box<RedisMutateKeyRequest>),
    RedisInspectDiagnostics(Box<RedisInspectDiagnosticsRequest>),
    DbExplain(Box<DbExplainRequest>),
    DbInspectLocks(Box<DbInspectLocksRequest>),
    InspectHostNginxTraffic(InspectHostNginxTrafficRequest),
    QueryHostNginxLogs(QueryHostNginxLogsRequest),
    RunNodeNetProbe(NetProbeRequest),
    InspectTcpSocketSummary,
    ReadKernelAndPriorityJournal(KernelPriorityJournalRequest),
    InspectSysctl(InspectSysctlRequest),
    ApplySysctlDropIn(ApplySysctlDropInRequest),
    AuditHostSshAndUsers,
    AnalyzeDiskUsage(DiskUsageRequest),
    SetSwarmNodeAvailability {
        target_node: String,
        availability: SwarmNodeAvailability,
    },
    ListSwarmTasks {
        service_id: String,
    },
    UpdateSwarmService(UpdateSwarmServiceRequest),
    StreamSwarmServiceLogs {
        service_id: String,
        #[serde(default = "default_swarm_service_log_tail")]
        tail_lines: u32,
        #[serde(default)]
        follow: bool,
    },
    ResolveDockerVolumeMount {
        volume_name: String,
    },
}

impl<'de> Deserialize<'de> for AgentCommand {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let cmd = AgentCommandDef::deserialize(deserializer)?;
        cmd.validate().map_err(serde::de::Error::custom)?;
        Ok(cmd)
    }
}

impl AgentCommand {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_agent_command(self)
    }
}
