//! Pure shared contracts, domain IDs, error envelopes, tunnel framing, and stream redaction.

#![forbid(unsafe_code)]

pub mod agent_lease;
pub mod backup_contracts;
pub mod compose_guard;
mod compose_yaml_parser;
pub mod db_activity_stats;
pub mod db_ops;
pub mod db_ops_ext;
mod db_ops_ext_wire;
pub mod devsecops;
pub mod docker_ops_contracts;
mod docker_ops_wire;
pub mod docker_stacks;
pub mod error;
pub mod git_deploy;
pub mod git_hub;
pub mod governance;
pub mod host_diagnostics;
pub mod host_files;
pub mod host_files_ext;
pub mod host_hardening;
pub mod host_telemetry;
pub mod iam;
pub mod ids;
pub mod k8s_discovery;
pub mod k8s_relay;
pub mod k8s_rescue;
pub mod log_archive;
pub mod pg_ha;
pub mod pki;
pub mod redactor;
pub mod registry_v2;
pub mod s3;
pub mod script_runner;
pub mod secops;
pub mod ssrf;
pub mod swarm_ops;
pub mod sysops;
pub mod systemd_units;
pub mod tunnel;

pub use agent_lease::{
    CapabilityLeaseClaims, LEASE_SIGNING_DOMAIN, MAX_NODE_LEASE_CAPABILITIES,
    MAX_NODE_LEASE_TTL_MS, MAX_SEALED_SECRET_CIPHERTEXT_B64_LEN, MAX_SEALED_SECRET_PLAINTEXT_BYTES,
    MAX_SEALED_SECRET_REF_LEN, MAX_SEALED_SECRETS_PER_RPC, MAX_SIGNED_CLOCK_SKEW_MS,
    MAX_SIGNED_CMD_KIND_LEN, MAX_SIGNED_RPC_AUTH_TTL_MS, NodeDiscoveredCapabilities,
    NodeLeaseCapability, NodeLeaseMode, RPC_SIGNING_DOMAIN, RpcAuthClaims, SealedSecretEnvelope,
    SignedCapabilityLeaseWire, SignedRpcAuth, VAULT_SEAL_DOMAIN, compute_rpc_cmd_digest,
    seal_secret_for_agent, sign_capability_lease, sign_rpc_auth, unseal_secret_for_agent,
    validate_x25519_pubkey_hex, verify_capability_lease, verify_rpc_auth,
};
pub use backup_contracts::{
    BackupDriver, BackupDriverOptions, BackupJobPhase, BackupProgressFrame,
    DEFAULT_BACKUP_TIMEOUT_SECS, MAX_BACKUP_BWLIMIT_KBPS, MAX_BACKUP_TIMEOUT_SECS,
    MAX_GFS_RETENTION_COUNT, MAX_MIN_FREE_BYTES, MAX_PROGRESS_LOG_LINE_BYTES, MAX_REPLICA_LAG_SECS,
    MIN_BACKUP_BWLIMIT_KBPS, MIN_BACKUP_TIMEOUT_SECS, RetentionPolicySpec,
    validate_backup_exec_params,
};
pub use compose_guard::{
    ComposeNamedVolumeRef, ValidatedComposeReport, contains_compose_interpolation,
    is_unsafe_security_opt, parse_compose_yaml_subset, validate_compose_yaml_security,
};
pub use docker_ops_contracts::{
    ComposeActionKind, ComposeDeployStatus, ComposeEnvUpdateMode, ComposeServiceStatus,
    ComposeStackActionRequest, ComposeStackActionResult, ContainerEnvSecret, ContainerMountSpec,
    ContainerPortBinding, ContainerShellPreset, CreateContainerRequest, CreateContainerResult,
    DEFAULT_COMPOSE_LOG_TAIL_LINES, DOCKER_COMPOSE_PROJECT_DIR_MODE,
    DOCKER_COMPOSE_SECRET_FILE_MODE, DOCKER_RECREATE_BACKUP_SUFFIX,
    DockerContainerLiveStatsSnapshot, DockerNetworkDetailDto, DockerNetworkEndpointDto,
    DockerNetworkIpamPoolDto, DockerPortProtocol, DockerPullPolicy, DockerRestartPolicy,
    DockerStackKind, DockerVolumeUsageItem, DockerVolumeUsageReport, EXEC_SHELL_PROBE_TIMEOUT_SECS,
    MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_COMPOSE_ENV_BYTES, MAX_COMPOSE_LOG_TAIL_LINES,
    MAX_COMPOSE_SERVICE_NAME_LEN, MAX_COMPOSE_SERVICES, MAX_CONTAINER_CMD_ARGS,
    MAX_CONTAINER_ENV_VARS, MAX_CONTAINER_EXEC_USER_LEN, MAX_CONTAINER_LABELS,
    MAX_CONTAINER_MOUNTS, MAX_CONTAINER_PORTS, MAX_CONTAINER_RETRIES_ON_FAILURE,
    MAX_DOCKER_NETWORK_ENDPOINTS, MAX_DOCKER_NETWORK_IPAM_POOLS,
    MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES, MAX_DOCKER_VOLUME_USAGE_ITEMS,
    MAX_RECREATE_CPU_MILLICORES, MAX_RECREATE_MEMORY_MB, MIN_RECREATE_CPU_MILLICORES,
    MIN_RECREATE_MEMORY_MB, PullDockerImageRequest, RecreateContainerRequest,
    RecreateContainerResult, is_valid_container_exec_user,
};
pub use docker_stacks::{
    DEFAULT_CONTAINER_LOG_TAIL_LINES, DEFAULT_CONTAINER_STOP_TIMEOUT_SECS, DockerImageDto,
    DockerMountKind, DockerMountSpec, DockerNetworkDto, DockerPortPublishSpec, DockerPruneReport,
    DockerStackInspectReport, DockerStackNetworkSpec, DockerStackServiceSpec,
    DockerStackServiceStatus, DockerStackSpec, DockerStackVolumeSpec, DockerVolumeDto,
    EphemeralRegistryAuth, FORBIDDEN_BIND_PREFIXES, FORBIDDEN_SOCKET_SUFFIXES,
    MAX_COMPOSE_YAML_BYTES, MAX_CONTAINER_LOG_TAIL_LINES, MAX_CONTAINER_LOGS_BYTES,
    MAX_CONTAINER_STOP_TIMEOUT_SECS, MAX_STACK_NETWORKS, MAX_STACK_REPLICAS, MAX_STACK_SERVICES,
    MAX_STACK_VOLUMES, is_reserved_network_name, is_valid_docker_name, validate_network_driver,
    validate_safe_bind_source, validate_volume_driver,
};
pub use host_hardening::{
    HardeningStepOutcome, HostSecurityHardeningReport, HostSecurityHardeningRequest,
    MAX_HARDENING_PRESERVED_PORTS, MAX_HARDENING_STEPS,
};
pub use host_telemetry::{
    ContainerLiveStatsDto, DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT, HostDeepTelemetrySnapshot,
    HostDiskIoDto, HostListeningPortDto, HostMountTelemetryDto, HostNicTelemetryDto,
    HostProcessTelemetryDto, HostThermalZoneDto, InspectHostDeepTelemetryRequest, ListeningProto,
    MAX_DEEP_TELEMETRY_JSON_BYTES, MAX_HOST_TELEMETRY_PROCESS_LIMIT, MAX_TELEMETRY_CONTAINERS,
    MAX_TELEMETRY_CORES, MAX_TELEMETRY_DISK_IO, MAX_TELEMETRY_LISTENING_PORTS,
    MAX_TELEMETRY_MOUNTS, MAX_TELEMETRY_NICS, MAX_TELEMETRY_PROCESSES, MAX_TELEMETRY_THERMAL_ZONES,
};
pub use k8s_discovery::{
    InspectK8sClusterDiscoveryRequest, K8sClusterDiscoverySnapshot,
    MAX_K8S_DISCOVERY_CA_CERT_BYTES, MAX_K8S_DISCOVERY_JSON_BYTES, MAX_K8S_DISCOVERY_NOTES,
    contains_forbidden_discovery_secret, validate_public_ca_pem_only,
};
pub use sysops::{
    ALLOWED_NGINX_CERT_CANONICAL_ROOTS, ALLOWED_NGINX_CERT_INSPECT_ROOTS,
    ALLOWED_NGINX_KEY_CANONICAL_ROOTS, ALLOWED_NGINX_KEY_ROOTS, ALLOWED_NGINX_LOG_ROOT,
    AddFirewallRuleRequest, ApplyHostNginxVhostRequest, AptUpgradeMode, CronJobDto,
    DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB, DEFAULT_NGINX_LOGS_LIMIT,
    DEFAULT_NGINX_TRAFFIC_WINDOW_SECS, DeleteFirewallRuleRequest, DeleteHostNginxVhostRequest,
    DeleteManagedCronJobRequest, FirewallBackend, FirewallDirection, FirewallProtocol,
    FirewallRuleAction, FirewallRuleDto, FirewallRuleMutated, HostFirewallSnapshot,
    HostNginxLogsResult, HostNginxSnapshot, HostNginxTrafficSnapshot, HostNginxTrafficSummaryDto,
    HostNginxVhostApplied, HostNginxVhostContent, HostNginxVhostDeleted, HostPackageUpdateDto,
    HostPackagesOpResult, HostPackagesSnapshot, HostProcessSignal, HostProcessSignaled,
    HostSchedulesSnapshot, InspectHostFirewallRequest, InspectHostNginxRequest,
    InspectHostNginxTrafficRequest, IssueNginxTlsCertRequest, IssueNginxTlsCertResult,
    LINUX_PF_KTHREAD, ListHostPackagesRequest, ListHostSchedulesRequest, MANAGED_CRON_FILE_PREFIX,
    MAX_APT_LIST_PACKAGES, MAX_APT_UPGRADE_PACKAGES, MAX_CRON_JOBS, MAX_FIREWALL_RULES,
    MAX_NGINX_AST_DEPTH, MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB, MAX_NGINX_LATENCY_SAMPLES_PER_VHOST,
    MAX_NGINX_LIMIT_REQ_ZONES, MAX_NGINX_LOG_LINE_BYTES, MAX_NGINX_LOGS_LIMIT,
    MAX_NGINX_RATE_LIMIT_RPS, MAX_NGINX_SERVER_NAMES, MAX_NGINX_TOP_PATHS,
    MAX_NGINX_TRAFFIC_LOG_FILES, MAX_NGINX_TRAFFIC_SCAN_BYTES, MAX_NGINX_TRAFFIC_SCAN_LINES,
    MAX_NGINX_TRAFFIC_SEARCH_LEN, MAX_NGINX_TRAFFIC_WINDOW_SECS, MAX_NGINX_UPSTREAM_PROBES,
    MAX_NGINX_VHOST_BYTES, MAX_NGINX_VHOSTS, MAX_SYSOPS_OUTPUT_BYTES,
    MAX_SYSOPS_RESPONSE_FRAME_BYTES, MAX_SYSTEMD_TIMERS, MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB,
    MIN_NGINX_RATE_LIMIT_RPS, MIN_NGINX_TRAFFIC_WINDOW_SECS, ManagedCronJobDto,
    NginxCertHealthStatus, NginxCertStatusDto, NginxConfigTestFailed, NginxLogEntryDto,
    NginxLogKind, NginxReverseProxySpec, NginxRevisionChangeKind, NginxStatusClass,
    NginxTopPathDto, NginxUpstreamProbeDto, NginxVhostLayout, NginxVhostSummaryDto,
    NginxVhostTrafficDto, PROTECTED_FIREWALL_TCP_PORTS, QueryHostNginxLogsRequest,
    ReadHostNginxVhostRequest, RefreshAptIndexRequest, SignalHostProcessRequest, SystemdTimerDto,
    UpgradeHostPackagesRequest, UpsertManagedCronJobRequest, is_confined_nginx_posix_path,
    port_range_overlaps_protected, recompute_nginx_traffic_summary, round_2dp,
    validate_certbot_email, validate_cron_command, validate_cron_schedule, validate_cron_username,
    validate_debian_package_name, validate_firewall_comment, validate_firewall_port_spec,
    validate_firewall_rule_fingerprint, validate_firewall_source_cidr, validate_managed_cron_slug,
    validate_nginx_server_name, validate_nginx_vhost_content, validate_nginx_vhost_for_layout,
    validate_nginx_vhost_name, validate_proxy_host_and_port, validate_proxy_ip_and_port,
    validate_rfc_fqdn,
};
pub use systemd_units::{
    DEFAULT_SYSTEMD_UNITS_LIMIT, ListSystemdUnitsRequest, MAX_SYSTEMD_SEARCH_LEN,
    MAX_SYSTEMD_UNITS_JSON_BYTES, MAX_SYSTEMD_UNITS_LIMIT, SystemdUnitSummaryDto,
    SystemdUnitsSnapshot,
};

pub use db_ops::{
    DB_DUMP_CHUNK_BYTES, DB_DUMP_DIR_MODE, DB_DUMP_FILE_MODE, DB_DUMP_STAGED_TTL_SECS,
    DB_PG_LOCK_TIMEOUT_MS, DB_PG_STATEMENT_TIMEOUT_MS, DbAccessMode, DbConnectionCredentials,
    DbConnectionStatus, DbDumpChunkResult, DbDumpDestination, DbDumpPrepareRequest,
    DbDumpPreparedResult, DbDumpReadChunkRequest, DbEngine, DbInspectRequest, DbInspectSnapshot,
    DbQueryOutput, DbQueryRequest, DbTargetSpec, DbTlsMode, MAX_DB_DUMP_CHUNK_B64_LEN,
    MAX_DB_DUMP_COMPRESSED_BYTES, MAX_DB_INSPECT_QUERIES, MAX_DB_INSPECT_TABLES,
    MAX_DB_OPS_RESPONSE_FRAME_BYTES, MAX_DB_QUERY_BYTES, MAX_DB_QUERY_OUTPUT_BYTES,
    MAX_DB_QUERY_ROWS, MAX_DB_STAGED_DUMPS, MAX_REDIS_COLLECTION_ITEMS, MAX_REDIS_DUMP_KEYS,
    MAX_REDIS_SCAN_COUNT, MAX_REDIS_SLOWLOG_COUNT, PgActiveQueryDto, PgTableStatDto,
    RedisKeyPreviewDto, RedisReadOnlyCommand, ValidatedPgReadOnlySql,
    validate_pg_explain_target_sql, validate_pg_readonly_sql, validate_redis_readonly_command,
};
pub use db_ops_ext::{
    DB_RESTORE_CHUNK_BYTES, DB_RESTORE_EXEC_TIMEOUT_SECS, DB_RESTORE_SESSION_TTL_SECS,
    DEFAULT_DB_EXPLAIN_TIMEOUT_MS, DEFAULT_DB_TABLE_PREVIEW_ROWS, DEFAULT_REDIS_BROWSE_COUNT,
    DEFAULT_REDIS_SLOWLOG_COUNT, DbActivityListResult, DbExplainRequest, DbExplainResult,
    DbInspectLocksRequest, DbInspectTableRequest, DbListActivityRequest, DbListTablesRequest,
    DbLocksResult, DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest,
    DbRestoreCommitRequest, DbRestoreCommittedResult, DbRestoreStagedResult,
    DbSignalSessionRequest, DbSignalSessionResult, DbTableDetailResult, DbTablesListResult,
    MAX_DB_ACTIVITY_ROWS, MAX_DB_EXPLAIN_JSON_BYTES, MAX_DB_EXPLAIN_JSON_DEPTH,
    MAX_DB_EXPLAIN_TIMEOUT_MS, MAX_DB_LIST_TABLES, MAX_DB_LOCKS_QUERY_PREVIEW_BYTES,
    MAX_DB_LOCKS_ROWS, MAX_DB_RESTORE_BYTES, MAX_DB_RESTORE_CHUNK_B64_LEN,
    MAX_DB_RESTORE_OUTPUT_BYTES, MAX_DB_RESTORE_SESSIONS, MAX_DB_TABLE_PREVIEW_ROWS,
    MAX_PG_IDENTIFIER_LEN, MAX_REDIS_BROWSE_COUNT, MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT,
    MAX_REDIS_FIELD_BYTES, MAX_REDIS_GET_ITEMS, MAX_REDIS_GET_VALUE_BYTES, MAX_REDIS_KEY_BYTES,
    MAX_REDIS_LIST_OFFSET, MAX_REDIS_LREM_COUNT_ABS, MAX_REDIS_LSET_INDEX_ABS,
    MAX_REDIS_MUTATE_VALUE_BYTES, MAX_REDIS_SCORE_LEN, MAX_REDIS_STREAM_ENTRY_FIELDS,
    MAX_REDIS_STREAM_FIELD_BYTES, MAX_REDIS_STREAM_ID_LEN, MAX_REDIS_STREAM_MUTATION_FIELDS,
    MAX_REDIS_TTL_SECS, MAX_STREAM_DB_DUMP_BYTES, MIN_DB_EXPLAIN_TIMEOUT_MS,
    MIN_DB_RESTORE_EXEC_TIMEOUT_SECS, PgDatabaseLiveStatsDto, PgLockSessionDto,
    PgSessionActivityDto, PgSessionSignalKind, PgTableColumnDto, PgTableIndexDto,
    PgTableListEntryDto, RedisBrowseKeysRequest, RedisBrowseKeysResult, RedisDiagnosticsResult,
    RedisGetKeyRequest, RedisGetKeyResult, RedisInspectDiagnosticsRequest, RedisKeyType,
    RedisMutateAction, RedisMutateKeyRequest, RedisMutateKeyResult, RedisScoredMemberDto,
    RedisSlowlogEntryDto, RedisStreamEntryDto, RedisStreamFieldDto, RedisStreamMutationField,
    check_json_max_depth, quote_pg_identifier, validate_pg_identifier, validate_redis_field_name,
    validate_redis_key, validate_redis_match_pattern, validate_redis_score,
    validate_redis_stream_bound, validate_redis_stream_id,
};
pub use devsecops::{
    AgentTokenRotatedAck, CaptureHostBaselineRequest, FimFileDigest, HostBaselineSnapshot,
    MAX_HOST_BASELINE_FIM_FILES, MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS,
    MAX_HOST_BASELINE_SYSCTL_KEYS, MAX_HOST_BASELINE_SYSTEMD_UNITS,
    MAX_HOST_BASELINE_WILDCARD_LISTENERS, MAX_TOKEN_GRACE_SECS, MIN_TOKEN_GRACE_SECS,
    RotateAgentTokenRequest,
};
pub use error::{
    ApiEnvelope, ApiErrorBody, ApiErrorEnvelope, DEFAULT_PAGE_LIMIT, DomainError, EnvelopeMeta,
    ErrorCode, MAX_PAGE_LIMIT, PageCursor, clamp_limit,
};
pub use git_deploy::{
    DEFAULT_DEPLOY_HEALTHCHECK_PATH, DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, DEPLOY_DIR_MODE,
    DEPLOY_IMAGE_PREFIX, DEPLOY_SECRET_FILE_MODE, DeployAppStatus, DeployBuildKind,
    DeployReleaseStatus, DeployRuntimeEnvSecret, DeploySlot, DeployTriggerKind,
    DeployVolumeBinding, GitDeployBuildRequest, GitDeployOutcome, GitDeployRollbackRequest,
    GitDeployTeardownRequest, GitDeployTeardownResult, GitFetchManifestRequest,
    GitManifestFetchedResult, HealthcheckKind, MAX_DEPLOY_BUILD_ARGS, MAX_DEPLOY_BUILD_LOG_BYTES,
    MAX_DEPLOY_CPU_MILLICORES, MAX_DEPLOY_ENV_VARS, MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
    MAX_DEPLOY_MANIFEST_BYTES, MAX_DEPLOY_MEMORY_MB, MAX_DEPLOY_VOLUME_BINDINGS,
    MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES, MIN_DEPLOY_CPU_MILLICORES,
    MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, MIN_DEPLOY_MEMORY_MB, PROXY_ENV_DENYLIST,
    is_blocked_proxy_env_key, validate_commit_sha, validate_deploy_image_tag, validate_deploy_slug,
    validate_git_branch, validate_healthcheck_path, validate_relative_repo_path,
};
pub use git_hub::{
    CreateGitProviderRequest, DEFAULT_GITHUB_API_BASE_URL, DEFAULT_GITLAB_API_BASE_URL,
    DeleteGitProviderResponse, GIT_HUB_HTTP_MAX_CONCURRENCY, GitBranchDto, GitCommitDto,
    GitCursorListResponse, GitDeliveryStatus, GitPagedListResponse, GitProviderDto,
    GitProviderKind, GitPullRequestDto, GitPullRequestState, GitRepoDto, GitTraceabilityReleaseDto,
    GitTraceabilityRowDto, GitTraceabilitySyncState, GitWebhookDeliveryDto,
    GitWebhookIngestResponse, MAX_GIT_AUTH_TOKEN_BYTES, MAX_GIT_PROVIDER_NAME_LEN,
    MAX_GIT_PROVIDERS_PER_WORKSPACE, MAX_GIT_REPO_FULL_NAME_LEN, MAX_GIT_UPSTREAM_RESPONSE_BYTES,
    MAX_GIT_WEBHOOK_BODY_BYTES, MAX_GIT_WEBHOOK_EVENTS, MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES,
    MAX_GIT_WEBHOOK_SECRET_BYTES, MAX_RELEASES_PER_TRACEABILITY_ROW, MIN_GIT_WEBHOOK_SECRET_BYTES,
    RegisterGitWebhookRequest, RegisterGitWebhookResponse, UpdateGitProviderRequest,
    VerifyGitProviderResponse, normalize_git_webhook_events, validate_git_auth_token,
    validate_git_provider_name, validate_git_webhook_secret, validate_repo_full_name,
    validate_repo_full_name_for_kind,
};
pub use governance::GovernanceMode;
pub use host_diagnostics::{
    ApplySysctlDropInRequest, ApplySysctlDropInResponse, AuthorizedKeySummary, DEFAULT_DU_DEPTH,
    DEFAULT_DU_TOP_N, DEFAULT_KERNEL_JOURNAL_LINES, DEFAULT_NET_PROBE_TIMEOUT_MS, DiskUsageNode,
    DiskUsageRequest, DiskUsageResponse, HostSshPostureReport, InspectSysctlRequest,
    InspectSysctlResponse, KernelPriorityJournalRequest, LoginUserSummary, MANAGED_SYSCTL_FILENAME,
    MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES, MAX_DU_DEADLINE_MS, MAX_DU_DEPTH, MAX_DU_ROOT_PATH_LEN,
    MAX_DU_TOP_N, MAX_DU_TREE_NODES, MAX_DU_VISITED_ENTRIES, MAX_KERNEL_JOURNAL_LINES,
    MAX_KERNEL_JOURNAL_SINCE_SECS, MAX_NET_PROBE_BODY_SNIPPET_BYTES, MAX_NET_PROBE_RESOLVED_IPS,
    MAX_NET_PROBE_TARGET_LEN, MAX_NET_PROBE_TIMEOUT_MS, MAX_SSH_AUTHORIZED_KEYS,
    MAX_SSH_LOGIN_USERS, MAX_SSH_POSTURE_WARNINGS, MAX_SSH_SUDO_NOPASSWD, MAX_SYSCTL_ENTRIES,
    MAX_SYSCTL_KEY_LEN, MAX_SYSCTL_MUTATION_ENTRIES, MAX_SYSCTL_VALUE_LEN, MAX_TCP_REMOTE_PEERS,
    MAX_UPTIME_RECENT_SAMPLES, MIN_KERNEL_JOURNAL_SINCE_SECS, MIN_NET_PROBE_TIMEOUT_MS,
    NET_PROBE_CONCURRENCY, NetProbeHttpMethod, NetProbeKind, NetProbeRequest, NetProbeResult,
    RemotePeerCount, SudoNopasswdSummary, SysctlEntry, SysctlKeyValue, TcpSocketState,
    TcpSocketSummary, validate_sysctl_key, validate_sysctl_prefix, validate_sysctl_response_key,
    validate_sysctl_value,
};
pub use host_files::{
    AbortHostFileWriteRequest, AppendHostFileChunkRequest, BeginHostFileWriteRequest,
    CommitHostFileWriteRequest, CreateHostDirRequest, DeleteHostPathRequest, HOST_FILE_CHUNK_BYTES,
    HostDirListing, HostFileChunk, HostFileEntryDto, HostFileEntryKind, HostFileWriteResult,
    HostFileWriteStaged, ListHostDirRequest, MAX_CONCURRENT_FILE_SESSIONS, MAX_HOST_DIR_ENTRIES,
    MAX_HOST_FILE_CHUNK_B64_LEN, MAX_HOST_FILE_EDIT_BYTES, MAX_HOST_FILE_PATH_LEN,
    MAX_HOST_FILE_TAIL_OFFSET_BYTES, MAX_HOST_FILE_TRANSFER_BYTES, ReadHostFileChunkRequest,
    STAGED_FILE_TTL_SECS, WriteHostFileRequest, validate_base64_chunk, validate_host_file_mode,
    validate_host_file_path, validate_sha256_hex,
};
pub use host_files_ext::{
    ChmodHostPathRequest, ChmodHostPathResult, CompressHostPathsRequest, CopyHostPathRequest,
    CopyHostPathResult, DEFAULT_HOST_SEARCH_DEPTH, DEFAULT_HOST_SEARCH_RESULTS,
    ExtractHostArchiveRequest, HOST_ARCHIVE_MODE_MASK, HOST_CHMOD_FORBIDDEN_MASK,
    HOST_CHMOD_MAX_MODE, HOST_CHMOD_MIN_MODE, HOST_SEARCH_DEADLINE_SECS,
    HostArchiveExtractedResult, HostArchiveResult, HostFileSearchHit, HostFileSearchResult,
    MAX_HOST_ARCHIVE_ENTRIES, MAX_HOST_ARCHIVE_MEMBER_PATH_LEN, MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES,
    MAX_HOST_ARCHIVE_SOURCE_PATHS, MAX_HOST_ARCHIVE_TOTAL_BYTES, MAX_HOST_COPY_BYTES,
    MAX_HOST_COPY_ENTRIES, MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES,
    MAX_HOST_SEARCH_CONTENT_FILE_BYTES, MAX_HOST_SEARCH_DEPTH, MAX_HOST_SEARCH_QUERY_LEN,
    MAX_HOST_SEARCH_RESULTS, MAX_HOST_SEARCH_SNIPPET_BYTES, MAX_HOST_SEARCH_VISITED,
    MoveHostPathRequest, MoveHostPathResult, SearchHostFilesRequest,
    validate_archive_member_rel_path, validate_chmod_host_mode,
};
pub use iam::{
    Capability, CreateIamRoleRequest, DeleteIamRoleResponse, EffectivePermissionsDto, GrantEffect,
    IamResourceGrantDto, IamResourceGrantInput, IamRoleDto, IamRoleSummaryDto,
    MAX_IAM_GRANTS_PER_MEMBER, MAX_IAM_RESOURCE_ID_LEN, MAX_IAM_ROLE_CAPABILITIES,
    MAX_IAM_ROLE_DESC_LEN, MAX_IAM_ROLE_NAME_LEN, MAX_IAM_ROLE_SLUG_LEN, MAX_IAM_ROLES_PER_MEMBER,
    MAX_IAM_ROLES_PER_WORKSPACE, MemberIamPolicyDto, NormalizedIamGrant, ResourceKind,
    UpdateIamRoleRequest, UpdateMemberIamPolicyRequest, WorkspaceRole, validate_iam_capabilities,
    validate_iam_grant_input, validate_iam_role_description, validate_iam_role_name,
    validate_iam_role_slug, validate_member_policy_inputs,
};
pub use ids::{
    BackupRunId, ClusterId, IncidentId, NodeId, PlaybookId, PolicyId, RuleId, UserId, WorkspaceId,
};
pub use k8s_relay::{
    K8sApiProxyRequest, K8sApiProxyResponse, MAX_K8S_PROXY_PATH_AND_QUERY_BYTES,
    MAX_K8S_PROXY_REQUEST_BODY_BYTES, MAX_K8S_PROXY_RESPONSE_BODY_BYTES,
    is_host_kubeconfig_https_endpoint, is_local_https_k8s_endpoint,
};
pub use k8s_rescue::{
    DEFAULT_K8S_RESCUE_JOURNAL_LINES, InspectK8sNodeHealthRequest, K8sCertHealthStatus,
    K8sCriContainerSummary, K8sDiagnosticFinding, K8sDiskCheck, K8sFindingCode, K8sFindingSeverity,
    K8sJournalTail, K8sNodeHealthSnapshot, K8sNodeRemediationResult, K8sPkiCertStatus,
    K8sPortProbe, K8sRemediationAction, K8sServiceStatus, K8sSwapEntry, MAX_K8S_RESCUE_DISK_CHECKS,
    MAX_K8S_RESCUE_FINDINGS, MAX_K8S_RESCUE_JOURNAL_LINES, MAX_K8S_RESCUE_JOURNAL_TAILS,
    MAX_K8S_RESCUE_OUTPUT_BYTES, MAX_K8S_RESCUE_PKI_CERTS, MAX_K8S_RESCUE_PORTS,
    MAX_K8S_RESCUE_SERVICES, MAX_K8S_RESCUE_STATIC_PODS, MAX_K8S_RESCUE_SWAP_ENTRIES,
    MAX_K8S_RESCUE_TAIL_BYTES, MAX_K8S_RESCUE_TOTAL_TAIL_BYTES, RemediateK8sNodeRequest,
    StaticPodDiagnostic, is_permanently_denied_systemd_unit,
};
pub use log_archive::{
    LogArchiveCodec, LogArchiveManifestFrame, LogSourceInfoDto, MAX_ARCHIVE_INFLATE_BYTES,
    MAX_ARCHIVE_OBJECT_KEY_BYTES, MAX_LOG_SOURCE_BYTES, compress_log_archive_gzip,
    compress_log_archive_zstd_rle, decompress_log_archive_bounded,
    validate_archive_object_key_for_node, validate_archive_object_key_for_node_with_prefix,
};
pub use pg_ha::{
    InspectPgReplicationRequest, MAX_PG_DATA_DIR_LEN, MAX_PG_PROMOTE_WAIT_SECS, MAX_PG_REPLICAS,
    MIN_PG_PROMOTE_WAIT_SECS, PgReplicaPeerStat, PgReplicationSnapshot, PromotePgStandbyRequest,
    PromotePgStandbyResult, validate_pg_data_dir, validate_pg_dsn_secret_ref,
};
pub use pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, CertMetadata, ENROLL_TOKEN_PREFIX,
    GeneratedCa, P256PublicKey, P256SigningKey, PkiError, VerifiedCsr, X509CertDetails,
    extract_cert_metadata, format_enroll_spiffe_uri, format_node_spiffe_uri, generate_agent_csr,
    generate_ca_cert, inspect_cert_der, inspect_pem_certificates, parse_enroll_spiffe_uri,
    parse_enroll_token, parse_node_spiffe_uri, sign_agent_leaf_cert, verify_agent_csr,
    verify_cert_matches_key,
};
pub use redactor::{InStreamRedactor, REDACTOR_TAIL_CAPACITY};
pub use registry_v2::{
    DEFAULT_REGISTRY_V2_LIMIT, DockerRegistryV2Result, InspectDockerRegistryV2Request,
    MAX_REGISTRY_V2_BODY_BYTES, MAX_REGISTRY_V2_ITEMS, MAX_REGISTRY_V2_LAYERS,
    REGISTRY_V2_SENSITIVE_PORTS, RegistryLayerSummaryDto, RegistryV2Op,
    ensure_bearer_realm_https_if_required, normalize_registry_base_url, validate_oci_reference,
    validate_oci_repository, validate_registry_v2_endpoint_url,
    verify_registry_auth_origin_binding,
};
pub use s3::{
    EMPTY_SHA256, SigV4Credentials, SigV4Request, SigV4Scope, SigV4SignedHeaders, aws_pct_encode,
    build_s3_object_url, build_sigv4_presigned_query, canonicalize_sigv4_headers,
    canonicalize_sigv4_query_pairs, parse_s3_uri_parts, sha256_hex, sign_sigv4_headers,
    sign_sigv4_presigned_get_url, validate_s3_bucket, validate_s3_key,
};
pub use script_runner::{
    DEFAULT_SCRIPT_TIMEOUT_SECS, HostScriptOutcome, MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_OUTPUT_BYTES,
    MAX_SCRIPT_STREAM_BYTES, MAX_SCRIPT_TARGETS, MAX_SCRIPT_TIMEOUT_SECS, MIN_SCRIPT_TIMEOUT_SECS,
    RunHostScriptRequest, SCRIPT_KILL_GRACE_SECS, SCRIPT_STALE_GRACE_SECS, ScriptRunStatus,
    ScriptShellKind, ScriptTargetStatus,
};
pub use secops::{
    AuthIntrusionOffenderDto, AuthIntrusionRadarSnapshot, DEFAULT_INTRUSION_MAX_OFFENDERS,
    DEFAULT_INTRUSION_WINDOW_SECS, HARDENING_CHAIN_IP_BANLIST, HostIpBanEntryDto,
    HostSecOpsPostureSnapshot, IP_BANLIST_FILENAME, InspectAuthIntrusionRadarRequest, IpBanAction,
    MAX_AUTH_LOG_SCAN_BYTES, MAX_INTRUSION_OFFENDERS, MAX_INTRUSION_WINDOW_SECS,
    MAX_IP_BAN_REASON_LEN, MAX_IP_BAN_TTL_SECS, MAX_IP_BANLIST_ENTRIES, MIN_INTRUSION_WINDOW_SECS,
    MIN_IP_BAN_TTL_SECS, MutateHostIpBanlistRequest, MutateHostIpBanlistResult,
    ScanHostSecOpsPostureRequest, SecOpsCategory, SecOpsCheckFindingDto, SecOpsSeverity,
    is_non_bannable_special_ip, normalize_ip_addr, secops_grade_for_score,
};
pub use ssrf::{
    CanonicalOrigin, IpCidr, SsrfValidationError, ValidatedUrl, is_blocked_domain,
    is_in_cluster_k8s_host, is_ssrf_blocked_ip, origins_match, parse_canonical_origin,
    resolve_and_validate_host, validate_http_or_https_url_with_allowed_private,
    validate_https_url_and_port, validate_https_url_with_allowed_private, validate_k8s_https_url,
    validate_resolved_addrs,
};
#[cfg(any(test, feature = "test-support"))]
pub use ssrf::{
    is_ssrf_blocked_ip_allowing_loopback_for_test,
    resolve_and_validate_host_allowing_loopback_for_test,
    validate_https_url_allowing_loopback_for_test,
    validate_resolved_addrs_allowing_loopback_for_test,
    validate_url_allowing_http_loopback_for_test,
};
pub use swarm_ops::{
    DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES, MAX_DOCKER_MOUNTPOINT_LEN,
    MAX_SWARM_OPS_RESPONSE_FRAME_BYTES, MAX_SWARM_SERVICE_LOG_TAIL_LINES,
    MAX_SWARM_SERVICE_REPLICAS, MAX_SWARM_TASKS_RETURNED, MAX_SWARM_UPDATE_ENV_VARS,
    MAX_SWARM_UPDATE_LABELS, MAX_SWARM_WARNING_LEN, MAX_SWARM_WARNINGS, ResolvedDockerVolumeMount,
    SwarmNodeAvailability, SwarmTaskSummary, UpdateSwarmServiceRequest, validate_swarm_tasks,
};
pub use tunnel::{
    AgentCommand, AgentResponse, BackupDestKind, BackupManifestInfo,
    DEFAULT_STREAM_STALL_TIMEOUT_SECS, DockerContainerInspect, DockerContainerSummary, FrameKind,
    HostDiskInfo, HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel,
    LogStreamChunk, MAX_HEALTH_SUMMARY_ITEM_BYTES, MAX_HEALTH_SUMMARY_ITEMS,
    MAX_STREAM_BINARY_CHUNK_B64_LEN, MAX_STREAM_LABEL_LEN, MAX_STREAM_MESSAGE_LEN,
    MAX_STREAM_PHASE_LEN, MAX_STREAM_STALL_TIMEOUT_SECS, MAX_TERMINAL_STDIN_B64_LEN,
    MAX_TUNNEL_FRAME_BYTES, MIN_STREAM_STALL_TIMEOUT_SECS, MetricsBatch, NodeHealthSummary,
    NodeMetricsSample, RpcRequest, RpcResponse, STREAM_BINARY_CHUNK_MAX_BYTES,
    STREAM_OUTPUT_CHANNEL_CAP, STREAM_TEXT_CHUNK_MAX_BYTES, SecretRefName, StreamFd,
    StreamOutputChunk, SwarmNodeSummary, SwarmServiceInspect, SwarmServiceSummary, SystemdAction,
    TUNNEL_PROTOCOL_VERSION, TerminalStreamFrame, TunnelFrame, TunnelHeartbeat, ValidatedUnitName,
    is_valid_docker_ident,
};
