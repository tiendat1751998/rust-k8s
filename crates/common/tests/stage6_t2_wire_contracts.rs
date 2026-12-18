#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, AgentTokenRotatedAck, ApplySysctlDropInResponse,
    AuthIntrusionOffenderDto, AuthIntrusionRadarSnapshot, BackupManifestInfo, BackupRunId,
    ChmodHostPathResult, ComposeActionKind, ComposeDeployStatus, ComposeStackActionResult,
    CopyHostPathResult, CreateContainerResult, DbActivityListResult, DbConnectionStatus,
    DbDumpChunkResult, DbDumpDestination, DbDumpPreparedResult, DbEngine, DbExplainResult,
    DbInspectSnapshot, DbLocksResult, DbQueryOutput, DbRestoreCommittedResult,
    DbRestoreStagedResult, DbSignalSessionResult, DbTableDetailResult, DbTablesListResult,
    DeployReleaseStatus, DeployRuntimeEnvSecret, DeploySlot, DiskUsageNode, DiskUsageResponse,
    DockerContainerInspect, DockerContainerLiveStatsSnapshot, DockerContainerSummary,
    DockerImageDto, DockerNetworkDetailDto, DockerNetworkDto, DockerPruneReport,
    DockerRegistryV2Result, DockerStackInspectReport, DockerVolumeDto, DockerVolumeUsageReport,
    ErrorCode, FirewallBackend, FirewallRuleMutated, GitDeployOutcome, GitDeployRollbackRequest,
    GitDeployTeardownResult, GitManifestFetchedResult, HardeningStepOutcome,
    HostArchiveExtractedResult, HostArchiveResult, HostBaselineSnapshot, HostDeepTelemetrySnapshot,
    HostDirListing, HostDiskInfo, HostFileChunk, HostFileEntryKind, HostFileSearchResult,
    HostFileWriteResult, HostFileWriteStaged, HostFirewallSnapshot, HostInspectInfo,
    HostIpBanEntryDto, HostListeningPortDto, HostNginxLogsResult, HostNginxSnapshot,
    HostNginxTrafficSnapshot, HostNginxTrafficSummaryDto, HostNginxVhostApplied,
    HostNginxVhostContent, HostNginxVhostDeleted, HostPackagesOpResult, HostPackagesSnapshot,
    HostProcessInfo, HostProcessSignal, HostProcessSignaled, HostSchedulesSnapshot,
    HostScriptOutcome, HostSecOpsPostureSnapshot, HostSecurityHardeningReport,
    HostSshPostureReport, InspectSysctlResponse, IpBanAction, IssueNginxTlsCertResult,
    K8sApiProxyResponse, K8sClusterDiscoverySnapshot, K8sNodeHealthSnapshot,
    K8sNodeRemediationResult, K8sRemediationAction, ListeningProto, LogArchiveCodec,
    LogArchiveManifestFrame, LogBatchItem, LogHistogramBucket, LogLevel, LogSourceInfoDto,
    MANAGED_SYSCTL_FILENAME, ManagedCronJobDto, MoveHostPathResult, MutateHostIpBanlistResult,
    NetProbeKind, NetProbeResult, NginxConfigTestFailed, NginxLogKind, NginxRevisionChangeKind,
    NginxVhostLayout, PgReplicationSnapshot, PgSessionSignalKind, PromotePgStandbyResult,
    RecreateContainerResult, RedisBrowseKeysResult, RedisDiagnosticsResult, RedisGetKeyResult,
    RedisKeyType, RedisMutateAction, RedisMutateKeyResult, ResolvedDockerVolumeMount, RpcRequest,
    RpcResponse, ScriptTargetStatus, SecOpsCategory, SecOpsCheckFindingDto, SecOpsSeverity,
    SwarmNodeAvailability, SwarmNodeSummary, SwarmServiceInspect, SwarmServiceSummary,
    SystemdUnitsSnapshot, TcpSocketSummary, TunnelFrame,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use uuid::Uuid;

fn sha_hex() -> String {
    "a".repeat(64)
}

/// Exhaustively labels every single `AgentResponse` variant with ZERO wildcards so the compiler
/// rejects any future variant omitted from the wire roundtrip test.
fn agent_response_variant_name(resp: &AgentResponse) -> &'static str {
    match resp {
        AgentResponse::CommandOk { .. } => "command_ok",
        AgentResponse::HostInspect(_) => "host_inspect",
        AgentResponse::BackupManifest(_) => "backup_manifest",
        AgentResponse::StreamOpened { .. } => "stream_opened",
        AgentResponse::LogQueryResult { .. } => "log_query_result",
        AgentResponse::LogHistogramResult { .. } => "log_histogram_result",
        AgentResponse::LogSources { .. } => "log_sources",
        AgentResponse::LogArchivesShipped { .. } => "log_archives_shipped",
        AgentResponse::DisksList { .. } => "disks_list",
        AgentResponse::ProcessesList { .. } => "processes_list",
        AgentResponse::ContainersList { .. } => "containers_list",
        AgentResponse::ContainerInspect(_) => "container_inspect",
        AgentResponse::SwarmServicesList { .. } => "swarm_services_list",
        AgentResponse::SwarmServiceInspect(_) => "swarm_service_inspect",
        AgentResponse::SwarmNodesList { .. } => "swarm_nodes_list",
        AgentResponse::DockerStackDeployed(_) => "docker_stack_deployed",
        AgentResponse::DockerStackInspected(_) => "docker_stack_inspected",
        AgentResponse::DockerStackRemoved { .. } => "docker_stack_removed",
        AgentResponse::DockerVolumes { .. } => "docker_volumes",
        AgentResponse::DockerVolumeCreated(_) => "docker_volume_created",
        AgentResponse::DockerVolumeRemoved { .. } => "docker_volume_removed",
        AgentResponse::DockerNetworks { .. } => "docker_networks",
        AgentResponse::DockerNetworkCreated(_) => "docker_network_created",
        AgentResponse::DockerNetworkRemoved { .. } => "docker_network_removed",
        AgentResponse::DockerImages { .. } => "docker_images",
        AgentResponse::DockerImagePulled(_) => "docker_image_pulled",
        AgentResponse::DockerImageRemoved { .. } => "docker_image_removed",
        AgentResponse::DockerPruned(_) => "docker_pruned",
        AgentResponse::K8sApiProxied(_) => "k8s_api_proxied",
        AgentResponse::HostBaseline(_) => "host_baseline",
        AgentResponse::AgentTokenRotated(_) => "agent_token_rotated",
        AgentResponse::PgReplication(_) => "pg_replication",
        AgentResponse::PgStandbyPromoted(_) => "pg_standby_promoted",
        AgentResponse::K8sNodeHealth(_) => "k8s_node_health",
        AgentResponse::K8sNodeRemediation(_) => "k8s_node_remediation",
        AgentResponse::HostDeepTelemetry(_) => "host_deep_telemetry",
        AgentResponse::SystemdUnitsList(_) => "systemd_units_list",
        AgentResponse::K8sClusterDiscovery(_) => "k8s_cluster_discovery",
        AgentResponse::ContainerLogs { .. } => "container_logs",
        AgentResponse::HostDirListing(_) => "host_dir_listing",
        AgentResponse::HostFileChunk(_) => "host_file_chunk",
        AgentResponse::HostFileWritten(_) => "host_file_written",
        AgentResponse::HostFileWriteStaged(_) => "host_file_write_staged",
        AgentResponse::HostScriptResult(_) => "host_script_result",
        AgentResponse::HostProcessSignaled(_) => "host_process_signaled",
        AgentResponse::HostFirewallSnapshot(_) => "host_firewall_snapshot",
        AgentResponse::FirewallRuleMutated(_) => "firewall_rule_mutated",
        AgentResponse::HostPackagesSnapshot(_) => "host_packages_snapshot",
        AgentResponse::HostPackagesOpResult(_) => "host_packages_op_result",
        AgentResponse::HostSchedulesSnapshot(_) => "host_schedules_snapshot",
        AgentResponse::ManagedCronJobDto(_) => "managed_cron_job_dto",
        AgentResponse::HostNginxSnapshot(_) => "host_nginx_snapshot",
        AgentResponse::HostNginxVhostContent(_) => "host_nginx_vhost_content",
        AgentResponse::HostNginxVhostApplied(_) => "host_nginx_vhost_applied",
        AgentResponse::HostNginxVhostDeleted(_) => "host_nginx_vhost_deleted",
        AgentResponse::NginxConfigTestFailed(_) => "nginx_config_test_failed",
        AgentResponse::ContainerCreated(_) => "container_created",
        AgentResponse::ContainerRecreated(_) => "container_recreated",
        AgentResponse::ComposeStackResult(_) => "compose_stack_result",
        AgentResponse::GitDeployResult(_) => "git_deploy_result",
        AgentResponse::GitManifestFetched(_) => "git_manifest_fetched",
        AgentResponse::DbInspectResult(_) => "db_inspect_result",
        AgentResponse::DbQueryResult(_) => "db_query_result",
        AgentResponse::DbDumpPrepared(_) => "db_dump_prepared",
        AgentResponse::DbDumpChunk(_) => "db_dump_chunk",
        AgentResponse::GitDeployTeardown(_) => "git_deploy_teardown",
        AgentResponse::IssueNginxTlsCert(_) => "issue_nginx_tls_cert",
        AgentResponse::HostPathMoved(_) => "host_path_moved",
        AgentResponse::HostPathCopied(_) => "host_path_copied",
        AgentResponse::HostPathChmodded(_) => "host_path_chmodded",
        AgentResponse::HostFilesSearched(_) => "host_files_searched",
        AgentResponse::HostArchiveCreated(_) => "host_archive_created",
        AgentResponse::HostArchiveExtracted(_) => "host_archive_extracted",
        AgentResponse::ContainerLiveStats(_) => "container_live_stats",
        AgentResponse::DockerVolumeUsage(_) => "docker_volume_usage",
        AgentResponse::DockerNetworkDetail(_) => "docker_network_detail",
        AgentResponse::DbTablesList(_) => "db_tables_list",
        AgentResponse::DbTableDetail(_) => "db_table_detail",
        AgentResponse::DbActivityList(_) => "db_activity_list",
        AgentResponse::DbSessionSignaled(_) => "db_session_signaled",
        AgentResponse::DbRestoreStaged(_) => "db_restore_staged",
        AgentResponse::DbRestoreCommitted(_) => "db_restore_committed",
        AgentResponse::RedisKeysBrowsed(_) => "redis_keys_browsed",
        AgentResponse::RedisKeyValue(_) => "redis_key_value",
        AgentResponse::RedisKeyMutated(_) => "redis_key_mutated",
        AgentResponse::RedisDiagnostics(_) => "redis_diagnostics",
        AgentResponse::DbExplainResult(_) => "db_explain_result",
        AgentResponse::DbLocksResult(_) => "db_locks_result",
        AgentResponse::HostNginxTraffic(_) => "host_nginx_traffic",
        AgentResponse::HostNginxLogs(_) => "host_nginx_logs",
        AgentResponse::NodeNetProbeResult(_) => "node_net_probe_result",
        AgentResponse::TcpSocketSummary(_) => "tcp_socket_summary",
        AgentResponse::SysctlInspection(_) => "sysctl_inspection",
        AgentResponse::SysctlDropInApplied(_) => "sysctl_drop_in_applied",
        AgentResponse::HostSshPosture(_) => "host_ssh_posture",
        AgentResponse::DiskUsageReport(_) => "disk_usage_report",
        AgentResponse::SwarmNodeAvailabilityUpdated { .. } => "swarm_node_availability_updated",
        AgentResponse::SwarmTasks { .. } => "swarm_tasks",
        AgentResponse::SwarmServiceUpdated { .. } => "swarm_service_updated",
        AgentResponse::DockerVolumeMountResolved(_) => "docker_volume_mount_resolved",
        AgentResponse::HostSecurityHardeningResult(_) => "host_security_hardening_result",
        AgentResponse::HostSecOpsPosture(_) => "host_sec_ops_posture",
        AgentResponse::AuthIntrusionRadar(_) => "auth_intrusion_radar",
        AgentResponse::HostIpBanlistMutated(_) => "host_ip_banlist_mutated",
        AgentResponse::DockerRegistryV2 { .. } => "docker_registry_v2",
        AgentResponse::Error { .. } => "error",
    }
}

fn all_agent_response_samples() -> Vec<AgentResponse> {
    let now = Utc::now();
    let sha = sha_hex();
    let stack_report = DockerStackInspectReport {
        stack_name: "demo-stack".to_owned(),
        spec_sha256: sha.clone(),
        services: Vec::new(),
        status: "running".to_owned(),
    };
    let vol = DockerVolumeDto {
        name: "app-vol".to_owned(),
        driver: "local".to_owned(),
        mountpoint: "/var/lib/docker/volumes/app-vol/_data".to_owned(),
        created_at: None,
        labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        scope: "local".to_owned(),
    };
    let net = DockerNetworkDto {
        id: "net-01".to_owned(),
        name: "app-net".to_owned(),
        driver: "bridge".to_owned(),
        scope: "local".to_owned(),
        internal: false,
        attachable: true,
        containers_count: 1,
        labels: BTreeMap::new(),
    };
    let img = DockerImageDto {
        id: "sha256:deadbeef".to_owned(),
        repo_tags: vec!["nginx:1.27".to_owned()],
        size_bytes: 64_000_000,
        created_at: 1_700_000_000,
    };
    let fw_snap = HostFirewallSnapshot {
        checked_at: now,
        backend: FirewallBackend::Ufw,
        active: true,
        writable: true,
        default_incoming: Some("deny".to_owned()),
        default_outgoing: Some("allow".to_owned()),
        protected_tcp_ports: vec![22, 443, 8080],
        rules: Vec::new(),
        raw_ruleset: None,
        truncated: false,
    };
    let pkg_snap = HostPackagesSnapshot {
        checked_at: now,
        apt_available: true,
        upgradable: Vec::new(),
        total_upgradable: 0,
        security_upgradable: 0,
        truncated: false,
        reboot_required: false,
        reboot_required_pkgs: Vec::new(),
    };

    vec![
        AgentResponse::CommandOk {
            message: Some("ok".to_owned()),
            detail: Some(serde_json::json!({"ok": true})),
        },
        AgentResponse::HostInspect(HostInspectInfo {
            hostname: "node-01".to_owned(),
            os_name: "Ubuntu 24.04 LTS".to_owned(),
            os_arch: "x86_64".to_owned(),
            kernel_version: "6.8.0".to_owned(),
            uptime_secs: 100,
            agent_version: "0.1.0".to_owned(),
            docker_available: true,
            swarm_active: false,
            host_shell_enabled: false,
        }),
        AgentResponse::BackupManifest(BackupManifestInfo {
            run_id: BackupRunId::new_v4(),
            artifact_uri: "s3://bucket/key.zst".to_owned(),
            sha256_manifest: sha.clone(),
            bytes_uncompressed: 1024,
            bytes_compressed: 512,
            run_metadata: serde_json::json!({}),
        }),
        AgentResponse::StreamOpened { stream_id: 7 },
        AgentResponse::LogQueryResult {
            items: vec![LogBatchItem {
                ts: now,
                node: "node-01".to_owned(),
                source: "/var/log/syslog".to_owned(),
                level: LogLevel::Info,
                line: "boot ok".to_owned(),
            }],
            has_more: false,
        },
        AgentResponse::LogHistogramResult {
            buckets: vec![LogHistogramBucket {
                bucket_at: now,
                error_count: 0,
                warn_count: 1,
                info_count: 2,
            }],
        },
        AgentResponse::LogSources {
            sources: vec![LogSourceInfoDto {
                path: "/var/log/syslog".to_owned(),
                active_bytes: 128,
                rotated_segments: 1,
                rotated_bytes: 64,
            }],
        },
        AgentResponse::LogArchivesShipped {
            manifests: vec![LogArchiveManifestFrame {
                source: "/var/log/syslog".to_owned(),
                bucket: "ops-logs".to_owned(),
                object_key: "ws/node/syslog.gz".to_owned(),
                codec: LogArchiveCodec::Gzip,
                min_ts: now,
                max_ts: now,
                line_count: 10,
                raw_bytes: 500,
                compressed_bytes: 200,
                sha256_hex: sha.clone(),
            }],
        },
        AgentResponse::DisksList {
            disks: vec![HostDiskInfo {
                mount_point: "/".to_owned(),
                fs_type: "ext4".to_owned(),
                total_bytes: 1000,
                used_bytes: 400,
                available_bytes: 600,
            }],
        },
        AgentResponse::ProcessesList {
            processes: vec![HostProcessInfo {
                pid: 42,
                name: "nginx".to_owned(),
                state: "S".to_owned(),
                rss_bytes: 4096,
                cpu_pct: Some(1.5),
                start_time_ticks: Some(100),
            }],
        },
        AgentResponse::ContainersList {
            docker_available: true,
            swarm_active: false,
            containers: vec![DockerContainerSummary {
                id: "c123456789ab".to_owned(),
                names: vec!["web".to_owned()],
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 1m".to_owned(),
                created_at: Some(now),
                ports: vec!["80/tcp".to_owned()],
                labels: BTreeMap::new(),
            }],
        },
        AgentResponse::ContainerInspect(DockerContainerInspect {
            id: "c123456789ab".to_owned(),
            name: "web".to_owned(),
            image: "nginx:1.27".to_owned(),
            state: "running".to_owned(),
            restart_count: 0,
            created_at: Some(now),
            cmd: vec!["nginx".to_owned()],
            env: Vec::new(),
            mounts: Vec::new(),
            networks: vec!["bridge".to_owned()],
            labels: BTreeMap::new(),
        }),
        AgentResponse::SwarmServicesList {
            docker_available: true,
            swarm_active: true,
            services: vec![SwarmServiceSummary {
                id: "svc1".to_owned(),
                name: "api".to_owned(),
                image: "nginx:1.27".to_owned(),
                mode: "replicated".to_owned(),
                replicas_desired: Some(1),
                replicas_running: Some(1),
                version_index: Some(1),
                labels: BTreeMap::new(),
            }],
        },
        AgentResponse::SwarmServiceInspect(SwarmServiceInspect {
            id: "svc1".to_owned(),
            name: "api".to_owned(),
            image: "nginx:1.27".to_owned(),
            mode: "replicated".to_owned(),
            replicas_desired: Some(1),
            version_index: Some(1),
            env: Vec::new(),
            ports: Vec::new(),
            labels: BTreeMap::new(),
        }),
        AgentResponse::SwarmNodesList {
            docker_available: true,
            swarm_active: true,
            nodes: vec![SwarmNodeSummary {
                id: "n1".to_owned(),
                hostname: "node-01".to_owned(),
                role: "manager".to_owned(),
                availability: "active".to_owned(),
                state: "ready".to_owned(),
                addr: Some("10.0.0.1".to_owned()),
                engine_version: Some("27.0".to_owned()),
                is_leader: true,
            }],
        },
        AgentResponse::DockerStackDeployed(stack_report.clone()),
        AgentResponse::DockerStackInspected(stack_report),
        AgentResponse::DockerStackRemoved {
            stack_name: "demo-stack".to_owned(),
            removed_containers: 1,
            removed_networks: 1,
            removed_volumes: 0,
        },
        AgentResponse::DockerVolumes {
            volumes: vec![vol.clone()],
            truncated: false,
            total_count: 1,
        },
        AgentResponse::DockerVolumeCreated(vol),
        AgentResponse::DockerVolumeRemoved {
            name: "app-vol".to_owned(),
        },
        AgentResponse::DockerNetworks {
            networks: vec![net.clone()],
            truncated: false,
            total_count: 1,
        },
        AgentResponse::DockerNetworkCreated(net),
        AgentResponse::DockerNetworkRemoved {
            id_or_name: "app-net".to_owned(),
        },
        AgentResponse::DockerImages {
            images: vec![img.clone()],
            truncated: false,
            total_count: 1,
        },
        AgentResponse::DockerImagePulled(img),
        AgentResponse::DockerImageRemoved {
            image_id: "sha256:deadbeef".to_owned(),
        },
        AgentResponse::DockerPruned(DockerPruneReport {
            removed_count: 1,
            reclaimed_bytes: 1024,
            removed_ids: vec!["id1".to_owned()],
        }),
        AgentResponse::K8sApiProxied(K8sApiProxyResponse {
            status: 200,
            content_type: Some("application/json".to_owned()),
            body_b64: "e30=".to_owned(),
            is_gzip: false,
        }),
        AgentResponse::HostBaseline(HostBaselineSnapshot {
            kernel_release: "6.8.0".to_owned(),
            os_arch: "x86_64".to_owned(),
            sysctl: BTreeMap::new(),
            systemd_units: BTreeMap::new(),
            docker_server_version: Some("27.0".to_owned()),
            docker_storage_driver: Some("overlay2".to_owned()),
            docker_cgroup_driver: Some("systemd".to_owned()),
            fim_files: BTreeMap::new(),
            wildcard_listeners: Vec::new(),
            privileged_containers: Vec::new(),
            captured_at: now,
        }),
        AgentResponse::AgentTokenRotated(AgentTokenRotatedAck {
            applied: true,
            persisted_path: Some("/etc/k8s-agent/token".to_owned()),
            message: "rotated".to_owned(),
        }),
        AgentResponse::PgReplication(PgReplicationSnapshot {
            is_in_recovery: false,
            pg_version: "16.4".to_owned(),
            current_or_receive_lsn: "0/16B3748".to_owned(),
            replay_lsn: None,
            replay_lag_bytes: 0,
            wal_receiver_status: None,
            replicas: Vec::new(),
            captured_at: now,
        }),
        AgentResponse::PgStandbyPromoted(PromotePgStandbyResult {
            promoted: true,
            post_promote_in_recovery: false,
            timeline_or_lsn: Some("0/16B3748".to_owned()),
            message: "promoted".to_owned(),
        }),
        AgentResponse::K8sNodeHealth(K8sNodeHealthSnapshot {
            checked_at: now,
            services: Vec::new(),
            ports: Vec::new(),
            swap_active: false,
            swap_entries: Vec::new(),
            disk_checks: Vec::new(),
            static_pods: Vec::new(),
            crictl_available: true,
            crictl_error: None,
            pki_certs: Vec::new(),
            pki_dir_present: true,
            journal_tails: Vec::new(),
            findings: Vec::new(),
            static_pod_diagnostics: Vec::new(),
            etcd_corruption_detail: None,
        }),
        AgentResponse::K8sNodeRemediation(K8sNodeRemediationResult {
            action: K8sRemediationAction::RestartKubelet,
            succeeded: true,
            dry_run: false,
            summary: "restarted kubelet".to_owned(),
            output: "ok".to_owned(),
            duration_ms: 50,
            executed_at: now,
        }),
        AgentResponse::HostDeepTelemetry(Box::new(HostDeepTelemetrySnapshot {
            checked_at: now,
            cpu_model: "EPYC".to_owned(),
            logical_cores: 4,
            per_core_pct: vec![10.0, 20.0, 30.0, 40.0],
            load_1m: 0.5,
            load_5m: 0.4,
            load_15m: 0.3,
            uptime_secs: 600,
            kernel_version: "6.8.0".to_owned(),
            os_pretty_name: "Ubuntu 24.04".to_owned(),
            mem_total_bytes: 1024,
            mem_used_bytes: 512,
            mem_available_bytes: 512,
            mem_buffers_bytes: 64,
            mem_cached_bytes: 128,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            mounts: Vec::new(),
            disk_io: Vec::new(),
            network_interfaces: Vec::new(),
            listening_ports: vec![HostListeningPortDto {
                protocol: ListeningProto::Tcp,
                bind_addr: "0.0.0.0".to_owned(),
                port: 80,
                inode: 12345,
                pid: Some(421),
                process_name: Some("nginx".to_owned()),
            }],
            top_processes: Vec::new(),
            thermal_zones: Vec::new(),
            containers: Vec::new(),
            docker_available: false,
        })),
        AgentResponse::SystemdUnitsList(SystemdUnitsSnapshot {
            checked_at: now,
            total_matched: 0,
            truncated: false,
            units: Vec::new(),
        }),
        AgentResponse::K8sClusterDiscovery(K8sClusterDiscoverySnapshot {
            checked_at: now,
            kubeconfig_found: false,
            source_path: None,
            api_server_url: None,
            ca_cert_pem: None,
            apiserver_port_listening: false,
            detected_lan_ip: None,
            suggested_cluster_name: "k8s-01".to_owned(),
            notes: Vec::new(),
        }),
        AgentResponse::ContainerLogs {
            container_id: "c123456789ab".to_owned(),
            lines: vec!["ready".to_owned()],
            truncated: false,
        },
        AgentResponse::HostDirListing(HostDirListing {
            path: "/etc/nginx".to_owned(),
            entries: Vec::new(),
            truncated: false,
            total_entries: 0,
        }),
        AgentResponse::HostFileChunk(HostFileChunk {
            path: "/etc/nginx/nginx.conf".to_owned(),
            offset: 0,
            data_b64: "aGk=".to_owned(),
            bytes_read: 2,
            total_size: 2,
            sha256: sha.clone(),
            is_binary: false,
            eof: true,
            mode: 0o644,
            mode_octal: "0644".to_owned(),
        }),
        AgentResponse::HostFileWritten(HostFileWriteResult {
            path: "/etc/nginx/nginx.conf".to_owned(),
            bytes_written: 2,
            sha256: sha.clone(),
            backup_path: None,
            mode: 0o644,
            mode_octal: "0644".to_owned(),
        }),
        AgentResponse::HostFileWriteStaged(HostFileWriteStaged {
            upload_id: Uuid::new_v4(),
            path: "/etc/nginx/nginx.conf".to_owned(),
            bytes_received: 2,
            expires_at: now,
        }),
        AgentResponse::HostScriptResult(HostScriptOutcome {
            run_id: Uuid::new_v4(),
            status: ScriptTargetStatus::Succeeded,
            exit_code: Some(0),
            stdout: "ok\n".to_owned(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 10,
            timed_out: false,
            cancelled: false,
        }),
        AgentResponse::HostProcessSignaled(HostProcessSignaled {
            pid: 421,
            name: "worker".to_owned(),
            signal: HostProcessSignal::Sigterm,
            start_time_ticks: 100,
            signaled_at: now,
        }),
        AgentResponse::HostFirewallSnapshot(fw_snap.clone()),
        AgentResponse::FirewallRuleMutated(FirewallRuleMutated {
            backend: FirewallBackend::Ufw,
            summary: "added rule".to_owned(),
            output: "Rule added".to_owned(),
            snapshot: fw_snap,
        }),
        AgentResponse::HostPackagesSnapshot(pkg_snap.clone()),
        AgentResponse::HostPackagesOpResult(HostPackagesOpResult {
            mode: None,
            upgraded_packages: Vec::new(),
            exit_code: 0,
            duration_ms: 50,
            output: "done".to_owned(),
            output_truncated: false,
            reboot_required: false,
            snapshot: pkg_snap,
        }),
        AgentResponse::HostSchedulesSnapshot(HostSchedulesSnapshot {
            checked_at: now,
            timers: Vec::new(),
            cron_jobs: Vec::new(),
            timers_truncated: false,
            cron_truncated: false,
        }),
        AgentResponse::ManagedCronJobDto(ManagedCronJobDto {
            slug: "nightly".to_owned(),
            file_path: "/etc/cron.d/k8sagents-nightly".to_owned(),
            schedule: "0 2 * * *".to_owned(),
            user: "root".to_owned(),
            command: "/usr/bin/true".to_owned(),
            enabled: true,
            comment: None,
            sha256: sha.clone(),
            updated_at: now,
        }),
        AgentResponse::HostNginxSnapshot(HostNginxSnapshot {
            checked_at: now,
            installed: true,
            active: true,
            version: Some("1.24.0".to_owned()),
            layout: NginxVhostLayout::SitesAvailable,
            vhosts: Vec::new(),
            truncated: false,
        }),
        AgentResponse::HostNginxVhostContent(HostNginxVhostContent {
            name: "app.conf".to_owned(),
            layout: NginxVhostLayout::ConfD,
            path: "/etc/nginx/conf.d/app.conf".to_owned(),
            enabled: true,
            content: "server { listen 80; }\n".to_owned(),
            sha256: sha.clone(),
            size_bytes: 22,
            server_names: Vec::new(),
            listens: Vec::new(),
            proxy_passes: Vec::new(),
            ssl_certs: Vec::new(),
        }),
        AgentResponse::HostNginxVhostApplied(HostNginxVhostApplied {
            name: "app.conf".to_owned(),
            layout: NginxVhostLayout::ConfD,
            path: "/etc/nginx/conf.d/app.conf".to_owned(),
            enabled: true,
            change_kind: NginxRevisionChangeKind::Create,
            sha256: sha.clone(),
            previous_sha256: None,
            bytes_written: 22,
            test_output: "syntax is ok".to_owned(),
            reloaded: true,
            applied_at: now,
        }),
        AgentResponse::HostNginxVhostDeleted(HostNginxVhostDeleted {
            name: "app.conf".to_owned(),
            layout: NginxVhostLayout::ConfD,
            path: "/etc/nginx/conf.d/app.conf".to_owned(),
            previous_sha256: sha.clone(),
            test_output: "syntax is ok".to_owned(),
            reloaded: true,
            deleted_at: now,
        }),
        AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
            name: "app.conf".to_owned(),
            layout: NginxVhostLayout::ConfD,
            path: "/etc/nginx/conf.d/app.conf".to_owned(),
            exit_code: 1,
            stderr: "invalid directive".to_owned(),
            rolled_back: true,
            restore_error: None,
        }),
        AgentResponse::ContainerCreated(CreateContainerResult {
            id: "c123456789ab".to_owned(),
            name: "web-app".to_owned(),
            image: "nginx:1.27".to_owned(),
            started: true,
            state: "running".to_owned(),
            warnings: Vec::new(),
        }),
        AgentResponse::ContainerRecreated(RecreateContainerResult {
            old_container_id: "c123456789ab".to_owned(),
            new_container_id: Some("c987654321fe".to_owned()),
            name: "web-app".to_owned(),
            image: "nginx:1.27".to_owned(),
            recreated: true,
            rolled_back: false,
            was_running: true,
            failure_reason: None,
            rollback_error: None,
            warnings: Vec::new(),
        }),
        AgentResponse::ComposeStackResult(ComposeStackActionResult {
            stack_name: "demo-stack".to_owned(),
            action: ComposeActionKind::Up,
            status: ComposeDeployStatus::Succeeded,
            exit_code: 0,
            output: "started".to_owned(),
            truncated: false,
            services: Vec::new(),
            compose_sha256: Some(sha.clone()),
            duration_ms: 25,
        }),
        AgentResponse::GitDeployResult(GitDeployOutcome {
            release_id: Uuid::new_v4(),
            slug: "billing-api".to_owned(),
            status: DeployReleaseStatus::Succeeded,
            commit_sha: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            image_tag: Some("k8sagents-app-billing-api:0123456789ab".to_owned()),
            container_id: Some("c123456789ab".to_owned()),
            build_log: "ok".to_owned(),
            truncated: false,
            error_message: None,
            duration_ms: 100,
            active_slot: Some(DeploySlot::Blue),
            active_upstream_port: Some(41001),
            nginx_vhost_filename: Some("k8sagents-app-billing-api.conf".to_owned()),
        }),
        AgentResponse::GitManifestFetched(GitManifestFetchedResult {
            slug: "billing-api".to_owned(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            manifest_path: "deploy/app.yaml".to_owned(),
            manifest_yaml: "apiVersion: v1\nkind: ConfigMap\n".to_owned(),
            manifest_sha256: sha.clone(),
            duration_ms: 40,
        }),
        AgentResponse::DbInspectResult(Box::new(DbInspectSnapshot {
            engine: DbEngine::Postgres,
            status: DbConnectionStatus::Healthy,
            server_version: "16.4".to_owned(),
            db_size_bytes: Some(1024),
            active_connections: Some(1),
            idle_connections: Some(2),
            pg_schemas: vec!["public".to_owned()],
            pg_tables: Vec::new(),
            pg_active_queries: Vec::new(),
            redis_used_memory_bytes: None,
            redis_connected_clients: None,
            redis_uptime_secs: None,
            redis_total_keys: None,
            redis_ops_per_sec: None,
            redis_info_sections: BTreeMap::new(),
            redis_key_preview: Vec::new(),
            duration_ms: 12,
            captured_at: now,
        })),
        AgentResponse::DbQueryResult(DbQueryOutput {
            engine: DbEngine::Postgres,
            columns: vec!["id".to_owned()],
            rows: vec![vec![Some("1".to_owned())]],
            row_count: 1,
            raw_output: None,
            truncated: false,
            duration_ms: 5,
        }),
        AgentResponse::DbDumpPrepared(DbDumpPreparedResult {
            dump_id: Uuid::new_v4(),
            engine: DbEngine::Postgres,
            destination: DbDumpDestination::Download,
            filename: "backup.sql.gz".to_owned(),
            compressed_bytes: 512,
            sha256_hex: sha.clone(),
            s3_uri: None,
            expires_at: Some(now),
            truncated: false,
            duration_ms: 30,
        }),
        AgentResponse::DbDumpChunk(DbDumpChunkResult {
            dump_id: Uuid::new_v4(),
            offset: 0,
            data_b64: "aGk=".to_owned(),
            chunk_bytes: 2,
            total_bytes: 2,
            eof: true,
        }),
        AgentResponse::GitDeployTeardown(GitDeployTeardownResult {
            removed_containers: 2,
            removed_nginx_vhost: true,
            warnings: Vec::new(),
        }),
        AgentResponse::IssueNginxTlsCert(IssueNginxTlsCertResult {
            domain: "app.example.com".to_owned(),
            cert_path: "/etc/letsencrypt/live/app.example.com/fullchain.pem".to_owned(),
            key_path: "/etc/letsencrypt/live/app.example.com/privkey.pem".to_owned(),
            output: "ok".to_owned(),
            renewed: true,
        }),
        AgentResponse::HostPathMoved(MoveHostPathResult {
            src_path: "/srv/a.conf".to_owned(),
            dst_path: "/srv/b.conf".to_owned(),
            entry_kind: HostFileEntryKind::File,
        }),
        AgentResponse::HostPathCopied(CopyHostPathResult {
            src_path: "/srv/a.conf".to_owned(),
            dst_path: "/srv/copy.conf".to_owned(),
            entries_copied: 1,
            bytes_copied: 128,
        }),
        AgentResponse::HostPathChmodded(ChmodHostPathResult {
            path: "/srv/a.conf".to_owned(),
            mode: 0o0644,
            mode_octal: "0644".to_owned(),
        }),
        AgentResponse::HostFilesSearched(HostFileSearchResult {
            root_path: "/srv".to_owned(),
            hits: Vec::new(),
            visited_entries: 1,
            truncated: false,
            timed_out: false,
            duration_ms: 3,
        }),
        AgentResponse::HostArchiveCreated(HostArchiveResult {
            archive_path: "/srv/bundle.tar.gz".to_owned(),
            entries_archived: 2,
            uncompressed_bytes: 512,
            compressed_bytes: 256,
            sha256: sha.clone(),
        }),
        AgentResponse::HostArchiveExtracted(HostArchiveExtractedResult {
            archive_path: "/srv/bundle.tar.gz".to_owned(),
            destination_dir: "/srv/out".to_owned(),
            entries_extracted: 2,
            bytes_extracted: 512,
            skipped_existing: 0,
        }),
        AgentResponse::ContainerLiveStats(DockerContainerLiveStatsSnapshot {
            captured_at: now,
            docker_available: true,
            containers: Vec::new(),
        }),
        AgentResponse::DockerVolumeUsage(DockerVolumeUsageReport {
            captured_at: now,
            volumes: Vec::new(),
            total_size_bytes: 0,
            total_count: 0,
            truncated: false,
        }),
        AgentResponse::DockerNetworkDetail(DockerNetworkDetailDto {
            id: "net-01".to_owned(),
            name: "app-net".to_owned(),
            driver: "bridge".to_owned(),
            scope: "local".to_owned(),
            internal: false,
            attachable: true,
            enable_ipv6: false,
            created_at: None,
            ipam_driver: "default".to_owned(),
            ipam_pools: Vec::new(),
            endpoints: Vec::new(),
            options: BTreeMap::new(),
            labels: BTreeMap::new(),
            endpoints_truncated: false,
        }),
        AgentResponse::DbTablesList(DbTablesListResult {
            database: "appdb".to_owned(),
            schemas: vec!["public".to_owned()],
            tables: Vec::new(),
            truncated: false,
            duration_ms: 4,
        }),
        AgentResponse::DbTableDetail(Box::new(DbTableDetailResult {
            schema: "public".to_owned(),
            table: "orders".to_owned(),
            row_estimate: 10,
            total_bytes: 8192,
            index_bytes: 4096,
            columns: Vec::new(),
            indexes: Vec::new(),
            preview_columns: Vec::new(),
            preview_rows: Vec::new(),
            preview_truncated: false,
            duration_ms: 5,
        })),
        AgentResponse::DbActivityList(DbActivityListResult {
            sessions: Vec::new(),
            truncated: false,
            captured_at: now,
            duration_ms: 3,
            db_stats: None,
        }),
        AgentResponse::DbSessionSignaled(DbSignalSessionResult {
            pid: 421,
            signal: PgSessionSignalKind::Cancel,
            signaled: true,
            message: "canceled".to_owned(),
        }),
        AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
            restore_id: Uuid::new_v4(),
            bytes_received: 128,
            total_expected_bytes: 256,
            expires_at: now,
        }),
        AgentResponse::DbRestoreCommitted(DbRestoreCommittedResult {
            restore_id: Uuid::new_v4(),
            bytes_compressed: 128,
            bytes_decompressed: 512,
            sha256_hex: sha,
            exit_code: 0,
            output: "COMMIT".to_owned(),
            output_truncated: false,
            duration_ms: 25,
        }),
        AgentResponse::RedisKeysBrowsed(RedisBrowseKeysResult {
            cursor: 0,
            next_cursor: 0,
            pattern: "*".to_owned(),
            keys: Vec::new(),
            truncated: false,
            duration_ms: 2,
        }),
        AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
            key: "session:1".to_owned(),
            key_type: RedisKeyType::String,
            exists: true,
            ttl_secs: -1,
            pttl_ms: Some(-1),
            memory_bytes: Some(64),
            total_items: 1,
            next_cursor: 0,
            list_offset: 0,
            string_value: Some("ok".to_owned()),
            list_values: Vec::new(),
            hash_entries: BTreeMap::new(),
            zset_entries: Vec::new(),
            stream_entries: Vec::new(),
            truncated: false,
            duration_ms: 2,
        })),
        AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
            key: "session:1".to_owned(),
            action: RedisMutateAction::Set,
            applied: true,
            affected_count: 1,
            ttl_secs: Some(60),
            stream_entry_id: None,
            duration_ms: 2,
        }),
        AgentResponse::RedisDiagnostics(Box::new(RedisDiagnosticsResult {
            server_version: "8.0.0".to_owned(),
            uptime_secs: 3600,
            used_memory_bytes: 1_048_576,
            used_memory_peak_bytes: 2_097_152,
            used_memory_rss_bytes: 3_145_728,
            maxmemory_bytes: 0,
            mem_fragmentation_ratio: Some("1.12".to_owned()),
            connected_clients: 4,
            blocked_clients: 0,
            instantaneous_ops_per_sec: 120,
            keyspace_hits: 900,
            keyspace_misses: 100,
            evicted_keys: 0,
            expired_keys: 12,
            total_keys: 42,
            slowlog_entries: Vec::new(),
            slowlog_truncated: false,
            captured_at: now,
            duration_ms: 3,
        })),
        AgentResponse::DbExplainResult(Box::new(DbExplainResult {
            analyze: false,
            planning_time_ms: Some(0.15),
            execution_time_ms: None,
            total_cost: Some(1.25),
            plan_json: serde_json::json!([{ "Plan": { "Node Type": "Result", "Total Cost": 1.25 } }]),
            truncated: false,
            duration_ms: 4,
        })),
        AgentResponse::DbLocksResult(Box::new(DbLocksResult {
            locks: Vec::new(),
            waiting_count: 0,
            blocking_root_pids: Vec::new(),
            truncated: false,
            captured_at: now,
            duration_ms: 3,
        })),
        AgentResponse::HostNginxTraffic(Box::new(HostNginxTrafficSnapshot {
            checked_at: now,
            installed: true,
            active: true,
            window_secs: 300,
            summary: HostNginxTrafficSummaryDto::default(),
            vhosts: Vec::new(),
            default_unmatched: None,
            lines_parsed: 0,
            bytes_scanned: 0,
            truncated: false,
            upstreams_truncated: false,
        })),
        AgentResponse::HostNginxLogs(Box::new(HostNginxLogsResult {
            checked_at: now,
            log_kind: NginxLogKind::Access,
            entries: Vec::new(),
            bytes_scanned: 0,
            truncated: false,
        })),
        AgentResponse::NodeNetProbeResult(NetProbeResult {
            probe_kind: NetProbeKind::Dns,
            target: "example.com".to_owned(),
            ok: true,
            latency_ms: 5,
            resolved_ips: vec!["93.184.216.34".to_owned()],
            http_status: None,
            tls_subject: None,
            tls_issuer: None,
            tls_not_after: None,
            tls_days_remaining: None,
            tls_protocol: None,
            body_snippet: None,
            error: None,
        }),
        AgentResponse::TcpSocketSummary(TcpSocketSummary {
            total_sockets: 0,
            states: BTreeMap::new(),
            top_remote_peers: Vec::new(),
            truncated: false,
            collected_at: now,
        }),
        AgentResponse::SysctlInspection(InspectSysctlResponse {
            entries: Vec::new(),
            managed_file: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
            truncated: false,
            collected_at: now,
        }),
        AgentResponse::SysctlDropInApplied(ApplySysctlDropInResponse {
            applied: Vec::new(),
            drop_in_path: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
            persisted: true,
            applied_at: now,
        }),
        AgentResponse::HostSshPosture(Box::new(HostSshPostureReport {
            sshd_installed: true,
            sshd_active: true,
            permit_root_login: Some("no".to_owned()),
            password_authentication: Some(false),
            pubkey_authentication: Some(true),
            ssh_port: Some(22),
            login_users: Vec::new(),
            authorized_keys: Vec::new(),
            sudo_nopasswd: Vec::new(),
            warnings: Vec::new(),
            collected_at: now,
        })),
        AgentResponse::DiskUsageReport(DiskUsageResponse {
            root_path: "/var/log".to_owned(),
            total_bytes: 0,
            visited_entries: 1,
            truncated: false,
            truncated_reason: None,
            root: DiskUsageNode {
                path: "/var/log".to_owned(),
                size_bytes: 0,
                file_count: 0,
                dir_count: 1,
                is_dir: true,
                children: Vec::new(),
            },
            elapsed_ms: 1,
            collected_at: now,
        }),
        AgentResponse::SwarmNodeAvailabilityUpdated {
            target_node: "node-1".to_owned(),
            availability: SwarmNodeAvailability::Active,
        },
        AgentResponse::SwarmTasks { tasks: Vec::new() },
        AgentResponse::SwarmServiceUpdated {
            service_id: "svc-1".to_owned(),
            warnings: Vec::new(),
        },
        AgentResponse::DockerVolumeMountResolved(ResolvedDockerVolumeMount {
            volume_name: "app_data".to_owned(),
            mountpoint: "/var/lib/docker/volumes/app_data/_data".to_owned(),
            driver: "local".to_owned(),
            scope: Some("local".to_owned()),
        }),
        AgentResponse::HostSecurityHardeningResult(HostSecurityHardeningReport {
            dry_run: true,
            docker_tcp_2375_closed: true,
            redis_6379_restricted: true,
            firewall_safe_active: true,
            preserved_ports: vec!["22/tcp".to_owned(), "6443/tcp".to_owned()],
            steps: vec![HardeningStepOutcome {
                step: "close_docker_tcp_2375".to_owned(),
                status: "planned".to_owned(),
                detail: "would remove tcp://0.0.0.0:2375".to_owned(),
            }],
            ..Default::default()
        }),
        AgentResponse::HostSecOpsPosture(Box::new(HostSecOpsPostureSnapshot {
            score: 95,
            grade: "A".to_owned(),
            cis_checks: vec![SecOpsCheckFindingDto {
                check_id: "cis-ssh-root-login".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Pass,
                title: "SSH root login disabled".to_owned(),
                detail: "PermitRootLogin=prohibit-password".to_owned(),
                remediation_hint: "Keep PermitRootLogin set to no or prohibit-password".to_owned(),
            }],
            fim_files_checked: 5,
            wildcard_listeners_count: 1,
            privileged_containers: Vec::new(),
            security_upgradable: 0,
            reboot_required: false,
            hardening_persisted: true,
            active_ip_bans: 1,
            scanned_at: now,
        })),
        AgentResponse::AuthIntrusionRadar(AuthIntrusionRadarSnapshot {
            failed_attempts_total: 12,
            accepted_logins_total: 2,
            offenders: vec![AuthIntrusionOffenderDto {
                source_ip: "203.0.113.42".parse().unwrap(),
                failed_count: 12,
                targeted_users_redacted: vec!["root".to_owned()],
                last_seen: Some(now),
                currently_banned: true,
            }],
            active_bans: vec![HostIpBanEntryDto {
                ip: "203.0.113.42".parse().unwrap(),
                reason: Some("brute-force".to_owned()),
                created_at: now,
                expires_at: None,
            }],
            sources_scanned: vec!["/var/log/auth.log".to_owned()],
            truncated: false,
        }),
        AgentResponse::HostIpBanlistMutated(MutateHostIpBanlistResult {
            action: IpBanAction::Ban,
            ip: "203.0.113.42".parse().unwrap(),
            chain_synced: true,
            persisted: true,
            active_bans: vec![HostIpBanEntryDto {
                ip: "203.0.113.42".parse().unwrap(),
                reason: Some("brute-force".to_owned()),
                created_at: now,
                expires_at: None,
            }],
        }),
        AgentResponse::DockerRegistryV2 {
            result: Box::new(DockerRegistryV2Result::Catalog {
                repositories: vec!["library/nginx".to_owned()],
                truncated: false,
            }),
        },
        AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "synthetic error".to_owned(),
        },
    ]
}

#[test]
fn exhaustive_agent_response_wire_roundtrip_covers_every_variant() {
    let samples = all_agent_response_samples();
    let mut seen = std::collections::HashSet::new();

    for resp in samples {
        let variant = agent_response_variant_name(&resp);
        assert!(
            seen.insert(variant),
            "duplicate variant sample in exhaustive wire test: {variant}"
        );
        let rpc = RpcResponse {
            id: Uuid::new_v4(),
            resp,
        };
        let frame = TunnelFrame::encode_rpc_response(&rpc)
            .unwrap_or_else(|err| panic!("variant `{variant}` failed encode_rpc_response: {err}"));
        let wire = frame
            .encode()
            .unwrap_or_else(|err| panic!("variant `{variant}` failed frame.encode(): {err}"));
        let decoded_frame = TunnelFrame::decode(&wire)
            .unwrap_or_else(|err| panic!("variant `{variant}` failed frame.decode(): {err}"));
        let decoded = decoded_frame
            .decode_rpc_response()
            .unwrap_or_else(|err| panic!("variant `{variant}` failed decode_rpc_response: {err}"));
        assert_eq!(
            decoded, rpc,
            "variant `{variant}` did not survive wire roundtrip"
        );
    }

    assert_eq!(
        seen.len(),
        106,
        "update all_agent_response_samples() whenever an AgentResponse variant is added"
    );
}

#[test]
fn a1_docker_list_variants_serialize_as_tagged_structs_with_default_truncation_fields() {
    let legacy_vols: AgentResponse =
        serde_json::from_str(r#"{"kind":"docker_volumes","volumes":[]}"#).unwrap();
    assert_eq!(
        legacy_vols,
        AgentResponse::DockerVolumes {
            volumes: Vec::new(),
            truncated: false,
            total_count: 0,
        }
    );

    let legacy_nets: AgentResponse =
        serde_json::from_str(r#"{"kind":"docker_networks","networks":[]}"#).unwrap();
    assert_eq!(
        legacy_nets,
        AgentResponse::DockerNetworks {
            networks: Vec::new(),
            truncated: false,
            total_count: 0,
        }
    );

    let legacy_imgs: AgentResponse =
        serde_json::from_str(r#"{"kind":"docker_images","images":[]}"#).unwrap();
    assert_eq!(
        legacy_imgs,
        AgentResponse::DockerImages {
            images: Vec::new(),
            truncated: false,
            total_count: 0,
        }
    );

    let resp = AgentResponse::DockerImages {
        images: vec![DockerImageDto {
            id: "sha256:1".to_owned(),
            repo_tags: vec!["alpine:3.20".to_owned()],
            size_bytes: 5_000_000,
            created_at: 1_700_000_000,
        }],
        truncated: true,
        total_count: 42,
    };
    let val: Value = serde_json::to_value(&resp).unwrap();
    assert_eq!(val["kind"], "docker_images");
    assert_eq!(val["truncated"], true);
    assert_eq!(val["total_count"], 42);
    assert_eq!(val["images"][0]["id"], "sha256:1");
}

#[test]
fn a3_git_deploy_rollback_enforces_and_roundtrips_allow_privileged_ports() {
    let secret_val = format!("{}_{}", concat!("synth_rb", "_env"), "776655");
    let denied = GitDeployRollbackRequest {
        release_id: Uuid::new_v4(),
        slug: "web-edge".to_owned(),
        image_tag: "k8sagents-app-web-edge:0123456789ab".to_owned(),
        env_vars: Vec::new(),
        replace_env: false,
        target_port: Some(80),
        host_port: Some(80),
        allow_privileged_ports: false,
        nginx_auto_proxy: false,
        public_domain: None,
        active_slot: None,
    };
    let err = denied.validate().unwrap_err();
    assert_eq!(err.error_code(), ErrorCode::InvalidInput);
    assert!(
        err.to_string().contains("allow_privileged_ports"),
        "unexpected error: {err}"
    );

    let allowed = GitDeployRollbackRequest {
        release_id: Uuid::new_v4(),
        slug: "web-edge".to_owned(),
        image_tag: "k8sagents-app-web-edge:0123456789ab".to_owned(),
        env_vars: vec![DeployRuntimeEnvSecret {
            key: "API_SECRET".to_owned(),
            value: SecretString::from(secret_val.clone()),
        }],
        replace_env: true,
        target_port: Some(443),
        host_port: Some(443),
        allow_privileged_ports: true,
        nginx_auto_proxy: false,
        public_domain: None,
        active_slot: None,
    };
    allowed.validate().unwrap();

    let cmd = AgentCommand::GitDeployRollback(Box::new(allowed));
    assert!(!serde_json::to_string(&cmd).unwrap().contains(&secret_val));

    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: None,
    })
    .unwrap();
    let decoded = frame.decode_rpc_request().unwrap();
    match decoded.cmd {
        AgentCommand::GitDeployRollback(req) => {
            assert!(req.allow_privileged_ports);
            assert_eq!(req.host_port, Some(443));
            assert_eq!(req.env_vars[0].value.expose_secret(), secret_val);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // Legacy JSON without `allow_privileged_ports` defaults to false fail-closed.
    let legacy_json = serde_json::json!({
        "release_id": Uuid::new_v4(),
        "slug": "web-edge",
        "image_tag": "k8sagents-app-web-edge:0123456789ab",
        "host_port": 80,
        "target_port": 80
    });
    let parsed: GitDeployRollbackRequest = serde_json::from_value(legacy_json).unwrap();
    assert!(!parsed.allow_privileged_ports);
    assert!(parsed.validate().is_err());
}

#[test]
fn a4_listening_port_dto_supports_optional_pid_and_process_name_additively() {
    let legacy: HostListeningPortDto =
        serde_json::from_str(r#"{"protocol":"tcp","bind_addr":"0.0.0.0","port":443,"inode":999}"#)
            .unwrap();
    assert_eq!(legacy.pid, None);
    assert_eq!(legacy.process_name, None);

    let serialized_none: Value = serde_json::to_value(&legacy).unwrap();
    assert!(serialized_none.get("pid").is_none());
    assert!(serialized_none.get("process_name").is_none());

    let enriched = HostListeningPortDto {
        protocol: ListeningProto::Tcp,
        bind_addr: "0.0.0.0".to_owned(),
        port: 443,
        inode: 999,
        pid: Some(1234),
        process_name: Some("nginx".to_owned()),
    };
    let encoded = serde_json::to_string(&enriched).unwrap();
    let decoded: HostListeningPortDto = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, enriched);

    // Verify `redact_in_place` scrubs secret material inside `HostListeningPortDto.process_name` idempotently.
    let secret_body = format!("{}{}", concat!("s6t2_", "proc_tok_"), "998877665544332211");
    let tainted_proc = format!("{}={secret_body}", concat!("tok", "en"));
    let mut snap = HostDeepTelemetrySnapshot {
        checked_at: Utc::now(),
        cpu_model: "Test CPU".to_owned(),
        logical_cores: 2,
        per_core_pct: vec![1.0, 2.0],
        load_1m: 0.1,
        load_5m: 0.1,
        load_15m: 0.1,
        uptime_secs: 100,
        kernel_version: "6.8.0".to_owned(),
        os_pretty_name: "Ubuntu".to_owned(),
        mem_total_bytes: 1024,
        mem_used_bytes: 512,
        mem_available_bytes: 512,
        mem_buffers_bytes: 0,
        mem_cached_bytes: 0,
        swap_total_bytes: 0,
        swap_used_bytes: 0,
        mounts: Vec::new(),
        disk_io: Vec::new(),
        network_interfaces: Vec::new(),
        listening_ports: vec![HostListeningPortDto {
            protocol: ListeningProto::Tcp,
            bind_addr: "127.0.0.1".to_owned(),
            port: 8080,
            inode: 777,
            pid: Some(4321),
            process_name: Some(tainted_proc),
        }],
        top_processes: Vec::new(),
        thermal_zones: Vec::new(),
        containers: Vec::new(),
        docker_available: false,
    };
    snap.redact_in_place();
    let after_first = snap.listening_ports[0].process_name.clone().unwrap();
    assert!(!after_first.contains(&secret_body));
    assert!(after_first.contains("[REDACTED]"));
    snap.redact_in_place();
    assert_eq!(
        snap.listening_ports[0].process_name.as_deref(),
        Some(after_first.as_str())
    );
}
