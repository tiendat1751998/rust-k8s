//! Tunnel RPC wire secret serialization (`WireCmd`/`WireRunRestore`) and `AgentCommand` domain validators.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use uuid::Uuid;

use crate::agent_lease::SignedRpcAuth;
use crate::backup_contracts::{BackupDriver, BackupDriverOptions, validate_backup_exec_params};
use crate::db_ops::{
    DbDumpDestination, DbEngine, serialize_wire_db_dump_prepare, serialize_wire_db_inspect,
    serialize_wire_db_query,
};
use crate::db_ops_ext_wire::{
    serialize_wire_db_explain, serialize_wire_db_inspect_locks, serialize_wire_db_inspect_table,
    serialize_wire_db_list_activity, serialize_wire_db_list_tables,
    serialize_wire_db_restore_begin, serialize_wire_db_signal_session,
    serialize_wire_redis_browse_keys, serialize_wire_redis_get_key,
    serialize_wire_redis_inspect_diagnostics, serialize_wire_redis_mutate_key,
    serialize_wire_stream_db_dump,
};
use crate::docker_ops_contracts::{
    is_valid_container_exec_user, serialize_wire_compose_stack_action,
    serialize_wire_create_container, serialize_wire_recreate_container,
    serialize_wire_stream_compose_stack_action, serialize_wire_stream_docker_pull,
};
use crate::docker_ops_wire::serialize_wire_update_swarm_service;
use crate::docker_stacks::{
    DockerStackSpec, EphemeralRegistryAuth, MAX_CONTAINER_LOG_TAIL_LINES,
    MAX_CONTAINER_STOP_TIMEOUT_SECS, is_reserved_network_name, is_valid_docker_name,
    validate_ephemeral_registry_auth, validate_network_driver, validate_volume_driver,
};
use crate::error::{DomainError, MAX_PAGE_LIMIT};
use crate::git_deploy::{
    serialize_wire_git_deploy_build, serialize_wire_git_deploy_rollback,
    serialize_wire_git_fetch_manifest, serialize_wire_stream_git_deploy_build,
};
use crate::ids::BackupRunId;
use crate::registry_v2::serialize_wire_inspect_docker_registry_v2;
use crate::swarm_ops::MAX_SWARM_SERVICE_LOG_TAIL_LINES;

use super::commands::AgentCommand;
use super::dtos::{
    BackupDestKind, SecretRefName, bad_in, blank, valid_docker_ident, valid_exec_cmd, valid_pty,
};

/// Wire-only serializer that emits live key/token material strictly for encrypted WSS frames.
#[derive(Serialize)]
pub(super) struct WireRpcRequest<'a> {
    pub(super) id: Uuid,
    pub(super) cmd: WireCmd<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) auth: Option<&'a SignedRpcAuth>,
}

pub(super) struct WireCmd<'a>(pub(super) &'a AgentCommand);

/// Serializes `cmd` through wire-level [`WireCmd`] into a canonical sorted [`serde_json::Value`].
pub(crate) fn serialize_wire_command_value(
    cmd: &AgentCommand,
) -> Result<serde_json::Value, DomainError> {
    serde_json::to_value(WireCmd(cmd))
        .map_err(|err| DomainError::Internal(format!("wire command serialization failed: {err}")))
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireRunRestore<'a> {
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: &'a str,
        secret_ref: &'a SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: &'a str,
        dry_run: bool,
        x25519_private_key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        presigned_get_url: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_sha256_manifest: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        driver_options: &'a BackupDriverOptions,
    },
}

impl serde::Serialize for WireCmd<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            AgentCommand::RunRestore {
                run_id,
                source_run_id,
                driver,
                target_path_or_db,
                secret_ref,
                dest_kind,
                artifact_uri,
                dry_run,
                x25519_private_key,
                presigned_get_url,
                expected_sha256_manifest,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => WireRunRestore::RunRestore {
                run_id: *run_id,
                source_run_id: *source_run_id,
                driver: *driver,
                target_path_or_db,
                secret_ref,
                dest_kind: *dest_kind,
                artifact_uri,
                dry_run: *dry_run,
                x25519_private_key: x25519_private_key.expose_secret(),
                presigned_get_url: presigned_get_url.as_ref().map(ExposeSecret::expose_secret),
                expected_sha256_manifest: expected_sha256_manifest.as_deref(),
                bwlimit_kbps: *bwlimit_kbps,
                timeout_secs: *timeout_secs,
                driver_options,
            }
            .serialize(serializer),
            AgentCommand::RotateAgentToken(req) => {
                #[derive(Serialize)]
                #[serde(tag = "kind", rename_all = "snake_case")]
                enum WireRotateAgentToken<'a> {
                    RotateAgentToken { new_token: &'a str, grace_secs: u64 },
                }
                WireRotateAgentToken::RotateAgentToken {
                    new_token: req.new_token.expose_secret(),
                    grace_secs: req.grace_secs,
                }
                .serialize(serializer)
            }
            AgentCommand::CreateContainer(req) => serialize_wire_create_container(req, serializer),
            AgentCommand::RecreateContainer(req) => {
                serialize_wire_recreate_container(req, serializer)
            }
            AgentCommand::ComposeStackAction(req) => {
                serialize_wire_compose_stack_action(req, serializer)
            }
            AgentCommand::StreamComposeAction(req) => {
                serialize_wire_stream_compose_stack_action(req, serializer)
            }
            AgentCommand::StreamDockerPull(req) => {
                serialize_wire_stream_docker_pull(req, serializer)
            }
            AgentCommand::GitDeployBuild(req) => serialize_wire_git_deploy_build(req, serializer),
            AgentCommand::StreamGitDeployBuild(req) => {
                serialize_wire_stream_git_deploy_build(req, serializer)
            }
            AgentCommand::GitDeployRollback(req) => {
                serialize_wire_git_deploy_rollback(req, serializer)
            }
            AgentCommand::GitFetchManifest(req) => {
                serialize_wire_git_fetch_manifest(req, serializer)
            }
            AgentCommand::DbInspect(req) => serialize_wire_db_inspect(req, serializer),
            AgentCommand::DbQuery(req) => serialize_wire_db_query(req, serializer),
            AgentCommand::DbDumpPrepare(req) => serialize_wire_db_dump_prepare(req, serializer),
            AgentCommand::DbListTables(req) => serialize_wire_db_list_tables(req, serializer),
            AgentCommand::DbInspectTable(req) => serialize_wire_db_inspect_table(req, serializer),
            AgentCommand::DbListActivity(req) => serialize_wire_db_list_activity(req, serializer),
            AgentCommand::DbSignalSession(req) => serialize_wire_db_signal_session(req, serializer),
            AgentCommand::StreamDbDump(req) => serialize_wire_stream_db_dump(req, serializer),
            AgentCommand::DbRestoreBegin(req) => serialize_wire_db_restore_begin(req, serializer),
            AgentCommand::RedisBrowseKeys(req) => serialize_wire_redis_browse_keys(req, serializer),
            AgentCommand::RedisGetKey(req) => serialize_wire_redis_get_key(req, serializer),
            AgentCommand::RedisMutateKey(req) => serialize_wire_redis_mutate_key(req, serializer),
            AgentCommand::RedisInspectDiagnostics(req) => {
                serialize_wire_redis_inspect_diagnostics(req, serializer)
            }
            AgentCommand::DbExplain(req) => serialize_wire_db_explain(req, serializer),
            AgentCommand::DbInspectLocks(req) => serialize_wire_db_inspect_locks(req, serializer),
            AgentCommand::UpdateSwarmService(req) => {
                serialize_wire_update_swarm_service(req, serializer)
            }
            AgentCommand::InspectDockerRegistryV2(req) => {
                serialize_wire_inspect_docker_registry_v2(req, serializer)
            }
            other => other.serialize(serializer),
        }
    }
}

pub(super) fn check_time_range(
    since: &Option<DateTime<Utc>>,
    until: &Option<DateTime<Utc>>,
) -> Result<(), DomainError> {
    if let (Some(s), Some(u)) = (since, until)
        && u < s
    {
        return Err(bad_in("until must be >= since"));
    }
    Ok(())
}

pub(super) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn validate_backup_fields(
    driver: BackupDriver,
    target: &str,
    pub_key: &str,
    dest_uri: &str,
    bwlimit_kbps: Option<u32>,
    timeout_secs: Option<u32>,
    driver_options: &BackupDriverOptions,
) -> Result<(), DomainError> {
    if blank(target) || blank(pub_key) || blank(dest_uri) {
        return Err(bad_in("backup fields empty"));
    }
    validate_backup_exec_params(driver, bwlimit_kbps, timeout_secs, driver_options)
}

pub(super) fn validate_restore_core(
    target: &str,
    artifact_uri: &str,
    priv_key: &SecretString,
    presigned: &Option<SecretString>,
    sha: Option<&str>,
) -> Result<(), DomainError> {
    let bad_url = presigned.as_ref().is_some_and(|s| {
        let v = s.expose_secret().trim();
        v.is_empty() || (!v.starts_with("https://") && !v.starts_with("http://"))
    });
    if blank(target)
        || blank(artifact_uri)
        || blank(priv_key.expose_secret())
        || bad_url
        || sha.is_some_and(|h| !is_hex64(h))
    {
        return Err(bad_in("restore fields empty or invalid"));
    }
    Ok(())
}

pub(super) fn validate_docker_stack_deploy(
    stack_name: &str,
    spec_sha256: &str,
    spec: &DockerStackSpec,
    registries: &[EphemeralRegistryAuth],
) -> Result<(), DomainError> {
    if !is_valid_docker_name(stack_name) {
        return Err(bad_in("invalid stack_name"));
    }
    if !is_hex64(spec_sha256) {
        return Err(bad_in("invalid spec_sha256"));
    }
    spec.validate_bounds().map_err(DomainError::InvalidInput)?;
    if registries.len() > 32 {
        return Err(bad_in("too many registry credentials"));
    }
    for reg in registries {
        validate_ephemeral_registry_auth(reg)?;
    }
    Ok(())
}

pub(super) fn validate_docker_volume_create(
    name: &str,
    driver: Option<&str>,
    labels: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    if !is_valid_docker_name(name) {
        return Err(bad_in("invalid volume name"));
    }
    validate_volume_driver(driver).map_err(DomainError::InvalidInput)?;
    (labels.len() <= 64)
        .then_some(())
        .ok_or_else(|| bad_in("too many volume labels"))
}

pub(super) fn validate_docker_network_create(
    name: &str,
    driver: Option<&str>,
    labels: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    if !is_valid_docker_name(name) || is_reserved_network_name(name) {
        return Err(bad_in("invalid or reserved network name"));
    }
    validate_network_driver(driver).map_err(DomainError::InvalidInput)?;
    (labels.len() <= 64)
        .then_some(())
        .ok_or_else(|| bad_in("too many network labels"))
}

pub(super) fn validate_docker_image_pull(
    image: &str,
    registry: Option<&EphemeralRegistryAuth>,
) -> Result<(), DomainError> {
    if image.trim().is_empty() || image.len() > 512 || image.chars().any(char::is_control) {
        return Err(bad_in("invalid image reference"));
    }
    if let Some(reg) = registry {
        validate_ephemeral_registry_auth(reg)?;
    }
    Ok(())
}

pub(super) fn validate_agent_command(cmd: &AgentCommand) -> Result<(), DomainError> {
    let msg = match cmd {
        AgentCommand::ReadJournal { lines: n, .. } if !(1..=200).contains(n) => "lines 1..=200",
        AgentCommand::StreamLogs { tail_lines: n, .. } if *n > 1000 => "tail_lines <= 1000",
        AgentCommand::QueryLogs {
            limit: n,
            since,
            until,
            ..
        } => {
            if !(1..=MAX_PAGE_LIMIT).contains(n) {
                return Err(bad_in("limit 1..=100"));
            }
            return check_time_range(since, until);
        }
        AgentCommand::QueryLogHistogram {
            window_secs: w,
            bucket_secs: b,
            since,
            until,
            ..
        } => {
            if *w == 0 || *b == 0 || w.div_ceil(*b) > 240 {
                return Err(bad_in("bad histogram window"));
            }
            return check_time_range(since, until);
        }
        AgentCommand::RestartContainer { container_id: id }
        | AgentCommand::InspectContainer { container_id: id }
        | AgentCommand::StartContainer { container_id: id }
        | AgentCommand::PauseContainer { container_id: id }
        | AgentCommand::UnpauseContainer { container_id: id }
        | AgentCommand::RemoveContainer {
            container_id: id, ..
        } if !valid_docker_ident(id) => "invalid container_id",
        AgentCommand::InspectContainerLiveStats {
            container_id: Some(id),
        } if !valid_docker_ident(id) => "invalid container_id",
        AgentCommand::InspectDockerNetworkDetail { id_or_name }
            if !valid_docker_ident(id_or_name) =>
        {
            "invalid docker network id_or_name"
        }
        AgentCommand::StopContainer {
            container_id: id,
            timeout_secs: t,
        } if !valid_docker_ident(id) || !(1..=MAX_CONTAINER_STOP_TIMEOUT_SECS).contains(t) => {
            "invalid stop_container params"
        }
        AgentCommand::ReadContainerLogs {
            container_id: id,
            tail_lines: n,
        } if !valid_docker_ident(id) || !(1..=MAX_CONTAINER_LOG_TAIL_LINES).contains(n) => {
            "invalid read_container_logs params"
        }
        AgentCommand::ScaleSwarmService {
            service_id: id,
            replicas: r,
        } if !valid_docker_ident(id) || *r > 500 => "invalid swarm scale params",
        AgentCommand::InspectSwarmService { service_id: id } if !valid_docker_ident(id) => {
            "invalid service_id"
        }
        AgentCommand::DrainNode { target_node: n } if !valid_docker_ident(n) => {
            "invalid target_node"
        }
        AgentCommand::ExecContainer {
            container_id: id,
            cmd,
            cols: c,
            rows: r,
            user,
            ..
        } if !valid_docker_ident(id)
            || !valid_exec_cmd(cmd)
            || !valid_pty(*c, *r)
            || user
                .as_deref()
                .is_some_and(|u| !is_valid_container_exec_user(u)) =>
        {
            "bad exec params"
        }
        AgentCommand::RunBackup {
            driver,
            target_path_or_db,
            x25519_public_key,
            dest_uri,
            bwlimit_kbps,
            timeout_secs,
            driver_options,
            ..
        } => {
            return validate_backup_fields(
                *driver,
                target_path_or_db,
                x25519_public_key,
                dest_uri,
                *bwlimit_kbps,
                *timeout_secs,
                driver_options,
            );
        }
        AgentCommand::RunRestore {
            driver,
            target_path_or_db,
            artifact_uri,
            x25519_private_key,
            presigned_get_url,
            expected_sha256_manifest,
            bwlimit_kbps,
            timeout_secs,
            driver_options,
            ..
        } => {
            validate_restore_core(
                target_path_or_db,
                artifact_uri,
                x25519_private_key,
                presigned_get_url,
                expected_sha256_manifest.as_deref(),
            )?;
            return validate_backup_exec_params(
                *driver,
                *bwlimit_kbps,
                *timeout_secs,
                driver_options,
            );
        }
        AgentCommand::OpenHostPty { cols: c, rows: r } if !valid_pty(*c, *r) => "invalid pty dims",
        AgentCommand::ListHostProcesses { limit: n } if !(1..=200).contains(n) => "limit 1..=200",
        AgentCommand::DeployDockerStack {
            stack_name,
            spec_sha256,
            spec,
            registries,
            ..
        } => return validate_docker_stack_deploy(stack_name, spec_sha256, spec, registries),
        AgentCommand::InspectDockerStack { stack_name }
        | AgentCommand::RemoveDockerStack { stack_name, .. }
            if !is_valid_docker_name(stack_name) =>
        {
            "invalid stack_name"
        }
        AgentCommand::CreateDockerVolume {
            name,
            driver,
            labels,
        } => return validate_docker_volume_create(name, driver.as_deref(), labels),
        AgentCommand::RemoveDockerVolume { name, .. } if !is_valid_docker_name(name) => {
            "invalid volume name"
        }
        AgentCommand::CreateDockerNetwork {
            name,
            driver,
            labels,
            ..
        } => return validate_docker_network_create(name, driver.as_deref(), labels),
        AgentCommand::RemoveDockerNetwork { id_or_name }
            if {
                let t = id_or_name.trim();
                t.is_empty() || t.len() > 128 || is_reserved_network_name(t)
            } =>
        {
            "invalid or reserved network id_or_name"
        }
        AgentCommand::PullDockerImage { image, registry } => {
            return validate_docker_image_pull(image, registry.as_ref());
        }
        AgentCommand::RemoveDockerImage { image_id, .. }
            if image_id.trim().is_empty()
                || image_id.len() > 256
                || image_id.chars().any(char::is_control) =>
        {
            "invalid image_id"
        }
        AgentCommand::K8sApiProxy(r) => return r.validate(),
        AgentCommand::CaptureHostBaseline(r) => return r.validate(),
        AgentCommand::RotateAgentToken(r) => return r.validate(),
        AgentCommand::InspectPgReplication(r) => return r.validate(),
        AgentCommand::PromotePgStandby(r) => return r.validate(),
        AgentCommand::InspectK8sNodeHealth(r) => return r.validate(),
        AgentCommand::RemediateK8sNode(r) => return r.validate(),
        AgentCommand::InspectHostDeepTelemetry(r) => return r.validate(),
        AgentCommand::ListSystemdUnits(r) => return r.validate(),
        AgentCommand::InspectK8sClusterDiscovery(r) => return r.validate(),
        AgentCommand::ListHostDir(r) => return r.validate(),
        AgentCommand::ReadHostFileChunk(r) => return r.validate(),
        AgentCommand::WriteHostFile(r) => return r.validate(),
        AgentCommand::BeginHostFileWrite(r) => return r.validate(),
        AgentCommand::AppendHostFileChunk(r) => return r.validate(),
        AgentCommand::CommitHostFileWrite(r) => return r.validate(),
        AgentCommand::AbortHostFileWrite(r) => return r.validate(),
        AgentCommand::CreateHostDir(r) => return r.validate(),
        AgentCommand::DeleteHostPath(r) => return r.validate(),
        AgentCommand::RunHostScript(r) => return r.validate(),
        AgentCommand::SignalHostProcess(r) => return r.validate(),
        AgentCommand::InspectHostFirewall(r) => return r.validate(),
        AgentCommand::AddFirewallRule(r) => return r.validate(),
        AgentCommand::DeleteFirewallRule(r) => return r.validate(),
        AgentCommand::ListHostPackages(r) => return r.validate(),
        AgentCommand::RefreshAptIndex(r) => return r.validate(),
        AgentCommand::UpgradeHostPackages(r) => return r.validate(),
        AgentCommand::ListHostSchedules(r) => return r.validate(),
        AgentCommand::UpsertManagedCronJob(r) => return r.validate(),
        AgentCommand::DeleteManagedCronJob(r) => return r.validate(),
        AgentCommand::InspectHostNginx(r) => return r.validate(),
        AgentCommand::ReadHostNginxVhost(r) => return r.validate(),
        AgentCommand::ApplyHostNginxVhost(r) => return r.validate(),
        AgentCommand::DeleteHostNginxVhost(r) => return r.validate(),
        AgentCommand::CreateContainer(r) => return r.validate(),
        AgentCommand::RecreateContainer(r) => return r.validate(),
        AgentCommand::ComposeStackAction(r) => return r.validate(),
        AgentCommand::GitDeployBuild(r) => return r.validate(),
        AgentCommand::GitDeployRollback(r) => return r.validate(),
        AgentCommand::GitFetchManifest(r) => return r.validate(),
        AgentCommand::DbInspect(r) => return r.validate(),
        AgentCommand::DbQuery(r) => return r.validate(),
        AgentCommand::DbDumpPrepare(r) => return r.validate(),
        AgentCommand::DbDumpReadChunk(r) => return r.validate(),
        AgentCommand::GitDeployTeardown(r) => return r.validate(),
        AgentCommand::IssueNginxTlsCert(r) => return r.validate(),
        AgentCommand::StreamGitDeployBuild(r) => return r.validate(),
        AgentCommand::StreamScriptExecution(r) => return r.validate(),
        AgentCommand::StreamComposeAction(r) => return r.validate(),
        AgentCommand::StreamDockerPull(r) => return r.validate(),
        AgentCommand::StreamDockerLogs {
            container_id,
            tail,
            follow,
            ..
        } if !valid_docker_ident(container_id) || *tail > 5000 || (*tail == 0 && !*follow) => {
            "invalid stream_docker_logs params"
        }
        AgentCommand::StreamHostJournal { lines, follow, .. }
            if *lines > 1000 || (*lines == 0 && !*follow) =>
        {
            "invalid stream_host_journal lines (0..=1000)"
        }
        AgentCommand::StreamAptUpgrade(r) => return r.validate(),
        AgentCommand::MoveHostPath(r) => return r.validate(),
        AgentCommand::CopyHostPath(r) => return r.validate(),
        AgentCommand::ChmodHostPath(r) => return r.validate(),
        AgentCommand::SearchHostFiles(r) => return r.validate(),
        AgentCommand::CompressHostPaths(r) => return r.validate(),
        AgentCommand::ExtractHostArchive(r) => return r.validate(),
        AgentCommand::DbListTables(r) => return r.validate(),
        AgentCommand::DbInspectTable(r) => return r.validate(),
        AgentCommand::DbListActivity(r) => return r.validate(),
        AgentCommand::DbSignalSession(r) => return r.validate(),
        AgentCommand::StreamDbDump(r) => {
            r.validate()?;
            if r.target.engine != DbEngine::Postgres {
                return Err(bad_in("StreamDbDump requires postgres engine"));
            }
            if r.destination != DbDumpDestination::Download {
                return Err(bad_in("StreamDbDump requires download destination"));
            }
            return Ok(());
        }
        AgentCommand::DbRestoreBegin(r) => return r.validate(),
        AgentCommand::DbRestoreChunk(r) => return r.validate(),
        AgentCommand::DbRestoreCommit(r) => return r.validate(),
        AgentCommand::DbRestoreAbort(r) => return r.validate(),
        AgentCommand::RedisBrowseKeys(r) => return r.validate(),
        AgentCommand::RedisGetKey(r) => return r.validate(),
        AgentCommand::RedisMutateKey(r) => return r.validate(),
        AgentCommand::RedisInspectDiagnostics(r) => return r.validate(),
        AgentCommand::DbExplain(r) => return r.validate(),
        AgentCommand::DbInspectLocks(r) => return r.validate(),
        AgentCommand::InspectHostNginxTraffic(r) => return r.validate(),
        AgentCommand::QueryHostNginxLogs(r) => return r.validate(),
        AgentCommand::RunNodeNetProbe(r) => return r.validate(),
        AgentCommand::ReadKernelAndPriorityJournal(r) => return r.validate(),
        AgentCommand::InspectSysctl(r) => return r.validate(),
        AgentCommand::ApplySysctlDropIn(r) => return r.validate(),
        AgentCommand::AnalyzeDiskUsage(r) => return r.validate(),
        AgentCommand::SetSwarmNodeAvailability { target_node, .. }
            if !valid_docker_ident(target_node) =>
        {
            "invalid target_node"
        }
        AgentCommand::ListSwarmTasks { service_id } if !valid_docker_ident(service_id) => {
            "invalid service_id"
        }
        AgentCommand::UpdateSwarmService(r) => return r.validate(),
        AgentCommand::StreamSwarmServiceLogs {
            service_id,
            tail_lines,
            follow,
        } if !valid_docker_ident(service_id)
            || *tail_lines > MAX_SWARM_SERVICE_LOG_TAIL_LINES
            || (*tail_lines == 0 && !*follow) =>
        {
            "invalid stream_swarm_service_logs params"
        }
        AgentCommand::ResolveDockerVolumeMount { volume_name }
            if !is_valid_docker_name(volume_name) =>
        {
            "invalid volume_name"
        }
        AgentCommand::ApplyHostSecurityHardening(r) => return r.validate(),
        AgentCommand::ScanHostSecOpsPosture(r) => return r.validate(),
        AgentCommand::InspectAuthIntrusionRadar(r) => return r.validate(),
        AgentCommand::MutateHostIpBanlist(r) => return r.validate(),
        AgentCommand::InspectDockerRegistryV2(r) => return r.validate(),
        AgentCommand::ShipLogArchives { s3_uri } => {
            crate::s3::parse_s3_uri_parts(s3_uri, false).map_err(bad_in)?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    Err(bad_in(msg))
}
