//! Binary `TunnelFrame` codec, RPC envelopes, wire secret serializer, and command boundary validation.

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup_contracts::{
    BackupDriver, BackupDriverOptions, BackupProgressFrame, validate_backup_exec_params,
};
use crate::db_ops::{
    DbDumpDestination, DbEngine, serialize_wire_db_dump_prepare, serialize_wire_db_inspect,
    serialize_wire_db_query,
};
use crate::db_ops_ext::{
    serialize_wire_db_inspect_table, serialize_wire_db_list_activity,
    serialize_wire_db_list_tables, serialize_wire_db_restore_begin,
    serialize_wire_db_signal_session, serialize_wire_redis_browse_keys,
    serialize_wire_redis_get_key, serialize_wire_redis_mutate_key, serialize_wire_stream_db_dump,
};
use crate::docker_ops_contracts::{
    is_valid_container_exec_user, serialize_wire_compose_stack_action,
    serialize_wire_create_container, serialize_wire_recreate_container,
    serialize_wire_stream_compose_stack_action, serialize_wire_stream_docker_pull,
};
use crate::docker_stacks::{
    MAX_CONTAINER_LOG_TAIL_LINES, MAX_CONTAINER_STOP_TIMEOUT_SECS, is_reserved_network_name,
    is_valid_docker_name,
};
use crate::error::{DomainError, MAX_PAGE_LIMIT};
use crate::git_deploy::{
    serialize_wire_git_deploy_build, serialize_wire_git_deploy_rollback,
    serialize_wire_git_fetch_manifest, serialize_wire_stream_git_deploy_build,
};
use crate::ids::BackupRunId;
use crate::log_archive::LogArchiveManifestFrame;

use super::commands::AgentCommand;
use super::dtos::{
    BackupDestKind, MetricsBatch, SecretRefName, TunnelHeartbeat, bad_in, check_time_range,
    valid_docker_ident, valid_exec_cmd, valid_pty, validate_backup_fields,
    validate_docker_image_pull, validate_docker_network_create, validate_docker_stack_deploy,
    validate_docker_volume_create, validate_restore_core,
};
use super::responses::{AgentResponse, validate_rpc_response};
use super::stream_chunks::StreamOutputChunk;

pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576;
/// Maximum base64 character length allowed per terminal `Stdin` chunk (`64 KiB` raw payload).
pub const MAX_TERMINAL_STDIN_B64_LEN: usize = 87_384;
const FRAME_HEADER_LEN: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    Heartbeat = 1,
    MetricsBatch = 2,
    LogBatch = 3,
    RpcRequest = 4,
    RpcResponse = 5,
    StreamData = 6,
    StreamClose = 7,
    BackupProgress = 8,
    LogArchiveManifest = 9,
}

impl FrameKind {
    fn from_u8(byte: u8) -> Result<Self, DomainError> {
        Ok(match byte {
            1 => Self::Heartbeat,
            2 => Self::MetricsBatch,
            3 => Self::LogBatch,
            4 => Self::RpcRequest,
            5 => Self::RpcResponse,
            6 => Self::StreamData,
            7 => Self::StreamClose,
            8 => Self::BackupProgress,
            9 => Self::LogArchiveManifest,
            _ => return Err(bad_frame(&format!("unknown frame kind: {byte}"))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelFrame {
    pub version: u8,
    pub stream_id: u64,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequest {
    pub id: Uuid,
    pub cmd: AgentCommand,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcResponse {
    pub id: Uuid,
    pub resp: AgentResponse,
}

fn bad_frame(msg: &str) -> DomainError {
    DomainError::InvalidFrame(msg.to_owned())
}

fn frame_len_u32(len: usize) -> Result<u32, DomainError> {
    u32::try_from(len)
        .ok()
        .filter(|_| len <= MAX_TUNNEL_FRAME_BYTES)
        .ok_or(DomainError::FrameTooLarge {
            size: len,
            max: MAX_TUNNEL_FRAME_BYTES,
        })
}

/// Wire-only serializer that emits live key/token material strictly for encrypted WSS frames.
#[derive(Serialize)]
struct WireRpcRequest<'a> {
    id: Uuid,
    cmd: WireCmd<'a>,
}

struct WireCmd<'a>(&'a AgentCommand);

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
            other => other.serialize(serializer),
        }
    }
}

impl TunnelFrame {
    fn encode_json<T: Serialize>(kind: FrameKind, value: &T) -> Result<Self, DomainError> {
        let payload =
            serde_json::to_vec(value).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind,
            payload,
        })
    }

    fn expect_kind(&self, expected: FrameKind) -> Result<&[u8], DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != expected {
            return Err(bad_frame(&format!("expected {expected:?} frame kind")));
        }
        let _len = frame_len_u32(self.payload.len())?;
        Ok(&self.payload)
    }

    /// Serializes a frame after verifying payload length fits within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        let payload_len = frame_len_u32(self.payload.len())?;
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&[self.version, self.kind as u8]);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a wire frame, rejecting oversize payload lengths before allocating buffers.
    pub fn decode(bytes: &[u8]) -> Result<Self, DomainError> {
        let Some((hdr, body)) = bytes.split_first_chunk::<FRAME_HEADER_LEN>() else {
            return Err(bad_frame("frame shorter than 14-byte header"));
        };
        let [ver, kb, s0, s1, s2, s3, s4, s5, s6, s7, l0, l1, l2, l3] = *hdr;
        if ver != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {ver}")));
        }
        let kind = FrameKind::from_u8(kb)?;
        let stream_id = u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
        let payload_len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let expected = frame_len_u32(payload_len)? as usize;
        if body.len() != expected {
            return Err(bad_frame("frame length mismatch"));
        }
        Ok(Self {
            version: ver,
            stream_id,
            kind,
            payload: body.to_vec(),
        })
    }

    /// Encodes a validated [`RpcRequest`] into an `RpcRequest` tunnel frame.
    pub fn encode_rpc_request(req: &RpcRequest) -> Result<Self, DomainError> {
        req.cmd.validate()?;
        Self::encode_json(
            FrameKind::RpcRequest,
            &WireRpcRequest {
                id: req.id,
                cmd: WireCmd(&req.cmd),
            },
        )
    }

    /// Decodes and validates an [`RpcRequest`] from an `RpcRequest` frame.
    pub fn decode_rpc_request(&self) -> Result<RpcRequest, DomainError> {
        let payload = self.expect_kind(FrameKind::RpcRequest)?;
        serde_json::from_slice(payload).map_err(|err| DomainError::InvalidInput(err.to_string()))
    }

    /// Encodes an [`RpcResponse`] into an `RpcResponse` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_rpc_response(resp: &RpcResponse) -> Result<Self, DomainError> {
        Self::encode_json(FrameKind::RpcResponse, resp)
    }

    /// Decodes an [`RpcResponse`] from an `RpcResponse` frame after enforcing bounds.
    pub fn decode_rpc_response(&self) -> Result<RpcResponse, DomainError> {
        let decoded = self.decode_rpc_response_raw()?;
        validate_rpc_response(&decoded.resp)?;
        Ok(decoded)
    }

    /// Decodes an [`RpcResponse`] frame, converting post-JSON validation failures into
    /// `AgentResponse::Error { code: ErrorCode::InvalidInput, .. }` while preserving `RpcResponse.id`.
    pub fn decode_rpc_response_or_rpc_error(&self) -> Result<RpcResponse, DomainError> {
        let decoded = self.decode_rpc_response_raw()?;
        if let Err(err) = validate_rpc_response(&decoded.resp) {
            return Ok(RpcResponse {
                id: decoded.id,
                resp: AgentResponse::Error {
                    code: crate::ErrorCode::InvalidInput,
                    message: err.to_string(),
                },
            });
        }
        Ok(decoded)
    }

    fn decode_rpc_response_raw(&self) -> Result<RpcResponse, DomainError> {
        let payload = self.expect_kind(FrameKind::RpcResponse)?;
        serde_json::from_slice(payload).map_err(|err| DomainError::InvalidFrame(err.to_string()))
    }

    /// Encodes a [`TunnelHeartbeat`] payload into a `Heartbeat` tunnel frame.
    pub fn encode_heartbeat(hb: &TunnelHeartbeat) -> Result<Self, DomainError> {
        if let Some(ref summary) = hb.health_summary {
            summary.validate()?;
        }
        Self::encode_json(FrameKind::Heartbeat, hb)
    }

    /// Decodes an optional [`TunnelHeartbeat`] from a `Heartbeat` frame (`Ok(None)` when payload is empty).
    pub fn decode_heartbeat(&self) -> Result<Option<TunnelHeartbeat>, DomainError> {
        let payload = self.expect_kind(FrameKind::Heartbeat)?;
        if payload.is_empty() {
            return Ok(None);
        }
        let hb: TunnelHeartbeat = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        if let Some(ref summary) = hb.health_summary {
            summary.validate()?;
        }
        Ok(Some(hb))
    }

    /// Encodes a [`MetricsBatch`] payload into a `MetricsBatch` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_metrics_batch(batch: &MetricsBatch) -> Result<Self, DomainError> {
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        Self::encode_json(FrameKind::MetricsBatch, batch)
    }

    /// Decodes a [`MetricsBatch`] from a `MetricsBatch` frame after enforcing bounds.
    pub fn decode_metrics_batch(&self) -> Result<MetricsBatch, DomainError> {
        let payload = self.expect_kind(FrameKind::MetricsBatch)?;
        let batch: MetricsBatch = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        Ok(batch)
    }

    /// Encodes a validated [`BackupProgressFrame`] into a `BackupProgress` tunnel frame (`kind = 8`).
    pub fn backup_progress(progress: &BackupProgressFrame) -> Result<Self, DomainError> {
        Self::encode_backup_progress(progress)
    }

    /// Encodes a validated [`BackupProgressFrame`] into a `BackupProgress` tunnel frame.
    pub fn encode_backup_progress(progress: &BackupProgressFrame) -> Result<Self, DomainError> {
        progress.validate()?;
        let scrubbed = BackupProgressFrame::new_redacted(
            progress.run_id,
            progress.phase,
            progress.bytes_processed,
            progress.throughput_bps,
            progress.log_line.as_deref(),
        );
        scrubbed.validate()?;
        Self::encode_json(FrameKind::BackupProgress, &scrubbed)
    }

    /// Decodes and validates a [`BackupProgressFrame`] from a `BackupProgress` tunnel frame.
    pub fn decode_backup_progress(&self) -> Result<BackupProgressFrame, DomainError> {
        let payload = self.expect_kind(FrameKind::BackupProgress)?;
        let progress: BackupProgressFrame = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        progress.validate()?;
        Ok(progress)
    }

    /// Encodes a validated [`LogArchiveManifestFrame`] into a `LogArchiveManifest` tunnel frame (`kind = 9`).
    pub fn encode_log_archive_manifest(
        manifest: &LogArchiveManifestFrame,
    ) -> Result<Self, DomainError> {
        manifest.validate()?;
        Self::encode_json(FrameKind::LogArchiveManifest, manifest)
    }

    /// Decodes and validates a [`LogArchiveManifestFrame`] from a `LogArchiveManifest` tunnel frame (`kind = 9`).
    pub fn decode_log_archive_manifest(&self) -> Result<LogArchiveManifestFrame, DomainError> {
        let payload = self.expect_kind(FrameKind::LogArchiveManifest)?;
        let manifest: LogArchiveManifestFrame = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Encodes a validated [`StreamOutputChunk`] into a `StreamData` tunnel frame on `stream_id`.
    pub fn encode_stream_chunk(
        stream_id: u64,
        chunk: &StreamOutputChunk,
    ) -> Result<Self, DomainError> {
        chunk.validate()?;
        let mut frame = Self::encode_json(FrameKind::StreamData, chunk)?;
        frame.stream_id = stream_id;
        Ok(frame)
    }

    /// Decodes and validates a [`StreamOutputChunk`] from a `StreamData` tunnel frame.
    pub fn decode_stream_chunk(&self) -> Result<StreamOutputChunk, DomainError> {
        let payload = self.expect_kind(FrameKind::StreamData)?;
        let chunk: StreamOutputChunk = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        chunk.validate()?;
        Ok(chunk)
    }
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
        AgentCommand::ShipLogArchives { s3_uri } => {
            crate::s3::parse_s3_uri_parts(s3_uri, false).map_err(bad_in)?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    Err(bad_in(msg))
}
