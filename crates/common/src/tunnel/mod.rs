//! Bounded multiplexed tunnel framing and explicit encrypted-tunnel RPC wire codecs.

mod command;
mod dto;

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use command::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, RpcRequest, RpcResponse,
    SecretRefName, SystemdAction, ValidatedUnitName,
};
pub use dto::{
    BackupManifestInfo, DockerContainerInspect, DockerContainerSummary, HostDiskInfo,
    HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel,
    MAX_TERMINAL_STDIN_B64_LEN, MetricsBatch, NodeMetricsSample, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary, TerminalStreamFrame,
};

use crate::error::DomainError;

pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576;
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

/// Handshake and periodic keep-alive metadata carried inside `FrameKind::Heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelHeartbeat {
    pub agent_version: String,
    pub os_arch: String,
    pub host_shell_enabled: bool,
    pub dropped_logs_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_active: Option<bool>,
}

/// Scrubbed live log chunk carried inside `FrameKind::StreamData` for `AgentCommand::StreamLogs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStreamChunk {
    pub items: Vec<LogBatchItem>,
    #[serde(default)]
    pub dropped: u64,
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

/// Wire-only serializer that emits the live `X25519` private key strictly for encrypted WSS frames.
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
        run_id: crate::ids::BackupRunId,
        source_run_id: crate::ids::BackupRunId,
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
            }
            .serialize(serializer),
            other => other.serialize(serializer),
        }
    }
}

impl TunnelFrame {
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

    /// Encodes a validated [`RpcRequest`] into an `RpcRequest` tunnel frame, preserving live `RunRestore` key material only on the encrypted wire.
    pub fn encode_rpc_request(req: &RpcRequest) -> Result<Self, DomainError> {
        req.cmd.validate()?;
        let payload = serde_json::to_vec(&WireRpcRequest {
            id: req.id,
            cmd: WireCmd(&req.cmd),
        })
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::RpcRequest,
            payload,
        })
    }

    /// Decodes and validates an [`RpcRequest`] from an `RpcRequest` frame after enforcing frame size bounds.
    pub fn decode_rpc_request(&self) -> Result<RpcRequest, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::RpcRequest {
            return Err(bad_frame("expected RpcRequest frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidInput(err.to_string()))
    }

    /// Encodes an [`RpcResponse`] into an `RpcResponse` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_rpc_response(resp: &RpcResponse) -> Result<Self, DomainError> {
        let payload =
            serde_json::to_vec(resp).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::RpcResponse,
            payload,
        })
    }

    /// Decodes an [`RpcResponse`] from an `RpcResponse` frame after enforcing frame size bounds.
    pub fn decode_rpc_response(&self) -> Result<RpcResponse, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::RpcResponse {
            return Err(bad_frame("expected RpcResponse frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))
    }

    /// Encodes a [`TunnelHeartbeat`] payload into a `Heartbeat` tunnel frame.
    pub fn encode_heartbeat(hb: &TunnelHeartbeat) -> Result<Self, DomainError> {
        let payload =
            serde_json::to_vec(hb).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::Heartbeat,
            payload,
        })
    }

    /// Decodes an optional [`TunnelHeartbeat`] from a `Heartbeat` frame (`Ok(None)` when payload is empty).
    pub fn decode_heartbeat(&self) -> Result<Option<TunnelHeartbeat>, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::Heartbeat {
            return Err(bad_frame("expected Heartbeat frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        if self.payload.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&self.payload)
            .map(Some)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))
    }

    /// Encodes a [`MetricsBatch`] payload into a `MetricsBatch` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_metrics_batch(batch: &MetricsBatch) -> Result<Self, DomainError> {
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        let payload =
            serde_json::to_vec(batch).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::MetricsBatch,
            payload,
        })
    }

    /// Decodes a [`MetricsBatch`] from a `MetricsBatch` frame after enforcing version, kind, and size bounds.
    pub fn decode_metrics_batch(&self) -> Result<MetricsBatch, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::MetricsBatch {
            return Err(bad_frame("expected MetricsBatch frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        let batch: MetricsBatch = serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        Ok(batch)
    }
}
