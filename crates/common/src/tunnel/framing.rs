//! Binary `TunnelFrame` codec and RPC envelopes.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent_lease::{SignedRpcAuth, validate_x25519_pubkey_hex};
use crate::backup_contracts::BackupProgressFrame;
use crate::error::DomainError;
use crate::log_archive::LogArchiveManifestFrame;

use super::commands::AgentCommand;
use super::domain::{WireCmd, WireRpcRequest};
use super::dtos::{MetricsBatch, TunnelHeartbeat};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<SignedRpcAuth>,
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
        if let Some(ref auth) = req.auth {
            auth.validate_structure()?;
        }
        Self::encode_json(
            FrameKind::RpcRequest,
            &WireRpcRequest {
                id: req.id,
                cmd: WireCmd(&req.cmd),
                auth: req.auth.as_ref(),
            },
        )
    }

    /// Decodes and validates an [`RpcRequest`] from an `RpcRequest` frame.
    pub fn decode_rpc_request(&self) -> Result<RpcRequest, DomainError> {
        let payload = self.expect_kind(FrameKind::RpcRequest)?;
        let req: RpcRequest = serde_json::from_slice(payload)
            .map_err(|err| DomainError::InvalidInput(err.to_string()))?;
        if let Some(ref auth) = req.auth {
            auth.validate_structure()?;
        }
        Ok(req)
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
        if let Some(ref pubkey) = hb.agent_x25519_pubkey_hex {
            validate_x25519_pubkey_hex(pubkey)?;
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
        if let Some(ref pubkey) = hb.agent_x25519_pubkey_hex {
            validate_x25519_pubkey_hex(pubkey)?;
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
