//! Bounded cancel-safe streaming RPC chunk contracts carried inside `FrameKind::StreamData`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::error::{DomainError, ErrorCode};
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

/// Bounded per-stream channel capacity preventing unbounded memory growth on slow consumers (`<= 20 MiB` RSS).
pub const STREAM_OUTPUT_CHANNEL_CAP: usize = 64;
/// Maximum UTF-8 byte length per `StreamOutputChunk::Log` chunk (`32 KiB`).
pub const STREAM_TEXT_CHUNK_MAX_BYTES: usize = 32_768;
/// Maximum decoded raw binary payload per `StreamOutputChunk::Binary` chunk (`256 KiB`).
pub const STREAM_BINARY_CHUNK_MAX_BYTES: usize = 262_144;
/// Maximum base64 character length for `STREAM_BINARY_CHUNK_MAX_BYTES` (`349,528` bytes, well under `1 MiB`).
pub const MAX_STREAM_BINARY_CHUNK_B64_LEN: usize = STREAM_BINARY_CHUNK_MAX_BYTES.div_ceil(3) * 4;
/// Default stall timeout in seconds when an outbound stream consumer stops draining frames.
pub const DEFAULT_STREAM_STALL_TIMEOUT_SECS: u64 = 15;
/// Minimum allowed `AGENT_STREAM_STALL_TIMEOUT_SECS`.
pub const MIN_STREAM_STALL_TIMEOUT_SECS: u64 = 5;
/// Maximum allowed `AGENT_STREAM_STALL_TIMEOUT_SECS`.
pub const MAX_STREAM_STALL_TIMEOUT_SECS: u64 = 120;

/// Maximum UTF-8 byte length of `StreamOutputChunk::Phase::phase`.
pub const MAX_STREAM_PHASE_LEN: usize = 64;
/// Maximum UTF-8 byte length of `StreamOutputChunk::Progress::label`.
pub const MAX_STREAM_LABEL_LEN: usize = 256;
/// Maximum UTF-8 byte length of `StreamOutputChunk::{Phase,Error}::message`.
pub const MAX_STREAM_MESSAGE_LEN: usize = 4096;

/// Output file descriptor origin for [`StreamOutputChunk::Log`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamFd {
    Stdout,
    Stderr,
    System,
}

/// Strictly bounded, secret-scrubbed streaming RPC frame payload encoded as JSON inside `FrameKind::StreamData`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamOutputChunk {
    Log {
        seq: u64,
        fd: StreamFd,
        data: String,
    },
    Phase {
        seq: u64,
        phase: String,
        message: String,
    },
    Progress {
        seq: u64,
        current: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total: Option<u64>,
        label: String,
    },
    Binary {
        seq: u64,
        data_b64: String,
    },
    Done {
        seq: u64,
        exit_code: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary_json: Option<serde_json::Value>,
    },
    Error {
        seq: u64,
        code: ErrorCode,
        message: String,
    },
}

impl StreamOutputChunk {
    /// Returns the monotonic sequence number carried by this chunk.
    pub const fn seq(&self) -> u64 {
        match self {
            Self::Log { seq, .. }
            | Self::Phase { seq, .. }
            | Self::Progress { seq, .. }
            | Self::Binary { seq, .. }
            | Self::Done { seq, .. }
            | Self::Error { seq, .. } => *seq,
        }
    }

    /// Validates payload size and byte-safety invariants before encoding or after decoding.
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::Log { data, .. } => {
                if data.len() > STREAM_TEXT_CHUNK_MAX_BYTES || data.contains('\0') {
                    return Err(DomainError::InvalidInput(format!(
                        "stream log chunk exceeds {STREAM_TEXT_CHUNK_MAX_BYTES} bytes or contains NUL"
                    )));
                }
            }
            Self::Phase { phase, message, .. } => {
                if phase.trim().is_empty()
                    || phase.len() > MAX_STREAM_PHASE_LEN
                    || phase.chars().any(char::is_control)
                {
                    return Err(DomainError::InvalidInput(
                        "stream phase name must be 1..=64 printable bytes".to_owned(),
                    ));
                }
                if message.len() > MAX_STREAM_MESSAGE_LEN || message.contains('\0') {
                    return Err(DomainError::InvalidInput(format!(
                        "stream phase message exceeds {MAX_STREAM_MESSAGE_LEN} bytes or contains NUL"
                    )));
                }
            }
            Self::Progress { label, .. } => {
                if label.len() > MAX_STREAM_LABEL_LEN || label.chars().any(char::is_control) {
                    return Err(DomainError::InvalidInput(format!(
                        "stream progress label exceeds {MAX_STREAM_LABEL_LEN} bytes or contains control chars"
                    )));
                }
            }
            Self::Binary { data_b64, .. } => {
                let decoded_len = validate_standard_base64_len(data_b64)?;
                if decoded_len > STREAM_BINARY_CHUNK_MAX_BYTES {
                    return Err(DomainError::InvalidInput(format!(
                        "stream binary decoded payload exceeds {STREAM_BINARY_CHUNK_MAX_BYTES} bytes"
                    )));
                }
            }
            Self::Done { .. } => {}
            Self::Error { message, .. } => {
                if message.len() > MAX_STREAM_MESSAGE_LEN || message.contains('\0') {
                    return Err(DomainError::InvalidInput(format!(
                        "stream error message exceeds {MAX_STREAM_MESSAGE_LEN} bytes or contains NUL"
                    )));
                }
            }
        }
        let encoded_len = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if encoded_len > MAX_TUNNEL_FRAME_BYTES {
            return Err(DomainError::FrameTooLarge {
                size: encoded_len,
                max: MAX_TUNNEL_FRAME_BYTES,
            });
        }
        Ok(())
    }
}

/// Validates strict RFC 4648 standard base64 syntax (including canonical zero pad bits) without
/// allocating a decoded buffer and returns the exact decoded byte length.
fn validate_standard_base64_len(data_b64: &str) -> Result<usize, DomainError> {
    let bytes = data_b64.as_bytes();
    if bytes.len() > MAX_STREAM_BINARY_CHUNK_B64_LEN || !bytes.len().is_multiple_of(4) {
        return Err(DomainError::InvalidInput(format!(
            "stream binary chunk exceeds {MAX_STREAM_BINARY_CHUNK_B64_LEN} base64 bytes or is not a multiple of 4"
        )));
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let pad = if bytes[bytes.len() - 1] == b'=' {
        if bytes[bytes.len() - 2] == b'=' { 2 } else { 1 }
    } else {
        0
    };
    let data = &bytes[..bytes.len() - pad];
    let mut last_sextet = 0u8;
    for &b in data {
        let Some(v) = base64_sextet(b) else {
            return Err(DomainError::InvalidInput(
                "stream binary chunk contains invalid base64 character or misplaced padding"
                    .to_owned(),
            ));
        };
        last_sextet = v;
    }
    if (pad == 1 && (last_sextet & 0x03) != 0) || (pad == 2 && (last_sextet & 0x0F) != 0) {
        return Err(DomainError::InvalidInput(
            "stream binary chunk has non-canonical base64 padding bits".to_owned(),
        ));
    }
    Ok((bytes.len() / 4) * 3 - pad)
}

const fn base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn all_stream_output_chunk_variants_roundtrip_without_internally_tagged_sequence_errors() {
        let chunks = [
            StreamOutputChunk::Log {
                seq: 1,
                fd: StreamFd::Stdout,
                data: "step 1\n".to_owned(),
            },
            StreamOutputChunk::Log {
                seq: 2,
                fd: StreamFd::Stderr,
                data: "warn\n".to_owned(),
            },
            StreamOutputChunk::Log {
                seq: 3,
                fd: StreamFd::System,
                data: "info\n".to_owned(),
            },
            StreamOutputChunk::Phase {
                seq: 4,
                phase: "clone".to_owned(),
                message: "cloning".to_owned(),
            },
            StreamOutputChunk::Progress {
                seq: 5,
                current: 50,
                total: Some(100),
                label: "pull".to_owned(),
            },
            StreamOutputChunk::Binary {
                seq: 6,
                data_b64: "AQID".to_owned(),
            },
            StreamOutputChunk::Done {
                seq: 7,
                exit_code: 0,
                summary_json: Some(serde_json::json!({"ok": true})),
            },
            StreamOutputChunk::Error {
                seq: 8,
                code: ErrorCode::Forbidden,
                message: "denied".to_owned(),
            },
        ];

        for chunk in chunks {
            chunk.validate().unwrap();
            let raw = serde_json::to_string(&chunk).unwrap();
            let parsed: StreamOutputChunk = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed, chunk);
            assert_eq!(parsed.seq(), chunk.seq());
        }
    }
}
