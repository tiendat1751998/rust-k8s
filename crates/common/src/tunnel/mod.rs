//! Bounded multiplexed tunnel framing, closed `AgentCommand`/`AgentResponse` RPC codecs, and telemetry DTOs.

#![forbid(unsafe_code)]

mod commands;
mod domain;
mod dtos;
mod framing;
mod responses;
mod stream_chunks;

pub use crate::backup_contracts::{BackupDriver, BackupJobPhase, RetentionPolicySpec};
pub use commands::AgentCommand;
pub(crate) use domain::serialize_wire_command_value;
pub use dtos::valid_docker_ident as is_valid_docker_ident;
pub(crate) use dtos::valid_docker_ident;
pub use dtos::{
    BackupDestKind, BackupManifestInfo, DockerContainerInspect, DockerContainerSummary,
    HostDiskInfo, HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel,
    LogStreamChunk, MAX_HEALTH_SUMMARY_ITEM_BYTES, MAX_HEALTH_SUMMARY_ITEMS, MetricsBatch,
    NodeHealthSummary, NodeMetricsSample, SecretRefName, SwarmNodeSummary, SwarmServiceInspect,
    SwarmServiceSummary, SystemdAction, TerminalStreamFrame, TunnelHeartbeat, ValidatedUnitName,
};
pub use framing::{
    FrameKind, MAX_TERMINAL_STDIN_B64_LEN, MAX_TUNNEL_FRAME_BYTES, RpcRequest, RpcResponse,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame,
};
pub use responses::AgentResponse;
pub use stream_chunks::{
    DEFAULT_STREAM_STALL_TIMEOUT_SECS, MAX_STREAM_BINARY_CHUNK_B64_LEN, MAX_STREAM_LABEL_LEN,
    MAX_STREAM_MESSAGE_LEN, MAX_STREAM_PHASE_LEN, MAX_STREAM_STALL_TIMEOUT_SECS,
    MIN_STREAM_STALL_TIMEOUT_SECS, STREAM_BINARY_CHUNK_MAX_BYTES, STREAM_OUTPUT_CHANNEL_CAP,
    STREAM_TEXT_CHUNK_MAX_BYTES, StreamFd, StreamOutputChunk,
};
