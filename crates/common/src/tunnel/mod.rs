//! Bounded multiplexed tunnel framing, closed `AgentCommand`/`AgentResponse` RPC codecs, and telemetry DTOs.

#![forbid(unsafe_code)]

mod commands;
mod dtos;
mod framing;
mod responses;

pub use crate::backup_contracts::{BackupDriver, BackupJobPhase, RetentionPolicySpec};
pub use commands::AgentCommand;
pub use dtos::valid_docker_ident as is_valid_docker_ident;
pub(crate) use dtos::valid_docker_ident;
pub use dtos::{
    BackupDestKind, BackupManifestInfo, DockerContainerInspect, DockerContainerSummary,
    HostDiskInfo, HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel,
    LogStreamChunk, MetricsBatch, NodeMetricsSample, SecretRefName, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary, SystemdAction, TerminalStreamFrame, TunnelHeartbeat,
    ValidatedUnitName,
};
pub use framing::{
    FrameKind, MAX_TERMINAL_STDIN_B64_LEN, MAX_TUNNEL_FRAME_BYTES, RpcRequest, RpcResponse,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame,
};
pub use responses::AgentResponse;
