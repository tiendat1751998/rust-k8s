//! Pure shared contracts, domain IDs, error envelopes, tunnel framing, and stream redaction.

#![forbid(unsafe_code)]

pub mod error;
pub mod ids;
pub mod redactor;
pub mod s3;
pub mod tunnel;

pub use error::{
    ApiEnvelope, ApiErrorBody, ApiErrorEnvelope, DEFAULT_PAGE_LIMIT, DomainError, EnvelopeMeta,
    ErrorCode, MAX_PAGE_LIMIT, PageCursor, clamp_limit,
};
pub use ids::{
    BackupRunId, ClusterId, DEFAULT_WORKSPACE_ID, IncidentId, NodeId, PlaybookId, PolicyId, RuleId,
    UserId, WorkspaceId,
};
pub use redactor::{InStreamRedactor, REDACTOR_TAIL_CAPACITY};
pub use s3::build_s3_object_url;
pub use tunnel::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupManifestInfo,
    DockerContainerInspect, DockerContainerSummary, FrameKind, HostDiskInfo, HostInspectInfo,
    HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel, LogStreamChunk,
    MAX_TERMINAL_STDIN_B64_LEN, MAX_TUNNEL_FRAME_BYTES, MetricsBatch, NodeMetricsSample,
    RpcRequest, RpcResponse, SecretRefName, SwarmNodeSummary, SwarmServiceInspect,
    SwarmServiceSummary, SystemdAction, TUNNEL_PROTOCOL_VERSION, TerminalStreamFrame, TunnelFrame,
    TunnelHeartbeat, ValidatedUnitName,
};
