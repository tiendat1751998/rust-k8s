//! Pure shared contracts, domain IDs, error envelopes, tunnel framing, and stream redaction.

#![forbid(unsafe_code)]

pub mod error;
pub mod ids;
pub mod pki;
pub mod redactor;
pub mod s3;
mod s3_sigv4;
pub mod ssrf;
pub mod tunnel;

pub use error::{
    ApiEnvelope, ApiErrorBody, ApiErrorEnvelope, DEFAULT_PAGE_LIMIT, DomainError, EnvelopeMeta,
    ErrorCode, MAX_PAGE_LIMIT, PageCursor, clamp_limit,
};
pub use ids::{
    BackupRunId, ClusterId, IncidentId, NodeId, PlaybookId, PolicyId, RuleId, UserId, WorkspaceId,
};
pub use pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, CertMetadata, ENROLL_TOKEN_PREFIX,
    GeneratedCa, P256PublicKey, P256SigningKey, PkiError, VerifiedCsr, extract_cert_metadata,
    format_enroll_spiffe_uri, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
    parse_enroll_spiffe_uri, parse_enroll_token, parse_node_spiffe_uri, sign_agent_leaf_cert,
    verify_agent_csr, verify_cert_matches_key,
};
pub use redactor::{InStreamRedactor, REDACTOR_TAIL_CAPACITY};
pub use s3::{
    EMPTY_SHA256, SigV4Credentials, SigV4Request, SigV4Scope, SigV4SignedHeaders, aws_pct_encode,
    build_s3_object_url, build_sigv4_presigned_query, canonicalize_sigv4_headers,
    canonicalize_sigv4_query_pairs, parse_s3_uri_parts, sha256_hex, sign_sigv4_headers,
    sign_sigv4_presigned_get_url, validate_s3_bucket, validate_s3_key,
};
pub use ssrf::{
    IpCidr, SsrfValidationError, ValidatedUrl, is_blocked_domain, is_ssrf_blocked_ip,
    validate_http_or_https_url_with_allowed_private, validate_https_url_and_port,
    validate_https_url_with_allowed_private,
};
#[cfg(any(test, feature = "test-support"))]
pub use ssrf::{
    is_ssrf_blocked_ip_allowing_loopback_for_test, validate_url_allowing_http_loopback_for_test,
};
pub use tunnel::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupManifestInfo,
    DockerContainerInspect, DockerContainerSummary, FrameKind, HostDiskInfo, HostInspectInfo,
    HostProcessInfo, LogBatchItem, LogHistogramBucket, LogLevel, LogStreamChunk,
    MAX_TERMINAL_STDIN_B64_LEN, MAX_TUNNEL_FRAME_BYTES, MetricsBatch, NodeMetricsSample,
    RpcRequest, RpcResponse, SecretRefName, SwarmNodeSummary, SwarmServiceInspect,
    SwarmServiceSummary, SystemdAction, TUNNEL_PROTOCOL_VERSION, TerminalStreamFrame, TunnelFrame,
    TunnelHeartbeat, ValidatedUnitName,
};
