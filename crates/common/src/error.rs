//! Canonical domain errors, API envelopes, error codes, and bounded pagination contracts.

use core::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const DEFAULT_PAGE_LIMIT: u16 = 50;
pub const MAX_PAGE_LIMIT: u16 = 100;
const MAX_CURSOR_ENCODED_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidInput,
    InvalidCursor,
    Unauthorized,
    TokenExpired,
    MfaRequired,
    Forbidden,
    StepUpRequired,
    HostShellDisabled,
    NotFound,
    Conflict,
    TunnelAlreadyActive,
    UnprocessableEntity,
    RateLimited,
    AgentUnreachable,
    UpstreamTimeout,
    InternalError,
}

impl ErrorCode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidCursor => "INVALID_CURSOR",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::TokenExpired => "TOKEN_EXPIRED",
            Self::MfaRequired => "MFA_REQUIRED",
            Self::Forbidden => "FORBIDDEN",
            Self::StepUpRequired => "STEP_UP_REQUIRED",
            Self::HostShellDisabled => "HOST_SHELL_DISABLED",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::TunnelAlreadyActive => "TUNNEL_ALREADY_ACTIVE",
            Self::UnprocessableEntity => "UNPROCESSABLE_ENTITY",
            Self::RateLimited => "RATE_LIMITED",
            Self::AgentUnreachable => "AGENT_UNREACHABLE",
            Self::UpstreamTimeout => "UPSTREAM_TIMEOUT",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }

    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidInput | Self::InvalidCursor => 400,
            Self::Unauthorized | Self::TokenExpired | Self::MfaRequired => 401,
            Self::Forbidden | Self::StepUpRequired | Self::HostShellDisabled => 403,
            Self::NotFound => 404,
            Self::Conflict | Self::TunnelAlreadyActive => 409,
            Self::UnprocessableEntity => 422,
            Self::RateLimited => 429,
            Self::AgentUnreachable => 502,
            Self::UpstreamTimeout => 504,
            Self::InternalError => 500,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("invalid pagination cursor: {0}")]
    InvalidCursor(String),
    #[error("frame payload size {size} exceeds maximum {max} bytes")]
    FrameTooLarge { size: usize, max: usize },
    #[error("invalid tunnel frame: {0}")]
    InvalidFrame(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("token expired")]
    TokenExpired,
    #[error("multi-factor authentication required")]
    MfaRequired,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("step-up verification required")]
    StepUpRequired,
    #[error("host shell is disabled")]
    HostShellDisabled,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("agent tunnel already active")]
    TunnelAlreadyActive,
    #[error("unprocessable entity: {0}")]
    UnprocessableEntity(String),
    #[error("rate limited")]
    RateLimited,
    #[error("agent unreachable: {0}")]
    AgentUnreachable(String),
    #[error("upstream timeout: {0}")]
    UpstreamTimeout(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl DomainError {
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_) | Self::FrameTooLarge { .. } | Self::InvalidFrame(_) => {
                ErrorCode::InvalidInput
            }
            Self::InvalidCursor(_) => ErrorCode::InvalidCursor,
            Self::Unauthorized(_) => ErrorCode::Unauthorized,
            Self::TokenExpired => ErrorCode::TokenExpired,
            Self::MfaRequired => ErrorCode::MfaRequired,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::StepUpRequired => ErrorCode::StepUpRequired,
            Self::HostShellDisabled => ErrorCode::HostShellDisabled,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::TunnelAlreadyActive => ErrorCode::TunnelAlreadyActive,
            Self::UnprocessableEntity(_) => ErrorCode::UnprocessableEntity,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::AgentUnreachable(_) => ErrorCode::AgentUnreachable,
            Self::UpstreamTimeout(_) => ErrorCode::UpstreamTimeout,
            Self::Internal(_) => ErrorCode::InternalError,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeMeta {
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

impl EnvelopeMeta {
    pub fn new(request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
            next_cursor: None,
            has_more: None,
            limit: None,
        }
    }

    pub fn paginated(
        request_id: impl Into<String>,
        next_cursor: Option<String>,
        has_more: bool,
        limit: u16,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            next_cursor,
            has_more: Some(has_more),
            limit: Some(limit),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    pub data: T,
    pub meta: EnvelopeMeta,
}

impl<T> ApiEnvelope<T> {
    pub fn new(data: T, meta: EnvelopeMeta) -> Self {
        Self { data, meta }
    }

    pub fn ok(data: T, request_id: impl Into<String>) -> Self {
        Self {
            data,
            meta: EnvelopeMeta::new(request_id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageCursor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<String>,
    pub id: Uuid,
}

impl PageCursor {
    pub fn encode(&self) -> Result<String, DomainError> {
        let json = serde_json::to_vec(self)
            .map_err(|err| DomainError::Internal(format!("cursor serialization failed: {err}")))?;
        Ok(base64url_encode(&json))
    }

    pub fn decode(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() || raw.len() > MAX_CURSOR_ENCODED_BYTES {
            return Err(DomainError::InvalidCursor(
                "cursor is empty or exceeds size limit".to_owned(),
            ));
        }
        let bytes = base64url_decode(raw)?;
        serde_json::from_slice(&bytes)
            .map_err(|err| DomainError::InvalidCursor(format!("malformed cursor payload: {err}")))
    }
}

/// Validates and clamps pagination `limit` to `1..=100`, defaulting `None` to `50`.
pub fn clamp_limit(limit: Option<u16>) -> Result<u16, DomainError> {
    match limit {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(n) if (1..=MAX_PAGE_LIMIT).contains(&n) => Ok(n),
        Some(n) => Err(DomainError::InvalidInput(format!(
            "limit {n} must be between 1 and {MAX_PAGE_LIMIT}"
        ))),
    }
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.push(TABLE[usize::from(b0 >> 2)] as char);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        out.push(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        out.push(TABLE[usize::from(b2 & 0x3f)] as char);
    }
    match remainder {
        [b0] => {
            out.push(TABLE[usize::from(b0 >> 2)] as char);
            out.push(TABLE[usize::from((b0 & 0x03) << 4)] as char);
        }
        [b0, b1] => {
            out.push(TABLE[usize::from(b0 >> 2)] as char);
            out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
            out.push(TABLE[usize::from((b1 & 0x0f) << 2)] as char);
        }
        _ => {}
    }
    out
}

fn decode_b64_char(byte: u8) -> Result<u8, DomainError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(DomainError::InvalidCursor(
            "invalid base64url character in cursor".to_owned(),
        )),
    }
}

fn base64url_decode(raw: &str) -> Result<Vec<u8>, DomainError> {
    let bytes = raw.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(DomainError::InvalidCursor(
            "invalid base64url cursor length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for &[b0, b1, b2, b3] in chunks {
        let c0 = decode_b64_char(b0)?;
        let c1 = decode_b64_char(b1)?;
        let c2 = decode_b64_char(b2)?;
        let c3 = decode_b64_char(b3)?;
        out.push((c0 << 2) | (c1 >> 4));
        out.push((c1 << 4) | (c2 >> 2));
        out.push((c2 << 6) | c3);
    }
    match remainder {
        [] => {}
        [b0, b1] => {
            let c0 = decode_b64_char(*b0)?;
            let c1 = decode_b64_char(*b1)?;
            if (c1 & 0x0f) != 0 {
                return Err(DomainError::InvalidCursor(
                    "non-canonical cursor padding bits".to_owned(),
                ));
            }
            out.push((c0 << 2) | (c1 >> 4));
        }
        [b0, b1, b2] => {
            let c0 = decode_b64_char(*b0)?;
            let c1 = decode_b64_char(*b1)?;
            let c2 = decode_b64_char(*b2)?;
            if (c2 & 0x03) != 0 {
                return Err(DomainError::InvalidCursor(
                    "non-canonical cursor padding bits".to_owned(),
                ));
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
        }
        _ => {
            return Err(DomainError::InvalidCursor(
                "invalid cursor quantum".to_owned(),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn clamp_limit_enforces_defaults_and_bounds() {
        assert_eq!(clamp_limit(None).unwrap(), 50);
        assert_eq!(clamp_limit(Some(1)).unwrap(), 1);
        assert_eq!(clamp_limit(Some(50)).unwrap(), 50);
        assert_eq!(clamp_limit(Some(100)).unwrap(), 100);

        assert_eq!(
            clamp_limit(Some(0)).unwrap_err().error_code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            clamp_limit(Some(101)).unwrap_err().error_code(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn all_sixteen_error_codes_serialize_and_map_status() {
        let cases = [
            (ErrorCode::InvalidInput, "INVALID_INPUT", 400),
            (ErrorCode::InvalidCursor, "INVALID_CURSOR", 400),
            (ErrorCode::Unauthorized, "UNAUTHORIZED", 401),
            (ErrorCode::TokenExpired, "TOKEN_EXPIRED", 401),
            (ErrorCode::MfaRequired, "MFA_REQUIRED", 401),
            (ErrorCode::Forbidden, "FORBIDDEN", 403),
            (ErrorCode::StepUpRequired, "STEP_UP_REQUIRED", 403),
            (ErrorCode::HostShellDisabled, "HOST_SHELL_DISABLED", 403),
            (ErrorCode::NotFound, "NOT_FOUND", 404),
            (ErrorCode::Conflict, "CONFLICT", 409),
            (ErrorCode::TunnelAlreadyActive, "TUNNEL_ALREADY_ACTIVE", 409),
            (ErrorCode::UnprocessableEntity, "UNPROCESSABLE_ENTITY", 422),
            (ErrorCode::RateLimited, "RATE_LIMITED", 429),
            (ErrorCode::AgentUnreachable, "AGENT_UNREACHABLE", 502),
            (ErrorCode::UpstreamTimeout, "UPSTREAM_TIMEOUT", 504),
            (ErrorCode::InternalError, "INTERNAL_ERROR", 500),
        ];

        assert_eq!(cases.len(), 16);
        for (code, expected_str, expected_status) in cases {
            assert_eq!(code.as_str(), expected_str);
            assert_eq!(code.http_status_code(), expected_status);
            assert_eq!(
                serde_json::to_string(&code).unwrap(),
                format!("\"{expected_str}\"")
            );
        }
    }

    #[test]
    fn page_cursor_roundtrips_and_rejects_malformed_input() {
        let cursor = PageCursor {
            ts: Some(Utc::now()),
            sort_key: Some("node-01".to_owned()),
            id: Uuid::new_v4(),
        };
        let encoded = cursor.encode().unwrap();
        assert!(!encoded.is_empty());
        assert!(!encoded.contains('='));
        let decoded = PageCursor::decode(&encoded).unwrap();
        assert_eq!(decoded, cursor);

        assert_eq!(
            PageCursor::decode("").unwrap_err().error_code(),
            ErrorCode::InvalidCursor
        );
        assert_eq!(
            PageCursor::decode("%%%invalid%%%")
                .unwrap_err()
                .error_code(),
            ErrorCode::InvalidCursor
        );
        assert_eq!(
            PageCursor::decode("e30=").unwrap_err().error_code(),
            ErrorCode::InvalidCursor
        );
    }

    #[test]
    fn envelopes_match_contract_json_structure() {
        let env = ApiEnvelope::new(
            serde_json::json!({ "ok": true }),
            EnvelopeMeta::paginated("req-1", Some("cur-2".to_owned()), true, 50),
        );
        let val = serde_json::to_value(&env).unwrap();
        assert_eq!(val["data"]["ok"], true);
        assert_eq!(val["meta"]["request_id"], "req-1");
        assert_eq!(val["meta"]["limit"], 50);

        let err = ApiErrorEnvelope {
            error: ApiErrorBody {
                code: ErrorCode::StepUpRequired,
                message: "Fresh 30s TOTP verification required".to_owned(),
                request_id: "req-2".to_owned(),
                details: Some(serde_json::json!({ "action": "restore_backup" })),
            },
        };
        let err_val = serde_json::to_value(&err).unwrap();
        assert_eq!(err_val["error"]["code"], "STEP_UP_REQUIRED");
        assert_eq!(err_val["error"]["details"]["action"], "restore_backup");
    }
}
