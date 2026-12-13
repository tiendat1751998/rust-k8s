//! HTTP Uptime Probes CRUD, immediate execution, and HA-safe `FOR UPDATE SKIP LOCKED` background poller.
//!
//! Backed by migration `0020_stage6_deep_devops.sql` (`http_uptime_probes`, `FORCE` RLS).
//! Enforces strict SSRF validation (`common::ssrf` + DNS IP pinning + `redirect::Policy::none()`).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::{BTreeMap, HashSet};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::ssrf::{IpCidr, is_blocked_domain, validate_http_or_https_url_with_allowed_private};
use common::{Capability, ErrorCode, WorkspaceId};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sqlx::Row;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::alerts::uptime_runner::execute_http_probe_deep_inner;
pub use crate::alerts::uptime_runner::{
    compute_tls_expiry_days_from_der, execute_http_probe, execute_http_probe_deep,
};
#[cfg(any(test, feature = "test-support"))]
pub use crate::alerts::uptime_runner::{
    execute_http_probe_allowing_loopback_for_test,
    execute_http_probe_deep_allowing_loopback_for_test,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::config::DEFAULT_UPTIME_POLLER_TICK;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_PROBE_NAME_LEN: usize = 128;
const MAX_PROBE_URL_LEN: usize = 2048;
const MAX_PROBES_PER_WORKSPACE: i64 = 100;
const MIN_INTERVAL_SECS: i32 = 10;
const MAX_INTERVAL_SECS: i32 = 3_600;
const MIN_TIMEOUT_MS: i32 = 500;
const MAX_TIMEOUT_MS: i32 = 30_000;
const PROBE_BATCH_LIMIT: i64 = 32;
const PROBE_BATCH_CONCURRENCY: usize = 8;
pub const MAX_UPTIME_BODY_SCAN_BYTES: usize = 64 * 1024;
pub const MAX_UPTIME_BODY_CONTAINS_LEN: usize = 1024;
pub const MIN_TLS_WARN_DAYS: i32 = 1;
pub const MAX_TLS_WARN_DAYS: i32 = 365;
pub const DEFAULT_TLS_WARN_DAYS: i32 = 14;
pub const MAX_UPTIME_RECENT_SAMPLES: i64 = 30;
const MAX_UPTIME_REQUEST_HEADERS: usize = 16;
const MAX_UPTIME_HEADER_NAME_LEN: usize = 128;
const MAX_UPTIME_HEADER_VALUE_LEN: usize = 2048;
const FORBIDDEN_PROBE_HEADERS: &[&str] = &[
    "host",
    "transfer-encoding",
    "content-length",
    "connection",
    "proxy-authorization",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UptimeFailureKind {
    InvalidUrl,
    SsrfBlocked,
    DnsError,
    Timeout,
    ConnectError,
    TlsError,
    TlsExpiry,
    StatusMismatch,
    BodyMismatch,
    BodyReadError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UptimeSampleDto {
    pub ts: DateTime<Utc>,
    pub ok: bool,
    pub status_code: Option<i32>,
    pub latency_ms: i32,
    pub tls_expiry_days: Option<i32>,
    pub failure_kind: Option<UptimeFailureKind>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpProbeMethod {
    #[default]
    Get,
    Head,
}

impl HttpProbeMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }

    fn parse_db(raw: &str) -> Result<Self, AppError> {
        match raw.trim() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            other => Err(AppError::new(
                ErrorCode::InternalError,
                format!("corrupt http_uptime_probes.method '{other}'"),
            )),
        }
    }
}

const fn default_expected_status() -> i32 {
    200
}
const fn default_interval_secs() -> i32 {
    60
}
const fn default_timeout_ms() -> i32 {
    5_000
}
const fn default_enabled() -> bool {
    true
}
const fn default_tls_warn_days() -> i32 {
    DEFAULT_TLS_WARN_DAYS
}

fn deserialize_double_option_str<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

fn deserialize_double_option_headers<'de, D>(
    deserializer: D,
) -> Result<Option<Option<BTreeMap<String, String>>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<BTreeMap<String, String>>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUptimeProbeRequest {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub method: HttpProbeMethod,
    #[serde(default = "default_expected_status")]
    pub expected_status: i32,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: i32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: i32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub expected_body_contains: Option<String>,
    #[serde(default)]
    pub request_headers: Option<BTreeMap<String, String>>,
    #[serde(default = "default_tls_warn_days")]
    pub tls_warn_days: i32,
}

impl fmt::Debug for CreateUptimeProbeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Option<Vec<&str>> = self
            .request_headers
            .as_ref()
            .map(|m| m.keys().map(String::as_str).collect());
        f.debug_struct("CreateUptimeProbeRequest")
            .field("name", &self.name)
            .field("method", &self.method)
            .field("expected_status", &self.expected_status)
            .field("interval_secs", &self.interval_secs)
            .field("timeout_ms", &self.timeout_ms)
            .field("enabled", &self.enabled)
            .field("has_expected_body", &self.expected_body_contains.is_some())
            .field("request_header_names", &header_names)
            .field("tls_warn_days", &self.tls_warn_days)
            .finish()
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUptimeProbeRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<HttpProbeMethod>,
    #[serde(default)]
    pub expected_status: Option<i32>,
    #[serde(default)]
    pub interval_secs: Option<i32>,
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub expected_body_contains: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_headers")]
    pub request_headers: Option<Option<BTreeMap<String, String>>>,
    #[serde(default)]
    pub tls_warn_days: Option<i32>,
}

impl fmt::Debug for UpdateUptimeProbeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Option<Option<Vec<&str>>> = self
            .request_headers
            .as_ref()
            .map(|opt| opt.as_ref().map(|m| m.keys().map(String::as_str).collect()));
        f.debug_struct("UpdateUptimeProbeRequest")
            .field("name", &self.name)
            .field("method", &self.method)
            .field("expected_status", &self.expected_status)
            .field("interval_secs", &self.interval_secs)
            .field("timeout_ms", &self.timeout_ms)
            .field("enabled", &self.enabled)
            .field(
                "has_expected_body_update",
                &self.expected_body_contains.is_some(),
            )
            .field("request_header_names", &header_names)
            .field("tls_warn_days", &self.tls_warn_days)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpUptimeProbeDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub url: String,
    pub method: HttpProbeMethod,
    pub expected_status: i32,
    pub interval_secs: i32,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub expected_body_contains: Option<String>,
    pub request_header_names: Vec<String>,
    pub tls_expiry_days: Option<i32>,
    pub tls_warn_days: i32,
    pub recent_samples: Vec<UptimeSampleDto>,
    pub last_status_code: Option<i32>,
    pub last_latency_ms: Option<i32>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
    pub consecutive_failures: i32,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub status_code: Option<i32>,
    pub latency_ms: i32,
    pub error: Option<String>,
    pub tls_expiry_days: Option<i32>,
    pub failure_kind: Option<UptimeFailureKind>,
}

/// Optional deep probe parameters (secret custom headers are redacted in `Debug`).
#[derive(Clone)]
pub struct UptimeProbeOptions {
    pub expected_body_contains: Option<String>,
    pub request_headers: BTreeMap<String, String>,
    pub tls_warn_days: i32,
    #[cfg(any(test, feature = "test-support"))]
    pub custom_test_root_der: Option<Vec<u8>>,
}

impl Default for UptimeProbeOptions {
    fn default() -> Self {
        Self {
            expected_body_contains: None,
            request_headers: BTreeMap::new(),
            tls_warn_days: DEFAULT_TLS_WARN_DAYS,
            #[cfg(any(test, feature = "test-support"))]
            custom_test_root_der: None,
        }
    }
}

impl fmt::Debug for UptimeProbeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.request_headers.keys().map(String::as_str).collect();
        f.debug_struct("UptimeProbeOptions")
            .field("has_expected_body", &self.expected_body_contains.is_some())
            .field("request_header_names", &names)
            .field("tls_warn_days", &self.tls_warn_days)
            .finish()
    }
}

const PROBE_COLUMNS: &str = "id, workspace_id, name, url, method, expected_status, interval_secs, \
    timeout_ms, enabled, expected_body_contains, request_header_names, tls_expiry_days, \
    tls_warn_days, recent_samples_json, last_status_code, last_latency_ms, last_ok, last_error, \
    consecutive_failures, last_checked_at, created_at, updated_at";

fn map_probe_row(row: &sqlx::postgres::PgRow) -> Result<HttpUptimeProbeDto, AppError> {
    let raw_samples: sqlx::types::Json<serde_json::Value> = row.try_get("recent_samples_json")?;
    let recent_samples: Vec<UptimeSampleDto> =
        serde_json::from_value(raw_samples.0).unwrap_or_default();
    Ok(HttpUptimeProbeDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        url: row.try_get("url")?,
        method: HttpProbeMethod::parse_db(&row.try_get::<String, _>("method")?)?,
        expected_status: row.try_get("expected_status")?,
        interval_secs: row.try_get("interval_secs")?,
        timeout_ms: row.try_get("timeout_ms")?,
        enabled: row.try_get("enabled")?,
        expected_body_contains: row.try_get("expected_body_contains")?,
        request_header_names: row.try_get("request_header_names")?,
        tls_expiry_days: row.try_get("tls_expiry_days")?,
        tls_warn_days: row.try_get("tls_warn_days")?,
        recent_samples,
        last_status_code: row.try_get("last_status_code")?,
        last_latency_ms: row.try_get("last_latency_ms")?,
        last_ok: row.try_get("last_ok")?,
        last_error: row.try_get("last_error")?,
        consecutive_failures: row.try_get("consecutive_failures")?,
        last_checked_at: row.try_get("last_checked_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn uptime_headers_purpose(probe_id: Uuid) -> String {
    format!("{probe_id}:uptime_headers")
}

/// Validates custom probe request headers, blocking hop-by-hop & request-smuggling headers.
pub fn validate_uptime_request_headers(
    headers: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, AppError> {
    if headers.len() > MAX_UPTIME_REQUEST_HEADERS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("request_headers supports at most {MAX_UPTIME_REQUEST_HEADERS} headers"),
        ));
    }
    let mut out = BTreeMap::new();
    let mut seen_lower = HashSet::with_capacity(headers.len());
    for (raw_name, raw_val) in headers {
        let name = raw_name.trim();
        if name.is_empty() || name.len() > MAX_UPTIME_HEADER_NAME_LEN {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "request header name must be 1..=128 bytes",
            ));
        }
        if HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid HTTP header name '{name}'"),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_PROBE_HEADERS.contains(&lower.as_str()) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("header '{name}' is forbidden on uptime probes"),
            ));
        }
        if !seen_lower.insert(lower) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("duplicate header name '{name}'"),
            ));
        }
        let val_trimmed = raw_val.trim();
        if val_trimmed == "[CONFIGURED]" || val_trimmed == "[REDACTED]" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "header '{name}' cannot use a masked placeholder; omit request_headers to preserve existing values"
                ),
            ));
        }
        if raw_val.len() > MAX_UPTIME_HEADER_VALUE_LEN
            || raw_val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            || HeaderValue::from_str(raw_val).is_err()
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid header value for '{name}'"),
            ));
        }
        out.insert(name.to_owned(), raw_val.clone());
    }
    Ok(out)
}

/// Validates `expected_body_contains` (`<= 1024` chars, non-HEAD method only).
pub fn validate_expected_body_contains(
    raw: Option<&str>,
    method: HttpProbeMethod,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    if method == HttpProbeMethod::Head {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_body_contains is only supported for GET probes",
        ));
    }
    if s.contains('\0') || s.chars().count() > MAX_UPTIME_BODY_CONTAINS_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "expected_body_contains must be <= {MAX_UPTIME_BODY_CONTAINS_LEN} non-NUL characters"
            ),
        ));
    }
    Ok(Some(s.to_owned()))
}

/// Validates `tls_warn_days` (`1..=365`).
pub fn validate_tls_warn_days(days: i32) -> Result<i32, AppError> {
    if !(MIN_TLS_WARN_DAYS..=MAX_TLS_WARN_DAYS).contains(&days) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("tls_warn_days must be between {MIN_TLS_WARN_DAYS} and {MAX_TLS_WARN_DAYS}"),
        ));
    }
    Ok(days)
}

/// Checks whether `needle` appears within the first `64 KiB` (`MAX_UPTIME_BODY_SCAN_BYTES`) of `body`.
pub fn body_contains_within_cap(body: &[u8], needle: &str) -> bool {
    let capped = &body[..body.len().min(MAX_UPTIME_BODY_SCAN_BYTES)];
    String::from_utf8_lossy(capped).contains(needle)
}

async fn encrypt_probe_headers(
    state: &AppState,
    workspace_id: WorkspaceId,
    probe_id: Uuid,
    headers: &BTreeMap<String, String>,
) -> Result<(Option<Vec<u8>>, Option<i16>, Vec<String>), AppError> {
    if headers.is_empty() {
        return Ok((None, None, Vec::new()));
    }
    let names: Vec<String> = headers.keys().cloned().collect();
    let payload = Zeroizing::new(serde_json::to_vec(headers).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed serializing probe headers: {err}"),
        )
    })?);
    let sealed = state
        .crypto
        .encrypt(workspace_id, &uptime_headers_purpose(probe_id), &payload)
        .await?;
    Ok((Some(sealed.ciphertext), Some(sealed.key_version), names))
}

async fn decrypt_probe_headers(
    state: &AppState,
    workspace_id: WorkspaceId,
    probe_id: Uuid,
    ciphertext: Option<&[u8]>,
) -> Result<BTreeMap<String, String>, AppError> {
    let Some(ct) = ciphertext else {
        return Ok(BTreeMap::new());
    };
    let plain = state
        .crypto
        .decrypt(workspace_id, &uptime_headers_purpose(probe_id), ct)
        .await
        .map_err(|err| {
            tracing::error!(
                workspace_id = %workspace_id,
                probe_id = %probe_id,
                error = ?err,
                "failed decrypting uptime probe request_headers; failing closed"
            );
            AppError::new(
                ErrorCode::InternalError,
                "failed decrypting uptime probe request_headers",
            )
        })?;
    let parsed = serde_json::from_slice::<BTreeMap<String, String>>(&plain).map_err(|err| {
        tracing::error!(
            workspace_id = %workspace_id,
            probe_id = %probe_id,
            error = %err,
            "corrupt decrypted uptime probe request_headers JSON; failing closed"
        );
        AppError::new(
            ErrorCode::InternalError,
            "corrupt decrypted uptime probe request_headers",
        )
    })?;
    validate_uptime_request_headers(&parsed)
}

pub fn validate_probe_url(raw_url: &str, allowed_private: &[IpCidr]) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PROBE_URL_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "uptime probe url must be 1..=2048 bytes",
        ));
    }
    let validated =
        validate_http_or_https_url_with_allowed_private(trimmed, None, allowed_private, true)
            .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
    if is_blocked_domain(&validated.host) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "uptime probe host '{}' is blocked by SSRF policy",
                validated.host
            ),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_probe_fields(
    name: &str,
    url: &str,
    expected_status: i32,
    interval_secs: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
) -> Result<(String, String), AppError> {
    let clean_name = name.trim();
    if clean_name.is_empty()
        || clean_name.len() > MAX_PROBE_NAME_LEN
        || clean_name.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "uptime probe name must be 1..=128 printable characters",
        ));
    }
    let clean_url = validate_probe_url(url, allowed_private)?;
    if !(100..=599).contains(&expected_status) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_status must be between 100 and 599",
        ));
    }
    if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&interval_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("interval_secs must be between {MIN_INTERVAL_SECS} and {MAX_INTERVAL_SECS}"),
        ));
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"),
        ));
    }
    Ok((clean_name.to_owned(), clean_url))
}

async fn persist_probe_outcome(
    state: &AppState,
    workspace_id: WorkspaceId,
    probe_id: Uuid,
    outcome: &ProbeOutcome,
) -> Result<Option<HttpUptimeProbeDto>, AppError> {
    let sample = UptimeSampleDto {
        ts: Utc::now(),
        ok: outcome.ok,
        status_code: outcome.status_code,
        latency_ms: outcome.latency_ms,
        tls_expiry_days: outcome.tls_expiry_days,
        failure_kind: outcome.failure_kind,
    };
    let sample_json = serde_json::to_value(&sample).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed serializing uptime sample: {err}"),
        )
    })?;
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(&format!(
        "UPDATE http_uptime_probes \
         SET last_status_code = $3, \
             last_latency_ms = $4, \
             last_ok = $5, \
             last_error = $6, \
             consecutive_failures = CASE WHEN $5 THEN 0 ELSE consecutive_failures + 1 END, \
             tls_expiry_days = $7, \
             recent_samples_json = ( \
                 SELECT COALESCE(jsonb_agg(elem ORDER BY ord), '[]'::jsonb) \
                 FROM ( \
                     SELECT elem, ord \
                     FROM jsonb_array_elements(recent_samples_json || jsonb_build_array($8::jsonb)) \
                          WITH ORDINALITY AS t(elem, ord) \
                     ORDER BY ord DESC \
                     LIMIT $9 \
                 ) sub \
             ), \
             last_checked_at = now(), \
             updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {PROBE_COLUMNS}"
    ))
    .bind(probe_id)
    .bind(workspace_id.as_uuid())
    .bind(outcome.status_code)
    .bind(outcome.latency_ms)
    .bind(outcome.ok)
    .bind(outcome.error.as_deref())
    .bind(outcome.tls_expiry_days)
    .bind(sqlx::types::Json(sample_json))
    .bind(MAX_UPTIME_RECENT_SAMPLES)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    row.as_ref().map(map_probe_row).transpose()
}

/// `GET /api/v1/alerts/uptime-probes` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_uptime_probes(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {PROBE_COLUMNS} FROM http_uptime_probes \
         WHERE workspace_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2"
    ))
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_PROBES_PER_WORKSPACE)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        items.push(map_probe_row(row)?);
    }
    Ok(ok_json(&req_id, items))
}

/// `POST /api/v1/alerts/uptime-probes` (`operator+`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_uptime_probe(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload: Result<Json<CreateUptimeProbeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let (name, url) = validate_probe_fields(
        &req.name,
        &req.url,
        req.expected_status,
        req.interval_secs,
        req.timeout_ms,
        &state.config.allow_private_webhook_cidrs,
    )?;
    let expected_body =
        validate_expected_body_contains(req.expected_body_contains.as_deref(), req.method)?;
    let tls_warn_days = validate_tls_warn_days(req.tls_warn_days)?;
    let clean_headers = match req.request_headers.as_ref() {
        Some(h) => validate_uptime_request_headers(h)?,
        None => BTreeMap::new(),
    };
    let probe_id = Uuid::new_v4();
    let (headers_ct, headers_kv, header_names) =
        encrypt_probe_headers(&state, ws.workspace_id, probe_id, &clean_headers).await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM http_uptime_probes WHERE workspace_id = $1")
            .bind(ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_PROBES_PER_WORKSPACE {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("workspace reached maximum of {MAX_PROBES_PER_WORKSPACE} uptime probes"),
        ));
    }

    let row = sqlx::query(&format!(
        "INSERT INTO http_uptime_probes \
         (id, workspace_id, name, url, method, expected_status, interval_secs, timeout_ms, enabled, \
          expected_body_contains, request_headers_ciphertext, request_headers_key_version, \
          request_header_names, tls_warn_days) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         RETURNING {PROBE_COLUMNS}"
    ))
    .bind(probe_id)
    .bind(ws.workspace_id.as_uuid())
    .bind(&name)
    .bind(&url)
    .bind(req.method.as_str())
    .bind(req.expected_status)
    .bind(req.interval_secs)
    .bind(req.timeout_ms)
    .bind(req.enabled)
    .bind(expected_body.as_deref())
    .bind(headers_ct.as_deref())
    .bind(headers_kv)
    .bind(&header_names)
    .bind(tls_warn_days)
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_probe_row(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "uptime_probe.created",
            target_type: "http_uptime_probe",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "name": dto.name,
                "method": dto.method.as_str(),
                "expected_status": dto.expected_status,
                "interval_secs": dto.interval_secs,
                "tls_warn_days": dto.tls_warn_days,
                "has_expected_body": dto.expected_body_contains.is_some(),
                "request_header_count": dto.request_header_names.len(),
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PATCH /api/v1/alerts/uptime-probes/{id}` (`operator+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, probe_id = %id))]
pub async fn update_uptime_probe(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateUptimeProbeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        ..
    } = ctx;
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;

    // Pre-encrypt updated custom headers BEFORE opening the DB write transaction.
    let encrypted_headers_update = match &req.request_headers {
        None => None,
        Some(None) => Some((None, None, Vec::new())),
        Some(Some(raw_map)) => {
            let clean = validate_uptime_request_headers(raw_map)?;
            Some(encrypt_probe_headers(&state, ws.workspace_id, id, &clean).await?)
        }
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(existing_row) = sqlx::query(&format!(
        "SELECT {PROBE_COLUMNS}, request_headers_ciphertext, request_headers_key_version \
         FROM http_uptime_probes \
         WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "http uptime probe not found",
        ));
    };
    let cur = map_probe_row(&existing_row)?;
    let cur_ct: Option<Vec<u8>> = existing_row.try_get("request_headers_ciphertext")?;
    let cur_kv: Option<i16> = existing_row.try_get("request_headers_key_version")?;

    let next_name = req.name.as_deref().unwrap_or(&cur.name);
    let next_url = req.url.as_deref().unwrap_or(&cur.url);
    let next_method = req.method.unwrap_or(cur.method);
    let next_expected = req.expected_status.unwrap_or(cur.expected_status);
    let next_interval = req.interval_secs.unwrap_or(cur.interval_secs);
    let next_timeout = req.timeout_ms.unwrap_or(cur.timeout_ms);
    let next_enabled = req.enabled.unwrap_or(cur.enabled);
    let next_tls_warn = validate_tls_warn_days(req.tls_warn_days.unwrap_or(cur.tls_warn_days))?;
    let raw_next_body = match &req.expected_body_contains {
        Some(opt) => opt.as_deref(),
        None => cur.expected_body_contains.as_deref(),
    };
    let next_expected_body = validate_expected_body_contains(raw_next_body, next_method)?;

    let (clean_name, clean_url) = validate_probe_fields(
        next_name,
        next_url,
        next_expected,
        next_interval,
        next_timeout,
        &state.config.allow_private_webhook_cidrs,
    )?;

    let (next_ct, next_kv, next_names) = match encrypted_headers_update {
        Some(updated_h) => updated_h,
        None => (cur_ct, cur_kv, cur.request_header_names),
    };

    let updated = sqlx::query(&format!(
        "UPDATE http_uptime_probes \
         SET name = $3, url = $4, method = $5, expected_status = $6, \
             interval_secs = $7, timeout_ms = $8, enabled = $9, \
             expected_body_contains = $10, request_headers_ciphertext = $11, \
             request_headers_key_version = $12, request_header_names = $13, \
             tls_warn_days = $14, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {PROBE_COLUMNS}"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .bind(&clean_name)
    .bind(&clean_url)
    .bind(next_method.as_str())
    .bind(next_expected)
    .bind(next_interval)
    .bind(next_timeout)
    .bind(next_enabled)
    .bind(next_expected_body.as_deref())
    .bind(next_ct.as_deref())
    .bind(next_kv)
    .bind(&next_names)
    .bind(next_tls_warn)
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_probe_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "uptime_probe.updated",
            target_type: "http_uptime_probe",
            target_id: &dto.id.to_string(),
            metadata: json!({ "name": dto.name, "enabled": dto.enabled }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/alerts/uptime-probes/{id}` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, probe_id = %id))]
pub async fn delete_uptime_probe(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(name): Option<String> = sqlx::query_scalar(
        "DELETE FROM http_uptime_probes WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "http uptime probe not found",
        ));
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "uptime_probe.deleted",
            target_type: "http_uptime_probe",
            target_id: &id.to_string(),
            metadata: json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&req_id, json!({ "id": id, "deleted": true })))
}

/// `POST /api/v1/alerts/uptime-probes/{id}/run` (`operator+`) — Runs probe immediately outside DB TX.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, probe_id = %id))]
pub async fn run_uptime_probe_now(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(row) = sqlx::query(&format!(
        "SELECT {PROBE_COLUMNS}, request_headers_ciphertext \
         FROM http_uptime_probes WHERE id = $1 AND workspace_id = $2"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "http uptime probe not found",
        ));
    };
    tx.commit().await?;

    let probe = map_probe_row(&row)?;
    let headers_ct: Option<Vec<u8>> = row.try_get("request_headers_ciphertext")?;
    let request_headers =
        decrypt_probe_headers(&state, ws.workspace_id, probe.id, headers_ct.as_deref()).await?;
    let opts = UptimeProbeOptions {
        expected_body_contains: probe.expected_body_contains.clone(),
        request_headers,
        tls_warn_days: probe.tls_warn_days,
        #[cfg(any(test, feature = "test-support"))]
        custom_test_root_der: state.config.cert_radar.custom_test_root_der.clone(),
    };
    let outcome = execute_http_probe_deep(
        &probe.url,
        probe.method,
        probe.expected_status,
        probe.timeout_ms,
        &state.config.allow_private_webhook_cidrs,
        &opts,
    )
    .await;
    let updated = persist_probe_outcome(&state, ws.workspace_id, probe.id, &outcome)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "http uptime probe not found"))?;
    Ok(ok_json(&req_id, updated))
}

/// Claims due enabled probes for a single workspace using `FOR UPDATE SKIP LOCKED` so HA replicas never duplicate traffic,
/// executing claimed probes with bounded concurrency (`buffer_unordered(8)`).
pub async fn poll_workspace_due_probes(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    poll_workspace_due_probes_inner(state, workspace_id, false).await
}

/// Test-only workspace due-probe poller allowing loopback probe targets while exercising real PG `FOR UPDATE SKIP LOCKED`.
#[cfg(any(test, feature = "test-support"))]
pub async fn poll_workspace_due_probes_allowing_loopback_for_test(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    poll_workspace_due_probes_inner(state, workspace_id, true).await
}

async fn poll_workspace_due_probes_inner(
    state: &AppState,
    workspace_id: WorkspaceId,
    allow_loopback: bool,
) -> Result<usize, AppError> {
    use futures_util::StreamExt as _;

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let due_rows = sqlx::query(&format!(
        "WITH claimed AS ( \
             SELECT id FROM http_uptime_probes \
             WHERE workspace_id = $1 \
               AND enabled = TRUE \
               AND (last_checked_at IS NULL \
                    OR last_checked_at <= now() - (interval_secs * INTERVAL '1 second')) \
             ORDER BY last_checked_at ASC NULLS FIRST, id ASC \
             LIMIT $2 \
             FOR UPDATE SKIP LOCKED \
         ) \
         UPDATE http_uptime_probes p \
         SET last_checked_at = now() \
         FROM claimed \
         WHERE p.id = claimed.id \
         RETURNING {cols}, p.request_headers_ciphertext",
        cols = PROBE_COLUMNS
            .split(',')
            .map(|c| format!("p.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .bind(workspace_id.as_uuid())
    .bind(PROBE_BATCH_LIMIT)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut probes = Vec::with_capacity(due_rows.len());
    for row in &due_rows {
        let dto = map_probe_row(row)?;
        let ct: Option<Vec<u8>> = row.try_get("request_headers_ciphertext")?;
        probes.push((dto, ct));
    }

    let results: Vec<bool> = futures_util::stream::iter(probes)
        .map(|(probe, headers_ct)| async move {
            let request_headers = match decrypt_probe_headers(
                state,
                workspace_id,
                probe.id,
                headers_ct.as_deref(),
            )
            .await
            {
                Ok(h) => h,
                Err(err) => {
                    tracing::error!(
                        workspace_id = %workspace_id,
                        probe_id = %probe.id,
                        error = ?err,
                        "skipping outbound uptime probe execution because request_headers failed decryption"
                    );
                    return false;
                }
            };
            let opts = UptimeProbeOptions {
                expected_body_contains: probe.expected_body_contains.clone(),
                request_headers,
                tls_warn_days: probe.tls_warn_days,
                #[cfg(any(test, feature = "test-support"))]
                custom_test_root_der: state.config.cert_radar.custom_test_root_der.clone(),
            };
            let outcome = execute_http_probe_deep_inner(
                &probe.url,
                probe.method,
                probe.expected_status,
                probe.timeout_ms,
                &state.config.allow_private_webhook_cidrs,
                &opts,
                allow_loopback,
            )
            .await;
            if let Err(err) = persist_probe_outcome(state, workspace_id, probe.id, &outcome).await {
                tracing::warn!(workspace_id = %workspace_id, probe_id = %probe.id, error = ?err, "failed persisting uptime probe outcome");
                false
            } else {
                true
            }
        })
        .buffer_unordered(PROBE_BATCH_CONCURRENCY)
        .collect()
        .await;
    Ok(results.into_iter().filter(|ok| *ok).count())
}

/// Spawns the HA-safe HTTP uptime probe background worker bound to `state.shutdown`.
pub fn spawn_uptime_probe_worker(state: &AppState) -> JoinHandle<()> {
    let st = state.clone();
    let shutdown: CancellationToken = state.shutdown.child_token();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(DEFAULT_UPTIME_POLLER_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("http uptime probe worker shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let ws_ids: Vec<Uuid> = match sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
                        .fetch_all(&st.pool)
                        .await
                    {
                        Ok(ids) => ids,
                        Err(err) => {
                            tracing::warn!(error = ?err, "uptime probe worker failed listing workspaces");
                            continue;
                        }
                    };
                    for ws_uuid in ws_ids {
                        if shutdown.is_cancelled() {
                            break;
                        }
                        let ws_id = WorkspaceId::from_uuid(ws_uuid);
                        if let Err(err) = poll_workspace_due_probes(&st, ws_id).await {
                            tracing::warn!(workspace_id = %ws_id, error = ?err, "uptime probe cycle failed for workspace");
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn probe_url_validation_blocks_imds_loopback_and_localhost() {
        assert!(validate_probe_url("https://example.com/healthz", &[]).is_ok());
        assert!(validate_probe_url("http://example.org:8080/status", &[]).is_ok());
        assert!(validate_probe_url("http://169.254.169.254/latest/meta-data/", &[]).is_err());
        assert!(validate_probe_url("http://127.0.0.1:8080/healthz", &[]).is_err());
        assert!(validate_probe_url("http://localhost:8080/healthz", &[]).is_err());
        assert!(validate_probe_url("http://user:pass@example.com/", &[]).is_err());
    }

    #[test]
    fn deep_uptime_probe_validation_blocks_smuggling_headers_and_checks_tls_der_and_body_cap() {
        use std::collections::BTreeMap;

        for forbidden in [
            "Host",
            "host",
            "Transfer-Encoding",
            "Content-Length",
            "Connection",
            "Proxy-Authorization",
        ] {
            let mut h = BTreeMap::new();
            h.insert(forbidden.to_owned(), "evil".to_owned());
            assert!(
                validate_uptime_request_headers(&h).is_err(),
                "expected forbidden header '{forbidden}' to be rejected"
            );
        }

        let mut ok_headers = BTreeMap::new();
        ok_headers.insert("X-Probe-Token".to_owned(), "tok-val".to_owned());
        let parsed = validate_uptime_request_headers(&ok_headers).unwrap();
        assert_eq!(parsed.len(), 1);

        for sentinel in ["[CONFIGURED]", "[REDACTED]"] {
            let mut s = BTreeMap::new();
            s.insert("X-Probe-Token".to_owned(), sentinel.to_owned());
            assert!(
                validate_uptime_request_headers(&s).is_err(),
                "expected sentinel header value '{sentinel}' to be rejected"
            );
        }

        let secret_marker = format!("{}{}", concat!("hdr_debug_", "secret_"), "998877");
        let mut dbg_headers = BTreeMap::new();
        dbg_headers.insert("X-Api-Key".to_owned(), secret_marker.clone());
        let create_req = CreateUptimeProbeRequest {
            name: "p".to_owned(),
            url: "https://example.com".to_owned(),
            method: HttpProbeMethod::Get,
            expected_status: 200,
            interval_secs: 60,
            timeout_ms: 5_000,
            enabled: true,
            expected_body_contains: None,
            request_headers: Some(dbg_headers.clone()),
            tls_warn_days: 14,
        };
        let create_dbg = format!("{create_req:?}");
        assert!(create_dbg.contains("X-Api-Key"));
        assert!(!create_dbg.contains(&secret_marker));
        let update_req = UpdateUptimeProbeRequest {
            name: None,
            url: None,
            method: None,
            expected_status: None,
            interval_secs: None,
            timeout_ms: None,
            enabled: None,
            expected_body_contains: None,
            request_headers: Some(Some(dbg_headers)),
            tls_warn_days: None,
        };
        let update_dbg = format!("{update_req:?}");
        assert!(update_dbg.contains("X-Api-Key"));
        assert!(!update_dbg.contains(&secret_marker));

        assert!(validate_expected_body_contains(Some("healthy"), HttpProbeMethod::Get).is_ok());
        assert!(validate_expected_body_contains(Some("healthy"), HttpProbeMethod::Head).is_err());
        assert!(
            validate_expected_body_contains(Some(&"a".repeat(1025)), HttpProbeMethod::Get).is_err()
        );
        assert!(validate_tls_warn_days(14).is_ok());
        assert!(validate_tls_warn_days(0).is_err());
        assert!(validate_tls_warn_days(366).is_err());

        // Real ephemeral X.509 cert via rcgen -> parsed by x509-parser via common::pki::inspect_cert_der
        let ca = common::pki::generate_ca_cert("uptime-test.example.com", 10).unwrap();
        let b64: String = ca
            .cert_pem
            .lines()
            .filter(|ln| !ln.starts_with("-----"))
            .collect();
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).unwrap();
        let days = compute_tls_expiry_days_from_der(&der, Utc::now()).unwrap();
        assert!((8..=10).contains(&days), "expected ~10 days, got {days}");

        // 64 KiB body scan cap
        let mut oversized = vec![b'x'; MAX_UPTIME_BODY_SCAN_BYTES + 128];
        oversized.extend_from_slice(b"NEEDLE_PAST_64K");
        assert!(!body_contains_within_cap(&oversized, "NEEDLE_PAST_64K"));
        assert!(body_contains_within_cap(b"status: OK_READY", "OK_READY"));
    }
}
