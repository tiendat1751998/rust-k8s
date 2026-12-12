//! HTTP Uptime Probes CRUD, immediate execution, and HA-safe `FOR UPDATE SKIP LOCKED` background poller.
//!
//! Backed by migration `0020_stage6_deep_devops.sql` (`http_uptime_probes`, `FORCE` RLS).
//! Enforces strict SSRF validation (`common::ssrf` + DNS IP pinning + `redirect::Policy::none()`).

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::ssrf::{IpCidr, is_blocked_domain, validate_http_or_https_url_with_allowed_private};
use common::{Capability, ErrorCode, WorkspaceId};
use reqwest::{Client, Method, Url, redirect};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::channels::{is_disallowed_ip, strip_ipv6_brackets};
use crate::alerts::rules::map_json_rejection;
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
const MAX_LAST_ERROR_LEN: usize = 2048;
const PROBE_BATCH_LIMIT: i64 = 32;
const PROBE_BATCH_CONCURRENCY: usize = 8;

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

#[derive(Debug, Deserialize)]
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
}

#[derive(Debug, Default, Deserialize)]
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
}

const PROBE_COLUMNS: &str = "id, workspace_id, name, url, method, expected_status, interval_secs, \
    timeout_ms, enabled, last_status_code, last_latency_ms, last_ok, last_error, \
    consecutive_failures, last_checked_at, created_at, updated_at";

fn map_probe_row(row: &sqlx::postgres::PgRow) -> Result<HttpUptimeProbeDto, AppError> {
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

fn truncate_error(msg: &str) -> String {
    let clean = common::InStreamRedactor::redact_str(msg).replace('\0', "");
    clean.chars().take(MAX_LAST_ERROR_LEN).collect()
}

/// Executes one SSRF-hardened HTTP uptime probe outside any DB transaction (loopback unconditionally blocked).
pub async fn execute_http_probe(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
) -> ProbeOutcome {
    execute_http_probe_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        false,
    )
    .await
}

/// Test-only HTTP uptime probe helper allowing loopback targets while keeping IMDS/ULA/CGNAT blocks intact.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_http_probe_allowing_loopback_for_test(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
) -> ProbeOutcome {
    execute_http_probe_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        true,
    )
    .await
}

async fn execute_http_probe_inner(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
    allow_loopback: bool,
) -> ProbeOutcome {
    let started = Instant::now();
    let timeout =
        Duration::from_millis(u64::try_from(timeout_ms.max(MIN_TIMEOUT_MS)).unwrap_or(5_000));
    let elapsed_ms = || i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

    let parsed = match Url::parse(raw_url.trim()) {
        Ok(u)
            if matches!(u.scheme(), "http" | "https")
                && u.username().is_empty()
                && u.password().is_none() =>
        {
            u
        }
        _ => {
            return ProbeOutcome {
                ok: false,
                status_code: None,
                latency_ms: elapsed_ms(),
                error: Some("invalid probe URL".to_owned()),
            };
        }
    };
    let Some(host_raw) = parsed.host_str() else {
        return ProbeOutcome {
            ok: false,
            status_code: None,
            latency_ms: elapsed_ms(),
            error: Some("probe URL missing host".to_owned()),
        };
    };
    let Some(port) = parsed.port_or_known_default() else {
        return ProbeOutcome {
            ok: false,
            status_code: None,
            latency_ms: elapsed_ms(),
            error: Some("probe URL missing port".to_owned()),
        };
    };
    let host = strip_ipv6_brackets(host_raw).to_owned();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip, allow_loopback, allowed_private) {
            return ProbeOutcome {
                ok: false,
                status_code: None,
                latency_ms: elapsed_ms(),
                error: Some(format!("SSRF blocked target IP {ip}")),
            };
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        if !allow_loopback && is_blocked_domain(&host) {
            return ProbeOutcome {
                ok: false,
                status_code: None,
                latency_ms: elapsed_ms(),
                error: Some(format!("SSRF blocked target host {host}")),
            };
        }
        match tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), port))).await {
            Ok(Ok(iter)) => {
                let resolved: Vec<SocketAddr> = iter.collect();
                if resolved.is_empty() {
                    return ProbeOutcome {
                        ok: false,
                        status_code: None,
                        latency_ms: elapsed_ms(),
                        error: Some("DNS returned zero addresses".to_owned()),
                    };
                }
                for a in &resolved {
                    if is_disallowed_ip(a.ip(), allow_loopback, allowed_private) {
                        return ProbeOutcome {
                            ok: false,
                            status_code: None,
                            latency_ms: elapsed_ms(),
                            error: Some(format!("SSRF blocked resolved IP {}", a.ip())),
                        };
                    }
                }
                resolved
            }
            Ok(Err(err)) => {
                return ProbeOutcome {
                    ok: false,
                    status_code: None,
                    latency_ms: elapsed_ms(),
                    error: Some(truncate_error(&format!("DNS lookup failed: {err}"))),
                };
            }
            Err(_) => {
                return ProbeOutcome {
                    ok: false,
                    status_code: None,
                    latency_ms: elapsed_ms(),
                    error: Some("DNS lookup timed out".to_owned()),
                };
            }
        }
    };

    let mut builder = Client::builder()
        .redirect(redirect::Policy::none())
        .no_proxy()
        .connect_timeout(timeout)
        .timeout(timeout);
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&host, &addrs);
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => {
            return ProbeOutcome {
                ok: false,
                status_code: None,
                latency_ms: elapsed_ms(),
                error: Some(truncate_error(&err.without_url().to_string())),
            };
        }
    };

    let req_method = match method {
        HttpProbeMethod::Get => Method::GET,
        HttpProbeMethod::Head => Method::HEAD,
    };
    match tokio::time::timeout(timeout, client.request(req_method, parsed).send()).await {
        Ok(Ok(resp)) => {
            let status = i32::from(resp.status().as_u16());
            let ok = status == expected_status;
            let error = if ok {
                None
            } else {
                Some(format!(
                    "unexpected HTTP status {status} (expected {expected_status})"
                ))
            };
            ProbeOutcome {
                ok,
                status_code: Some(status),
                latency_ms: elapsed_ms(),
                error,
            }
        }
        Ok(Err(err)) => ProbeOutcome {
            ok: false,
            status_code: None,
            latency_ms: elapsed_ms(),
            error: Some(truncate_error(&err.without_url().to_string())),
        },
        Err(_) => ProbeOutcome {
            ok: false,
            status_code: None,
            latency_ms: elapsed_ms(),
            error: Some(format!("probe timed out after {timeout_ms}ms")),
        },
    }
}

async fn persist_probe_outcome(
    state: &AppState,
    workspace_id: WorkspaceId,
    probe_id: Uuid,
    outcome: &ProbeOutcome,
) -> Result<Option<HttpUptimeProbeDto>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(&format!(
        "UPDATE http_uptime_probes \
         SET last_status_code = $3, \
             last_latency_ms = $4, \
             last_ok = $5, \
             last_error = $6, \
             consecutive_failures = CASE WHEN $5 THEN 0 ELSE consecutive_failures + 1 END, \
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
         (workspace_id, name, url, method, expected_status, interval_secs, timeout_ms, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         RETURNING {PROBE_COLUMNS}"
    ))
    .bind(ws.workspace_id.as_uuid())
    .bind(&name)
    .bind(&url)
    .bind(req.method.as_str())
    .bind(req.expected_status)
    .bind(req.interval_secs)
    .bind(req.timeout_ms)
    .bind(req.enabled)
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

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(existing_row) = sqlx::query(&format!(
        "SELECT {PROBE_COLUMNS} FROM http_uptime_probes \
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

    let next_name = req.name.as_deref().unwrap_or(&cur.name);
    let next_url = req.url.as_deref().unwrap_or(&cur.url);
    let next_method = req.method.unwrap_or(cur.method);
    let next_expected = req.expected_status.unwrap_or(cur.expected_status);
    let next_interval = req.interval_secs.unwrap_or(cur.interval_secs);
    let next_timeout = req.timeout_ms.unwrap_or(cur.timeout_ms);
    let next_enabled = req.enabled.unwrap_or(cur.enabled);

    let (clean_name, clean_url) = validate_probe_fields(
        next_name,
        next_url,
        next_expected,
        next_interval,
        next_timeout,
        &state.config.allow_private_webhook_cidrs,
    )?;

    let updated = sqlx::query(&format!(
        "UPDATE http_uptime_probes \
         SET name = $3, url = $4, method = $5, expected_status = $6, \
             interval_secs = $7, timeout_ms = $8, enabled = $9, updated_at = now() \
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
        "SELECT {PROBE_COLUMNS} FROM http_uptime_probes WHERE id = $1 AND workspace_id = $2"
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
    let outcome = execute_http_probe(
        &probe.url,
        probe.method,
        probe.expected_status,
        probe.timeout_ms,
        &state.config.allow_private_webhook_cidrs,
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
         RETURNING {cols}",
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
        probes.push(map_probe_row(row)?);
    }

    let results: Vec<bool> = futures_util::stream::iter(probes)
        .map(|probe| async move {
            let outcome = execute_http_probe_inner(
                &probe.url,
                probe.method,
                probe.expected_status,
                probe.timeout_ms,
                &state.config.allow_private_webhook_cidrs,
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
}
