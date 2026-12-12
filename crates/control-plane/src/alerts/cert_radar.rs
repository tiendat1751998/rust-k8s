//! Stage 3 M5 Certificate Expiry Radar (`node_certificates`, encrypted cluster kubeconfig PEMs, and SSRF-hardened HTTPS endpoints).

#![deny(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::pki::inspect_pem_certificates;
use common::redactor::InStreamRedactor;
use common::ssrf::validate_resolved_addrs;
use common::{Capability, ClusterId, ErrorCode, IncidentId, NodeId, WorkspaceId};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::alerts::rules::map_json_rejection;
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::config::CertRadarConfig;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::advisory_leader::LOCK_CERT_RADAR;
use crate::ha::event_bus::publish_system_event;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::clusters::decrypt_kubeconfig_with_cipher;
use crate::workloads::k8s_client::KubeconfigCredentials;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const MAX_CERT_RADAR_ROWS: i64 = 100;
const MAX_ENDPOINT_NAME_LEN: usize = 128;
const MAX_ENDPOINT_URL_LEN: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DIAL_ADDRS_PER_ENDPOINT: usize = 4;
const MAX_CONCURRENT_PROBES: usize = 8;
const MAX_ERROR_LEN: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCertEndpointRequest {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRadarEndpointDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_not_after: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i32>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRadarItemDto {
    pub source_kind: String,
    pub source_id: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CertRadarSummaryDto {
    pub total: usize,
    pub ok: usize,
    pub warning: usize,
    pub critical: usize,
    pub error: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRadarListResponse {
    pub items: Vec<CertRadarItemDto>,
    pub summary: CertRadarSummaryDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRadarScanSummary {
    pub workspace_id: WorkspaceId,
    pub checked_endpoints: usize,
    pub evaluated_sources: usize,
    pub ok: usize,
    pub warning: usize,
    pub critical: usize,
    pub error: usize,
    pub incidents_opened_or_updated: usize,
    pub incidents_resolved: usize,
}

/// Maps remaining certificate validity days against warning/critical thresholds.
pub fn classify_days_remaining(
    days_remaining: i64,
    warn_days: u16,
    crit_days: u16,
) -> &'static str {
    if days_remaining < i64::from(crit_days) {
        "critical"
    } else if days_remaining < i64::from(warn_days) {
        "warning"
    } else {
        "ok"
    }
}

fn days_until(not_after: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (not_after - now).num_days()
}

fn truncate_redacted(raw: &str, max_bytes: usize) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    if scrubbed.len() <= max_bytes {
        return scrubbed;
    }
    let mut end = max_bytes;
    while end > 0 && !scrubbed.is_char_boundary(end) {
        end -= 1;
    }
    scrubbed[..end].to_owned()
}

fn validate_endpoint_url(state: &AppState, raw_url: &str) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ENDPOINT_URL_LEN
        || !trimmed.starts_with("https://")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("endpoint url must start with https:// and be <= {MAX_ENDPOINT_URL_LEN} bytes"),
        ));
    }
    #[cfg(any(test, feature = "test-support"))]
    let validated = if state.config.cert_radar.allow_loopback_probes_for_test {
        common::validate_https_url_allowing_loopback_for_test(
            trimmed,
            None,
            &state.config.allow_private_webhook_cidrs,
        )
        .map_err(common::DomainError::from)?
    } else {
        common::validate_https_url_with_allowed_private(
            trimmed,
            None,
            &state.config.allow_private_webhook_cidrs,
        )
        .map_err(common::DomainError::from)?
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let validated = common::validate_https_url_with_allowed_private(
        trimmed,
        None,
        &state.config.allow_private_webhook_cidrs,
    )
    .map_err(common::DomainError::from)?;

    Ok(validated.url.to_string())
}

fn collect_cluster_cert_items(
    cluster_id: ClusterId,
    cluster_name: &str,
    creds: &KubeconfigCredentials,
    warn_days: u16,
    crit_days: u16,
    now: DateTime<Utc>,
) -> Vec<CertRadarItemDto> {
    let mut items = Vec::new();
    for (role, pem_opt) in [
        ("ca", creds.ca_pem.as_deref()),
        ("client", creds.client_cert_pem.as_deref()),
    ] {
        let Some(pem) = pem_opt else { continue };
        match inspect_pem_certificates(pem) {
            Ok(certs) => {
                for (idx, cert) in certs.into_iter().enumerate() {
                    let rem = days_until(cert.not_after, now);
                    let status = classify_cert_status(rem, warn_days, crit_days);
                    let suffix = if idx == 0 {
                        role.to_owned()
                    } else {
                        format!("{role}#{}", idx + 1)
                    };
                    items.push(CertRadarItemDto {
                        source_kind: "cluster".to_owned(),
                        source_id: cluster_id.to_string(),
                        label: format!("{cluster_name} ({suffix})"),
                        url: None,
                        serial: Some(cert.serial),
                        issuer: Some(cert.issuer),
                        subject: Some(cert.subject),
                        not_after: Some(cert.not_after),
                        days_remaining: Some(rem),
                        status: status.to_owned(),
                        last_checked_at: Some(now),
                        last_error: None,
                    });
                }
            }
            Err(err) => {
                items.push(CertRadarItemDto {
                    source_kind: "cluster".to_owned(),
                    source_id: cluster_id.to_string(),
                    label: format!("{cluster_name} ({role})"),
                    url: None,
                    serial: None,
                    issuer: None,
                    subject: None,
                    not_after: None,
                    days_remaining: None,
                    status: "error".to_owned(),
                    last_checked_at: Some(now),
                    last_error: Some(truncate_redacted(&err.to_string(), MAX_ERROR_LEN)),
                });
            }
        }
    }
    items
}

fn classify_cert_status(days_remaining: i64, warn_days: u16, crit_days: u16) -> &'static str {
    classify_days_remaining(days_remaining, warn_days, crit_days)
}

async fn load_cluster_certs_for_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<Vec<CertRadarItemDto>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let cluster_rows = sqlx::query(
        "SELECT id, name, kubeconfig_enc \
         FROM clusters \
         WHERE workspace_id = $1 AND kubeconfig_enc IS NOT NULL \
         ORDER BY created_at ASC \
         LIMIT $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(MAX_CERT_RADAR_ROWS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let warn_days = state.config.cert_radar.warn_days;
    let crit_days = state.config.cert_radar.crit_days;
    let mut items = Vec::new();
    for row in cluster_rows {
        let cid = ClusterId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let name: String = row.try_get("name")?;
        let enc: Vec<u8> = row.try_get("kubeconfig_enc")?;
        match decrypt_kubeconfig_with_cipher(&state.crypto, workspace_id, cid, &enc).await {
            Ok(plain) => match KubeconfigCredentials::parse_bytes(&plain) {
                Ok(creds) => items.extend(collect_cluster_cert_items(
                    cid, &name, &creds, warn_days, crit_days, now,
                )),
                Err(err) => items.push(CertRadarItemDto {
                    source_kind: "cluster".to_owned(),
                    source_id: cid.to_string(),
                    label: format!("{name} (kubeconfig)"),
                    url: None,
                    serial: None,
                    issuer: None,
                    subject: None,
                    not_after: None,
                    days_remaining: None,
                    status: "error".to_owned(),
                    last_checked_at: Some(now),
                    last_error: Some(truncate_redacted(err.message(), MAX_ERROR_LEN)),
                }),
            },
            Err(err) => items.push(CertRadarItemDto {
                source_kind: "cluster".to_owned(),
                source_id: cid.to_string(),
                label: format!("{name} (kubeconfig)"),
                url: None,
                serial: None,
                issuer: None,
                subject: None,
                not_after: None,
                days_remaining: None,
                status: "error".to_owned(),
                last_checked_at: Some(now),
                last_error: Some(truncate_redacted(err.message(), MAX_ERROR_LEN)),
            }),
        }
    }
    Ok(items)
}

async fn load_node_cert_items_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    warn_days: u16,
    crit_days: u16,
    now: DateTime<Utc>,
) -> Result<(Vec<CertRadarItemDto>, Vec<(String, Option<NodeId>)>), AppError> {
    let rows = sqlx::query(
        "SELECT nc.serial, nc.node_id, nc.spiffe_id, nc.not_after, n.hostname \
         FROM node_certificates nc \
         JOIN nodes n ON n.id = nc.node_id AND n.workspace_id = nc.workspace_id \
         WHERE nc.workspace_id = $1 AND nc.revoked_at IS NULL \
         ORDER BY nc.not_after ASC \
         LIMIT $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(MAX_CERT_RADAR_ROWS)
    .fetch_all(&mut **tx)
    .await?;

    let mut active_items = Vec::with_capacity(rows.len());
    for row in rows {
        let serial: String = row.try_get("serial")?;
        let spiffe_id: String = row.try_get("spiffe_id")?;
        let not_after: DateTime<Utc> = row.try_get("not_after")?;
        let hostname: String = row.try_get("hostname")?;
        let rem = days_until(not_after, now);
        let status = classify_cert_status(rem, warn_days, crit_days);
        active_items.push(CertRadarItemDto {
            source_kind: "node_cert".to_owned(),
            source_id: serial,
            label: format!("{hostname} (mTLS)"),
            url: None,
            serial: None,
            issuer: Some("k8sagents-control-plane-ca".to_owned()),
            subject: Some(spiffe_id),
            not_after: Some(not_after),
            days_remaining: Some(rem),
            status: status.to_owned(),
            last_checked_at: Some(now),
            last_error: None,
        });
    }

    let revoked_serials: Vec<String> = sqlx::query_scalar(
        "SELECT serial FROM node_certificates \
         WHERE workspace_id = $1 AND revoked_at IS NOT NULL \
         ORDER BY revoked_at DESC LIMIT $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(MAX_CERT_RADAR_ROWS)
    .fetch_all(&mut **tx)
    .await?;

    let mut resolve_only = Vec::new();
    for s in revoked_serials {
        resolve_only.push((s, None));
    }
    Ok((active_items, resolve_only))
}

fn summarize_items(items: &[CertRadarItemDto]) -> CertRadarSummaryDto {
    let mut s = CertRadarSummaryDto {
        total: items.len(),
        ..Default::default()
    };
    for item in items {
        match item.status.as_str() {
            "ok" => s.ok += 1,
            "warning" => s.warning += 1,
            "critical" => s.critical += 1,
            "error" => s.error += 1,
            _ => s.unknown += 1,
        }
    }
    s
}

/// `GET /api/v1/alerts/certs` (`viewer+`) — Unified Certificate Expiry Radar across node mTLS certs,
/// registered Kubernetes cluster PEMs, and monitored HTTPS endpoints.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_certs(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let now = Utc::now();
    let warn_days = state.config.cert_radar.warn_days;
    let crit_days = state.config.cert_radar.crit_days;

    let cluster_items = load_cluster_certs_for_workspace(&state, ws.workspace_id, now).await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let (mut items, _) =
        load_node_cert_items_in_tx(&mut tx, ws.workspace_id, warn_days, crit_days, now).await?;
    let ep_rows = sqlx::query(
        "SELECT id, name, url, last_serial, last_issuer, last_subject, last_not_after, \
                days_remaining, status, last_checked_at, last_error \
         FROM cert_radar_endpoints \
         WHERE workspace_id = $1 \
         ORDER BY COALESCE(days_remaining, 2147483647) ASC, created_at ASC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_CERT_RADAR_ROWS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    for row in ep_rows {
        let id: Uuid = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let url: String = row.try_get("url")?;
        items.push(CertRadarItemDto {
            source_kind: "endpoint".to_owned(),
            source_id: id.to_string(),
            label: name,
            url: Some(url),
            serial: row.try_get("last_serial")?,
            issuer: row.try_get("last_issuer")?,
            subject: row.try_get("last_subject")?,
            not_after: row.try_get("last_not_after")?,
            days_remaining: row
                .try_get::<Option<i32>, _>("days_remaining")?
                .map(i64::from),
            status: row.try_get("status")?,
            last_checked_at: row.try_get("last_checked_at")?,
            last_error: row.try_get("last_error")?,
        });
    }
    items.extend(cluster_items);
    items.sort_by_key(|item| item.days_remaining.unwrap_or(i64::MAX));

    let summary = summarize_items(&items);
    Ok(ok_json(&req_id, CertRadarListResponse { items, summary }))
}

/// `POST /api/v1/alerts/certs/endpoints` (`operator+`) — Registers an HTTPS endpoint for cert monitoring.
#[tracing::instrument(skip(state, payload_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_endpoint(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload_res: Result<Json<CreateCertEndpointRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let payload = map_json_rejection(payload_res)?;

    let name = payload.name.trim();
    if name.is_empty() || name.len() > MAX_ENDPOINT_NAME_LEN || name.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("endpoint name must be 1..={MAX_ENDPOINT_NAME_LEN} printable characters"),
        ));
    }
    let normalized_url = validate_endpoint_url(&state, &payload.url)?;
    let ep_id = Uuid::new_v4();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "INSERT INTO cert_radar_endpoints (id, workspace_id, name, url) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, workspace_id, name, url, last_serial, last_issuer, last_subject, \
                   last_not_after, days_remaining, status, last_checked_at, last_error, \
                   created_at, updated_at",
    )
    .bind(ep_id)
    .bind(ws.workspace_id.as_uuid())
    .bind(name)
    .bind(&normalized_url)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| {
        if let sqlx::Error::Database(db_err) = &err
            && db_err.code().as_deref() == Some("23505")
        {
            return AppError::new(
                ErrorCode::Conflict,
                format!("cert radar endpoint '{name}' already exists in workspace"),
            );
        }
        AppError::from(err)
    })?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "cert_radar.endpoint.create",
            target_type: "cert_radar_endpoint",
            target_id: &ep_id.to_string(),
            metadata: json!({ "name": name, "url": normalized_url }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let dto = CertRadarEndpointDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        url: row.try_get("url")?,
        last_serial: row.try_get("last_serial")?,
        last_issuer: row.try_get("last_issuer")?,
        last_subject: row.try_get("last_subject")?,
        last_not_after: row.try_get("last_not_after")?,
        days_remaining: row.try_get("days_remaining")?,
        status: row.try_get("status")?,
        last_checked_at: row.try_get("last_checked_at")?,
        last_error: row.try_get("last_error")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    };
    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `DELETE /api/v1/alerts/certs/endpoints/{id}` (`operator+`) — Removes an endpoint and resolves open alerts.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, endpoint_id = %id))]
pub async fn delete_endpoint(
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
    let deleted: Option<String> = sqlx::query_scalar(
        "DELETE FROM cert_radar_endpoints WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(name) = deleted else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "certificate radar endpoint not found",
        ));
    };

    let fp = format!("cert-expiry:endpoint:{id}");
    let resolved_ids = resolve_cert_incident_in_tx(&mut tx, ws.workspace_id, &fp).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "cert_radar.endpoint.delete",
            target_type: "cert_radar_endpoint",
            target_id: &id.to_string(),
            metadata: json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    for incident_id in resolved_ids {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            SystemEvent::IncidentResolved {
                workspace_id: ws.workspace_id,
                incident_id,
            },
        )
        .await;
    }

    Ok(ok_json(&req_id, json!({ "id": id, "deleted": true })))
}

struct EndpointProbeOutcome {
    id: Uuid,
    name: String,
    serial: Option<String>,
    issuer: Option<String>,
    subject: Option<String>,
    not_after: Option<DateTime<Utc>>,
    days_remaining: Option<i64>,
    status: &'static str,
    last_error: Option<String>,
}

async fn resolve_and_connect_pinned_tcp(
    url_raw: &str,
    config: &AppState,
) -> Result<(String, TcpStream), String> {
    let parsed = Url::parse(url_raw).map_err(|err| format!("invalid endpoint URL: {err}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "endpoint URL missing host".to_owned())?
        .to_owned();
    let port = parsed.port_or_known_default().unwrap_or(443);

    #[cfg(any(test, feature = "test-support"))]
    let allow_loopback = config.config.cert_radar.allow_loopback_probes_for_test;
    #[cfg(not(any(test, feature = "test-support")))]
    let allow_loopback = false;

    if !allow_loopback && common::is_blocked_domain(&host) {
        return Err(format!("domain '{host}' blocked by SSRF policy"));
    }

    let lookup_res = tokio::time::timeout(
        PROBE_TIMEOUT,
        tokio::net::lookup_host((host.trim_matches(|c| c == '[' || c == ']'), port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {host}:{port}"))?
    .map_err(|err| format!("DNS lookup failed: {err}"))?;
    let addrs: Vec<SocketAddr> = lookup_res.collect();

    #[cfg(any(test, feature = "test-support"))]
    let safe_addrs = if allow_loopback {
        common::validate_resolved_addrs_allowing_loopback_for_test(
            &addrs,
            &config.config.allow_private_webhook_cidrs,
        )
    } else {
        validate_resolved_addrs(&addrs, &config.config.allow_private_webhook_cidrs)
    }
    .map_err(|err| err.to_string())?;
    #[cfg(not(any(test, feature = "test-support")))]
    let safe_addrs = validate_resolved_addrs(&addrs, &config.config.allow_private_webhook_cidrs)
        .map_err(|err| err.to_string())?;

    let mut last_err = "TCP connection failed".to_owned();
    for addr in safe_addrs.into_iter().take(MAX_DIAL_ADDRS_PER_ENDPOINT) {
        match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((host, stream)),
            Ok(Err(err)) => last_err = format!("TCP connect to {addr} failed: {err}"),
            Err(_) => last_err = format!("TCP connect to {addr} timed out"),
        }
    }
    Err(last_err)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
mod tls_probe_impl {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use common::pki::{X509CertDetails, inspect_cert_der};
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::{CertRadarConfig, PROBE_TIMEOUT};

    #[derive(Debug)]
    struct CaptureLeafVerifier {
        inner: Arc<WebPkiServerVerifier>,
        captured_der: Arc<Mutex<Option<Vec<u8>>>>,
        saw_expired: Arc<AtomicBool>,
    }

    impl ServerCertVerifier for CaptureLeafVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            let mut guard = self
                .captured_der
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(end_entity.as_ref().to_vec());
            drop(guard);
            let res = self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
            if matches!(
                &res,
                Err(RustlsError::InvalidCertificate(CertificateError::Expired))
            ) {
                self.saw_expired.store(true, Ordering::Release);
            }
            res
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    pub(super) async fn handshake_and_inspect_leaf(
        host: &str,
        stream: TcpStream,
        _radar_cfg: &CertRadarConfig,
    ) -> Result<X509CertDetails, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[cfg(any(test, feature = "test-support"))]
        if let Some(ref der) = _radar_cfg.custom_test_root_der {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|err| format!("invalid test root CA DER: {err}"))?;
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|err| format!("webpki verifier build failed: {err}"))?;
        let captured_der: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let saw_expired = Arc::new(AtomicBool::new(false));
        let verifier = Arc::new(CaptureLeafVerifier {
            inner,
            captured_der: captured_der.clone(),
            saw_expired: saw_expired.clone(),
        });

        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("TLS protocol config failed: {err}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let server_name = ServerName::try_from(clean_host)
            .map_err(|err| format!("invalid TLS server name: {err}"))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        match tokio::time::timeout(PROBE_TIMEOUT, connector.connect(server_name, stream)).await {
            Ok(Ok(mut tls_stream)) => {
                let der = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|c| c.as_ref().to_vec());
                if let Err(err) = tls_stream.shutdown().await {
                    tracing::debug!(error = %err, "TLS probe shutdown closed");
                }
                let leaf_der =
                    der.ok_or_else(|| "TLS server presented no certificate".to_owned())?;
                inspect_cert_der(&leaf_der).map_err(|err| err.to_string())
            }
            Ok(Err(err)) => {
                let maybe_der = captured_der
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                if saw_expired.load(Ordering::Acquire)
                    && let Some(leaf_der) = maybe_der
                {
                    return inspect_cert_der(&leaf_der).map_err(|e| e.to_string());
                }
                Err(format!("TLS handshake failed: {err}"))
            }
            Err(_) => Err("TLS handshake timed out".to_owned()),
        }
    }
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
mod tls_probe_impl {
    use common::pki::X509CertDetails;
    use tokio::net::TcpStream;

    use super::CertRadarConfig;

    pub(super) async fn handshake_and_inspect_leaf(
        _host: &str,
        _stream: TcpStream,
        _radar_cfg: &CertRadarConfig,
    ) -> Result<X509CertDetails, String> {
        Err("HTTPS TLS certificate probe requires non-windows-gnu rustls target".to_owned())
    }
}

async fn probe_single_endpoint(
    state: &AppState,
    ep_id: Uuid,
    name: String,
    url: String,
    now: DateTime<Utc>,
) -> EndpointProbeOutcome {
    let warn_days = state.config.cert_radar.warn_days;
    let crit_days = state.config.cert_radar.crit_days;
    let res = match tokio::time::timeout(PROBE_TIMEOUT, async {
        let (host, stream) = resolve_and_connect_pinned_tcp(&url, state).await?;
        tls_probe_impl::handshake_and_inspect_leaf(&host, stream, &state.config.cert_radar).await
    })
    .await
    {
        Ok(inner) => inner,
        Err(_) => Err("HTTPS certificate probe timed out after 5s budget".to_owned()),
    };
    match res {
        Ok(cert) => {
            let rem = days_until(cert.not_after, now);
            let status = classify_cert_status(rem, warn_days, crit_days);
            EndpointProbeOutcome {
                id: ep_id,
                name,
                serial: Some(cert.serial),
                issuer: Some(cert.issuer),
                subject: Some(cert.subject),
                not_after: Some(cert.not_after),
                days_remaining: Some(rem),
                status,
                last_error: None,
            }
        }
        Err(err) => EndpointProbeOutcome {
            id: ep_id,
            name,
            serial: None,
            issuer: None,
            subject: None,
            not_after: None,
            days_remaining: None,
            status: "error",
            last_error: Some(truncate_redacted(&err, MAX_ERROR_LEN)),
        },
    }
}

async fn upsert_cert_incident_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: Option<NodeId>,
    fingerprint: &str,
    severity: AlertSeverity,
    title: &str,
    summary: &str,
) -> Result<(Option<IncidentEventPayload>, bool), AppError> {
    let candidate_id = IncidentId::new_v4();
    let row = sqlx::query(
        "INSERT INTO incidents \
         (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
         VALUES ($1, $2, NULL, $3, $4, $5, 'open', $6, $7, now()) \
         ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' \
         DO UPDATE SET severity = EXCLUDED.severity, title = EXCLUDED.title, summary = EXCLUDED.summary \
         RETURNING id, (xmax = 0) AS inserted",
    )
    .bind(candidate_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(node_id.map(|n| n.as_uuid()))
    .bind(fingerprint)
    .bind(severity.as_str())
    .bind(title)
    .bind(summary)
    .fetch_one(&mut **tx)
    .await?;

    let id = IncidentId::from_uuid(row.try_get("id")?);
    let inserted: bool = row.try_get("inserted")?;
    let event = inserted.then(|| IncidentEventPayload {
        workspace_id,
        incident_id: id,
        rule_id: None,
        node_id,
        severity,
        fingerprint: fingerprint.to_owned(),
    });
    Ok((event, true))
}

async fn resolve_cert_incident_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    fingerprint: &str,
) -> Result<Vec<IncidentId>, AppError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE incidents SET status = 'resolved', resolved_at = now() \
         WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved' \
         RETURNING id",
    )
    .bind(workspace_id.as_uuid())
    .bind(fingerprint)
    .fetch_all(&mut **tx)
    .await?;
    Ok(ids.into_iter().map(IncidentId::from_uuid).collect())
}

/// Evaluates all 3 certificate sources for `workspace_id`, updates endpoint status,
/// and opens/updates/auto-resolves deduplicated `cert-expiry:{source_kind}:{source_id}` incidents.
pub async fn scan_workspace_cert_radar_at(
    state: &AppState,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<CertRadarScanSummary, AppError> {
    let warn_days = state.config.cert_radar.warn_days;
    let crit_days = state.config.cert_radar.crit_days;

    // Short TX 1: fetch endpoint targets before performing outbound network probes.
    let mut tx1 = begin_workspace_tx(&state.pool, workspace_id).await?;
    let ep_targets = sqlx::query(
        "SELECT id, name, url FROM cert_radar_endpoints WHERE workspace_id = $1 ORDER BY created_at ASC LIMIT $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(MAX_CERT_RADAR_ROWS)
    .fetch_all(&mut *tx1)
    .await?;
    tx1.commit().await?;

    let mut targets = Vec::with_capacity(ep_targets.len());
    for row in ep_targets {
        let ep_id: Uuid = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let url: String = row.try_get("url")?;
        targets.push((ep_id, name, url));
    }
    let outcomes: Vec<EndpointProbeOutcome> = stream::iter(targets)
        .map(|(ep_id, name, url)| probe_single_endpoint(state, ep_id, name, url, now))
        .buffer_unordered(MAX_CONCURRENT_PROBES)
        .collect()
        .await;

    // Load cluster PEM metadata outside transaction before committing TX 2.
    let cluster_items = load_cluster_certs_for_workspace(state, workspace_id, now).await?;

    let mut tx2 = begin_workspace_tx(&state.pool, workspace_id).await?;
    let (node_items, revoked_node_serials) =
        load_node_cert_items_in_tx(&mut tx2, workspace_id, warn_days, crit_days, now).await?;

    let mut summary = CertRadarScanSummary {
        workspace_id,
        checked_endpoints: outcomes.len(),
        evaluated_sources: outcomes.len() + node_items.len() + cluster_items.len(),
        ok: 0,
        warning: 0,
        critical: 0,
        error: 0,
        incidents_opened_or_updated: 0,
        incidents_resolved: 0,
    };
    let mut events = Vec::new();

    for (serial, _) in revoked_node_serials {
        let fp = format!("cert-expiry:node_cert:{serial}");
        for id in resolve_cert_incident_in_tx(&mut tx2, workspace_id, &fp).await? {
            summary.incidents_resolved += 1;
            events.push(SystemEvent::IncidentResolved {
                workspace_id,
                incident_id: id,
            });
        }
    }

    for ep in outcomes {
        let days_i32 = ep
            .days_remaining
            .map(|d| i32::try_from(d.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0));
        sqlx::query(
            "UPDATE cert_radar_endpoints \
             SET last_serial = $1, last_issuer = $2, last_subject = $3, last_not_after = $4, \
                 days_remaining = $5, status = $6, last_checked_at = $7, last_error = $8, \
                 updated_at = now() \
             WHERE id = $9 AND workspace_id = $10",
        )
        .bind(ep.serial.as_deref())
        .bind(ep.issuer.as_deref())
        .bind(ep.subject.as_deref())
        .bind(ep.not_after)
        .bind(days_i32)
        .bind(ep.status)
        .bind(now)
        .bind(ep.last_error.as_deref())
        .bind(ep.id)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx2)
        .await?;

        let fp = format!("cert-expiry:endpoint:{}", ep.id);
        match ep.status {
            "critical" => {
                summary.critical += 1;
                let title = format!("TLS endpoint '{}' certificate expiring/expired", ep.name);
                let msg = format!(
                    "Endpoint '{}' has {} days remaining (critical threshold < {crit_days}d)",
                    ep.name,
                    ep.days_remaining.unwrap_or(0)
                );
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Critical,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            "warning" => {
                summary.warning += 1;
                let title = format!("TLS endpoint '{}' certificate expiring soon", ep.name);
                let msg = format!(
                    "Endpoint '{}' has {} days remaining (warning threshold < {warn_days}d)",
                    ep.name,
                    ep.days_remaining.unwrap_or(0)
                );
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Warning,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            "error" => {
                summary.error += 1;
                let title = format!("TLS endpoint '{}' certificate check failed", ep.name);
                let msg = ep
                    .last_error
                    .as_deref()
                    .unwrap_or("TLS endpoint probe failed")
                    .to_owned();
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Warning,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            _ => {
                summary.ok += 1;
                for id in resolve_cert_incident_in_tx(&mut tx2, workspace_id, &fp).await? {
                    summary.incidents_resolved += 1;
                    events.push(SystemEvent::IncidentResolved {
                        workspace_id,
                        incident_id: id,
                    });
                }
            }
        }
    }

    for item in node_items {
        let fp = format!("cert-expiry:node_cert:{}", item.source_id);
        match item.status.as_str() {
            "critical" => {
                summary.critical += 1;
                let title = format!("Node mTLS certificate '{}' expiring/expired", item.label);
                let msg = format!(
                    "Node certificate {} has {} days remaining",
                    item.source_id,
                    item.days_remaining.unwrap_or(0)
                );
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Critical,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            "warning" => {
                summary.warning += 1;
                let title = format!("Node mTLS certificate '{}' expiring soon", item.label);
                let msg = format!(
                    "Node certificate {} has {} days remaining",
                    item.source_id,
                    item.days_remaining.unwrap_or(0)
                );
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Warning,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            _ => {
                summary.ok += 1;
                for id in resolve_cert_incident_in_tx(&mut tx2, workspace_id, &fp).await? {
                    summary.incidents_resolved += 1;
                    events.push(SystemEvent::IncidentResolved {
                        workspace_id,
                        incident_id: id,
                    });
                }
            }
        }
    }

    // Consolidate cluster certs by cluster_id using worst severity / shortest remaining lifetime.
    let mut worst_by_cluster: std::collections::BTreeMap<String, CertRadarItemDto> =
        std::collections::BTreeMap::new();
    for item in cluster_items {
        let rank = |st: &str| match st {
            "critical" => 3_u8,
            "warning" => 2,
            "error" => 1,
            _ => 0,
        };
        worst_by_cluster
            .entry(item.source_id.clone())
            .and_modify(|cur| {
                if rank(&item.status) > rank(&cur.status)
                    || (rank(&item.status) == rank(&cur.status)
                        && item.days_remaining.unwrap_or(i64::MAX)
                            < cur.days_remaining.unwrap_or(i64::MAX))
                {
                    *cur = item.clone();
                }
            })
            .or_insert(item);
    }

    for (cid_str, item) in worst_by_cluster {
        let fp = format!("cert-expiry:cluster:{cid_str}");
        match item.status.as_str() {
            "critical" => {
                summary.critical += 1;
                let title = format!("Cluster certificate '{}' expiring/expired", item.label);
                let msg = format!(
                    "Cluster '{}' has certificate with {} days remaining",
                    item.label,
                    item.days_remaining.unwrap_or(0)
                );
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Critical,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            "warning" | "error" => {
                if item.status == "warning" {
                    summary.warning += 1;
                } else {
                    summary.error += 1;
                }
                let title = format!("Cluster certificate '{}' alert", item.label);
                let msg = item.last_error.clone().unwrap_or_else(|| {
                    format!(
                        "Cluster '{}' has certificate with {} days remaining",
                        item.label,
                        item.days_remaining.unwrap_or(0)
                    )
                });
                let (ev, touched) = upsert_cert_incident_in_tx(
                    &mut tx2,
                    workspace_id,
                    None,
                    &fp,
                    AlertSeverity::Warning,
                    &title,
                    &msg,
                )
                .await?;
                if touched {
                    summary.incidents_opened_or_updated += 1;
                }
                if let Some(payload) = ev {
                    events.push(SystemEvent::IncidentFired(payload));
                }
            }
            _ => {
                summary.ok += 1;
                for id in resolve_cert_incident_in_tx(&mut tx2, workspace_id, &fp).await? {
                    summary.incidents_resolved += 1;
                    events.push(SystemEvent::IncidentResolved {
                        workspace_id,
                        incident_id: id,
                    });
                }
            }
        }
    }

    tx2.commit().await?;

    for ev in events {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            ev,
        )
        .await;
    }

    Ok(summary)
}

/// `POST /api/v1/alerts/certs/scan` (`operator+`) — Immediately scans all certificate sources in caller's workspace.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn scan_workspace_certs(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let summary = scan_workspace_cert_radar_at(&state, ws.workspace_id, Utc::now()).await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "cert_radar.scan",
            target_type: "workspace",
            target_id: &ws.workspace_id.to_string(),
            metadata: json!({
                "checked_endpoints": summary.checked_endpoints,
                "evaluated_sources": summary.evaluated_sources,
                "critical": summary.critical,
                "warning": summary.warning,
                "error": summary.error,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, summary))
}

async fn scan_all_workspaces_once(state: &AppState, now: DateTime<Utc>) -> Result<(), AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;
    for ws_uuid in ws_ids {
        let ws_id = WorkspaceId::from_uuid(ws_uuid);
        if let Err(err) = scan_workspace_cert_radar_at(state, ws_id, now).await {
            tracing::warn!(workspace_id = %ws_id, error = ?err, "cert radar workspace scan failed");
        }
    }
    Ok(())
}

/// Spawns the HA leader-elected Certificate Expiry Radar background worker (`LOCK_CERT_RADAR`).
pub fn spawn_cert_radar_worker(state: &AppState) -> JoinHandle<()> {
    let st = state.clone();
    let interval = st.config.cert_radar.interval;
    let shutdown: CancellationToken = st.shutdown.child_token();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(60)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate startup tick to let readiness/TLS startup complete first.
        ticker.tick().await;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    tracing::info!("cert radar worker shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if !st.advisory_leader.is_leader(LOCK_CERT_RADAR) {
                        continue;
                    }
                    let fut = scan_all_workspaces_once(&st, Utc::now());
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => break,
                        res = fut => {
                            if let Err(err) = res {
                                tracing::warn!(error = ?err, "cert radar background sweep failed");
                            }
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::classify_days_remaining;

    #[test]
    fn cert_expiry_status_threshold_boundaries() {
        assert_eq!(classify_days_remaining(-1, 30, 7), "critical");
        assert_eq!(classify_days_remaining(0, 30, 7), "critical");
        assert_eq!(classify_days_remaining(6, 30, 7), "critical");
        assert_eq!(classify_days_remaining(7, 30, 7), "warning");
        assert_eq!(classify_days_remaining(29, 30, 7), "warning");
        assert_eq!(classify_days_remaining(30, 30, 7), "ok");
        assert_eq!(classify_days_remaining(90, 30, 7), "ok");
    }
}
