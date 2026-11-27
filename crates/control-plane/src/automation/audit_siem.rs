//! Background S3 Object Lock NDJSON SIEM exporter gated on `AUDIT_SIEM_S3_URI`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    ErrorCode, InStreamRedactor, SigV4Credentials, SigV4Request, SigV4Scope, ValidatedUrl,
    WorkspaceId, build_s3_object_url, parse_s3_uri_parts, sha256_hex, sign_sigv4_headers,
};
#[cfg(not(any(test, feature = "test-support")))]
use common::{is_ssrf_blocked_ip, validate_https_url_and_port};
#[cfg(any(test, feature = "test-support"))]
use common::{
    is_ssrf_blocked_ip_allowing_loopback_for_test, validate_url_allowing_http_loopback_for_test,
};
use reqwest::{Client, ClientBuilder, Url};
use secrecy::ExposeSecret;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::AppState;
use crate::automation::load_effective_workspace_policy_in_tx;
use crate::aws::AwsCredentialProvider;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

const SIEM_EXPORT_BATCH_LIMIT: i64 = 500;
const SIEM_PUT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize)]
struct SiemAuditLine {
    id: Uuid,
    workspace_id: WorkspaceId,
    chain_seq: i64,
    prev_hash_hex: String,
    entry_hash_hex: String,
    actor_user_id: Option<Uuid>,
    request_id: Option<Uuid>,
    step_up: bool,
    action: String,
    target_type: String,
    target_id: String,
    metadata: serde_json::Value,
    ip_addr: Option<String>,
    occurred_at: DateTime<Utc>,
}

/// Spawns the S3 Object Lock NDJSON audit SIEM exporter if `AUDIT_SIEM_S3_URI` is configured.
pub fn spawn_audit_siem_worker(state: &AppState) -> Option<JoinHandle<()>> {
    let raw_s3_uri = state.config.audit_siem_s3_uri.clone()?;
    let state_bg = state.clone();
    let shutdown = state.shutdown.child_token();
    let interval = state.config.audit_siem_flush_interval;

    Some(tokio::spawn(async move {
        let exporter = match AuditSiemExporter::from_state(&state_bg, &raw_s3_uri) {
            Ok(exp) => exp,
            Err(err) => {
                tracing::error!(error = ?err, "failed initializing audit SIEM S3 exporter");
                return;
            }
        };
        let mut watermarks: HashMap<WorkspaceId, i64> = HashMap::new();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("audit SIEM S3 exporter shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if !state_bg
                        .advisory_leader
                        .is_leader(crate::ha::advisory_leader::LOCK_AUDIT_SIEM)
                    {
                        continue;
                    }
                    if let Err(err) = exporter.export_cycle_once(&state_bg, &mut watermarks).await {
                        tracing::warn!(error = ?err, "audit SIEM export cycle failed");
                    }
                }
            }
        }
    }))
}

/// Stateful pure-Rust SigV4 + Object Lock NDJSON SIEM exporter.
pub struct AuditSiemExporter {
    bucket: String,
    prefix: String,
    region: String,
    endpoint_url: Option<String>,
    creds_provider: AwsCredentialProvider,
    http: Client,
}

impl AuditSiemExporter {
    pub fn from_state(state: &AppState, raw_s3_uri: &str) -> Result<Self, AppError> {
        let (bucket, prefix) = parse_s3_uri_parts(raw_s3_uri, false)
            .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
        let region = state
            .config
            .aws
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "AWS_REGION is required for AUDIT_SIEM_S3_URI exporter",
                )
            })?
            .to_owned();
        if let Some(ref ep) = state.config.audit_siem_endpoint_url {
            validate_siem_url(ep)?;
        }
        let creds_provider = AwsCredentialProvider::new(state.config.aws.clone())
            .map_err(|e| AppError::new(ErrorCode::InternalError, e.to_string()))?;
        let http = siem_client_builder()
            .build()
            .map_err(|e| AppError::new(ErrorCode::InternalError, format!("SIEM HTTP init: {e}")))?;

        Ok(Self {
            bucket,
            prefix,
            region,
            endpoint_url: state.config.audit_siem_endpoint_url.clone(),
            creds_provider,
            http,
        })
    }

    /// Exports pending chained `audit_events` across all workspaces in NDJSON batches with Object Lock headers.
    pub async fn export_cycle_once(
        &self,
        state: &AppState,
        watermarks: &mut HashMap<WorkspaceId, i64>,
    ) -> Result<usize, AppError> {
        let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
            .fetch_all(&state.pool)
            .await?;

        let mut exported_total = 0_usize;
        for raw_ws in ws_ids {
            let ws_id = WorkspaceId::from_uuid(raw_ws);
            let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
            let policy =
                load_effective_workspace_policy_in_tx(&mut tx, &state.config, ws_id).await?;
            let retain_days = policy.audit_retention_days;
            let db_watermark: i64 = sqlx::query_scalar(
                "SELECT COALESCE((SELECT siem_last_seq FROM audit_chain_state WHERE workspace_id = $1), 0)",
            )
            .bind(ws_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
            let after_seq = watermarks
                .get(&ws_id)
                .copied()
                .unwrap_or(0)
                .max(db_watermark);
            let rows = sqlx::query(
                "SELECT id, chain_seq, prev_hash, entry_hash, actor_user_id, request_id, step_up, \
                        action, target_type, target_id, metadata, host(ip_addr) AS ip_str, occurred_at \
                 FROM audit_events \
                 WHERE workspace_id = $1 AND chain_seq IS NOT NULL AND chain_seq > $2 \
                 ORDER BY chain_seq ASC \
                 LIMIT $3",
            )
            .bind(ws_id.as_uuid())
            .bind(after_seq)
            .bind(SIEM_EXPORT_BATCH_LIMIT)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;

            if rows.is_empty() {
                watermarks.insert(ws_id, after_seq);
                continue;
            }

            let mut first_seq = i64::MAX;
            let mut last_seq = after_seq;
            let mut ndjson = String::new();
            for row in &rows {
                let chain_seq: i64 = row.try_get("chain_seq")?;
                first_seq = first_seq.min(chain_seq);
                last_seq = last_seq.max(chain_seq);
                let prev_hash: Option<Vec<u8>> = row.try_get("prev_hash")?;
                let entry_hash: Option<Vec<u8>> = row.try_get("entry_hash")?;
                let meta: sqlx::types::Json<serde_json::Value> = row.try_get("metadata")?;
                let action_raw: String = row.try_get("action")?;
                let target_type_raw: String = row.try_get("target_type")?;
                let target_id_raw: String = row.try_get("target_id")?;
                let line = SiemAuditLine {
                    id: row.try_get("id")?,
                    workspace_id: ws_id,
                    chain_seq,
                    prev_hash_hex: prev_hash.map(hex::encode).unwrap_or_default(),
                    entry_hash_hex: entry_hash.map(hex::encode).unwrap_or_default(),
                    actor_user_id: row.try_get("actor_user_id")?,
                    request_id: row.try_get("request_id")?,
                    step_up: row.try_get("step_up")?,
                    action: InStreamRedactor::redact_str(&action_raw),
                    target_type: InStreamRedactor::redact_str(&target_type_raw),
                    target_id: InStreamRedactor::redact_str(&target_id_raw),
                    metadata: redact_json_value(meta.0),
                    ip_addr: row.try_get("ip_str")?,
                    occurred_at: row.try_get("occurred_at")?,
                };
                let serialized = serde_json::to_string(&line).map_err(|e| {
                    AppError::new(ErrorCode::InternalError, format!("SIEM JSON encode: {e}"))
                })?;
                ndjson.push_str(&serialized);
                ndjson.push('\n');
            }

            let key = if self.prefix.is_empty() {
                format!("audit/{ws_id}/seq-{first_seq:012}-{last_seq:012}.ndjson")
            } else {
                format!(
                    "{}/audit/{ws_id}/seq-{first_seq:012}-{last_seq:012}.ndjson",
                    self.prefix
                )
            };

            let creds = self
                .creds_provider
                .resolve_credentials()
                .await
                .map_err(|e| AppError::new(ErrorCode::InternalError, e.to_string()))?;
            self.put_worm_ndjson(&creds, &key, ndjson.as_bytes(), retain_days)
                .await?;

            let mut wtx = begin_workspace_tx(&state.pool, ws_id).await?;
            sqlx::query(
                "UPDATE audit_chain_state \
                 SET siem_last_seq = GREATEST(siem_last_seq, $2) \
                 WHERE workspace_id = $1",
            )
            .bind(ws_id.as_uuid())
            .bind(last_seq)
            .execute(&mut *wtx)
            .await?;
            wtx.commit().await?;

            watermarks.insert(ws_id, last_seq);
            exported_total += rows.len();
        }
        Ok(exported_total)
    }

    async fn resolve_pinned_client(&self, validated: &ValidatedUrl) -> Result<Client, AppError> {
        if validated.ip.is_some() {
            return Ok(self.http.clone());
        }
        let raw_addrs = tokio::net::lookup_host((validated.host.as_str(), validated.port))
            .await
            .map_err(|err| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("SIEM S3 DNS lookup failed: {err}"),
                )
            })?;
        let mut pinned: Vec<SocketAddr> = Vec::new();
        for addr in raw_addrs {
            #[cfg(any(test, feature = "test-support"))]
            let blocked = is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), &[]);
            #[cfg(not(any(test, feature = "test-support")))]
            let blocked = is_ssrf_blocked_ip(addr.ip(), &[]);
            if blocked {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "SIEM S3 DNS resolution hit an SSRF-blocked IP address",
                ));
            }
            pinned.push(addr);
        }
        if pinned.is_empty() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "SIEM S3 DNS lookup returned zero addresses",
            ));
        }
        siem_client_builder()
            .resolve_to_addrs(&validated.host, &pinned)
            .build()
            .map_err(|e| AppError::new(ErrorCode::InternalError, format!("SIEM HTTP init: {e}")))
    }

    async fn put_worm_ndjson(
        &self,
        creds: &SigV4Credentials,
        key: &str,
        body: &[u8],
        retain_days: i64,
    ) -> Result<(), AppError> {
        let url_str = build_s3_object_url(
            self.endpoint_url.as_deref(),
            &self.region,
            &self.bucket,
            key,
        )
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
        let validated = validate_siem_url(&url_str)?;
        let http = self.resolve_pinned_client(&validated).await?;
        let url: Url = validated.url;
        let host = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        };

        let now = Utc::now();
        let retain_until = format_object_lock_retain_until(now, retain_days);
        let payload_sha256_hex = sha256_hex(body);
        let checksum_b64 = BASE64_STANDARD.encode(Sha256::digest(body));

        let extra_headers = [
            ("content-type", "application/x-ndjson"),
            ("x-amz-checksum-sha256", checksum_b64.as_str()),
            ("x-amz-object-lock-mode", "COMPLIANCE"),
            ("x-amz-object-lock-retain-until-date", retain_until.as_str()),
        ];

        let signed = sign_sigv4_headers(
            creds,
            SigV4Scope {
                region: &self.region,
                service: "s3",
                now,
            },
            &SigV4Request {
                method: "PUT",
                host: &host,
                canonical_uri: url.path(),
                raw_query: url.query().unwrap_or(""),
                payload_sha256_hex: &payload_sha256_hex,
            },
            &extra_headers,
        )
        .map_err(|e| AppError::new(ErrorCode::InternalError, format!("SIEM SigV4 sign: {e}")))?;

        let mut req = http
            .put(url)
            .header("authorization", signed.authorization)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256);
        if let Some(ref st) = signed.security_token {
            req = req.header("x-amz-security-token", st.expose_secret());
        }
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }

        let resp =
            req.body(body.to_vec()).send().await.map_err(|e| {
                AppError::new(ErrorCode::UpstreamTimeout, format!("SIEM S3 PUT: {e}"))
            })?;
        if !resp.status().is_success() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("SIEM S3 PUT returned HTTP {}", resp.status().as_u16()),
            ));
        }
        Ok(())
    }
}

fn siem_client_builder() -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(SIEM_PUT_TIMEOUT)
        .timeout(SIEM_PUT_TIMEOUT)
}

fn validate_siem_url(raw: &str) -> Result<ValidatedUrl, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let res = validate_url_allowing_http_loopback_for_test(raw, None, &[]);
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_and_port(raw, None);
    res.map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))
}

fn redact_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(InStreamRedactor::redact_str(&s)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(redact_json_value).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Formats S3 Object Lock `x-amz-object-lock-retain-until-date` without clamping `< 365` days up to `365`.
pub fn format_object_lock_retain_until(now: DateTime<Utc>, retain_days: i64) -> String {
    (now + ChronoDuration::days(retain_days.max(1)))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn object_lock_retain_until_honors_short_retention_without_365_clamp() {
        let fixed_now = Utc
            .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .unwrap_or_else(Utc::now);
        assert_eq!(
            format_object_lock_retain_until(fixed_now, 30),
            "2026-07-01T12:00:00Z"
        );
        assert_eq!(
            format_object_lock_retain_until(fixed_now, 90),
            "2026-08-30T12:00:00Z"
        );
        assert_eq!(
            format_object_lock_retain_until(fixed_now, 0),
            "2026-06-02T12:00:00Z"
        );
    }
}
