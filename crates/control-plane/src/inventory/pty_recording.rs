//! H5 Bounded `asciinema v2` `.cast` recording, pure-Rust gzip (`flate2`), AES-GCM envelope
//! encryption (`ws:<ws_id>:terminal_recording`), and SSRF-pinned SigV4 WORM S3 upload.

use std::io::Write as _;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    ErrorCode, InStreamRedactor, SigV4Request, SigV4Scope, ValidatedUrl, WorkspaceId,
    build_s3_object_url, parse_s3_uri_parts, sha256_hex, sign_sigv4_headers,
};
#[cfg(not(any(test, feature = "test-support")))]
use common::{is_ssrf_blocked_ip, validate_https_url_and_port};
#[cfg(any(test, feature = "test-support"))]
use common::{
    is_ssrf_blocked_ip_allowing_loopback_for_test, validate_url_allowing_http_loopback_for_test,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Client;
use reqwest::redirect::Policy;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::aws::AwsCredentialProvider;
use crate::error::AppError;

const MAX_CAST_BODY_BYTES: usize = 8 * 1024 * 1024;
const S3_UPLOAD_TIMEOUT: Duration = Duration::from_secs(15);
const RECORDING_PURPOSE: &str = "terminal_recording";

/// Encrypted `.cast.gz` envelope stored in S3 under AAD `ws:<ws_id>:terminal_recording`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCastEnvelope {
    pub version: u8,
    pub format: String,
    pub key_version: i16,
    pub ciphertext_b64: String,
}

/// Successful S3 recording upload metadata written to close `audit_events`.
#[derive(Debug, Clone)]
pub struct UploadedRecording {
    pub s3_uri: String,
    pub bytes: usize,
}

/// Bounded in-memory `asciinema v2` event collector with inline secret redaction.
pub struct PtyRecorder {
    started: Instant,
    started_unix: i64,
    cols: u16,
    rows: u16,
    title: String,
    body: Vec<u8>,
    truncated: bool,
}

impl PtyRecorder {
    pub fn new(cols: u16, rows: u16, title: String) -> Self {
        Self {
            started: Instant::now(),
            started_unix: Utc::now().timestamp(),
            cols: cols.max(1),
            rows: rows.max(1),
            title,
            body: Vec::new(),
            truncated: false,
        }
    }

    pub fn set_size(&mut self, cols: u16, rows: u16) {
        self.cols = cols.max(1);
        self.rows = rows.max(1);
    }

    pub fn record_scrubbed_output(&mut self, scrubbed: &[u8]) {
        if scrubbed.is_empty() || self.truncated {
            return;
        }
        let elapsed = self.started.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(scrubbed);
        if let Ok(line) = serde_json::to_vec(&(elapsed, "o", text.as_ref())) {
            if self.body.len() + line.len() + 1 > MAX_CAST_BODY_BYTES {
                self.truncated = true;
                return;
            }
            self.body.extend_from_slice(&line);
            self.body.push(b'\n');
        }
    }

    fn into_cast_v2_bytes(self) -> Vec<u8> {
        let header = serde_json::json!({
            "version": 2,
            "width": self.cols,
            "height": self.rows,
            "timestamp": self.started_unix,
            "title": InStreamRedactor::redact_str(&self.title),
        });
        let mut out = serde_json::to_vec(&header).unwrap_or_else(|_| b"{}".to_vec());
        out.push(b'\n');
        out.extend_from_slice(&self.body);
        out
    }
}

/// Attaches `recording_uri` and `bytes` onto an audit metadata JSON object when present.
pub fn attach_recording_metadata(meta: &mut serde_json::Value, rec: Option<&UploadedRecording>) {
    if let (Some(uploaded), Some(obj)) = (rec, meta.as_object_mut()) {
        obj.insert(
            "recording_uri".to_string(),
            serde_json::json!(uploaded.s3_uri),
        );
        obj.insert("bytes".to_string(), serde_json::json!(uploaded.bytes));
    }
}

/// Gzips (`flate2` pure Rust), encrypts (`ws:<ws_id>:terminal_recording`), and uploads `.cast.gz.enc` to S3.
pub async fn finalize_and_upload_recording(
    state: &AppState,
    workspace_id: WorkspaceId,
    kind: &str,
    session_id: Uuid,
    recorder: Option<PtyRecorder>,
) -> Option<UploadedRecording> {
    let rec = recorder?;
    let s3_uri = state.config.terminal.recordings_s3_uri.as_deref()?;
    let region = state.config.terminal.recordings_region.as_deref().or(state
        .config
        .aws
        .region
        .as_deref())?;

    let cast_bytes = rec.into_cast_v2_bytes();
    let gz_bytes = match tokio::task::spawn_blocking(move || gzip_compress(&cast_bytes)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            tracing::error!(error = ?err, "failed to gzip terminal recording");
            return None;
        }
        Err(err) => {
            tracing::error!(error = ?err, "gzip worker panicked for terminal recording");
            return None;
        }
    };

    let sealed = match state
        .crypto
        .encrypt(workspace_id, RECORDING_PURPOSE, &gz_bytes)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = ?err, %workspace_id, "failed to encrypt terminal recording");
            return None;
        }
    };

    let envelope = EncryptedCastEnvelope {
        version: 1,
        format: "asciinema-v2+gzip+aes256gcm".to_owned(),
        key_version: sealed.key_version,
        ciphertext_b64: B64.encode(&sealed.ciphertext),
    };
    let Ok(payload_bytes) = serde_json::to_vec(&envelope) else {
        tracing::error!("failed to serialize encrypted terminal recording envelope");
        return None;
    };

    match upload_recording_bytes(
        state,
        s3_uri,
        region,
        workspace_id,
        kind,
        session_id,
        &payload_bytes,
    )
    .await
    {
        Ok(uploaded) => Some(uploaded),
        Err(err) => {
            tracing::error!(error = ?err, %workspace_id, kind, "failed to upload terminal recording to S3");
            None
        }
    }
}

fn gzip_compress(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input)?;
    encoder.finish()
}

async fn upload_recording_bytes(
    state: &AppState,
    s3_uri: &str,
    region: &str,
    workspace_id: WorkspaceId,
    kind: &str,
    session_id: Uuid,
    body: &[u8],
) -> Result<UploadedRecording, AppError> {
    let (bucket, prefix) = parse_s3_uri_parts(s3_uri, false)
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
    let now = Utc::now();
    let date_path = now.format("%Y/%m/%d");
    let key = if prefix.is_empty() {
        format!("recordings/{workspace_id}/{kind}/{date_path}/{session_id}.cast.gz.enc")
    } else {
        format!("{prefix}/recordings/{workspace_id}/{kind}/{date_path}/{session_id}.cast.gz.enc")
    };

    let url_str = build_s3_object_url(
        state.config.terminal.recordings_endpoint_url.as_deref(),
        region,
        &bucket,
        &key,
    )
    .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;

    let validated = validate_recording_url(&url_str)?;
    let http = build_pinned_s3_client(&validated).await?;
    let creds = AwsCredentialProvider::new(state.config.aws.clone())
        .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?
        .resolve_credentials()
        .await
        .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?;

    let url = validated.url;
    let host = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_owned(),
    };
    let retain_days = state.config.retention.audit_events_days.max(1);
    let retain_until = (now + ChronoDuration::days(retain_days))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let payload_sha256_hex = sha256_hex(body);
    let checksum_b64 = B64.encode(Sha256::digest(body));

    let extra_headers = [
        ("content-type", "application/json"),
        ("x-amz-checksum-sha256", checksum_b64.as_str()),
        ("x-amz-object-lock-mode", "COMPLIANCE"),
        ("x-amz-object-lock-retain-until-date", retain_until.as_str()),
    ];
    let signed = sign_sigv4_headers(
        &creds,
        SigV4Scope {
            region,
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
    .map_err(|err| AppError::new(ErrorCode::InternalError, format!("recording SigV4: {err}")))?;

    let mut req = http
        .put(url)
        .header("content-type", "application/json")
        .header("x-amz-checksum-sha256", checksum_b64)
        .header("x-amz-object-lock-mode", "COMPLIANCE")
        .header("x-amz-object-lock-retain-until-date", retain_until)
        .header("authorization", signed.authorization)
        .header("x-amz-date", signed.amz_date)
        .header("x-amz-content-sha256", signed.payload_sha256);
    if let Some(ref st) = signed.security_token {
        req = req.header("x-amz-security-token", st.expose_secret());
    }

    let resp = req.body(body.to_vec()).send().await.map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("S3 upload failed: {err}"),
        )
    })?;
    if !resp.status().is_success() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!(
                "S3 recording upload returned HTTP {}",
                resp.status().as_u16()
            ),
        ));
    }

    Ok(UploadedRecording {
        s3_uri: format!("s3://{bucket}/{key}"),
        bytes: body.len(),
    })
}

fn validate_recording_url(raw: &str) -> Result<ValidatedUrl, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let res = validate_url_allowing_http_loopback_for_test(raw, None, &[]);
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_and_port(raw, None);
    res.map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))
}

async fn build_pinned_s3_client(validated: &ValidatedUrl) -> Result<Client, AppError> {
    let base = || {
        Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(S3_UPLOAD_TIMEOUT)
    };
    if validated.ip.is_some() {
        return base()
            .build()
            .map_err(|e| AppError::new(ErrorCode::InternalError, format!("S3 HTTP init: {e}")));
    }
    let raw_addrs = tokio::net::lookup_host((validated.host.as_str(), validated.port))
        .await
        .map_err(|e| AppError::new(ErrorCode::AgentUnreachable, format!("S3 DNS failed: {e}")))?;
    let mut pinned: Vec<SocketAddr> = Vec::new();
    for addr in raw_addrs {
        #[cfg(any(test, feature = "test-support"))]
        let blocked = is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), &[]);
        #[cfg(not(any(test, feature = "test-support")))]
        let blocked = is_ssrf_blocked_ip(addr.ip(), &[]);
        if blocked {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "terminal recording S3 DNS resolution hit SSRF-blocked IP",
            ));
        }
        pinned.push(addr);
    }
    if pinned.is_empty() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "terminal recording S3 DNS lookup returned zero addresses",
        ));
    }
    base()
        .resolve_to_addrs(&validated.host, &pinned)
        .build()
        .map_err(|e| AppError::new(ErrorCode::InternalError, format!("S3 HTTP init: {e}")))
}
