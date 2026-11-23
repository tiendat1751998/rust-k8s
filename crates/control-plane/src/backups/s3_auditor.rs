//! Dedicated Read-Only S3 Auditor SigV4 client (`HEAD`, range `GET 0-255`, streaming `GET` SHA-256) with SSRF guards.

use std::net::IpAddr;
use std::time::Duration;

use crate::backups::validation::{check_ip_public, is_blocked_domain};

use chrono::Utc;
use common::ErrorCode;
use hmac::{Hmac, Mac};
use reqwest::Url;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;

pub const ENVELOPE_MAGIC: &[u8; 8] = b"K8SBK1\0\x01";
pub const BACKUP_HEADER_LEN: usize = 152;
pub const EXPECTED_CHUNK_SIZE: u32 = 65_536;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Configuration for `control-plane`'s strictly Read-Only S3 Auditor credentials.
#[derive(Clone)]
pub struct S3AuditorConfig {
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub allow_insecure_http_for_tests: bool,
}

impl core::fmt::Debug for S3AuditorConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("S3AuditorConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "allow_insecure_http_for_tests",
                &self.allow_insecure_http_for_tests,
            )
            .finish()
    }
}

/// Output of validating an S3 or local NFS backup object's presence, header, and SHA-256 digest.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedArtifactReport {
    pub content_length: u64,
    pub sha256_manifest: String,
    pub object_lock_mode: Option<String>,
    pub object_lock_retain_until: Option<String>,
}

/// Read-Only S3 SigV4 HTTP client (`HeadObject` + `GetObject` only; zero write/delete methods).
#[derive(Clone)]
pub struct S3AuditorClient {
    http: reqwest::Client,
    config: S3AuditorConfig,
    base_url: Option<Url>,
}

impl S3AuditorClient {
    pub fn new(config: S3AuditorConfig) -> Result<Self, AppError> {
        if config.region.trim().is_empty()
            || config.access_key_id.expose_secret().trim().is_empty()
            || config.secret_access_key.expose_secret().trim().is_empty()
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "S3 auditor region and credentials must be non-empty",
            ));
        }
        let base_url = config
            .endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| validate_auditor_endpoint(raw, config.allow_insecure_http_for_tests))
            .transpose()?;

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|err| AppError::new(ErrorCode::InternalError, format!("http init: {err}")))?;

        Ok(Self {
            http,
            config,
            base_url,
        })
    }

    fn build_object_url(&self, bucket: &str, key: &str) -> Result<Url, AppError> {
        let mut url = match &self.base_url {
            Some(base) => base.clone(),
            None => Url::parse(&format!(
                "https://{bucket}.s3.{}.amazonaws.com/",
                self.config.region.trim()
            ))
            .map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid S3 host URL: {err}"),
                )
            })?,
        };
        let mut path = url.path().trim_end_matches('/').to_owned();
        if self.base_url.is_some() {
            path.push('/');
            path.push_str(bucket);
        }
        for seg in key.split('/').filter(|s| !s.is_empty()) {
            path.push('/');
            path.push_str(&encode_uri_component(seg));
        }
        url.set_path(&path);
        Ok(url)
    }

    async fn send_signed(
        &self,
        method: reqwest::Method,
        url: &Url,
        range_header: Option<&str>,
    ) -> Result<reqwest::Response, AppError> {
        if !self.config.allow_insecure_http_for_tests {
            verify_public_dns(url).await?;
        }
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let host = host_header(url)?;

        let mut canonical_headers = format!("host:{host}\n");
        let signed_headers = if let Some(range) = range_header {
            canonical_headers.push_str(&format!("range:{range}\n"));
            canonical_headers.push_str(&format!("x-amz-content-sha256:{EMPTY_SHA256}\n"));
            canonical_headers.push_str(&format!("x-amz-date:{amz_date}\n"));
            "host;range;x-amz-content-sha256;x-amz-date"
        } else {
            canonical_headers.push_str(&format!("x-amz-content-sha256:{EMPTY_SHA256}\n"));
            canonical_headers.push_str(&format!("x-amz-date:{amz_date}\n"));
            "host;x-amz-content-sha256;x-amz-date"
        };

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            url.path(),
            url.query().unwrap_or(""),
            canonical_headers,
            signed_headers,
            EMPTY_SHA256
        );
        let region = self.config.region.trim();
        let scope = format!("{date_stamp}/{region}/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let sig = sign_sigv4(
            self.config.secret_access_key.expose_secret(),
            &date_stamp,
            region,
            &string_to_sign,
        )?;
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
            self.config.access_key_id.expose_secret().trim()
        );

        let mut req = self
            .http
            .request(method, url.clone())
            .header("host", &host)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", EMPTY_SHA256)
            .header("authorization", auth);
        if let Some(range) = range_header {
            req = req.header("range", range);
        }

        req.send().await.map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("S3 auditor request failed: {err}"),
            )
        })
    }
}

/// Verifies an S3 backup object via Read-Only `HEAD`, range `GET 0-255` (`K8SBK1`), and streaming `SHA-256`.
pub async fn verify_s3_artifact_with_client(
    client: &S3AuditorClient,
    artifact_uri: &str,
    expected_sha256_hex: &str,
    expected_recipient_pubkey: &[u8; 32],
) -> Result<VerifiedArtifactReport, AppError> {
    let (bucket, key) = parse_s3_uri(artifact_uri)?;
    let url = client.build_object_url(&bucket, &key)?;

    let head_resp = client
        .send_signed(reqwest::Method::HEAD, &url, None)
        .await?;
    if !head_resp.status().is_success() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("S3 HEAD failed with status {}", head_resp.status()),
        ));
    }
    let object_lock_mode = head_resp
        .headers()
        .get("x-amz-object-lock-mode")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let object_lock_retain_until = head_resp
        .headers()
        .get("x-amz-object-lock-retain-until-date")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let content_length = head_resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let range_resp = client
        .send_signed(reqwest::Method::GET, &url, Some("bytes=0-255"))
        .await?;
    if !(range_resp.status() == reqwest::StatusCode::PARTIAL_CONTENT
        || range_resp.status().is_success())
    {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("S3 range GET failed with status {}", range_resp.status()),
        ));
    }
    let header_bytes = range_resp.bytes().await.map_err(|err| {
        AppError::new(
            ErrorCode::Conflict,
            format!("reading S3 header range failed: {err}"),
        )
    })?;
    verify_k8sbk1_header(&header_bytes, expected_recipient_pubkey)?;

    let mut full_resp = client.send_signed(reqwest::Method::GET, &url, None).await?;
    if !full_resp.status().is_success() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("S3 GET failed with status {}", full_resp.status()),
        ));
    }
    let mut hasher = Sha256::new();
    let mut streamed_bytes: u64 = 0;
    while let Some(chunk) = full_resp.chunk().await.map_err(|err| {
        AppError::new(
            ErrorCode::Conflict,
            format!("streaming S3 body failed: {err}"),
        )
    })? {
        hasher.update(&chunk);
        streamed_bytes = streamed_bytes.saturating_add(chunk.len() as u64);
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    verify_sha256_ct(expected_sha256_hex, &actual_sha256)?;

    Ok(VerifiedArtifactReport {
        content_length: content_length.max(streamed_bytes),
        sha256_manifest: actual_sha256,
        object_lock_mode,
        object_lock_retain_until,
    })
}

pub(crate) fn verify_k8sbk1_header(
    bytes: &[u8],
    expected_recipient_pubkey: &[u8; 32],
) -> Result<(), AppError> {
    if bytes.len() < BACKUP_HEADER_LEN || &bytes[0..8] != ENVELOPE_MAGIC {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "invalid or missing K8SBK1 backup envelope header",
        ));
    }
    if bytes[9..12] != [0, 0, 0] || !matches!(bytes[8], 0..=2) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "corrupted backup envelope codec/reserved flags",
        ));
    }
    let chunk_size = u32::from_be_bytes([bytes[148], bytes[149], bytes[150], bytes[151]]);
    if chunk_size != EXPECTED_CHUNK_SIZE {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "unexpected backup envelope chunk size",
        ));
    }
    if !bool::from(bytes[44..76].ct_eq(expected_recipient_pubkey)) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup header X25519 recipient public key mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn verify_sha256_ct(expected_hex: &str, actual_hex: &str) -> Result<(), AppError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !bool::from(expected.as_bytes().ct_eq(actual_hex.as_bytes())) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup artifact SHA-256 manifest mismatch",
        ));
    }
    Ok(())
}

fn parse_s3_uri(raw: &str) -> Result<(String, String), AppError> {
    let rest = raw.trim().strip_prefix("s3://").ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "artifact_uri must start with s3://",
        )
    })?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "s3:// URI missing object key"))?;
    if bucket.is_empty() || key.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "s3:// URI bucket and key must be non-empty",
        ));
    }
    Ok((bucket.to_owned(), key.to_owned()))
}

fn validate_auditor_endpoint(raw: &str, allow_insecure_http: bool) -> Result<Url, AppError> {
    let url = Url::parse(raw)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid S3 auditor endpoint URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint URL must not contain embedded credentials",
        ));
    }
    if allow_insecure_http {
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "S3 auditor endpoint scheme must be http or https",
            ));
        }
        return Ok(url);
    }
    if url.scheme() != "https" {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint must use https://",
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        AppError::new(ErrorCode::InvalidInput, "S3 auditor endpoint missing host")
    })?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        check_ip_public(ip)?;
    } else if is_blocked_domain(host) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint domain is blocked by SSRF guard",
        ));
    }
    Ok(url)
}

async fn verify_public_dns(url: &Url) -> Result<(), AppError> {
    let host = url
        .host_str()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing URL host"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return check_ip_public(ip);
    }
    if is_blocked_domain(host) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 endpoint domain is blocked by SSRF guard",
        ));
    }
    let addrs = tokio::net::lookup_host((host, port)).await.map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("DNS lookup failed for S3 host: {err}"),
        )
    })?;
    for addr in addrs {
        check_ip_public(addr.ip())?;
    }
    Ok(())
}

fn host_header(url: &Url) -> Result<String, AppError> {
    let host = url
        .host_str()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "S3 URL missing host"))?;
    Ok(match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    })
}

fn encode_uri_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sign_sigv4(
    secret: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<String, AppError> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    Ok(hex::encode(hmac_sha256(
        &k_signing,
        string_to_sign.as_bytes(),
    )?))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], AppError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "HMAC key error"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}
