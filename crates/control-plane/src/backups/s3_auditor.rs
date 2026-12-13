//! S3 SigV4 Client (`HEAD`, bounded range `GET 0-255`, streaming `GET` SHA-256, and `S3Standard`-only `DELETE`) with DNS pinning and pure-Rust SigV4 (`common::s3`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{
    ErrorCode, SigV4Credentials, SigV4Request, SigV4Scope, sign_sigv4_headers,
    sign_sigv4_presigned_get_url,
};
use reqwest::Url;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::aws::AwsCredentialProvider;
use crate::backups::net_guard::{
    check_ip_public, is_blocked_domain, parse_strict_s3_uri, validate_auditor_endpoint,
};
pub(crate) use crate::backups::net_guard::{verify_k8sbk1_header, verify_sha256_ct};
use crate::config::AwsEnvConfig;
use crate::error::AppError;

pub const ENVELOPE_MAGIC: &[u8; 8] = b"K8SBK1\0\x01";
pub const BACKUP_HEADER_LEN: usize = 152;
pub const EXPECTED_CHUNK_SIZE: u32 = 65_536;
const AUDITOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AUDITOR_READ_TIMEOUT: Duration = Duration::from_secs(30);
const RANGE_HEADER_MAX_BYTES: usize = 256;

/// Configuration for `control-plane`'s strictly Read-Only S3 Auditor credentials.
#[derive(Clone)]
pub struct S3AuditorConfig {
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_insecure_http_for_tests: bool,
}

impl core::fmt::Debug for S3AuditorConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut dbg = f.debug_struct("S3AuditorConfig");
        dbg.field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]");
        #[cfg(any(test, feature = "test-support"))]
        dbg.field(
            "allow_insecure_http_for_tests",
            &self.allow_insecure_http_for_tests,
        );
        dbg.finish()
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

/// S3 SigV4 HTTP client (`HeadObject`, `GetObject`, pre-sign `GET`, and `S3Standard`-only retention `DeleteObject`).
#[derive(Clone)]
pub struct S3AuditorClient {
    http: reqwest::Client,
    config: S3AuditorConfig,
    base_url: Option<Url>,
    aws_provider: Option<Arc<AwsCredentialProvider>>,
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
        Self::build_inner(config, None)
    }

    /// Builds a Read-Only S3 Auditor backed by [`AwsCredentialProvider`] (STS / IRSA / IMDS / static).
    pub fn from_aws_provider(
        endpoint_url: Option<String>,
        region: String,
        aws_cfg: AwsEnvConfig,
        #[cfg(any(test, feature = "test-support"))] allow_insecure_http_for_tests: bool,
    ) -> Result<Self, AppError> {
        let provider = Arc::new(
            AwsCredentialProvider::new(aws_cfg)
                .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?,
        );
        Self::from_shared_aws_provider(
            endpoint_url,
            region,
            provider,
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_http_for_tests,
        )
    }

    /// Builds a Read-Only S3 Auditor sharing an existing [`AwsCredentialProvider`] instance/cache.
    pub fn from_shared_aws_provider(
        endpoint_url: Option<String>,
        region: String,
        provider: Arc<AwsCredentialProvider>,
        #[cfg(any(test, feature = "test-support"))] allow_insecure_http_for_tests: bool,
    ) -> Result<Self, AppError> {
        if region.trim().is_empty() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "S3 auditor region must be non-empty",
            ));
        }
        let cfg = S3AuditorConfig {
            endpoint_url,
            region,
            access_key_id: SecretString::from("aws-provider"),
            secret_access_key: SecretString::from("aws-provider"),
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_http_for_tests,
        };
        Self::build_inner(cfg, Some(provider))
    }

    fn build_inner(
        config: S3AuditorConfig,
        aws_provider: Option<Arc<AwsCredentialProvider>>,
    ) -> Result<Self, AppError> {
        #[cfg(any(test, feature = "test-support"))]
        let allow_http = config.allow_insecure_http_for_tests;
        #[cfg(not(any(test, feature = "test-support")))]
        let allow_http = false;
        let base_url = config
            .endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| validate_auditor_endpoint(raw, allow_http))
            .transpose()?;

        let http = base_client_builder()
            .build()
            .map_err(|err| AppError::new(ErrorCode::InternalError, format!("http init: {err}")))?;

        Ok(Self {
            http,
            config,
            base_url,
            aws_provider,
        })
    }

    async fn resolve_creds(&self) -> Result<SigV4Credentials, AppError> {
        if let Some(ref provider) = self.aws_provider {
            return provider
                .resolve_credentials()
                .await
                .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()));
        }
        Ok(SigV4Credentials {
            access_key_id: self.config.access_key_id.expose_secret().trim().to_owned(),
            secret_access_key: self.config.secret_access_key.clone(),
            session_token: None,
        })
    }

    fn build_object_url(&self, bucket: &str, key: &str) -> Result<Url, AppError> {
        build_object_url(
            self.base_url.as_ref(),
            self.config.region.trim(),
            bucket,
            key,
        )
    }

    /// Issues a bounded (`1..=3600s`) AWS SigV4 pre-signed `GET` URL using Read-Only auditor credentials.
    pub fn presign_get_url(
        &self,
        artifact_uri: &str,
        expires_secs: u64,
    ) -> Result<SecretString, AppError> {
        let (bucket, key) = parse_strict_s3_uri(artifact_uri, true)?;
        presign_s3_get_url(
            self.base_url.as_ref(),
            self.config.region.trim(),
            self.config.access_key_id.expose_secret(),
            self.config.secret_access_key.expose_secret(),
            &bucket,
            &key,
            expires_secs,
        )
    }

    /// Async presign supporting dynamic STS credentials (`X-Amz-Security-Token`) from [`AwsCredentialProvider`].
    pub async fn presign_get_url_async(
        &self,
        artifact_uri: &str,
        expires_secs: u64,
    ) -> Result<SecretString, AppError> {
        let (bucket, key) = parse_strict_s3_uri(artifact_uri, true)?;
        let creds = self.resolve_creds().await?;
        presign_s3_get_url_with_creds(
            self.base_url.as_ref(),
            self.config.region.trim(),
            &creds,
            &bucket,
            &key,
            expires_secs,
        )
    }

    async fn resolve_pinned_client(&self, url: &Url) -> Result<reqwest::Client, AppError> {
        #[cfg(any(test, feature = "test-support"))]
        if self.config.allow_insecure_http_for_tests {
            return Ok(self.http.clone());
        }
        let host = url
            .host_str()
            .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing S3 host"))?;
        let port = url.port_or_known_default().unwrap_or(443);
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            check_ip_public(ip)?;
            return Ok(self.http.clone());
        }
        if is_blocked_domain(host) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "S3 endpoint domain is blocked by SSRF guard",
            ));
        }
        let raw_addrs = tokio::net::lookup_host((host, port)).await.map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("DNS lookup failed for S3 host: {err}"),
            )
        })?;
        let mut pinned_addrs: Vec<SocketAddr> = Vec::new();
        for addr in raw_addrs {
            check_ip_public(addr.ip())?;
            pinned_addrs.push(addr);
        }
        if pinned_addrs.is_empty() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "DNS lookup returned zero addresses for S3 host",
            ));
        }
        base_client_builder()
            .resolve_to_addrs(host, &pinned_addrs)
            .build()
            .map_err(|err| AppError::new(ErrorCode::InternalError, format!("http init: {err}")))
    }

    async fn send_signed_with(
        &self,
        http: &reqwest::Client,
        method: reqwest::Method,
        url: &Url,
        range_header: Option<&str>,
    ) -> Result<reqwest::Response, AppError> {
        let creds = self.resolve_creds().await?;
        let (host, amz_date, auth, security_token) = build_sigv4_auth_headers_with_creds(
            &method,
            url,
            self.config.region.trim(),
            &creds,
            range_header,
            Utc::now(),
        )?;

        let mut req = http
            .request(method, url.clone())
            .header("host", &host)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", EMPTY_SHA256)
            .header("authorization", auth);
        if let Some(ref st) = security_token {
            req = req.header("x-amz-security-token", st.expose_secret());
        }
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

    /// Streams an S3 object body into memory strictly capped at `max_bytes` (`InvalidInput` on overflow).
    pub async fn get_object_bytes_bounded(
        &self,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let url = self.build_object_url(bucket, key)?;
        let pinned_http = self.resolve_pinned_client(&url).await?;
        let mut resp = self
            .send_signed_with(&pinned_http, reqwest::Method::GET, &url, None)
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "archive object was not found in S3",
            ));
        }
        if !resp.status().is_success() {
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("S3 GET failed with status {}", resp.status()),
            ));
        }
        if let Some(len) = resp.content_length()
            && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("S3 archive object exceeds {max_bytes}-byte limit ({len} bytes)"),
            ));
        }

        let cap_hint = resp
            .content_length()
            .and_then(|len| usize::try_from(len).ok())
            .map_or(64 * 1024, |len| len.min(max_bytes));
        let mut out = Vec::with_capacity(cap_hint);
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            AppError::new(
                ErrorCode::Conflict,
                format!("streaming S3 archive body failed: {err}"),
            )
        })? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("S3 archive object exceeds {max_bytes}-byte limit"),
                ));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Issues an AWS SigV4-signed HTTP `DELETE` (`EMPTY_SHA256`) strictly for `BackupDestKind::S3Standard`
    /// retention pruning. Enforces strict S3 URI + SSRF/DNS-pinning and treats `200`/`204`/`404` as idempotent `Ok(())`.
    pub async fn delete_object_standard(&self, artifact_uri: &str) -> Result<(), AppError> {
        let (bucket, key) = parse_strict_s3_uri(artifact_uri, true)?;
        let url = self.build_object_url(&bucket, &key)?;
        let pinned_http = self.resolve_pinned_client(&url).await?;
        let resp = self
            .send_signed_with(&pinned_http, reqwest::Method::DELETE, &url, None)
            .await?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(AppError::new(
            ErrorCode::Conflict,
            format!("S3 DELETE failed with status {}", resp.status()),
        ))
    }
}

fn base_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(AUDITOR_CONNECT_TIMEOUT)
        .read_timeout(AUDITOR_READ_TIMEOUT)
}

/// Verifies an S3 backup object via Read-Only `HEAD`, bounded range `GET 0-255` (`K8SBK1`), and streaming `SHA-256`.
pub async fn verify_s3_artifact_with_client(
    client: &S3AuditorClient,
    artifact_uri: &str,
    expected_sha256_hex: &str,
    expected_recipient_pubkey: &[u8; 32],
) -> Result<VerifiedArtifactReport, AppError> {
    let (bucket, key) = parse_strict_s3_uri(artifact_uri, true)?;
    let url = client.build_object_url(&bucket, &key)?;
    let pinned_http = client.resolve_pinned_client(&url).await?;

    let head_resp = client
        .send_signed_with(&pinned_http, reqwest::Method::HEAD, &url, None)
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

    let mut range_resp = client
        .send_signed_with(
            &pinned_http,
            reqwest::Method::GET,
            &url,
            Some("bytes=0-255"),
        )
        .await?;
    if !(range_resp.status() == reqwest::StatusCode::PARTIAL_CONTENT
        || range_resp.status().is_success())
    {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("S3 range GET failed with status {}", range_resp.status()),
        ));
    }
    let mut header_bytes = Vec::with_capacity(RANGE_HEADER_MAX_BYTES);
    while let Some(chunk) = range_resp.chunk().await.map_err(|err| {
        AppError::new(
            ErrorCode::Conflict,
            format!("reading S3 header range failed: {err}"),
        )
    })? {
        let remaining = RANGE_HEADER_MAX_BYTES.saturating_sub(header_bytes.len());
        if remaining == 0 {
            break;
        }
        header_bytes.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
        if header_bytes.len() >= RANGE_HEADER_MAX_BYTES {
            break;
        }
    }
    drop(range_resp);
    verify_k8sbk1_header(&header_bytes, expected_recipient_pubkey)?;

    let mut full_resp = client
        .send_signed_with(&pinned_http, reqwest::Method::GET, &url, None)
        .await?;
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

pub(crate) const EMPTY_SHA256: &str = common::EMPTY_SHA256;
pub(crate) const MAX_BACKUP_PRESIGN_SECS: u64 = 3_600;

pub(crate) fn build_object_url(
    base_url: Option<&Url>,
    region: &str,
    bucket: &str,
    key: &str,
) -> Result<Url, AppError> {
    let clean_key = common::validate_s3_key(key, false)
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
    let endpoint_str = base_url.map(|u| u.as_str().trim_end_matches('/'));
    let raw = common::build_s3_object_url(endpoint_str, region, bucket, &clean_key)
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
    Url::parse(&raw).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid S3 host URL: {err}"),
        )
    })
}

pub(crate) fn build_sigv4_auth_headers_with_creds(
    method: &reqwest::Method,
    url: &Url,
    region: &str,
    creds: &SigV4Credentials,
    range_header: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(String, String, String, Option<SecretString>), AppError> {
    let host = host_header(url)?;
    let extra: Vec<(&str, &str)> = range_header.map(|r| ("range", r)).into_iter().collect();
    let signed = sign_sigv4_headers(
        creds,
        SigV4Scope {
            region: region.trim(),
            service: "s3",
            now,
        },
        &SigV4Request {
            method: method.as_str(),
            host: &host,
            canonical_uri: url.path(),
            raw_query: url.query().unwrap_or(""),
            payload_sha256_hex: EMPTY_SHA256,
        },
        &extra,
    )
    .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
    Ok((
        host,
        signed.amz_date,
        signed.authorization,
        signed.security_token,
    ))
}

/// Generates a bounded (`1..=3600s`) AWS SigV4 pre-signed `GET` URL (embedding `X-Amz-Security-Token` if STS).
pub(crate) fn presign_s3_get_url_with_creds(
    base_url: Option<&Url>,
    region: &str,
    creds: &SigV4Credentials,
    bucket: &str,
    key: &str,
    expires_secs: u64,
) -> Result<SecretString, AppError> {
    let ttl = expires_secs.clamp(1, MAX_BACKUP_PRESIGN_SECS);
    let endpoint = base_url.map(|u| u.as_str().trim_end_matches('/'));
    sign_sigv4_presigned_get_url(endpoint, region, bucket, key, creds, ttl, Utc::now())
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))
}

pub(crate) fn presign_s3_get_url(
    base_url: Option<&Url>,
    region: &str,
    access_key: &str,
    secret_key: &str,
    bucket: &str,
    key: &str,
    expires_secs: u64,
) -> Result<SecretString, AppError> {
    let creds = SigV4Credentials {
        access_key_id: access_key.to_owned(),
        secret_access_key: SecretString::from(secret_key.to_owned()),
        session_token: None,
    };
    presign_s3_get_url_with_creds(base_url, region, &creds, bucket, key, expires_secs)
}

pub(crate) fn host_header(url: &Url) -> Result<String, AppError> {
    let host = url
        .host_str()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "S3 URL missing host"))?;
    Ok(match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    })
}
