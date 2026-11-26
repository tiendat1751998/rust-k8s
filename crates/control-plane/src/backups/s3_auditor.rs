//! Dedicated Read-Only S3 Auditor (`HEAD`, bounded range `GET 0-255`, streaming `GET` SHA-256) with DNS pinning.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{ErrorCode, SigV4Credentials};
use reqwest::Url;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::aws::AwsCredentialProvider;
use crate::backups::net_guard::{check_ip_public, is_blocked_domain, parse_strict_s3_uri};
use crate::backups::s3_sigv4::{
    EMPTY_SHA256, build_object_url, build_sigv4_auth_headers_with_creds, presign_s3_get_url,
    presign_s3_get_url_with_creds,
};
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

/// Read-Only S3 SigV4 HTTP client (`HeadObject` + `GetObject` + pre-sign `GET` only; zero write/delete methods).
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

fn validate_auditor_endpoint(raw: &str, allow_insecure_http: bool) -> Result<Url, AppError> {
    let url = Url::parse(raw)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid S3 auditor endpoint URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint URL must not contain embedded credentials",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || raw.contains('?') || raw.contains('#') {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint URL must not contain query or fragment",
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

#[cfg(test)]
mod tests {
    use super::validate_auditor_endpoint;

    #[test]
    fn rejects_query_fragment_and_userinfo_in_auditor_endpoint() {
        assert!(validate_auditor_endpoint("https://s3.example.com?foo=bar", false).is_err());
        assert!(validate_auditor_endpoint("https://s3.example.com#frag", false).is_err());
        assert!(validate_auditor_endpoint("https://user:pass@s3.example.com", false).is_err());
        assert!(validate_auditor_endpoint("https://s3.example.com/custom", false).is_ok());
    }
}
