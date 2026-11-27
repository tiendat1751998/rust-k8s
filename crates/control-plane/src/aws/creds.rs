//! Pure-Rust AWS credential chain: Static Env -> IRSA -> EKS Pod Identity -> ECS -> EC2 IMDSv2.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{InStreamRedactor, SigV4Credentials};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, Response, Url};
use secrecy::SecretString;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use zeroize::{Zeroize, Zeroizing};

use crate::config::aws::{AwsEnvConfig, validate_pod_identity_uri, validate_role_arn};

use super::AwsClientError;

const REFRESH_BEFORE_EXPIRY: ChronoDuration = ChronoDuration::minutes(5);
const METADATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const METADATA_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CREDS_BODY_BYTES: usize = 64 * 1024;
const MAX_ERR_BODY_BYTES: usize = 4 * 1024;
const MAX_IMDS_META_BYTES: usize = 4 * 1024;
const DEFAULT_ECS_BASE: &str = "http://169.254.170.2";
const DEFAULT_IMDS_BASE: &str = "http://169.254.169.254";

/// Async AWS credential resolver with `RwLock` TTL cache, singleflight refresh, and 5m early renewal.
pub struct AwsCredentialProvider {
    cfg: AwsEnvConfig,
    http: Client,
    cache: RwLock<Option<CachedCreds>>,
    refresh_lock: Mutex<()>,
}

impl core::fmt::Debug for AwsCredentialProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AwsCredentialProvider")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl AwsCredentialProvider {
    pub fn new(cfg: AwsEnvConfig) -> Result<Self, AwsClientError> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(METADATA_CONNECT_TIMEOUT)
            .read_timeout(METADATA_READ_TIMEOUT)
            .timeout(METADATA_READ_TIMEOUT)
            .build()
            .map_err(|err| AwsClientError::Client(format!("AWS creds HTTP client error: {err}")))?;
        Ok(Self {
            cfg,
            http,
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    pub fn config(&self) -> &AwsEnvConfig {
        &self.cfg
    }

    pub fn region(&self) -> Option<&str> {
        self.cfg.region.as_deref()
    }

    /// Resolves current `SigV4Credentials`, returning cached credentials unless within 5m of expiry.
    pub async fn resolve_credentials(&self) -> Result<SigV4Credentials, AwsClientError> {
        {
            let guard = self.cache.read().await;
            if let Some(ref entry) = *guard
                && !needs_refresh(entry.expires_at, Utc::now())
            {
                return Ok(entry.creds.clone());
            }
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.cache.read().await;
            if let Some(ref entry) = *guard
                && !needs_refresh(entry.expires_at, Utc::now())
            {
                return Ok(entry.creds.clone());
            }
        }

        let fresh = self.fetch_chain().await?;
        let creds = fresh.creds.clone();
        {
            let mut write_guard = self.cache.write().await;
            *write_guard = Some(fresh);
        }
        Ok(creds)
    }

    async fn fetch_chain(&self) -> Result<CachedCreds, AwsClientError> {
        if let (Some(ak), Some(sk)) = (
            self.cfg.access_key_id.as_deref(),
            self.cfg.expose_secret_key(),
        ) {
            let creds = SigV4Credentials {
                access_key_id: ak.to_owned(),
                secret_access_key: SecretString::from(sk.to_owned()),
                session_token: self
                    .cfg
                    .expose_session_token()
                    .map(|t| SecretString::from(t.to_owned())),
            };
            creds
                .validate()
                .map_err(|msg| AwsClientError::InvalidInput(msg.to_owned()))?;
            return Ok(CachedCreds {
                creds,
                expires_at: None,
            });
        }

        if let (Some(token_file), Some(role_arn)) = (
            self.cfg.web_identity_token_file.as_deref(),
            self.cfg.role_arn.as_deref(),
        ) {
            return self.fetch_irsa(token_file, role_arn).await;
        }

        if let Some(ref full_uri) = self.cfg.container_credentials_full_uri {
            return self.fetch_pod_identity(full_uri).await;
        }

        if let Some(ref rel_uri) = self.cfg.container_credentials_relative_uri {
            return self.fetch_ecs_task_role(rel_uri).await;
        }

        if !self.cfg.ec2_metadata_disabled {
            return self.fetch_imdsv2().await;
        }

        Err(AwsClientError::Client(
            "no AWS credential source available in configured chain (IMDSv2 disabled)".to_owned(),
        ))
    }

    async fn fetch_irsa(
        &self,
        token_file: &std::path::Path,
        role_arn: &str,
    ) -> Result<CachedCreds, AwsClientError> {
        validate_role_arn(role_arn).map_err(AwsClientError::InvalidInput)?;
        let session_name = validate_role_session_name(&self.cfg.role_session_name)?;
        let token = Zeroizing::new(read_non_empty_file_async(token_file, "IRSA token").await?);

        #[cfg(any(test, feature = "test-support"))]
        let override_url = self.cfg.sts_endpoint_override.as_deref();
        #[cfg(not(any(test, feature = "test-support")))]
        let override_url: Option<&str> = None;

        let region = super::require_non_empty_region(self.cfg.region.as_deref())?;
        let endpoint = match override_url {
            Some(ep) => ep.to_owned(),
            None => format!("https://sts.{region}.amazonaws.com"),
        };
        let resp = self
            .http
            .post(&endpoint)
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", role_arn.trim()),
                ("RoleSessionName", session_name),
                ("WebIdentityToken", token.as_str()),
            ])
            .send()
            .await
            .map_err(|err| {
                AwsClientError::Client(format!("STS AssumeRoleWithWebIdentity failed: {err}"))
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body = Zeroizing::new(read_bounded_payload(resp, MAX_CREDS_BODY_BYTES, "STS").await?);
        parse_sts_or_container_creds(&body)
    }

    async fn fetch_pod_identity(&self, full_uri: &str) -> Result<CachedCreds, AwsClientError> {
        let parsed = Url::parse(full_uri).map_err(|err| {
            AwsClientError::InvalidUri(format!("invalid container creds URI: {err}"))
        })?;
        validate_pod_identity_uri(&parsed).map_err(AwsClientError::InvalidUri)?;
        let token = self.read_container_auth_token().await?;
        self.fetch_container_json(parsed, token.as_deref().map(String::as_str))
            .await
    }

    async fn fetch_ecs_task_role(&self, rel_uri: &str) -> Result<CachedCreds, AwsClientError> {
        #[cfg(any(test, feature = "test-support"))]
        let base = self
            .cfg
            .ecs_endpoint_override
            .as_deref()
            .unwrap_or(DEFAULT_ECS_BASE);
        #[cfg(not(any(test, feature = "test-support")))]
        let base = DEFAULT_ECS_BASE;

        let url_str = format!(
            "{}/{}",
            base.trim_end_matches('/'),
            rel_uri.trim_start_matches('/')
        );
        let parsed = Url::parse(&url_str)
            .map_err(|err| AwsClientError::InvalidUri(format!("invalid ECS creds URI: {err}")))?;
        validate_pod_identity_uri(&parsed).map_err(AwsClientError::InvalidUri)?;
        let token = self.read_container_auth_token().await?;
        self.fetch_container_json(parsed, token.as_deref().map(String::as_str))
            .await
    }

    async fn fetch_container_json(
        &self,
        url: Url,
        auth_token: Option<&str>,
    ) -> Result<CachedCreds, AwsClientError> {
        let mut req = self.http.get(url);
        if let Some(tok) = auth_token {
            let hdr = HeaderValue::from_str(tok).map_err(|err| {
                AwsClientError::Client(format!("invalid container auth header: {err}"))
            })?;
            req = req.header(AUTHORIZATION, hdr);
        }
        let resp = req.send().await.map_err(|err| {
            AwsClientError::Client(format!("container credentials HTTP failed: {err}"))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body = Zeroizing::new(
            read_bounded_payload(resp, MAX_CREDS_BODY_BYTES, "container credentials").await?,
        );
        parse_sts_or_container_creds(&body)
    }

    async fn read_container_auth_token(&self) -> Result<Option<Zeroizing<String>>, AwsClientError> {
        if let Some(ref path) = self.cfg.container_authorization_token_file {
            return read_non_empty_file_async(path, "container auth token")
                .await
                .map(|s| Some(Zeroizing::new(s)));
        }
        Ok(self
            .cfg
            .expose_container_auth_token()
            .map(|s| Zeroizing::new(s.to_owned())))
    }

    async fn fetch_imdsv2(&self) -> Result<CachedCreds, AwsClientError> {
        #[cfg(any(test, feature = "test-support"))]
        let base = self
            .cfg
            .imds_endpoint_override
            .as_deref()
            .unwrap_or(DEFAULT_IMDS_BASE)
            .trim_end_matches('/');
        #[cfg(not(any(test, feature = "test-support")))]
        let base = DEFAULT_IMDS_BASE;

        let token_resp = self
            .http
            .put(format!("{base}/latest/api/token"))
            .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
            .send()
            .await
            .map_err(|err| AwsClientError::Client(format!("IMDSv2 token request failed: {err}")))?;
        if !token_resp.status().is_success() {
            return Err(AwsClientError::HttpStatus {
                status: token_resp.status().as_u16(),
                body: "IMDSv2 session token rejected".to_owned(),
            });
        }
        let imds_token_raw = Zeroizing::new(
            read_bounded_payload(token_resp, MAX_IMDS_META_BYTES, "IMDSv2 token").await?,
        );
        let imds_token = imds_token_raw.trim();
        if imds_token.is_empty() {
            return Err(AwsClientError::Client(
                "IMDSv2 returned empty token".to_owned(),
            ));
        }

        let roles_resp = self
            .http
            .get(format!("{base}/latest/meta-data/iam/security-credentials/"))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|err| AwsClientError::Client(format!("IMDSv2 role list failed: {err}")))?;
        if !roles_resp.status().is_success() {
            return Err(AwsClientError::HttpStatus {
                status: roles_resp.status().as_u16(),
                body: "IMDSv2 IAM role lookup failed".to_owned(),
            });
        }
        let roles_text =
            read_bounded_payload(roles_resp, MAX_IMDS_META_BYTES, "IMDSv2 role list").await?;
        let raw_role = roles_text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| AwsClientError::Client("IMDSv2 returned no IAM role".to_owned()))?;
        let role_name = validate_imds_role_name(raw_role)?;

        let creds_resp = self
            .http
            .get(format!(
                "{base}/latest/meta-data/iam/security-credentials/{role_name}"
            ))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|err| AwsClientError::Client(format!("IMDSv2 creds fetch failed: {err}")))?;
        let status = creds_resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(creds_resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body = Zeroizing::new(
            read_bounded_payload(creds_resp, MAX_CREDS_BODY_BYTES, "IMDSv2 credentials").await?,
        );
        parse_sts_or_container_creds(&body)
    }
}

fn needs_refresh(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match expires_at {
        None => false,
        Some(exp) => now + REFRESH_BEFORE_EXPIRY >= exp,
    }
}

#[derive(Clone)]
pub(super) struct CachedCreds {
    pub(super) creds: SigV4Credentials,
    pub(super) expires_at: Option<DateTime<Utc>>,
}

pub(super) async fn read_non_empty_file_async(
    path: &std::path::Path,
    label: &str,
) -> Result<String, AwsClientError> {
    let owned = path.to_path_buf();
    let label_owned = label.to_owned();
    let raw = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&owned).map_err(|err| {
            AwsClientError::Client(format!(
                "{label_owned} read {} failed: {err}",
                owned.display()
            ))
        })
    })
    .await
    .map_err(|err| AwsClientError::Client(format!("{label} read join failed: {err}")))??;
    let trimmed = raw.trim().to_owned();
    let mut raw_owned = raw;
    raw_owned.zeroize();
    if trimmed.is_empty() {
        return Err(AwsClientError::Client(format!("{label} file is empty")));
    }
    Ok(trimmed)
}

pub(super) async fn read_bounded_payload(
    mut resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<String, AwsClientError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AwsClientError::Client(format!(
            "{label} response content-length {len} exceeds {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| AwsClientError::Client(format!("{label} read failed: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            buf.zeroize();
            return Err(AwsClientError::Client(format!(
                "{label} response exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|err| AwsClientError::Parse(format!("{label} returned invalid UTF-8: {err}")))
}

pub(super) async fn read_bounded_error_body(mut resp: Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(max_bytes - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(err) => {
                tracing::debug!(error = %err, "AWS error body read failed");
                break;
            }
        }
    }
    let redacted = InStreamRedactor::redact_str(&String::from_utf8_lossy(&buf));
    if redacted.len() <= max_bytes {
        redacted
    } else {
        let mut end = max_bytes;
        while !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted[..end].to_owned()
    }
}

pub(super) fn validate_imds_role_name(raw: &str) -> Result<&str, AwsClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
    {
        return Err(AwsClientError::Client(
            "IMDSv2 returned invalid IAM role name".to_owned(),
        ));
    }
    Ok(trimmed)
}

pub(super) fn validate_role_session_name(raw: &str) -> Result<&str, AwsClientError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2
        || trimmed.len() > 64
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b',' | b'.' | b'@' | b'-')
        })
    {
        return Err(AwsClientError::InvalidInput(
            "AWS role_session_name must be 2..=64 [A-Za-z0-9_=,.@-] characters".to_owned(),
        ));
    }
    Ok(trimmed)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct JsonAwsCreds {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    expiration: Option<String>,
}

pub(super) fn parse_sts_or_container_creds(body: &str) -> Result<CachedCreds, AwsClientError> {
    if body.trim_start().starts_with('{') {
        let mut parsed: JsonAwsCreds = serde_json::from_str(body)
            .map_err(|err| AwsClientError::Parse(format!("invalid AWS JSON creds: {err}")))?;
        let token = parsed.token.take().or_else(|| parsed.session_token.take());
        let ak = core::mem::take(&mut parsed.access_key_id);
        let sk = core::mem::take(&mut parsed.secret_access_key);
        let exp = parsed.expiration.take();
        return build_cached_creds(ak, sk, token, exp.as_deref());
    }

    let ak = extract_xml_tag(body, "AccessKeyId")
        .ok_or_else(|| AwsClientError::Parse("STS XML missing <AccessKeyId>".to_owned()))?;
    let sk = extract_xml_tag(body, "SecretAccessKey")
        .ok_or_else(|| AwsClientError::Parse("STS XML missing <SecretAccessKey>".to_owned()))?;
    let token = extract_xml_tag(body, "SessionToken");
    let exp = extract_xml_tag(body, "Expiration");
    build_cached_creds(ak, sk, token, exp.as_deref())
}

fn build_cached_creds(
    ak: String,
    sk: String,
    token: Option<String>,
    expiration: Option<&str>,
) -> Result<CachedCreds, AwsClientError> {
    let expires_at = expiration
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|err| {
                    AwsClientError::Parse(format!("invalid AWS Expiration `{s}`: {err}"))
                })
        })
        .transpose()?;
    let creds = SigV4Credentials {
        access_key_id: ak,
        secret_access_key: SecretString::from(sk),
        session_token: token
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .map(SecretString::from),
    };
    creds
        .validate()
        .map_err(|msg| AwsClientError::Parse(msg.to_owned()))?;
    Ok(CachedCreds { creds, expires_at })
}

pub(super) fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}
