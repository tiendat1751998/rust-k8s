//! Pure-Rust AWS credential chain: Static Env -> IRSA -> EKS Pod Identity -> ECS -> EC2 IMDSv2.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{InStreamRedactor, SigV4Credentials};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, Response, Url};
use secrecy::SecretString;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::config::AwsEnvConfig;

use super::s3_writer::S3WriterError;

const REFRESH_BEFORE_EXPIRY: ChronoDuration = ChronoDuration::minutes(5);
const METADATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const METADATA_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CREDS_BODY_BYTES: usize = 64 * 1024;
const MAX_ERR_BODY_BYTES: usize = 4 * 1024;
const MAX_IMDS_META_BYTES: usize = 4 * 1024;
const DEFAULT_ECS_BASE: &str = "http://169.254.170.2";
const DEFAULT_IMDS_BASE: &str = "http://169.254.169.254";

#[derive(Clone)]
struct CachedCreds {
    creds: SigV4Credentials,
    expires_at: Option<DateTime<Utc>>,
}

/// Async AWS credential resolver with lock-free-await `RwLock` TTL cache, singleflight refresh, and 5m early renewal.
pub struct AwsCredentialProvider {
    cfg: AwsEnvConfig,
    http: Client,
    cache: RwLock<Option<CachedCreds>>,
    refresh_lock: Mutex<()>,
}

impl AwsCredentialProvider {
    pub fn new(cfg: AwsEnvConfig) -> Result<Self, S3WriterError> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(METADATA_CONNECT_TIMEOUT)
            .read_timeout(METADATA_READ_TIMEOUT)
            .build()
            .map_err(|err| S3WriterError::Client(format!("AWS creds HTTP client error: {err}")))?;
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

    /// Resolves current `SigV4Credentials`, returning cached credentials unless within 5m of expiry.
    pub async fn resolve_credentials(&self) -> Result<SigV4Credentials, S3WriterError> {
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

    async fn fetch_chain(&self) -> Result<CachedCreds, S3WriterError> {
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
                .map_err(|msg| S3WriterError::Client(msg.to_owned()))?;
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

        Err(S3WriterError::Client(
            "no AWS credential source available in configured chain (IMDSv2 disabled)".to_owned(),
        ))
    }

    async fn fetch_irsa(
        &self,
        token_file: &std::path::Path,
        role_arn: &str,
    ) -> Result<CachedCreds, S3WriterError> {
        let token = read_non_empty_file_async(token_file, "IRSA token").await?;

        #[cfg(any(test, feature = "test-support"))]
        let override_url = self.cfg.sts_endpoint_override.as_deref();
        #[cfg(not(any(test, feature = "test-support")))]
        let override_url: Option<&str> = None;

        let endpoint = match override_url {
            Some(ep) => ep.to_owned(),
            None => match self.cfg.region.as_deref() {
                Some(r) if !r.trim().is_empty() => {
                    format!("https://sts.{}.amazonaws.com", r.trim())
                }
                _ => "https://sts.amazonaws.com".to_owned(),
            },
        };
        let resp = self
            .http
            .post(&endpoint)
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", role_arn),
                ("RoleSessionName", "k8s-agent-backup"),
                ("WebIdentityToken", token.as_str()),
            ])
            .send()
            .await
            .map_err(|err| {
                S3WriterError::Client(format!("STS AssumeRoleWithWebIdentity failed: {err}"))
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(S3WriterError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body = read_bounded_payload(resp, MAX_CREDS_BODY_BYTES, "STS").await?;
        parse_sts_or_container_creds(&body)
    }

    async fn fetch_pod_identity(&self, full_uri: &str) -> Result<CachedCreds, S3WriterError> {
        let parsed = Url::parse(full_uri).map_err(|err| {
            S3WriterError::InvalidUri(format!("invalid container creds URI: {err}"))
        })?;
        validate_pod_identity_uri(&parsed)?;
        let token = self.read_container_auth_token().await?;
        self.fetch_container_json(parsed, token.as_deref()).await
    }

    async fn fetch_ecs_task_role(&self, rel_uri: &str) -> Result<CachedCreds, S3WriterError> {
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
            .map_err(|err| S3WriterError::InvalidUri(format!("invalid ECS creds URI: {err}")))?;
        validate_pod_identity_uri(&parsed)?;
        let token = self.read_container_auth_token().await?;
        self.fetch_container_json(parsed, token.as_deref()).await
    }

    async fn fetch_container_json(
        &self,
        url: Url,
        auth_token: Option<&str>,
    ) -> Result<CachedCreds, S3WriterError> {
        let mut req = self.http.get(url);
        if let Some(tok) = auth_token {
            let hdr = HeaderValue::from_str(tok).map_err(|err| {
                S3WriterError::Client(format!("invalid container auth header: {err}"))
            })?;
            req = req.header(AUTHORIZATION, hdr);
        }
        let resp = req.send().await.map_err(|err| {
            S3WriterError::Client(format!("container credentials HTTP failed: {err}"))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(S3WriterError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body =
            read_bounded_payload(resp, MAX_CREDS_BODY_BYTES, "container credentials").await?;
        parse_sts_or_container_creds(&body)
    }

    async fn read_container_auth_token(&self) -> Result<Option<String>, S3WriterError> {
        if let Some(ref path) = self.cfg.container_authorization_token_file {
            return read_non_empty_file_async(path, "container auth token")
                .await
                .map(Some);
        }
        Ok(self
            .cfg
            .expose_container_auth_token()
            .map(ToOwned::to_owned))
    }

    async fn fetch_imdsv2(&self) -> Result<CachedCreds, S3WriterError> {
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
            .map_err(|err| S3WriterError::Client(format!("IMDSv2 token request failed: {err}")))?;
        if !token_resp.status().is_success() {
            return Err(S3WriterError::HttpStatus {
                status: token_resp.status().as_u16(),
                body: "IMDSv2 session token rejected".to_owned(),
            });
        }
        let imds_token =
            read_bounded_payload(token_resp, MAX_IMDS_META_BYTES, "IMDSv2 token").await?;
        let imds_token = imds_token.trim();
        if imds_token.is_empty() {
            return Err(S3WriterError::Client(
                "IMDSv2 returned empty token".to_owned(),
            ));
        }

        let roles_resp = self
            .http
            .get(format!("{base}/latest/meta-data/iam/security-credentials/"))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|err| S3WriterError::Client(format!("IMDSv2 role list failed: {err}")))?;
        if !roles_resp.status().is_success() {
            return Err(S3WriterError::HttpStatus {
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
            .ok_or_else(|| S3WriterError::Client("IMDSv2 returned no IAM role".to_owned()))?;
        let role_name = validate_imds_role_name(raw_role)?;

        let creds_resp = self
            .http
            .get(format!(
                "{base}/latest/meta-data/iam/security-credentials/{role_name}"
            ))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|err| S3WriterError::Client(format!("IMDSv2 creds fetch failed: {err}")))?;
        let status = creds_resp.status();
        if !status.is_success() {
            let body = read_bounded_error_body(creds_resp, MAX_ERR_BODY_BYTES).await;
            return Err(S3WriterError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let body =
            read_bounded_payload(creds_resp, MAX_CREDS_BODY_BYTES, "IMDSv2 credentials").await?;
        parse_sts_or_container_creds(&body)
    }
}

fn needs_refresh(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match expires_at {
        None => false,
        Some(exp) => now + REFRESH_BEFORE_EXPIRY >= exp,
    }
}

async fn read_non_empty_file_async(
    path: &std::path::Path,
    label: &str,
) -> Result<String, S3WriterError> {
    let owned = path.to_path_buf();
    let label_owned = label.to_owned();
    let raw = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&owned).map_err(|err| {
            S3WriterError::Client(format!(
                "{label_owned} read {} failed: {err}",
                owned.display()
            ))
        })
    })
    .await
    .map_err(|err| S3WriterError::Client(format!("{label} read join failed: {err}")))??;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3WriterError::Client(format!("{label} file is empty")));
    }
    Ok(trimmed.to_owned())
}

async fn read_bounded_payload(
    mut resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<String, S3WriterError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(S3WriterError::Client(format!(
            "{label} response content-length {len} exceeds {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| S3WriterError::Client(format!("{label} read failed: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(S3WriterError::Client(format!(
                "{label} response exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|err| S3WriterError::Client(format!("{label} returned invalid UTF-8: {err}")))
}

async fn read_bounded_error_body(mut resp: Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(max_bytes - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(err) => {
                tracing::debug!(error = %err, "AWS credential error body read failed");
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

fn validate_pod_identity_uri(url: &Url) -> Result<(), S3WriterError> {
    crate::config::validate_pod_identity_uri(url).map_err(S3WriterError::InvalidUri)
}

fn validate_imds_role_name(raw: &str) -> Result<&str, S3WriterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
    {
        return Err(S3WriterError::Client(
            "IMDSv2 returned invalid IAM role name".to_owned(),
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

fn parse_sts_or_container_creds(body: &str) -> Result<CachedCreds, S3WriterError> {
    if body.trim_start().starts_with('{') {
        let parsed: JsonAwsCreds = serde_json::from_str(body)
            .map_err(|err| S3WriterError::Client(format!("invalid AWS JSON creds: {err}")))?;
        let token = parsed.token.or(parsed.session_token);
        return build_cached_creds(
            parsed.access_key_id,
            parsed.secret_access_key,
            token,
            parsed.expiration.as_deref(),
        );
    }

    let ak = extract_xml_tag(body, "AccessKeyId")
        .ok_or_else(|| S3WriterError::Client("STS XML missing <AccessKeyId>".to_owned()))?;
    let sk = extract_xml_tag(body, "SecretAccessKey")
        .ok_or_else(|| S3WriterError::Client("STS XML missing <SecretAccessKey>".to_owned()))?;
    let token = extract_xml_tag(body, "SessionToken");
    let exp = extract_xml_tag(body, "Expiration");
    build_cached_creds(ak, sk, token, exp.as_deref())
}

fn build_cached_creds(
    ak: String,
    sk: String,
    token: Option<String>,
    expiration: Option<&str>,
) -> Result<CachedCreds, S3WriterError> {
    let expires_at = expiration
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|err| {
                    S3WriterError::Client(format!("invalid AWS Expiration `{s}`: {err}"))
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
        .map_err(|msg| S3WriterError::Client(msg.to_owned()))?;
    Ok(CachedCreds { creds, expires_at })
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}
