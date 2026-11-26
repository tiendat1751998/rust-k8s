//! Pure-Rust AWS credential chain: Static Env -> IRSA -> EKS Pod Identity -> ECS -> EC2 IMDSv2.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::SigV4Credentials;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, Url};
use secrecy::SecretString;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::config::aws::{AwsEnvConfig, validate_pod_identity_uri, validate_role_arn};

use super::AwsClientError;
use super::creds_parse::{
    CachedCreds, parse_sts_or_container_creds, read_bounded_error_body, read_bounded_payload,
    read_non_empty_file_async, validate_imds_role_name, validate_role_session_name,
};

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
