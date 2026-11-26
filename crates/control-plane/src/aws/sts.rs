//! Pure-Rust AWS STS `AssumeRole` and EKS `k8s-aws-v1.` presigned `GetCallerIdentity` tokens.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use common::{
    SigV4Credentials, SigV4Request, SigV4Scope, canonicalize_sigv4_headers,
    canonicalize_sigv4_query_pairs, sha256_hex, sign_sigv4_headers,
};
use hmac::{Hmac, Mac};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

use crate::config::aws::{AwsEnvConfig, validate_role_arn};

use super::creds_parse::{
    parse_sts_or_container_creds, read_bounded_error_body, read_bounded_payload,
    validate_role_session_name,
};
use super::{
    AwsClientError, AwsCredentialProvider, build_aws_http_client, host_header_from_url,
    require_non_empty_region,
};

type HmacSha256 = Hmac<Sha256>;

/// Canonical 60-second presigned URL lifetime required by AWS EKS `aws-iam-authenticator`.
pub const EKS_TOKEN_TTL_SECS: u64 = 60;
const STS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const STS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STS_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ERR_BODY_BYTES: usize = 4 * 1024;
const FORM_URLENCODED: &str = "application/x-www-form-urlencoded";

/// Temporary credentials returned by STS `AssumeRole`.
#[derive(Clone)]
pub struct AssumedRoleCredentials {
    pub creds: SigV4Credentials,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Async AWS STS client supporting `AssumeRole` and EKS bearer token minting.
pub struct StsClient {
    creds: Arc<AwsCredentialProvider>,
    http: Client,
    region: String,
    endpoint_url: Url,
    host_header: String,
}

impl StsClient {
    pub fn new(
        creds: Arc<AwsCredentialProvider>,
        cfg: &AwsEnvConfig,
    ) -> Result<Self, AwsClientError> {
        let region = require_non_empty_region(cfg.region.as_deref())?;
        Self::for_region(creds, &region, cfg)
    }

    pub fn for_region(
        creds: Arc<AwsCredentialProvider>,
        region: &str,
        cfg: &AwsEnvConfig,
    ) -> Result<Self, AwsClientError> {
        let region = require_non_empty_region(Some(region))?;
        #[cfg(any(test, feature = "test-support"))]
        let raw_endpoint = cfg
            .sts_endpoint_override
            .clone()
            .unwrap_or_else(|| format!("https://sts.{region}.amazonaws.com"));
        #[cfg(not(any(test, feature = "test-support")))]
        let raw_endpoint = {
            let _cfg = cfg;
            format!("https://sts.{region}.amazonaws.com")
        };

        let endpoint_url = Url::parse(&raw_endpoint).map_err(|err| {
            AwsClientError::InvalidUri(format!("invalid STS endpoint URL: {err}"))
        })?;
        let host_header = host_header_from_url(&endpoint_url)?;
        let http = build_aws_http_client(STS_CONNECT_TIMEOUT, STS_REQUEST_TIMEOUT)?;
        Ok(Self {
            creds,
            http,
            region,
            endpoint_url,
            host_header,
        })
    }

    pub async fn assume_role(
        &self,
        role_arn: &str,
        role_session_name: &str,
        external_id: Option<&str>,
    ) -> Result<AssumedRoleCredentials, AwsClientError> {
        validate_role_arn(role_arn).map_err(AwsClientError::InvalidInput)?;
        let session_name = validate_role_session_name(role_session_name)?;

        let body = {
            let mut serializer = form_urlencoded::Serializer::new(String::new());
            serializer
                .append_pair("Action", "AssumeRole")
                .append_pair("Version", "2011-06-15")
                .append_pair("RoleArn", role_arn.trim())
                .append_pair("RoleSessionName", session_name);
            if let Some(ext) = external_id.map(str::trim).filter(|s| !s.is_empty()) {
                if ext.len() < 2 || ext.len() > 1224 {
                    return Err(AwsClientError::InvalidInput(
                        "STS ExternalId must be 2..=1224 characters".to_owned(),
                    ));
                }
                serializer.append_pair("ExternalId", ext);
            }
            serializer.finish()
        };

        let base_creds = self.creds.resolve_credentials().await?;
        let payload_hash = sha256_hex(body.as_bytes());
        let signed = sign_sigv4_headers(
            &base_creds,
            SigV4Scope {
                region: &self.region,
                service: "sts",
                now: Utc::now(),
            },
            &SigV4Request {
                method: "POST",
                host: &self.host_header,
                canonical_uri: self.endpoint_url.path(),
                raw_query: "",
                payload_sha256_hex: &payload_hash,
            },
            &[("content-type", FORM_URLENCODED)],
        )
        .map_err(AwsClientError::InvalidInput)?;

        let mut req = self
            .http
            .post(self.endpoint_url.clone())
            .header("authorization", signed.authorization)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("content-type", FORM_URLENCODED)
            .body(body);
        if let Some(ref token) = signed.security_token {
            req = req.header("x-amz-security-token", token.expose_secret());
        }

        let resp = req
            .send()
            .await
            .map_err(|err| AwsClientError::Client(format!("STS AssumeRole failed: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body: err_body,
            });
        }
        let xml = Zeroizing::new(read_bounded_payload(resp, MAX_STS_RESPONSE_BYTES, "STS").await?);
        let parsed = parse_sts_or_container_creds(&xml)?;
        Ok(AssumedRoleCredentials {
            creds: parsed.creds,
            expires_at: parsed.expires_at,
        })
    }

    pub async fn fetch_eks_token(
        &self,
        cluster_name: &str,
    ) -> Result<SecretString, AwsClientError> {
        let creds = self.creds.resolve_credentials().await?;
        generate_eks_token(&creds, cluster_name, &self.region, Utc::now())
    }
}

/// Generates an AWS EKS bearer token (`k8s-aws-v1.<base64url>`) from presigned STS
/// `GetCallerIdentity` binding `x-k8s-aws-id: <cluster_name>` with a `60s` TTL.
pub fn generate_eks_token(
    creds: &SigV4Credentials,
    cluster_name: &str,
    region: &str,
    now: DateTime<Utc>,
) -> Result<SecretString, AwsClientError> {
    creds
        .validate()
        .map_err(|msg| AwsClientError::InvalidInput(msg.to_owned()))?;
    let clean_cluster = validate_eks_cluster_name(cluster_name)?;
    let clean_region = require_non_empty_region(Some(region))?;
    let host = format!("sts.{clean_region}.amazonaws.com");

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let cred_scope = format!("{date_stamp}/{clean_region}/sts/aws4_request");
    let credential = format!("{}/{cred_scope}", creds.access_key_id.trim());
    let expires_str = EKS_TOKEN_TTL_SECS.to_string();

    let (canonical_headers, signed_headers) =
        canonicalize_sigv4_headers(&[("host", &host), ("x-k8s-aws-id", clean_cluster)], None)
            .map_err(AwsClientError::InvalidInput)?;

    let mut pairs = vec![
        ("Action", "GetCallerIdentity"),
        ("Version", "2011-06-15"),
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", amz_date.as_str()),
        ("X-Amz-Expires", expires_str.as_str()),
        ("X-Amz-SignedHeaders", signed_headers.as_str()),
    ];
    if let Some(tok) = creds.normalized_session_token() {
        pairs.push(("X-Amz-Security-Token", tok));
    }

    let canonical_query = canonicalize_sigv4_query_pairs(pairs);
    let canonical_req = format!(
        "GET\n/\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    let sig = sign_canonical_v4(
        creds.normalized_secret_access_key(),
        &amz_date,
        &date_stamp,
        &clean_region,
        "sts",
        &cred_scope,
        &canonical_req,
    )?;

    let presigned_url = Zeroizing::new(format!(
        "https://{host}/?{canonical_query}&X-Amz-Signature={sig}"
    ));
    let encoded = URL_SAFE_NO_PAD.encode(presigned_url.as_bytes());
    Ok(SecretString::from(format!("k8s-aws-v1.{encoded}")))
}

fn validate_eks_cluster_name(raw: &str) -> Result<&str, AwsClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 100
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(AwsClientError::InvalidInput(
            "EKS cluster name must be 1..=100 [A-Za-z0-9_-] characters".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], AwsClientError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|err| AwsClientError::Client(format!("HMAC init failed: {err}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn sign_canonical_v4(
    secret_key: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    cred_scope: &str,
    canonical_req: &str,
) -> Result<String, AwsClientError> {
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );
    let mut aws4_secret = Zeroizing::new(Vec::with_capacity(4 + secret_key.len()));
    aws4_secret.extend_from_slice(b"AWS4");
    aws4_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&aws4_secret, date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    Ok(hex::encode(hmac_sha256(
        &k_signing,
        string_to_sign.as_bytes(),
    )?))
}
