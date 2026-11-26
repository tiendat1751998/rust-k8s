//! Pure-Rust AWS SDK-free clients (`creds`, `kms`, `secrets_manager`, `sts`, `rds_iam`).

pub mod creds;
mod creds_parse;
pub mod kms;
pub mod rds_iam;
pub mod secrets_manager;
pub mod sts;

use std::time::Duration;

use reqwest::Client;
use thiserror::Error;
use url::Url;

pub use creds::AwsCredentialProvider;
pub use kms::{GeneratedDataKey, KmsClient};
pub use rds_iam::{
    RDS_IAM_TOKEN_TTL_SECS, fetch_rds_auth_token, generate_rds_auth_token,
    refresh_rds_pool_iam_token, spawn_rds_iam_token_refresher,
    spawn_rds_iam_token_refresher_for_pools,
};
pub use secrets_manager::{
    ALLOWED_SECRET_OVERLAY_KEYS, SecretsManagerClient, apply_secrets_manager_overlay,
    load_boot_secret_overlay,
};
pub use sts::{AssumedRoleCredentials, EKS_TOKEN_TTL_SECS, StsClient, generate_eks_token};

/// Errors produced by pure-Rust AWS credential, KMS, Secrets Manager, STS, and RDS IAM helpers.
#[derive(Debug, Error)]
pub enum AwsClientError {
    #[error("AWS client configuration error: {0}")]
    InvalidInput(String),
    #[error("invalid AWS endpoint URI: {0}")]
    InvalidUri(String),
    #[error("AWS HTTP client failure: {0}")]
    Client(String),
    #[error("AWS HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("AWS response parse failure: {0}")]
    Parse(String),
}

pub(super) fn build_aws_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, AwsClientError> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .read_timeout(request_timeout)
        .timeout(request_timeout)
        .build()
        .map_err(|err| AwsClientError::Client(format!("failed building AWS HTTP client: {err}")))
}

pub(super) fn host_header_from_url(url: &Url) -> Result<String, AwsClientError> {
    let host = url
        .host_str()
        .ok_or_else(|| AwsClientError::InvalidUri("AWS endpoint URL missing host".to_owned()))?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

pub(super) fn require_non_empty_region(region: Option<&str>) -> Result<String, AwsClientError> {
    let trimmed = region.map(str::trim).unwrap_or("");
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AwsClientError::InvalidInput(
            "AWS_REGION must be a valid AWS region identifier (e.g. us-east-1)".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}
