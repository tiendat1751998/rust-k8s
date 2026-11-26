//! Pure-Rust AWS RDS IAM (`rds-db:connect`, `900s` TTL) presigned database auth token generator.

use chrono::{DateTime, Utc};
use common::{SigV4Credentials, SigV4Scope, build_sigv4_presigned_query};
use secrecy::{ExposeSecret, SecretString};

use super::{AwsClientError, AwsCredentialProvider, require_non_empty_region};

/// Canonical 15-minute (900s) TTL for AWS RDS IAM database auth tokens.
pub const RDS_IAM_TOKEN_TTL_SECS: u64 = 900;

/// Resolves credentials and generates a presigned RDS IAM token for `db_user@db_host:db_port`.
pub async fn fetch_rds_auth_token(
    provider: &AwsCredentialProvider,
    db_host: &str,
    db_port: u16,
    region: &str,
    db_user: &str,
) -> Result<SecretString, AwsClientError> {
    let creds = provider.resolve_credentials().await?;
    generate_rds_auth_token(&creds, db_host, db_port, region, db_user, Utc::now())
}

/// Generates an AWS RDS IAM database authentication token (`rds-db:connect`, 900s TTL).
pub fn generate_rds_auth_token(
    creds: &SigV4Credentials,
    db_host: &str,
    db_port: u16,
    region: &str,
    db_user: &str,
    now: DateTime<Utc>,
) -> Result<SecretString, AwsClientError> {
    let clean_host = db_host.trim();
    if clean_host.is_empty()
        || clean_host.contains("://")
        || clean_host.contains('@')
        || clean_host.contains('/')
        || clean_host.contains('?')
        || clean_host.contains('#')
        || clean_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_host must be a valid hostname or IP without scheme or path".to_owned(),
        ));
    }
    if db_port == 0 {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_port must be >= 1".to_owned(),
        ));
    }
    let clean_user = db_user.trim();
    if clean_user.is_empty()
        || clean_user.len() > 128
        || clean_user.bytes().any(|b| b.is_ascii_control())
    {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_user must be a valid non-empty database role name".to_owned(),
        ));
    }
    let clean_region = require_non_empty_region(Some(region))?;
    let host_header = if clean_host.contains(':') && !clean_host.starts_with('[') {
        format!("[{clean_host}]:{db_port}")
    } else {
        format!("{clean_host}:{db_port}")
    };

    let signed_query = build_sigv4_presigned_query(
        creds,
        SigV4Scope {
            region: &clean_region,
            service: "rds-db",
            now,
        },
        &host_header,
        "/",
        RDS_IAM_TOKEN_TTL_SECS,
        &[("Action", "connect"), ("DBUser", clean_user)],
    )
    .map_err(AwsClientError::InvalidInput)?;

    Ok(SecretString::from(format!(
        "{host_header}/?{}",
        signed_query.expose_secret()
    )))
}
