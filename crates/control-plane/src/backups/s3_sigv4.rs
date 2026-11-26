//! Pure-Rust AWS SigV4 header signing and pre-signed `GET` URL helpers delegating to `common::s3_sigv4`.

use chrono::{DateTime, Utc};
use common::{
    ErrorCode, SigV4Credentials, SigV4Request, SigV4Scope, sign_sigv4_headers,
    sign_sigv4_presigned_get_url,
};
use reqwest::Url;
use secrecy::SecretString;

use crate::error::AppError;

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
