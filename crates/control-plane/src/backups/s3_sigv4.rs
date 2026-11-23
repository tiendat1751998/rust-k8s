//! Pure-Rust AWS SigV4 header signing and 300s read-only pre-signed `GET` URL generator.

use chrono::{DateTime, Utc};
use common::ErrorCode;
use hmac::{Hmac, Mac};
use reqwest::Url;
use secrecy::SecretString;
use sha2::{Digest, Sha256};

use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;
pub(crate) const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(crate) fn build_object_url(
    base_url: Option<&Url>,
    region: &str,
    bucket: &str,
    key: &str,
) -> Result<Url, AppError> {
    let mut url = match base_url {
        Some(base) => base.clone(),
        None => {
            Url::parse(&format!("https://{bucket}.s3.{region}.amazonaws.com/")).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid S3 host URL: {err}"),
                )
            })?
        }
    };
    let mut path = url.path().trim_end_matches('/').to_owned();
    if base_url.is_some() {
        path.push('/');
        path.push_str(bucket);
    }
    for seg in key.split('/').filter(|s| !s.is_empty()) {
        path.push('/');
        path.push_str(&aws_pct_encode(seg));
    }
    url.set_path(&path);
    Ok(url)
}

pub(crate) fn build_sigv4_auth_header(
    method: &reqwest::Method,
    url: &Url,
    region: &str,
    access_key: &str,
    secret_key: &str,
    range_header: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(String, String, String), AppError> {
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
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let sig = sign_sigv4(secret_key, &date_stamp, region, &string_to_sign)?;
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    Ok((host, amz_date, auth))
}

/// Generates a short-lived (`<= 300s`) AWS SigV4 pre-signed `GET` URL scoped strictly to one S3 object.
pub(crate) fn presign_s3_get_url(
    base_url: Option<&Url>,
    region: &str,
    access_key: &str,
    secret_key: &str,
    bucket: &str,
    key: &str,
    expires_secs: u64,
) -> Result<SecretString, AppError> {
    let mut url = build_object_url(base_url, region, bucket, key)?;
    let ttl = expires_secs.clamp(1, 300);
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let host = host_header(&url)?;
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential = format!("{}/{scope}", access_key.trim());

    let mut pairs = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", ttl.to_string()),
        ("X-Amz-SignedHeaders", "host".to_owned()),
    ];
    pairs.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query: String = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", aws_pct_encode(k), aws_pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "GET\n{}\n{canonical_query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD",
        url.path()
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let sig = sign_sigv4(secret_key, &date_stamp, region, &string_to_sign)?;
    url.set_query(Some(&format!("{canonical_query}&X-Amz-Signature={sig}")));
    Ok(SecretString::from(String::from(url)))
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

pub(crate) fn aws_pct_encode(raw: &str) -> String {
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
