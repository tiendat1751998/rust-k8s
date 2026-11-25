//! AWS SigV4 SHA-256 request signing and validated S3/`local_nfs` URI parsers.

use std::io;
use std::path::{Component, PathBuf};

use chrono::{DateTime, Utc};
use common::{BackupRunId, PolicyId};
use hmac::{Hmac, Mac};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum S3WriterError {
    #[error("invalid S3 or local_nfs URI: {0}")]
    InvalidUri(String),
    #[error("S3 client error: {0}")]
    Client(String),
    #[error("S3 HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedS3Uri {
    pub bucket: String,
    pub key: String,
}

impl ParsedS3Uri {
    pub fn parse(raw: &str) -> Result<Self, S3WriterError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("s3://")
            .ok_or_else(|| S3WriterError::InvalidUri("S3 URI must start with s3://".to_owned()))?;
        if rest.contains('@')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains(':')
            || rest.contains('\0')
            || rest.chars().any(char::is_control)
        {
            return Err(S3WriterError::InvalidUri(
                "S3 URI contains forbidden characters".to_owned(),
            ));
        }
        let (bucket, raw_key) = match rest.split_once('/') {
            Some((b, k)) => (b, k),
            None => (rest, ""),
        };
        let b_bytes = bucket.as_bytes();
        let valid_bucket = (3..=63).contains(&b_bytes.len())
            && !bucket.contains("..")
            && b_bytes
                .first()
                .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
            && b_bytes
                .last()
                .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
            && b_bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'));
        if !valid_bucket {
            return Err(S3WriterError::InvalidUri(
                "invalid S3 bucket name".to_owned(),
            ));
        }
        let clean_key = raw_key.trim_matches('/');
        if clean_key.split('/').any(|seg| seg == "..") {
            return Err(S3WriterError::InvalidUri(
                "S3 key cannot contain '..' segments".to_owned(),
            ));
        }
        Ok(Self {
            bucket: bucket.to_owned(),
            key: clean_key.to_owned(),
        })
    }

    pub fn build_artifact_key(&self, policy_id: PolicyId, run_id: BackupRunId) -> String {
        if self.key.is_empty() {
            format!("{policy_id}/{run_id}.k8sbk")
        } else {
            format!("{}/{policy_id}/{run_id}.k8sbk", self.key)
        }
    }

    pub fn format_uri(bucket: &str, key: &str) -> String {
        format!("s3://{bucket}/{}", key.trim_start_matches('/'))
    }
}

/// Validates a `local_nfs` destination directory path (zero `..`, query, fragment, or URL scheme).
pub fn validate_local_nfs_dir(raw: &str) -> Result<PathBuf, S3WriterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains("://")
        || trimmed.chars().any(char::is_control)
    {
        return Err(S3WriterError::InvalidUri(
            "local_nfs destination path contains forbidden characters".to_owned(),
        ));
    }
    let path = PathBuf::from(trimmed);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(S3WriterError::InvalidUri(
            "local_nfs destination URI must not contain '..'".to_owned(),
        ));
    }
    Ok(path)
}

/// Validates a concrete `local_nfs` artifact file path before reading for restore.
pub fn validate_local_nfs_artifact_path(raw: &str) -> Result<PathBuf, S3WriterError> {
    let path = validate_local_nfs_dir(raw)?;
    if path.as_os_str().is_empty() {
        return Err(S3WriterError::InvalidUri("empty artifact path".to_owned()));
    }
    Ok(path)
}

pub fn build_s3_object_url(
    endpoint_url: Option<&str>,
    region: &str,
    bucket: &str,
    key: &str,
    allow_http: bool,
) -> Result<Url, S3WriterError> {
    let bucket_trimmed = bucket.trim();
    if bucket_trimmed.is_empty() {
        return Err(S3WriterError::InvalidUri(
            "S3 bucket must not be empty".to_owned(),
        ));
    }
    let trimmed_ep = endpoint_url.map(str::trim).filter(|ep| !ep.is_empty());
    if let Some(ep) = trimmed_ep
        && (ep.contains('?') || ep.contains('#') || ep.contains('@'))
    {
        return Err(S3WriterError::InvalidUri(
            "S3 endpoint URL must not contain query, fragment, or credentials".to_owned(),
        ));
    }
    if trimmed_ep.is_none() && region.trim().is_empty() {
        return Err(S3WriterError::InvalidUri(
            "AWS region must not be empty when using default AWS S3 endpoint".to_owned(),
        ));
    }
    let raw = common::build_s3_object_url(trimmed_ep, region, bucket_trimmed, key);
    let url =
        Url::parse(&raw).map_err(|e| S3WriterError::InvalidUri(format!("bad endpoint: {e}")))?;
    #[cfg(any(test, feature = "test-support"))]
    let allow_insecure = allow_http;
    #[cfg(not(any(test, feature = "test-support")))]
    let allow_insecure = {
        let _ = allow_http;
        false
    };
    if url.scheme() != "https" && !(allow_insecure && url.scheme() == "http") {
        return Err(S3WriterError::InvalidUri(
            "S3 endpoint must use https://".to_owned(),
        ));
    }
    Ok(url)
}

/// Pure-Rust AWS SigV4 SHA-256 request signer for S3 operations.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4(
    method: &Method,
    url: &Url,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    extra_headers: &[(&str, &str)],
    now: DateTime<Utc>,
) -> Result<HeaderMap, S3WriterError> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(payload));

    let host = url
        .host_str()
        .ok_or_else(|| S3WriterError::InvalidUri("URL missing host".to_owned()))?;
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };

    let mut hdrs: Vec<(String, String)> = Vec::with_capacity(extra_headers.len() + 3);
    hdrs.push(("host".to_owned(), host_hdr));
    hdrs.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
    hdrs.push(("x-amz-date".to_owned(), amz_date.clone()));
    for (k, v) in extra_headers {
        hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (k, v)) in hdrs.iter().enumerate() {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
    }

    let canonical_uri = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let canonical_query = build_canonical_query(url);
    let canonical_req = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth_val = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut map = HeaderMap::new();
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_val)
            .map_err(|e| S3WriterError::Client(format!("invalid auth header: {e}")))?,
    );
    map.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)
            .map_err(|e| S3WriterError::Client(format!("invalid x-amz-date: {e}")))?,
    );
    map.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash)
            .map_err(|e| S3WriterError::Client(format!("invalid x-amz-content-sha256: {e}")))?,
    );
    for (k, v) in extra_headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| S3WriterError::Client(format!("invalid header name: {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| S3WriterError::Client(format!("invalid header val: {e}")))?;
        map.insert(name, val);
    }
    Ok(map)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], S3WriterError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| S3WriterError::Client(format!("HMAC init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn build_canonical_query(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_pct_encode(&k), aws_pct_encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn uses_common_virtual_hosted_aws_url_and_path_style_custom_endpoint() {
        let aws_url = build_s3_object_url(
            None,
            "eu-central-1",
            "worm-bucket",
            "/nightly/run.k8sbk",
            false,
        )
        .unwrap();
        assert_eq!(
            aws_url.as_str(),
            "https://worm-bucket.s3.eu-central-1.amazonaws.com/nightly/run.k8sbk"
        );

        let custom_https = build_s3_object_url(
            Some("https://minio.internal:9000/"),
            "us-east-1",
            "worm-bucket",
            "nightly/run.k8sbk",
            false,
        )
        .unwrap();
        assert_eq!(
            custom_https.as_str(),
            "https://minio.internal:9000/worm-bucket/nightly/run.k8sbk"
        );

        assert!(
            build_s3_object_url(
                Some("http://minio.internal:9000"),
                "us-east-1",
                "worm-bucket",
                "nightly/run.k8sbk",
                false
            )
            .is_err()
        );
        assert!(
            build_s3_object_url(
                Some("http://127.0.0.1:9000"),
                "us-east-1",
                "worm-bucket",
                "nightly/run.k8sbk",
                true
            )
            .is_ok()
        );
    }
}
