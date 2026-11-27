//! Write-Only AWS SigV4 S3 async multipart uploader, request signer, and safe `local_nfs` URI validator.

use core::fmt;
use std::io;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{
    BackupRunId, PolicyId, SigV4Credentials, SigV4Request, SigV4Scope, sha256_hex,
    sign_sigv4_headers,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Url};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use super::aws_creds::AwsCredentialProvider;
pub use super::path_jail::LocalNfsFileWriter;

pub const DEFAULT_S3_PART_SIZE_BYTES: usize = 5 * 1024 * 1024;
const S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const S3_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_S3_PART_SIZE_BYTES: usize = 1024;
const MAX_S3_ERR_BODY_BYTES: usize = 16 * 1024;
const MAX_S3_XML_BODY_BYTES: usize = 64 * 1024;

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
        let (bucket, key) = common::parse_s3_uri_parts(raw, false)
            .map_err(|msg| S3WriterError::InvalidUri(msg.to_owned()))?;
        Ok(Self { bucket, key })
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
    let clean_key = common::validate_s3_key(key, false)
        .map_err(|msg| S3WriterError::InvalidUri(msg.to_owned()))?;
    let raw = common::build_s3_object_url(trimmed_ep, region, bucket_trimmed, &clean_key)
        .map_err(|msg| S3WriterError::InvalidUri(msg.to_owned()))?;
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

/// Pure-Rust AWS SigV4 SHA-256 request signer for S3 operations (including STS `x-amz-security-token`).
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_with_creds(
    method: &Method,
    url: &Url,
    region: &str,
    service: &str,
    creds: &SigV4Credentials,
    payload: &[u8],
    extra_headers: &[(&str, &str)],
    now: DateTime<Utc>,
) -> Result<HeaderMap, S3WriterError> {
    let payload_hash = sha256_hex(payload);
    let host = url
        .host_str()
        .ok_or_else(|| S3WriterError::InvalidUri("URL missing host".to_owned()))?;
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let canonical_uri = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let raw_query = url.query().unwrap_or("");
    let signed = sign_sigv4_headers(
        creds,
        SigV4Scope {
            region,
            service,
            now,
        },
        &SigV4Request {
            method: method.as_str(),
            host: &host_hdr,
            canonical_uri,
            raw_query,
            payload_sha256_hex: &payload_hash,
        },
        extra_headers,
    )
    .map_err(S3WriterError::Client)?;

    let mut map = HeaderMap::new();
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&signed.authorization)
            .map_err(|e| S3WriterError::Client(format!("invalid auth header: {e}")))?,
    );
    map.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&signed.amz_date)
            .map_err(|e| S3WriterError::Client(format!("invalid x-amz-date: {e}")))?,
    );
    map.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&signed.payload_sha256)
            .map_err(|e| S3WriterError::Client(format!("invalid x-amz-content-sha256: {e}")))?,
    );
    if let Some(ref token) = signed.security_token {
        map.insert(
            HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_str(token.expose_secret())
                .map_err(|e| S3WriterError::Client(format!("invalid x-amz-security-token: {e}")))?,
        );
    }
    for (k, v) in extra_headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| S3WriterError::Client(format!("invalid header name: {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| S3WriterError::Client(format!("invalid header val: {e}")))?;
        map.insert(name, val);
    }
    Ok(map)
}

/// Pure-Rust AWS SigV4 SHA-256 request signer for static keypair S3 operations.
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
    let creds = SigV4Credentials {
        access_key_id: access_key.to_owned(),
        secret_access_key: SecretString::from(secret_key.to_owned()),
        session_token: None,
    };
    sign_aws_sigv4_with_creds(
        method,
        url,
        region,
        service,
        &creds,
        payload,
        extra_headers,
        now,
    )
}

#[derive(Clone)]
pub struct S3WriterConfig {
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub part_size_bytes: usize,
    #[cfg(feature = "test-support")]
    pub allow_insecure_http_for_tests: bool,
}

impl fmt::Debug for S3WriterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3WriterConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("part_size_bytes", &self.part_size_bytes)
            .finish()
    }
}

#[derive(Clone)]
enum S3AuthSource {
    Static(S3WriterConfig),
    Dynamic {
        endpoint_url: Option<String>,
        region: String,
        part_size_bytes: usize,
        provider: Arc<AwsCredentialProvider>,
        #[cfg(any(test, feature = "test-support"))]
        allow_insecure_http_for_tests: bool,
    },
}

/// Strictly Write-Only S3 SigV4 client (zero `GetObject`/`DeleteObject` methods).
#[derive(Clone)]
pub struct S3WriteOnlyClient {
    http: Client,
    auth: S3AuthSource,
}

impl S3WriteOnlyClient {
    pub fn new(cfg: S3WriterConfig) -> Result<Self, S3WriterError> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(S3_CONNECT_TIMEOUT)
            .read_timeout(S3_READ_TIMEOUT)
            .build()
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        Ok(Self {
            http,
            auth: S3AuthSource::Static(cfg),
        })
    }

    /// Creates a Write-Only S3 client backed by the async AWS credential provider (`IRSA`/`PodIdentity`/`ECS`/`IMDSv2`).
    pub fn with_provider(
        endpoint_url: Option<String>,
        region: String,
        part_size_bytes: usize,
        provider: Arc<AwsCredentialProvider>,
    ) -> Result<Self, S3WriterError> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(S3_CONNECT_TIMEOUT)
            .read_timeout(S3_READ_TIMEOUT)
            .build()
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        Ok(Self {
            http,
            auth: S3AuthSource::Dynamic {
                endpoint_url,
                region,
                part_size_bytes,
                provider,
                #[cfg(any(test, feature = "test-support"))]
                allow_insecure_http_for_tests: false,
            },
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_insecure_http_for_tests(mut self, allow: bool) -> Self {
        match &mut self.auth {
            #[cfg(feature = "test-support")]
            S3AuthSource::Static(cfg) => cfg.allow_insecure_http_for_tests = allow,
            #[cfg(not(feature = "test-support"))]
            S3AuthSource::Static(_) => {}
            S3AuthSource::Dynamic {
                allow_insecure_http_for_tests,
                ..
            } => *allow_insecure_http_for_tests = allow,
        }
        self
    }

    pub const fn part_size_bytes(&self) -> usize {
        let raw = match &self.auth {
            S3AuthSource::Static(cfg) => cfg.part_size_bytes,
            S3AuthSource::Dynamic {
                part_size_bytes, ..
            } => *part_size_bytes,
        };
        if raw < MIN_S3_PART_SIZE_BYTES {
            DEFAULT_S3_PART_SIZE_BYTES
        } else {
            raw
        }
    }

    fn region(&self) -> &str {
        match &self.auth {
            S3AuthSource::Static(cfg) => &cfg.region,
            S3AuthSource::Dynamic { region, .. } => region,
        }
    }

    fn object_url(&self, bucket: &str, key: &str) -> Result<Url, S3WriterError> {
        let (endpoint_url, region, allow_http) = match &self.auth {
            S3AuthSource::Static(cfg) => {
                #[cfg(feature = "test-support")]
                let allow = cfg.allow_insecure_http_for_tests;
                #[cfg(not(feature = "test-support"))]
                let allow = false;
                (cfg.endpoint_url.as_deref(), cfg.region.as_str(), allow)
            }
            S3AuthSource::Dynamic {
                endpoint_url,
                region,
                ..
            } => {
                #[cfg(any(test, feature = "test-support"))]
                let allow = match &self.auth {
                    S3AuthSource::Dynamic {
                        allow_insecure_http_for_tests,
                        ..
                    } => *allow_insecure_http_for_tests,
                    S3AuthSource::Static(_) => false,
                };
                #[cfg(not(any(test, feature = "test-support")))]
                let allow = false;
                (endpoint_url.as_deref(), region.as_str(), allow)
            }
        };
        build_s3_object_url(endpoint_url, region, bucket, key, allow_http)
    }

    async fn sign_request(
        &self,
        method: &Method,
        url: &Url,
        payload: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Result<HeaderMap, S3WriterError> {
        let creds = match &self.auth {
            S3AuthSource::Static(cfg) => SigV4Credentials {
                access_key_id: cfg.access_key_id.expose_secret().to_owned(),
                secret_access_key: SecretString::from(cfg.secret_access_key.expose_secret()),
                session_token: None,
            },
            S3AuthSource::Dynamic { provider, .. } => provider.resolve_credentials().await?,
        };
        sign_aws_sigv4_with_creds(
            method,
            url,
            self.region(),
            "s3",
            &creds,
            payload,
            extra_headers,
            Utc::now(),
        )
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
    ) -> Result<(), S3WriterError> {
        let url = self.object_url(bucket, key)?;
        let headers = self.sign_request(&Method::PUT, &url, &body, &[]).await?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        ensure_s3_success(resp).await?;
        Ok(())
    }

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<String, S3WriterError> {
        let mut url = self.object_url(bucket, key)?;
        url.set_query(Some("uploads="));
        let headers = self.sign_request(&Method::POST, &url, b"", &[]).await?;
        let resp = self
            .http
            .post(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        let text = ensure_s3_success(resp).await?;
        extract_xml_tag(&text, "UploadId").ok_or_else(|| {
            S3WriterError::Client("S3 CreateMultipartUpload response missing <UploadId>".to_owned())
        })
    }

    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
    ) -> Result<String, S3WriterError> {
        let mut url = self.object_url(bucket, key)?;
        url.query_pairs_mut()
            .append_pair("partNumber", &part_number.to_string())
            .append_pair("uploadId", upload_id);
        let headers = self.sign_request(&Method::PUT, &url, &body, &[]).await?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("\"part-{part_number}\""));
        ensure_s3_success(resp).await?;
        Ok(etag)
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<(), S3WriterError> {
        let mut url = self.object_url(bucket, key)?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let body = xml.into_bytes();
        let headers = self
            .sign_request(
                &Method::POST,
                &url,
                &body,
                &[(CONTENT_TYPE.as_str(), "application/xml")],
            )
            .await?;
        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        ensure_s3_success(resp).await?;
        Ok(())
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3WriterError> {
        let mut url = self.object_url(bucket, key)?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);
        let headers = self.sign_request(&Method::DELETE, &url, b"", &[]).await?;
        let resp = self
            .http
            .delete(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| S3WriterError::Client(e.to_string()))?;
        ensure_s3_success(resp).await?;
        Ok(())
    }
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, S3WriterError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| S3WriterError::Client(e.to_string()))?
    {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
        if out.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

async fn ensure_s3_success(resp: reqwest::Response) -> Result<String, S3WriterError> {
    let status = resp.status();
    if status.is_success() {
        read_bounded_body(resp, MAX_S3_XML_BODY_BYTES).await
    } else {
        let body = read_bounded_body(resp, MAX_S3_ERR_BODY_BYTES)
            .await
            .unwrap_or_default();
        Err(S3WriterError::HttpStatus {
            status: status.as_u16(),
            body: body.chars().take(512).collect(),
        })
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}

/// Streams encrypted chunks from `rx` into S3 Multipart/PutObject, keeping peak RAM `<= 1x part_size` and aborting on error.
pub async fn upload_s3_from_receiver(
    client: S3WriteOnlyClient,
    bucket: String,
    key: String,
    mut rx: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    commit_rx: oneshot::Receiver<bool>,
) -> Result<(), S3WriterError> {
    let part_size = client.part_size_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(part_size));
    let mut upload_id: Option<String> = None;
    let mut parts: Vec<(u32, String)> = Vec::new();

    while let Some(chunk) = rx.recv().await {
        let mut slice = chunk.as_slice();
        while !slice.is_empty() {
            let space = part_size.saturating_sub(buf.len());
            let take = space.min(slice.len());
            buf.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            if buf.len() >= part_size {
                if let Err(err) =
                    flush_s3_part(&client, &bucket, &key, &mut upload_id, &mut parts, &mut buf)
                        .await
                {
                    abort_if_started(&client, &bucket, &key, upload_id.as_deref()).await;
                    return Err(err);
                }
                // Reserve only AFTER `flush_s3_part` finishes & drops the previous `payload` (`<= 1x part_size` peak).
                buf.reserve(part_size);
            }
        }
    }

    let ok_to_commit = commit_rx.await.unwrap_or(false);
    if !ok_to_commit {
        abort_if_started(&client, &bucket, &key, upload_id.as_deref()).await;
        return Err(S3WriterError::Client(
            "backup pipeline aborted before S3 commit".to_owned(),
        ));
    }

    if let Some(ref uid) = upload_id {
        if !buf.is_empty() {
            let part_num = u32::try_from(parts.len() + 1).map_err(|_| {
                S3WriterError::Client("S3 multipart exceeded u32 part limit".to_owned())
            })?;
            let payload = std::mem::take(&mut *buf);
            match client
                .upload_part(&bucket, &key, uid, part_num, payload)
                .await
            {
                Ok(etag) => parts.push((part_num, etag)),
                Err(err) => {
                    abort_if_started(&client, &bucket, &key, Some(uid.as_str())).await;
                    return Err(err);
                }
            }
        }
        if let Err(err) = client
            .complete_multipart_upload(&bucket, &key, uid, &parts)
            .await
        {
            abort_if_started(&client, &bucket, &key, Some(uid.as_str())).await;
            return Err(err);
        }
        Ok(())
    } else {
        let payload = std::mem::take(&mut *buf);
        client.put_object(&bucket, &key, payload).await
    }
}

async fn flush_s3_part(
    client: &S3WriteOnlyClient,
    bucket: &str,
    key: &str,
    upload_id: &mut Option<String>,
    parts: &mut Vec<(u32, String)>,
    buf: &mut Zeroizing<Vec<u8>>,
) -> Result<(), S3WriterError> {
    if buf.is_empty() {
        return Ok(());
    }
    let uid = match upload_id {
        Some(existing) => existing.clone(),
        None => {
            let created = client.create_multipart_upload(bucket, key).await?;
            *upload_id = Some(created.clone());
            created
        }
    };
    let part_num = u32::try_from(parts.len() + 1)
        .map_err(|_| S3WriterError::Client("S3 multipart exceeded u32 part limit".to_owned()))?;
    let payload = std::mem::take(&mut **buf);
    let etag = client
        .upload_part(bucket, key, &uid, part_num, payload)
        .await?;
    parts.push((part_num, etag));
    Ok(())
}

async fn abort_if_started(
    client: &S3WriteOnlyClient,
    bucket: &str,
    key: &str,
    upload_id: Option<&str>,
) {
    if let Some(uid) = upload_id
        && let Err(err) = client.abort_multipart_upload(bucket, key, uid).await
    {
        tracing::warn!(upload_id = uid, error = %err, "S3 AbortMultipartUpload failed");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rejects_backslash_traversal_and_shares_special_char_key_encoding() {
        assert!(ParsedS3Uri::parse(r"s3://worm-bucket/prefix/..\..\other").is_err());
        assert!(ParsedS3Uri::parse("s3://worm-bucket/prefix/./other").is_err());
        assert!(build_s3_object_url(None, "us-east-1", "worm-bucket", r"a\..\b", false).is_err());
        let special = build_s3_object_url(
            None,
            "us-east-1",
            "worm-bucket",
            "nightly/backup+(1).enc",
            false,
        )
        .unwrap();
        assert_eq!(special.path(), "/nightly/backup%2B%281%29.enc");
    }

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
