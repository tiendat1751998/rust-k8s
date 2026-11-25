//! Write-Only AWS SigV4 S3 async multipart uploader (`PutObject`/`Multipart`) and safe `local_nfs` writer.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use common::{BackupRunId, PolicyId};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Method, Url};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

pub use super::sigv4::{
    ParsedS3Uri, S3WriterError, build_s3_object_url, sign_aws_sigv4,
    validate_local_nfs_artifact_path, validate_local_nfs_dir,
};

pub const DEFAULT_S3_PART_SIZE_BYTES: usize = 5 * 1024 * 1024;
const S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const S3_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_S3_PART_SIZE_BYTES: usize = 1024;
const MAX_S3_ERR_BODY_BYTES: usize = 16 * 1024;
const MAX_S3_XML_BODY_BYTES: usize = 64 * 1024;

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

/// Strictly Write-Only S3 SigV4 client (zero `GetObject`/`DeleteObject` methods).
#[derive(Clone)]
pub struct S3WriteOnlyClient {
    http: Client,
    cfg: S3WriterConfig,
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
        Ok(Self { http, cfg })
    }

    pub const fn part_size_bytes(&self) -> usize {
        if self.cfg.part_size_bytes < MIN_S3_PART_SIZE_BYTES {
            DEFAULT_S3_PART_SIZE_BYTES
        } else {
            self.cfg.part_size_bytes
        }
    }

    fn object_url(&self, bucket: &str, key: &str) -> Result<Url, S3WriterError> {
        #[cfg(feature = "test-support")]
        let allow_http = self.cfg.allow_insecure_http_for_tests;
        #[cfg(not(feature = "test-support"))]
        let allow_http = false;
        build_s3_object_url(
            self.cfg.endpoint_url.as_deref(),
            &self.cfg.region,
            bucket,
            key,
            allow_http,
        )
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
    ) -> Result<(), S3WriterError> {
        let url = self.object_url(bucket, key)?;
        let headers = sign_aws_sigv4(
            &Method::PUT,
            &url,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.expose_secret(),
            self.cfg.secret_access_key.expose_secret(),
            &body,
            &[],
            Utc::now(),
        )?;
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
        let headers = sign_aws_sigv4(
            &Method::POST,
            &url,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.expose_secret(),
            self.cfg.secret_access_key.expose_secret(),
            b"",
            &[],
            Utc::now(),
        )?;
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
        let headers = sign_aws_sigv4(
            &Method::PUT,
            &url,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.expose_secret(),
            self.cfg.secret_access_key.expose_secret(),
            &body,
            &[],
            Utc::now(),
        )?;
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
        let headers = sign_aws_sigv4(
            &Method::POST,
            &url,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.expose_secret(),
            self.cfg.secret_access_key.expose_secret(),
            &body,
            &[(CONTENT_TYPE.as_str(), "application/xml")],
            Utc::now(),
        )?;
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
        let headers = sign_aws_sigv4(
            &Method::DELETE,
            &url,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.expose_secret(),
            self.cfg.secret_access_key.expose_secret(),
            b"",
            &[],
            Utc::now(),
        )?;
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
                // Reserve only AFTER `flush_s3_part` finishes & drops the previous `payload` (`<= 5 MiB` peak).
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

/// Safe atomic `local_nfs` writer staging via `.tmp` file then renaming on completion.
pub struct LocalNfsFileWriter {
    tmp_path: PathBuf,
    final_path: PathBuf,
    inner: Option<BufWriter<File>>,
}

impl LocalNfsFileWriter {
    pub fn create(dest_dir: &Path, policy_id: PolicyId, run_id: BackupRunId) -> io::Result<Self> {
        fs::create_dir_all(dest_dir)?;
        let final_path = dest_dir.join(format!("{policy_id}_{run_id}.k8sbk"));
        let tmp_path = dest_dir.join(format!(".{policy_id}_{run_id}.k8sbk.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path)?;
        Ok(Self {
            tmp_path,
            final_path,
            inner: Some(BufWriter::with_capacity(64 * 1024, file)),
        })
    }

    pub fn finish(mut self) -> io::Result<PathBuf> {
        if let Some(mut bw) = self.inner.take() {
            bw.flush()?;
            let file = bw.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
        }
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.final_path.clone())
    }
}

impl Drop for LocalNfsFileWriter {
    fn drop(&mut self) {
        if self.inner.is_some() {
            self.inner.take();
            if let Err(err) = fs::remove_file(&self.tmp_path) {
                tracing::debug!(
                    path = %self.tmp_path.display(),
                    error = %err,
                    "cleanup temp backup file failed"
                );
            }
        }
    }
}

impl Write for LocalNfsFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(ref mut bw) = self.inner else {
            return Err(io::Error::other("writer already finalized"));
        };
        bw.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(ref mut bw) = self.inner else {
            return Ok(());
        };
        bw.flush()
    }
}
