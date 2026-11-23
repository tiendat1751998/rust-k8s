//! Write-Only AWS SigV4 S3 multipart uploader (`PutObject`/`Multipart`) and safe `local_nfs` writer.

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
use zeroize::Zeroizing;

pub use super::sigv4::{
    ParsedS3Uri, S3WriterError, build_s3_object_url, sign_aws_sigv4,
    validate_local_nfs_artifact_path, validate_local_nfs_dir,
};

pub const DEFAULT_S3_PART_SIZE_BYTES: usize = 5 * 1024 * 1024;
const S3_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_S3_PART_SIZE_BYTES: usize = 1024;

#[derive(Clone)]
pub struct S3WriterConfig {
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub part_size_bytes: usize,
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
            .redirect(reqwest::redirect::Policy::none())
            .timeout(S3_HTTP_TIMEOUT)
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
        build_s3_object_url(
            self.cfg.endpoint_url.as_deref(),
            &self.cfg.region,
            bucket,
            key,
            self.cfg.allow_insecure_http_for_tests,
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

async fn ensure_s3_success(resp: reqwest::Response) -> Result<String, S3WriterError> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status.is_success() {
        Ok(text)
    } else {
        Err(S3WriterError::HttpStatus {
            status: status.as_u16(),
            body: text.chars().take(512).collect(),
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

/// Bounded streaming `std::io::Write` sink flushing encrypted chunks directly to S3 multipart/PutObject.
pub struct S3PartWriter {
    client: S3WriteOnlyClient,
    handle: tokio::runtime::Handle,
    bucket: String,
    key: String,
    part_size: usize,
    buf: Zeroizing<Vec<u8>>,
    upload_id: Option<String>,
    parts: Vec<(u32, String)>,
}

impl S3PartWriter {
    pub fn new(
        client: S3WriteOnlyClient,
        handle: tokio::runtime::Handle,
        bucket: String,
        key: String,
    ) -> Self {
        let part_size = client.part_size_bytes();
        Self {
            client,
            handle,
            bucket,
            key,
            part_size,
            buf: Zeroizing::new(Vec::with_capacity(part_size)),
            upload_id: None,
            parts: Vec::new(),
        }
    }

    fn upload_buffered_part(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let upload_id = match self.upload_id.clone() {
            Some(id) => id,
            None => {
                let id = self
                    .handle
                    .block_on(self.client.create_multipart_upload(&self.bucket, &self.key))
                    .map_err(io::Error::other)?;
                self.upload_id = Some(id.clone());
                id
            }
        };
        let part_num = u32::try_from(self.parts.len() + 1)
            .map_err(|_| io::Error::other("S3 multipart exceeded u32 part limit"))?;
        let payload = std::mem::take(&mut *self.buf);
        self.buf.reserve(self.part_size);
        let etag = match self.handle.block_on(self.client.upload_part(
            &self.bucket,
            &self.key,
            &upload_id,
            part_num,
            payload,
        )) {
            Ok(e) => e,
            Err(err) => {
                self.abort_upload_best_effort(&upload_id);
                return Err(io::Error::other(err));
            }
        };
        self.parts.push((part_num, etag));
        Ok(())
    }

    pub fn finish(mut self) -> Result<(), S3WriterError> {
        if let Some(ref upload_id) = self.upload_id.clone() {
            if !self.buf.is_empty()
                && let Err(err) = self.upload_buffered_part()
            {
                self.abort_upload_best_effort(upload_id);
                return Err(S3WriterError::Client(err.to_string()));
            }
            if let Err(err) = self.handle.block_on(self.client.complete_multipart_upload(
                &self.bucket,
                &self.key,
                upload_id,
                &self.parts,
            )) {
                self.abort_upload_best_effort(upload_id);
                return Err(err);
            }
            Ok(())
        } else {
            let payload = std::mem::take(&mut *self.buf);
            self.handle
                .block_on(self.client.put_object(&self.bucket, &self.key, payload))
        }
    }

    pub fn abort_if_started(&mut self) {
        if let Some(upload_id) = self.upload_id.take() {
            self.abort_upload_best_effort(&upload_id);
        }
    }

    fn abort_upload_best_effort(&self, upload_id: &str) {
        if let Err(err) = self.handle.block_on(self.client.abort_multipart_upload(
            &self.bucket,
            &self.key,
            upload_id,
        )) {
            tracing::warn!(upload_id, error = %err, "S3 AbortMultipartUpload failed");
        }
    }
}

impl Write for S3PartWriter {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let total = src.len();
        while !src.is_empty() {
            let space = self.part_size.saturating_sub(self.buf.len());
            if space == 0 {
                self.upload_buffered_part()?;
                continue;
            }
            let take = space.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() >= self.part_size {
                self.upload_buffered_part()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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
                tracing::debug!(path = %self.tmp_path.display(), error = %err, "cleanup temp backup file failed");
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
