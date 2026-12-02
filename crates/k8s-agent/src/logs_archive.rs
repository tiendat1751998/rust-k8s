//! S3 cold log archive shipper (`Semaphore(1)`, `InStreamRedactor` pre-upload, `<= 16 MiB` line-boundary chunking, SSRF-pinned SigV4 PUT, bounded shipped-ledger).

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{
    ErrorCode, InStreamRedactor, LogArchiveCodec, LogArchiveManifestFrame,
    MAX_ARCHIVE_INFLATE_BYTES, NodeId, SigV4Credentials, WorkspaceId, compress_log_archive_gzip,
    parse_s3_uri_parts, sha256_hex, validate_archive_object_key_for_node_with_prefix,
};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Method, Url};
use secrecy::ExposeSecret;
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc};

use crate::backup::aws_creds::AwsCredentialProvider;
use crate::backup::s3_writer::{S3WriterConfig, build_s3_object_url, sign_aws_sigv4_with_creds};
use crate::config::LogArchiveAgentConfig;
use crate::logs_ring::parse_log_line_meta;
use crate::logs_rotated::{
    RotatedReadError, RotatedSegment, discover_rotated_segments, stream_redacted_lines,
};
use crate::logs_watcher::LogSourceSpec;

pub const MAX_SHIPPED_LEDGER_ENTRIES: usize = 2048;
pub const CHUNK_SOFT_TARGET_BYTES: usize = 15 * 1024 * 1024;
const MAX_SEGMENT_INFLATE_BYTES: usize = 128 * 1024 * 1024;
const ARCHIVE_SEGMENT_DEADLINE: Duration = Duration::from_secs(45);
const S3_PUT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const S3_PUT_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Error)]
pub enum ArchiveShipError {
    #[error("invalid archive input: {0}")]
    InvalidInput(String),
    #[error("archive shipping forbidden by security policy: {0}")]
    Forbidden(String),
    #[error("archive S3 upload failed: {0}")]
    Transport(String),
}

impl ArchiveShipError {
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_) => ErrorCode::InvalidInput,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::Transport(_) => ErrorCode::InternalError,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShippedChunkKey {
    pub canonical_path: PathBuf,
    pub len: u64,
    pub modified_epoch_secs: i64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ShippedSegmentKey {
    canonical_path: PathBuf,
    len: u64,
    modified_epoch_secs: i64,
}

/// Bounded (`<= 2048` entries) idempotency ledger tracking uploaded cold log chunks and segments.
#[derive(Debug, Default)]
pub struct ShippedLedger {
    chunks: VecDeque<ShippedChunkKey>,
    chunk_set: HashSet<ShippedChunkKey>,
    segments: VecDeque<ShippedSegmentKey>,
    segment_set: HashSet<ShippedSegmentKey>,
}

impl ShippedLedger {
    pub fn is_segment_complete(&self, seg: &RotatedSegment) -> bool {
        let key = ShippedSegmentKey {
            canonical_path: seg.path.clone(),
            len: seg.compressed_bytes,
            modified_epoch_secs: seg.modified_epoch_secs,
        };
        self.segment_set.contains(&key)
    }

    pub fn has_chunk(&self, seg: &RotatedSegment, chunk_sha256: &str) -> bool {
        let key = ShippedChunkKey {
            canonical_path: seg.path.clone(),
            len: seg.compressed_bytes,
            modified_epoch_secs: seg.modified_epoch_secs,
            sha256_hex: chunk_sha256.to_owned(),
        };
        self.chunk_set.contains(&key)
    }

    pub fn record_chunk(&mut self, seg: &RotatedSegment, chunk_sha256: String) {
        let key = ShippedChunkKey {
            canonical_path: seg.path.clone(),
            len: seg.compressed_bytes,
            modified_epoch_secs: seg.modified_epoch_secs,
            sha256_hex: chunk_sha256,
        };
        if !self.chunk_set.insert(key.clone()) {
            return;
        }
        self.chunks.push_back(key);
        while self.chunks.len() > MAX_SHIPPED_LEDGER_ENTRIES {
            if let Some(evicted) = self.chunks.pop_front() {
                self.chunk_set.remove(&evicted);
            }
        }
    }

    pub fn mark_segment_complete(&mut self, seg: &RotatedSegment) {
        let key = ShippedSegmentKey {
            canonical_path: seg.path.clone(),
            len: seg.compressed_bytes,
            modified_epoch_secs: seg.modified_epoch_secs,
        };
        if !self.segment_set.insert(key.clone()) {
            return;
        }
        self.segments.push_back(key);
        while self.segments.len() > MAX_SHIPPED_LEDGER_ENTRIES {
            if let Some(evicted) = self.segments.pop_front() {
                self.segment_set.remove(&evicted);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }
}

pub struct ShipLogArchivesContext<'a> {
    pub workspace_id: WorkspaceId,
    pub node_id: Option<NodeId>,
    pub log_sources: &'a [LogSourceSpec],
    pub allowed_log_roots: &'a [PathBuf],
    pub s3_uri_override: Option<&'a str>,
    pub archive_cfg: &'a LogArchiveAgentConfig,
    pub s3_writer: Option<&'a S3WriterConfig>,
    pub aws_creds: Option<&'a Arc<AwsCredentialProvider>>,
    pub sem: &'a Arc<Semaphore>,
    pub ledger: &'a Arc<Mutex<ShippedLedger>>,
}

struct PreparedChunk {
    chunk_idx: u32,
    min_ts: DateTime<Utc>,
    max_ts: DateTime<Utc>,
    line_count: u64,
    raw_bytes: u64,
    compressed_bytes: u64,
    sha256_hex: String,
    gzip_bytes: Vec<u8>,
}

/// Scrubs closed rotated segments through `InStreamRedactor`, splits at `<= 16 MiB` newline boundaries, and ships via SSRF-pinned SigV4 PUT.
pub async fn ship_closed_rotated_archives(
    ctx: ShipLogArchivesContext<'_>,
) -> Result<Vec<LogArchiveManifestFrame>, ArchiveShipError> {
    let node_id = ctx.node_id.ok_or_else(|| {
        ArchiveShipError::InvalidInput(
            "agent node_id is unavailable until tunnel handshake or mTLS enrollment completes"
                .to_owned(),
        )
    })?;

    let raw_s3_uri = ctx
        .s3_uri_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(ctx.archive_cfg.s3_uri.as_deref())
        .ok_or_else(|| {
            ArchiveShipError::InvalidInput(
                "S3 cold archive URI is not configured (pass s3_uri or set AGENT_LOG_ARCHIVE_S3_URI)"
                    .to_owned(),
            )
        })?;

    let (bucket, prefix) = parse_s3_uri_parts(raw_s3_uri, false)
        .map_err(|msg| ArchiveShipError::InvalidInput(msg.to_owned()))?;
    let clean_prefix = prefix.trim().trim_matches('/').to_owned();

    let region = ctx
        .archive_cfg
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ctx.s3_writer
                .map(|sw| sw.region.trim())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            ArchiveShipError::InvalidInput(
                "AGENT_LOG_ARCHIVE_REGION or AWS_REGION is required for SigV4 log archive shipping"
                    .to_owned(),
            )
        })?
        .to_owned();

    let endpoint_url = ctx
        .archive_cfg
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ctx.s3_writer
                .and_then(|sw| sw.endpoint_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(ToOwned::to_owned);

    #[cfg(any(test, feature = "test-support"))]
    let allow_http = {
        let cfg_http = ctx.archive_cfg.allow_insecure_http_for_tests;
        #[cfg(feature = "test-support")]
        let sw_http = ctx
            .s3_writer
            .is_some_and(|sw| sw.allow_insecure_http_for_tests);
        #[cfg(not(feature = "test-support"))]
        let sw_http = false;
        cfg_http || sw_http
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let allow_http = false;

    let _permit = Arc::clone(ctx.sem)
        .acquire_owned()
        .await
        .map_err(|_| ArchiveShipError::Transport("archive semaphore closed".to_owned()))?;

    let creds = resolve_s3_credentials(ctx.aws_creds, ctx.s3_writer).await?;

    let probe_url = build_s3_object_url(
        endpoint_url.as_deref(),
        &region,
        &bucket,
        "probe.log.gz",
        allow_http,
    )
    .map_err(|err| ArchiveShipError::InvalidInput(err.to_string()))?;
    let http_client = build_ssrf_pinned_put_client(probe_url.as_str(), allow_http).await?;

    let mut manifests = Vec::new();
    for spec in ctx.log_sources {
        let segments = discover_rotated_segments(&spec.path, ctx.allowed_log_roots, true);
        for seg in segments {
            let already_done = {
                let guard = ctx
                    .ledger
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.is_segment_complete(&seg)
            };
            if already_done {
                continue;
            }

            let shipped_for_seg = ship_single_segment(
                &http_client,
                &creds,
                &region,
                endpoint_url.as_deref(),
                allow_http,
                ctx.workspace_id,
                node_id,
                &spec.source,
                &bucket,
                &clean_prefix,
                &seg,
                ctx.allowed_log_roots,
                ctx.ledger,
            )
            .await?;
            manifests.extend(shipped_for_seg);
        }
    }

    Ok(manifests)
}

#[allow(clippy::too_many_arguments)]
async fn ship_single_segment(
    http_client: &Client,
    creds: &SigV4Credentials,
    region: &str,
    endpoint_url: Option<&str>,
    allow_http: bool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    source: &str,
    bucket: &str,
    clean_prefix: &str,
    seg: &RotatedSegment,
    allowed_roots: &[PathBuf],
    ledger: &Arc<Mutex<ShippedLedger>>,
) -> Result<Vec<LogArchiveManifestFrame>, ArchiveShipError> {
    let seg_owned = seg.clone();
    let roots_owned = allowed_roots.to_vec();
    let (tx, mut rx) = mpsc::channel::<PreparedChunk>(1);
    let prep_handle =
        tokio::task::spawn_blocking(move || stream_and_chunk_segment(&seg_owned, &roots_owned, tx));

    let mut manifests = Vec::new();
    while let Some(chunk) = rx.recv().await {
        let already_uploaded = {
            let guard = ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.has_chunk(seg, &chunk.sha256_hex)
        };
        if already_uploaded {
            continue;
        }

        let min_epoch = chunk.min_ts.timestamp();
        let max_epoch = chunk.max_ts.timestamp().max(min_epoch);
        let sha_short = &chunk.sha256_hex[..12.min(chunk.sha256_hex.len())];
        let file_name = format!(
            "{min_epoch}-{max_epoch}-{}-{sha_short}.log.gz",
            chunk.chunk_idx
        );
        let object_key = if clean_prefix.is_empty() {
            format!("{workspace_id}/{node_id}/{file_name}")
        } else {
            format!("{clean_prefix}/{workspace_id}/{node_id}/{file_name}")
        };

        validate_archive_object_key_for_node_with_prefix(
            workspace_id,
            node_id,
            clean_prefix,
            &object_key,
        )
        .map_err(|err| ArchiveShipError::InvalidInput(err.to_string()))?;

        let manifest = LogArchiveManifestFrame {
            source: source.to_owned(),
            bucket: bucket.to_owned(),
            object_key: object_key.clone(),
            codec: LogArchiveCodec::Gzip,
            min_ts: chunk.min_ts,
            max_ts: chunk.max_ts,
            line_count: chunk.line_count,
            raw_bytes: chunk.raw_bytes,
            compressed_bytes: chunk.compressed_bytes,
            sha256_hex: chunk.sha256_hex.clone(),
        };
        manifest
            .validate()
            .map_err(|err| ArchiveShipError::InvalidInput(err.to_string()))?;

        let put_url = build_s3_object_url(endpoint_url, region, bucket, &object_key, allow_http)
            .map_err(|err| ArchiveShipError::InvalidInput(err.to_string()))?;
        let headers = sign_aws_sigv4_with_creds(
            &Method::PUT,
            &put_url,
            region,
            "s3",
            creds,
            &chunk.gzip_bytes,
            &[],
            Utc::now(),
        )
        .map_err(|err| {
            ArchiveShipError::Transport(InStreamRedactor::redact_str(&err.to_string()))
        })?;

        let resp = http_client
            .put(put_url)
            .headers(headers)
            .header(CONTENT_TYPE, "application/gzip")
            .body(chunk.gzip_bytes)
            .send()
            .await
            .map_err(|err| {
                ArchiveShipError::Transport(format!(
                    "S3 PUT failed: {}",
                    InStreamRedactor::redact_str(&err.to_string())
                ))
            })?;
        if !resp.status().is_success() {
            return Err(ArchiveShipError::Transport(format!(
                "S3 PUT returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        {
            let mut guard = ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.record_chunk(seg, chunk.sha256_hex);
        }
        manifests.push(manifest);
    }

    match prep_handle.await {
        Ok(Ok(())) => {
            let mut guard = ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.mark_segment_complete(seg);
            Ok(manifests)
        }
        Ok(Err(err)) => Err(err),
        Err(join_err) => Err(ArchiveShipError::Transport(format!(
            "archive chunker task failed: {join_err}"
        ))),
    }
}

fn stream_and_chunk_segment(
    seg: &RotatedSegment,
    allowed_roots: &[PathBuf],
    tx: mpsc::Sender<PreparedChunk>,
) -> Result<(), ArchiveShipError> {
    let fallback_ts = DateTime::from_timestamp(seg.modified_epoch_secs, 0).unwrap_or_else(Utc::now);
    let mut total_inflated = 0usize;
    let deadline = Instant::now() + ARCHIVE_SEGMENT_DEADLINE;

    let mut chunk_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk_idx = 0u32;
    let mut line_count = 0u64;
    let mut min_ts: Option<DateTime<Utc>> = None;
    let mut max_ts: Option<DateTime<Utc>> = None;
    let mut send_err: Option<ArchiveShipError> = None;

    let res = stream_redacted_lines(
        seg,
        allowed_roots,
        &mut total_inflated,
        MAX_SEGMENT_INFLATE_BYTES,
        deadline,
        |line| {
            let raw = truncate_utf8_bytes(line.as_bytes(), MAX_ARCHIVE_INFLATE_BYTES - 1);
            let need = raw.len() + 1;
            if !chunk_buf.is_empty()
                && (chunk_buf.len().saturating_add(need) > CHUNK_SOFT_TARGET_BYTES
                    || chunk_buf.len().saturating_add(need) > MAX_ARCHIVE_INFLATE_BYTES)
            {
                if let Err(err) = flush_prepared_chunk(
                    &tx,
                    chunk_idx,
                    &mut chunk_buf,
                    line_count,
                    min_ts,
                    max_ts,
                    fallback_ts,
                ) {
                    send_err = Some(err);
                    return false;
                }
                chunk_idx = chunk_idx.saturating_add(1);
                line_count = 0;
                min_ts = None;
                max_ts = None;
            }

            let ts = parse_log_line_meta(line, fallback_ts).0;
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
            chunk_buf.extend_from_slice(raw);
            chunk_buf.push(b'\n');
            line_count = line_count.saturating_add(1);
            true
        },
    );

    if let Some(err) = send_err {
        return Err(err);
    }
    res.map_err(|err| match err {
        RotatedReadError::Forbidden(msg) => ArchiveShipError::Forbidden(msg),
        RotatedReadError::BombExceeded(_) | RotatedReadError::CorruptStream(_) => {
            ArchiveShipError::InvalidInput(err.to_string())
        }
        RotatedReadError::DeadlineExceeded | RotatedReadError::Io(_) => {
            ArchiveShipError::Transport(err.to_string())
        }
    })?;

    if !chunk_buf.is_empty() {
        flush_prepared_chunk(
            &tx,
            chunk_idx,
            &mut chunk_buf,
            line_count,
            min_ts,
            max_ts,
            fallback_ts,
        )?;
    }
    Ok(())
}

fn flush_prepared_chunk(
    tx: &mpsc::Sender<PreparedChunk>,
    chunk_idx: u32,
    chunk_buf: &mut Vec<u8>,
    line_count: u64,
    min_ts: Option<DateTime<Utc>>,
    max_ts: Option<DateTime<Utc>>,
    fallback_ts: DateTime<Utc>,
) -> Result<(), ArchiveShipError> {
    let raw_bytes = chunk_buf.len() as u64;
    let gzip_bytes = compress_log_archive_gzip(chunk_buf)
        .map_err(|err| ArchiveShipError::Transport(err.to_string()))?;
    chunk_buf.clear();
    let compressed_bytes = gzip_bytes.len() as u64;
    let sha = sha256_hex(&gzip_bytes);
    let lo = min_ts.unwrap_or(fallback_ts);
    let hi = max_ts.unwrap_or(lo).max(lo);
    tx.blocking_send(PreparedChunk {
        chunk_idx,
        min_ts: lo,
        max_ts: hi,
        line_count: line_count.max(1),
        raw_bytes,
        compressed_bytes,
        sha256_hex: sha,
        gzip_bytes,
    })
    .map_err(|_| ArchiveShipError::Transport("archive uploader channel closed".to_owned()))
}

fn truncate_utf8_bytes(bytes: &[u8], max_len: usize) -> &[u8] {
    if bytes.len() <= max_len {
        return bytes;
    }
    let mut end = max_len;
    while end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    &bytes[..end]
}

async fn resolve_s3_credentials(
    aws_creds: Option<&Arc<AwsCredentialProvider>>,
    s3_writer: Option<&S3WriterConfig>,
) -> Result<SigV4Credentials, ArchiveShipError> {
    if let Some(provider) = aws_creds {
        let creds = provider.resolve_credentials().await.map_err(|err| {
            ArchiveShipError::InvalidInput(format!("AWS credentials error: {err}"))
        })?;
        return Ok(creds);
    }
    if let Some(sw) = s3_writer {
        return Ok(SigV4Credentials {
            access_key_id: sw.access_key_id.expose_secret().to_owned(),
            secret_access_key: secrecy::SecretString::from(
                sw.secret_access_key.expose_secret().to_owned(),
            ),
            session_token: None,
        });
    }
    Err(ArchiveShipError::InvalidInput(
        "AWS credentials are not configured for S3 log archive shipping".to_owned(),
    ))
}

async fn build_ssrf_pinned_put_client(
    raw_url: &str,
    _allow_http_loopback_for_test: bool,
) -> Result<Client, ArchiveShipError> {
    #[cfg(any(test, feature = "test-support"))]
    let validated = if _allow_http_loopback_for_test && raw_url.starts_with("http://") {
        common::validate_url_allowing_http_loopback_for_test(raw_url, None, &[]).map_err(|err| {
            ArchiveShipError::Forbidden(format!("SSRF guard rejected S3 URL: {err}"))
        })?
    } else {
        common::validate_https_url_and_port(raw_url, None).map_err(|err| {
            ArchiveShipError::Forbidden(format!("SSRF guard rejected S3 URL: {err}"))
        })?
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let validated = common::validate_https_url_and_port(raw_url, None)
        .map_err(|err| ArchiveShipError::Forbidden(format!("SSRF guard rejected S3 URL: {err}")))?;

    let resolved: Vec<SocketAddr> =
        tokio::net::lookup_host((validated.host.as_str(), validated.port))
            .await
            .map_err(|err| ArchiveShipError::Transport(format!("S3 DNS lookup failed: {err}")))?
            .collect();
    if resolved.is_empty() {
        return Err(ArchiveShipError::Forbidden(
            "S3 endpoint DNS resolved to zero addresses".to_owned(),
        ));
    }

    for addr in &resolved {
        #[cfg(any(test, feature = "test-support"))]
        let blocked = if _allow_http_loopback_for_test && validated.url.scheme() == "http" {
            common::is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), &[])
        } else {
            common::is_ssrf_blocked_ip(addr.ip(), &[])
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let blocked = common::is_ssrf_blocked_ip(addr.ip(), &[]);
        if blocked {
            return Err(ArchiveShipError::Forbidden(format!(
                "SSRF guard blocked S3 address {}",
                addr.ip()
            )));
        }
    }

    let _parsed: Url = validated.url;
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&validated.host, &resolved)
        .connect_timeout(S3_PUT_CONNECT_TIMEOUT)
        .timeout(S3_PUT_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| ArchiveShipError::Transport(format!("HTTP client build failed: {err}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::logs_rotated::RotatedCompression;

    #[test]
    fn shipped_ledger_evicts_oldest_above_2048() {
        let mut ledger = ShippedLedger::default();
        for idx in 0..=2100usize {
            let seg = RotatedSegment {
                path: PathBuf::from(format!("/var/log/app.{idx}.gz")),
                compressed_bytes: 100 + idx as u64,
                modified_epoch_secs: 1_700_000_000 + idx as i64,
                compression: RotatedCompression::Gzip,
            };
            ledger.record_chunk(&seg, format!("{idx:064x}"));
            ledger.mark_segment_complete(&seg);
        }
        assert_eq!(ledger.len(), MAX_SHIPPED_LEDGER_ENTRIES);
        assert_eq!(ledger.segments.len(), MAX_SHIPPED_LEDGER_ENTRIES);
    }
}
