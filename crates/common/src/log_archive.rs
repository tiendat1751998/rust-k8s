//! Shared cold log archive wire contracts, `{workspace_id}/{node_id}/` prefix validation,
//! and `16 MiB` bounded `.gz` / RFC 8878 `.zst` decompression codecs.

use core::fmt;
use core::str::FromStr;
use std::io::{Read as _, Write as _};

use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{NodeId, WorkspaceId};
use crate::s3::{validate_s3_bucket, validate_s3_key};

pub const MAX_ARCHIVE_INFLATE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ARCHIVE_OBJECT_KEY_BYTES: usize = 1024;
pub const MAX_LOG_SOURCE_BYTES: usize = 512;

const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;
const ZSTD_MAX_BLOCK_BYTES: usize = 128 * 1024;
const DECOMPRESS_CHUNK_BYTES: usize = 8 * 1024;

/// Active and rotated segment byte summary reported per discovered host log source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSourceInfoDto {
    pub path: String,
    pub active_bytes: u64,
    pub rotated_segments: u32,
    pub rotated_bytes: u64,
}

/// Supported compression codecs for S3 cold log archive segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogArchiveCodec {
    Gzip,
    Zstd,
}

impl LogArchiveCodec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gzip" | "gz" => Ok(Self::Gzip),
            "zstd" | "zst" => Ok(Self::Zstd),
            other => Err(DomainError::InvalidInput(format!(
                "invalid log archive codec '{other}'; expected gzip or zstd"
            ))),
        }
    }
}

impl fmt::Display for LogArchiveCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogArchiveCodec {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for LogArchiveCodec {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for LogArchiveCodec {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Cold log archive manifest emitted over `FrameKind::LogArchiveManifest = 9` or `ShipLogArchives`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogArchiveManifestFrame {
    pub source: String,
    pub bucket: String,
    pub object_key: String,
    pub codec: LogArchiveCodec,
    pub min_ts: DateTime<Utc>,
    pub max_ts: DateTime<Utc>,
    pub line_count: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub sha256_hex: String,
}

impl LogArchiveManifestFrame {
    /// Validates manifest field sizes, S3 bucket/key rules, timestamp ordering, and SHA-256 hex digest.
    pub fn validate(&self) -> Result<(), DomainError> {
        let trimmed_source = self.source.trim();
        let source_chars = trimmed_source.chars().count();
        if !(1..=MAX_LOG_SOURCE_BYTES).contains(&source_chars)
            || self.source.contains('\0')
            || self.source.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "log archive source must be 1..=512 printable characters".to_owned(),
            ));
        }

        validate_s3_bucket(&self.bucket)
            .map_err(|msg| DomainError::InvalidInput(msg.to_owned()))?;

        if self.object_key.len() > MAX_ARCHIVE_OBJECT_KEY_BYTES || self.object_key.starts_with('/')
        {
            return Err(DomainError::InvalidInput(
                "log archive object_key must be 1..=1024 bytes without leading '/'".to_owned(),
            ));
        }
        let clean_key = validate_s3_key(&self.object_key, true)
            .map_err(|msg| DomainError::InvalidInput(msg.to_owned()))?;
        if clean_key != self.object_key {
            return Err(DomainError::InvalidInput(
                "log archive object_key must not contain leading or trailing '/'".to_owned(),
            ));
        }

        if self.max_ts < self.min_ts {
            return Err(DomainError::InvalidInput(
                "log archive max_ts must be >= min_ts".to_owned(),
            ));
        }

        if i64::try_from(self.line_count).is_err()
            || i64::try_from(self.raw_bytes).is_err()
            || i64::try_from(self.compressed_bytes).is_err()
        {
            return Err(DomainError::InvalidInput(
                "log archive byte or line counts exceed BIGINT range".to_owned(),
            ));
        }

        let sha = self.sha256_hex.trim();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DomainError::InvalidInput(
                "log archive sha256_hex must be 64 hexadecimal characters".to_owned(),
            ));
        }

        Ok(())
    }
}

/// Ensures an S3 archive `object_key` is strictly scoped under `{workspace_id}/{node_id}/`.
pub fn validate_archive_object_key_for_node(
    workspace_id: WorkspaceId,
    node_id: NodeId,
    object_key: &str,
) -> Result<(), DomainError> {
    if object_key.len() > MAX_ARCHIVE_OBJECT_KEY_BYTES || object_key.starts_with('/') {
        return Err(DomainError::InvalidInput(
            "log archive object_key must be 1..=1024 bytes without leading '/'".to_owned(),
        ));
    }
    let clean = validate_s3_key(object_key, true)
        .map_err(|msg| DomainError::InvalidInput(msg.to_owned()))?;
    if clean != object_key {
        return Err(DomainError::InvalidInput(
            "log archive object_key must not contain leading or trailing '/'".to_owned(),
        ));
    }
    let required_prefix = format!("{workspace_id}/{node_id}/");
    if !object_key.starts_with(&required_prefix) || object_key.len() <= required_prefix.len() {
        return Err(DomainError::Forbidden(format!(
            "log archive object_key must reside strictly under '{required_prefix}'"
        )));
    }
    Ok(())
}

/// Compresses raw log bytes using pure-Rust `flate2` (`rust_backend`).
pub fn compress_log_archive_gzip(input: &[u8]) -> Result<Vec<u8>, DomainError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(input)
        .map_err(|err| DomainError::Internal(format!("gzip compress write failed: {err}")))?;
    encoder
        .finish()
        .map_err(|err| DomainError::Internal(format!("gzip compress finish failed: {err}")))
}

/// Compresses raw log bytes into a valid pure-Rust RFC 8878 Zstd frame using Raw & RLE blocks.
pub fn compress_log_archive_zstd_rle(input: &[u8]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::with_capacity(input.len().min(MAX_ARCHIVE_INFLATE_BYTES) + 32);
    out.extend_from_slice(&ZSTD_FRAME_MAGIC.to_le_bytes());

    let len_u64 = input.len() as u64;
    if len_u64 <= 255 {
        // Single_Segment_Flag=1, FCS_Flag=0 -> 1-byte Frame_Content_Size
        out.push(0x20);
        out.push(len_u64 as u8);
    } else if len_u64 <= 65_791 {
        // Single_Segment_Flag=1, FCS_Flag=1 -> 2-byte Frame_Content_Size - 256
        out.push(0x60);
        out.extend_from_slice(&((len_u64 - 256) as u16).to_le_bytes());
    } else if let Ok(len_u32) = u32::try_from(len_u64) {
        // Single_Segment_Flag=1, FCS_Flag=2 -> 4-byte Frame_Content_Size
        out.push(0xA0);
        out.extend_from_slice(&len_u32.to_le_bytes());
    } else {
        // Single_Segment_Flag=1, FCS_Flag=3 -> 8-byte Frame_Content_Size
        out.push(0xE0);
        out.extend_from_slice(&len_u64.to_le_bytes());
    }

    if input.is_empty() {
        // Empty Raw_Block with Last_Block=1
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return Ok(out);
    }

    let mut pos = 0usize;
    while pos < input.len() {
        let b = input[pos];
        let mut run = 1usize;
        while pos + run < input.len() && run < ZSTD_MAX_BLOCK_BYTES && input[pos + run] == b {
            run += 1;
        }
        if run >= 12 {
            let is_last = pos + run == input.len();
            write_zstd_block_header(&mut out, is_last, 1, run)?;
            out.push(b);
            pos += run;
            continue;
        }

        let lit_start = pos;
        let mut lit_len = 0usize;
        while pos + lit_len < input.len() && lit_len < ZSTD_MAX_BLOCK_BYTES {
            let cur = input[pos + lit_len];
            let mut next_run = 1usize;
            while pos + lit_len + next_run < input.len()
                && next_run < 12
                && input[pos + lit_len + next_run] == cur
            {
                next_run += 1;
            }
            if next_run >= 12 && lit_len > 0 {
                break;
            }
            lit_len += 1;
        }
        let is_last = pos + lit_len == input.len();
        write_zstd_block_header(&mut out, is_last, 0, lit_len)?;
        out.extend_from_slice(&input[lit_start..lit_start + lit_len]);
        pos += lit_len;
    }

    Ok(out)
}

fn write_zstd_block_header(
    out: &mut Vec<u8>,
    is_last: bool,
    block_type: u32,
    block_size: usize,
) -> Result<(), DomainError> {
    let size_u32 = u32::try_from(block_size)
        .ok()
        .filter(|&sz| sz <= ZSTD_MAX_BLOCK_BYTES as u32)
        .ok_or_else(|| DomainError::InvalidInput("zstd block exceeds 128 KiB limit".to_owned()))?;
    let hdr = u32::from(is_last) | (block_type << 1) | (size_u32 << 3);
    out.extend_from_slice(&hdr.to_le_bytes()[..3]);
    Ok(())
}

/// Decompresses `.gz` or `.zst` bytes while strictly capping output BEFORE allocating beyond `max_inflated_bytes` (`<= 16 MiB`).
pub fn decompress_log_archive_bounded(
    bytes: &[u8],
    codec: LogArchiveCodec,
    max_inflated_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let cap = max_inflated_bytes.min(MAX_ARCHIVE_INFLATE_BYTES);
    match codec {
        LogArchiveCodec::Gzip => decompress_gzip_bounded(bytes, cap),
        LogArchiveCodec::Zstd => decompress_zstd_bounded(bytes, cap),
    }
}

fn decompress_gzip_bounded(
    bytes: &[u8],
    max_inflated_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    if bytes.len() < 2 || bytes[0] != 0x1F || bytes[1] != 0x8B {
        return Err(DomainError::InvalidInput(
            "invalid gzip header in cold log archive".to_owned(),
        ));
    }

    let mut decoder = MultiGzDecoder::new(bytes);
    let mut out = Vec::with_capacity(bytes.len().min(max_inflated_bytes).min(64 * 1024));
    let mut chunk = [0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|err| DomainError::InvalidInput(format!("corrupt gzip archive: {err}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_inflated_bytes {
            return Err(DomainError::InvalidInput(format!(
                "gzip archive decompressed payload exceeds {max_inflated_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn decompress_zstd_bounded(
    bytes: &[u8],
    max_inflated_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    if bytes.len() < 4 {
        return Err(DomainError::InvalidInput(
            "zstd archive shorter than 4-byte magic".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len().min(max_inflated_bytes).min(64 * 1024));
    let mut pos = 0usize;

    while pos < bytes.len() {
        let magic_bytes = bytes
            .get(pos..pos + 4)
            .ok_or_else(|| DomainError::InvalidInput("truncated zstd frame magic".to_owned()))?;
        let magic = u32::from_le_bytes([
            magic_bytes[0],
            magic_bytes[1],
            magic_bytes[2],
            magic_bytes[3],
        ]);
        if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let len_bytes = bytes.get(pos + 4..pos + 8).ok_or_else(|| {
                DomainError::InvalidInput("truncated zstd skippable frame size".to_owned())
            })?;
            let skip_len =
                u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]])
                    as usize;
            let next_pos = pos
                .checked_add(8)
                .and_then(|p| p.checked_add(skip_len))
                .filter(|&p| p <= bytes.len())
                .ok_or_else(|| {
                    DomainError::InvalidInput("zstd skippable frame extends past EOF".to_owned())
                })?;
            pos = next_pos;
            continue;
        }

        if magic != ZSTD_FRAME_MAGIC {
            return Err(DomainError::InvalidInput(
                "invalid zstd frame magic number".to_owned(),
            ));
        }
        let frame_start = pos;
        pos += 4;

        let fhd = *bytes.get(pos).ok_or_else(|| {
            DomainError::InvalidInput("truncated zstd frame header descriptor".to_owned())
        })?;
        pos += 1;

        let reserved_bit = (fhd >> 3) & 1;
        if reserved_bit != 0 {
            return Err(DomainError::InvalidInput(
                "invalid zstd frame header reserved bit".to_owned(),
            ));
        }
        let fcs_flag = fhd >> 6;
        let single_segment = ((fhd >> 5) & 1) != 0;
        let has_checksum = ((fhd >> 2) & 1) != 0;
        let did_flag = fhd & 0b11;

        if !single_segment {
            if pos >= bytes.len() {
                return Err(DomainError::InvalidInput(
                    "truncated zstd window descriptor".to_owned(),
                ));
            }
            pos += 1;
        }

        let did_len = match did_flag {
            0 => 0usize,
            1 => 1usize,
            2 => 2usize,
            _ => 4usize,
        };
        let did_slice = bytes
            .get(pos..pos + did_len)
            .ok_or_else(|| DomainError::InvalidInput("truncated zstd dictionary id".to_owned()))?;
        if did_slice.iter().any(|&b| b != 0) {
            return Err(DomainError::InvalidInput(
                "external zstd dictionaries are not supported for log archives".to_owned(),
            ));
        }
        pos += did_len;

        let fcs: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                let b = *bytes
                    .get(pos)
                    .ok_or_else(|| DomainError::InvalidInput("truncated zstd FCS".to_owned()))?;
                pos += 1;
                Some(u64::from(b))
            }
            (1, _) => {
                let s = bytes
                    .get(pos..pos + 2)
                    .ok_or_else(|| DomainError::InvalidInput("truncated zstd FCS".to_owned()))?;
                pos += 2;
                Some(u64::from(u16::from_le_bytes([s[0], s[1]])) + 256)
            }
            (2, _) => {
                let s = bytes
                    .get(pos..pos + 4)
                    .ok_or_else(|| DomainError::InvalidInput("truncated zstd FCS".to_owned()))?;
                pos += 4;
                Some(u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
            }
            (3, _) => {
                let s = bytes
                    .get(pos..pos + 8)
                    .ok_or_else(|| DomainError::InvalidInput("truncated zstd FCS".to_owned()))?;
                pos += 8;
                Some(u64::from_le_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            _ => None,
        };

        if let Some(declared) = fcs
            && (out.len() as u64).saturating_add(declared) > max_inflated_bytes as u64
        {
            return Err(DomainError::InvalidInput(format!(
                "zstd archive declared content size exceeds {max_inflated_bytes} byte limit"
            )));
        }

        let frame_out_start = out.len();
        let mut last_block = false;
        while !last_block {
            let hdr_bytes = bytes.get(pos..pos + 3).ok_or_else(|| {
                DomainError::InvalidInput("truncated zstd block header".to_owned())
            })?;
            pos += 3;
            let hdr = u32::from(hdr_bytes[0])
                | (u32::from(hdr_bytes[1]) << 8)
                | (u32::from(hdr_bytes[2]) << 16);
            last_block = (hdr & 1) != 0;
            let block_type = (hdr >> 1) & 0b11;
            let block_size = (hdr >> 3) as usize;
            if block_size > ZSTD_MAX_BLOCK_BYTES {
                return Err(DomainError::InvalidInput(
                    "zstd block exceeds 128 KiB RFC 8878 maximum".to_owned(),
                ));
            }

            match block_type {
                0 => {
                    if out.len().saturating_add(block_size) > max_inflated_bytes {
                        return Err(DomainError::InvalidInput(format!(
                            "zstd archive decompressed payload exceeds {max_inflated_bytes} byte limit"
                        )));
                    }
                    let raw_slice = bytes.get(pos..pos + block_size).ok_or_else(|| {
                        DomainError::InvalidInput("truncated zstd raw block".to_owned())
                    })?;
                    out.extend_from_slice(raw_slice);
                    pos += block_size;
                }
                1 => {
                    let byte = *bytes.get(pos).ok_or_else(|| {
                        DomainError::InvalidInput("truncated zstd RLE block".to_owned())
                    })?;
                    pos += 1;
                    let next_len = out.len().saturating_add(block_size);
                    if next_len > max_inflated_bytes {
                        return Err(DomainError::InvalidInput(format!(
                            "zstd archive RLE payload exceeds {max_inflated_bytes} byte limit"
                        )));
                    }
                    out.resize(next_len, byte);
                }
                2 => {
                    out.truncate(frame_out_start);
                    return decode_remaining_zstd_native(
                        &bytes[frame_start..],
                        out,
                        max_inflated_bytes,
                    );
                }
                _ => {
                    return Err(DomainError::InvalidInput(
                        "invalid reserved zstd block type".to_owned(),
                    ));
                }
            }
        }

        if has_checksum {
            if pos + 4 > bytes.len() {
                return Err(DomainError::InvalidInput(
                    "truncated zstd frame checksum".to_owned(),
                ));
            }
            pos += 4;
        }
        if let Some(declared) = fcs
            && ((out.len() - frame_out_start) as u64) != declared
        {
            return Err(DomainError::InvalidInput(
                "zstd frame decoded byte count does not match Frame_Content_Size".to_owned(),
            ));
        }
    }

    Ok(out)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn decode_remaining_zstd_native(
    bytes: &[u8],
    mut out: Vec<u8>,
    max_inflated_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let mut decoder = zstd::stream::read::Decoder::new(bytes)
        .map_err(|err| DomainError::InvalidInput(format!("invalid zstd stream header: {err}")))?;
    let mut chunk = [0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|err| DomainError::InvalidInput(format!("corrupt zstd archive: {err}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_inflated_bytes {
            return Err(DomainError::InvalidInput(format!(
                "zstd archive decompressed payload exceeds {max_inflated_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
fn decode_remaining_zstd_native(
    _bytes: &[u8],
    _out: Vec<u8>,
    _max_inflated_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    Err(DomainError::InvalidInput(
        "zstd compressed block decoding is unavailable on windows-gnu; use gzip or RFC 8878 raw/rle frames"
            .to_owned(),
    ))
}
