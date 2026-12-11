//! Stage 5 M1 Zero-SSH Host File Manager wire DTOs, bounded chunk/size constants, and validators.

#![forbid(unsafe_code)]

use core::fmt;
use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

/// Maximum inline text file edit size (`2 MiB`).
pub const MAX_HOST_FILE_EDIT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum file download/staged upload size (`16 MiB`).
pub const MAX_HOST_FILE_TRANSFER_BYTES: usize = 16 * 1024 * 1024;
/// Maximum file size/offset supported for tail paging via `ReadHostFileChunkRequest::from_end` (`50 GiB`).
pub const MAX_HOST_FILE_TAIL_OFFSET_BYTES: u64 = 50 * 1024 * 1024 * 1024;
/// Maximum raw bytes transferred per single RPC chunk (`512 KiB`, fits within `1 MiB` tunnel frame).
pub const HOST_FILE_CHUNK_BYTES: usize = 512 * 1024;
/// Maximum standard base64 encoded length for a `512 KiB` raw chunk.
pub const MAX_HOST_FILE_CHUNK_B64_LEN: usize = HOST_FILE_CHUNK_BYTES.div_ceil(3) * 4;
/// Maximum directory entries returned in one [`HostDirListing`].
pub const MAX_HOST_DIR_ENTRIES: usize = 2_000;
/// Maximum simultaneous staged multi-chunk upload sessions per agent tunnel.
pub const MAX_CONCURRENT_FILE_SESSIONS: usize = 8;
/// Idle TTL in seconds before an uncommitted staged file upload is evicted and unlinked.
pub const STAGED_FILE_TTL_SECS: u64 = 300;
/// Maximum host path byte length accepted over wire contracts.
pub const MAX_HOST_FILE_PATH_LEN: usize = 4_096;

const MAX_ENTRY_NAME_BYTES: usize = 1_024;
const MAX_OWNER_NAME_BYTES: usize = 128;
const MAX_MODE_OCTAL_BYTES: usize = 8;
const MAX_ALLOWED_FILE_MODE: u32 = 0o0777;

const fn default_read_chunk_length() -> u32 {
    HOST_FILE_CHUNK_BYTES as u32
}

/// Filesystem entry classification returned by [`HostDirListing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFileEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl HostFileEntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for HostFileEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostFileEntryKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "file" => Ok(Self::File),
            "dir" => Ok(Self::Dir),
            "symlink" => Ok(Self::Symlink),
            "other" => Ok(Self::Other),
            other => Err(DomainError::InvalidInput(format!(
                "invalid host file entry kind '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for HostFileEntryKind {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Validates a host filesystem path for non-emptiness, length, control characters, verbatim prefixes, traversal, and absoluteness.
pub fn validate_host_file_path(raw: &str) -> Result<(), DomainError> {
    if raw.trim().is_empty() || raw.len() > MAX_HOST_FILE_PATH_LEN {
        return Err(DomainError::InvalidInput(format!(
            "host path must be 1..={MAX_HOST_FILE_PATH_LEN} bytes"
        )));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(
            "host path must not contain NUL or control characters".to_owned(),
        ));
    }
    if raw.starts_with("\\\\?\\")
        || raw.starts_with("//?/")
        || raw.starts_with("\\\\?/")
        || raw.starts_with("//?\\")
    {
        return Err(DomainError::Forbidden(
            "verbatim path prefixes are forbidden".to_owned(),
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(DomainError::Forbidden(
            "path traversal ('..') is forbidden".to_owned(),
        ));
    }
    let is_abs = raw.starts_with('/') || Path::new(raw).is_absolute();
    if !is_abs {
        return Err(DomainError::Forbidden(
            "host path must be absolute".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a 64-character hexadecimal SHA-256 digest string.
pub fn validate_sha256_hex(raw: &str) -> Result<(), DomainError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::InvalidInput(
            "sha256 must be exactly 64 hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a POSIX file/directory permission mode (`0..=0o0777`, forbidding SUID/SGID/sticky bits).
pub fn validate_host_file_mode(mode: u32) -> Result<(), DomainError> {
    if mode > MAX_ALLOWED_FILE_MODE {
        return Err(DomainError::InvalidInput(format!(
            "mode {mode:#o} exceeds maximum allowed permission bits 0o0777"
        )));
    }
    Ok(())
}

/// Validates a standard base64 payload representing at most `max_raw_bytes` decoded bytes.
///
/// Returns the exact decoded byte length on success.
pub fn validate_base64_chunk(
    data_b64: &str,
    max_raw_bytes: usize,
    allow_empty: bool,
) -> Result<usize, DomainError> {
    let bytes = data_b64.as_bytes();
    if bytes.is_empty() {
        if allow_empty {
            return Ok(0);
        }
        return Err(DomainError::InvalidInput(
            "base64 chunk must not be empty".to_owned(),
        ));
    }
    let max_b64 = max_raw_bytes.div_ceil(3) * 4;
    if bytes.len() > max_b64 || !bytes.len().is_multiple_of(4) {
        return Err(DomainError::InvalidInput(format!(
            "base64 chunk length {} is invalid or exceeds {max_b64} bytes",
            bytes.len()
        )));
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let data_part = &bytes[..bytes.len() - pad];
    if !data_part
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err(DomainError::InvalidInput(
            "base64 chunk contains invalid characters".to_owned(),
        ));
    }
    let decoded_len = (bytes.len() / 4) * 3 - pad;
    if decoded_len > max_raw_bytes {
        return Err(DomainError::InvalidInput(format!(
            "decoded chunk length {decoded_len} exceeds maximum {max_raw_bytes} bytes"
        )));
    }
    Ok(decoded_len)
}

/// Single directory entry metadata returned by [`HostDirListing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileEntryDto {
    pub name: String,
    pub path: String,
    pub kind: HostFileEntryKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub mode_octal: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

impl HostFileEntryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.name.is_empty()
            || self.name.len() > MAX_ENTRY_NAME_BYTES
            || self.name.contains('\0')
        {
            return Err(DomainError::InvalidInput(
                "entry name must be 1..=1024 non-NUL bytes".to_owned(),
            ));
        }
        if self.path.is_empty()
            || self.path.len() > MAX_HOST_FILE_PATH_LEN
            || self.path.contains('\0')
        {
            return Err(DomainError::InvalidInput(
                "entry path exceeds bounds".to_owned(),
            ));
        }
        if self.mode_octal.is_empty() || self.mode_octal.len() > MAX_MODE_OCTAL_BYTES {
            return Err(DomainError::InvalidInput(
                "entry mode_octal exceeds bounds".to_owned(),
            ));
        }
        if let Some(ref owner) = self.owner
            && owner.len() > MAX_OWNER_NAME_BYTES
        {
            return Err(DomainError::InvalidInput(
                "entry owner exceeds bounds".to_owned(),
            ));
        }
        if let Some(ref group) = self.group
            && group.len() > MAX_OWNER_NAME_BYTES
        {
            return Err(DomainError::InvalidInput(
                "entry group exceeds bounds".to_owned(),
            ));
        }
        if let Some(ref target) = self.symlink_target
            && target.len() > MAX_HOST_FILE_PATH_LEN
        {
            return Err(DomainError::InvalidInput(
                "entry symlink_target exceeds bounds".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Bounded, dirs-first directory listing returned by `AgentCommand::ListHostDir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDirListing {
    pub path: String,
    #[serde(default)]
    pub entries: Vec<HostFileEntryDto>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub total_entries: u32,
}

impl HostDirListing {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        if self.entries.len() > MAX_HOST_DIR_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "directory listing count {} exceeds maximum {MAX_HOST_DIR_ENTRIES}",
                self.entries.len()
            )));
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        let size = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if size > MAX_TUNNEL_FRAME_BYTES {
            return Err(DomainError::FrameTooLarge {
                size,
                max: MAX_TUNNEL_FRAME_BYTES,
            });
        }
        Ok(())
    }
}

/// Bounded raw file chunk returned by `AgentCommand::ReadHostFileChunk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileChunk {
    pub path: String,
    pub offset: u64,
    pub data_b64: String,
    pub bytes_read: u32,
    pub total_size: u64,
    pub sha256: String,
    pub is_binary: bool,
    pub eof: bool,
    pub mode: u32,
    pub mode_octal: String,
}

impl HostFileChunk {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        validate_sha256_hex(&self.sha256)?;
        let decoded_len = validate_base64_chunk(&self.data_b64, HOST_FILE_CHUNK_BYTES, true)?;
        if usize::try_from(self.bytes_read).ok() != Some(decoded_len) {
            return Err(DomainError::InvalidInput(
                "bytes_read does not match decoded base64 chunk length".to_owned(),
            ));
        }
        if self.total_size > MAX_HOST_FILE_TAIL_OFFSET_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "file size {} exceeds maximum {MAX_HOST_FILE_TAIL_OFFSET_BYTES} bytes",
                self.total_size
            )));
        }
        if self.offset > self.total_size {
            return Err(DomainError::InvalidInput(format!(
                "chunk offset {} exceeds file size {}",
                self.offset, self.total_size
            )));
        }
        if self.mode_octal.is_empty() || self.mode_octal.len() > MAX_MODE_OCTAL_BYTES {
            return Err(DomainError::InvalidInput(
                "mode_octal exceeds bounds".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Result returned after atomic file write or staged upload commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileWriteResult {
    pub path: String,
    pub bytes_written: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub mode: u32,
    pub mode_octal: String,
}

impl HostFileWriteResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        validate_sha256_hex(&self.sha256)?;
        if self.bytes_written > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Err(DomainError::InvalidInput(format!(
                "bytes_written {} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES}",
                self.bytes_written
            )));
        }
        if let Some(ref backup) = self.backup_path {
            validate_host_file_path(backup)?;
        }
        if self.mode_octal.is_empty() || self.mode_octal.len() > MAX_MODE_OCTAL_BYTES {
            return Err(DomainError::InvalidInput(
                "mode_octal exceeds bounds".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Progress envelope returned by `BeginHostFileWrite` and `AppendHostFileChunk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileWriteStaged {
    pub upload_id: Uuid,
    pub path: String,
    pub bytes_received: u64,
    pub expires_at: DateTime<Utc>,
}

impl HostFileWriteStaged {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        if self.bytes_received > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Err(DomainError::InvalidInput(format!(
                "bytes_received {} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES}",
                self.bytes_received
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHostDirRequest {
    pub path: String,
}

impl ListHostDirRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadHostFileChunkRequest {
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_read_chunk_length")]
    pub length: u32,
    #[serde(default)]
    pub from_end: bool,
}

impl ReadHostFileChunkRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        if self.length == 0 || (self.length as usize) > HOST_FILE_CHUNK_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "length must be between 1 and {HOST_FILE_CHUNK_BYTES} bytes"
            )));
        }
        let max_offset = if self.from_end {
            MAX_HOST_FILE_TAIL_OFFSET_BYTES
        } else {
            MAX_HOST_FILE_TRANSFER_BYTES as u64
        };
        if self.offset > max_offset {
            return Err(DomainError::InvalidInput(format!(
                "offset {} exceeds maximum {max_offset} bytes",
                self.offset
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteHostFileRequest {
    pub path: String,
    pub content_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub create_backup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl WriteHostFileRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        validate_base64_chunk(&self.content_b64, HOST_FILE_CHUNK_BYTES, true)?;
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        if let Some(mode) = self.mode {
            validate_host_file_mode(mode)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeginHostFileWriteRequest {
    pub path: String,
    pub total_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub create_backup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl BeginHostFileWriteRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        if self.total_size > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Err(DomainError::InvalidInput(format!(
                "total_size {} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes",
                self.total_size
            )));
        }
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        if let Some(mode) = self.mode {
            validate_host_file_mode(mode)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendHostFileChunkRequest {
    pub upload_id: Uuid,
    pub offset: u64,
    pub data_b64: String,
}

impl AppendHostFileChunkRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let decoded = validate_base64_chunk(&self.data_b64, HOST_FILE_CHUNK_BYTES, false)?;
        let end = self
            .offset
            .checked_add(decoded as u64)
            .ok_or_else(|| DomainError::InvalidInput("chunk offset overflow".to_owned()))?;
        if end > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Err(DomainError::InvalidInput(format!(
                "chunk end offset {end} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitHostFileWriteRequest {
    pub upload_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_sha256: Option<String>,
}

impl CommitHostFileWriteRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref sha) = self.expected_content_sha256 {
            validate_sha256_hex(sha)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbortHostFileWriteRequest {
    pub upload_id: Uuid,
}

impl AbortHostFileWriteRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateHostDirRequest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl CreateHostDirRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        if let Some(mode) = self.mode {
            validate_host_file_mode(mode)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteHostPathRequest {
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

impl DeleteHostPathRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn host_file_entry_kind_roundtrips_and_constants_match_spec() {
        assert_eq!(MAX_HOST_FILE_EDIT_BYTES, 2 * 1024 * 1024);
        assert_eq!(MAX_HOST_FILE_TRANSFER_BYTES, 16 * 1024 * 1024);
        assert_eq!(HOST_FILE_CHUNK_BYTES, 512 * 1024);
        assert_eq!(MAX_HOST_DIR_ENTRIES, 2_000);
        assert_eq!(MAX_CONCURRENT_FILE_SESSIONS, 8);
        assert_eq!(STAGED_FILE_TTL_SECS, 300);
        const { assert!(MAX_HOST_FILE_CHUNK_B64_LEN < MAX_TUNNEL_FRAME_BYTES) };

        for (kind, wire) in [
            (HostFileEntryKind::File, "file"),
            (HostFileEntryKind::Dir, "dir"),
            (HostFileEntryKind::Symlink, "symlink"),
            (HostFileEntryKind::Other, "other"),
        ] {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.to_string(), wire);
            assert_eq!(wire.parse::<HostFileEntryKind>().unwrap(), kind);
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{wire}\""));
        }
        assert!("fifo".parse::<HostFileEntryKind>().is_err());
    }

    #[test]
    fn path_mode_sha_and_base64_validators_enforce_security_bounds() {
        assert!(validate_host_file_path("/etc/nginx/nginx.conf").is_ok());
        assert_eq!(
            validate_host_file_path("../../etc/shadow")
                .unwrap_err()
                .error_code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            validate_host_file_path("/etc/../shadow")
                .unwrap_err()
                .error_code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            validate_host_file_path("relative/path.txt")
                .unwrap_err()
                .error_code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            validate_host_file_path("\\\\?\\C:\\Windows")
                .unwrap_err()
                .error_code(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            validate_host_file_path("").unwrap_err().error_code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_host_file_path("/etc/a\0b")
                .unwrap_err()
                .error_code(),
            ErrorCode::InvalidInput
        );

        assert!(validate_host_file_mode(0o644).is_ok());
        assert!(validate_host_file_mode(0o755).is_ok());
        assert!(validate_host_file_mode(0o4755).is_err());
        assert!(validate_host_file_mode(0o2755).is_err());

        assert!(validate_sha256_hex(&"a".repeat(64)).is_ok());
        assert!(validate_sha256_hex(&"a".repeat(63)).is_err());
        assert!(validate_sha256_hex(&"z".repeat(64)).is_err());

        assert_eq!(
            validate_base64_chunk("aGVsbG8=", HOST_FILE_CHUNK_BYTES, false).unwrap(),
            5
        );
        assert!(validate_base64_chunk("", HOST_FILE_CHUNK_BYTES, false).is_err());
        assert_eq!(
            validate_base64_chunk("", HOST_FILE_CHUNK_BYTES, true).unwrap(),
            0
        );
        let oversize = "A".repeat(MAX_HOST_FILE_CHUNK_B64_LEN + 4);
        assert!(validate_base64_chunk(&oversize, HOST_FILE_CHUNK_BYTES, false).is_err());
    }

    #[test]
    fn request_and_response_validators_reject_oversize_and_invalid_fields() {
        assert!(
            ReadHostFileChunkRequest {
                path: "/tmp/a.txt".into(),
                offset: 0,
                length: 0,
                from_end: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            ReadHostFileChunkRequest {
                path: "/tmp/a.txt".into(),
                offset: 0,
                length: (HOST_FILE_CHUNK_BYTES as u32) + 1,
                from_end: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            BeginHostFileWriteRequest {
                path: "/tmp/big.bin".into(),
                total_size: (MAX_HOST_FILE_TRANSFER_BYTES as u64) + 1,
                expected_sha256: None,
                create_backup: false,
                mode: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            AppendHostFileChunkRequest {
                upload_id: Uuid::new_v4(),
                offset: MAX_HOST_FILE_TRANSFER_BYTES as u64,
                data_b64: "QQ==".into(),
            }
            .validate()
            .is_err()
        );
        assert!(
            WriteHostFileRequest {
                path: "/tmp/suid.sh".into(),
                content_b64: "QQ==".into(),
                expected_sha256: None,
                create_backup: false,
                mode: Some(0o4755),
            }
            .validate()
            .is_err()
        );
    }
}
