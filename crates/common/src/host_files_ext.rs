//! Stage 6 Track 3B Host File Manager extensions: move, copy, chmod, bounded search, and `.tar.gz` archive wire contracts.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::host_files::{
    HostFileEntryKind, MAX_HOST_FILE_PATH_LEN, validate_host_file_path, validate_sha256_hex,
};
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

/// Minimum allowed POSIX permission mode for `ChmodHostPath` (`0o0600`).
pub const HOST_CHMOD_MIN_MODE: u32 = 0o0600;
/// Maximum allowed POSIX permission mode for `ChmodHostPath` (`0o0775`).
pub const HOST_CHMOD_MAX_MODE: u32 = 0o0775;
/// Forbidden POSIX permission bits for `ChmodHostPath` (SUID `0o4000`, SGID `0o2000`, sticky `0o1000`, world-writable `0o0002`).
pub const HOST_CHMOD_FORBIDDEN_MASK: u32 = 0o7002;
/// Maximum total bytes copied in a single `CopyHostPath` call (`256 MiB`).
pub const MAX_HOST_COPY_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum filesystem entries copied in a single `CopyHostPath` call.
pub const MAX_HOST_COPY_ENTRIES: usize = 2_000;
/// Maximum hits returned by `SearchHostFiles`.
pub const MAX_HOST_SEARCH_RESULTS: u16 = 200;
/// Default max results for `SearchHostFiles`.
pub const DEFAULT_HOST_SEARCH_RESULTS: u16 = 100;
/// Maximum recursion depth for `SearchHostFiles`.
pub const MAX_HOST_SEARCH_DEPTH: u8 = 12;
/// Default recursion depth for `SearchHostFiles`.
pub const DEFAULT_HOST_SEARCH_DEPTH: u8 = 8;
/// Maximum filesystem entries visited during `SearchHostFiles`.
pub const MAX_HOST_SEARCH_VISITED: usize = 10_000;
/// Hard execution deadline in seconds for `SearchHostFiles`.
pub const HOST_SEARCH_DEADLINE_SECS: u64 = 5;
/// Maximum single file size scanned for content matches (`2 MiB`).
pub const MAX_HOST_SEARCH_CONTENT_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum byte length of a search name/content query.
pub const MAX_HOST_SEARCH_QUERY_LEN: usize = 256;
/// Maximum byte length of a redacted search snippet.
pub const MAX_HOST_SEARCH_SNIPPET_BYTES: usize = 512;
/// Maximum total uncompressed input/output bytes for `.tar.gz` compress/extract (`256 MiB`).
pub const MAX_HOST_ARCHIVE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum single extracted file size (`64 MiB`).
pub const MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum entries compressed or extracted in one `.tar.gz` operation.
pub const MAX_HOST_ARCHIVE_ENTRIES: usize = 5_000;
/// Maximum explicit source paths passed to `CompressHostPaths`.
pub const MAX_HOST_ARCHIVE_SOURCE_PATHS: usize = 200;
/// Maximum archive member relative path length.
pub const MAX_HOST_ARCHIVE_MEMBER_PATH_LEN: usize = 1_024;
/// Permission bitmask applied to every extracted file/directory from a host archive.
pub const HOST_ARCHIVE_MODE_MASK: u32 = 0o0755;
/// Maximum serialized JSON byte budget for extended host file responses.
pub const MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 2048;

const MAX_ENTRY_NAME_BYTES: usize = 1_024;
const MAX_MODE_OCTAL_BYTES: usize = 8;

const fn default_host_search_depth() -> u8 {
    DEFAULT_HOST_SEARCH_DEPTH
}

const fn default_host_search_results() -> u16 {
    DEFAULT_HOST_SEARCH_RESULTS
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

fn check_response_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}

/// Validates a `ChmodHostPath` permission mode: strictly `0o0600..=0o0775` with `mode & 0o7002 == 0`
/// (rejecting setuid, setgid, sticky, and world-writable bits).
pub fn validate_chmod_host_mode(mode: u32) -> Result<(), DomainError> {
    if (mode & HOST_CHMOD_FORBIDDEN_MASK) != 0 || mode > 0o7777 {
        return Err(DomainError::Forbidden(format!(
            "chmod mode {mode:#o} contains forbidden special or world-writable bits"
        )));
    }
    if !(HOST_CHMOD_MIN_MODE..=HOST_CHMOD_MAX_MODE).contains(&mode) {
        return Err(bad_in(format!(
            "chmod mode {mode:#o} must be within 0o0600..=0o0775"
        )));
    }
    Ok(())
}

/// Validates a `.tar.gz` archive member relative path against ZipSlip, drive prefixes,
/// backslashes, control characters, and traversal segments (`..`).
///
/// Returns the normalized slash-separated relative path (without leading `./` or trailing `/`).
pub fn validate_archive_member_rel_path(raw: &str) -> Result<String, DomainError> {
    if raw.is_empty() || raw.len() > MAX_HOST_ARCHIVE_MEMBER_PATH_LEN {
        return Err(DomainError::Forbidden(
            "archive member path is empty or exceeds 1024 bytes".to_owned(),
        ));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(DomainError::Forbidden(
            "archive member path contains NUL or control characters".to_owned(),
        ));
    }
    if raw.contains('\\') {
        return Err(DomainError::Forbidden(
            "archive member path must not contain backslashes".to_owned(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('~') {
        return Err(DomainError::Forbidden(
            "archive member path must be relative (leading '/' or '~' forbidden)".to_owned(),
        ));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(DomainError::Forbidden(
            "archive member path must not contain drive prefixes".to_owned(),
        ));
    }

    let trimmed = raw.trim_end_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(DomainError::Forbidden(
                "archive member path contains empty segment".to_owned(),
            ));
        }
        if seg == ".." {
            return Err(DomainError::Forbidden(
                "archive member path traversal ('..') is forbidden".to_owned(),
            ));
        }
        if seg == "." {
            if parts.is_empty() {
                continue;
            }
            return Err(DomainError::Forbidden(
                "archive member path contains nested '.' segment".to_owned(),
            ));
        }
        if seg.contains(':') {
            return Err(DomainError::Forbidden(
                "archive member path must not contain ':'".to_owned(),
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(DomainError::Forbidden(
            "archive member path resolves to empty root".to_owned(),
        ));
    }
    Ok(parts.join("/"))
}

fn validate_archive_filename_ext(path: &str) -> Result<(), DomainError> {
    let lower = path.to_ascii_lowercase();
    if !lower.ends_with(".tar.gz") && !lower.ends_with(".tgz") {
        return Err(bad_in("archive_path must end with '.tar.gz' or '.tgz'"));
    }
    Ok(())
}

/// Request payload for `AgentCommand::MoveHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveHostPathRequest {
    pub src_path: String,
    pub dst_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

impl MoveHostPathRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.src_path)?;
        validate_host_file_path(&self.dst_path)?;
        if self.src_path == self.dst_path {
            return Err(bad_in("src_path and dst_path must differ"));
        }
        Ok(())
    }
}

/// Result returned by `AgentCommand::MoveHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveHostPathResult {
    pub src_path: String,
    pub dst_path: String,
    pub entry_kind: HostFileEntryKind,
}

impl MoveHostPathResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.src_path)?;
        validate_host_file_path(&self.dst_path)?;
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::CopyHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyHostPathRequest {
    pub src_path: String,
    pub dst_path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub overwrite: bool,
}

impl CopyHostPathRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.src_path)?;
        validate_host_file_path(&self.dst_path)?;
        if self.src_path == self.dst_path {
            return Err(bad_in("src_path and dst_path must differ"));
        }
        Ok(())
    }
}

/// Result returned by `AgentCommand::CopyHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyHostPathResult {
    pub src_path: String,
    pub dst_path: String,
    pub entries_copied: u64,
    pub bytes_copied: u64,
}

impl CopyHostPathResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.src_path)?;
        validate_host_file_path(&self.dst_path)?;
        if self.entries_copied > MAX_HOST_COPY_ENTRIES as u64 {
            return Err(bad_in("entries_copied exceeds maximum copy entry bound"));
        }
        if self.bytes_copied > MAX_HOST_COPY_BYTES {
            return Err(bad_in("bytes_copied exceeds maximum copy byte bound"));
        }
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::ChmodHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChmodHostPathRequest {
    pub path: String,
    pub mode: u32,
}

impl ChmodHostPathRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        validate_chmod_host_mode(self.mode)
    }
}

/// Result returned by `AgentCommand::ChmodHostPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChmodHostPathResult {
    pub path: String,
    pub mode: u32,
    pub mode_octal: String,
}

impl ChmodHostPathResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.path)?;
        validate_chmod_host_mode(self.mode)?;
        if self.mode_octal.is_empty() || self.mode_octal.len() > MAX_MODE_OCTAL_BYTES {
            return Err(bad_in("mode_octal exceeds bounds"));
        }
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::SearchHostFiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHostFilesRequest {
    pub root_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_query: Option<String>,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_host_search_depth")]
    pub max_depth: u8,
    #[serde(default = "default_host_search_results")]
    pub max_results: u16,
}

impl SearchHostFilesRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.root_path)?;
        let has_name = self.name_query.as_deref().is_some_and(|s| !s.is_empty());
        let has_content = self.content_query.as_deref().is_some_and(|s| !s.is_empty());
        if !has_name && !has_content {
            return Err(bad_in(
                "at least one of name_query or content_query must be non-empty",
            ));
        }
        for q in [&self.name_query, &self.content_query]
            .into_iter()
            .flatten()
        {
            if q.is_empty()
                || q.len() > MAX_HOST_SEARCH_QUERY_LEN
                || q.contains('\0')
                || q.chars().any(char::is_control)
            {
                return Err(bad_in(format!(
                    "search query must be 1..={MAX_HOST_SEARCH_QUERY_LEN} printable bytes"
                )));
            }
        }
        if !(1..=MAX_HOST_SEARCH_DEPTH).contains(&self.max_depth) {
            return Err(bad_in(format!(
                "max_depth must be within 1..={MAX_HOST_SEARCH_DEPTH}"
            )));
        }
        if !(1..=MAX_HOST_SEARCH_RESULTS).contains(&self.max_results) {
            return Err(bad_in(format!(
                "max_results must be within 1..={MAX_HOST_SEARCH_RESULTS}"
            )));
        }
        Ok(())
    }
}

/// Single hit returned by `AgentCommand::SearchHostFiles` (snippets are secret-redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileSearchHit {
    pub path: String,
    pub name: String,
    pub kind: HostFileEntryKind,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

impl HostFileSearchHit {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.path.is_empty()
            || self.path.len() > MAX_HOST_FILE_PATH_LEN
            || self.path.contains('\0')
        {
            return Err(bad_in("search hit path exceeds bounds"));
        }
        if self.name.is_empty()
            || self.name.len() > MAX_ENTRY_NAME_BYTES
            || self.name.contains('\0')
        {
            return Err(bad_in("search hit name exceeds bounds"));
        }
        if let Some(ref snip) = self.snippet
            && (snip.len() > MAX_HOST_SEARCH_SNIPPET_BYTES || snip.contains('\0'))
        {
            return Err(bad_in("search hit snippet exceeds bounds or contains NUL"));
        }
        Ok(())
    }
}

/// Bounded recursive search result returned by `AgentCommand::SearchHostFiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileSearchResult {
    pub root_path: String,
    #[serde(default)]
    pub hits: Vec<HostFileSearchHit>,
    pub visited_entries: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    pub duration_ms: u64,
}

impl HostFileSearchResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.root_path)?;
        if self.hits.len() > MAX_HOST_SEARCH_RESULTS as usize {
            return Err(bad_in(format!(
                "search hits count {} exceeds maximum {MAX_HOST_SEARCH_RESULTS}",
                self.hits.len()
            )));
        }
        for hit in &self.hits {
            hit.validate()?;
        }
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::CompressHostPaths` (`.tar.gz`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressHostPathsRequest {
    pub source_paths: Vec<String>,
    pub archive_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

impl CompressHostPathsRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.source_paths.is_empty() || self.source_paths.len() > MAX_HOST_ARCHIVE_SOURCE_PATHS {
            return Err(bad_in(format!(
                "source_paths must contain 1..={MAX_HOST_ARCHIVE_SOURCE_PATHS} paths"
            )));
        }
        for src in &self.source_paths {
            validate_host_file_path(src)?;
        }
        validate_host_file_path(&self.archive_path)?;
        validate_archive_filename_ext(&self.archive_path)?;
        Ok(())
    }
}

/// Result returned by `AgentCommand::CompressHostPaths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostArchiveResult {
    pub archive_path: String,
    pub entries_archived: u64,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub sha256: String,
}

impl HostArchiveResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.archive_path)?;
        validate_sha256_hex(&self.sha256)?;
        if self.entries_archived > MAX_HOST_ARCHIVE_ENTRIES as u64 {
            return Err(bad_in("entries_archived exceeds maximum archive entries"));
        }
        if self.uncompressed_bytes > MAX_HOST_ARCHIVE_TOTAL_BYTES {
            return Err(bad_in("uncompressed_bytes exceeds maximum archive bytes"));
        }
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::ExtractHostArchive` (`.tar.gz`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractHostArchiveRequest {
    pub archive_path: String,
    pub destination_dir: String,
    #[serde(default)]
    pub overwrite: bool,
}

impl ExtractHostArchiveRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.archive_path)?;
        validate_archive_filename_ext(&self.archive_path)?;
        validate_host_file_path(&self.destination_dir)?;
        Ok(())
    }
}

/// Result returned by `AgentCommand::ExtractHostArchive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostArchiveExtractedResult {
    pub archive_path: String,
    pub destination_dir: String,
    pub entries_extracted: u64,
    pub bytes_extracted: u64,
    #[serde(default)]
    pub skipped_existing: u64,
}

impl HostArchiveExtractedResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_host_file_path(&self.archive_path)?;
        validate_host_file_path(&self.destination_dir)?;
        if self.entries_extracted > MAX_HOST_ARCHIVE_ENTRIES as u64 {
            return Err(bad_in("entries_extracted exceeds maximum archive entries"));
        }
        if self.bytes_extracted > MAX_HOST_ARCHIVE_TOTAL_BYTES {
            return Err(bad_in("bytes_extracted exceeds maximum archive bytes"));
        }
        check_response_frame_bound(self)
    }
}
