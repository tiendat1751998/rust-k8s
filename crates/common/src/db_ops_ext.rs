//! Stage 6 Track 3B interactive PG16 & Redis 8 Workbench wire contracts, identifiers, and secret-safe serializers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use crate::db_ops::{
    DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest, DbEngine, DbTargetSpec,
    MAX_DB_OPS_RESPONSE_FRAME_BYTES, RedisKeyPreviewDto,
};
use crate::error::DomainError;
use crate::host_files::{validate_base64_chunk, validate_sha256_hex};

/// Maximum PostgreSQL identifier byte length (`NAMEDATALEN - 1`).
pub const MAX_PG_IDENTIFIER_LEN: usize = 63;
/// Maximum preview rows returned by `DbInspectTable`.
pub const MAX_DB_TABLE_PREVIEW_ROWS: u16 = 200;
/// Default preview rows returned by `DbInspectTable`.
pub const DEFAULT_DB_TABLE_PREVIEW_ROWS: u16 = 50;
/// Maximum table entries returned by `DbListTables`.
pub const MAX_DB_LIST_TABLES: usize = 500;
/// Maximum active sessions returned by `DbListActivity`.
pub const MAX_DB_ACTIVITY_ROWS: usize = 100;
/// Maximum compressed bytes streamed by `StreamDbDump` (`512 MiB`).
pub const MAX_STREAM_DB_DUMP_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum compressed bytes accepted by chunked `DbRestore*` (`256 MiB`).
pub const MAX_DB_RESTORE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum raw bytes per `DbRestoreChunk` RPC (`512 KiB`).
pub const DB_RESTORE_CHUNK_BYTES: usize = 512 * 1024;
/// Maximum base64 length for a single `DbRestoreChunk`.
pub const MAX_DB_RESTORE_CHUNK_B64_LEN: usize = DB_RESTORE_CHUNK_BYTES.div_ceil(3) * 4;
/// Maximum concurrent staged DB restore sessions per agent.
pub const MAX_DB_RESTORE_SESSIONS: usize = 2;
/// Idle TTL for staged DB restore sessions in seconds (`15m`).
pub const DB_RESTORE_SESSION_TTL_SECS: u64 = 900;
/// Hard execution timeout for `psql` during `DbRestoreCommit` (`300s`).
pub const DB_RESTORE_EXEC_TIMEOUT_SECS: u32 = 300;
/// Minimum explicit restore execution timeout in seconds.
pub const MIN_DB_RESTORE_EXEC_TIMEOUT_SECS: u32 = 15;
/// Maximum captured `psql` output bytes returned by `DbRestoreCommit` (`64 KiB`).
pub const MAX_DB_RESTORE_OUTPUT_BYTES: usize = 65_536;
/// Maximum `SCAN COUNT` requested by `RedisBrowseKeys`.
pub const MAX_REDIS_BROWSE_COUNT: u16 = 200;
/// Default `SCAN COUNT` for `RedisBrowseKeys`.
pub const DEFAULT_REDIS_BROWSE_COUNT: u16 = 50;
/// Maximum collection elements returned by `RedisGetKey`.
pub const MAX_REDIS_GET_ITEMS: u16 = 200;
/// Maximum aggregate value bytes returned by `RedisGetKey` (`64 KiB`).
pub const MAX_REDIS_GET_VALUE_BYTES: usize = 65_536;
/// Maximum byte length of a Redis key accepted over wire contracts.
pub const MAX_REDIS_KEY_BYTES: usize = 512;
/// Maximum byte length of a `RedisMutateKey` `Set` value (`64 KiB`).
pub const MAX_REDIS_MUTATE_VALUE_BYTES: usize = 65_536;
/// Maximum TTL seconds accepted by `RedisMutateKey` (`10` years).
pub const MAX_REDIS_TTL_SECS: u64 = 315_360_000;

const MAX_DB_TABLE_PREVIEW_OFFSET: u32 = 1_000_000;

const fn default_db_table_preview_rows() -> u16 {
    DEFAULT_DB_TABLE_PREVIEW_ROWS
}

const fn default_redis_browse_count() -> u16 {
    DEFAULT_REDIS_BROWSE_COUNT
}

fn default_redis_match_pattern() -> String {
    "*".to_owned()
}

const fn default_redis_max_items() -> u16 {
    MAX_REDIS_GET_ITEMS
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

fn serialize_secret_redacted_opt<S: Serializer>(
    val: &Option<SecretString>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(_) => ser.serialize_str("[REDACTED]"),
        None => ser.serialize_none(),
    }
}

fn check_response_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_DB_OPS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_DB_OPS_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}

/// Validates a PostgreSQL schema/table/column identifier strictly matching `^[A-Za-z_][A-Za-z0-9_$]*$` (`<= 63` chars).
pub fn validate_pg_identifier(raw: &str) -> Result<(), DomainError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PG_IDENTIFIER_LEN {
        return Err(bad_in(format!(
            "postgresql identifier must be 1..={MAX_PG_IDENTIFIER_LEN} bytes"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'));
    if !first_ok || !rest_ok {
        return Err(bad_in(format!(
            "invalid postgresql identifier '{raw}' (must match ^[A-Za-z_][A-Za-z0-9_$]*$)"
        )));
    }
    Ok(())
}

/// Validates and double-quote escapes a PostgreSQL identifier for safe SQL interpolation.
pub fn quote_pg_identifier(ident: &str) -> Result<String, DomainError> {
    validate_pg_identifier(ident)?;
    Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
}

/// Validates a Redis key against emptiness, length bounds, NUL, and CR/LF protocol smuggling.
pub fn validate_redis_key(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_REDIS_KEY_BYTES
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
    {
        return Err(bad_in(format!(
            "redis key must be 1..={MAX_REDIS_KEY_BYTES} bytes without NUL or CR/LF"
        )));
    }
    Ok(())
}

/// Validates a Redis `SCAN MATCH` glob pattern.
pub fn validate_redis_match_pattern(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in(
            "redis match pattern must be 1..=256 non-whitespace printable bytes",
        ));
    }
    Ok(())
}

/// Signal sent to a PostgreSQL backend session (`pg_cancel_backend` vs `pg_terminate_backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgSessionSignalKind {
    Cancel,
    Terminate,
}

impl PgSessionSignalKind {
    pub const fn as_pg_fn(self) -> &'static str {
        match self {
            Self::Cancel => "pg_cancel_backend",
            Self::Terminate => "pg_terminate_backend",
        }
    }
}

/// Typed Redis key type returned by `TYPE <key>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisKeyType {
    String,
    Hash,
    List,
    Set,
    Zset,
    Stream,
    None,
    Other,
}

impl RedisKeyType {
    pub fn from_redis_type(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "string" => Self::String,
            "hash" => Self::Hash,
            "list" => Self::List,
            "set" => Self::Set,
            "zset" => Self::Zset,
            "stream" => Self::Stream,
            "none" => Self::None,
            _ => Self::Other,
        }
    }
}

/// Strictly closed mutation verb enum for `RedisMutateKey` (NEVER accepts arbitrary command strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisMutateAction {
    Set,
    Delete,
    Expire,
}

// ---------------------------------------------------------------------------
// PostgreSQL Workbench Requests & Responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbListTablesRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

impl DbListTablesRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbListTables requires postgres engine"));
        }
        if let Some(ref schema) = self.schema {
            validate_pg_identifier(schema)?;
        }
        if let Some(ref search) = self.search
            && (search.len() > 128 || search.chars().any(char::is_control))
        {
            return Err(bad_in("table search filter must be <= 128 printable bytes"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgTableListEntryDto {
    pub schema: String,
    pub name: String,
    pub table_type: String,
    pub row_estimate: i64,
    pub total_bytes: u64,
    pub index_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbTablesListResult {
    pub database: String,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub tables: Vec<PgTableListEntryDto>,
    #[serde(default)]
    pub truncated: bool,
    pub duration_ms: u64,
}

impl DbTablesListResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.database.len() > 128 || self.database.contains('\0') {
            return Err(bad_in("invalid database name in DbTablesListResult"));
        }
        if self.schemas.len() > MAX_DB_LIST_TABLES || self.tables.len() > MAX_DB_LIST_TABLES {
            return Err(bad_in("DbTablesListResult exceeds maximum table bounds"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbInspectTableRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub schema: String,
    pub table: String,
    #[serde(default = "default_db_table_preview_rows")]
    pub preview_limit: u16,
    #[serde(default)]
    pub preview_offset: u32,
}

impl DbInspectTableRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbInspectTable requires postgres engine"));
        }
        validate_pg_identifier(&self.schema)?;
        validate_pg_identifier(&self.table)?;
        if self.preview_limit > MAX_DB_TABLE_PREVIEW_ROWS {
            return Err(bad_in(format!(
                "preview_limit must be 0..={MAX_DB_TABLE_PREVIEW_ROWS}"
            )));
        }
        if self.preview_offset > MAX_DB_TABLE_PREVIEW_OFFSET {
            return Err(bad_in(format!(
                "preview_offset exceeds maximum {MAX_DB_TABLE_PREVIEW_OFFSET}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgTableColumnDto {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_expr: Option<String>,
    #[serde(default)]
    pub is_primary_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgTableIndexDto {
    pub name: String,
    pub is_unique: bool,
    pub is_primary: bool,
    pub definition: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbTableDetailResult {
    pub schema: String,
    pub table: String,
    pub row_estimate: i64,
    pub total_bytes: u64,
    pub index_bytes: u64,
    #[serde(default)]
    pub columns: Vec<PgTableColumnDto>,
    #[serde(default)]
    pub indexes: Vec<PgTableIndexDto>,
    #[serde(default)]
    pub preview_columns: Vec<String>,
    #[serde(default)]
    pub preview_rows: Vec<Vec<Option<String>>>,
    #[serde(default)]
    pub preview_truncated: bool,
    pub duration_ms: u64,
}

impl DbTableDetailResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_pg_identifier(&self.schema)?;
        validate_pg_identifier(&self.table)?;
        if self.columns.len() > 512
            || self.indexes.len() > 256
            || self.preview_columns.len() > 256
            || self.preview_rows.len() > MAX_DB_TABLE_PREVIEW_ROWS as usize
        {
            return Err(bad_in("DbTableDetailResult exceeds structural bounds"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbListActivityRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default)]
    pub include_idle: bool,
}

impl DbListActivityRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbListActivity requires postgres engine"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgSessionActivityDto {
    pub pid: i32,
    pub username: String,
    pub database: String,
    #[serde(default)]
    pub application_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_event_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_event: Option<String>,
    pub duration_ms: u64,
    pub query_preview: String,
    #[serde(default)]
    pub is_current_backend: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbActivityListResult {
    #[serde(default)]
    pub sessions: Vec<PgSessionActivityDto>,
    #[serde(default)]
    pub truncated: bool,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
}

impl DbActivityListResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.sessions.len() > MAX_DB_ACTIVITY_ROWS {
            return Err(bad_in(format!(
                "activity sessions {} exceeds maximum {MAX_DB_ACTIVITY_ROWS}",
                self.sessions.len()
            )));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbSignalSessionRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub pid: i32,
    pub signal: PgSessionSignalKind,
}

impl DbSignalSessionRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbSignalSession requires postgres engine"));
        }
        if self.pid <= 0 {
            return Err(bad_in("postgresql backend pid must be positive (> 0)"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbSignalSessionResult {
    pub pid: i32,
    pub signal: PgSessionSignalKind,
    pub signaled: bool,
    pub message: String,
}

impl DbSignalSessionResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.pid <= 0 {
            return Err(bad_in("DbSignalSessionResult pid must be > 0"));
        }
        if self.message.len() > 1024 || self.message.contains('\0') {
            return Err(bad_in("DbSignalSessionResult message exceeds bounds"));
        }
        check_response_frame_bound(self)
    }
}

// ---------------------------------------------------------------------------
// Chunked PostgreSQL Restore Requests & Responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreBeginRequest {
    pub restore_id: Uuid,
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub total_compressed_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

impl DbRestoreBeginRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbRestore requires postgres engine"));
        }
        if self.total_compressed_bytes == 0 || self.total_compressed_bytes > MAX_DB_RESTORE_BYTES {
            return Err(bad_in(format!(
                "total_compressed_bytes must be 1..={MAX_DB_RESTORE_BYTES}"
            )));
        }
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreChunkRequest {
    pub restore_id: Uuid,
    pub offset: u64,
    pub data_b64: String,
}

impl DbRestoreChunkRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let decoded = validate_base64_chunk(&self.data_b64, DB_RESTORE_CHUNK_BYTES, false)?;
        let end = self
            .offset
            .checked_add(decoded as u64)
            .ok_or_else(|| bad_in("restore chunk offset overflow"))?;
        if end > MAX_DB_RESTORE_BYTES {
            return Err(bad_in(format!(
                "restore chunk end offset {end} exceeds maximum {MAX_DB_RESTORE_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreCommitRequest {
    pub restore_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
}

impl DbRestoreCommitRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        if let Some(t) = self.timeout_secs
            && !(MIN_DB_RESTORE_EXEC_TIMEOUT_SECS..=DB_RESTORE_EXEC_TIMEOUT_SECS).contains(&t)
        {
            return Err(bad_in(format!(
                "restore timeout_secs must be {MIN_DB_RESTORE_EXEC_TIMEOUT_SECS}..={DB_RESTORE_EXEC_TIMEOUT_SECS}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreAbortRequest {
    pub restore_id: Uuid,
}

impl DbRestoreAbortRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreStagedResult {
    pub restore_id: Uuid,
    pub bytes_received: u64,
    pub total_expected_bytes: u64,
    pub expires_at: DateTime<Utc>,
}

impl DbRestoreStagedResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.bytes_received > MAX_DB_RESTORE_BYTES
            || self.total_expected_bytes > MAX_DB_RESTORE_BYTES
        {
            return Err(bad_in(
                "DbRestoreStagedResult exceeds maximum restore bytes",
            ));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbRestoreCommittedResult {
    pub restore_id: Uuid,
    pub bytes_compressed: u64,
    pub bytes_decompressed: u64,
    pub sha256_hex: String,
    pub exit_code: i32,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub output_truncated: bool,
    pub duration_ms: u64,
}

impl DbRestoreCommittedResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_sha256_hex(&self.sha256_hex)?;
        if self.bytes_compressed > MAX_DB_RESTORE_BYTES {
            return Err(bad_in("bytes_compressed exceeds maximum restore bytes"));
        }
        if self.output.len() > MAX_DB_RESTORE_OUTPUT_BYTES || self.output.contains('\0') {
            return Err(bad_in("restore output exceeds cap or contains NUL"));
        }
        check_response_frame_bound(self)
    }
}

// ---------------------------------------------------------------------------
// Redis 8 Workbench Requests & Responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisBrowseKeysRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default)]
    pub cursor: u64,
    #[serde(default = "default_redis_match_pattern")]
    pub pattern: String,
    #[serde(default = "default_redis_browse_count")]
    pub count: u16,
}

impl RedisBrowseKeysRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Redis {
            return Err(bad_in("RedisBrowseKeys requires redis engine"));
        }
        validate_redis_match_pattern(&self.pattern)?;
        if !(1..=MAX_REDIS_BROWSE_COUNT).contains(&self.count) {
            return Err(bad_in(format!(
                "redis browse count must be 1..={MAX_REDIS_BROWSE_COUNT}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisBrowseKeysResult {
    pub cursor: u64,
    pub next_cursor: u64,
    pub pattern: String,
    #[serde(default)]
    pub keys: Vec<RedisKeyPreviewDto>,
    #[serde(default)]
    pub truncated: bool,
    pub duration_ms: u64,
}

impl RedisBrowseKeysResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_redis_match_pattern(&self.pattern)?;
        if self.keys.len() > MAX_REDIS_BROWSE_COUNT as usize {
            return Err(bad_in("RedisBrowseKeysResult exceeds key count bound"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisGetKeyRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub key: String,
    #[serde(default = "default_redis_max_items")]
    pub max_items: u16,
}

impl RedisGetKeyRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Redis {
            return Err(bad_in("RedisGetKey requires redis engine"));
        }
        validate_redis_key(&self.key)?;
        if !(1..=MAX_REDIS_GET_ITEMS).contains(&self.max_items) {
            return Err(bad_in(format!(
                "redis get max_items must be 1..={MAX_REDIS_GET_ITEMS}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisScoredMemberDto {
    pub member: String,
    pub score: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisGetKeyResult {
    pub key: String,
    pub key_type: RedisKeyType,
    pub exists: bool,
    pub ttl_secs: i64,
    pub total_items: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    #[serde(default)]
    pub list_values: Vec<String>,
    #[serde(default)]
    pub hash_entries: BTreeMap<String, String>,
    #[serde(default)]
    pub zset_entries: Vec<RedisScoredMemberDto>,
    #[serde(default)]
    pub truncated: bool,
    pub duration_ms: u64,
}

impl RedisGetKeyResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_redis_key(&self.key)?;
        if self.list_values.len() > MAX_REDIS_GET_ITEMS as usize
            || self.hash_entries.len() > MAX_REDIS_GET_ITEMS as usize
            || self.zset_entries.len() > MAX_REDIS_GET_ITEMS as usize
        {
            return Err(bad_in("RedisGetKeyResult exceeds item bounds"));
        }
        if let Some(ref val) = self.string_value
            && val.len() > MAX_REDIS_GET_VALUE_BYTES
        {
            return Err(bad_in("RedisGetKeyResult string_value exceeds 64 KiB cap"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisMutateKeyRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub key: String,
    pub action: RedisMutateAction,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_redacted_opt"
    )]
    pub value: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

impl RedisMutateKeyRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Redis {
            return Err(bad_in("RedisMutateKey requires redis engine"));
        }
        validate_redis_key(&self.key)?;
        match self.action {
            RedisMutateAction::Set => {
                let val = self
                    .value
                    .as_ref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Set requires 'value'"))?;
                let raw = val.expose_secret();
                if raw.len() > MAX_REDIS_MUTATE_VALUE_BYTES || raw.contains('\0') {
                    return Err(bad_in(format!(
                        "redis set value exceeds {MAX_REDIS_MUTATE_VALUE_BYTES} bytes or contains NUL"
                    )));
                }
                if let Some(ttl) = self.ttl_secs
                    && !(1..=MAX_REDIS_TTL_SECS).contains(&ttl)
                {
                    return Err(bad_in(format!(
                        "redis ttl_secs must be 1..={MAX_REDIS_TTL_SECS}"
                    )));
                }
            }
            RedisMutateAction::Delete => {
                if self.value.is_some() || self.ttl_secs.is_some() {
                    return Err(bad_in(
                        "RedisMutateAction::Delete forbids 'value' and 'ttl_secs'",
                    ));
                }
            }
            RedisMutateAction::Expire => {
                if self.value.is_some() {
                    return Err(bad_in("RedisMutateAction::Expire forbids 'value'"));
                }
                let ttl = self
                    .ttl_secs
                    .ok_or_else(|| bad_in("RedisMutateAction::Expire requires 'ttl_secs'"))?;
                if !(1..=MAX_REDIS_TTL_SECS).contains(&ttl) {
                    return Err(bad_in(format!(
                        "redis ttl_secs must be 1..={MAX_REDIS_TTL_SECS}"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisMutateKeyResult {
    pub key: String,
    pub action: RedisMutateAction,
    pub applied: bool,
    pub affected_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<i64>,
    pub duration_ms: u64,
}

impl RedisMutateKeyResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_redis_key(&self.key)?;
        check_response_frame_bound(self)
    }
}

// ---------------------------------------------------------------------------
// Wire-only secret passthrough serializers (strictly for encrypted WSS frames)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WireDbCreds<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

impl<'a> From<&'a DbConnectionCredentials> for WireDbCreds<'a> {
    fn from(c: &'a DbConnectionCredentials) -> Self {
        Self {
            username: c.username.as_deref(),
            password: c.password.as_ref().map(ExposeSecret::expose_secret),
        }
    }
}

pub(crate) fn serialize_wire_db_list_tables<S: Serializer>(
    r: &DbListTablesRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        search: Option<&'a str>,
    }
    Wire {
        kind: "db_list_tables",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        schema: r.schema.as_deref(),
        search: r.search.as_deref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_inspect_table<S: Serializer>(
    r: &DbInspectTableRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        schema: &'a str,
        table: &'a str,
        preview_limit: u16,
        preview_offset: u32,
    }
    Wire {
        kind: "db_inspect_table",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        schema: &r.schema,
        table: &r.table,
        preview_limit: r.preview_limit,
        preview_offset: r.preview_offset,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_list_activity<S: Serializer>(
    r: &DbListActivityRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        include_idle: bool,
    }
    Wire {
        kind: "db_list_activity",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        include_idle: r.include_idle,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_signal_session<S: Serializer>(
    r: &DbSignalSessionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        pid: i32,
        signal: PgSessionSignalKind,
    }
    Wire {
        kind: "db_signal_session",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        pid: r.pid,
        signal: r.signal,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_stream_db_dump<S: Serializer>(
    r: &DbDumpPrepareRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        dump_id: Uuid,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        destination: DbDumpDestination,
        #[serde(skip_serializing_if = "Option::is_none")]
        s3_uri: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
    }
    Wire {
        kind: "stream_db_dump",
        dump_id: r.dump_id,
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        destination: r.destination,
        s3_uri: r.s3_uri.as_deref(),
        timeout_secs: r.timeout_secs,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_restore_begin<S: Serializer>(
    r: &DbRestoreBeginRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        restore_id: Uuid,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        total_compressed_bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<&'a str>,
    }
    Wire {
        kind: "db_restore_begin",
        restore_id: r.restore_id,
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        total_compressed_bytes: r.total_compressed_bytes,
        expected_sha256: r.expected_sha256.as_deref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_browse_keys<S: Serializer>(
    r: &RedisBrowseKeysRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        cursor: u64,
        pattern: &'a str,
        count: u16,
    }
    Wire {
        kind: "redis_browse_keys",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        cursor: r.cursor,
        pattern: &r.pattern,
        count: r.count,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_get_key<S: Serializer>(
    r: &RedisGetKeyRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        key: &'a str,
        max_items: u16,
    }
    Wire {
        kind: "redis_get_key",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        key: &r.key,
        max_items: r.max_items,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_mutate_key<S: Serializer>(
    r: &RedisMutateKeyRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        key: &'a str,
        action: RedisMutateAction,
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
    }
    Wire {
        kind: "redis_mutate_key",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        key: &r.key,
        action: r.action,
        value: r.value.as_ref().map(ExposeSecret::expose_secret),
        ttl_secs: r.ttl_secs,
    }
    .serialize(serializer)
}
