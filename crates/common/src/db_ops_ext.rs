//! Stage 6 Track 3B interactive PG16 & Redis 8 Workbench wire contracts, identifiers, and secret-safe serializers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use crate::db_ops::{
    DbConnectionCredentials, DbEngine, DbTargetSpec, MAX_DB_OPS_RESPONSE_FRAME_BYTES,
    RedisKeyPreviewDto, validate_pg_explain_target_sql,
};
use crate::error::DomainError;
use crate::host_files::{validate_base64_chunk, validate_sha256_hex};

pub use crate::db_activity_stats::PgDatabaseLiveStatsDto;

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
/// Maximum `LRANGE`/`ZRANGE` offset accepted by `RedisGetKey`.
pub const MAX_REDIS_LIST_OFFSET: u64 = 1_000_000;
/// Maximum byte length of a Redis stream ID or range bound.
pub const MAX_REDIS_STREAM_ID_LEN: usize = 64;
/// Maximum fields per Redis stream entry returned by `RedisGetKey`.
pub const MAX_REDIS_STREAM_ENTRY_FIELDS: usize = 64;
/// Maximum field-value pairs accepted by `RedisMutateAction::Xadd`.
pub const MAX_REDIS_STREAM_MUTATION_FIELDS: usize = 16;
/// Maximum byte length of a Redis hash field accepted by `Hset`/`Hdel`.
pub const MAX_REDIS_FIELD_BYTES: usize = 512;
/// Maximum byte length of a Redis stream field accepted by `Xadd`.
pub const MAX_REDIS_STREAM_FIELD_BYTES: usize = 256;
/// Maximum absolute index accepted by `RedisMutateAction::Lset`.
pub const MAX_REDIS_LSET_INDEX_ABS: i64 = 1_000_000;
/// Maximum absolute count accepted by `RedisMutateAction::Lrem`.
pub const MAX_REDIS_LREM_COUNT_ABS: i64 = 1_000;
/// Maximum trimmed ASCII byte length of a ZSET score string accepted by `Zadd`.
pub const MAX_REDIS_SCORE_LEN: usize = 32;
/// Default `SLOWLOG GET` entry count for `RedisInspectDiagnostics`.
pub const DEFAULT_REDIS_SLOWLOG_COUNT: u16 = 32;
/// Maximum `SLOWLOG GET` entry count for `RedisInspectDiagnostics`.
pub const MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT: u16 = 128;
/// Minimum statement timeout (ms) for `DbExplain`.
pub const MIN_DB_EXPLAIN_TIMEOUT_MS: u32 = 500;
/// Maximum statement timeout (ms) for `DbExplain`.
pub const MAX_DB_EXPLAIN_TIMEOUT_MS: u32 = 10_000;
/// Default statement timeout (ms) for `DbExplain`.
pub const DEFAULT_DB_EXPLAIN_TIMEOUT_MS: u32 = 5_000;
/// Maximum serialized byte size of `DbExplainResult.plan_json` (`256 KiB`).
pub const MAX_DB_EXPLAIN_JSON_BYTES: usize = 262_144;
/// Maximum recursive JSON nesting depth allowed in `DbExplainResult.plan_json`.
pub const MAX_DB_EXPLAIN_JSON_DEPTH: usize = 64;
/// Maximum lock rows returned by `DbInspectLocks`.
pub const MAX_DB_LOCKS_ROWS: usize = 200;
/// Maximum scrubbed query preview bytes per lock row in `DbLocksResult`.
pub const MAX_DB_LOCKS_QUERY_PREVIEW_BYTES: usize = 512;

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

const fn default_redis_slowlog_count() -> u16 {
    DEFAULT_REDIS_SLOWLOG_COUNT
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

fn serialize_secret_redacted<S: Serializer>(
    _val: &SecretString,
    ser: S,
) -> Result<S::Ok, S::Error> {
    ser.serialize_str("[REDACTED]")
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

/// Validates a Redis stream range bound (`^(-|\+|\(?[0-9]{1,20}(-[0-9]{1,20})?)$`, `<= 64` B).
pub fn validate_redis_stream_bound(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty() || raw.len() > MAX_REDIS_STREAM_ID_LEN {
        return Err(bad_in(format!(
            "redis stream bound must be 1..={MAX_REDIS_STREAM_ID_LEN} bytes"
        )));
    }
    if raw == "-" || raw == "+" {
        return Ok(());
    }
    let body = raw.strip_prefix('(').unwrap_or(raw);
    let valid = match body.split_once('-') {
        Some((ms, seq)) => {
            (1..=20).contains(&ms.len())
                && ms.bytes().all(|b| b.is_ascii_digit())
                && (1..=20).contains(&seq.len())
                && seq.bytes().all(|b| b.is_ascii_digit())
        }
        None => (1..=20).contains(&body.len()) && body.bytes().all(|b| b.is_ascii_digit()),
    };
    if !valid {
        return Err(bad_in(
            "redis stream bound must match ^(-|\\+|\\(?[0-9]{1,20}(-[0-9]{1,20})?)$",
        ));
    }
    Ok(())
}

/// Validates a Redis stream entry ID (`"*"` when `allow_auto`, or `^[0-9]{1,20}-[0-9]{1,20}$`).
pub fn validate_redis_stream_id(raw: &str, allow_auto: bool) -> Result<(), DomainError> {
    if allow_auto && raw == "*" {
        return Ok(());
    }
    if raw.is_empty() || raw.len() > MAX_REDIS_STREAM_ID_LEN {
        return Err(bad_in("invalid redis stream_id length"));
    }
    let Some((ms, seq)) = raw.split_once('-') else {
        return Err(bad_in(
            "redis stream_id must match ^[0-9]{1,20}-[0-9]{1,20}$",
        ));
    };
    if !(1..=20).contains(&ms.len())
        || !ms.bytes().all(|b| b.is_ascii_digit())
        || !(1..=20).contains(&seq.len())
        || !seq.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad_in(
            "redis stream_id must match ^[0-9]{1,20}-[0-9]{1,20}$",
        ));
    }
    Ok(())
}

/// Validates a Redis hash/stream field name (`1..=max_bytes`, no NUL/CR/LF).
pub fn validate_redis_field_name(raw: &str, max_bytes: usize) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > max_bytes
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
    {
        return Err(bad_in(format!(
            "redis field must be 1..={max_bytes} bytes without NUL or CR/LF"
        )));
    }
    Ok(())
}

/// Validates a Redis ZSET score string (`1..=32` ASCII non-whitespace bytes parsing a finite `f64`).
pub fn validate_redis_score(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_REDIS_SCORE_LEN
        || raw
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(bad_in(format!(
            "redis score must be 1..={MAX_REDIS_SCORE_LEN} ASCII non-whitespace bytes"
        )));
    }
    match raw.parse::<f64>() {
        Ok(val) if val.is_finite() => Ok(()),
        _ => Err(bad_in(
            "redis score must parse as a finite floating-point number (NaN/Inf forbidden)",
        )),
    }
}

/// Iteratively checks that `val` nesting depth does not exceed `max_depth` (zero recursion overflow).
pub fn check_json_max_depth(val: &serde_json::Value, max_depth: usize) -> bool {
    let mut stack = vec![(val, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return false;
        }
        match node {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                for child in map.values() {
                    stack.push((child, depth + 1));
                }
            }
            _ => {}
        }
    }
    true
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

/// Strictly closed 16-verb mutation enum for `RedisMutateKey` (NEVER accepts arbitrary command strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisMutateAction {
    Set,
    Delete,
    Expire,
    Persist,
    Hset,
    Hdel,
    Lpush,
    Rpush,
    Lset,
    Lrem,
    Sadd,
    Srem,
    Zadd,
    Zrem,
    Xadd,
    Xdel,
}

impl RedisMutateAction {
    /// Returns `true` for the legacy 3 verbs (`set|delete|expire`) using the 7-key v10 4-Eyes schema.
    pub const fn is_legacy_v10_action(self) -> bool {
        matches!(self, Self::Set | Self::Delete | Self::Expire)
    }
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbActivityListResult {
    #[serde(default)]
    pub sessions: Vec<PgSessionActivityDto>,
    #[serde(default)]
    pub truncated: bool,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_stats: Option<PgDatabaseLiveStatsDto>,
}

impl DbActivityListResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.sessions.len() > MAX_DB_ACTIVITY_ROWS {
            return Err(bad_in(format!(
                "activity sessions {} exceeds maximum {MAX_DB_ACTIVITY_ROWS}",
                self.sessions.len()
            )));
        }
        if let Some(ref stats) = self.db_stats {
            stats.validate()?;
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
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub list_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_end: Option<String>,
    #[serde(default)]
    pub stream_reverse: bool,
    #[serde(default)]
    pub zset_use_scan: bool,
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
        if self.list_offset > MAX_REDIS_LIST_OFFSET {
            return Err(bad_in(format!(
                "redis get list_offset exceeds maximum {MAX_REDIS_LIST_OFFSET}"
            )));
        }
        if let Some(ref pat) = self.field_pattern {
            validate_redis_match_pattern(pat)?;
        }
        if let Some(ref start) = self.stream_start {
            validate_redis_stream_bound(start)?;
        }
        if let Some(ref end) = self.stream_end {
            validate_redis_stream_bound(end)?;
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
pub struct RedisStreamFieldDto {
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisStreamEntryDto {
    pub id: String,
    #[serde(default)]
    pub fields: Vec<RedisStreamFieldDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisGetKeyResult {
    pub key: String,
    pub key_type: RedisKeyType,
    pub exists: bool,
    pub ttl_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pttl_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    pub total_items: u64,
    #[serde(default)]
    pub next_cursor: u64,
    #[serde(default)]
    pub list_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    #[serde(default)]
    pub list_values: Vec<String>,
    #[serde(default)]
    pub hash_entries: BTreeMap<String, String>,
    #[serde(default)]
    pub zset_entries: Vec<RedisScoredMemberDto>,
    #[serde(default)]
    pub stream_entries: Vec<RedisStreamEntryDto>,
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
            || self.stream_entries.len() > MAX_REDIS_GET_ITEMS as usize
        {
            return Err(bad_in("RedisGetKeyResult exceeds item bounds"));
        }
        if let Some(ref val) = self.string_value
            && val.len() > MAX_REDIS_GET_VALUE_BYTES
        {
            return Err(bad_in("RedisGetKeyResult string_value exceeds 64 KiB cap"));
        }
        let mut stream_value_bytes: usize = 0;
        for entry in &self.stream_entries {
            if entry.fields.len() > MAX_REDIS_STREAM_ENTRY_FIELDS {
                return Err(bad_in(
                    "RedisGetKeyResult stream entry exceeds 64-field cap",
                ));
            }
            for f in &entry.fields {
                stream_value_bytes = stream_value_bytes.saturating_add(f.value.len());
            }
        }
        if stream_value_bytes > MAX_REDIS_GET_VALUE_BYTES {
            return Err(bad_in(
                "RedisGetKeyResult stream_entries aggregate value bytes exceeds 64 KiB cap",
            ));
        }
        check_response_frame_bound(self)
    }
}

/// Redacted field-value pair for `RedisMutateAction::Xadd` (plaintext exposed only via wire serializer).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisStreamMutationField {
    pub field: String,
    #[serde(serialize_with = "serialize_secret_redacted")]
    pub value: SecretString,
}

impl core::fmt::Debug for RedisStreamMutationField {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RedisStreamMutationField")
            .field("field", &self.field)
            .field("value", &"[REDACTED]")
            .finish()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_fields: Option<Vec<RedisStreamMutationField>>,
}

impl RedisMutateKeyRequest {
    fn validate_required_value(&self, label: &str) -> Result<(), DomainError> {
        let val = self
            .value
            .as_ref()
            .ok_or_else(|| bad_in(format!("RedisMutateAction::{label} requires 'value'")))?;
        let raw = val.expose_secret();
        if raw.len() > MAX_REDIS_MUTATE_VALUE_BYTES || raw.contains('\0') {
            return Err(bad_in(format!(
                "redis mutation value exceeds {MAX_REDIS_MUTATE_VALUE_BYTES} bytes or contains NUL"
            )));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Redis {
            return Err(bad_in("RedisMutateKey requires redis engine"));
        }
        validate_redis_key(&self.key)?;
        let (
            allow_val,
            allow_ttl,
            allow_field,
            allow_index,
            allow_count,
            allow_score,
            allow_sid,
            allow_sfields,
        ) = match self.action {
            RedisMutateAction::Set => (true, true, false, false, false, false, false, false),
            RedisMutateAction::Delete | RedisMutateAction::Persist => {
                (false, false, false, false, false, false, false, false)
            }
            RedisMutateAction::Expire => (false, true, false, false, false, false, false, false),
            RedisMutateAction::Hset => (true, false, true, false, false, false, false, false),
            RedisMutateAction::Hdel => (false, false, true, false, false, false, false, false),
            RedisMutateAction::Lpush
            | RedisMutateAction::Rpush
            | RedisMutateAction::Sadd
            | RedisMutateAction::Srem
            | RedisMutateAction::Zrem => (true, false, false, false, false, false, false, false),
            RedisMutateAction::Lset => (true, false, false, true, false, false, false, false),
            RedisMutateAction::Lrem => (true, false, false, false, true, false, false, false),
            RedisMutateAction::Zadd => (true, false, false, false, false, true, false, false),
            RedisMutateAction::Xadd => (false, false, false, false, false, false, true, true),
            RedisMutateAction::Xdel => (false, false, false, false, false, false, true, false),
        };
        if (!allow_val && self.value.is_some())
            || (!allow_ttl && self.ttl_secs.is_some())
            || (!allow_field && self.field.is_some())
            || (!allow_index && self.index.is_some())
            || (!allow_count && self.count.is_some())
            || (!allow_score && self.score.is_some())
            || (!allow_sid && self.stream_id.is_some())
            || (!allow_sfields && self.stream_fields.is_some())
        {
            return Err(bad_in(format!(
                "RedisMutateAction::{:?} received unsupported mutation fields",
                self.action
            )));
        }

        match self.action {
            RedisMutateAction::Set => {
                self.validate_required_value("Set")?;
                if let Some(ttl) = self.ttl_secs
                    && !(1..=MAX_REDIS_TTL_SECS).contains(&ttl)
                {
                    return Err(bad_in(format!(
                        "redis ttl_secs must be 1..={MAX_REDIS_TTL_SECS}"
                    )));
                }
            }
            RedisMutateAction::Delete | RedisMutateAction::Persist => {}
            RedisMutateAction::Expire => {
                let ttl = self
                    .ttl_secs
                    .ok_or_else(|| bad_in("RedisMutateAction::Expire requires 'ttl_secs'"))?;
                if !(1..=MAX_REDIS_TTL_SECS).contains(&ttl) {
                    return Err(bad_in(format!(
                        "redis ttl_secs must be 1..={MAX_REDIS_TTL_SECS}"
                    )));
                }
            }
            RedisMutateAction::Hset => {
                let f = self
                    .field
                    .as_deref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Hset requires 'field'"))?;
                validate_redis_field_name(f, MAX_REDIS_FIELD_BYTES)?;
                self.validate_required_value("Hset")?;
            }
            RedisMutateAction::Hdel => {
                let f = self
                    .field
                    .as_deref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Hdel requires 'field'"))?;
                validate_redis_field_name(f, MAX_REDIS_FIELD_BYTES)?;
            }
            RedisMutateAction::Lpush => self.validate_required_value("Lpush")?,
            RedisMutateAction::Rpush => self.validate_required_value("Rpush")?,
            RedisMutateAction::Lset => {
                let idx = self
                    .index
                    .ok_or_else(|| bad_in("RedisMutateAction::Lset requires 'index'"))?;
                if !(-MAX_REDIS_LSET_INDEX_ABS..=MAX_REDIS_LSET_INDEX_ABS).contains(&idx) {
                    return Err(bad_in(format!(
                        "redis lset index must be -{}..={}",
                        MAX_REDIS_LSET_INDEX_ABS, MAX_REDIS_LSET_INDEX_ABS
                    )));
                }
                self.validate_required_value("Lset")?;
            }
            RedisMutateAction::Lrem => {
                self.validate_required_value("Lrem")?;
                if let Some(cnt) = self.count
                    && !(-MAX_REDIS_LREM_COUNT_ABS..=MAX_REDIS_LREM_COUNT_ABS).contains(&cnt)
                {
                    return Err(bad_in(format!(
                        "redis lrem count must be -{}..={}",
                        MAX_REDIS_LREM_COUNT_ABS, MAX_REDIS_LREM_COUNT_ABS
                    )));
                }
            }
            RedisMutateAction::Sadd => self.validate_required_value("Sadd")?,
            RedisMutateAction::Srem => self.validate_required_value("Srem")?,
            RedisMutateAction::Zadd => {
                let score = self
                    .score
                    .as_deref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Zadd requires 'score'"))?;
                validate_redis_score(score)?;
                self.validate_required_value("Zadd")?;
            }
            RedisMutateAction::Zrem => self.validate_required_value("Zrem")?,
            RedisMutateAction::Xadd => {
                if let Some(ref sid) = self.stream_id {
                    validate_redis_stream_id(sid, true)?;
                }
                let fields = self
                    .stream_fields
                    .as_deref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Xadd requires 'stream_fields'"))?;
                if fields.is_empty() || fields.len() > MAX_REDIS_STREAM_MUTATION_FIELDS {
                    return Err(bad_in(format!(
                        "redis xadd stream_fields must have 1..={MAX_REDIS_STREAM_MUTATION_FIELDS} entries"
                    )));
                }
                let mut total_val_bytes: usize = 0;
                for entry in fields {
                    validate_redis_field_name(&entry.field, MAX_REDIS_STREAM_FIELD_BYTES)?;
                    let raw = entry.value.expose_secret();
                    if raw.contains('\0') {
                        return Err(bad_in(
                            "redis xadd stream_fields value must not contain NUL",
                        ));
                    }
                    total_val_bytes = total_val_bytes.saturating_add(raw.len());
                }
                if total_val_bytes > MAX_REDIS_MUTATE_VALUE_BYTES {
                    return Err(bad_in(format!(
                        "redis xadd aggregate value bytes exceeds {MAX_REDIS_MUTATE_VALUE_BYTES} bytes"
                    )));
                }
            }
            RedisMutateAction::Xdel => {
                let sid = self
                    .stream_id
                    .as_deref()
                    .ok_or_else(|| bad_in("RedisMutateAction::Xdel requires 'stream_id'"))?;
                validate_redis_stream_id(sid, false)?;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_entry_id: Option<String>,
    pub duration_ms: u64,
}

impl RedisMutateKeyResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_redis_key(&self.key)?;
        if let Some(ref sid) = self.stream_entry_id {
            validate_redis_stream_id(sid, false)?;
        }
        check_response_frame_bound(self)
    }
}

// ---------------------------------------------------------------------------
// Stage 8.3 Redis Diagnostics (`INFO` + `SLOWLOG`) & PostgreSQL 16 Deep Studio (`EXPLAIN` + `pg_locks`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisInspectDiagnosticsRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default = "default_redis_slowlog_count")]
    pub slowlog_count: u16,
}

impl RedisInspectDiagnosticsRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Redis {
            return Err(bad_in("RedisInspectDiagnostics requires redis engine"));
        }
        if !(1..=MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT).contains(&self.slowlog_count) {
            return Err(bad_in(format!(
                "redis diagnostics slowlog_count must be 1..={MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisSlowlogEntryDto {
    pub id: i64,
    pub timestamp_unix: i64,
    pub duration_us: u64,
    pub command_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisDiagnosticsResult {
    pub server_version: String,
    pub uptime_secs: u64,
    pub used_memory_bytes: u64,
    pub used_memory_peak_bytes: u64,
    pub used_memory_rss_bytes: u64,
    pub maxmemory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_fragmentation_ratio: Option<String>,
    pub connected_clients: u32,
    pub blocked_clients: u32,
    pub instantaneous_ops_per_sec: u64,
    pub keyspace_hits: u64,
    pub keyspace_misses: u64,
    pub evicted_keys: u64,
    pub expired_keys: u64,
    pub total_keys: u64,
    #[serde(default)]
    pub slowlog_entries: Vec<RedisSlowlogEntryDto>,
    #[serde(default)]
    pub slowlog_truncated: bool,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
}

impl RedisDiagnosticsResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.server_version.len() > 256 || self.server_version.contains('\0') {
            return Err(bad_in("invalid server_version in RedisDiagnosticsResult"));
        }
        if self.slowlog_entries.len() > MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT as usize {
            return Err(bad_in(
                "RedisDiagnosticsResult slowlog_entries exceeds maximum 128",
            ));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbExplainRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub sql: String,
    #[serde(default)]
    pub analyze: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
}

impl DbExplainRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbExplain requires postgres engine"));
        }
        let _ = validate_pg_explain_target_sql(&self.sql)?;
        if let Some(ms) = self.timeout_ms
            && !(MIN_DB_EXPLAIN_TIMEOUT_MS..=MAX_DB_EXPLAIN_TIMEOUT_MS).contains(&ms)
        {
            return Err(bad_in(format!(
                "DbExplain timeout_ms must be {MIN_DB_EXPLAIN_TIMEOUT_MS}..={MAX_DB_EXPLAIN_TIMEOUT_MS}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbExplainResult {
    pub analyze: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planning_time_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_time_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost: Option<f64>,
    pub plan_json: serde_json::Value,
    #[serde(default)]
    pub truncated: bool,
    pub duration_ms: u64,
}

impl DbExplainResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        for opt in [
            self.planning_time_ms,
            self.execution_time_ms,
            self.total_cost,
        ] {
            if opt.is_some_and(|v| !v.is_finite()) {
                return Err(bad_in(
                    "DbExplainResult contains non-finite timing/cost metric",
                ));
            }
        }
        let plan_len = serde_json::to_vec(&self.plan_json)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if plan_len > MAX_DB_EXPLAIN_JSON_BYTES {
            return Err(bad_in(format!(
                "DbExplainResult plan_json ({plan_len} B) exceeds {MAX_DB_EXPLAIN_JSON_BYTES} B cap"
            )));
        }
        if !check_json_max_depth(&self.plan_json, MAX_DB_EXPLAIN_JSON_DEPTH) {
            return Err(bad_in(format!(
                "DbExplainResult plan_json nesting depth exceeds {MAX_DB_EXPLAIN_JSON_DEPTH}"
            )));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbInspectLocksRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default)]
    pub only_blocking: bool,
}

impl DbInspectLocksRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        if self.target.engine != DbEngine::Postgres {
            return Err(bad_in("DbInspectLocks requires postgres engine"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgLockSessionDto {
    pub pid: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_event_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_event: Option<String>,
    #[serde(default)]
    pub blocking_pids: Vec<i32>,
    pub duration_ms: u64,
    pub query_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_type: Option<String>,
    pub granted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_name: Option<String>,
    #[serde(default)]
    pub is_current_backend: bool,
    #[serde(default)]
    pub is_blocker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbLocksResult {
    #[serde(default)]
    pub locks: Vec<PgLockSessionDto>,
    pub waiting_count: u32,
    #[serde(default)]
    pub blocking_root_pids: Vec<i32>,
    #[serde(default)]
    pub truncated: bool,
    pub captured_at: DateTime<Utc>,
    pub duration_ms: u64,
}

impl DbLocksResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.locks.len() > MAX_DB_LOCKS_ROWS || self.blocking_root_pids.len() > MAX_DB_LOCKS_ROWS
        {
            return Err(bad_in(format!(
                "DbLocksResult exceeds maximum {MAX_DB_LOCKS_ROWS} rows"
            )));
        }
        for row in &self.locks {
            if row.query_preview.len() > MAX_DB_LOCKS_QUERY_PREVIEW_BYTES
                || row.query_preview.contains('\0')
            {
                return Err(bad_in(
                    "DbLocksResult query_preview exceeds 512 B cap or contains NUL",
                ));
            }
        }
        check_response_frame_bound(self)
    }
}
