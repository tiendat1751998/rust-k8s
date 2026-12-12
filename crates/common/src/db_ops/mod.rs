//! Stage 5 M5 Quick PostgreSQL & Redis DB Ops shared wire contracts, enums, and constants.

#![forbid(unsafe_code)]

mod validators;
mod wire;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use crate::docker_stacks::is_valid_docker_name;
use crate::error::DomainError;
use crate::s3::parse_s3_uri_parts;
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

pub use validators::{
    ValidatedPgReadOnlySql, validate_pg_explain_target_sql, validate_pg_readonly_sql,
    validate_redis_readonly_command,
};
pub(crate) use wire::{
    serialize_wire_db_dump_prepare, serialize_wire_db_inspect, serialize_wire_db_query,
};

pub const MAX_DB_QUERY_BYTES: usize = 16_384;
pub const MAX_DB_QUERY_ROWS: usize = 200;
pub const MAX_DB_QUERY_OUTPUT_BYTES: usize = 262_144;
pub const DB_PG_STATEMENT_TIMEOUT_MS: u32 = 5_000;
pub const DB_PG_LOCK_TIMEOUT_MS: u32 = 2_000;
pub const MAX_REDIS_SCAN_COUNT: u16 = 100;
pub const MAX_REDIS_SLOWLOG_COUNT: u16 = 50;
pub const MAX_REDIS_COLLECTION_ITEMS: usize = 200;
pub const MAX_REDIS_DUMP_KEYS: usize = 2_000;
pub const MAX_DB_DUMP_COMPRESSED_BYTES: usize = 16_777_216;
pub const DB_DUMP_CHUNK_BYTES: usize = 524_288;
pub const MAX_DB_DUMP_CHUNK_B64_LEN: usize = 700_000;
pub const DB_DUMP_STAGED_TTL_SECS: u64 = 120;
pub const MAX_DB_STAGED_DUMPS: usize = 2;
pub const MAX_DB_INSPECT_TABLES: usize = 200;
pub const MAX_DB_INSPECT_QUERIES: usize = 25;
pub const MAX_DB_OPS_RESPONSE_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 2048;
pub const DB_DUMP_DIR_MODE: u32 = 0o700;
pub const DB_DUMP_FILE_MODE: u32 = 0o600;

const MIN_DUMP_TIMEOUT_SECS: u32 = 15;
const MAX_DUMP_TIMEOUT_SECS: u32 = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbEngine {
    Postgres,
    Redis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbAccessMode {
    DockerContainer,
    HostTcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbTlsMode {
    Disable,
    #[default]
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
    Tls,
}

impl DbTlsMode {
    pub const fn as_pg_sslmode(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull | Self::Tls => "verify-full",
        }
    }

    pub const fn enables_redis_tls(self) -> bool {
        matches!(
            self,
            Self::Require | Self::VerifyCa | Self::VerifyFull | Self::Tls
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbConnectionStatus {
    Healthy,
    Unreachable,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbDumpDestination {
    Download,
    S3,
}

/// Strictly closed 19-command allowlist for read-only Redis inspection and querying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisReadOnlyCommand {
    Ping,
    Info,
    DbSize,
    Type,
    Ttl,
    Pttl,
    Get,
    StrLen,
    HGetAll,
    HKeys,
    HLen,
    LRange,
    LLen,
    SMembers,
    SCard,
    ZRange,
    ZCard,
    Scan,
    SlowlogGet,
}

impl RedisReadOnlyCommand {
    pub const fn as_redis_argv(self) -> &'static [&'static str] {
        match self {
            Self::Ping => &["PING"],
            Self::Info => &["INFO"],
            Self::DbSize => &["DBSIZE"],
            Self::Type => &["TYPE"],
            Self::Ttl => &["TTL"],
            Self::Pttl => &["PTTL"],
            Self::Get => &["GET"],
            Self::StrLen => &["STRLEN"],
            Self::HGetAll => &["HGETALL"],
            Self::HKeys => &["HKEYS"],
            Self::HLen => &["HLEN"],
            Self::LRange => &["LRANGE"],
            Self::LLen => &["LLEN"],
            Self::SMembers => &["SMEMBERS"],
            Self::SCard => &["SCARD"],
            Self::ZRange => &["ZRANGE"],
            Self::ZCard => &["ZCARD"],
            Self::Scan => &["SCAN"],
            Self::SlowlogGet => &["SLOWLOG", "GET"],
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbTargetSpec {
    pub engine: DbEngine,
    pub access_mode: DbAccessMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_db: Option<u8>,
    #[serde(default)]
    pub tls_mode: DbTlsMode,
}

impl DbTargetSpec {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self.access_mode {
            DbAccessMode::DockerContainer => {
                let cname = self
                    .container_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| bad_in("docker_container requires container_name"))?;
                if !is_valid_docker_name(cname) {
                    return Err(bad_in(format!("invalid container_name '{cname}'")));
                }
            }
            DbAccessMode::HostTcp => {
                if self.host.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    return Err(bad_in("host_tcp requires host"));
                }
            }
        }
        if let Some(ref host) = self.host
            && (host.is_empty() || host.len() > 255 || has_forbidden_db_ident_chars(host))
        {
            return Err(bad_in("invalid database host"));
        }
        if self.port == Some(0) {
            return Err(bad_in("database port must be 1..=65535"));
        }
        if let Some(ref db) = self.database
            && (db.is_empty() || db.len() > 128 || has_forbidden_db_ident_chars(db))
        {
            return Err(bad_in("invalid database name"));
        }
        if self.redis_db.is_some_and(|rdb| rdb > 15) {
            return Err(bad_in("redis_db must be 0..=15"));
        }
        Ok(())
    }
}

/// Database credentials whose `password` redacts to `"[REDACTED]"` on Debug/Serialize.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbConnectionCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_redacted_opt"
    )]
    pub password: Option<SecretString>,
}

impl DbConnectionCredentials {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref u) = self.username
            && (u.is_empty() || u.len() > 128 || has_forbidden_db_ident_chars(u))
        {
            return Err(bad_in("invalid database username"));
        }
        if let Some(ref p) = self.password {
            let raw = p.expose_secret();
            if raw.len() > 4096 || raw.contains('\0') {
                return Err(bad_in(
                    "database password exceeds 4096 bytes or contains NUL",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbInspectRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
}

impl DbInspectRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbQueryRequest {
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_command: Option<RedisReadOnlyCommand>,
    #[serde(default)]
    pub redis_args: Vec<String>,
}

impl DbQueryRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        match self.target.engine {
            DbEngine::Postgres => {
                let sql = self
                    .sql
                    .as_deref()
                    .ok_or_else(|| bad_in("postgres DbQuery requires 'sql'"))?;
                if self.redis_command.is_some() || !self.redis_args.is_empty() {
                    return Err(bad_in("postgres DbQuery forbids redis fields"));
                }
                let _ = validate_pg_readonly_sql(sql)?;
            }
            DbEngine::Redis => {
                let cmd = self
                    .redis_command
                    .ok_or_else(|| bad_in("redis DbQuery requires 'redis_command'"))?;
                if self.sql.is_some() {
                    return Err(bad_in("redis DbQuery forbids 'sql'"));
                }
                validate_redis_readonly_command(cmd, &self.redis_args)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpPrepareRequest {
    pub dump_id: Uuid,
    pub target: DbTargetSpec,
    #[serde(default)]
    pub credentials: DbConnectionCredentials,
    pub destination: DbDumpDestination,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
}

impl DbDumpPrepareRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.target.validate()?;
        self.credentials.validate()?;
        match self.destination {
            DbDumpDestination::Download if self.s3_uri.is_some() => {
                return Err(bad_in("download dump forbids s3_uri"));
            }
            DbDumpDestination::S3 => {
                let uri = self
                    .s3_uri
                    .as_deref()
                    .ok_or_else(|| bad_in("s3 dump requires s3_uri"))?;
                parse_s3_uri_parts(uri, false).map_err(bad_in)?;
            }
            DbDumpDestination::Download => {}
        }
        if let Some(t) = self.timeout_secs
            && !(MIN_DUMP_TIMEOUT_SECS..=MAX_DUMP_TIMEOUT_SECS).contains(&t)
        {
            return Err(bad_in(format!(
                "dump timeout_secs must be {MIN_DUMP_TIMEOUT_SECS}..={MAX_DUMP_TIMEOUT_SECS}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpReadChunkRequest {
    pub dump_id: Uuid,
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
}

impl DbDumpReadChunkRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.offset > MAX_DB_DUMP_COMPRESSED_BYTES as u64 {
            return Err(bad_in("dump offset exceeds max dump size"));
        }
        if let Some(mb) = self.max_bytes
            && (mb == 0 || (mb as usize) > DB_DUMP_CHUNK_BYTES)
        {
            return Err(bad_in(format!(
                "max_bytes must be 1..={DB_DUMP_CHUNK_BYTES}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgTableStatDto {
    pub schema: String,
    pub name: String,
    pub row_estimate: i64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgActiveQueryDto {
    pub pid: i32,
    pub username: String,
    pub state: String,
    pub duration_ms: u64,
    pub query_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisKeyPreviewDto {
    pub key: String,
    pub key_type: String,
    pub ttl_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbInspectSnapshot {
    pub engine: DbEngine,
    pub status: DbConnectionStatus,
    pub server_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_connections: Option<u32>,
    #[serde(default)]
    pub pg_schemas: Vec<String>,
    #[serde(default)]
    pub pg_tables: Vec<PgTableStatDto>,
    #[serde(default)]
    pub pg_active_queries: Vec<PgActiveQueryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_used_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_connected_clients: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_uptime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_total_keys: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_ops_per_sec: Option<u64>,
    #[serde(default)]
    pub redis_info_sections: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub redis_key_preview: Vec<RedisKeyPreviewDto>,
    pub duration_ms: u64,
    pub captured_at: DateTime<Utc>,
}

impl DbInspectSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.server_version.len() > 256 || self.server_version.contains('\0') {
            return Err(bad_in("invalid server_version"));
        }
        if self.pg_schemas.len() > MAX_DB_INSPECT_TABLES
            || self.pg_tables.len() > MAX_DB_INSPECT_TABLES
            || self.pg_active_queries.len() > MAX_DB_INSPECT_QUERIES
            || self.redis_key_preview.len() > MAX_REDIS_SCAN_COUNT as usize
        {
            return Err(bad_in("DbInspectSnapshot collection bounds exceeded"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbQueryOutput {
    pub engine: DbEngine,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub rows: Vec<Vec<Option<String>>>,
    pub row_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_output: Option<String>,
    pub truncated: bool,
    pub duration_ms: u64,
}

impl DbQueryOutput {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.rows.len() > MAX_DB_QUERY_ROWS || self.columns.len() > 256 {
            return Err(bad_in("DbQueryOutput exceeds row/column bounds"));
        }
        if let Some(ref raw) = self.raw_output
            && (raw.len() > MAX_DB_QUERY_OUTPUT_BYTES || raw.contains('\0'))
        {
            return Err(bad_in(
                "DbQueryOutput raw_output exceeds cap or contains NUL",
            ));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpPreparedResult {
    pub dump_id: Uuid,
    pub engine: DbEngine,
    pub destination: DbDumpDestination,
    pub filename: String,
    pub compressed_bytes: u64,
    pub sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub truncated: bool,
    pub duration_ms: u64,
}

impl DbDumpPreparedResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.filename.is_empty()
            || self.filename.len() > 256
            || self.filename.contains('/')
            || self.filename.contains('\\')
            || self.filename.contains('\0')
        {
            return Err(bad_in("invalid dump filename"));
        }
        if self.compressed_bytes > MAX_DB_DUMP_COMPRESSED_BYTES as u64 {
            return Err(bad_in("compressed_bytes exceeds max dump size"));
        }
        if self.sha256_hex.len() != 64 || !self.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad_in("invalid sha256_hex"));
        }
        check_response_frame_bound(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpChunkResult {
    pub dump_id: Uuid,
    pub offset: u64,
    pub data_b64: String,
    pub chunk_bytes: u32,
    pub total_bytes: u64,
    pub eof: bool,
}

impl DbDumpChunkResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.data_b64.len() > MAX_DB_DUMP_CHUNK_B64_LEN
            || (self.chunk_bytes as usize) > DB_DUMP_CHUNK_BYTES
            || self.total_bytes > MAX_DB_DUMP_COMPRESSED_BYTES as u64
        {
            return Err(bad_in("DbDumpChunkResult exceeds bounds"));
        }
        check_response_frame_bound(self)
    }
}

/// Rejects CLI flag prefixes, libpq conninfo / URI delimiters, SQL comment /
/// quote / dollar-quote / statement-separator metacharacters, and control or
/// whitespace characters in database host, database name, and username fields.
fn has_forbidden_db_ident_chars(s: &str) -> bool {
    s.starts_with('-')
        || s.contains("--")
        || s.contains("://")
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '\'' | '"' | '\\' | '=' | '$' | '/' | '*' | ';')
        })
}
