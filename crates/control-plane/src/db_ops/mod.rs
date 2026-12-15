//! Stage 5 M5 Pillar B — Quick PostgreSQL & Redis Read-Only DB Ops
//! (`db_connections` CRUD, live inspect, bounded read-only query, and chunked/S3 `.gz` dumps).

#![forbid(unsafe_code)]

pub mod actions;
pub mod connections;
pub mod dump;
pub mod dump_stream;
pub mod pg_inspector;
pub mod redis_browser;
pub mod restore;

use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use common::{
    DbAccessMode, DbConnectionCredentials, DbConnectionStatus, DbDumpDestination, DbEngine,
    DbTargetSpec, DbTlsMode, ErrorCode, InStreamRedactor, NodeId, RedisReadOnlyCommand, UserId,
    WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    GovernanceApprovalAudit, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::StepUpVerified;
use crate::error::AppError;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub(crate) const MIN_SCRUB_LEN: usize = 4;
const DEFAULT_PG_PORT: u16 = 5432;
const DEFAULT_REDIS_PORT: u16 = 6379;

const fn default_true() -> bool {
    true
}

const fn default_dump_download() -> DbDumpDestination {
    DbDumpDestination::Download
}

/// Sanitized public DTO for `db_connections` (never exposes `password_enc` or plaintext password).
#[derive(Debug, Clone, Serialize)]
pub struct DbConnectionDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub name: String,
    pub db_engine: DbEngine,
    pub access_mode: DbAccessMode,
    pub container_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub database_name: Option<String>,
    pub username: Option<String>,
    pub has_password: bool,
    pub password_key_version: i16,
    pub tls_mode: DbTlsMode,
    pub read_only_only: bool,
    pub last_inspected_at: Option<DateTime<Utc>>,
    pub last_status: DbConnectionStatus,
    pub last_error: Option<String>,
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Internal connection record including optional encrypted password blob for out-of-TX decryption.
pub(crate) struct LoadedDbConnection {
    pub dto: DbConnectionDto,
    pub password_enc: Option<Vec<u8>>,
}

impl LoadedDbConnection {
    pub(crate) fn to_target_spec(&self) -> Result<DbTargetSpec, AppError> {
        let (database, redis_db) = match self.dto.db_engine {
            DbEngine::Postgres => (self.dto.database_name.clone(), None),
            DbEngine::Redis => {
                let rdb = match self.dto.database_name.as_deref() {
                    Some(raw) => Some(raw.parse::<u8>().map_err(|_| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            "redis database_name must be an integer 0..=15",
                        )
                    })?),
                    None => None,
                };
                (None, rdb)
            }
        };
        let spec = DbTargetSpec {
            engine: self.dto.db_engine,
            access_mode: self.dto.access_mode,
            container_name: self.dto.container_name.clone(),
            host: Some(self.dto.host.clone()),
            port: Some(self.dto.port),
            database,
            redis_db,
            tls_mode: self.dto.tls_mode,
        };
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListDbConnectionsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub db_engine: Option<DbEngine>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDbConnectionRequest {
    pub node_id: NodeId,
    pub name: String,
    pub db_engine: DbEngine,
    pub access_mode: DbAccessMode,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub tls_mode: Option<DbTlsMode>,
    #[serde(default = "default_true")]
    pub read_only_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDbConnectionRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub access_mode: Option<DbAccessMode>,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database_name: Option<String>,
    #[serde(default)]
    pub clear_database_name: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub clear_username: bool,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub tls_mode: Option<DbTlsMode>,
    #[serde(default)]
    pub read_only_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbQueryHttpRequest {
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub redis_command: Option<RedisReadOnlyCommand>,
    #[serde(default)]
    pub redis_args: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpHttpRequest {
    #[serde(default = "default_dump_download")]
    pub destination: DbDumpDestination,
    #[serde(default)]
    pub s3_uri: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
}

impl Default for DbDumpHttpRequest {
    fn default() -> Self {
        Self {
            destination: DbDumpDestination::Download,
            s3_uri: None,
            timeout_secs: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DbDumpS3Response {
    pub dump_id: Uuid,
    pub engine: DbEngine,
    pub filename: String,
    pub s3_uri: String,
    pub s3_key: String,
    pub sha256: String,
    pub compressed_bytes: u64,
    pub truncated: bool,
    pub duration_ms: u64,
}

pub(crate) struct RawDbConnInput<'a> {
    pub node_id: NodeId,
    pub name: &'a str,
    pub db_engine: DbEngine,
    pub access_mode: DbAccessMode,
    pub container_name: Option<&'a str>,
    pub host: Option<&'a str>,
    pub port: Option<u16>,
    pub database_name: Option<&'a str>,
    pub username: Option<&'a str>,
    pub password: Option<&'a SecretString>,
    pub tls_mode: DbTlsMode,
    pub read_only_only: bool,
}

pub(crate) struct NormalizedDbConn {
    pub node_id: NodeId,
    pub name: String,
    pub db_engine: DbEngine,
    pub access_mode: DbAccessMode,
    pub container_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub database_name: Option<String>,
    pub username: Option<String>,
    pub tls_mode: DbTlsMode,
    pub read_only_only: bool,
}

fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

pub(crate) fn reject_imds_host(host: &str) -> Result<(), AppError> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        let forbidden = match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified() || v4.is_multicast(),
            IpAddr::V6(v6) => {
                let s0 = v6.segments()[0];
                v6.is_unspecified()
                    || v6.is_multicast()
                    || (s0 & 0xffc0) == 0xfe80
                    || (s0 & 0xfe00) == 0xfc00
                    || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
            }
        };
        if forbidden {
            return Err(bad_in(format!(
                "database host '{host}' targets a forbidden link-local/IMDS/ULA address"
            )));
        }
    }
    Ok(())
}

pub(crate) fn normalize_db_conn(raw: &RawDbConnInput<'_>) -> Result<NormalizedDbConn, AppError> {
    let clean_name = raw.name.trim();
    if clean_name.is_empty()
        || clean_name.chars().count() > 128
        || clean_name.chars().any(char::is_control)
    {
        return Err(bad_in(
            "connection name must be 1..=128 printable characters",
        ));
    }
    if raw.db_engine == DbEngine::Postgres && raw.tls_mode == DbTlsMode::Tls {
        return Err(bad_in(
            "postgres connections must use tls_mode disable|prefer|require|verify_ca|verify_full",
        ));
    }
    let clean_container = raw
        .container_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    match raw.access_mode {
        DbAccessMode::DockerContainer if clean_container.is_none() => {
            return Err(bad_in(
                "docker_container access_mode requires container_name",
            ));
        }
        DbAccessMode::HostTcp if clean_container.is_some() => {
            return Err(bad_in("host_tcp access_mode forbids container_name"));
        }
        _ => {}
    }
    let clean_host = raw
        .host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| Ipv4Addr::LOCALHOST.to_string(), str::to_owned);
    reject_imds_host(&clean_host)?;

    let effective_port = raw.port.unwrap_or(match raw.db_engine {
        DbEngine::Postgres => DEFAULT_PG_PORT,
        DbEngine::Redis => DEFAULT_REDIS_PORT,
    });
    let clean_db = raw
        .database_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let clean_user = raw
        .username
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let (pg_db, redis_db) = match raw.db_engine {
        DbEngine::Postgres => (clean_db.clone(), None),
        DbEngine::Redis => {
            let rdb = match clean_db.as_deref() {
                Some(s) => {
                    let n = s
                        .parse::<u8>()
                        .map_err(|_| bad_in("redis database_name must be an integer 0..=15"))?;
                    if n > 15 {
                        return Err(bad_in("redis database_name must be 0..=15"));
                    }
                    Some(n)
                }
                None => None,
            };
            (None, rdb)
        }
    };

    DbTargetSpec {
        engine: raw.db_engine,
        access_mode: raw.access_mode,
        container_name: clean_container.clone(),
        host: Some(clean_host.clone()),
        port: Some(effective_port),
        database: pg_db,
        redis_db,
        tls_mode: raw.tls_mode,
    }
    .validate()?;
    DbConnectionCredentials {
        username: clean_user.clone(),
        password: raw.password.cloned(),
    }
    .validate()?;

    if let Some(pw) = raw.password {
        let trimmed_pw = pw.expose_secret().trim();
        if trimmed_pw.starts_with("vault:") || trimmed_pw.starts_with("env:") {
            let _parsed = common::SecretRefName::parse(trimmed_pw)?;
        }
    }

    Ok(NormalizedDbConn {
        node_id: raw.node_id,
        name: clean_name.to_owned(),
        db_engine: raw.db_engine,
        access_mode: raw.access_mode,
        container_name: clean_container,
        host: clean_host,
        port: effective_port,
        database_name: clean_db,
        username: clean_user,
        tls_mode: raw.tls_mode,
        read_only_only: raw.read_only_only,
    })
}

pub(crate) fn row_to_conn_dto(row: &sqlx::postgres::PgRow) -> Result<DbConnectionDto, AppError> {
    let port_i32: i32 = row.try_get("port")?;
    let port = u16::try_from(port_i32).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt db_connections.port '{port_i32}'"),
        )
    })?;
    Ok(DbConnectionDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        node_id: NodeId::from_uuid(row.try_get("node_id")?),
        name: row.try_get("name")?,
        db_engine: parse_db_engine_db(&row.try_get::<String, _>("db_engine")?)?,
        access_mode: parse_db_access_mode_db(&row.try_get::<String, _>("access_mode")?)?,
        container_name: row.try_get("container_name")?,
        host: row.try_get("host")?,
        port,
        database_name: row.try_get("database_name")?,
        username: row.try_get("username")?,
        has_password: row.try_get("has_password")?,
        password_key_version: row.try_get("password_key_version")?,
        tls_mode: parse_db_tls_mode_db(&row.try_get::<String, _>("tls_mode")?)?,
        read_only_only: row.try_get("read_only_only")?,
        last_inspected_at: row.try_get("last_inspected_at")?,
        last_status: parse_db_status_db(&row.try_get::<String, _>("last_status")?)?,
        last_error: row.try_get("last_error")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub(crate) const fn db_engine_as_str(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::Postgres => "postgres",
        DbEngine::Redis => "redis",
    }
}

pub(crate) fn parse_db_engine_db(raw: &str) -> Result<DbEngine, AppError> {
    match raw {
        "postgres" => Ok(DbEngine::Postgres),
        "redis" => Ok(DbEngine::Redis),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt db_connections.db_engine '{other}'"),
        )),
    }
}

pub(crate) const fn db_access_mode_as_str(mode: DbAccessMode) -> &'static str {
    match mode {
        DbAccessMode::DockerContainer => "docker_container",
        DbAccessMode::HostTcp => "host_tcp",
    }
}

pub(crate) fn parse_db_access_mode_db(raw: &str) -> Result<DbAccessMode, AppError> {
    match raw {
        "docker_container" => Ok(DbAccessMode::DockerContainer),
        "host_tcp" => Ok(DbAccessMode::HostTcp),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt db_connections.access_mode '{other}'"),
        )),
    }
}

pub(crate) const fn db_tls_mode_as_str(mode: DbTlsMode) -> &'static str {
    match mode {
        DbTlsMode::Disable => "disable",
        DbTlsMode::Prefer => "prefer",
        DbTlsMode::Require => "require",
        DbTlsMode::VerifyCa => "verify_ca",
        DbTlsMode::VerifyFull => "verify_full",
        DbTlsMode::Tls => "tls",
    }
}

pub(crate) fn parse_db_tls_mode_db(raw: &str) -> Result<DbTlsMode, AppError> {
    match raw {
        "disable" => Ok(DbTlsMode::Disable),
        "prefer" => Ok(DbTlsMode::Prefer),
        "require" => Ok(DbTlsMode::Require),
        "verify_ca" => Ok(DbTlsMode::VerifyCa),
        "verify_full" => Ok(DbTlsMode::VerifyFull),
        "tls" => Ok(DbTlsMode::Tls),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt db_connections.tls_mode '{other}'"),
        )),
    }
}

pub(crate) const fn db_status_as_str(status: DbConnectionStatus) -> &'static str {
    match status {
        DbConnectionStatus::Healthy => "healthy",
        DbConnectionStatus::Unreachable => "unreachable",
        DbConnectionStatus::Unknown => "unknown",
    }
}

pub(crate) fn parse_db_status_db(raw: &str) -> Result<DbConnectionStatus, AppError> {
    match raw {
        "healthy" => Ok(DbConnectionStatus::Healthy),
        "unreachable" => Ok(DbConnectionStatus::Unreachable),
        "unknown" => Ok(DbConnectionStatus::Unknown),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt db_connections.last_status '{other}'"),
        )),
    }
}

pub(crate) fn db_conn_password_aad(conn_id: Uuid) -> String {
    format!("db_conn:{conn_id}:password")
}

pub(crate) fn db_dump_lease_key(ws: WorkspaceId, conn_id: Uuid) -> String {
    format!("db_dump_lease:{ws}:{conn_id}")
}

/// Computes deterministic lowercase hex SHA-256 binding an inline or saved DB workbench target.
pub fn compute_db_target_sha256(node_id: NodeId, target: &DbTargetSpec) -> String {
    hex::encode(canonical_payload_sha256(&json!({
        "access_mode": db_access_mode_as_str(target.access_mode),
        "container_name": target.container_name.as_deref().map(str::trim),
        "database": target.database.as_deref().map(str::trim),
        "host": target.host.as_deref().map(str::trim),
        "node_id": node_id,
        "port": target.port,
        "redis_db": target.redis_db,
    })))
}

/// Mandatory governance gate for DB ops: consumes Step-Up first (atomically inside `tx`) and
/// passes the authoritative `step_up.used_totp` into 4-Eyes so `approval.consumed` records exact `step_up`.
pub(crate) async fn consume_db_mandatory_gov_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    action: &str,
    target_binding: &str,
    payload_sha: &[u8; 32],
) -> Result<(bool, GovernanceApprovalAudit), AppError> {
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((action, target_binding)),
    )
    .await?;
    let audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        action,
        target_binding,
        payload_sha,
        step_up.used_totp,
    )
    .await?;
    Ok((step_up.used_totp, audit))
}

pub(crate) fn db_conn_create_payload_sha(
    norm: &NormalizedDbConn,
    password_changed: bool,
) -> [u8; 32] {
    let mut obj = json!({
        "name": &norm.name,
        "node_id": norm.node_id,
        "db_engine": db_engine_as_str(norm.db_engine),
        "access_mode": db_access_mode_as_str(norm.access_mode),
        "container_name": &norm.container_name,
        "host": &norm.host,
        "port": norm.port,
        "database_name": &norm.database_name,
        "username": &norm.username,
        "tls_mode": db_tls_mode_as_str(norm.tls_mode),
        "password_changed": password_changed,
    });
    if !norm.read_only_only
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("read_only_only".to_owned(), json!(false));
    }
    canonical_payload_sha256(&obj)
}

pub(crate) fn db_conn_update_payload_sha(
    conn_id: Uuid,
    norm: &NormalizedDbConn,
    password_changed: bool,
) -> [u8; 32] {
    let mut obj = json!({
        "conn_id": conn_id,
        "name": &norm.name,
        "node_id": norm.node_id,
        "db_engine": db_engine_as_str(norm.db_engine),
        "access_mode": db_access_mode_as_str(norm.access_mode),
        "container_name": &norm.container_name,
        "host": &norm.host,
        "port": norm.port,
        "database_name": &norm.database_name,
        "username": &norm.username,
        "tls_mode": db_tls_mode_as_str(norm.tls_mode),
        "password_changed": password_changed,
    });
    if !norm.read_only_only
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("read_only_only".to_owned(), json!(false));
    }
    canonical_payload_sha256(&obj)
}

pub(crate) fn db_conn_delete_payload_sha(dto: &DbConnectionDto) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "conn_id": dto.id,
        "node_id": dto.node_id,
        "name": &dto.name,
        "db_engine": db_engine_as_str(dto.db_engine),
    }))
}

pub(crate) fn db_conn_dump_payload_sha(
    dto: &DbConnectionDto,
    destination: DbDumpDestination,
    s3_uri: Option<&str>,
) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "conn_id": dto.id,
        "node_id": dto.node_id,
        "db_engine": db_engine_as_str(dto.db_engine),
        "access_mode": db_access_mode_as_str(dto.access_mode),
        "container_name": &dto.container_name,
        "host": &dto.host,
        "port": dto.port,
        "database_name": &dto.database_name,
        "username": &dto.username,
        "tls_mode": db_tls_mode_as_str(dto.tls_mode),
        "destination": destination,
        "s3_uri": s3_uri,
    }))
}

/// Redacts standard secret patterns and exact DB password literal, capping UTF-8-safely to `max_bytes`.
pub(crate) fn scrub_db_text(
    raw: &str,
    password: Option<&SecretString>,
    max_bytes: usize,
) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    if let Some(pw) = password {
        let s = pw.expose_secret();
        if s.len() >= MIN_SCRUB_LEN && text.contains(s) {
            text = text.replace(s, "[REDACTED]");
        }
    }
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Standard REST routes for DB connection management (`/api/v1/db-ops/connections*`) and Host PG16/Redis 8 workbench (`/api/v1/hosts/{id}/db/*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/db-ops/connections",
            get(connections::list_connections).post(connections::create_connection),
        )
        .route(
            "/api/v1/db-ops/connections/{id}",
            get(connections::get_connection)
                .put(connections::update_connection)
                .delete(connections::delete_connection),
        )
        .route(
            "/api/v1/hosts/{id}/db/tables",
            post(pg_inspector::list_pg_tables),
        )
        .route(
            "/api/v1/hosts/{id}/db/tables/inspect",
            post(pg_inspector::inspect_pg_table),
        )
        .route(
            "/api/v1/hosts/{id}/db/activity",
            post(pg_inspector::list_pg_activity),
        )
        .route(
            "/api/v1/hosts/{id}/db/activity/signal",
            post(pg_inspector::signal_pg_session),
        )
        .route(
            "/api/v1/hosts/{id}/db/locks",
            post(pg_inspector::inspect_pg_locks),
        )
        .route(
            "/api/v1/hosts/{id}/db/restore/begin",
            post(restore::begin_pg_restore),
        )
        .route(
            "/api/v1/hosts/{id}/db/restore/chunk",
            post(restore::append_pg_restore_chunk).layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/db/restore/abort",
            post(restore::abort_pg_restore),
        )
        .route(
            "/api/v1/hosts/{id}/db/redis/keys",
            post(redis_browser::browse_redis_keys),
        )
        .route(
            "/api/v1/hosts/{id}/db/redis/key",
            post(redis_browser::get_redis_key),
        )
        .route(
            "/api/v1/hosts/{id}/db/redis/mutate",
            post(redis_browser::mutate_redis_key).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/db/redis/diagnostics",
            post(redis_browser::inspect_redis_diagnostics),
        )
}

/// Long-ops (`300s`-timeout) routes for live inspect, read-only query, explain, chunked dump, and restore commit.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/db-ops/connections/{id}/inspect",
            post(actions::inspect_connection),
        )
        .route(
            "/api/v1/db-ops/connections/{id}/query",
            post(actions::query_connection),
        )
        .route(
            "/api/v1/db-ops/connections/{id}/dump",
            post(dump::dump_connection),
        )
        .route(
            "/api/v1/hosts/{id}/db/explain",
            post(pg_inspector::explain_pg_query),
        )
        .route(
            "/api/v1/hosts/{id}/db/restore/commit",
            post(restore::commit_pg_restore),
        )
}

/// Timeout-exempt streaming routes for O(1)-RAM gzip database dump downloads.
pub fn stream_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/hosts/{id}/db/dump/stream",
        post(dump_stream::stream_pg_dump),
    )
}
