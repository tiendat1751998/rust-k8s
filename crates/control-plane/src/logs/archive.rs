//! Cold S3 log archive metadata index, tunnel frame persistence, and bounded `<= 16 MiB` S3 query engine.

use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, DomainError, ErrorCode, InStreamRedactor,
    LogArchiveCodec, LogArchiveManifestFrame, MAX_ARCHIVE_INFLATE_BYTES, NodeId, PageCursor,
    WorkspaceId, clamp_limit, decompress_log_archive_bounded, parse_s3_uri_parts, sha256_hex,
    validate_archive_object_key_for_node_with_prefix,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::s3_auditor::verify_sha256_ct;
use crate::backups::verify::build_s3_auditor_from_config;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::logs::query::validate_time_window;

const SHIP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_ARCHIVE_QUERY_LIMIT: u16 = 100;
const MAX_ARCHIVE_QUERY_LIMIT: u16 = 200;

const ARCHIVE_COLS: &str = "id, workspace_id, node_id, source, bucket, object_key, codec, \
    min_ts, max_ts, line_count, raw_bytes, compressed_bytes, sha256_hex, created_at";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogArchiveDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub source: String,
    pub bucket: String,
    pub object_key: String,
    pub codec: LogArchiveCodec,
    pub min_ts: DateTime<Utc>,
    pub max_ts: DateTime<Utc>,
    pub line_count: i64,
    pub raw_bytes: i64,
    pub compressed_bytes: i64,
    pub sha256_hex: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListLogArchivesParams {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipLogArchivesRequest {
    pub node_id: NodeId,
}

#[derive(Debug, Deserialize)]
pub struct ArchiveQueryParams {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveLogLineDto {
    pub line_number: usize,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveQueryResponse {
    pub archive_id: Uuid,
    pub node_id: NodeId,
    pub source: String,
    pub bucket: String,
    pub object_key: String,
    pub codec: LogArchiveCodec,
    pub total_matched: usize,
    pub truncated: bool,
    pub items: Vec<ArchiveLogLineDto>,
}

/// Persists an inbound `FrameKind::LogArchiveManifest = 9` after enforcing `LOG_ARCHIVE_S3_URI` bucket & prefix bounds.
pub(crate) async fn handle_log_archive_manifest_frame(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    manifest: LogArchiveManifestFrame,
) -> Result<LogArchiveDto, AppError> {
    let (_s3_uri, configured_bucket, configured_prefix) = resolve_log_archive_s3_pin(state)?;
    validate_manifest_for_node_pinned(
        workspace_id,
        node_id,
        &configured_bucket,
        &configured_prefix,
        &manifest,
    )?;
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let dto = upsert_archive_tx(&mut tx, workspace_id, node_id, &manifest).await?;
    tx.commit().await?;
    Ok(dto)
}

/// `GET /api/v1/logs/archives` (`viewer+`) — Lists S3 cold log archives scoped by `MemberRbacScope`.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_archives(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<ListLogArchivesParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid log archives query params"))?;
    validate_time_window(params.since, params.until)?;
    let limit = clamp_limit(params.limit)?;

    let explicit_node_id = params
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<NodeId>)
        .transpose()?;
    if let Some(nid) = explicit_node_id {
        policy
            .require_node_lookup(&state, Capability::LogsRead, nid, WorkspaceRole::Viewer)
            .await?;
    }

    let cursor = match params
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing max_ts timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let source_filter = params
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let allowed_nodes = policy
        .resolve_allowed_nodes(
            &state,
            Capability::LogsRead,
            WorkspaceRole::Viewer,
            explicit_node_id,
        )
        .await?;

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {ARCHIVE_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = log_archives.node_id AND n.workspace_id = log_archives.workspace_id) AS node_cluster_id \
         FROM log_archives WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(nid) = explicit_node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    } else if let Some(ref allowed) = allowed_nodes {
        let uuids: Vec<Uuid> = allowed.iter().map(NodeId::as_uuid).collect();
        qb.push(" AND node_id = ANY(");
        qb.push_bind(uuids);
        qb.push(")");
    }

    if let Some(ref source) = source_filter {
        qb.push(" AND source = ");
        qb.push_bind(source);
    }
    if let Some(since) = params.since {
        qb.push(" AND max_ts >= ");
        qb.push_bind(since);
    }
    if let Some(until) = params.until {
        qb.push(" AND min_ts <= ");
        qb.push_bind(until);
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (max_ts, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY max_ts DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    let mut last_cursor_row: Option<(DateTime<Utc>, Uuid)> = None;
    for row in rows.into_iter().take(usize::from(limit)) {
        let dto = row_to_archive_dto(&row)?;
        last_cursor_row = Some((dto.max_ts, dto.id));
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        if policy.allows(
            Capability::LogsRead,
            PolicyResource::Node {
                node_id: dto.node_id,
                cluster_id,
            },
            WorkspaceRole::Viewer,
        ) {
            items.push(dto);
        }
    }
    let next_cursor = if has_more {
        last_cursor_row
            .map(|(ts, id)| {
                PageCursor {
                    ts: Some(ts),
                    sort_key: None,
                    id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `POST /api/v1/logs/archives/ship` (`operator+`, `long_ops_router`) — Ships rotated segments to S3 & indexes manifests.
#[tracing::instrument(skip(state, body_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn ship_archives(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    ClientIp(ip_addr): ClientIp,
    body_res: Result<Json<ShipLogArchivesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::SysopsWrite, WorkspaceRole::Operator)?;
    let Json(req) = body_res
        .map_err(|err| AppError::new(ErrorCode::InvalidInput, format!("invalid request: {err}")))?;
    policy
        .require_node_lookup(
            &state,
            Capability::SysopsWrite,
            req.node_id,
            WorkspaceRole::Operator,
        )
        .await?;
    let (s3_uri, configured_bucket, configured_prefix) = resolve_log_archive_s3_pin(&state)?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws.workspace_id,
            req.node_id,
            AgentCommand::ShipLogArchives { s3_uri },
            SHIP_RPC_TIMEOUT,
        )
        .await?;

    let manifests = match resp {
        AgentResponse::LogArchivesShipped { manifests } => manifests,
        AgentResponse::Error { code, message } => return Err(AppError::new(code, message)),
        _ => {
            return Err(AppError::new(
                ErrorCode::InternalError,
                "agent returned unexpected response for ship log archives",
            ));
        }
    };

    for m in &manifests {
        validate_manifest_for_node_pinned(
            ws.workspace_id,
            req.node_id,
            &configured_bucket,
            &configured_prefix,
            m,
        )?;
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let mut persisted = Vec::with_capacity(manifests.len());
    for m in &manifests {
        persisted.push(upsert_archive_tx(&mut tx, ws.workspace_id, req.node_id, m).await?);
    }
    let node_id_str = req.node_id.to_string();
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "logs.archive.ship",
            target_type: "node",
            target_id: &node_id_str,
            metadata: json!({
                "node_id": req.node_id,
                "shipped_count": persisted.len(),
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, persisted))
}

/// `GET /api/v1/logs/archives/{id}/query` (`viewer+`, `long_ops_router`) — Verifies SHA-256, decompresses `<= 16 MiB`, filters & scrubs.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn query_archive(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    path_res: Result<Path<Uuid>, PathRejection>,
    query_res: Result<Query<ArchiveQueryParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Path(archive_id) =
        path_res.map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid archive id"))?;
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid archive query params"))?;

    let limit = match params.limit {
        None => DEFAULT_ARCHIVE_QUERY_LIMIT,
        Some(n) if (1..=MAX_ARCHIVE_QUERY_LIMIT).contains(&n) => n,
        Some(n) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("limit {n} must be between 1 and {MAX_ARCHIVE_QUERY_LIMIT}"),
            ));
        }
    };
    let needle = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let level_filter = params
        .level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_level_filter)
        .transpose()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(&format!(
        "SELECT {ARCHIVE_COLS} FROM log_archives WHERE workspace_id = $1 AND id = $2"
    ))
    .bind(ws.workspace_id.as_uuid())
    .bind(archive_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(row) = row else {
        if !policy.allows(
            Capability::LogsRead,
            PolicyResource::Workspace,
            WorkspaceRole::Viewer,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for log archive",
            ));
        }
        return Err(AppError::new(ErrorCode::NotFound, "log archive not found"));
    };

    let archive = row_to_archive_dto(&row)?;
    policy
        .require_node_lookup(
            &state,
            Capability::LogsRead,
            archive.node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let (_s3_uri, configured_bucket, configured_prefix) = resolve_log_archive_s3_pin(&state)?;
    if archive.bucket != configured_bucket {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            format!(
                "archive bucket '{}' does not match configured LOG_ARCHIVE_S3_URI bucket '{configured_bucket}'",
                archive.bucket
            ),
        ));
    }
    validate_archive_object_key_for_node_with_prefix(
        ws.workspace_id,
        archive.node_id,
        &configured_prefix,
        &archive.object_key,
    )?;

    let auditor = build_s3_auditor_from_config(&state)?.ok_or_else(|| {
        AppError::service_unavailable(
            "S3 auditor credentials are not configured for cold archive queries",
        )
    })?;

    let compressed = auditor
        .get_object_bytes_bounded(
            &archive.bucket,
            &archive.object_key,
            MAX_ARCHIVE_INFLATE_BYTES,
        )
        .await?;

    let codec = archive.codec;
    let expected_sha256 = archive.sha256_hex.clone();
    let max_items = usize::from(limit);
    let (total_matched, truncated, items) = tokio::task::spawn_blocking(move || {
        let actual_sha256 = sha256_hex(&compressed);
        verify_sha256_ct(&expected_sha256, &actual_sha256)?;

        let raw = decompress_log_archive_bounded(&compressed, codec, MAX_ARCHIVE_INFLATE_BYTES)?;
        // Scrub the entire decompressed stream BEFORE splitting lines or matching `q`/`level`
        // so multi-line PEM private keys cannot survive line boundaries or act as a query oracle.
        let redacted_bytes = InStreamRedactor::redact_all(&raw);
        let text = String::from_utf8_lossy(&redacted_bytes);

        let mut items = Vec::new();
        let mut total_matched = 0usize;
        let mut truncated = false;

        for (idx, redacted_line) in text.lines().enumerate() {
            let lower_line = redacted_line.to_ascii_lowercase();
            if let Some(ref lvl) = level_filter
                && !line_matches_level(&lower_line, lvl)
            {
                continue;
            }
            if let Some(ref q) = needle
                && !lower_line.contains(q)
            {
                continue;
            }
            total_matched += 1;
            if items.len() < max_items {
                items.push(ArchiveLogLineDto {
                    line_number: idx + 1,
                    line: redacted_line.to_owned(),
                });
            } else {
                truncated = true;
            }
        }
        Ok::<_, AppError>((total_matched, truncated, items))
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("archive decompression worker join error: {err}"),
        )
    })??;

    Ok(ok_json(
        &req_id,
        ArchiveQueryResponse {
            archive_id: archive.id,
            node_id: archive.node_id,
            source: archive.source,
            bucket: archive.bucket,
            object_key: archive.object_key,
            codec: archive.codec,
            total_matched,
            truncated,
            items,
        },
    ))
}

fn resolve_log_archive_s3_pin(state: &AppState) -> Result<(String, String, String), AppError> {
    let raw_uri = state
        .config
        .log_archive_s3_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::service_unavailable(
                "cold log archiving is disabled (LOG_ARCHIVE_S3_URI is not configured)",
            )
        })?;
    let (bucket, prefix) = parse_s3_uri_parts(raw_uri, false)
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
    Ok((raw_uri.to_owned(), bucket, prefix))
}

fn validate_manifest_for_node_pinned(
    workspace_id: WorkspaceId,
    node_id: NodeId,
    configured_bucket: &str,
    configured_prefix: &str,
    manifest: &LogArchiveManifestFrame,
) -> Result<(), AppError> {
    manifest.validate()?;
    if manifest.bucket.trim() != configured_bucket {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            format!(
                "archive bucket '{}' does not match configured LOG_ARCHIVE_S3_URI bucket '{configured_bucket}'",
                manifest.bucket
            ),
        ));
    }
    validate_archive_object_key_for_node_with_prefix(
        workspace_id,
        node_id,
        configured_prefix,
        &manifest.object_key,
    )?;
    i64::try_from(manifest.line_count)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "line_count overflow"))?;
    i64::try_from(manifest.raw_bytes)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "raw_bytes overflow"))?;
    i64::try_from(manifest.compressed_bytes)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "compressed_bytes overflow"))?;
    Ok(())
}

async fn upsert_archive_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    manifest: &LogArchiveManifestFrame,
) -> Result<LogArchiveDto, AppError> {
    let line_count = i64::try_from(manifest.line_count)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "line_count overflow"))?;
    let raw_bytes = i64::try_from(manifest.raw_bytes)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "raw_bytes overflow"))?;
    let compressed_bytes = i64::try_from(manifest.compressed_bytes)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "compressed_bytes overflow"))?;
    let row = sqlx::query(&format!(
        "INSERT INTO log_archives ( \
             workspace_id, node_id, source, bucket, object_key, codec, \
             min_ts, max_ts, line_count, raw_bytes, compressed_bytes, sha256_hex \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (workspace_id, bucket, object_key) DO UPDATE SET \
             source = EXCLUDED.source, \
             codec = EXCLUDED.codec, \
             min_ts = EXCLUDED.min_ts, \
             max_ts = EXCLUDED.max_ts, \
             line_count = EXCLUDED.line_count, \
             raw_bytes = EXCLUDED.raw_bytes, \
             compressed_bytes = EXCLUDED.compressed_bytes, \
             sha256_hex = EXCLUDED.sha256_hex \
         RETURNING {ARCHIVE_COLS}"
    ))
    .bind(workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(manifest.source.trim())
    .bind(manifest.bucket.trim())
    .bind(manifest.object_key.trim())
    .bind(manifest.codec.as_str())
    .bind(manifest.min_ts)
    .bind(manifest.max_ts)
    .bind(line_count)
    .bind(raw_bytes)
    .bind(compressed_bytes)
    .bind(manifest.sha256_hex.to_ascii_lowercase())
    .fetch_one(&mut **tx)
    .await?;

    row_to_archive_dto(&row)
}

fn row_to_archive_dto(row: &sqlx::postgres::PgRow) -> Result<LogArchiveDto, AppError> {
    let ws_uuid: Uuid = row.try_get("workspace_id")?;
    let node_uuid: Uuid = row.try_get("node_id")?;
    let codec_raw: String = row.try_get("codec")?;
    let codec = LogArchiveCodec::parse(&codec_raw).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt stored archive codec: {err}"),
        )
    })?;
    Ok(LogArchiveDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(ws_uuid),
        node_id: NodeId::from_uuid(node_uuid),
        source: row.try_get("source")?,
        bucket: row.try_get("bucket")?,
        object_key: row.try_get("object_key")?,
        codec,
        min_ts: row.try_get("min_ts")?,
        max_ts: row.try_get("max_ts")?,
        line_count: row.try_get("line_count")?,
        raw_bytes: row.try_get("raw_bytes")?,
        compressed_bytes: row.try_get("compressed_bytes")?,
        sha256_hex: row.try_get("sha256_hex")?,
        created_at: row.try_get("created_at")?,
    })
}

fn normalize_level_filter(raw: &str) -> Result<String, AppError> {
    match raw.to_ascii_lowercase().as_str() {
        "error" | "err" => Ok("error".to_owned()),
        "warn" | "warning" => Ok("warn".to_owned()),
        "info" => Ok("info".to_owned()),
        "debug" => Ok("debug".to_owned()),
        "trace" => Ok("trace".to_owned()),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid log level '{other}' (expected error|warn|info|debug|trace)"),
        )),
    }
}

fn line_matches_level(lower_line: &str, level: &str) -> bool {
    if level == "warn" {
        lower_line.contains("warn")
    } else if level == "error" {
        lower_line.contains("error") || lower_line.contains(" err ") || lower_line.contains("[err]")
    } else {
        lower_line.contains(level)
    }
}
