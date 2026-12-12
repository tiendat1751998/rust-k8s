//! Stage 5 M1 Zero-SSH Host File Manager REST endpoints (`/api/v1/hosts/{id}/files*`, Admin-only).
//!
//! All mutations enforce `WorkspaceRole::Admin`, `StepUpVerified::{peek,consume}_with_governance`,
//! mandatory 4-Eyes (`ACTION_HOST_FILE_MUTATE`, bypassed ONLY by `WorkspaceRole::Admin` in
//! `GovernanceMode::SoloDevops`), and immutable hash-chained `audit_events` (NEVER logging file contents).

use std::io;
use std::path::Path as StdPath;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AbortHostFileWriteRequest, AgentCommand, AgentResponse, AppendHostFileChunkRequest,
    BeginHostFileWriteRequest, Capability, ClusterId, CommitHostFileWriteRequest,
    CreateHostDirRequest, DeleteHostPathRequest, ErrorCode, GovernanceMode, HOST_FILE_CHUNK_BYTES,
    HostDirListing, HostFileChunk, HostFileWriteResult, HostFileWriteStaged, InStreamRedactor,
    ListHostDirRequest, MAX_HOST_FILE_EDIT_BYTES, MAX_HOST_FILE_TRANSFER_BYTES, NodeId,
    ReadHostFileChunkRequest, WorkspaceId, WriteHostFileRequest, validate_host_file_mode,
    validate_host_file_path, validate_sha256_hex,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_FILE_MUTATE, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_DOWNLOAD_FILENAME_BYTES: usize = 180;
const SHA256_BLOCKING_OFFLOAD_BYTES: usize = 256 * 1024;

async fn compute_sha256_hex(bytes: Bytes) -> Result<String, AppError> {
    if bytes.len() <= SHA256_BLOCKING_OFFLOAD_BYTES {
        return Ok(hex::encode(Sha256::digest(&bytes)));
    }
    tokio::task::spawn_blocking(move || hex::encode(Sha256::digest(&bytes)))
        .await
        .map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("sha256 digest worker interrupted: {err}"),
            )
        })
}

fn default_root_dir() -> String {
    "/".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHostDirQuery {
    #[serde(default = "default_root_dir")]
    pub path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFilePathQuery {
    pub path: String,
    #[serde(default)]
    pub from_end: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteHostPathQuery {
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadHostFileQuery {
    pub path: String,
    #[serde(default)]
    pub create_backup: bool,
    #[serde(default)]
    pub mode: Option<u32>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteHostFileContentRequest {
    pub path: String,
    pub content_utf8: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub create_backup: bool,
    #[serde(default)]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostFileContentResponse {
    pub path: String,
    pub content_utf8: Option<String>,
    pub is_binary: bool,
    pub size_bytes: u64,
    pub sha256: String,
    pub mode: u32,
    pub mode_octal: String,
    pub truncated: bool,
}

pub(crate) fn map_query_rejection<T>(res: Result<Query<T>, QueryRejection>) -> Result<T, AppError> {
    res.map(|Query(v)| v).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid query parameters: {}", err.body_text()),
        )
    })
}

pub(crate) fn map_host_file_agent_err(code: ErrorCode, raw_message: &str) -> AppError {
    let message = InStreamRedactor::redact_str(raw_message);
    match code {
        ErrorCode::InvalidInput
        | ErrorCode::Forbidden
        | ErrorCode::NotFound
        | ErrorCode::Conflict
        | ErrorCode::RateLimited
        | ErrorCode::UpstreamTimeout => AppError::new(code, message),
        _ => AppError::new(ErrorCode::AgentUnreachable, message),
    }
}

fn validate_write_opts(expected_sha256: Option<&str>, mode: Option<u32>) -> Result<(), AppError> {
    if let Some(sha) = expected_sha256 {
        validate_sha256_hex(sha)?;
    }
    if let Some(m) = mode {
        validate_host_file_mode(m)?;
    }
    Ok(())
}

pub(crate) async fn ensure_node_in_workspace_pg(
    state: &AppState,
    ctx: &RequestAuditCtx,
    cap: Capability,
    node_id: NodeId,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
        .bind(node_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let Some(row) = row else {
        ctx.policy
            .require_node(cap, node_id, None, WorkspaceRole::Admin)?;
        return Err(AppError::new(ErrorCode::NotFound, "node not found"));
    };
    let cluster_id = row
        .try_get::<Option<uuid::Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    ctx.policy
        .require_node(cap, node_id, cluster_id, WorkspaceRole::Admin)
}

pub(crate) async fn dispatch_file_rpc(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    cmd: AgentCommand,
) -> Result<AgentResponse, AppError> {
    state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await
}

pub(crate) async fn dispatch_file_rpc_long(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    cmd: AgentCommand,
) -> Result<AgentResponse, AppError> {
    state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            workspace_id,
            node_id,
            cmd,
            state.config.timings.http_long_ops_timeout,
        )
        .await
}

pub(crate) struct AuthorizedFileMutation {
    pub(crate) step_up_used: bool,
    pub(crate) governance_mode: GovernanceMode,
}

pub(crate) async fn authorize_host_file_mutation(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    approval_payload: &Value,
) -> Result<AuthorizedFileMutation, AppError> {
    let target = node_id.to_string();
    let peek = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_FILE_MUTATE, &target)),
    )
    .await?;

    let approval_sha = canonical_payload_sha256(approval_payload);
    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_audit = match consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx1,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_HOST_FILE_MUTATE,
        &target,
        &approval_sha,
        peek.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };

    let step_up = match StepUpVerified::consume_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_FILE_MUTATE, &target)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };

    let governance_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx1, state.audit_chain_key.as_bytes())
        .await?;
    tx1.commit().await?;
    Ok(AuthorizedFileMutation {
        step_up_used: step_up.used_totp,
        governance_mode,
    })
}

pub(crate) async fn record_host_file_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    step_up: bool,
    action: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up,
            action,
            target_type: "host",
            target_id: &node_id.to_string(),
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn dispatch_read_chunk_with_mode(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    path: String,
    offset: u64,
    length: u32,
    from_end: bool,
) -> Result<HostFileChunk, AppError> {
    let req = ReadHostFileChunkRequest {
        path,
        offset,
        length,
        from_end,
    };
    req.validate()?;
    let cmd = AgentCommand::ReadHostFileChunk(req);
    match dispatch_file_rpc(state, workspace_id, node_id, cmd).await? {
        AgentResponse::HostFileChunk(chunk) => Ok(chunk),
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

async fn dispatch_read_chunk(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    path: String,
    offset: u64,
    length: u32,
) -> Result<HostFileChunk, AppError> {
    dispatch_read_chunk_with_mode(state, workspace_id, node_id, path, offset, length, false).await
}

fn decode_chunk_bytes(chunk: &HostFileChunk) -> Result<Vec<u8>, AppError> {
    B64.decode(&chunk.data_b64).map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("agent returned malformed base64 file chunk: {err}"),
        )
    })
}

struct StagedWriteParams<'a> {
    workspace_id: WorkspaceId,
    node_id: NodeId,
    path: &'a str,
    bytes: &'a [u8],
    content_sha256: &'a str,
    expected_sha256: Option<String>,
    create_backup: bool,
    mode: Option<u32>,
}

async fn staged_write_bytes_to_agent(
    state: &AppState,
    p: StagedWriteParams<'_>,
) -> Result<HostFileWriteResult, AppError> {
    let total_size = u64::try_from(p.bytes.len())
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "file payload size overflow"))?;
    let begin_cmd = AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
        path: p.path.to_owned(),
        total_size,
        expected_sha256: p.expected_sha256,
        create_backup: p.create_backup,
        mode: p.mode,
    });
    let HostFileWriteStaged { upload_id, .. } =
        match dispatch_file_rpc(state, p.workspace_id, p.node_id, begin_cmd).await? {
            AgentResponse::HostFileWriteStaged(staged) => staged,
            AgentResponse::Error { code, message } => {
                return Err(map_host_file_agent_err(code, &message));
            }
            other => return Err(unexpected_resp_err(other)),
        };

    let mut offset = 0_u64;
    for chunk in p.bytes.chunks(HOST_FILE_CHUNK_BYTES) {
        let cmd = AgentCommand::AppendHostFileChunk(AppendHostFileChunkRequest {
            upload_id,
            offset,
            data_b64: B64.encode(chunk),
        });
        let step_res = match dispatch_file_rpc(state, p.workspace_id, p.node_id, cmd).await {
            Ok(AgentResponse::HostFileWriteStaged(_)) => Ok(()),
            Ok(AgentResponse::Error { code, message }) => {
                Err(map_host_file_agent_err(code, &message))
            }
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };
        if let Err(err) = step_res {
            abort_staged_best_effort(state, p.workspace_id, p.node_id, upload_id).await;
            return Err(err);
        }
        offset = offset.saturating_add(chunk.len() as u64);
    }

    let commit_cmd = AgentCommand::CommitHostFileWrite(CommitHostFileWriteRequest {
        upload_id,
        expected_content_sha256: Some(p.content_sha256.to_owned()),
    });
    match dispatch_file_rpc(state, p.workspace_id, p.node_id, commit_cmd).await {
        Ok(AgentResponse::HostFileWritten(written)) => Ok(written),
        Ok(AgentResponse::Error { code, message }) => {
            abort_staged_best_effort(state, p.workspace_id, p.node_id, upload_id).await;
            Err(map_host_file_agent_err(code, &message))
        }
        Ok(other) => {
            abort_staged_best_effort(state, p.workspace_id, p.node_id, upload_id).await;
            Err(unexpected_resp_err(other))
        }
        Err(err) => {
            abort_staged_best_effort(state, p.workspace_id, p.node_id, upload_id).await;
            Err(err)
        }
    }
}

async fn abort_staged_best_effort(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    upload_id: uuid::Uuid,
) {
    let cmd = AgentCommand::AbortHostFileWrite(AbortHostFileWriteRequest { upload_id });
    if let Err(err) = dispatch_file_rpc(state, workspace_id, node_id, cmd).await {
        tracing::debug!(
            workspace_id = %workspace_id,
            node_id = %node_id,
            upload_id = %upload_id,
            error = ?err,
            "best-effort staged host file abort returned non-ok"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_write_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    authz: AuthorizedFileMutation,
    path: &str,
    bytes_len: usize,
    content_sha256: &str,
    staged: bool,
    ok_action: &str,
    err_action: &str,
    res: Result<HostFileWriteResult, AppError>,
) -> Result<HostFileWriteResult, AppError> {
    match res {
        Ok(written) => {
            record_host_file_audit(
                state,
                ctx,
                node_id,
                authz.step_up_used,
                ok_action,
                json!({
                    "path": written.path,
                    "bytes_written": written.bytes_written,
                    "sha256": written.sha256,
                    "backup_path": written.backup_path,
                    "mode_octal": written.mode_octal,
                    "staged": staged,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(written)
        }
        Err(err) => {
            if let Err(audit_err) = record_host_file_audit(
                state,
                ctx,
                node_id,
                authz.step_up_used,
                err_action,
                json!({
                    "path": path,
                    "bytes_attempted": bytes_len,
                    "content_sha256": content_sha256,
                    "error_code": err.code(),
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await
            {
                tracing::warn!(error = ?audit_err, node_id = %node_id, action = err_action, "failed recording file write failure audit");
            }
            Err(err)
        }
    }
}

/// Trims an incomplete trailing UTF-8 sequence (at most 3 bytes) when truncated mid-rune.
pub(crate) fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(err) if err.error_len().is_none() => &bytes[..err.valid_up_to()],
        Err(_) => bytes,
    }
}

/// Sanitizes a host file path basename into a safe RFC 6266 `Content-Disposition` filename.
pub(crate) fn sanitize_content_disposition_filename(raw_path: &str) -> String {
    let base = StdPath::new(raw_path)
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| raw_path.rsplit(['/', '\\']).find(|seg| !seg.is_empty()))
        .unwrap_or("download.bin");
    let cleaned: String = base
        .chars()
        .take(MAX_DOWNLOAD_FILENAME_BYTES)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "download.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// `GET /api/v1/hosts/{id}/files?path=/etc` (`admin`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_dir(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<ListHostDirQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    validate_host_file_path(&query.path)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesRead, node_id).await?;

    let cmd = AgentCommand::ListHostDir(ListHostDirRequest { path: query.path });
    let listing: HostDirListing =
        match dispatch_file_rpc(&state, ctx.ws.workspace_id, node_id, cmd).await? {
            AgentResponse::HostDirListing(listing) => listing,
            AgentResponse::Error { code, message } => {
                return Err(map_host_file_agent_err(code, &message));
            }
            other => return Err(unexpected_resp_err(other)),
        };
    Ok(ok_json(&ctx.req_id, listing))
}

/// `GET /api/v1/hosts/{id}/files/content?path=...` (`admin`, `long_ops_router`, up to `2 MiB`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn read_host_file_content(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<HostFilePathQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    validate_host_file_path(&query.path)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesRead, node_id).await?;

    let first = dispatch_read_chunk_with_mode(
        &state,
        ctx.ws.workspace_id,
        node_id,
        query.path.clone(),
        0,
        HOST_FILE_CHUNK_BYTES as u32,
        query.from_end,
    )
    .await?;
    if first.is_binary {
        return Ok(ok_json(
            &ctx.req_id,
            HostFileContentResponse {
                path: first.path,
                content_utf8: None,
                is_binary: true,
                size_bytes: first.total_size,
                sha256: first.sha256,
                mode: first.mode,
                mode_octal: first.mode_octal,
                truncated: false,
            },
        ));
    }

    let cap = usize::try_from(first.total_size.min(MAX_HOST_FILE_EDIT_BYTES as u64))
        .unwrap_or(MAX_HOST_FILE_EDIT_BYTES);
    let mut buf = Vec::with_capacity(cap);
    let first_bytes = decode_chunk_bytes(&first)?;
    buf.extend_from_slice(&first_bytes[..first_bytes.len().min(MAX_HOST_FILE_EDIT_BYTES)]);
    let mut offset = first.offset.saturating_add(buf.len() as u64);
    let mut reached_eof = first.eof;

    while !reached_eof && buf.len() < MAX_HOST_FILE_EDIT_BYTES {
        let req_len = (MAX_HOST_FILE_EDIT_BYTES - buf.len()).min(HOST_FILE_CHUNK_BYTES) as u32;
        let chunk = dispatch_read_chunk(
            &state,
            ctx.ws.workspace_id,
            node_id,
            query.path.clone(),
            offset,
            req_len,
        )
        .await?;
        if chunk.sha256 != first.sha256 {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "file changed concurrently on host while reading; retry",
            ));
        }
        let decoded = decode_chunk_bytes(&chunk)?;
        if decoded.is_empty() {
            reached_eof = true;
            break;
        }
        let take = decoded.len().min(MAX_HOST_FILE_EDIT_BYTES - buf.len());
        buf.extend_from_slice(&decoded[..take]);
        offset = offset.saturating_add(take as u64);
        reached_eof = chunk.eof;
    }

    let truncated = !reached_eof || first.offset > 0 || first.total_size > buf.len() as u64;
    let body_slice: &[u8] = if query.from_end && first.offset > 0 {
        // Strip up to 3 leading UTF-8 continuation bytes (`0x80..=0xBF`) when tail-slicing mid-codepoint.
        let mut skip = 0_usize;
        while skip < 3 && skip < buf.len() && (buf[skip] & 0xC0) == 0x80 {
            skip += 1;
        }
        &buf[skip..]
    } else {
        &buf
    };
    let slice = if truncated {
        trim_incomplete_utf8_tail(body_slice)
    } else {
        body_slice
    };
    let (content_utf8, is_binary) = match std::str::from_utf8(slice) {
        Ok(text) => (Some(text.to_owned()), false),
        Err(_) => (None, true),
    };
    Ok(ok_json(
        &ctx.req_id,
        HostFileContentResponse {
            path: first.path,
            content_utf8,
            is_binary,
            size_bytes: first.total_size,
            sha256: first.sha256,
            mode: first.mode,
            mode_octal: first.mode_octal,
            truncated,
        },
    ))
}

/// `PUT /api/v1/hosts/{id}/files/content` (`admin`, `long_ops_router`, `3 MiB` limit).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn write_host_file_content(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<WriteHostFileContentRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    validate_host_file_path(&req.path)?;
    if req.content_utf8.len() > MAX_HOST_FILE_EDIT_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "content_utf8 length {} exceeds maximum {MAX_HOST_FILE_EDIT_BYTES} bytes",
                req.content_utf8.len()
            ),
        ));
    }
    validate_write_opts(req.expected_sha256.as_deref(), req.mode)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesWrite, node_id).await?;

    let content_bytes = Bytes::from(req.content_utf8.into_bytes());
    let content_sha256 = compute_sha256_hex(content_bytes.clone()).await?;
    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "write",
            "node_id": node_id,
            "path": &req.path,
            "content_sha256": &content_sha256,
            "expected_sha256": &req.expected_sha256,
            "create_backup": req.create_backup,
            "mode": req.mode,
        }),
    )
    .await?;

    let raw_bytes: &[u8] = &content_bytes;
    let staged = raw_bytes.len() > HOST_FILE_CHUNK_BYTES;
    let write_res = if !staged {
        let cmd = AgentCommand::WriteHostFile(WriteHostFileRequest {
            path: req.path.clone(),
            content_b64: B64.encode(raw_bytes),
            expected_sha256: req.expected_sha256.clone(),
            create_backup: req.create_backup,
            mode: req.mode,
        });
        match dispatch_file_rpc(&state, ctx.ws.workspace_id, node_id, cmd).await {
            Ok(AgentResponse::HostFileWritten(written)) => Ok(written),
            Ok(AgentResponse::Error { code, message }) => {
                Err(map_host_file_agent_err(code, &message))
            }
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        }
    } else {
        staged_write_bytes_to_agent(
            &state,
            StagedWriteParams {
                workspace_id: ctx.ws.workspace_id,
                node_id,
                path: &req.path,
                bytes: raw_bytes,
                content_sha256: &content_sha256,
                expected_sha256: req.expected_sha256.clone(),
                create_backup: req.create_backup,
                mode: req.mode,
            },
        )
        .await
    };

    let written = finalize_write_audit(
        &state,
        &ctx,
        node_id,
        authz,
        &req.path,
        raw_bytes.len(),
        &content_sha256,
        staged,
        "host.file.written",
        "host.file.write_failed",
        write_res,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, written))
}

/// `POST /api/v1/hosts/{id}/files/mkdir` (`admin`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn create_host_dir(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<CreateHostDirRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesWrite, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({ "op": "mkdir", "node_id": node_id, "path": &req.path, "mode": req.mode }),
    )
    .await?;
    let (path, mode) = (req.path.clone(), req.mode);
    match dispatch_file_rpc(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::CreateHostDir(req),
    )
    .await?
    {
        AgentResponse::CommandOk { .. } => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.mkdir",
                json!({ "path": path, "mode": mode, "governance_mode": authz.governance_mode.as_str() }),
            )
            .await?;
            Ok((
                StatusCode::CREATED,
                ok_json(&ctx.req_id, json!({ "path": path, "created": true })),
            ))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `DELETE /api/v1/hosts/{id}/files?path=...&recursive=...` (`admin`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn delete_host_path(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<DeleteHostPathQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    validate_host_file_path(&query.path)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesWrite, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({ "op": "delete", "node_id": node_id, "path": &query.path, "recursive": query.recursive }),
    )
    .await?;
    let cmd = AgentCommand::DeleteHostPath(DeleteHostPathRequest {
        path: query.path.clone(),
        recursive: query.recursive,
    });
    match dispatch_file_rpc(&state, ctx.ws.workspace_id, node_id, cmd).await? {
        AgentResponse::CommandOk { .. } => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.deleted",
                json!({ "path": query.path, "recursive": query.recursive, "governance_mode": authz.governance_mode.as_str() }),
            )
            .await?;
            Ok(ok_json(
                &ctx.req_id,
                json!({ "path": query.path, "deleted": true, "recursive": query.recursive }),
            ))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

struct DownloadStreamState {
    state: AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    path: String,
    expected_sha256: String,
    first_chunk: Option<Bytes>,
    offset: u64,
    done: bool,
}

/// `GET /api/v1/hosts/{id}/files/download?path=...` (`admin`, `long_ops_router`, streaming `<= 16 MiB`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn download_host_file(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<HostFilePathQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    if query.from_end {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "from_end is not supported on file download; use /files/read",
        ));
    }
    validate_host_file_path(&query.path)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesRead, node_id).await?;

    let first = dispatch_read_chunk(
        &state,
        ctx.ws.workspace_id,
        node_id,
        query.path.clone(),
        0,
        HOST_FILE_CHUNK_BYTES as u32,
    )
    .await?;
    if first.total_size > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "file size {} exceeds maximum download limit {MAX_HOST_FILE_TRANSFER_BYTES} bytes",
                first.total_size
            ),
        ));
    }
    let first_bytes = Bytes::from(decode_chunk_bytes(&first)?);
    let filename = sanitize_content_disposition_filename(&first.path);

    record_host_file_audit(
        &state,
        &ctx,
        node_id,
        false,
        "host.file.downloaded",
        json!({ "path": first.path, "size_bytes": first.total_size, "sha256": first.sha256 }),
    )
    .await?;

    let init = DownloadStreamState {
        state: state.clone(),
        workspace_id: ctx.ws.workspace_id,
        node_id,
        path: query.path,
        expected_sha256: first.sha256.clone(),
        offset: first_bytes.len() as u64,
        first_chunk: Some(first_bytes),
        done: first.eof,
    };
    let body_stream = stream::try_unfold(init, |mut st| async move {
        if let Some(chunk0) = st.first_chunk.take() {
            return Ok::<_, io::Error>(Some((chunk0, st)));
        }
        if st.done || st.offset >= MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Ok(None);
        }
        let chunk = dispatch_read_chunk(
            &st.state,
            st.workspace_id,
            st.node_id,
            st.path.clone(),
            st.offset,
            HOST_FILE_CHUNK_BYTES as u32,
        )
        .await
        .map_err(|err| io::Error::other(err.message().to_owned()))?;
        if chunk.sha256 != st.expected_sha256 {
            return Err(io::Error::other(
                "file changed concurrently on host during download",
            ));
        }
        let decoded =
            decode_chunk_bytes(&chunk).map_err(|err| io::Error::other(err.message().to_owned()))?;
        if decoded.is_empty() {
            return Ok(None);
        }
        st.offset = st.offset.saturating_add(decoded.len() as u64);
        st.done = chunk.eof;
        Ok(Some((Bytes::from(decoded), st)))
    });

    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(&first.total_size.to_string()) {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    if let Ok(val) = HeaderValue::from_str(&first.sha256) {
        headers.insert(header::HeaderName::from_static("x-file-sha256"), val);
    }
    Ok(resp)
}

/// `POST /api/v1/hosts/{id}/files/upload?path=...` (`admin`, `long_ops_router`, `17 MiB` limit).
#[tracing::instrument(skip(state, ctx, query, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn upload_host_file(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<UploadHostFileQuery>, QueryRejection>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    validate_host_file_path(&query.path)?;
    if body.len() > MAX_HOST_FILE_TRANSFER_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "upload size {} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes",
                body.len()
            ),
        ));
    }
    validate_write_opts(query.expected_sha256.as_deref(), query.mode)?;
    ensure_node_in_workspace_pg(&state, &ctx, Capability::HostFilesWrite, node_id).await?;

    let content_sha256 = compute_sha256_hex(body.clone()).await?;
    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "upload",
            "node_id": node_id,
            "path": &query.path,
            "content_sha256": &content_sha256,
            "expected_sha256": &query.expected_sha256,
            "create_backup": query.create_backup,
            "mode": query.mode,
        }),
    )
    .await?;

    let write_res = staged_write_bytes_to_agent(
        &state,
        StagedWriteParams {
            workspace_id: ctx.ws.workspace_id,
            node_id,
            path: &query.path,
            bytes: &body,
            content_sha256: &content_sha256,
            expected_sha256: query.expected_sha256.clone(),
            create_backup: query.create_backup,
            mode: query.mode,
        },
    )
    .await;

    let written = finalize_write_audit(
        &state,
        &ctx,
        node_id,
        authz,
        &query.path,
        body.len(),
        &content_sha256,
        true,
        "host.file.uploaded",
        "host.file.upload_failed",
        write_res,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, written))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_content_disposition_strips_quotes_newlines_and_empty_names() {
        assert_eq!(
            sanitize_content_disposition_filename("/etc/nginx/nginx.conf"),
            "nginx.conf"
        );
        assert_eq!(
            sanitize_content_disposition_filename("/tmp/evil\"name\r\n.txt"),
            "evil_name__.txt"
        );
        assert_eq!(sanitize_content_disposition_filename("/"), "download.bin");
        assert_eq!(
            sanitize_content_disposition_filename("/tmp/..."),
            "download.bin"
        );
    }

    #[test]
    fn trim_incomplete_utf8_tail_drops_only_split_final_rune() {
        let raw = "hello-🚀".as_bytes();
        let trimmed = trim_incomplete_utf8_tail(&raw[..raw.len() - 2]);
        assert_eq!(std::str::from_utf8(trimmed).unwrap(), "hello-");
        assert!(std::str::from_utf8(trim_incomplete_utf8_tail(b"abc\xffdef")).is_err());
    }

    #[test]
    fn map_host_file_agent_err_preserves_conflict_not_found_and_forbidden() {
        assert_eq!(
            map_host_file_agent_err(ErrorCode::Conflict, "sha256 mismatch").status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            map_host_file_agent_err(ErrorCode::NotFound, "missing").status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            map_host_file_agent_err(ErrorCode::Forbidden, "outside jail").status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            map_host_file_agent_err(ErrorCode::InvalidInput, "too large").status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            map_host_file_agent_err(ErrorCode::InternalError, "io fail").status(),
            StatusCode::BAD_GATEWAY
        );
    }
}
