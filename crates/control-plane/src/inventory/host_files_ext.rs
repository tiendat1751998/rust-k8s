//! Stage 6 Track 3B Host File Manager extensions: tail-paged read, move, copy, chmod, bounded search, and `.tar.gz` compress/extract.
//!
//! RBAC & Governance Matrix (matching `host_files.rs` 1:1):
//! - `GET  /api/v1/hosts/{id}/files/read`:     Admin + `MemberRbacScope` (supports `from_end` tail paging up to 50 GiB)
//! - `POST /api/v1/hosts/{id}/files/search`:   Admin + `MemberRbacScope`
//! - `POST /api/v1/hosts/{id}/files/move`:     Admin + `MemberRbacScope` (Step-Up + 4-Eyes governance)
//! - `POST /api/v1/hosts/{id}/files/copy`:     Admin + `MemberRbacScope` (Step-Up + 4-Eyes governance)
//! - `POST /api/v1/hosts/{id}/files/compress`: Admin + `MemberRbacScope` (Step-Up + 4-Eyes governance, `long_ops_router`)
//! - `POST /api/v1/hosts/{id}/files/chmod`:    Admin + `MemberRbacScope` (Step-Up + 4-Eyes governance)
//! - `POST /api/v1/hosts/{id}/files/extract`:  Admin + `MemberRbacScope` (Step-Up + 4-Eyes governance, `long_ops_router`)

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, ChmodHostPathRequest, CompressHostPathsRequest,
    CopyHostPathRequest, ExtractHostArchiveRequest, HOST_FILE_CHUNK_BYTES, MoveHostPathRequest,
    NodeId, SearchHostFilesRequest, validate_host_file_path,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::host_files::{
    authorize_host_file_mutation, dispatch_file_rpc, dispatch_file_rpc_long,
    dispatch_read_chunk_with_mode, ensure_node_in_workspace_pg, map_host_file_agent_err,
    map_query_rejection, record_host_file_audit,
};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::{RequestAuditCtx, check_docker_node_scope};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadHostFileChunkQuery {
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub length: Option<u32>,
    #[serde(default)]
    pub from_end: bool,
}

/// `GET /api/v1/hosts/{id}/files/read?path=...&offset=0&length=...&from_end=false` (`admin`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn read_host_file_chunk(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<ReadHostFileChunkQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    validate_host_file_path(&query.path)?;
    let length = query
        .length
        .unwrap_or(HOST_FILE_CHUNK_BYTES as u32)
        .clamp(1, HOST_FILE_CHUNK_BYTES as u32);
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let chunk = dispatch_read_chunk_with_mode(
        &state,
        ctx.ws.workspace_id,
        node_id,
        query.path,
        query.offset,
        length,
        query.from_end,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, chunk))
}

/// `POST /api/v1/hosts/{id}/files/move` (`admin`, Step-Up + 4-Eyes governance).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn move_host_path(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<MoveHostPathRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "move",
            "node_id": node_id,
            "src_path": &req.src_path,
            "dst_path": &req.dst_path,
            "overwrite": req.overwrite,
        }),
    )
    .await?;

    let overwrite = req.overwrite;
    match dispatch_file_rpc(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::MoveHostPath(req),
    )
    .await?
    {
        AgentResponse::HostPathMoved(moved) => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.moved",
                json!({
                    "src_path": moved.src_path,
                    "dst_path": moved.dst_path,
                    "entry_kind": moved.entry_kind,
                    "overwrite": overwrite,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(ok_json(&ctx.req_id, moved))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/files/copy` (`admin`, Step-Up + 4-Eyes governance).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn copy_host_path(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<CopyHostPathRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "copy",
            "node_id": node_id,
            "src_path": &req.src_path,
            "dst_path": &req.dst_path,
            "recursive": req.recursive,
            "overwrite": req.overwrite,
        }),
    )
    .await?;

    let (recursive, overwrite) = (req.recursive, req.overwrite);
    match dispatch_file_rpc(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::CopyHostPath(req),
    )
    .await?
    {
        AgentResponse::HostPathCopied(copied) => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.copied",
                json!({
                    "src_path": copied.src_path,
                    "dst_path": copied.dst_path,
                    "entries_copied": copied.entries_copied,
                    "bytes_copied": copied.bytes_copied,
                    "recursive": recursive,
                    "overwrite": overwrite,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(ok_json(&ctx.req_id, copied))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/files/chmod` (`admin`, Step-Up + 4-Eyes in team mode).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn chmod_host_path(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<ChmodHostPathRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "chmod",
            "node_id": node_id,
            "path": &req.path,
            "mode": req.mode,
        }),
    )
    .await?;

    match dispatch_file_rpc(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::ChmodHostPath(req),
    )
    .await?
    {
        AgentResponse::HostPathChmodded(res) => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.chmod",
                json!({
                    "path": res.path,
                    "mode": res.mode,
                    "mode_octal": res.mode_octal,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(ok_json(&ctx.req_id, res))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/files/search` (`admin`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn search_host_files(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<SearchHostFilesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    match dispatch_file_rpc(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::SearchHostFiles(req),
    )
    .await?
    {
        AgentResponse::HostFilesSearched(res) => Ok(ok_json(&ctx.req_id, res)),
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/files/compress` (`admin`, Step-Up + 4-Eyes governance, `long_ops_router`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn compress_host_paths(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<CompressHostPathsRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "compress",
            "node_id": node_id,
            "source_paths": &req.source_paths,
            "archive_path": &req.archive_path,
            "overwrite": req.overwrite,
        }),
    )
    .await?;

    let source_count = req.source_paths.len();
    let overwrite = req.overwrite;
    match dispatch_file_rpc_long(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::CompressHostPaths(req),
    )
    .await?
    {
        AgentResponse::HostArchiveCreated(res) => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.compressed",
                json!({
                    "archive_path": res.archive_path,
                    "source_count": source_count,
                    "entries_archived": res.entries_archived,
                    "uncompressed_bytes": res.uncompressed_bytes,
                    "compressed_bytes": res.compressed_bytes,
                    "sha256": res.sha256,
                    "overwrite": overwrite,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(ok_json(&ctx.req_id, res))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/files/extract` (`admin`, Step-Up + 4-Eyes in team mode, `long_ops_router`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn extract_host_archive(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<ExtractHostArchiveRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    ensure_node_in_workspace_pg(&state, ctx.ws.workspace_id, node_id).await?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let authz = authorize_host_file_mutation(
        &state,
        &ctx,
        node_id,
        &json!({
            "op": "extract",
            "node_id": node_id,
            "archive_path": &req.archive_path,
            "destination_dir": &req.destination_dir,
            "overwrite": req.overwrite,
        }),
    )
    .await?;

    let overwrite = req.overwrite;
    match dispatch_file_rpc_long(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::ExtractHostArchive(req),
    )
    .await?
    {
        AgentResponse::HostArchiveExtracted(res) => {
            record_host_file_audit(
                &state,
                &ctx,
                node_id,
                authz.step_up_used,
                "host.file.extracted",
                json!({
                    "archive_path": res.archive_path,
                    "destination_dir": res.destination_dir,
                    "entries_extracted": res.entries_extracted,
                    "bytes_extracted": res.bytes_extracted,
                    "skipped_existing": res.skipped_existing,
                    "overwrite": overwrite,
                    "governance_mode": authz.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(ok_json(&ctx.req_id, res))
        }
        AgentResponse::Error { code, message } => Err(map_host_file_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}
