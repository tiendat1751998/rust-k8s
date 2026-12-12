//! `GET /api/v1/logs/{query,histogram,sources}` — multi-source live & rotated edge log querying.

use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{AgentCommand, AgentResponse, Capability, ErrorCode, NodeId, clamp_limit};
use serde::Deserialize;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

const LOG_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HISTOGRAM_WINDOW_SECS: u32 = 3600;
const DEFAULT_HISTOGRAM_BUCKET_SECS: u32 = 60;
const MAX_HISTOGRAM_BUCKETS: u32 = 240;

#[derive(Debug, Deserialize)]
pub struct LogsQueryParams {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub include_rotated: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct LogsHistogramParams {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub window_secs: Option<u32>,
    #[serde(default)]
    pub bucket_secs: Option<u32>,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub include_rotated: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct LogsSourcesParams {
    #[serde(default)]
    pub node_id: Option<String>,
}

fn parse_required_node_id(raw: Option<&str>) -> Result<NodeId, AppError> {
    let trimmed = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "node_id is required"))?;
    trimmed.parse::<NodeId>().map_err(Into::into)
}

fn normalize_opt(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

pub(crate) fn validate_time_window(
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    if let (Some(s), Some(u)) = (since, until)
        && u < s
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "until must be >= since",
        ));
    }
    Ok(())
}

/// `GET /api/v1/logs/query` (`viewer+`) — Queries agent `4 MiB` slab & rotated log segments (`limit <= 100`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn query_logs(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<LogsQueryParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid log query params"))?;
    let node_id = parse_required_node_id(params.node_id.as_deref())?;
    validate_time_window(params.since, params.until)?;
    let limit = clamp_limit(params.limit)?;
    policy
        .require_node_lookup(&state, Capability::LogsRead, node_id, WorkspaceRole::Viewer)
        .await?;
    let cmd = AgentCommand::QueryLogs {
        source: normalize_opt(params.source),
        query: normalize_opt(params.q),
        limit,
        since: params.since,
        until: params.until,
        include_rotated: params.include_rotated.unwrap_or(false),
    };

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws.workspace_id, node_id, cmd, LOG_RPC_TIMEOUT)
        .await?;

    match resp {
        AgentResponse::LogQueryResult { items, has_more } => {
            Ok(paginated_json(&req_id, items, None, has_more, limit))
        }
        AgentResponse::Error { code, message } => Err(AppError::new(code, message)),
        _ => Err(AppError::new(
            ErrorCode::InternalError,
            "agent returned unexpected response for log query",
        )),
    }
}

/// `GET /api/v1/logs/histogram` (`viewer+`) — Returns `ERROR`, `WARN`, and `INFO` counts per time bucket (`<= 240`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn log_histogram(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<LogsHistogramParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Query(params) = query_res.map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid log histogram query params",
        )
    })?;
    let node_id = parse_required_node_id(params.node_id.as_deref())?;
    validate_time_window(params.since, params.until)?;
    let window_secs = params.window_secs.unwrap_or(DEFAULT_HISTOGRAM_WINDOW_SECS);
    let bucket_secs = params.bucket_secs.unwrap_or(DEFAULT_HISTOGRAM_BUCKET_SECS);
    if window_secs == 0
        || bucket_secs == 0
        || window_secs.div_ceil(bucket_secs) > MAX_HISTOGRAM_BUCKETS
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "window_secs and bucket_secs must produce 1..=240 buckets",
        ));
    }
    policy
        .require_node_lookup(&state, Capability::LogsRead, node_id, WorkspaceRole::Viewer)
        .await?;

    let cmd = AgentCommand::QueryLogHistogram {
        source: normalize_opt(params.source),
        query: normalize_opt(params.q),
        window_secs,
        bucket_secs,
        since: params.since,
        until: params.until,
        include_rotated: params.include_rotated.unwrap_or(false),
    };

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws.workspace_id, node_id, cmd, LOG_RPC_TIMEOUT)
        .await?;

    match resp {
        AgentResponse::LogHistogramResult { buckets } => Ok(ok_json(&req_id, buckets)),
        AgentResponse::Error { code, message } => Err(AppError::new(code, message)),
        _ => Err(AppError::new(
            ErrorCode::InternalError,
            "agent returned unexpected response for log histogram",
        )),
    }
}

/// `GET /api/v1/logs/sources` (`viewer+`) — Lists active and rotated log sources tracked by the edge agent.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_log_sources(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<LogsSourcesParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid log sources query params"))?;
    let node_id = parse_required_node_id(params.node_id.as_deref())?;
    policy
        .require_node_lookup(&state, Capability::LogsRead, node_id, WorkspaceRole::Viewer)
        .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws.workspace_id,
            node_id,
            AgentCommand::ListLogSources,
            LOG_RPC_TIMEOUT,
        )
        .await?;

    match resp {
        AgentResponse::LogSources { sources } => Ok(ok_json(&req_id, sources)),
        AgentResponse::Error { code, message } => Err(AppError::new(code, message)),
        _ => Err(AppError::new(
            ErrorCode::InternalError,
            "agent returned unexpected response for list log sources",
        )),
    }
}
