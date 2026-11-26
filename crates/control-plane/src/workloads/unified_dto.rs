//! Request & query DTOs for unified workload management (`/api/v1/workloads*`).

use axum::response::{IntoResponse, Response};
use common::{ClusterId, DomainError, ErrorCode, NodeId, PageCursor, WorkspaceId};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::paginated_json;
use crate::workloads::k8s::{WorkloadSummary, WorkloadsListResponse};

#[derive(Debug, Deserialize)]
pub struct UnifiedWorkloadsQuery {
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub all: Option<bool>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkloadTargetQuery {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleWorkloadRequest {
    pub replicas: i64,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RollbackWorkloadRequest {
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyManifestRequest {
    pub manifest: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
pub struct UnifiedExecWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cluster_id: Option<ClusterId>,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub node_id: Option<NodeId>,
    pub cmd: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

pub(crate) fn parse_runtime_filter(runtime: Option<&str>) -> Result<(bool, bool, bool), AppError> {
    let norm = runtime
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_ascii_lowercase();
    match norm.as_str() {
        "all" => Ok((true, true, true)),
        "k8s" => Ok((true, false, false)),
        "docker" => Ok((false, true, false)),
        "swarm" => Ok((false, false, true)),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("unsupported runtime '{other}'"),
        )),
    }
}

pub(crate) fn paginate_unified_workloads(
    req_id: &RequestId,
    k8s_configured: bool,
    mut items: Vec<WorkloadSummary>,
    cursor: Option<&str>,
    limit: u16,
) -> Result<Response, AppError> {
    items.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(raw_cursor) = cursor {
        let cur = PageCursor::decode(raw_cursor)?;
        let sort_key = cur.sort_key.ok_or_else(|| {
            DomainError::InvalidCursor("workloads cursor missing sort_key".to_owned())
        })?;
        items.retain(|w| w.id.as_str() > sort_key.as_str());
    }
    let has_more = items.len() > usize::from(limit);
    items.truncate(usize::from(limit));
    let next_cursor = if has_more {
        items
            .last()
            .map(|w| {
                PageCursor {
                    ts: None,
                    sort_key: Some(w.id.clone()),
                    id: Uuid::nil(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(
        req_id,
        WorkloadsListResponse {
            k8s_configured,
            items,
        },
        next_cursor,
        has_more,
        limit,
    )
    .into_response())
}
