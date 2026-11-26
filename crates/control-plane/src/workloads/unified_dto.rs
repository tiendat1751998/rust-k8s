//! Request & query DTOs for unified workload management (`/api/v1/workloads*`).

use common::{ClusterId, NodeId, WorkspaceId};
use serde::Deserialize;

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
