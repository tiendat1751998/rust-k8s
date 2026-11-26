//! Node heartbeat staleness evaluation, telemetry DTOs, and PG-less test directory.

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::RwLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
#[cfg(any(test, feature = "test-support"))]
use common::{ClusterId, TunnelHeartbeat};
use common::{FrameKind, NodeId, WorkspaceId};
use serde::Serialize;

use crate::inventory::{NodeStatus, RuntimeKind};

#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(15);
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_DEGRADED_AFTER: Duration = Duration::from_secs(30);
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_OFFLINE_AFTER: Duration = Duration::from_secs(45);

/// Configurable heartbeat cadence and staleness thresholds (`15s` ping, `30s` degraded, `45s` offline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatTiming {
    pub ping_interval: Duration,
    pub degraded_after: Duration,
    pub offline_after: Duration,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for HeartbeatTiming {
    fn default() -> Self {
        Self {
            ping_interval: DEFAULT_PING_INTERVAL,
            degraded_after: DEFAULT_DEGRADED_AFTER,
            offline_after: DEFAULT_OFFLINE_AFTER,
        }
    }
}

/// Evaluates node lifecycle transitions strictly from silence duration without mutating `last_heartbeat_at`.
pub fn evaluate_heartbeat_staleness(
    _current: NodeStatus,
    silence: Duration,
    timing: HeartbeatTiming,
) -> NodeStatus {
    if silence > timing.offline_after {
        NodeStatus::Offline
    } else if silence > timing.degraded_after {
        NodeStatus::Degraded
    } else {
        NodeStatus::Online
    }
}

/// Push frame emitted by an agent outside RPC request/response pairs (`MetricsBatch` / `LogBatch`).
#[derive(Debug, Clone)]
pub struct TunnelPushEvent {
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Chunk received on a multiplexed `AgentStreamHandle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamChunk {
    Data(Vec<u8>),
    Closed,
}

/// Snapshot of live session telemetry returned for `GET /api/v1/agents` and merged into `/api/v1/hosts`.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectedAgentDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub status: NodeStatus,
    pub rtt_ms: Option<u32>,
    pub dropped_logs_total: u64,
    pub host_shell_enabled: bool,
    pub docker_available: Option<bool>,
    pub swarm_active: Option<bool>,
    pub agent_version: Option<String>,
    pub os_arch: Option<String>,
    pub connected_at: DateTime<Utc>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
}

/// Lightweight live telemetry attached to host inventory responses (never synthetic `0` when offline).
#[derive(Debug, Clone, Copy)]
pub struct LiveNodeTelemetry {
    pub connected: bool,
    pub rtt_ms: Option<u32>,
    pub dropped_logs_total: u64,
    pub host_shell_enabled: bool,
    pub docker_available: Option<bool>,
    pub swarm_active: Option<bool>,
}

/// In-memory node record used by PG-less integration tests to verify auth and `last_heartbeat_at` invariants.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct InMemoryNodeRecord {
    pub id: NodeId,
    pub workspace_id: WorkspaceId,
    pub cluster_id: Option<ClusterId>,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub agent_token_hash: String,
    pub agent_version: Option<String>,
    pub os_arch: Option<String>,
    pub status: NodeStatus,
    pub host_shell_enabled: bool,
    pub host_shell_approved: bool,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub checked_at: Option<DateTime<Utc>>,
    pub metadata: serde_json::Value,
}

/// Thread-safe in-memory node directory mirroring PostgreSQL `nodes` state transitions for unit/WS tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct InMemoryNodeStore {
    nodes: RwLock<HashMap<NodeId, InMemoryNodeRecord>>,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryNodeStore {
    pub fn new() -> Self {
        Self {
            nodes: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, record: InMemoryNodeRecord) {
        let mut guard = self
            .nodes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(record.id, record);
    }

    pub fn get(&self, node_id: NodeId) -> Option<InMemoryNodeRecord> {
        let guard = self
            .nodes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(&node_id).cloned()
    }

    pub fn find_by_hash(
        &self,
        workspace_id: WorkspaceId,
        token_hash: &str,
    ) -> Option<InMemoryNodeRecord> {
        let guard = self
            .nodes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .find(|n| n.workspace_id == workspace_id && n.agent_token_hash == token_hash)
            .cloned()
    }

    pub fn mark_online(&self, node_id: NodeId, hb: Option<&TunnelHeartbeat>) {
        let now = Utc::now();
        let mut guard = self
            .nodes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(node) = guard.get_mut(&node_id) {
            node.status = NodeStatus::Online;
            node.last_heartbeat_at = Some(now);
            node.checked_at = Some(now);
            if let Some(info) = hb {
                node.host_shell_enabled = info.host_shell_enabled;
                node.agent_version = Some(info.agent_version.clone());
                node.os_arch = Some(info.os_arch.clone());
            }
        }
    }

    pub fn mark_degraded(&self, node_id: NodeId) {
        let mut guard = self
            .nodes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(node) = guard.get_mut(&node_id) {
            node.status = NodeStatus::Degraded;
            node.checked_at = Some(Utc::now());
        }
    }

    pub fn mark_offline(&self, node_id: NodeId) {
        let mut guard = self
            .nodes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(node) = guard.get_mut(&node_id) {
            node.status = NodeStatus::Offline;
            node.checked_at = Some(Utc::now());
        }
    }

    pub fn set_host_shell_approved(&self, node_id: NodeId, approved: bool) {
        let mut guard = self
            .nodes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(node) = guard.get_mut(&node_id) {
            node.host_shell_approved = approved;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_staleness_transitions_at_30s_and_45s_boundaries() {
        let t = HeartbeatTiming::default();
        assert_eq!(
            evaluate_heartbeat_staleness(NodeStatus::Online, Duration::from_secs(15), t),
            NodeStatus::Online
        );
        assert_eq!(
            evaluate_heartbeat_staleness(NodeStatus::Online, Duration::from_secs(30), t),
            NodeStatus::Online
        );
        assert_eq!(
            evaluate_heartbeat_staleness(NodeStatus::Online, Duration::from_secs(31), t),
            NodeStatus::Degraded
        );
        assert_eq!(
            evaluate_heartbeat_staleness(NodeStatus::Degraded, Duration::from_secs(45), t),
            NodeStatus::Degraded
        );
        assert_eq!(
            evaluate_heartbeat_staleness(NodeStatus::Degraded, Duration::from_secs(46), t),
            NodeStatus::Offline
        );
    }
}
