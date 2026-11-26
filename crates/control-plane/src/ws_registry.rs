//! Live WebSocket stream registry enabling immediate token revocation and Admin kill switches.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::{NodeId, UserId, WorkspaceId};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type RegistryMap = HashMap<(WorkspaceId, UserId), Vec<(Uuid, CancellationToken)>>;
type HostPtyMap = HashMap<(WorkspaceId, NodeId), Vec<(Uuid, CancellationToken)>>;

/// Tracks active Logs, Host PTY, and Container/Pod Exec WebSocket streams per `(workspace_id, user_id)`.
#[derive(Debug, Default)]
pub struct ActiveWsRegistry {
    streams: Mutex<RegistryMap>,
    host_ptys: Mutex<HostPtyMap>,
}

/// RAII guard removing a registered WebSocket stream from [`ActiveWsRegistry`] when dropped.
pub struct ActiveWsGuard {
    registry: Arc<ActiveWsRegistry>,
    workspace_id: WorkspaceId,
    user_id: UserId,
    node_id: Option<NodeId>,
    stream_id: Uuid,
}

impl Drop for ActiveWsGuard {
    fn drop(&mut self) {
        self.registry.unregister(
            self.workspace_id,
            self.user_id,
            self.node_id,
            self.stream_id,
        );
    }
}

impl ActiveWsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active WebSocket stream token and returns `(stream_id, drop_guard)`.
    pub fn register(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        self.register_inner(workspace_id, user_id, None, token)
    }

    /// Registers an active Host PTY stream indexed by both `(workspace_id, user_id)` and `(workspace_id, node_id)`.
    pub fn register_host_pty(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        node_id: NodeId,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        self.register_inner(workspace_id, user_id, Some(node_id), token)
    }

    fn register_inner(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        node_id: Option<NodeId>,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        let stream_id = Uuid::new_v4();
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry((workspace_id, user_id))
            .or_default()
            .push((stream_id, token.clone()));
        drop(guard);

        if let Some(nid) = node_id {
            let mut pty_guard = self
                .host_ptys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pty_guard
                .entry((workspace_id, nid))
                .or_default()
                .push((stream_id, token));
        }

        let drop_guard = ActiveWsGuard {
            registry: Arc::clone(self),
            workspace_id,
            user_id,
            node_id,
            stream_id,
        };
        (stream_id, drop_guard)
    }

    fn unregister(
        &self,
        workspace_id: WorkspaceId,
        user_id: UserId,
        node_id: Option<NodeId>,
        stream_id: Uuid,
    ) {
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (workspace_id, user_id);
        if let Some(entries) = guard.get_mut(&key) {
            entries.retain(|(id, _)| *id != stream_id);
            if entries.is_empty() {
                guard.remove(&key);
            }
        }
        drop(guard);

        if let Some(nid) = node_id {
            let mut pty_guard = self
                .host_ptys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pty_key = (workspace_id, nid);
            if let Some(entries) = pty_guard.get_mut(&pty_key) {
                entries.retain(|(id, _)| *id != stream_id);
                if entries.is_empty() {
                    pty_guard.remove(&pty_key);
                }
            }
        }
    }

    /// Immediately cancels and removes all active Host PTY streams targeting `(workspace_id, node_id)`.
    pub fn cancel_host_ptys(&self, workspace_id: WorkspaceId, node_id: NodeId) -> usize {
        let tokens = {
            let mut guard = self
                .host_ptys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&(workspace_id, node_id)).unwrap_or_default()
        };
        let count = tokens.len();
        for (_id, token) in tokens {
            token.cancel();
        }
        count
    }

    /// Immediately cancels and removes all active WebSocket streams for `(workspace_id, user_id)`.
    pub fn cancel_user_workspace(&self, workspace_id: WorkspaceId, user_id: UserId) -> usize {
        let tokens = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&(workspace_id, user_id)).unwrap_or_default()
        };
        let count = tokens.len();
        for (_id, token) in tokens {
            token.cancel();
        }
        count
    }

    /// Immediately cancels and removes all active WebSocket streams belonging to `user_id`.
    pub fn cancel_user_all(&self, user_id: UserId) -> usize {
        let tokens = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let matching_keys: Vec<(WorkspaceId, UserId)> = guard
                .keys()
                .copied()
                .filter(|(_ws, uid)| *uid == user_id)
                .collect();
            let mut collected = Vec::new();
            for key in matching_keys {
                if let Some(mut list) = guard.remove(&key) {
                    collected.append(&mut list);
                }
            }
            collected
        };
        let count = tokens.len();
        for (_id, token) in tokens {
            token.cancel();
        }
        count
    }

    /// Admin kill switch: cancels one live stream matching `(workspace_id, stream_id)`, returning its owner.
    pub fn cancel_stream(&self, workspace_id: WorkspaceId, stream_id: Uuid) -> Option<UserId> {
        let found = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut target: Option<((WorkspaceId, UserId), CancellationToken)> = None;
            let keys: Vec<(WorkspaceId, UserId)> = guard
                .keys()
                .copied()
                .filter(|(ws, _)| *ws == workspace_id)
                .collect();
            for key in keys {
                if let Some(entries) = guard.get_mut(&key)
                    && let Some(pos) = entries.iter().position(|(id, _)| *id == stream_id)
                {
                    let (_id, tok) = entries.remove(pos);
                    if entries.is_empty() {
                        guard.remove(&key);
                    }
                    target = Some((key, tok));
                    break;
                }
            }
            target
        };
        if let Some(((_ws, owner_id), token)) = found {
            token.cancel();
            Some(owner_id)
        } else {
            None
        }
    }

    /// Returns total currently tracked live WebSocket streams.
    pub fn active_count(&self) -> usize {
        let guard = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.values().map(Vec::len).sum()
    }
}
