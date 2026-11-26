//! Live WebSocket stream registry enabling immediate token revocation and Admin kill switches.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::{UserId, WorkspaceId};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type RegistryMap = HashMap<(WorkspaceId, UserId), Vec<(Uuid, CancellationToken)>>;

/// Tracks active Logs, Host PTY, and Container/Pod Exec WebSocket streams per `(workspace_id, user_id)`.
#[derive(Debug, Default)]
pub struct ActiveWsRegistry {
    streams: Mutex<RegistryMap>,
}

/// RAII guard removing a registered WebSocket stream from [`ActiveWsRegistry`] when dropped.
pub struct ActiveWsGuard {
    registry: Arc<ActiveWsRegistry>,
    workspace_id: WorkspaceId,
    user_id: UserId,
    stream_id: Uuid,
}

impl Drop for ActiveWsGuard {
    fn drop(&mut self) {
        self.registry
            .unregister(self.workspace_id, self.user_id, self.stream_id);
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
        let stream_id = Uuid::new_v4();
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry((workspace_id, user_id))
            .or_default()
            .push((stream_id, token));
        drop(guard);

        let drop_guard = ActiveWsGuard {
            registry: Arc::clone(self),
            workspace_id,
            user_id,
            stream_id,
        };
        (stream_id, drop_guard)
    }

    fn unregister(&self, workspace_id: WorkspaceId, user_id: UserId, stream_id: Uuid) {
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
