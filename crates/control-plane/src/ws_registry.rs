//! Live WebSocket stream registry enabling immediate token revocation and Admin kill switches.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::{ErrorCode, NodeId, UserId, WorkspaceId};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, Clone)]
struct StreamEntry {
    stream_id: Uuid,
    session_id: Option<Uuid>,
    node_id: Option<NodeId>,
    token: CancellationToken,
}

type RegistryMap = HashMap<(WorkspaceId, UserId), Vec<StreamEntry>>;
type HostPtyMap = HashMap<(WorkspaceId, NodeId), Vec<(Uuid, CancellationToken)>>;

/// Non-sensitive metadata snapshot of an active WebSocket stream for lagged PG reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveWsEntrySnapshot {
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub session_id: Option<Uuid>,
    pub node_id: Option<NodeId>,
    pub stream_id: Uuid,
}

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
        self.register_with_session(workspace_id, user_id, None, token)
    }

    /// Registers an active WebSocket stream bound to `session_id` and returns `(stream_id, drop_guard)`.
    pub fn register_with_session(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        session_id: Option<Uuid>,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        self.register_inner(workspace_id, user_id, session_id, None, token)
    }

    /// Registers an active Host PTY stream indexed by both `(workspace_id, user_id)` and `(workspace_id, node_id)`.
    pub fn register_host_pty(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        node_id: NodeId,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        self.register_host_pty_with_session(workspace_id, user_id, None, node_id, token)
    }

    /// Registers an active Host PTY stream bound to `session_id` and `(workspace_id, node_id)`.
    pub fn register_host_pty_with_session(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        session_id: Option<Uuid>,
        node_id: NodeId,
        token: CancellationToken,
    ) -> (Uuid, ActiveWsGuard) {
        self.register_inner(workspace_id, user_id, session_id, Some(node_id), token)
    }

    fn register_inner(
        self: &Arc<Self>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        session_id: Option<Uuid>,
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
            .push(StreamEntry {
                stream_id,
                session_id,
                node_id,
                token: token.clone(),
            });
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
            entries.retain(|entry| entry.stream_id != stream_id);
            if entries.is_empty() {
                guard.remove(&key);
            }
        }
        drop(guard);

        if let Some(nid) = node_id {
            self.remove_host_ptys_by_ids(&[(workspace_id, nid, stream_id)]);
        }
    }

    fn remove_host_ptys_by_ids(&self, removals: &[(WorkspaceId, NodeId, Uuid)]) {
        if removals.is_empty() {
            return;
        }
        let mut pty_guard = self
            .host_ptys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &(workspace_id, node_id, stream_id) in removals {
            let pty_key = (workspace_id, node_id);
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
        let entries = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&(workspace_id, user_id)).unwrap_or_default()
        };
        let pty_removals: Vec<(WorkspaceId, NodeId, Uuid)> = entries
            .iter()
            .filter_map(|e| e.node_id.map(|nid| (workspace_id, nid, e.stream_id)))
            .collect();
        self.remove_host_ptys_by_ids(&pty_removals);
        let count = entries.len();
        for entry in entries {
            entry.token.cancel();
        }
        count
    }

    /// Immediately cancels and removes active WebSocket streams belonging to `user_id`, optionally scoped to `session_id`.
    pub fn cancel_session(&self, user_id: UserId, session_id: Option<Uuid>) -> usize {
        let Some(target_sid) = session_id else {
            return self.cancel_user_all(user_id);
        };
        let (tokens, pty_removals) = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let matching_keys: Vec<(WorkspaceId, UserId)> = guard
                .keys()
                .copied()
                .filter(|(_ws, uid)| *uid == user_id)
                .collect();
            let mut tokens = Vec::new();
            let mut pty_removals = Vec::new();
            for key in matching_keys {
                if let Some(entries) = guard.get_mut(&key) {
                    let mut remaining = Vec::with_capacity(entries.len());
                    for entry in entries.drain(..) {
                        if entry.session_id == Some(target_sid) {
                            if let Some(nid) = entry.node_id {
                                pty_removals.push((key.0, nid, entry.stream_id));
                            }
                            tokens.push(entry.token);
                        } else {
                            remaining.push(entry);
                        }
                    }
                    if remaining.is_empty() {
                        guard.remove(&key);
                    } else {
                        *entries = remaining;
                    }
                }
            }
            (tokens, pty_removals)
        };
        self.remove_host_ptys_by_ids(&pty_removals);
        let count = tokens.len();
        for token in tokens {
            token.cancel();
        }
        count
    }

    /// Immediately cancels and removes all active WebSocket streams belonging to `user_id`.
    pub fn cancel_user_all(&self, user_id: UserId) -> usize {
        let collected = {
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
                if let Some(list) = guard.remove(&key) {
                    collected.extend(list.into_iter().map(|e| (key.0, e)));
                }
            }
            collected
        };
        let pty_removals: Vec<(WorkspaceId, NodeId, Uuid)> = collected
            .iter()
            .filter_map(|(ws, e)| e.node_id.map(|nid| (*ws, nid, e.stream_id)))
            .collect();
        self.remove_host_ptys_by_ids(&pty_removals);
        let count = collected.len();
        for (_ws, entry) in collected {
            entry.token.cancel();
        }
        count
    }

    /// Cancels one live stream matching `(workspace_id, stream_id)` when caller is its owner or admin/superadmin.
    pub fn cancel_stream(
        &self,
        workspace_id: WorkspaceId,
        stream_id: Uuid,
        actor_user_id: UserId,
        is_admin_or_superadmin: bool,
    ) -> Result<Option<UserId>, AppError> {
        let mut unauthorized = false;
        let found = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut target: Option<(UserId, StreamEntry)> = None;
            let keys: Vec<(WorkspaceId, UserId)> = guard
                .keys()
                .copied()
                .filter(|(ws, _)| *ws == workspace_id)
                .collect();
            for key in keys {
                if let Some(entries) = guard.get_mut(&key)
                    && let Some(pos) = entries.iter().position(|e| e.stream_id == stream_id)
                {
                    if !is_admin_or_superadmin && key.1 != actor_user_id {
                        unauthorized = true;
                        break;
                    }
                    let removed = entries.remove(pos);
                    if entries.is_empty() {
                        guard.remove(&key);
                    }
                    target = Some((key.1, removed));
                    break;
                }
            }
            target
        };
        if unauthorized {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "not authorized to terminate this WebSocket stream",
            ));
        }
        if let Some((owner_id, entry)) = found {
            if let Some(nid) = entry.node_id {
                self.remove_host_ptys_by_ids(&[(workspace_id, nid, entry.stream_id)]);
            }
            entry.token.cancel();
            Ok(Some(owner_id))
        } else {
            Ok(None)
        }
    }

    /// Returns a point-in-time snapshot of all active streams (for lagged PG reconciliation).
    pub fn active_entries_snapshot(&self) -> Vec<ActiveWsEntrySnapshot> {
        let guard = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (&(workspace_id, user_id), entries) in guard.iter() {
            for entry in entries {
                out.push(ActiveWsEntrySnapshot {
                    workspace_id,
                    user_id,
                    session_id: entry.session_id,
                    node_id: entry.node_id,
                    stream_id: entry.stream_id,
                });
            }
        }
        out
    }

    /// Returns deduplicated `(workspace_id, node_id)` pairs with live Host PTY streams.
    pub fn active_host_pty_pairs(&self) -> Vec<(WorkspaceId, NodeId)> {
        let guard = self
            .host_ptys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.keys().copied().collect()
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

/// Target identity checked every 15s inside long-lived WebSocket streams against PG16.
#[derive(Clone)]
pub struct WsFencingTarget {
    pub pool: sqlx::PgPool,
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub session_id: Option<Uuid>,
    pub host_pty_node_id: Option<NodeId>,
}

/// Verifies against PG16 that the WebSocket's auth session, workspace membership/superadmin flag,
/// and optional host-PTY approval remain valid. Returns `Ok(false)` immediately upon revocation.
pub async fn check_ws_session_active(target: &WsFencingTarget) -> Result<bool, sqlx::Error> {
    if let Some(sid) = target.session_id {
        let sess_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 FROM auth_sessions \
                WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now() \
            )",
        )
        .bind(sid)
        .bind(target.user_id.as_uuid())
        .fetch_one(&target.pool)
        .await?;
        if !sess_ok {
            return Ok(false);
        }
    }

    let member_or_superadmin: bool = sqlx::query_scalar(
        "SELECT ( \
            EXISTS(SELECT 1 FROM users WHERE id = $1 AND is_active = true AND is_superadmin = true) \
            OR EXISTS( \
                SELECT 1 FROM workspace_members \
                JOIN users u ON u.id = workspace_members.user_id \
                WHERE workspace_members.workspace_id = $2 \
                  AND workspace_members.user_id = $1 \
                  AND u.is_active = true \
            ) \
         )",
    )
    .bind(target.user_id.as_uuid())
    .bind(target.workspace_id.as_uuid())
    .fetch_one(&target.pool)
    .await?;
    if !member_or_superadmin {
        return Ok(false);
    }

    if let Some(node_id) = target.host_pty_node_id {
        let mut tx = target.pool.begin().await?;
        sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
            .bind(target.workspace_id.to_string())
            .execute(&mut *tx)
            .await?;
        let approved: bool = sqlx::query_scalar(
            "SELECT COALESCE(( \
                SELECT ( \
                    n.host_shell_enabled AND ( \
                        n.host_shell_approved \
                        OR ( \
                            w.governance_mode = 'solo_devops' \
                            AND ( \
                                EXISTS(SELECT 1 FROM users WHERE id = $3 AND is_active = true AND is_superadmin = true) \
                                OR EXISTS( \
                                    SELECT 1 FROM workspace_members wm \
                                    JOIN users u ON u.id = wm.user_id \
                                    WHERE wm.workspace_id = $2 \
                                      AND wm.user_id = $3 \
                                      AND wm.role = 'admin' \
                                      AND u.is_active = true \
                                ) \
                            ) \
                        ) \
                    ) \
                ) \
                FROM nodes n \
                JOIN workspaces w ON w.id = n.workspace_id \
                WHERE n.id = $1 AND n.workspace_id = $2 \
            ), false)",
        )
        .bind(node_id.as_uuid())
        .bind(target.workspace_id.as_uuid())
        .bind(target.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        if !approved {
            return Ok(false);
        }
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_enforces_owner_admin_check_and_session_scoping() {
        let reg = Arc::new(ActiveWsRegistry::new());
        let ws = WorkspaceId::new_v4();
        let owner = UserId::new_v4();
        let other = UserId::new_v4();
        let node = NodeId::new_v4();
        let sid1 = Uuid::new_v4();
        let sid2 = Uuid::new_v4();

        let tok1 = CancellationToken::new();
        let tok2 = CancellationToken::new();
        let tok_apikey = CancellationToken::new();
        let (stream1, _g1) =
            reg.register_host_pty_with_session(ws, owner, Some(sid1), node, tok1.clone());
        let (stream2, _g2) = reg.register_with_session(ws, owner, Some(sid2), tok2.clone());
        let (_stream_key, _gk) = reg.register(ws, owner, tok_apikey.clone());

        assert_eq!(reg.active_entries_snapshot().len(), 3);
        assert_eq!(reg.active_host_pty_pairs(), vec![(ws, node)]);

        // Non-owner, non-admin gets 403 and stream remains active.
        assert_eq!(
            reg.cancel_stream(ws, stream1, other, false)
                .map_err(|e| e.code()),
            Err(ErrorCode::Forbidden)
        );
        assert!(!tok1.is_cancelled());

        // Session-scoped revocation cancels ONLY sid1, leaving sid2 and sessionless (API-key) streams active.
        assert_eq!(reg.cancel_session(owner, Some(sid1)), 1);
        assert!(tok1.is_cancelled());
        assert!(!tok2.is_cancelled());
        assert!(!tok_apikey.is_cancelled());
        assert!(reg.active_host_pty_pairs().is_empty());

        // Admin override cancels another user's stream.
        assert_eq!(
            reg.cancel_stream(ws, stream2, other, true).ok(),
            Some(Some(owner))
        );
        assert!(tok2.is_cancelled());
        assert_eq!(reg.active_count(), 1);
        assert_eq!(reg.cancel_session(owner, None), 1);
        assert!(tok_apikey.is_cancelled());
        assert_eq!(reg.active_count(), 0);
    }
}
