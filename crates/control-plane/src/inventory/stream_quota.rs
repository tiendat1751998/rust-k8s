//! Isolated RAII stream concurrency quota limiter separating low-privilege read/replay/tail SSE
//! streams from mutating/background execution streams with global, per-workspace, and per-user caps.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::{UserId, WorkspaceId};

use crate::config::ops_stage6::StreamBridgeConfig;
use crate::error::AppError;

const RATE_LIMIT_RETRY_AFTER_SECS: u64 = 5;

/// Isolated concurrency pool preventing read-only viewer SSE tails from starving mutating/background streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamPoolKind {
    /// Low-privilege read/replay/tail SSE streams (`journal/stream`, `docker/logs/stream`,
    /// `compose logs/ps`, `deploy/releases/{id}/stream`, `scripts/{run_id}/stream`).
    ReadSse,
    /// Mutating & background execution streams (`StreamGitDeployBuild`, `StreamScriptExecution`,
    /// `compose up/down/pull`, `packages/upgrade/stream`, `images/pull/stream`).
    Mutation,
}

#[derive(Default)]
struct PoolCounters {
    total: usize,
    per_workspace: HashMap<WorkspaceId, usize>,
    per_user: HashMap<UserId, usize>,
}

struct QuotaPool {
    global_cap: usize,
    ws_cap: usize,
    user_cap: usize,
    counters: Mutex<PoolCounters>,
}

impl QuotaPool {
    fn new(global_cap: usize, ws_cap: usize, user_cap: usize) -> Self {
        Self {
            global_cap: global_cap.max(1),
            ws_cap: ws_cap.max(1),
            user_cap: user_cap.max(1),
            counters: Mutex::new(PoolCounters::default()),
        }
    }

    fn try_reserve(
        &self,
        workspace_id: WorkspaceId,
        user_id: Option<UserId>,
    ) -> Result<(), AppError> {
        let mut guard = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.total >= self.global_cap {
            return Err(AppError::rate_limited(RATE_LIMIT_RETRY_AFTER_SECS));
        }
        let ws_used = guard.per_workspace.get(&workspace_id).copied().unwrap_or(0);
        if ws_used >= self.ws_cap {
            return Err(AppError::rate_limited(RATE_LIMIT_RETRY_AFTER_SECS));
        }
        if let Some(uid) = user_id {
            let user_used = guard.per_user.get(&uid).copied().unwrap_or(0);
            if user_used >= self.user_cap {
                return Err(AppError::rate_limited(RATE_LIMIT_RETRY_AFTER_SECS));
            }
        }

        guard.total = guard.total.saturating_add(1);
        *guard.per_workspace.entry(workspace_id).or_insert(0) += 1;
        if let Some(uid) = user_id {
            *guard.per_user.entry(uid).or_insert(0) += 1;
        }
        Ok(())
    }

    fn release(&self, workspace_id: WorkspaceId, user_id: Option<UserId>) {
        let mut guard = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.total = guard.total.saturating_sub(1);
        if let Some(count) = guard.per_workspace.get_mut(&workspace_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_workspace.remove(&workspace_id);
            }
        }
        if let Some(uid) = user_id
            && let Some(count) = guard.per_user.get_mut(&uid)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_user.remove(&uid);
            }
        }
    }

    fn active_total(&self) -> usize {
        let guard = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.total
    }
}

/// Process-local RAII concurrency limiter enforcing separate global, per-workspace, and per-user
/// caps across [`StreamPoolKind::ReadSse`] and [`StreamPoolKind::Mutation`].
pub struct StreamQuotaLimiter {
    read_pool: QuotaPool,
    mutation_pool: QuotaPool,
}

impl StreamQuotaLimiter {
    pub fn from_config(cfg: &StreamBridgeConfig) -> Self {
        Self {
            read_pool: QuotaPool::new(
                cfg.max_read_streams,
                cfg.max_per_workspace,
                cfg.max_per_user,
            ),
            mutation_pool: QuotaPool::new(
                cfg.max_active_bridges,
                cfg.max_per_workspace,
                cfg.max_per_user,
            ),
        }
    }

    fn pool(&self, kind: StreamPoolKind) -> &QuotaPool {
        match kind {
            StreamPoolKind::ReadSse => &self.read_pool,
            StreamPoolKind::Mutation => &self.mutation_pool,
        }
    }

    /// Atomically reserves a slot in `pool` for `(workspace_id, user_id)` or fails `429 RateLimited`.
    pub fn try_acquire(
        self: &Arc<Self>,
        pool: StreamPoolKind,
        workspace_id: WorkspaceId,
        user_id: Option<UserId>,
    ) -> Result<StreamQuotaPermit, AppError> {
        self.pool(pool).try_reserve(workspace_id, user_id)?;
        Ok(StreamQuotaPermit {
            limiter: Arc::clone(self),
            pool,
            workspace_id,
            user_id,
        })
    }

    /// Returns total active permits currently held in `pool`.
    pub fn active_count(&self, pool: StreamPoolKind) -> usize {
        self.pool(pool).active_total()
    }
}

/// RAII stream quota permit releasing global, per-workspace, and per-user counts automatically on drop.
pub struct StreamQuotaPermit {
    limiter: Arc<StreamQuotaLimiter>,
    pool: StreamPoolKind,
    workspace_id: WorkspaceId,
    user_id: Option<UserId>,
}

impl Drop for StreamQuotaPermit {
    fn drop(&mut self) {
        self.limiter
            .pool(self.pool)
            .release(self.workspace_id, self.user_id);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::time::Duration;

    use common::ErrorCode;

    use super::*;

    fn test_cfg(
        max_read: usize,
        max_mut: usize,
        max_ws: usize,
        max_user: usize,
    ) -> StreamBridgeConfig {
        StreamBridgeConfig {
            sse_heartbeat: Duration::from_secs(15),
            db_flush_interval: Duration::from_secs(1),
            db_flush_bytes: 16_384,
            broadcast_cap: 64,
            max_active_bridges: max_mut,
            max_read_streams: max_read,
            max_per_user: max_user,
            max_per_workspace: max_ws,
            idle_timeout: Duration::from_secs(60),
            max_read_duration: Duration::from_secs(1800),
            max_mutation_duration: Duration::from_secs(3600),
        }
    }

    #[test]
    fn read_pool_exhaustion_never_blocks_mutation_pool_and_enforces_user_and_workspace_caps() {
        let limiter = Arc::new(StreamQuotaLimiter::from_config(&test_cfg(3, 2, 2, 1)));
        let ws_a = WorkspaceId::new_v4();
        let ws_b = WorkspaceId::new_v4();
        let u1 = UserId::new_v4();
        let u2 = UserId::new_v4();
        let u3 = UserId::new_v4();

        // User cap = 1 on ReadSse
        let p_b1 = limiter
            .try_acquire(StreamPoolKind::ReadSse, ws_b, Some(u1))
            .unwrap();
        let err_u1 = limiter
            .try_acquire(StreamPoolKind::ReadSse, ws_b, Some(u1))
            .err()
            .unwrap();
        assert_eq!(err_u1.code(), ErrorCode::RateLimited);

        // Workspace cap = 2 on ReadSse (2nd distinct user succeeds, 3rd in same workspace fails)
        let p_b2 = limiter
            .try_acquire(StreamPoolKind::ReadSse, ws_b, Some(u2))
            .unwrap();
        let err_ws = limiter
            .try_acquire(StreamPoolKind::ReadSse, ws_b, Some(u3))
            .err()
            .unwrap();
        assert_eq!(err_ws.code(), ErrorCode::RateLimited);

        // Global ReadSse cap = 3: ws_a gets 3rd read slot, 4th fails globally
        let p_a1 = limiter
            .try_acquire(StreamPoolKind::ReadSse, ws_a, Some(u3))
            .unwrap();
        assert_eq!(limiter.active_count(StreamPoolKind::ReadSse), 3);
        let err_global = limiter
            .try_acquire(
                StreamPoolKind::ReadSse,
                WorkspaceId::new_v4(),
                Some(UserId::new_v4()),
            )
            .err()
            .unwrap();
        assert_eq!(err_global.code(), ErrorCode::RateLimited);

        // Isolated Mutation pool is 100% unaffected even while ReadSse is completely saturated!
        let m1 = limiter
            .try_acquire(StreamPoolKind::Mutation, ws_a, Some(u1))
            .unwrap();
        let m2 = limiter
            .try_acquire(StreamPoolKind::Mutation, ws_a, None)
            .unwrap();
        assert_eq!(limiter.active_count(StreamPoolKind::Mutation), 2);

        // Drop permits -> counts return cleanly to 0
        drop((p_b1, p_b2, p_a1, m1, m2));
        assert_eq!(limiter.active_count(StreamPoolKind::ReadSse), 0);
        assert_eq!(limiter.active_count(StreamPoolKind::Mutation), 0);
    }
}
