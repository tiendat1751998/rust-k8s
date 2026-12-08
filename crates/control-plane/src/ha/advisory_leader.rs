use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// PG16 session-level advisory lock IDs (`pg_try_advisory_lock(bigint)`).
pub const LOCK_PARTITIONS: i64 = 0x4B38_4147_0000_0001;
pub const LOCK_ROLLUP: i64 = 0x4B38_4147_0000_0002;
pub const LOCK_ALERTS: i64 = 0x4B38_4147_0000_0003;
pub const LOCK_CLUSTER_PROBE: i64 = 0x4B38_4147_0000_0004;
pub const LOCK_UNLOGGED_GC: i64 = 0x4B38_4147_0000_0005;
pub const LOCK_AUDIT_SIEM: i64 = 0x4B38_4147_0000_0006;
pub const LOCK_CERT_RADAR: i64 = 0x4B38_4147_0000_0007;
pub const LOCK_INCIDENT_RCA: i64 = 0x4B38_4147_0000_0008;

pub const ALL_ADVISORY_LOCKS: [i64; 8] = [
    LOCK_PARTITIONS,
    LOCK_ROLLUP,
    LOCK_ALERTS,
    LOCK_CLUSTER_PROBE,
    LOCK_UNLOGGED_GC,
    LOCK_AUDIT_SIEM,
    LOCK_CERT_RADAR,
    LOCK_INCIDENT_RCA,
];

const DEFAULT_ELECTION_POLL_INTERVAL: Duration = Duration::from_secs(2);
const RECONNECT_BACKOFF: Duration = Duration::from_millis(500);

#[derive(Clone)]
enum ConnectSource {
    Pool(PgPool),
    Static(Box<PgConnectOptions>),
}

impl ConnectSource {
    fn current_options(&self) -> PgConnectOptions {
        match self {
            Self::Pool(pool) => pool.connect_options().as_ref().clone(),
            Self::Static(opts) => opts.as_ref().clone(),
        }
    }
}

/// Holds leader-election state for cluster singleton background workers.
#[derive(Debug)]
pub struct AdvisoryLeaderElection {
    always_leader: bool,
    locks: [AtomicBool; 8],
}

impl AdvisoryLeaderElection {
    /// Creates an election handle for `HaMode::Single` where this process owns all locks.
    pub fn single_node() -> Arc<Self> {
        Arc::new(Self {
            always_leader: true,
            locks: [
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
                AtomicBool::new(true),
            ],
        })
    }

    /// Creates a `HaMode::Cluster` election handle starting with no leadership until acquired on PG.
    pub fn cluster() -> Arc<Self> {
        Arc::new(Self {
            always_leader: false,
            locks: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
        })
    }

    /// Returns `true` if this replica currently holds leadership for `lock_id`.
    pub fn is_leader(&self, lock_id: i64) -> bool {
        if self.always_leader {
            return true;
        }
        lock_index(lock_id).is_some_and(|idx| self.locks[idx].load(Ordering::Acquire))
    }

    fn set_leader(&self, idx: usize, held: bool) {
        self.locks[idx].store(held, Ordering::Release);
    }

    fn clear_all(&self) {
        for flag in &self.locks {
            flag.store(false, Ordering::Release);
        }
    }

    /// Spawns a persistent single-connection supervisor reading fresh `pool.connect_options()` on every reconnect.
    pub fn spawn(self: &Arc<Self>, pool: &PgPool, shutdown: CancellationToken) -> JoinHandle<()> {
        self.spawn_loop(
            ConnectSource::Pool(pool.clone()),
            DEFAULT_ELECTION_POLL_INTERVAL,
            shutdown,
        )
    }

    /// Spawns the supervisor with explicit `PgConnectOptions` and a custom poll interval.
    pub fn spawn_with_interval(
        self: &Arc<Self>,
        connect_options: PgConnectOptions,
        poll_interval: Duration,
        shutdown: CancellationToken,
    ) -> JoinHandle<()> {
        self.spawn_loop(
            ConnectSource::Static(Box::new(connect_options)),
            poll_interval,
            shutdown,
        )
    }

    fn spawn_loop(
        self: &Arc<Self>,
        source: ConnectSource,
        poll_interval: Duration,
        shutdown: CancellationToken,
    ) -> JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            if state.always_leader {
                shutdown.cancelled().await;
                return;
            }

            let mut conn: Option<PgConnection> = None;
            let mut tick = tokio::time::interval_at(
                tokio::time::Instant::now() + poll_interval,
                poll_interval,
            );
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                if conn.is_none() {
                    let connect_options = source.current_options();
                    match PgConnection::connect_with(&connect_options).await {
                        Ok(c) => {
                            conn = Some(c);
                            if !reconcile_locks(&state, conn.as_mut()).await {
                                conn = None;
                                state.clear_all();
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "advisory leader PG connect failed");
                            state.clear_all();
                            tokio::select! {
                                () = shutdown.cancelled() => break,
                                () = tokio::time::sleep(RECONNECT_BACKOFF) => {}
                            }
                            continue;
                        }
                    }
                }

                tokio::select! {
                    () = shutdown.cancelled() => {
                        if let Some(mut active) = conn.take() {
                            if let Err(err) = sqlx::query("SELECT pg_advisory_unlock_all()")
                                .execute(&mut active)
                                .await
                            {
                                tracing::debug!(error = %err, "pg_advisory_unlock_all on shutdown failed");
                            }
                            if let Err(err) = active.close().await {
                                tracing::debug!(error = %err, "advisory connection close on shutdown failed");
                            }
                        }
                        state.clear_all();
                        break;
                    }
                    _ = tick.tick() => {
                        if !reconcile_locks(&state, conn.as_mut()).await {
                            if let Some(broken) = conn.take() {
                                drop(broken);
                            }
                            state.clear_all();
                        }
                    }
                }
            }
        })
    }
}

async fn reconcile_locks(
    state: &AdvisoryLeaderElection,
    maybe_conn: Option<&mut PgConnection>,
) -> bool {
    let Some(conn) = maybe_conn else {
        return false;
    };

    if let Err(err) = sqlx::query("SELECT 1").execute(&mut *conn).await {
        tracing::warn!(error = %err, "advisory leader PG session lost; stepping down");
        return false;
    }

    // Serialize multi-replica lock acquisition behind primary lock ALL_ADVISORY_LOCKS[0]
    // (LOCK_PARTITIONS). Without this primary gate, concurrently cold-booting replicas can race
    // across locks 0..5 and end up holding disjoint subsets (partial-lock split-brain/livelock).
    if !state.locks[0].load(Ordering::Acquire) {
        let primary_lock = ALL_ADVISORY_LOCKS[0];
        match sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(primary_lock)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(true) => {
                tracing::info!(
                    lock_id = primary_lock,
                    "acquired PG advisory leadership lock"
                );
                state.set_leader(0, true);
            }
            Ok(false) => {
                if state.locks[1..].iter().any(|f| f.load(Ordering::Acquire)) {
                    if let Err(err) = sqlx::query("SELECT pg_advisory_unlock_all()")
                        .execute(&mut *conn)
                        .await
                    {
                        tracing::warn!(
                            error = %err,
                            "pg_advisory_unlock_all failed while clearing partial locks; resetting session"
                        );
                        return false;
                    }
                    state.clear_all();
                }
                state.set_leader(0, false);
                return true;
            }
            Err(err) => {
                tracing::warn!(
                    lock_id = primary_lock,
                    error = %err,
                    "pg_try_advisory_lock failed; resetting session"
                );
                return false;
            }
        }
    }

    if state.locks[0].load(Ordering::Acquire) {
        for (idx, &lock_id) in ALL_ADVISORY_LOCKS.iter().enumerate().skip(1) {
            if state.locks[idx].load(Ordering::Acquire) {
                continue;
            }
            match sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
                .bind(lock_id)
                .fetch_one(&mut *conn)
                .await
            {
                Ok(acquired) => {
                    if acquired {
                        tracing::info!(lock_id = lock_id, "acquired PG advisory leadership lock");
                    }
                    state.set_leader(idx, acquired);
                }
                Err(err) => {
                    tracing::warn!(
                        lock_id = lock_id,
                        error = %err,
                        "pg_try_advisory_lock failed; resetting session"
                    );
                    return false;
                }
            }
        }
    }

    true
}

const fn lock_index(lock_id: i64) -> Option<usize> {
    match lock_id {
        LOCK_PARTITIONS => Some(0),
        LOCK_ROLLUP => Some(1),
        LOCK_ALERTS => Some(2),
        LOCK_CLUSTER_PROBE => Some(3),
        LOCK_UNLOGGED_GC => Some(4),
        LOCK_AUDIT_SIEM => Some(5),
        LOCK_CERT_RADAR => Some(6),
        LOCK_INCIDENT_RCA => Some(7),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_cluster_initial_states() {
        let single = AdvisoryLeaderElection::single_node();
        for &id in &ALL_ADVISORY_LOCKS {
            assert!(single.is_leader(id));
        }

        let cluster = AdvisoryLeaderElection::cluster();
        for &id in &ALL_ADVISORY_LOCKS {
            assert!(!cluster.is_leader(id));
        }
        assert!(!cluster.is_leader(12345));
    }
}
