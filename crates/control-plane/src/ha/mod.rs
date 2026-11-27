pub mod advisory_leader;
pub mod drain;
pub mod event_bus;
pub mod mesh;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{NodeId, WorkspaceId};
use sqlx::{PgPool, Row};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const REPLICA_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
pub const STALE_REPLICA_CLEANUP_SECS: i64 = 60;

/// Parameters for registering a live agent tunnel route in `node_tunnel_routes`.
#[derive(Debug, Clone)]
pub struct AttachRouteArgs {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub replica_id: Uuid,
    pub internal_url: String,
    pub host_shell_enabled: bool,
    pub docker_available: bool,
    pub swarm_active: bool,
}

/// Previous tunnel route owner evicted by a higher `generation` attach.
#[derive(Debug, Clone)]
pub struct PreviousRoute {
    pub replica_id: Uuid,
    pub internal_url: String,
    pub generation: i64,
}

/// Outcome of atomically upserting `node_tunnel_routes` with a monotonic generation.
#[derive(Debug, Clone)]
pub struct RouteUpsertOutcome {
    pub generation: i64,
    pub previous: Option<PreviousRoute>,
}

/// Active route entry returned when forwarding RPC/stream traffic to another replica.
#[derive(Debug, Clone)]
pub struct NodeRouteTarget {
    pub replica_id: Uuid,
    pub internal_url: String,
    pub generation: i64,
    pub workspace_id: WorkspaceId,
}

/// Active non-draining cluster peer replica descriptor from `control_plane_replicas`.
#[derive(Debug, Clone)]
pub struct ActivePeerReplica {
    pub replica_id: Uuid,
    pub internal_url: String,
}

/// Lists active non-draining peer replicas excluding `self_replica_id`.
pub async fn list_active_non_draining_peers(
    pool: &PgPool,
    self_replica_id: Uuid,
) -> Result<Vec<ActivePeerReplica>, sqlx::Error> {
    list_peers_filtered(pool, self_replica_id, STALE_REPLICA_CLEANUP_SECS, true).await
}

/// Lists all active peer replicas (including draining replicas during drain grace) excluding `self_replica_id`.
pub async fn list_active_peers(
    pool: &PgPool,
    self_replica_id: Uuid,
    ttl_secs: i64,
) -> Result<Vec<ActivePeerReplica>, sqlx::Error> {
    list_peers_filtered(pool, self_replica_id, ttl_secs, false).await
}

async fn list_peers_filtered(
    pool: &PgPool,
    self_replica_id: Uuid,
    ttl_secs: i64,
    exclude_draining: bool,
) -> Result<Vec<ActivePeerReplica>, sqlx::Error> {
    let rows = sqlx::query(
        r#"
        SELECT replica_id, internal_url
        FROM control_plane_replicas
        WHERE replica_id <> $1
          AND ($3::bool = false OR draining = false)
          AND heartbeat_at >= now() - ($2 * interval '1 second')
        ORDER BY replica_id ASC
        "#,
    )
    .bind(self_replica_id)
    .bind(ttl_secs)
    .bind(exclude_draining)
    .fetch_all(pool)
    .await?;

    let mut peers = Vec::with_capacity(rows.len());
    for row in rows {
        peers.push(ActivePeerReplica {
            replica_id: row.try_get::<Uuid, _>("replica_id")?,
            internal_url: row.try_get::<String, _>("internal_url")?,
        });
    }
    Ok(peers)
}

/// Inserts or refreshes this replica's row in `control_plane_replicas`.
pub async fn register_replica(
    pool: &PgPool,
    replica_id: Uuid,
    internal_url: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO control_plane_replicas (replica_id, internal_url, draining, heartbeat_at)
        VALUES ($1, $2, false, now())
        ON CONFLICT (replica_id) DO UPDATE SET
            internal_url = EXCLUDED.internal_url,
            draining = false,
            heartbeat_at = now()
        "#,
    )
    .bind(replica_id)
    .bind(internal_url)
    .execute(pool)
    .await?;
    Ok(())
}

/// Updates `control_plane_replicas` heartbeat and drain flag for this replica.
pub async fn heartbeat_replica(
    pool: &PgPool,
    replica_id: Uuid,
    draining: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE control_plane_replicas
        SET draining = $2,
            heartbeat_at = now()
        WHERE replica_id = $1
        "#,
    )
    .bind(replica_id)
    .bind(draining)
    .execute(pool)
    .await?;
    Ok(())
}

/// Marks this replica as draining in `control_plane_replicas`.
pub async fn mark_replica_draining(pool: &PgPool, replica_id: Uuid) -> Result<(), sqlx::Error> {
    heartbeat_replica(pool, replica_id, true).await
}

/// Removes this replica row (and cascades `node_tunnel_routes` owned by it).
pub async fn delete_replica(pool: &PgPool, replica_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = $1")
        .bind(replica_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Spawns the periodic 10s `control_plane_replicas` heartbeat and stale replica cleanup loop.
pub fn spawn_replica_heartbeat_worker(
    pool: PgPool,
    replica_id: Uuid,
    draining: Arc<AtomicBool>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(REPLICA_HEARTBEAT_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    let is_draining = draining.load(Ordering::Relaxed);
                    if let Err(err) = heartbeat_replica(&pool, replica_id, is_draining).await {
                        tracing::warn!(replica_id = %replica_id, error = %err, "replica heartbeat failed");
                    }
                    if let Err(err) = prune_stale_replicas(&pool, replica_id).await {
                        tracing::debug!(replica_id = %replica_id, error = %err, "stale replica prune skipped");
                    }
                }
            }
        }
    })
}

async fn prune_stale_replicas(pool: &PgPool, self_replica_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        DELETE FROM control_plane_replicas
        WHERE replica_id <> $1
          AND heartbeat_at < now() - ($2 * interval '1 second')
        "#,
    )
    .bind(self_replica_id)
    .bind(STALE_REPLICA_CLEANUP_SECS)
    .execute(pool)
    .await?;
    Ok(())
}

/// Atomically claims a monotonic `tunnel_generation_seq` route in `node_tunnel_routes`
/// and returns any previous route owner so stale tunnels can be fenced cleanly.
pub async fn attach_node_route(
    pool: &PgPool,
    args: &AttachRouteArgs,
) -> Result<RouteUpsertOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let lock_key = format!("tunnel_route:{}", args.node_id.as_uuid());
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&lock_key)
        .execute(&mut *tx)
        .await?;

    let prev_row = sqlx::query(
        "SELECT replica_id, internal_url, generation FROM node_tunnel_routes WHERE node_id = $1",
    )
    .bind(args.node_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let previous = match prev_row {
        Some(row) => Some(PreviousRoute {
            replica_id: row.try_get::<Uuid, _>("replica_id")?,
            internal_url: row.try_get::<String, _>("internal_url")?,
            generation: row.try_get::<i64, _>("generation")?,
        }),
        None => None,
    };

    let generation: i64 = sqlx::query_scalar("SELECT nextval('tunnel_generation_seq')")
        .fetch_one(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO node_tunnel_routes (
            node_id,
            workspace_id,
            replica_id,
            internal_url,
            generation,
            rtt_ms,
            dropped_logs_total,
            host_shell_enabled,
            docker_available,
            swarm_active,
            connected_at,
            heartbeat_at
        )
        VALUES ($1, $2, $3, $4, $5, NULL, 0, $6, $7, $8, now(), now())
        ON CONFLICT (node_id) DO UPDATE SET
            workspace_id = EXCLUDED.workspace_id,
            replica_id = EXCLUDED.replica_id,
            internal_url = EXCLUDED.internal_url,
            generation = EXCLUDED.generation,
            rtt_ms = NULL,
            dropped_logs_total = 0,
            host_shell_enabled = EXCLUDED.host_shell_enabled,
            docker_available = EXCLUDED.docker_available,
            swarm_active = EXCLUDED.swarm_active,
            connected_at = now(),
            heartbeat_at = now()
        WHERE node_tunnel_routes.generation < EXCLUDED.generation
        "#,
    )
    .bind(args.node_id.as_uuid())
    .bind(args.workspace_id.as_uuid())
    .bind(args.replica_id)
    .bind(&args.internal_url)
    .bind(generation)
    .bind(args.host_shell_enabled)
    .bind(args.docker_available)
    .bind(args.swarm_active)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(RouteUpsertOutcome {
        generation,
        previous,
    })
}

/// Heartbeat telemetry & runtime capability update for `node_tunnel_routes`.
#[derive(Debug, Clone, Copy)]
pub struct RouteHeartbeatUpdate {
    pub node_id: NodeId,
    pub replica_id: Uuid,
    pub generation: i64,
    pub rtt_ms: Option<i32>,
    pub dropped_logs_total: i64,
    pub host_shell_enabled: bool,
    pub docker_available: bool,
    pub swarm_active: bool,
}

/// Updates live RTT/dropped-logs and capabilities for an active route owned by `(replica_id, generation)`.
pub async fn update_node_route_heartbeat(
    pool: &PgPool,
    update: &RouteHeartbeatUpdate,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE node_tunnel_routes
        SET rtt_ms = $4,
            dropped_logs_total = $5,
            host_shell_enabled = $6,
            docker_available = $7,
            swarm_active = $8,
            heartbeat_at = now()
        WHERE node_id = $1
          AND replica_id = $2
          AND generation = $3
        "#,
    )
    .bind(update.node_id.as_uuid())
    .bind(update.replica_id)
    .bind(update.generation)
    .bind(update.rtt_ms)
    .bind(update.dropped_logs_total)
    .bind(update.host_shell_enabled)
    .bind(update.docker_available)
    .bind(update.swarm_active)
    .execute(pool)
    .await?;
    Ok(())
}

/// CAS-deletes `node_tunnel_routes` only if `(replica_id, generation)` still owns the row.
pub async fn detach_node_route(
    pool: &PgPool,
    node_id: NodeId,
    replica_id: Uuid,
    generation: i64,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        r#"
        DELETE FROM node_tunnel_routes
        WHERE node_id = $1
          AND replica_id = $2
          AND generation = $3
        "#,
    )
    .bind(node_id.as_uuid())
    .bind(replica_id)
    .bind(generation)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Looks up the active replica holding a node tunnel route in the specified workspace.
pub async fn lookup_node_route(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<Option<NodeRouteTarget>, sqlx::Error> {
    let row = sqlx::query(
        r#"
        SELECT ntr.replica_id, ntr.internal_url, ntr.generation, ntr.workspace_id
        FROM node_tunnel_routes ntr
        JOIN control_plane_replicas r ON r.replica_id = ntr.replica_id
        WHERE ntr.node_id = $1
          AND ntr.workspace_id = $2
        "#,
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(pool)
    .await?;

    match row {
        Some(r) => Ok(Some(NodeRouteTarget {
            replica_id: r.try_get::<Uuid, _>("replica_id")?,
            internal_url: r.try_get::<String, _>("internal_url")?,
            generation: r.try_get::<i64, _>("generation")?,
            workspace_id: WorkspaceId::from(r.try_get::<Uuid, _>("workspace_id")?),
        })),
        None => Ok(None),
    }
}

/// Acquires a transaction-scoped PG advisory lock keyed by `(workspace_id, event_dedup_hash)`.
pub async fn try_claim_event_xact_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    dedup_key: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1), hashtext($2))")
        .bind(workspace_id.to_string())
        .bind(dedup_key)
        .fetch_one(&mut **tx)
        .await
}
