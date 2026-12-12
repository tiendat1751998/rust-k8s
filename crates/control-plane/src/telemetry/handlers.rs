//! Group 5 telemetry HTTP handlers (`/api/v1/metrics/{overview,fleet,nodes/{id}}`).

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{Capability, ClusterId, ErrorCode, NodeId};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::telemetry::queries::{
    FRESH_METRIC_WINDOW_SECS, FleetMetricPoint, FleetMetricsSeriesResponse, FleetTopNodesDto,
    MAX_SERIES_POINTS, MAX_TOP_NODES, MetricsRange, NodeMetricPoint, NodeMetricsSeriesResponse,
    NodeMetricsSummary, TOTALS_LOOKBACK_DAYS, TelemetryTier, TopNodeMetricEntry,
    aggregate_overview_metrics,
};

#[derive(Debug, Deserialize)]
pub struct NodeMetricsQuery {
    #[serde(default)]
    pub range: Option<String>,
}

/// `GET /api/v1/metrics/overview` (`viewer+`) — Honest workspace overview (`null` for offline/unmeasured).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_overview(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let fresh_cutoff = Utc::now() - ChronoDuration::seconds(FRESH_METRIC_WINDOW_SECS);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT \
             n.id, n.cluster_id, n.hostname, n.runtime_kind, n.status, n.checked_at AS node_checked_at, \
             m.checked_at AS sample_checked_at, m.cpu_pct, m.mem_used_bytes, m.mem_total_bytes, \
             m.disk_used_bytes, m.disk_total_bytes, m.net_rx_bytes_sec, m.net_tx_bytes_sec, m.load_1m \
         FROM nodes n \
         LEFT JOIN LATERAL ( \
             SELECT checked_at, cpu_pct, mem_used_bytes, mem_total_bytes, \
                    disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m \
             FROM node_metrics_raw r \
             WHERE r.workspace_id = n.workspace_id \
               AND r.node_id = n.id \
               AND r.recorded_at >= $2 \
             ORDER BY r.recorded_at DESC \
             LIMIT 1 \
         ) m ON n.status <> 'offline' \
         WHERE n.workspace_id = $1 \
         ORDER BY n.hostname ASC, n.id ASC",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(fresh_cutoff)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let live_map = if rows.is_empty() {
        std::collections::HashMap::new()
    } else {
        state
            .tunnel_hub
            .telemetry_map_for_workspace(ws.workspace_id)
            .await?
    };

    let mut nodes = Vec::with_capacity(rows.len());
    for row in rows {
        let node_id = NodeId::from_uuid(row.try_get("id")?);
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid);
        if !policy.allows(
            Capability::HostsRead,
            PolicyResource::Node {
                node_id,
                cluster_id,
            },
            WorkspaceRole::Viewer,
        ) {
            continue;
        }
        let status: String = row.try_get("status")?;
        let node_checked_at: Option<DateTime<Utc>> = row.try_get("node_checked_at")?;
        let is_offline = status == "offline";

        let cpu_pct: Option<f32> = if is_offline {
            None
        } else {
            row.try_get("cpu_pct")?
        };
        let sample_checked_at: Option<DateTime<Utc>> = if is_offline {
            None
        } else {
            row.try_get("sample_checked_at")?
        };
        let tunnel_rtt_ms = if is_offline {
            None
        } else {
            live_map.get(&node_id).and_then(|t| t.rtt_ms)
        };

        nodes.push(NodeMetricsSummary {
            node_id,
            hostname: row.try_get("hostname")?,
            runtime_kind: row.try_get("runtime_kind")?,
            status,
            cpu_pct,
            mem_used_bytes: (!is_offline)
                .then(|| row.try_get("mem_used_bytes"))
                .transpose()?
                .flatten(),
            mem_total_bytes: (!is_offline)
                .then(|| row.try_get("mem_total_bytes"))
                .transpose()?
                .flatten(),
            disk_used_bytes: (!is_offline)
                .then(|| row.try_get("disk_used_bytes"))
                .transpose()?
                .flatten(),
            disk_total_bytes: (!is_offline)
                .then(|| row.try_get("disk_total_bytes"))
                .transpose()?
                .flatten(),
            net_rx_bytes_sec: (!is_offline)
                .then(|| row.try_get("net_rx_bytes_sec"))
                .transpose()?
                .flatten(),
            net_tx_bytes_sec: (!is_offline)
                .then(|| row.try_get("net_tx_bytes_sec"))
                .transpose()?
                .flatten(),
            load_1m: (!is_offline)
                .then(|| row.try_get("load_1m"))
                .transpose()?
                .flatten(),
            tunnel_rtt_ms,
            checked_at: sample_checked_at.or(node_checked_at),
        });
    }

    Ok(ok_json(&req_id, aggregate_overview_metrics(nodes)))
}

/// `GET /api/v1/metrics/nodes/{id}?range=15m|1h|6h|24h|7d|30d` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, node_id = %raw_id))]
pub async fn get_node_metrics(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    Query(query): Query<NodeMetricsQuery>,
) -> Result<impl IntoResponse, AppError> {
    let range = MetricsRange::parse(query.range.as_deref().unwrap_or("1h"))?;
    let node_id: NodeId = raw_id.parse()?;
    policy
        .require_node_lookup(
            &state,
            Capability::HostsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;

    let now = Utc::now();
    let start = now - range.duration();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        tx.commit().await?;
        return Err(AppError::new(ErrorCode::NotFound, "node not found"));
    }

    let points = match range.tier() {
        TelemetryTier::Raw => {
            let step_secs = range.rollup_step_secs();
            let rows = sqlx::query(
                "SELECT bucket_ts, cpu_pct, cpu_max_pct, mem_used_bytes, mem_max_bytes, \
                        mem_total_bytes, disk_used_bytes, disk_total_bytes, \
                        net_rx_bytes_sec, net_tx_bytes_sec, load_1m, sample_count \
                 FROM ( \
                     SELECT \
                         date_bin(make_interval(secs => $5), recorded_at, TIMESTAMPTZ '2020-01-01T00:00:00Z') AS bucket_ts, \
                         AVG(cpu_pct)::real AS cpu_pct, \
                         MAX(cpu_pct)::real AS cpu_max_pct, \
                         ROUND(AVG(mem_used_bytes))::bigint AS mem_used_bytes, \
                         MAX(mem_used_bytes)::bigint AS mem_max_bytes, \
                         ROUND(AVG(mem_total_bytes))::bigint AS mem_total_bytes, \
                         ROUND(AVG(disk_used_bytes))::bigint AS disk_used_bytes, \
                         ROUND(AVG(disk_total_bytes))::bigint AS disk_total_bytes, \
                         ROUND(AVG(net_rx_bytes_sec))::bigint AS net_rx_bytes_sec, \
                         ROUND(AVG(net_tx_bytes_sec))::bigint AS net_tx_bytes_sec, \
                         AVG(load_1m)::real AS load_1m, \
                         COUNT(*)::integer AS sample_count \
                     FROM node_metrics_raw \
                     WHERE workspace_id = $1 AND node_id = $2 AND recorded_at >= $3 AND recorded_at <= $4 \
                     GROUP BY 1 \
                     ORDER BY 1 DESC \
                     LIMIT $6 \
                 ) sub \
                 ORDER BY bucket_ts ASC",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(node_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(step_secs)
            .bind(MAX_SERIES_POINTS)
            .fetch_all(&mut *tx)
            .await?;

            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(NodeMetricPoint {
                    ts: r.try_get("bucket_ts")?,
                    cpu_pct: r.try_get("cpu_pct")?,
                    cpu_max_pct: Some(r.try_get("cpu_max_pct")?),
                    mem_used_bytes: r.try_get("mem_used_bytes")?,
                    mem_max_bytes: Some(r.try_get("mem_max_bytes")?),
                    mem_total_bytes: Some(r.try_get("mem_total_bytes")?),
                    disk_used_bytes: r.try_get("disk_used_bytes")?,
                    disk_total_bytes: Some(r.try_get("disk_total_bytes")?),
                    net_rx_bytes_sec: Some(r.try_get("net_rx_bytes_sec")?),
                    net_tx_bytes_sec: Some(r.try_get("net_tx_bytes_sec")?),
                    load_1m: Some(r.try_get("load_1m")?),
                    sample_count: r.try_get("sample_count")?,
                });
            }
            out
        }
        TelemetryTier::Rollup1m => {
            let totals_cutoff = now - ChronoDuration::days(TOTALS_LOOKBACK_DAYS);
            let totals_row = sqlx::query(
                "SELECT mem_total_bytes, disk_total_bytes \
                 FROM node_metrics_raw \
                 WHERE workspace_id = $1 \
                   AND node_id = $2 \
                   AND recorded_at >= $3 \
                   AND recorded_at <= $4 \
                 ORDER BY recorded_at DESC \
                 LIMIT 1",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(node_id.as_uuid())
            .bind(totals_cutoff)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
            let (hydrated_mem_total, hydrated_disk_total) = match totals_row {
                Some(r) => (
                    Some(r.try_get::<i64, _>("mem_total_bytes")?).filter(|&v| v > 0),
                    Some(r.try_get::<i64, _>("disk_total_bytes")?).filter(|&v| v > 0),
                ),
                None => (None, None),
            };

            let step_secs = range.rollup_step_secs();
            let rows = sqlx::query(
                "SELECT bucket_ts, cpu_avg_pct, cpu_max_pct, mem_avg_bytes, mem_max_bytes, \
                        disk_max_bytes, sample_count \
                 FROM ( \
                     SELECT \
                         date_bin(make_interval(secs => $5), bucket_at, TIMESTAMPTZ '2020-01-01T00:00:00Z') AS bucket_ts, \
                         AVG(cpu_avg_pct)::real AS cpu_avg_pct, \
                         MAX(cpu_max_pct)::real AS cpu_max_pct, \
                         ROUND(AVG(mem_avg_bytes))::bigint AS mem_avg_bytes, \
                         MAX(mem_max_bytes)::bigint AS mem_max_bytes, \
                         MAX(disk_max_bytes)::bigint AS disk_max_bytes, \
                         SUM(sample_count)::integer AS sample_count \
                     FROM node_metrics_1m \
                     WHERE workspace_id = $1 AND node_id = $2 AND bucket_at >= $3 AND bucket_at <= $4 \
                     GROUP BY 1 \
                     ORDER BY 1 DESC \
                     LIMIT $6 \
                 ) sub \
                 ORDER BY bucket_ts ASC",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(node_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(step_secs)
            .bind(MAX_SERIES_POINTS)
            .fetch_all(&mut *tx)
            .await?;

            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(NodeMetricPoint {
                    ts: r.try_get("bucket_ts")?,
                    cpu_pct: r.try_get("cpu_avg_pct")?,
                    cpu_max_pct: Some(r.try_get("cpu_max_pct")?),
                    mem_used_bytes: r.try_get("mem_avg_bytes")?,
                    mem_max_bytes: Some(r.try_get("mem_max_bytes")?),
                    mem_total_bytes: hydrated_mem_total,
                    disk_used_bytes: r.try_get("disk_max_bytes")?,
                    disk_total_bytes: hydrated_disk_total,
                    net_rx_bytes_sec: None,
                    net_tx_bytes_sec: None,
                    load_1m: None,
                    sample_count: r.try_get("sample_count")?,
                });
            }
            out
        }
    };
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        NodeMetricsSeriesResponse {
            node_id,
            range: range.as_str().to_owned(),
            source_table: range.source_table(),
            tier: range.tier(),
            points,
        },
    ))
}

/// `GET /api/v1/metrics/fleet?range=15m|1h|6h|24h|7d|30d` (`viewer+`) — 2-level CTE fleet aggregation.
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_fleet_metrics(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeMetricsQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let range = MetricsRange::parse(query.range.as_deref().unwrap_or("1h"))?;
    let allowed_nodes = policy
        .resolve_allowed_nodes(&state, Capability::HostsRead, WorkspaceRole::Viewer, None)
        .await?;
    if allowed_nodes
        .as_ref()
        .is_some_and(std::collections::HashSet::is_empty)
    {
        return Ok(ok_json(
            &req_id,
            FleetMetricsSeriesResponse {
                range: range.as_str().to_owned(),
                source_table: range.source_table(),
                tier: range.tier(),
                node_count: 0,
                points: Vec::new(),
                top_nodes: FleetTopNodesDto::default(),
            },
        ));
    }
    let allowed_uuids: Option<Vec<uuid::Uuid>> =
        allowed_nodes.map(|set| set.iter().map(NodeId::as_uuid).collect());

    let now = Utc::now();
    let start = now - range.duration();
    let step_secs = range.rollup_step_secs();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let (fleet_node_count, points) = match range.tier() {
        TelemetryTier::Raw => {
            let rows = sqlx::query(
                "WITH per_node AS ( \
                     SELECT \
                         date_bin(make_interval(secs => $4), r.recorded_at, TIMESTAMPTZ '2020-01-01T00:00:00Z') AS bucket_ts, \
                         r.node_id, \
                         AVG(r.cpu_pct) AS cpu_pct, \
                         MAX(r.cpu_pct)::real AS cpu_max_pct, \
                         AVG(r.mem_used_bytes) AS mem_used_bytes, \
                         MAX(r.mem_used_bytes)::bigint AS mem_max_bytes, \
                         AVG(r.mem_total_bytes) AS mem_total_bytes, \
                         AVG(r.disk_used_bytes) AS disk_used_bytes, \
                         AVG(r.disk_total_bytes) AS disk_total_bytes, \
                         AVG(r.net_rx_bytes_sec) AS net_rx_bytes_sec, \
                         AVG(r.net_tx_bytes_sec) AS net_tx_bytes_sec, \
                         AVG(r.load_1m) AS load_1m, \
                         COUNT(*)::integer AS sample_count \
                     FROM node_metrics_raw r \
                     INNER JOIN nodes n \
                         ON n.workspace_id = r.workspace_id \
                        AND n.id = r.node_id \
                     WHERE r.workspace_id = $1 \
                       AND n.workspace_id = $1 \
                       AND n.status <> 'offline' \
                       AND ($6::uuid[] IS NULL OR n.id = ANY($6::uuid[])) \
                       AND r.recorded_at >= $2 \
                       AND r.recorded_at <= $3 \
                     GROUP BY 1, r.node_id \
                 ) \
                 SELECT \
                     bucket_ts, cpu_pct, cpu_max_pct, mem_used_bytes, mem_max_bytes, mem_total_bytes, \
                     disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m, \
                     sample_count, node_count, \
                     (SELECT COUNT(DISTINCT node_id)::integer FROM per_node) AS fleet_node_count \
                 FROM ( \
                     SELECT \
                         bucket_ts, \
                         AVG(cpu_pct)::real AS cpu_pct, \
                         MAX(cpu_max_pct)::real AS cpu_max_pct, \
                         ROUND(SUM(mem_used_bytes))::bigint AS mem_used_bytes, \
                         SUM(mem_max_bytes)::bigint AS mem_max_bytes, \
                         ROUND(SUM(mem_total_bytes))::bigint AS mem_total_bytes, \
                         ROUND(SUM(disk_used_bytes))::bigint AS disk_used_bytes, \
                         ROUND(SUM(disk_total_bytes))::bigint AS disk_total_bytes, \
                         ROUND(SUM(net_rx_bytes_sec))::bigint AS net_rx_bytes_sec, \
                         ROUND(SUM(net_tx_bytes_sec))::bigint AS net_tx_bytes_sec, \
                         AVG(load_1m)::real AS load_1m, \
                         SUM(sample_count)::integer AS sample_count, \
                         COUNT(DISTINCT node_id)::integer AS node_count \
                     FROM per_node \
                     GROUP BY bucket_ts \
                     ORDER BY bucket_ts DESC \
                     LIMIT $5 \
                 ) sub \
                 ORDER BY bucket_ts ASC",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(step_secs)
            .bind(MAX_SERIES_POINTS)
            .bind(allowed_uuids.as_deref())
            .fetch_all(&mut *tx)
            .await?;

            let fleet_count = rows
                .first()
                .map(|r| r.try_get::<i32, _>("fleet_node_count"))
                .transpose()?
                .unwrap_or(0);
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(FleetMetricPoint {
                    point: NodeMetricPoint {
                        ts: r.try_get("bucket_ts")?,
                        cpu_pct: r.try_get("cpu_pct")?,
                        cpu_max_pct: Some(r.try_get("cpu_max_pct")?),
                        mem_used_bytes: r.try_get("mem_used_bytes")?,
                        mem_max_bytes: Some(r.try_get("mem_max_bytes")?),
                        mem_total_bytes: Some(r.try_get("mem_total_bytes")?),
                        disk_used_bytes: r.try_get("disk_used_bytes")?,
                        disk_total_bytes: Some(r.try_get("disk_total_bytes")?),
                        net_rx_bytes_sec: Some(r.try_get("net_rx_bytes_sec")?),
                        net_tx_bytes_sec: Some(r.try_get("net_tx_bytes_sec")?),
                        load_1m: Some(r.try_get("load_1m")?),
                        sample_count: r.try_get("sample_count")?,
                    },
                    node_count: r.try_get("node_count")?,
                });
            }
            (fleet_count, out)
        }
        TelemetryTier::Rollup1m => {
            let totals_cutoff = now - ChronoDuration::days(TOTALS_LOOKBACK_DAYS);
            let rows = sqlx::query(
                "WITH per_node AS ( \
                     SELECT \
                         date_bin(make_interval(secs => $4), m.bucket_at, TIMESTAMPTZ '2020-01-01T00:00:00Z') AS bucket_ts, \
                         m.node_id, \
                         AVG(m.cpu_avg_pct) AS cpu_avg_pct, \
                         MAX(m.cpu_max_pct)::real AS cpu_max_pct, \
                         AVG(m.mem_avg_bytes) AS mem_avg_bytes, \
                         MAX(m.mem_max_bytes)::bigint AS mem_max_bytes, \
                         MAX(m.disk_max_bytes)::bigint AS disk_max_bytes, \
                         SUM(m.sample_count)::integer AS sample_count \
                     FROM node_metrics_1m m \
                     INNER JOIN nodes n \
                         ON n.workspace_id = m.workspace_id \
                        AND n.id = m.node_id \
                     WHERE m.workspace_id = $1 \
                       AND n.workspace_id = $1 \
                       AND n.status <> 'offline' \
                       AND ($6::uuid[] IS NULL OR n.id = ANY($6::uuid[])) \
                       AND m.bucket_at >= $2 \
                       AND m.bucket_at <= $3 \
                     GROUP BY 1, m.node_id \
                 ), \
                 latest_totals AS ( \
                     SELECT DISTINCT ON (r.node_id) \
                         r.node_id, \
                         r.mem_total_bytes, \
                         r.disk_total_bytes \
                     FROM node_metrics_raw r \
                     WHERE r.workspace_id = $1 \
                       AND r.recorded_at >= $7 \
                       AND r.recorded_at <= $3 \
                       AND ($6::uuid[] IS NULL OR r.node_id = ANY($6::uuid[])) \
                     ORDER BY r.node_id, r.recorded_at DESC \
                 ) \
                 SELECT \
                     bucket_ts, cpu_avg_pct, cpu_max_pct, mem_avg_bytes, mem_max_bytes, \
                     mem_total_bytes, disk_max_bytes, disk_total_bytes, sample_count, node_count, \
                     (SELECT COUNT(DISTINCT node_id)::integer FROM per_node) AS fleet_node_count \
                 FROM ( \
                     SELECT \
                         pn.bucket_ts, \
                         AVG(pn.cpu_avg_pct)::real AS cpu_avg_pct, \
                         MAX(pn.cpu_max_pct)::real AS cpu_max_pct, \
                         ROUND(SUM(pn.mem_avg_bytes))::bigint AS mem_avg_bytes, \
                         SUM(pn.mem_max_bytes)::bigint AS mem_max_bytes, \
                         SUM(lt.mem_total_bytes)::bigint AS mem_total_bytes, \
                         SUM(pn.disk_max_bytes)::bigint AS disk_max_bytes, \
                         SUM(lt.disk_total_bytes)::bigint AS disk_total_bytes, \
                         SUM(pn.sample_count)::integer AS sample_count, \
                         COUNT(DISTINCT pn.node_id)::integer AS node_count \
                     FROM per_node pn \
                     LEFT JOIN latest_totals lt ON lt.node_id = pn.node_id \
                     GROUP BY pn.bucket_ts \
                     ORDER BY pn.bucket_ts DESC \
                     LIMIT $5 \
                 ) sub \
                 ORDER BY bucket_ts ASC",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(step_secs)
            .bind(MAX_SERIES_POINTS)
            .bind(allowed_uuids.as_deref())
            .bind(totals_cutoff)
            .fetch_all(&mut *tx)
            .await?;

            let fleet_count = rows
                .first()
                .map(|r| r.try_get::<i32, _>("fleet_node_count"))
                .transpose()?
                .unwrap_or(0);
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let mem_total = r
                    .try_get::<Option<i64>, _>("mem_total_bytes")?
                    .filter(|&v| v > 0);
                let disk_total = r
                    .try_get::<Option<i64>, _>("disk_total_bytes")?
                    .filter(|&v| v > 0);
                out.push(FleetMetricPoint {
                    point: NodeMetricPoint {
                        ts: r.try_get("bucket_ts")?,
                        cpu_pct: r.try_get("cpu_avg_pct")?,
                        cpu_max_pct: Some(r.try_get("cpu_max_pct")?),
                        mem_used_bytes: r.try_get("mem_avg_bytes")?,
                        mem_max_bytes: Some(r.try_get("mem_max_bytes")?),
                        mem_total_bytes: mem_total,
                        disk_used_bytes: r.try_get("disk_max_bytes")?,
                        disk_total_bytes: disk_total,
                        net_rx_bytes_sec: None,
                        net_tx_bytes_sec: None,
                        load_1m: None,
                        sample_count: r.try_get("sample_count")?,
                    },
                    node_count: r.try_get("node_count")?,
                });
            }
            (fleet_count, out)
        }
    };
    let top_nodes = query_fleet_top_nodes_in_tx(
        &mut tx,
        ws.workspace_id,
        range.tier(),
        start,
        now,
        allowed_uuids.as_deref(),
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        FleetMetricsSeriesResponse {
            range: range.as_str().to_owned(),
            source_table: range.source_table(),
            tier: range.tier(),
            node_count: fleet_node_count,
            points,
            top_nodes,
        },
    ))
}

async fn query_fleet_top_nodes_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: common::WorkspaceId,
    tier: TelemetryTier,
    start: DateTime<Utc>,
    now: DateTime<Utc>,
    allowed_uuids: Option<&[Uuid]>,
) -> Result<FleetTopNodesDto, AppError> {
    let totals_cutoff = now - ChronoDuration::days(TOTALS_LOOKBACK_DAYS);
    let rows = match tier {
        TelemetryTier::Raw => {
            sqlx::query(
                "SELECT \
                     n.id, n.hostname, n.runtime_kind, n.status, \
                     AVG(r.cpu_pct)::double precision AS cpu_avg, \
                     MAX(r.cpu_pct)::double precision AS cpu_max, \
                     AVG(r.mem_used_bytes)::double precision AS mem_avg, \
                     MAX(r.mem_used_bytes)::double precision AS mem_max, \
                     MAX(r.mem_total_bytes)::bigint AS mem_total, \
                     AVG(r.disk_used_bytes)::double precision AS disk_avg, \
                     MAX(r.disk_used_bytes)::double precision AS disk_max, \
                     MAX(r.disk_total_bytes)::bigint AS disk_total, \
                     AVG(r.net_rx_bytes_sec + r.net_tx_bytes_sec)::double precision AS net_avg, \
                     MAX(r.net_rx_bytes_sec + r.net_tx_bytes_sec)::double precision AS net_max \
                 FROM node_metrics_raw r \
                 INNER JOIN nodes n \
                     ON n.workspace_id = r.workspace_id AND n.id = r.node_id \
                 WHERE r.workspace_id = $1 \
                   AND n.workspace_id = $1 \
                   AND n.status <> 'offline' \
                   AND ($4::uuid[] IS NULL OR n.id = ANY($4::uuid[])) \
                   AND r.recorded_at >= $2 \
                   AND r.recorded_at <= $3 \
                 GROUP BY n.id, n.hostname, n.runtime_kind, n.status",
            )
            .bind(workspace_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(allowed_uuids)
            .fetch_all(&mut **tx)
            .await?
        }
        TelemetryTier::Rollup1m => {
            sqlx::query(
                "WITH latest_totals AS ( \
                     SELECT DISTINCT ON (r.node_id) \
                         r.node_id, r.mem_total_bytes, r.disk_total_bytes \
                     FROM node_metrics_raw r \
                     WHERE r.workspace_id = $1 \
                       AND r.recorded_at >= $5 \
                       AND r.recorded_at <= $3 \
                       AND ($4::uuid[] IS NULL OR r.node_id = ANY($4::uuid[])) \
                     ORDER BY r.node_id, r.recorded_at DESC \
                 ), \
                 recent_net AS ( \
                     SELECT \
                         r.node_id, \
                         AVG(r.net_rx_bytes_sec + r.net_tx_bytes_sec)::double precision AS net_avg, \
                         MAX(r.net_rx_bytes_sec + r.net_tx_bytes_sec)::double precision AS net_max \
                     FROM node_metrics_raw r \
                     WHERE r.workspace_id = $1 \
                       AND r.recorded_at >= GREATEST($2, $5) \
                       AND r.recorded_at <= $3 \
                       AND ($4::uuid[] IS NULL OR r.node_id = ANY($4::uuid[])) \
                     GROUP BY r.node_id \
                 ) \
                 SELECT \
                     n.id, n.hostname, n.runtime_kind, n.status, \
                     AVG(m.cpu_avg_pct)::double precision AS cpu_avg, \
                     MAX(m.cpu_max_pct)::double precision AS cpu_max, \
                     AVG(m.mem_avg_bytes)::double precision AS mem_avg, \
                     MAX(m.mem_max_bytes)::double precision AS mem_max, \
                     lt.mem_total_bytes::bigint AS mem_total, \
                     AVG(m.disk_max_bytes)::double precision AS disk_avg, \
                     MAX(m.disk_max_bytes)::double precision AS disk_max, \
                     lt.disk_total_bytes::bigint AS disk_total, \
                     rn.net_avg, \
                     rn.net_max \
                 FROM node_metrics_1m m \
                 INNER JOIN nodes n \
                     ON n.workspace_id = m.workspace_id AND n.id = m.node_id \
                 LEFT JOIN latest_totals lt ON lt.node_id = n.id \
                 LEFT JOIN recent_net rn ON rn.node_id = n.id \
                 WHERE m.workspace_id = $1 \
                   AND n.workspace_id = $1 \
                   AND n.status <> 'offline' \
                   AND ($4::uuid[] IS NULL OR n.id = ANY($4::uuid[])) \
                   AND m.bucket_at >= $2 \
                   AND m.bucket_at <= $3 \
                 GROUP BY n.id, n.hostname, n.runtime_kind, n.status, \
                          lt.mem_total_bytes, lt.disk_total_bytes, rn.net_avg, rn.net_max",
            )
            .bind(workspace_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(allowed_uuids)
            .bind(totals_cutoff)
            .fetch_all(&mut **tx)
            .await?
        }
    };

    let mut out = FleetTopNodesDto::default();
    for r in rows {
        let node_id = NodeId::from_uuid(r.try_get::<Uuid, _>("id")?);
        let hostname: String = r.try_get("hostname")?;
        let runtime_kind: String = r.try_get("runtime_kind")?;
        let status: String = r.try_get("status")?;

        if let Some(cpu_avg) = r.try_get::<Option<f64>, _>("cpu_avg")? {
            let cpu_max = r.try_get::<Option<f64>, _>("cpu_max")?;
            out.cpu_pct.push(TopNodeMetricEntry {
                node_id,
                hostname: hostname.clone(),
                runtime_kind: runtime_kind.clone(),
                status: status.clone(),
                value: round2_metric(cpu_avg.clamp(0.0, 100.0)),
                max_value: cpu_max.map(|v| round2_metric(v.clamp(0.0, 100.0))),
            });
        }
        if let (Some(mem_avg), Some(mem_total)) = (
            r.try_get::<Option<f64>, _>("mem_avg")?,
            r.try_get::<Option<i64>, _>("mem_total")?,
        ) && mem_total > 0
        {
            let mem_max = r.try_get::<Option<f64>, _>("mem_max")?;
            let denom = mem_total as f64;
            out.mem_pct.push(TopNodeMetricEntry {
                node_id,
                hostname: hostname.clone(),
                runtime_kind: runtime_kind.clone(),
                status: status.clone(),
                value: round2_metric(((mem_avg / denom) * 100.0).clamp(0.0, 100.0)),
                max_value: mem_max.map(|v| round2_metric(((v / denom) * 100.0).clamp(0.0, 100.0))),
            });
        }
        if let (Some(disk_avg), Some(disk_total)) = (
            r.try_get::<Option<f64>, _>("disk_avg")?,
            r.try_get::<Option<i64>, _>("disk_total")?,
        ) && disk_total > 0
        {
            let disk_max = r.try_get::<Option<f64>, _>("disk_max")?;
            let denom = disk_total as f64;
            out.disk_pct.push(TopNodeMetricEntry {
                node_id,
                hostname: hostname.clone(),
                runtime_kind: runtime_kind.clone(),
                status: status.clone(),
                value: round2_metric(((disk_avg / denom) * 100.0).clamp(0.0, 100.0)),
                max_value: disk_max.map(|v| round2_metric(((v / denom) * 100.0).clamp(0.0, 100.0))),
            });
        }
        if let Some(net_avg) = r.try_get::<Option<f64>, _>("net_avg")? {
            let net_max = r.try_get::<Option<f64>, _>("net_max")?;
            out.net_bytes_sec.push(TopNodeMetricEntry {
                node_id,
                hostname,
                runtime_kind,
                status,
                value: round2_metric(net_avg.max(0.0)),
                max_value: net_max.map(|v| round2_metric(v.max(0.0))),
            });
        }
    }

    sort_and_cap_top_nodes(&mut out.cpu_pct);
    sort_and_cap_top_nodes(&mut out.mem_pct);
    sort_and_cap_top_nodes(&mut out.disk_pct);
    sort_and_cap_top_nodes(&mut out.net_bytes_sec);
    Ok(out)
}

fn sort_and_cap_top_nodes(entries: &mut Vec<TopNodeMetricEntry>) {
    entries.sort_by(|a, b| {
        b.value
            .total_cmp(&a.value)
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    entries.truncate(MAX_TOP_NODES);
}

fn round2_metric(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}
