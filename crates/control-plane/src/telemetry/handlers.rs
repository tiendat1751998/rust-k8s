//! Group 5 telemetry HTTP handlers (`/api/v1/metrics/overview`, `/api/v1/metrics/nodes/{id}`).

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ErrorCode, NodeId};
use serde::Deserialize;
use sqlx::Row;

use crate::AppState;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::telemetry::queries::{
    FRESH_METRIC_WINDOW_SECS, MAX_SERIES_POINTS, MetricsRange, NodeMetricPoint,
    NodeMetricsSeriesResponse, NodeMetricsSummary, TelemetryTier, aggregate_overview_metrics,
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
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let fresh_cutoff = Utc::now() - ChronoDuration::seconds(FRESH_METRIC_WINDOW_SECS);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT \
             n.id, n.hostname, n.runtime_kind, n.status, n.checked_at AS node_checked_at, \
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
    Path(raw_id): Path<String>,
    Query(query): Query<NodeMetricsQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let range = MetricsRange::parse(query.range.as_deref().unwrap_or("1h"))?;
    let node_id: NodeId = raw_id.parse()?;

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
            let rows = sqlx::query(
                "SELECT recorded_at, cpu_pct, mem_used_bytes, mem_total_bytes, \
                        disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m \
                 FROM ( \
                     SELECT recorded_at, cpu_pct, mem_used_bytes, mem_total_bytes, \
                            disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m \
                     FROM node_metrics_raw \
                     WHERE workspace_id = $1 AND node_id = $2 AND recorded_at >= $3 AND recorded_at <= $4 \
                     ORDER BY recorded_at DESC \
                     LIMIT $5 \
                 ) sub \
                 ORDER BY recorded_at ASC",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(node_id.as_uuid())
            .bind(start)
            .bind(now)
            .bind(MAX_SERIES_POINTS)
            .fetch_all(&mut *tx)
            .await?;

            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(NodeMetricPoint {
                    ts: r.try_get("recorded_at")?,
                    cpu_pct: r.try_get("cpu_pct")?,
                    cpu_max_pct: None,
                    mem_used_bytes: r.try_get("mem_used_bytes")?,
                    mem_max_bytes: None,
                    mem_total_bytes: Some(r.try_get("mem_total_bytes")?),
                    disk_used_bytes: r.try_get("disk_used_bytes")?,
                    disk_total_bytes: Some(r.try_get("disk_total_bytes")?),
                    net_rx_bytes_sec: Some(r.try_get("net_rx_bytes_sec")?),
                    net_tx_bytes_sec: Some(r.try_get("net_tx_bytes_sec")?),
                    load_1m: Some(r.try_get("load_1m")?),
                    sample_count: 1,
                });
            }
            out
        }
        TelemetryTier::Rollup1m => {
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
                    mem_total_bytes: None,
                    disk_used_bytes: r.try_get("disk_max_bytes")?,
                    disk_total_bytes: None,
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
