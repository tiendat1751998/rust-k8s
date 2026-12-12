//! Telemetry DTOs, `MetricsRange` tier routing, honest null aggregation, and `T010` window queries.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ErrorCode, NodeId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

use crate::db::begin_workspace_tx;
use crate::error::AppError;

pub const FRESH_METRIC_WINDOW_SECS: i64 = 300;
pub const MAX_SERIES_POINTS: i64 = 360;
pub const MAX_TOP_NODES: usize = 10;
const RAW_TIER_MAX_SECS: i64 = 6 * 3600;
const MAX_QUERY_WINDOW_SECS: i64 = 90 * 86_400;
const MAX_WINDOW_1M_ROWS: i64 = 45_000;
pub(crate) const TOTALS_LOOKBACK_DAYS: i64 = 7;

/// Storage tier selected strictly by requested query window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryTier {
    Raw,
    Rollup1m,
}

/// Validated time-range parameter (`15m|1h|6h|24h|7d|30d`) for `GET /api/v1/metrics/nodes/{id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsRange {
    M15,
    H1,
    H6,
    H24,
    D7,
    D30,
}

impl MetricsRange {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim() {
            "15m" => Ok(Self::M15),
            "1h" => Ok(Self::H1),
            "6h" => Ok(Self::H6),
            "24h" => Ok(Self::H24),
            "7d" => Ok(Self::D7),
            "30d" => Ok(Self::D30),
            _ => Err(AppError::new(
                ErrorCode::InvalidInput,
                "range must be one of: 15m, 1h, 6h, 24h, 7d, 30d",
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::M15 => "15m",
            Self::H1 => "1h",
            Self::H6 => "6h",
            Self::H24 => "24h",
            Self::D7 => "7d",
            Self::D30 => "30d",
        }
    }

    pub const fn tier(self) -> TelemetryTier {
        match self {
            Self::M15 | Self::H1 => TelemetryTier::Raw,
            Self::H6 | Self::H24 | Self::D7 | Self::D30 => TelemetryTier::Rollup1m,
        }
    }

    pub const fn source_table(self) -> &'static str {
        match self.tier() {
            TelemetryTier::Raw => "node_metrics_raw",
            TelemetryTier::Rollup1m => "node_metrics_1m",
        }
    }

    pub fn duration(self) -> ChronoDuration {
        match self {
            Self::M15 => ChronoDuration::minutes(15),
            Self::H1 => ChronoDuration::hours(1),
            Self::H6 => ChronoDuration::hours(6),
            Self::H24 => ChronoDuration::hours(24),
            Self::D7 => ChronoDuration::days(7),
            Self::D30 => ChronoDuration::days(30),
        }
    }

    pub const fn rollup_step_secs(self) -> i32 {
        match self {
            Self::M15 | Self::H1 => 15,
            Self::H6 => 60,
            Self::H24 => 300,
            Self::D7 => 3600,
            Self::D30 => 7200,
        }
    }
}

/// Per-node overview telemetry row; offline or unmeasured nodes emit explicit `null` (`None`) metrics.
#[derive(Debug, Clone, Serialize)]
pub struct NodeMetricsSummary {
    pub node_id: NodeId,
    pub hostname: String,
    pub runtime_kind: String,
    pub status: String,
    pub cpu_pct: Option<f32>,
    pub mem_used_bytes: Option<i64>,
    pub mem_total_bytes: Option<i64>,
    pub disk_used_bytes: Option<i64>,
    pub disk_total_bytes: Option<i64>,
    pub net_rx_bytes_sec: Option<i64>,
    pub net_tx_bytes_sec: Option<i64>,
    pub load_1m: Option<f32>,
    pub tunnel_rtt_ms: Option<u32>,
    pub checked_at: Option<DateTime<Utc>>,
}

/// Fleet-wide overview summary computed strictly across `online` nodes with fresh metrics.
#[derive(Debug, Clone, Serialize)]
pub struct OverviewMetricsResponse {
    pub total_nodes: i64,
    pub online_nodes: i64,
    pub degraded_nodes: i64,
    pub offline_nodes: i64,
    pub avg_cpu_pct: Option<f32>,
    pub total_mem_used_bytes: Option<i64>,
    pub total_mem_total_bytes: Option<i64>,
    pub checked_at: Option<DateTime<Utc>>,
    pub nodes: Vec<NodeMetricsSummary>,
}

/// Single ascending point returned by `GET /api/v1/metrics/nodes/{id}`.
#[derive(Debug, Clone, Serialize)]
pub struct NodeMetricPoint {
    pub ts: DateTime<Utc>,
    pub cpu_pct: f32,
    pub cpu_max_pct: Option<f32>,
    pub mem_used_bytes: i64,
    pub mem_max_bytes: Option<i64>,
    pub mem_total_bytes: Option<i64>,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: Option<i64>,
    pub net_rx_bytes_sec: Option<i64>,
    pub net_tx_bytes_sec: Option<i64>,
    pub load_1m: Option<f32>,
    pub sample_count: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeMetricsSeriesResponse {
    pub node_id: NodeId,
    pub range: String,
    pub source_table: &'static str,
    pub tier: TelemetryTier,
    pub points: Vec<NodeMetricPoint>,
}

/// Single ascending fleet-aggregated saturation point returned by `GET /api/v1/metrics/fleet`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetMetricPoint {
    #[serde(flatten)]
    pub point: NodeMetricPoint,
    pub node_count: i32,
}

/// Single Top-N node entry inside [`FleetTopNodesDto`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopNodeMetricEntry {
    pub node_id: NodeId,
    pub hostname: String,
    pub runtime_kind: String,
    pub status: String,
    pub value: f64,
    pub max_value: Option<f64>,
}

/// Top-N node saturation rankings (`<= 10` per metric, authorized non-offline nodes only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetTopNodesDto {
    pub cpu_pct: Vec<TopNodeMetricEntry>,
    pub mem_pct: Vec<TopNodeMetricEntry>,
    pub disk_pct: Vec<TopNodeMetricEntry>,
    pub net_bytes_sec: Vec<TopNodeMetricEntry>,
}

/// Fleet-wide saturation series aggregated across all non-offline nodes in the workspace.
#[derive(Debug, Clone, Serialize)]
pub struct FleetMetricsSeriesResponse {
    pub range: String,
    pub source_table: &'static str,
    pub tier: TelemetryTier,
    pub node_count: i32,
    pub points: Vec<FleetMetricPoint>,
    pub top_nodes: FleetTopNodesDto,
}

/// Normalized metric sample consumed by `T010` (`alerts` continuous hysteresis & 30d SLO).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeWindowSample {
    pub ts: DateTime<Utc>,
    pub cpu_pct: f32,
    pub mem_pct: Option<f32>,
    pub disk_pct: Option<f32>,
    pub load_1m: Option<f32>,
}

fn status_sort_rank(status: &str) -> u8 {
    match status {
        "offline" => 0,
        "degraded" => 1,
        _ => 2,
    }
}

/// Aggregates fleet counts and averages strictly across `online` nodes with fresh metrics.
pub fn aggregate_overview_metrics(mut nodes: Vec<NodeMetricsSummary>) -> OverviewMetricsResponse {
    let mut online_nodes = 0_i64;
    let mut degraded_nodes = 0_i64;
    let mut offline_nodes = 0_i64;
    let mut cpu_sum = 0_f64;
    let mut cpu_count = 0_u64;
    let mut mem_used_sum = 0_i64;
    let mut mem_total_sum = 0_i64;
    let mut mem_count = 0_u64;
    let mut latest_checked_at: Option<DateTime<Utc>> = None;

    for node in &nodes {
        match node.status.as_str() {
            "online" => {
                online_nodes += 1;
                if let (Some(cpu), Some(mu), Some(mt)) =
                    (node.cpu_pct, node.mem_used_bytes, node.mem_total_bytes)
                {
                    cpu_sum += f64::from(cpu);
                    cpu_count += 1;
                    mem_used_sum = mem_used_sum.saturating_add(mu);
                    mem_total_sum = mem_total_sum.saturating_add(mt);
                    mem_count += 1;
                    if let Some(chk) = node.checked_at {
                        latest_checked_at = Some(match latest_checked_at {
                            Some(prev) => prev.max(chk),
                            None => chk,
                        });
                    }
                }
            }
            "degraded" => degraded_nodes += 1,
            _ => offline_nodes += 1,
        }
    }

    nodes.sort_by(|a, b| {
        status_sort_rank(&a.status)
            .cmp(&status_sort_rank(&b.status))
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let total_nodes = i64::try_from(nodes.len()).unwrap_or(i64::MAX);
    let avg_cpu_pct = if cpu_count > 0 {
        Some((cpu_sum / cpu_count as f64) as f32)
    } else {
        None
    };
    let (total_mem_used_bytes, total_mem_total_bytes) = if mem_count > 0 {
        (Some(mem_used_sum), Some(mem_total_sum))
    } else {
        (None, None)
    };

    OverviewMetricsResponse {
        total_nodes,
        online_nodes,
        degraded_nodes,
        offline_nodes,
        avg_cpu_pct,
        total_mem_used_bytes,
        total_mem_total_bytes,
        checked_at: latest_checked_at,
        nodes,
    }
}

fn ratio_pct(used: i64, total: i64) -> Option<f32> {
    if total <= 0 || used < 0 {
        return None;
    }
    let pct = ((used as f64 / total as f64) * 100.0) as f32;
    pct.is_finite().then(|| pct.clamp(0.0, 100.0))
}

/// Partitioned window query consumed by `T010` (`alerts` continuous hysteresis evaluator & SLOs).
pub async fn query_node_window(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    window_secs: i64,
) -> Result<Vec<NodeWindowSample>, AppError> {
    query_node_window_at(pool, workspace_id, node_id, Utc::now(), window_secs).await
}

/// Validates metric query `window_secs` bounds (`1..=7776000` / 90 days).
pub fn validate_query_window_secs(window_secs: i64) -> Result<i64, AppError> {
    if window_secs <= 0 || window_secs > MAX_QUERY_WINDOW_SECS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "window_secs must be between 1 and 7776000 (90 days)",
        ));
    }
    Ok(window_secs)
}

/// Deterministic timestamp variant of [`query_node_window`] routing `<= 6h` to raw and `> 6h` to `1m` rollups.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id, node_id = %node_id, window_secs))]
pub async fn query_node_window_at(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    now: DateTime<Utc>,
    window_secs: i64,
) -> Result<Vec<NodeWindowSample>, AppError> {
    validate_query_window_secs(window_secs)?;

    let start = now - ChronoDuration::seconds(window_secs);
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;

    let samples = if window_secs <= RAW_TIER_MAX_SECS {
        let rows = sqlx::query(
            "SELECT recorded_at, cpu_pct, mem_used_bytes, mem_total_bytes, \
                    disk_used_bytes, disk_total_bytes, load_1m \
             FROM ( \
                 SELECT recorded_at, cpu_pct, mem_used_bytes, mem_total_bytes, \
                        disk_used_bytes, disk_total_bytes, load_1m \
                 FROM node_metrics_raw \
                 WHERE workspace_id = $1 AND node_id = $2 AND recorded_at >= $3 AND recorded_at <= $4 \
                 ORDER BY recorded_at DESC \
                 LIMIT $5 \
             ) sub \
             ORDER BY recorded_at ASC",
        )
        .bind(workspace_id.as_uuid())
        .bind(node_id.as_uuid())
        .bind(start)
        .bind(now)
        .bind(MAX_WINDOW_1M_ROWS)
        .fetch_all(&mut *tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(NodeWindowSample {
                ts: r.try_get("recorded_at")?,
                cpu_pct: r.try_get("cpu_pct")?,
                mem_pct: ratio_pct(r.try_get("mem_used_bytes")?, r.try_get("mem_total_bytes")?),
                disk_pct: ratio_pct(
                    r.try_get("disk_used_bytes")?,
                    r.try_get("disk_total_bytes")?,
                ),
                load_1m: Some(r.try_get("load_1m")?),
            });
        }
        out
    } else {
        let totals_cutoff = now - ChronoDuration::days(TOTALS_LOOKBACK_DAYS);
        let totals = sqlx::query(
            "SELECT mem_total_bytes, disk_total_bytes \
             FROM node_metrics_raw \
             WHERE workspace_id = $1 \
               AND node_id = $2 \
               AND recorded_at >= $3 \
               AND recorded_at <= $4 \
             ORDER BY recorded_at DESC \
             LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(node_id.as_uuid())
        .bind(totals_cutoff)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;

        let (mem_total, disk_total) = match totals {
            Some(r) => (
                r.try_get::<i64, _>("mem_total_bytes")?,
                r.try_get::<i64, _>("disk_total_bytes")?,
            ),
            None => (0, 0),
        };

        let rows = sqlx::query(
            "SELECT bucket_at, cpu_avg_pct, mem_avg_bytes, disk_max_bytes \
             FROM ( \
                 SELECT bucket_at, cpu_avg_pct, mem_avg_bytes, disk_max_bytes \
                 FROM node_metrics_1m \
                 WHERE workspace_id = $1 AND node_id = $2 AND bucket_at >= $3 AND bucket_at <= $4 \
                 ORDER BY bucket_at DESC \
                 LIMIT $5 \
             ) sub \
             ORDER BY bucket_at ASC",
        )
        .bind(workspace_id.as_uuid())
        .bind(node_id.as_uuid())
        .bind(start)
        .bind(now)
        .bind(MAX_WINDOW_1M_ROWS)
        .fetch_all(&mut *tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(NodeWindowSample {
                ts: r.try_get("bucket_at")?,
                cpu_pct: r.try_get("cpu_avg_pct")?,
                mem_pct: ratio_pct(r.try_get("mem_avg_bytes")?, mem_total),
                disk_pct: ratio_pct(r.try_get("disk_max_bytes")?, disk_total),
                load_1m: None,
            });
        }
        out
    };

    tx.commit().await?;
    Ok(samples)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn query_node_window_rejects_zero_and_over_90_day_windows() {
        for bad in [0, -60, MAX_QUERY_WINDOW_SECS + 1] {
            let err = validate_query_window_secs(bad).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidInput);
        }
        assert_eq!(validate_query_window_secs(300).unwrap(), 300);
        assert_eq!(
            validate_query_window_secs(MAX_QUERY_WINDOW_SECS).unwrap(),
            MAX_QUERY_WINDOW_SECS
        );
    }
}
