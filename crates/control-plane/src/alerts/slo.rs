//! Honest rolling-window availability & error-budget calculation over `node_metrics_1m` + `critical` `incidents`.

use std::collections::HashMap;

use axum::extract::State;
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::Capability;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::settings::extract_effective_slo;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

const MAX_CLUSTER_SLOS: i64 = 100;

type TimeInterval = (DateTime<Utc>, DateTime<Utc>);

/// Rolling-window SLO summary (`actual_pct = None` when `measured_samples == 0` -> rendered `--`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloSummary {
    pub target_id: String,
    pub target_pct: f64,
    pub window_days: i64,
    pub actual_pct: Option<f64>,
    pub error_budget_remaining_pct: Option<f64>,
    pub measured_samples: i64,
}

fn merged_downtime_secs(
    intervals: &[(DateTime<Utc>, DateTime<Utc>)],
    window_start: DateTime<Utc>,
    now: DateTime<Utc>,
) -> i64 {
    let mut clamped: Vec<(DateTime<Utc>, DateTime<Utc>)> = intervals
        .iter()
        .filter_map(|&(s, e)| {
            let start = s.max(window_start);
            let end = e.min(now);
            (end > start).then_some((start, end))
        })
        .collect();

    if clamped.is_empty() {
        return 0;
    }

    clamped.sort_unstable_by_key(|&(s, _)| s);
    let mut total_secs = 0_i64;
    let (mut cur_start, mut cur_end) = clamped[0];
    for (next_start, next_end) in clamped.into_iter().skip(1) {
        if next_start <= cur_end {
            cur_end = cur_end.max(next_end);
        } else {
            total_secs = total_secs.saturating_add((cur_end - cur_start).num_seconds());
            cur_start = next_start;
            cur_end = next_end;
        }
    }
    total_secs.saturating_add((cur_end - cur_start).num_seconds())
}

/// Computes rolling-window availability & remaining error budget; never fabricates `100%` on empty data.
pub fn compute_slo_summary(
    target_id: impl Into<String>,
    target_pct: f64,
    measured_samples: i64,
    covered_minutes: i64,
    critical_incident_intervals: &[(DateTime<Utc>, DateTime<Utc>)],
    window_start: DateTime<Utc>,
    now: DateTime<Utc>,
) -> SloSummary {
    let target_id = target_id.into();
    let window_days = (now - window_start).num_days().max(0);
    if measured_samples <= 0 || covered_minutes <= 0 || now <= window_start {
        return SloSummary {
            target_id,
            target_pct,
            window_days,
            actual_pct: None,
            error_budget_remaining_pct: None,
            measured_samples: 0,
        };
    }

    let window_secs = (now - window_start).num_seconds().max(60);
    let covered_secs = covered_minutes.saturating_mul(60).min(window_secs);
    let downtime_secs = merged_downtime_secs(critical_incident_intervals, window_start, now);
    let up_secs = covered_secs.saturating_sub(downtime_secs);
    let actual_pct = ((up_secs as f64 / covered_secs as f64) * 100.0).clamp(0.0, 100.0);

    let budget_pct = (100.0 - target_pct).max(0.0);
    let remaining_budget = if budget_pct <= f64::EPSILON {
        if actual_pct >= 100.0 { 100.0 } else { 0.0 }
    } else {
        let consumed = (100.0 - actual_pct).max(0.0);
        (((budget_pct - consumed) / budget_pct) * 100.0).clamp(0.0, 100.0)
    };

    SloSummary {
        target_id,
        target_pct,
        window_days,
        actual_pct: Some(actual_pct),
        error_budget_remaining_pct: Some(remaining_budget),
        measured_samples,
    }
}

/// `GET /api/v1/alerts/slos` (`viewer+`) — Computes honest workspace & cluster SLOs from PG16.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_slos(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let ws_settings: Option<sqlx::types::Json<serde_json::Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&state.pool)
            .await?;
    let (target_pct, window_days) = match ws_settings {
        Some(json) => extract_effective_slo(&json.0, &state.config.slo),
        None => (
            state.config.slo.default_target_pct,
            state.config.slo.window_days,
        ),
    };

    let now = Utc::now();
    let window_start = now - ChronoDuration::days(window_days);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let ws_cov = sqlx::query(
        "SELECT COALESCE(SUM(sample_count), 0)::bigint AS measured_samples, \
                COUNT(DISTINCT bucket_at)::bigint AS covered_minutes \
         FROM node_metrics_1m \
         WHERE workspace_id = $1 AND bucket_at >= $2 AND bucket_at <= $3",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(window_start)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    let ws_samples: i64 = ws_cov.try_get("measured_samples")?;
    let ws_minutes: i64 = ws_cov.try_get("covered_minutes")?;

    let inc_rows = sqlx::query(
        "SELECT i.opened_at, i.resolved_at, n.cluster_id \
         FROM incidents i \
         LEFT JOIN nodes n ON n.id = i.node_id AND n.workspace_id = i.workspace_id \
         WHERE i.workspace_id = $1 \
           AND i.severity = 'critical' \
           AND i.opened_at <= $3 \
           AND (i.resolved_at IS NULL OR i.resolved_at >= $2)",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(window_start)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    let mut all_intervals = Vec::with_capacity(inc_rows.len());
    let mut by_cluster: HashMap<Uuid, Vec<TimeInterval>> = HashMap::new();
    for r in inc_rows {
        let opened_at: DateTime<Utc> = r.try_get("opened_at")?;
        let resolved_at: DateTime<Utc> = r
            .try_get::<Option<DateTime<Utc>>, _>("resolved_at")?
            .unwrap_or(now);
        all_intervals.push((opened_at, resolved_at));
        if let Some(cid) = r.try_get::<Option<Uuid>, _>("cluster_id")? {
            by_cluster
                .entry(cid)
                .or_default()
                .push((opened_at, resolved_at));
        }
    }

    let cluster_rows = sqlx::query(
        "SELECT c.id, c.name, \
                COALESCE(SUM(m.sample_count), 0)::bigint AS measured_samples, \
                COUNT(DISTINCT m.bucket_at)::bigint AS covered_minutes \
         FROM clusters c \
         LEFT JOIN nodes n ON n.cluster_id = c.id AND n.workspace_id = c.workspace_id \
         LEFT JOIN node_metrics_1m m \
           ON m.node_id = n.id AND m.workspace_id = c.workspace_id \
          AND m.bucket_at >= $2 AND m.bucket_at <= $3 \
         WHERE c.workspace_id = $1 \
         GROUP BY c.id, c.name \
         ORDER BY c.name ASC \
         LIMIT $4",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(window_start)
    .bind(now)
    .bind(MAX_CLUSTER_SLOS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut slos = Vec::with_capacity(1 + cluster_rows.len());
    slos.push(compute_slo_summary(
        "workspace",
        target_pct,
        ws_samples,
        ws_minutes,
        &all_intervals,
        window_start,
        now,
    ));

    for cr in cluster_rows {
        let cid: Uuid = cr.try_get("id")?;
        let cname: String = cr.try_get("name")?;
        let samples: i64 = cr.try_get("measured_samples")?;
        let minutes: i64 = cr.try_get("covered_minutes")?;
        let intervals = by_cluster.get(&cid).map(Vec::as_slice).unwrap_or(&[]);
        slos.push(compute_slo_summary(
            format!("cluster:{cname}"),
            target_pct,
            samples,
            minutes,
            intervals,
            window_start,
            now,
        ));
    }

    Ok(ok_json(&req_id, slos))
}

#[cfg(test)]
mod tests {
    use chrono::{Duration as ChronoDuration, Utc};

    use super::compute_slo_summary;

    #[test]
    fn compute_slo_summary_populates_rolling_window_days() {
        let now = Utc::now();
        let empty_14d = compute_slo_summary(
            "workspace",
            99.95,
            0,
            0,
            &[],
            now - ChronoDuration::days(14),
            now,
        );
        assert_eq!(empty_14d.window_days, 14);
        assert_eq!(empty_14d.actual_pct, None);

        let active_7d = compute_slo_summary(
            "cluster:prod",
            99.9,
            100,
            100,
            &[],
            now - ChronoDuration::days(7),
            now,
        );
        assert_eq!(active_7d.window_days, 7);
        assert_eq!(active_7d.actual_pct, Some(100.0));
    }
}
