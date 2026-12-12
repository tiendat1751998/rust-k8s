//! Non-blocking PG16 OTel span sink (`mpsc::channel(1024)` + `UNNEST` batch writer) and Waterfall Query API.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, DomainError, ErrorCode, PageCursor, WorkspaceId, clamp_limit};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::otlp::FinishedSpan;
use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::logs::query::validate_time_window;

pub const OTEL_PG_CHANNEL_CAPACITY: usize = 1024;
const OTEL_PG_BATCH_SIZE: usize = 64;
const OTEL_PG_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const OTEL_PG_DB_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
const OTEL_PG_SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_WATERFALL_SPANS: i64 = 500;
const VALID_TRACE_STATUSES: [&str; 3] = ["unset", "ok", "error"];
const INTERNAL_TRACE_ROOT_SPANS: &[&str] =
    &["begin_workspace_tx", "begin_workspace_repeatable_read_tx"];

pub(super) enum OtelPgMsg {
    Span(Box<OtelSpanRow>),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OtelSpanRow {
    pub started_at: DateTime<Utc>,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub workspace_id: Uuid,
    pub service_name: String,
    pub span_name: String,
    pub http_method: Option<String>,
    pub http_route: Option<String>,
    pub http_status: Option<i16>,
    pub status_code: String,
    pub duration_us: i64,
    pub attributes_json: String,
}

impl OtelSpanRow {
    pub(super) fn from_finished(span: &FinishedSpan) -> Option<Self> {
        let ws_raw = span.attrs.get("workspace_id")?.trim();
        let workspace_id = Uuid::parse_str(ws_raw).ok()?;
        if span.trace_id.len() != 32 || span.span_id.len() != 16 {
            return None;
        }
        let parent_span_id = span
            .parent_span_id
            .as_deref()
            .filter(|p| p.len() == 16)
            .map(str::to_owned);

        let start_nanos = i64::try_from(span.start_unix_nano).ok()?;
        let started_at = DateTime::from_timestamp_nanos(start_nanos);

        let service_name = sanitize_bounded_text(
            span.attrs
                .get("service_name")
                .map(String::as_str)
                .unwrap_or("control-plane"),
            "control-plane",
            128,
        );
        let span_name = sanitize_bounded_text(&span.name, "span", 256);

        let http_method = span
            .attrs
            .get("http_method")
            .or_else(|| span.attrs.get("method"))
            .map(|s| sanitize_optional_text(s, 32))
            .filter(|s| !s.is_empty());
        let http_route = span
            .attrs
            .get("http_route")
            .or_else(|| span.attrs.get("path"))
            .map(|s| sanitize_optional_text(s, 512))
            .filter(|s| !s.is_empty());
        let http_status = span
            .attrs
            .get("http_status")
            .and_then(|raw| raw.trim().parse::<i16>().ok());

        let status_code = if span.error_status || http_status.is_some_and(|code| code >= 500) {
            "error".to_owned()
        } else if http_status.is_some() {
            "ok".to_owned()
        } else {
            "unset".to_owned()
        };

        let duration_us =
            i64::try_from(span.end_unix_nano.saturating_sub(span.start_unix_nano) / 1_000)
                .unwrap_or(i64::MAX)
                .max(0);

        let mut filtered_attrs = BTreeMap::new();
        for (k, v) in &span.attrs {
            if matches!(
                k.as_str(),
                "workspace_id" | "method" | "path" | "http_method" | "http_route" | "http_status"
            ) {
                continue;
            }
            filtered_attrs.insert(
                sanitize_optional_text(k, 128),
                sanitize_optional_text(v, 1024),
            );
        }
        let attributes_json =
            serde_json::to_string(&filtered_attrs).unwrap_or_else(|_| "{}".to_owned());

        Some(Self {
            started_at,
            trace_id: span.trace_id.clone(),
            span_id: span.span_id.clone(),
            parent_span_id,
            workspace_id,
            service_name,
            span_name,
            http_method,
            http_route,
            http_status,
            status_code,
            duration_us,
            attributes_json,
        })
    }
}

/// Bounded (`cap=1024`) non-blocking PG16 trace span sink flushed asynchronously per workspace under `FORCE RLS`.
#[derive(Debug)]
pub struct OtelPgSink {
    tx: mpsc::Sender<OtelPgMsg>,
    rx: Mutex<Option<mpsc::Receiver<OtelPgMsg>>>,
    dropped_spans_total: Arc<AtomicU64>,
    flushed_spans_total: Arc<AtomicU64>,
}

impl OtelPgSink {
    pub fn new() -> Self {
        Self::with_capacity(OTEL_PG_CHANNEL_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            dropped_spans_total: Arc::new(AtomicU64::new(0)),
            flushed_spans_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(super) fn sender(&self) -> mpsc::Sender<OtelPgMsg> {
        self.tx.clone()
    }

    pub(super) fn dropped_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped_spans_total)
    }

    /// Creates a `tracing_subscriber::Layer` wired exclusively to this PG16 sink.
    pub fn layer(&self) -> super::OtlpTraceLayer {
        super::otlp::build_pg_only_trace_layer(self)
    }

    pub fn dropped_spans_total(&self) -> u64 {
        self.dropped_spans_total.load(Ordering::Relaxed)
    }

    pub fn flushed_spans_total(&self) -> u64 {
        self.flushed_spans_total.load(Ordering::Relaxed)
    }

    /// Non-blocking enqueue (`try_send`) incrementing `dropped_spans_total` when full.
    #[cfg(test)]
    pub(crate) fn try_push_span(&self, span: OtelSpanRow) -> bool {
        match self.tx.try_send(OtelPgMsg::Span(Box::new(span))) {
            Ok(()) => true,
            Err(_) => {
                self.dropped_spans_total.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Spawns the `CancellationToken`-aware background batch writer flushing into PG16 `otel_spans`.
    pub fn spawn_worker(
        &self,
        pool: PgPool,
        shutdown: CancellationToken,
    ) -> Option<JoinHandle<()>> {
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()?;
        let flushed = Arc::clone(&self.flushed_spans_total);
        Some(tokio::spawn(run_otel_pg_worker(
            pool, rx, flushed, shutdown,
        )))
    }

    /// Deterministically flushes pending spans in the PG sink channel (`<= 3s`).
    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if tokio::time::timeout(
            OTEL_PG_SHUTDOWN_FLUSH_TIMEOUT,
            self.tx.send(OtelPgMsg::Flush(ack_tx)),
        )
        .await
        .is_err()
        {
            return;
        }
        if tokio::time::timeout(OTEL_PG_SHUTDOWN_FLUSH_TIMEOUT, ack_rx)
            .await
            .is_err()
        {
            tracing::debug!("OTel PG span sink flush ack timed out during shutdown");
        }
    }
}

impl Default for OtelPgSink {
    fn default() -> Self {
        Self::new()
    }
}

async fn run_otel_pg_worker(
    pool: PgPool,
    mut rx: mpsc::Receiver<OtelPgMsg>,
    flushed_total: Arc<AtomicU64>,
    shutdown: CancellationToken,
) {
    let mut batch: Vec<OtelSpanRow> = Vec::with_capacity(OTEL_PG_BATCH_SIZE);
    let mut tick = tokio::time::interval(OTEL_PG_FLUSH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                drain_remaining_and_flush(&pool, &mut rx, &mut batch, &flushed_total).await;
                break;
            }
            maybe_msg = rx.recv() => {
                match maybe_msg {
                    Some(OtelPgMsg::Span(row)) => {
                        batch.push(*row);
                        if batch.len() >= OTEL_PG_BATCH_SIZE {
                            let written = flush_grouped_spans(&pool, &mut batch).await;
                            flushed_total.fetch_add(written, Ordering::Relaxed);
                        }
                    }
                    Some(OtelPgMsg::Flush(ack)) => {
                        drain_remaining_and_flush(&pool, &mut rx, &mut batch, &flushed_total).await;
                        if ack.send(()).is_err() {
                            tracing::debug!("OTel PG flush caller dropped before ack");
                        }
                    }
                    None => {
                        let written = flush_grouped_spans(&pool, &mut batch).await;
                        flushed_total.fetch_add(written, Ordering::Relaxed);
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                let written = flush_grouped_spans(&pool, &mut batch).await;
                flushed_total.fetch_add(written, Ordering::Relaxed);
            }
        }
    }
}

async fn drain_remaining_and_flush(
    pool: &PgPool,
    rx: &mut mpsc::Receiver<OtelPgMsg>,
    batch: &mut Vec<OtelSpanRow>,
    flushed_total: &Arc<AtomicU64>,
) {
    let mut pending_acks = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            OtelPgMsg::Span(row) => {
                batch.push(*row);
                if batch.len() >= OTEL_PG_BATCH_SIZE {
                    let written = flush_grouped_spans(pool, batch).await;
                    flushed_total.fetch_add(written, Ordering::Relaxed);
                }
            }
            OtelPgMsg::Flush(ack) => pending_acks.push(ack),
        }
    }
    let written = flush_grouped_spans(pool, batch).await;
    flushed_total.fetch_add(written, Ordering::Relaxed);
    for ack in pending_acks {
        let _ignored = ack.send(());
    }
}

async fn flush_grouped_spans(pool: &PgPool, batch: &mut Vec<OtelSpanRow>) -> u64 {
    if batch.is_empty() {
        return 0;
    }

    let mut grouped: BTreeMap<Uuid, Vec<OtelSpanRow>> = BTreeMap::new();
    for row in batch.drain(..) {
        grouped.entry(row.workspace_id).or_default().push(row);
    }

    let mut total_written = 0_u64;
    for (ws_uuid, rows) in grouped {
        let len = rows.len();
        match tokio::time::timeout(
            OTEL_PG_DB_FLUSH_TIMEOUT,
            flush_workspace_spans(pool, ws_uuid, &rows),
        )
        .await
        {
            Ok(Ok(count)) => {
                total_written = total_written.saturating_add(count);
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    workspace_id = %ws_uuid,
                    batch_len = len,
                    error = %err,
                    "failed flushing OTel spans into PG16 otel_spans"
                );
            }
            Err(_) => {
                tracing::warn!(
                    workspace_id = %ws_uuid,
                    batch_len = len,
                    "timed out flushing OTel spans into PG16 otel_spans"
                );
            }
        }
    }
    total_written
}

async fn flush_workspace_spans(
    pool: &PgPool,
    workspace_uuid: Uuid,
    rows: &[OtelSpanRow],
) -> Result<u64, sqlx::Error> {
    let n = rows.len();
    let mut started_ats = Vec::with_capacity(n);
    let mut trace_ids = Vec::with_capacity(n);
    let mut span_ids = Vec::with_capacity(n);
    let mut parent_span_ids = Vec::with_capacity(n);
    let mut workspace_ids = Vec::with_capacity(n);
    let mut service_names = Vec::with_capacity(n);
    let mut span_names = Vec::with_capacity(n);
    let mut http_methods = Vec::with_capacity(n);
    let mut http_routes = Vec::with_capacity(n);
    let mut http_statuses = Vec::with_capacity(n);
    let mut status_codes = Vec::with_capacity(n);
    let mut duration_uss = Vec::with_capacity(n);
    let mut attributes_jsons = Vec::with_capacity(n);

    for r in rows {
        started_ats.push(r.started_at);
        trace_ids.push(r.trace_id.as_str());
        span_ids.push(r.span_id.as_str());
        parent_span_ids.push(r.parent_span_id.as_deref());
        workspace_ids.push(r.workspace_id);
        service_names.push(r.service_name.as_str());
        span_names.push(r.span_name.as_str());
        http_methods.push(r.http_method.as_deref());
        http_routes.push(r.http_route.as_deref());
        http_statuses.push(r.http_status);
        status_codes.push(r.status_code.as_str());
        duration_uss.push(r.duration_us);
        attributes_jsons.push(r.attributes_json.as_str());
    }

    let mut tx = begin_workspace_tx(pool, WorkspaceId::from_uuid(workspace_uuid)).await?;
    let res = sqlx::query(
        "INSERT INTO otel_spans ( \
             started_at, trace_id, span_id, parent_span_id, workspace_id, \
             service_name, span_name, http_method, http_route, http_status, \
             status_code, duration_us, attributes \
         ) \
         SELECT \
             u.started_at, u.trace_id, u.span_id, u.parent_span_id, u.workspace_id, \
             u.service_name, u.span_name, u.http_method, u.http_route, u.http_status, \
             u.status_code, u.duration_us, u.attributes_json::jsonb \
         FROM UNNEST( \
             $1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::uuid[], \
             $6::text[], $7::text[], $8::text[], $9::text[], $10::int2[], \
             $11::text[], $12::int8[], $13::text[] \
         ) AS u( \
             started_at, trace_id, span_id, parent_span_id, workspace_id, \
             service_name, span_name, http_method, http_route, http_status, \
             status_code, duration_us, attributes_json \
         ) \
         WHERE EXISTS (SELECT 1 FROM workspaces w WHERE w.id = $14) \
         ON CONFLICT (started_at, trace_id, span_id) DO NOTHING",
    )
    .bind(&started_ats)
    .bind(&trace_ids)
    .bind(&span_ids)
    .bind(&parent_span_ids)
    .bind(&workspace_ids)
    .bind(&service_names)
    .bind(&span_names)
    .bind(&http_methods)
    .bind(&http_routes)
    .bind(&http_statuses)
    .bind(&status_codes)
    .bind(&duration_uss)
    .bind(&attributes_jsons)
    .bind(workspace_uuid)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(res.rows_affected())
}

#[derive(Debug, Deserialize)]
pub struct ListTracesParams {
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub min_duration_ms: Option<u64>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub include_internal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceSummaryDto {
    pub trace_id: String,
    pub root_span_name: String,
    pub service_name: String,
    pub http_method: Option<String>,
    pub http_route: Option<String>,
    pub http_status: Option<i16>,
    pub status_code: String,
    pub started_at: DateTime<Utc>,
    pub duration_us: i64,
    pub span_count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OtelSpanDto {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service_name: String,
    pub span_name: String,
    pub started_at: DateTime<Utc>,
    pub offset_us: i64,
    pub duration_us: i64,
    pub http_method: Option<String>,
    pub http_route: Option<String>,
    pub http_status: Option<i16>,
    pub status_code: String,
    pub attributes: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TraceWaterfallDto {
    pub trace_id: String,
    pub started_at: DateTime<Utc>,
    pub total_duration_us: i64,
    pub span_count: usize,
    pub spans: Vec<OtelSpanDto>,
}

/// `GET /api/v1/logs/traces` & `/api/v1/observability/traces` (`viewer+`) — Lists traces in current workspace.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_traces(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<ListTracesParams>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid traces query params"))?;
    validate_time_window(params.since, params.until)?;
    let limit = clamp_limit(params.limit)?;

    let status_filter = match params
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let lower = raw.to_ascii_lowercase();
            if !VALID_TRACE_STATUSES.contains(&lower.as_str()) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid trace status '{raw}' (expected unset|ok|error)"),
                ));
            }
            Some(lower)
        }
        None => None,
    };

    let min_duration_us = params
        .min_duration_ms
        .map(|ms| i64::try_from(ms.saturating_mul(1_000)).unwrap_or(i64::MAX));
    let route_needle = params
        .route
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let q_needle = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let cursor = match params
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing started_at timestamp".to_owned())
            })?;
            let trace_key = decoded
                .sort_key
                .unwrap_or_else(|| decoded.id.simple().to_string());
            Some((ts, trace_key))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "WITH trace_agg AS ( \
             SELECT \
                 trace_id, \
                 MIN(started_at) AS started_at, \
                 COALESCE( \
                     (ARRAY_AGG(span_name ORDER BY (parent_span_id IS NULL) DESC, started_at ASC))[1], \
                     '' \
                 ) AS root_span_name, \
                 COALESCE( \
                     (ARRAY_AGG(service_name ORDER BY (parent_span_id IS NULL) DESC, started_at ASC))[1], \
                     'control-plane' \
                 ) AS service_name, \
                 (ARRAY_AGG(http_method ORDER BY (parent_span_id IS NULL) DESC, started_at ASC) \
                     FILTER (WHERE http_method IS NOT NULL))[1] AS http_method, \
                 (ARRAY_AGG(http_route ORDER BY (parent_span_id IS NULL) DESC, started_at ASC) \
                     FILTER (WHERE http_route IS NOT NULL))[1] AS http_route, \
                 (ARRAY_AGG(http_status ORDER BY (parent_span_id IS NULL) DESC, started_at ASC) \
                     FILTER (WHERE http_status IS NOT NULL))[1] AS http_status, \
                 CASE \
                     WHEN BOOL_OR(status_code = 'error') THEN 'error' \
                     WHEN BOOL_OR(status_code = 'ok') THEN 'ok' \
                     ELSE 'unset' \
                 END AS status_code, \
                 MAX(duration_us) AS duration_us, \
                 COUNT(*)::bigint AS span_count \
             FROM otel_spans \
             WHERE workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(since) = params.since {
        qb.push(" AND started_at >= ");
        qb.push_bind(since);
    }
    if let Some(until) = params.until {
        qb.push(" AND started_at <= ");
        qb.push_bind(until);
    }

    qb.push(
        " GROUP BY trace_id \
         ) \
         SELECT trace_id, root_span_name, service_name, http_method, http_route, http_status, \
                status_code, started_at, duration_us, span_count \
         FROM trace_agg WHERE 1=1",
    );

    if let Some(ref st) = status_filter {
        qb.push(" AND status_code = ");
        qb.push_bind(st);
    }
    if let Some(min_us) = min_duration_us {
        qb.push(" AND duration_us >= ");
        qb.push_bind(min_us);
    }
    if let Some(ref route) = route_needle {
        qb.push(" AND (STRPOS(LOWER(COALESCE(http_route, '')), ");
        qb.push_bind(route);
        qb.push(") > 0 OR STRPOS(LOWER(root_span_name), ");
        qb.push_bind(route);
        qb.push(") > 0)");
    }
    if let Some(ref q) = q_needle {
        qb.push(" AND (STRPOS(LOWER(trace_id), ");
        qb.push_bind(q);
        qb.push(") > 0 OR STRPOS(LOWER(root_span_name), ");
        qb.push_bind(q);
        qb.push(") > 0 OR STRPOS(LOWER(service_name), ");
        qb.push_bind(q);
        qb.push(") > 0 OR STRPOS(LOWER(COALESCE(http_route, '')), ");
        qb.push_bind(q);
        qb.push(") > 0)");
    }
    if !params.include_internal {
        qb.push(" AND NOT (http_route IS NULL AND root_span_name = ANY(");
        qb.push_bind(INTERNAL_TRACE_ROOT_SPANS);
        qb.push("))");
    }
    if let Some((cur_ts, ref cur_trace_id)) = cursor {
        qb.push(" AND (started_at, trace_id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_trace_id);
        qb.push(")");
    }

    qb.push(" ORDER BY started_at DESC, trace_id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(TraceSummaryDto {
            trace_id: row.try_get("trace_id")?,
            root_span_name: row.try_get("root_span_name")?,
            service_name: row.try_get("service_name")?,
            http_method: row.try_get("http_method")?,
            http_route: row.try_get("http_route")?,
            http_status: row.try_get("http_status")?,
            status_code: row.try_get("status_code")?,
            started_at: row.try_get("started_at")?,
            duration_us: row.try_get("duration_us")?,
            span_count: row.try_get("span_count")?,
        });
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|t| {
                PageCursor {
                    ts: Some(t.started_at),
                    sort_key: Some(t.trace_id.clone()),
                    id: Uuid::parse_str(&t.trace_id).unwrap_or_else(|_| Uuid::nil()),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/logs/traces/{trace_id}` & `/api/v1/observability/traces/{trace_id}` (`viewer+`) — Returns waterfall spans.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_trace(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    path_res: Result<Path<String>, PathRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::LogsRead, WorkspaceRole::Viewer)?;
    let Path(raw_trace_id) =
        path_res.map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid trace_id path"))?;
    let trace_id = raw_trace_id.trim().to_owned();
    if trace_id.len() != 32 || trace_id.chars().any(|c| !c.is_ascii_hexdigit()) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trace_id must be a 32-character hex identifier",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT started_at, trace_id, span_id, parent_span_id, service_name, span_name, \
                http_method, http_route, http_status, status_code, duration_us, attributes \
         FROM otel_spans \
         WHERE workspace_id = $1 AND trace_id = $2 \
         ORDER BY started_at ASC, (parent_span_id IS NOT NULL) ASC, span_id ASC \
         LIMIT $3",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&trace_id)
    .bind(MAX_WATERFALL_SPANS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    if rows.is_empty() {
        return Err(AppError::new(ErrorCode::NotFound, "trace not found"));
    }

    let root_started_at: DateTime<Utc> = rows[0].try_get("started_at")?;
    let mut total_duration_us = 0_i64;
    let mut spans = Vec::with_capacity(rows.len());
    for row in rows {
        let started_at: DateTime<Utc> = row.try_get("started_at")?;
        let duration_us: i64 = row.try_get("duration_us")?;
        let offset_us = (started_at - root_started_at)
            .num_microseconds()
            .unwrap_or(0)
            .max(0);
        total_duration_us = total_duration_us.max(offset_us.saturating_add(duration_us));
        spans.push(OtelSpanDto {
            trace_id: row.try_get("trace_id")?,
            span_id: row.try_get("span_id")?,
            parent_span_id: row.try_get("parent_span_id")?,
            service_name: row.try_get("service_name")?,
            span_name: row.try_get("span_name")?,
            started_at,
            offset_us,
            duration_us,
            http_method: row.try_get("http_method")?,
            http_route: row.try_get("http_route")?,
            http_status: row.try_get("http_status")?,
            status_code: row.try_get("status_code")?,
            attributes: row.try_get("attributes")?,
        });
    }

    Ok(ok_json(
        &req_id,
        TraceWaterfallDto {
            trace_id,
            started_at: root_started_at,
            total_duration_us,
            span_count: spans.len(),
            spans,
        },
    ))
}

fn sanitize_bounded_text(raw: &str, fallback: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '\0')
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        return fallback.to_owned();
    }
    cleaned
}

fn sanitize_optional_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|&c| c != '\0')
        .take(max_chars)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn otel_pg_sink_is_nonblocking_and_counts_drops_when_channel_is_full() {
        let sink = OtelPgSink::with_capacity(2);
        let row = OtelSpanRow {
            started_at: Utc::now(),
            trace_id: "a".repeat(32),
            span_id: "b".repeat(16),
            parent_span_id: None,
            workspace_id: Uuid::new_v4(),
            service_name: "control-plane".to_owned(),
            span_name: "http_request".to_owned(),
            http_method: Some("GET".to_owned()),
            http_route: Some("/api/v1/logs/traces".to_owned()),
            http_status: Some(200),
            status_code: "ok".to_owned(),
            duration_us: 1500,
            attributes_json: "{}".to_owned(),
        };
        assert!(sink.try_push_span(row.clone()));
        assert!(sink.try_push_span(row.clone()));
        assert!(!sink.try_push_span(row));
        assert_eq!(sink.dropped_spans_total(), 1);
    }

    #[test]
    fn from_finished_requires_valid_workspace_uuid_and_extracts_http_fields() {
        let ws = Uuid::new_v4();
        let mut attrs = BTreeMap::new();
        attrs.insert("workspace_id".to_owned(), ws.to_string());
        attrs.insert("method".to_owned(), "POST".to_owned());
        attrs.insert("path".to_owned(), "/api/v1/logs/archives/ship".to_owned());
        attrs.insert("http_status".to_owned(), "502".to_owned());
        attrs.insert("request_id".to_owned(), "req-123".to_owned());

        let finished = FinishedSpan {
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            span_id: "0123456789abcdef".to_owned(),
            parent_span_id: None,
            name: "http_request".to_owned(),
            start_unix_nano: 1_700_000_000_000_000_000,
            end_unix_nano: 1_700_000_000_005_000_000,
            attrs,
            error_status: false,
        };
        let row = OtelSpanRow::from_finished(&finished).unwrap();
        assert_eq!(row.workspace_id, ws);
        assert_eq!(row.http_method.as_deref(), Some("POST"));
        assert_eq!(
            row.http_route.as_deref(),
            Some("/api/v1/logs/archives/ship")
        );
        assert_eq!(row.http_status, Some(502));
        assert_eq!(row.status_code, "error");
        assert_eq!(row.duration_us, 5_000);
        assert!(row.attributes_json.contains("req-123"));

        let no_ws = FinishedSpan {
            attrs: BTreeMap::new(),
            ..finished
        };
        assert!(OtelSpanRow::from_finished(&no_ws).is_none());
    }
}
