//! Pure-Rust OTLP/HTTP JSON trace exporter layer (`OTEL_EXPORTER_OTLP_ENDPOINT`) and JSON/text logging setup.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use common::InStreamRedactor;
use common::ssrf::IpCidr;
#[cfg(not(any(test, feature = "test-support")))]
use common::ssrf::is_ssrf_blocked_ip;
#[cfg(any(test, feature = "test-support"))]
use common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test;
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};
use url::Url;
use uuid::Uuid;

use super::traces::{OtelPgMsg, OtelPgSink, OtelSpanRow};
use crate::config::{AppConfig, LogFormat};

const OTLP_CHANNEL_CAPACITY: usize = 1024;
const OTLP_BATCH_SIZE: usize = 64;
const OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const OTLP_SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

enum OtlpMsg {
    Span(FinishedSpan),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone, Debug)]
struct ActiveSpanData {
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    name: String,
    start_unix_nano: u128,
    attrs: BTreeMap<String, String>,
    error_status: bool,
}

struct ActiveSpanExt(Mutex<ActiveSpanData>);

#[derive(Clone, Debug)]
pub(super) struct FinishedSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_unix_nano: u128,
    pub end_unix_nano: u128,
    pub attrs: BTreeMap<String, String>,
    pub error_status: bool,
}

/// Pure-Rust non-blocking OTLP/HTTP JSON trace exporter backed by a bounded queue (`cap=1024`).
#[derive(Debug)]
pub struct OtlpExporter {
    endpoint: String,
    allow_private_cidrs: Vec<IpCidr>,
    tx: mpsc::Sender<OtlpMsg>,
    rx: Mutex<Option<mpsc::Receiver<OtlpMsg>>>,
    dropped_spans_total: Arc<AtomicU64>,
    exported_batches_total: Arc<AtomicU64>,
    client_builds_total: Arc<AtomicU64>,
}

impl OtlpExporter {
    pub fn new(endpoint: String) -> Self {
        Self::with_config(endpoint, Vec::new())
    }

    pub fn with_config(endpoint: String, allow_private_cidrs: Vec<IpCidr>) -> Self {
        let (tx, rx) = mpsc::channel(OTLP_CHANNEL_CAPACITY);
        Self {
            endpoint: normalize_traces_url(&endpoint),
            allow_private_cidrs,
            tx,
            rx: Mutex::new(Some(rx)),
            dropped_spans_total: Arc::new(AtomicU64::new(0)),
            exported_batches_total: Arc::new(AtomicU64::new(0)),
            client_builds_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn layer(&self) -> OtlpTraceLayer {
        OtlpTraceLayer {
            tx: Some(self.tx.clone()),
            dropped_spans_total: Some(Arc::clone(&self.dropped_spans_total)),
            pg_tx: None,
            pg_dropped_spans_total: None,
        }
    }

    pub fn dropped_spans_total(&self) -> u64 {
        self.dropped_spans_total.load(Ordering::Relaxed)
    }

    pub fn exported_batches_total(&self) -> u64 {
        self.exported_batches_total.load(Ordering::Relaxed)
    }

    pub fn client_builds_total(&self) -> u64 {
        self.client_builds_total.load(Ordering::Relaxed)
    }

    /// Spawns the background OTLP/HTTP JSON batch exporter worker listening to `CancellationToken`.
    pub fn spawn_worker(&self, shutdown: CancellationToken) -> Option<JoinHandle<()>> {
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()?;
        let endpoint = self.endpoint.clone();
        let allow_private = self.allow_private_cidrs.clone();
        let exported = Arc::clone(&self.exported_batches_total);
        let builds = Arc::clone(&self.client_builds_total);
        Some(tokio::spawn(run_otlp_worker(
            endpoint,
            allow_private,
            rx,
            exported,
            builds,
            shutdown,
        )))
    }

    /// Deterministically flushes pending spans in the OTLP worker queue before shutdown (`<= 3s`).
    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if tokio::time::timeout(
            OTLP_SHUTDOWN_FLUSH_TIMEOUT,
            self.tx.send(OtlpMsg::Flush(ack_tx)),
        )
        .await
        .is_err()
        {
            return;
        }
        if tokio::time::timeout(OTLP_SHUTDOWN_FLUSH_TIMEOUT, ack_rx)
            .await
            .is_err()
        {
            tracing::debug!("OTLP flush acknowledgement timed out during shutdown");
        }
    }
}

/// Non-blocking `tracing_subscriber::Layer` enqueuing closed spans into [`OtlpExporter`] and/or [`OtelPgSink`].
#[derive(Clone)]
pub struct OtlpTraceLayer {
    tx: Option<mpsc::Sender<OtlpMsg>>,
    dropped_spans_total: Option<Arc<AtomicU64>>,
    pg_tx: Option<mpsc::Sender<OtelPgMsg>>,
    pg_dropped_spans_total: Option<Arc<AtomicU64>>,
}

impl OtlpTraceLayer {
    pub fn with_pg_sink(mut self, pg_sink: &OtelPgSink) -> Self {
        self.pg_tx = Some(pg_sink.sender());
        self.pg_dropped_spans_total = Some(pg_sink.dropped_counter());
        self
    }
}

pub(super) fn build_pg_only_trace_layer(pg_sink: &OtelPgSink) -> OtlpTraceLayer {
    OtlpTraceLayer {
        tx: None,
        dropped_spans_total: None,
        pg_tx: Some(pg_sink.sender()),
        pg_dropped_spans_total: Some(pg_sink.dropped_counter()),
    }
}

pub(super) fn build_trace_layer(
    otlp: Option<&OtlpExporter>,
    pg_sink: Option<&OtelPgSink>,
) -> Option<OtlpTraceLayer> {
    match (otlp, pg_sink) {
        (Some(exp), Some(pg)) => Some(exp.layer().with_pg_sink(pg)),
        (Some(exp), None) => Some(exp.layer()),
        (None, Some(pg)) => Some(pg.layer()),
        (None, None) => None,
    }
}

struct AttrVisitor<'a>(&'a mut BTreeMap<String, String>);

impl Visit for AttrVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn core::fmt::Debug) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            let formatted = InStreamRedactor::redact_str(&format!("{value:?}")).replace('\0', "");
            self.0.insert(name.to_owned(), formatted);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            self.0.insert(
                name.to_owned(),
                InStreamRedactor::redact_str(value).replace('\0', ""),
            );
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            self.0.insert(name.to_owned(), value.to_string());
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            self.0.insert(name.to_owned(), value.to_string());
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            self.0.insert(name.to_owned(), value.to_string());
        }
    }
}

fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("key")
        || lower.contains("credential")
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("dsn")
}

impl<S> Layer<S> for OtlpTraceLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let (trace_id, parent_span_id, inherited_ws) = match span.parent() {
            Some(parent) => parent
                .extensions()
                .get::<ActiveSpanExt>()
                .map(|ext| {
                    let g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
                    (
                        g.trace_id.clone(),
                        Some(g.span_id.clone()),
                        g.attrs.get("workspace_id").cloned(),
                    )
                })
                .unwrap_or_else(|| (hex::encode(Uuid::now_v7().as_bytes()), None, None)),
            None => (hex::encode(Uuid::now_v7().as_bytes()), None, None),
        };
        let span_id = format!("{:016x}", id.into_u64());
        let mut collected = BTreeMap::new();
        attrs.record(&mut AttrVisitor(&mut collected));
        if !collected.contains_key("workspace_id")
            && let Some(ws) = inherited_ws
        {
            collected.insert("workspace_id".to_owned(), ws);
        }
        let data = ActiveSpanData {
            trace_id,
            span_id,
            parent_span_id,
            name: span.metadata().name().to_owned(),
            start_unix_nano: now_unix_nanos(),
            attrs: collected,
            error_status: false,
        };
        span.extensions_mut()
            .insert(ActiveSpanExt(Mutex::new(data)));
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let recorded_ws = {
            let exts = span.extensions();
            let Some(ext) = exts.get::<ActiveSpanExt>() else {
                return;
            };
            let mut g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
            let had_ws = g.attrs.contains_key("workspace_id");
            values.record(&mut AttrVisitor(&mut g.attrs));
            if !had_ws {
                g.attrs.get("workspace_id").cloned()
            } else {
                None
            }
        };
        if let Some(ws) = recorded_ws {
            let mut next_parent = span.parent();
            while let Some(parent) = next_parent {
                if let Some(ext) = parent.extensions().get::<ActiveSpanExt>() {
                    let mut pg = ext.0.lock().unwrap_or_else(|p| p.into_inner());
                    pg.attrs
                        .entry("workspace_id".to_owned())
                        .or_insert_with(|| ws.clone());
                }
                next_parent = parent.parent();
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if *event.metadata().level() == tracing::Level::ERROR
            && let Some(span) = ctx.lookup_current()
            && let Some(ext) = span.extensions().get::<ActiveSpanExt>()
        {
            let mut g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
            g.error_status = true;
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let finished = {
            let exts = span.extensions();
            let Some(ext) = exts.get::<ActiveSpanExt>() else {
                return;
            };
            let g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
            FinishedSpan {
                trace_id: g.trace_id.clone(),
                span_id: g.span_id.clone(),
                parent_span_id: g.parent_span_id.clone(),
                name: g.name.clone(),
                start_unix_nano: g.start_unix_nano,
                end_unix_nano: now_unix_nanos(),
                attrs: g.attrs.clone(),
                error_status: g.error_status,
            }
        };
        if let Some(ref pg_tx) = self.pg_tx
            && let Some(row) = OtelSpanRow::from_finished(&finished)
            && pg_tx.try_send(OtelPgMsg::Span(Box::new(row))).is_err()
            && let Some(ref counter) = self.pg_dropped_spans_total
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ref tx) = self.tx
            && tx.try_send(OtlpMsg::Span(finished)).is_err()
            && let Some(ref counter) = self.dropped_spans_total
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Initializes process tracing from explicit filter, log format, and optional OTLP span layer.
pub fn init_tracing_parts(
    log_filter: &str,
    log_format: LogFormat,
    otlp: Option<&OtlpExporter>,
) -> anyhow::Result<()> {
    init_tracing_parts_with_pg_sink(log_filter, log_format, otlp, None)
}

/// Initializes process tracing with optional OTLP HTTP exporter and optional PG16 trace sink.
pub fn init_tracing_parts_with_pg_sink(
    log_filter: &str,
    log_format: LogFormat,
    otlp: Option<&OtlpExporter>,
    pg_sink: Option<&OtelPgSink>,
) -> anyhow::Result<()> {
    let filter = EnvFilter::try_new(log_filter)
        .with_context(|| format!("invalid RUST_LOG filter '{log_filter}'"))?;
    let otlp_layer = build_trace_layer(otlp, pg_sink);
    let init_res = match log_format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(filter)
            .with(otlp_layer)
            .with(tracing_subscriber::fmt::layer())
            .try_init(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(otlp_layer)
            .with(tracing_subscriber::fmt::layer().json())
            .try_init(),
    };
    if let Err(err) = init_res {
        tracing::debug!(error = %err, "tracing subscriber already initialized");
    }
    Ok(())
}

/// Initializes process tracing supporting `LOG_FORMAT=text|json` and optional OTLP span layer.
pub fn init_tracing(config: &AppConfig, otlp: Option<&OtlpExporter>) -> anyhow::Result<()> {
    init_tracing_parts(&config.log_filter, config.observability.log_format, otlp)
}

/// Initializes process tracing supporting `LOG_FORMAT=text|json`, optional OTLP exporter, and PG16 span sink.
pub fn init_tracing_with_pg_sink(
    config: &AppConfig,
    otlp: Option<&OtlpExporter>,
    pg_sink: Option<&OtelPgSink>,
) -> anyhow::Result<()> {
    init_tracing_parts_with_pg_sink(
        &config.log_filter,
        config.observability.log_format,
        otlp,
        pg_sink,
    )
}

fn normalize_traces_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

async fn run_otlp_worker(
    endpoint: String,
    allow_private_cidrs: Vec<IpCidr>,
    mut rx: mpsc::Receiver<OtlpMsg>,
    exported: Arc<AtomicU64>,
    client_builds_total: Arc<AtomicU64>,
    shutdown: CancellationToken,
) {
    let mut batch: Vec<FinishedSpan> = Vec::with_capacity(OTLP_BATCH_SIZE);
    let mut cache = OtlpClientCache::default();
    let mut tick = tokio::time::interval(OTLP_FLUSH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        OtlpMsg::Span(s) => {
                            batch.push(s);
                            if batch.len() >= OTLP_BATCH_SIZE {
                                send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                            }
                        }
                        OtlpMsg::Flush(ack) => {
                            send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                            client_builds_total.store(cache.client_builds, Ordering::Relaxed);
                            if ack.send(()).is_err() {
                                tracing::debug!("OTLP flush caller dropped before ack");
                            }
                        }
                    }
                }
                send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                client_builds_total.store(cache.client_builds, Ordering::Relaxed);
                break;
            }
            maybe_msg = rx.recv() => {
                match maybe_msg {
                    Some(OtlpMsg::Span(s)) => {
                        batch.push(s);
                        if batch.len() >= OTLP_BATCH_SIZE {
                            send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                            client_builds_total.store(cache.client_builds, Ordering::Relaxed);
                        }
                    }
                    Some(OtlpMsg::Flush(ack)) => {
                        while let Ok(OtlpMsg::Span(s)) = rx.try_recv() {
                            batch.push(s);
                            if batch.len() >= OTLP_BATCH_SIZE {
                                send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                            }
                        }
                        send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                        client_builds_total.store(cache.client_builds, Ordering::Relaxed);
                        if ack.send(()).is_err() {
                            tracing::debug!("OTLP flush caller dropped before ack");
                        }
                    }
                    None => {
                        send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                        client_builds_total.store(cache.client_builds, Ordering::Relaxed);
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                send_batch(&endpoint, &allow_private_cidrs, &mut cache, &mut batch, &exported).await;
                client_builds_total.store(cache.client_builds, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn init_tracing_parts_rejects_invalid_rust_log_filter() {
        let err = init_tracing_parts("invalid[directive", LogFormat::Text, None).unwrap_err();
        assert!(err.to_string().contains("invalid RUST_LOG filter"));
    }
}

const OTLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const OTLP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_CLIENT_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct OtlpClientCache {
    cached: Option<(reqwest::Client, Instant)>,
    client_builds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportTraceRequest<'a> {
    resource_spans: [ResourceSpans<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans<'a> {
    resource: OtlpResource<'a>,
    scope_spans: [ScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct OtlpResource<'a> {
    attributes: [OtlpAttr<'a>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeSpans<'a> {
    scope: OtlpScope<'a>,
    spans: Vec<OtlpSpan>,
}

#[derive(Serialize)]
struct OtlpScope<'a> {
    name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpSpan {
    trace_id: String,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    name: String,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: Vec<OwnedOtlpAttr>,
    status: OtlpStatus,
}

#[derive(Serialize)]
struct OtlpStatus {
    code: u8,
}

#[derive(Serialize)]
struct OtlpAttr<'a> {
    key: &'a str,
    value: OtlpAnyVal<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpAnyVal<'a> {
    string_value: &'a str,
}

#[derive(Serialize)]
struct OwnedOtlpAttr {
    key: String,
    value: OwnedOtlpAnyVal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnedOtlpAnyVal {
    string_value: String,
}

async fn send_batch(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
    client_cache: &mut OtlpClientCache,
    batch: &mut Vec<FinishedSpan>,
    exported: &AtomicU64,
) {
    if batch.is_empty() {
        return;
    }
    let spans: Vec<OtlpSpan> = batch
        .drain(..)
        .map(|s| OtlpSpan {
            trace_id: s.trace_id,
            span_id: s.span_id,
            parent_span_id: s.parent_span_id,
            name: s.name,
            kind: 2,
            start_time_unix_nano: s.start_unix_nano.to_string(),
            end_time_unix_nano: s.end_unix_nano.max(s.start_unix_nano).to_string(),
            attributes: s
                .attrs
                .into_iter()
                .map(|(k, v)| OwnedOtlpAttr {
                    key: k,
                    value: OwnedOtlpAnyVal { string_value: v },
                })
                .collect(),
            status: OtlpStatus {
                code: if s.error_status { 2 } else { 1 },
            },
        })
        .collect();

    let payload = ExportTraceRequest {
        resource_spans: [ResourceSpans {
            resource: OtlpResource {
                attributes: [
                    OtlpAttr {
                        key: "service.name",
                        value: OtlpAnyVal {
                            string_value: "control-plane",
                        },
                    },
                    OtlpAttr {
                        key: "service.version",
                        value: OtlpAnyVal {
                            string_value: env!("CARGO_PKG_VERSION"),
                        },
                    },
                ],
            },
            scope_spans: [ScopeSpans {
                scope: OtlpScope {
                    name: "k8sagents.control_plane",
                },
                spans,
            }],
        }],
    };

    let client = match get_or_build_otlp_client(endpoint, allow_private_cidrs, client_cache).await {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(error = %err, "OTLP SSRF/DNS check blocked batch export");
            return;
        }
    };
    match client
        .post(endpoint)
        .header("content-type", "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            exported.fetch_add(1, Ordering::Relaxed);
        }
        Ok(resp) => {
            tracing::debug!(status = %resp.status(), "OTLP trace export returned non-2xx");
        }
        Err(err) => {
            client_cache.cached = None;
            tracing::debug!(error = %err, "OTLP trace export request failed");
        }
    }
}

async fn get_or_build_otlp_client(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
    cache: &mut OtlpClientCache,
) -> Result<reqwest::Client, String> {
    if let Some((ref client, expires_at)) = cache.cached
        && Instant::now() < expires_at
    {
        return Ok(client.clone());
    }
    let client = build_pinned_otlp_client(endpoint, allow_private_cidrs).await?;
    cache.client_builds = cache.client_builds.saturating_add(1);
    cache.cached = Some((client.clone(), Instant::now() + OTLP_CLIENT_CACHE_TTL));
    Ok(client)
}

async fn build_pinned_otlp_client(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
) -> Result<reqwest::Client, String> {
    let parsed = Url::parse(endpoint).map_err(|e| format!("invalid OTLP URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "OTLP URL missing host".to_owned())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "OTLP URL missing port".to_owned())?;
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err("OTLP endpoint resolved zero addresses".to_owned());
    }
    for addr in &resolved {
        #[cfg(any(test, feature = "test-support"))]
        let blocked = is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), allow_private_cidrs);
        #[cfg(not(any(test, feature = "test-support")))]
        let blocked = is_ssrf_blocked_ip(addr.ip(), allow_private_cidrs);
        if blocked {
            return Err(format!(
                "OTLP endpoint DNS resolution hit SSRF-blocked IP {}",
                addr.ip()
            ));
        }
    }

    reqwest::Client::builder()
        .resolve_to_addrs(&host, &resolved)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(OTLP_CONNECT_TIMEOUT)
        .timeout(OTLP_REQUEST_TIMEOUT)
        .build()
        .map_err(|e| format!("building OTLP HTTP client failed: {e}"))
}
