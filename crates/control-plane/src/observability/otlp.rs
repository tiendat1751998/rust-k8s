//! Pure-Rust OTLP/HTTP JSON trace exporter layer (`OTEL_EXPORTER_OTLP_ENDPOINT`) and JSON/text logging setup.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use common::InStreamRedactor;
use common::ssrf::IpCidr;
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
use uuid::Uuid;

use crate::config::{AppConfig, LogFormat};

use super::otlp_http::{OtlpClientCache, send_batch};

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
            tx: self.tx.clone(),
            dropped_spans_total: Arc::clone(&self.dropped_spans_total),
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

/// Non-blocking `tracing_subscriber::Layer` enqueuing closed spans into [`OtlpExporter`].
#[derive(Clone)]
pub struct OtlpTraceLayer {
    tx: mpsc::Sender<OtlpMsg>,
    dropped_spans_total: Arc<AtomicU64>,
}

struct AttrVisitor<'a>(&'a mut BTreeMap<String, String>);

impl Visit for AttrVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn core::fmt::Debug) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            let formatted = InStreamRedactor::redact_str(&format!("{value:?}"));
            self.0.insert(name.to_owned(), formatted);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.0.insert(name.to_owned(), "[REDACTED]".to_owned());
        } else {
            self.0
                .insert(name.to_owned(), InStreamRedactor::redact_str(value));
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
        let (trace_id, parent_span_id) = match span.parent() {
            Some(parent) => parent
                .extensions()
                .get::<ActiveSpanExt>()
                .map(|ext| {
                    let g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
                    (g.trace_id.clone(), Some(g.span_id.clone()))
                })
                .unwrap_or_else(|| (hex::encode(Uuid::now_v7().as_bytes()), None)),
            None => (hex::encode(Uuid::now_v7().as_bytes()), None),
        };
        let span_id = format!("{:016x}", id.into_u64());
        let mut collected = BTreeMap::new();
        attrs.record(&mut AttrVisitor(&mut collected));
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
        if let Some(span) = ctx.span(id)
            && let Some(ext) = span.extensions().get::<ActiveSpanExt>()
        {
            let mut g = ext.0.lock().unwrap_or_else(|p| p.into_inner());
            values.record(&mut AttrVisitor(&mut g.attrs));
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
        if self.tx.try_send(OtlpMsg::Span(finished)).is_err() {
            self.dropped_spans_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Initializes process tracing from explicit filter, log format, and optional OTLP span layer.
pub fn init_tracing_parts(
    log_filter: &str,
    log_format: LogFormat,
    otlp: Option<&OtlpExporter>,
) -> anyhow::Result<()> {
    let filter = EnvFilter::try_new(log_filter)
        .with_context(|| format!("invalid RUST_LOG filter '{log_filter}'"))?;
    let otlp_layer = otlp.map(OtlpExporter::layer);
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
