//! Structured logging (`LOG_FORMAT`), Prometheus histograms, and pure-Rust OTLP/HTTP trace export.

pub mod metrics;
pub mod otlp;
pub mod traces;

pub use metrics::LatencyHistogram;
pub use otlp::{
    OtlpExporter, OtlpTraceLayer, init_tracing, init_tracing_parts,
    init_tracing_parts_with_pg_sink, init_tracing_with_pg_sink,
};
pub use traces::{OTEL_PG_CHANNEL_CAPACITY, OtelPgSink};
