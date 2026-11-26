//! Structured logging (`LOG_FORMAT`), Prometheus histograms, and pure-Rust OTLP/HTTP trace export.

pub mod metrics;
pub mod otlp;
mod otlp_http;

pub use metrics::LatencyHistogram;
pub use otlp::{OtlpExporter, OtlpTraceLayer, init_tracing, init_tracing_parts};
