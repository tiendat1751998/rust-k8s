#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use common::ErrorCode;
use control_plane::config::{AppConfig, LogFormat};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::derive_tunnel_url_checked;
use control_plane::{AppState, OtlpExporter, build_router};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;

#[tokio::test]
async fn otlp_batch_flush_json_log_enriched_metrics_and_strict_tunnel_url() {
    #[derive(Clone, Default)]
    struct OtlpSink(Arc<Mutex<Vec<Value>>>);
    async fn recv_traces(AxumState(sink): AxumState<OtlpSink>, Json(v): Json<Value>) -> StatusCode {
        sink.0.lock().unwrap().push(v);
        StatusCode::OK
    }

    let sink = OtlpSink::default();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_addr = l.local_addr().unwrap();
    let otlp_stop = CancellationToken::new();
    let otlp_tok = otlp_stop.child_token();
    let otlp_app = Router::new()
        .route("/v1/traces", post(recv_traces))
        .with_state(sink.clone());
    tokio::spawn(async move {
        let _ = axum::serve(l, otlp_app)
            .with_graceful_shutdown(otlp_tok.cancelled_owned())
            .await;
    });

    let cfg = Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:1/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("METRICS_PUBLIC_ALLOW", "true"),
            ("LOG_FORMAT", "json"),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                &format!("http://{otlp_addr}"),
            ),
        ])
        .unwrap(),
    );
    assert_eq!(cfg.observability.log_format, LogFormat::Json);

    let exporter = Arc::new(OtlpExporter::new(format!("http://{otlp_addr}")));
    let worker_stop = CancellationToken::new();
    let worker_h = exporter.spawn_worker(worker_stop.child_token()).unwrap();
    let sub = tracing_subscriber::registry().with(exporter.layer());
    tracing::subscriber::with_default(sub, || {
        let s = tracing::info_span!(
            "wave14b_otlp_test_span",
            api_token = "secret123",
            target = "node-1"
        );
        let _g = s.enter();
        tracing::info!("span active");
    });
    exporter.flush().await;
    assert_eq!(exporter.exported_batches_total(), 1);
    {
        let captured = sink.0.lock().unwrap();
        let span_json = &captured[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span_json["name"], "wave14b_otlp_test_span");
        let attrs_str = span_json["attributes"].to_string();
        assert!(
            !attrs_str.contains("secret123"),
            "sensitive attr must be redacted"
        );
    }
    worker_stop.cancel();
    let _ = worker_h.await;
    otlp_stop.cancel();

    // Enriched /metrics endpoint (pool_size, pool_idle, telemetry_ingest_dropped_total, latency histograms)
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, rx) = watch::channel(ReadinessSnapshot::initial());
    let state = AppState::try_new_with_otlp(
        pool,
        cfg,
        rx,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        CancellationToken::new(),
        None,
    )
    .unwrap();
    let app = build_router(state);
    let l_m = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_m = l_m.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l_m, app).await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let _ = http
        .get(format!("http://{addr_m}/healthz"))
        .send()
        .await
        .unwrap();
    let metrics_text = http
        .get(format!("http://{addr_m}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected in [
        "control_plane_db_pool_size",
        "control_plane_db_pool_idle",
        "control_plane_telemetry_ingest_dropped_total",
        "control_plane_http_request_duration_seconds_bucket{le=\"0.005\"}",
        "control_plane_tunnel_rpc_duration_seconds_bucket{le=\"+Inf\"}",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric '{expected}' in:\n{metrics_text}"
        );
    }

    // Strict derive_tunnel_url_checked refuses unset URL and insecure http:// outside test-support
    let hdrs = HeaderMap::new();
    assert_eq!(
        derive_tunnel_url_checked(None, &hdrs, false)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        derive_tunnel_url_checked(Some("http://cp.example.com"), &hdrs, false)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        derive_tunnel_url_checked(Some("https://cp.example.com:8443"), &hdrs, false).unwrap(),
        "wss://cp.example.com:8443/api/v1/agents/tunnel"
    );
}
