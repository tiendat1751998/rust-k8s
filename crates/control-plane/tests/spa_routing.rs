#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{AppState, EphemeralTokenStore, TunnelHub, build_router};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn make_test_state() -> AppState {
    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
    ])
    .unwrap();
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _event_rx) = broadcast::channel(32);
    let cfg = Arc::new(cfg);
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness: readiness_rx,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: Arc::new(TunnelHub::new()),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
        replica_id: uuid::Uuid::new_v4(),
        draining: Arc::new(AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    }
}

async fn send(app: &Router, method: Method, uri: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn read_body(resp: axum::response::Response) -> Vec<u8> {
    to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

fn assert_security_headers(h: &HeaderMap) {
    assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        h.get(header::REFERRER_POLICY).unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(
        h.get(header::STRICT_TRANSPORT_SECURITY).unwrap(),
        "max-age=31536000; includeSubDomains"
    );
    assert_eq!(
        h.get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    );
    assert_eq!(
        h.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'self'; connect-src 'self' wss:; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
    );
    assert!(!h.get("x-request-id").unwrap().to_str().unwrap().is_empty());
}

fn extract_asset_path(html: &str, attr_prefix: &str, ext: &str) -> String {
    let needle = format!("{attr_prefix}/assets/");
    let start = html
        .find(&needle)
        .unwrap_or_else(|| panic!("missing `{needle}` in embedded index.html: {html}"));
    let rest = &html[start + attr_prefix.len()..];
    let end = rest.find('"').expect("closing quote for asset URL");
    let path = &rest[..end];
    assert!(
        path.starts_with("/assets/") && path.ends_with(ext),
        "bad asset `{path}`"
    );
    path.to_owned()
}

#[tokio::test]
async fn spa_routes_serve_index_html_with_no_cache_and_security_headers() {
    let app = build_router(make_test_state());
    for route in [
        "/",
        "/login",
        "/hosts",
        "/hosts/",
        "/hosts?tab=clusters",
        "/workloads",
        "/logs",
        "/alerts",
        "/backups",
        "/automation",
        "/settings",
        "/nonexistent-ui-route",
    ] {
        let resp = send(&app, Method::GET, route).await;
        assert_eq!(resp.status(), StatusCode::OK, "GET {route}");
        assert_security_headers(resp.headers());
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
        let html = String::from_utf8(read_body(resp).await).unwrap();
        assert!(
            html.contains("<div id=\"app\"></div>"),
            "GET {route} missing #app"
        );
    }

    let head = send(&app, Method::HEAD, "/hosts").await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_security_headers(head.headers());
    assert_eq!(
        head.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        head.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    assert!(read_body(head).await.is_empty());
}

#[tokio::test]
async fn embedded_vite_assets_serve_with_mime_and_immutable_cache() {
    let app = build_router(make_test_state());
    let index = send(&app, Method::GET, "/").await;
    assert_eq!(index.status(), StatusCode::OK);
    let html = String::from_utf8(read_body(index).await).unwrap();
    let js_path = extract_asset_path(&html, "src=\"", ".js");
    let css_path = extract_asset_path(&html, "href=\"", ".css");

    let js_resp = send(&app, Method::GET, &js_path).await;
    assert_eq!(js_resp.status(), StatusCode::OK, "GET {js_path}");
    assert_security_headers(js_resp.headers());
    let js_ct = js_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(js_ct.contains("javascript"), "got `{js_ct}`");
    assert_eq!(
        js_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    let js_body = read_body(js_resp).await;
    assert!(!js_body.is_empty());

    let js_head = send(&app, Method::HEAD, &js_path).await;
    assert_eq!(js_head.status(), StatusCode::OK, "HEAD {js_path}");
    assert_eq!(
        js_head.headers().get(header::CONTENT_TYPE).unwrap(),
        js_ct.as_str()
    );
    assert_eq!(
        js_head.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(
        js_head.headers().get(header::CONTENT_LENGTH).unwrap(),
        js_body.len().to_string().as_str()
    );
    assert!(read_body(js_head).await.is_empty());

    let css_resp = send(&app, Method::GET, &css_path).await;
    assert_eq!(css_resp.status(), StatusCode::OK, "GET {css_path}");
    assert_security_headers(css_resp.headers());
    let css_ct = css_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(css_ct.contains("css"), "got `{css_ct}`");
    assert_eq!(
        css_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert!(!read_body(css_resp).await.is_empty());
}

#[tokio::test]
async fn missing_assets_static_extensions_and_traversal_return_404_not_index_html() {
    let app = build_router(make_test_state());
    for path in [
        "/assets/does-not-exist-999.js",
        "/assets/missing.css",
        "/missing-bundle.js",
        "/assets/",
        "/assets/../index.html",
        "/assets/%2e%2e/index.html",
        "/assets/foo%5cbar.js",
    ] {
        let resp = send(&app, Method::GET, path).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "GET {path}");
        assert_security_headers(resp.headers());
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let text = String::from_utf8_lossy(&read_body(resp).await).into_owned();
        assert!(
            !text.contains("<div id=\"app\"></div>"),
            "GET {path} leaked HTML"
        );
    }
}

#[tokio::test]
async fn reserved_api_ws_prefixes_and_non_get_methods_return_404_json_envelope() {
    let app = build_router(make_test_state());
    for (method, path) in [
        (Method::GET, "/api/v1/nonexistent"),
        (Method::GET, "/api/unknown"),
        (Method::GET, "/api"),
        (Method::GET, "/ws/nonexistent"),
        (Method::GET, "/ws"),
        (Method::POST, "/hosts"),
        (Method::POST, "/api/v1/nonexistent"),
    ] {
        let resp = send(&app, method.clone(), path).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
        assert_security_headers(resp.headers());
        let req_id = resp
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let raw = String::from_utf8(read_body(resp).await).unwrap();
        assert!(!raw.contains("<div id=\"app\"></div>"));
        let json: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(json["error"]["code"], "NOT_FOUND", "{method} {path}");
        assert_eq!(json["error"]["request_id"], req_id, "{method} {path}");
    }
}

#[tokio::test]
async fn probes_and_metrics_remain_unaffected_by_spa_fallback() {
    let app = build_router(make_test_state());

    let healthz = send(&app, Method::GET, "/healthz").await;
    assert_eq!(healthz.status(), StatusCode::OK);
    let health_json: Value = serde_json::from_slice(&read_body(healthz).await).unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "control-plane");

    let unauthed_metrics = send(&app, Method::GET, "/metrics").await;
    assert_eq!(unauthed_metrics.status(), StatusCode::UNAUTHORIZED);

    let metrics = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .header(
                    header::AUTHORIZATION,
                    "Bearer test-metrics-scrape-token-32bytes!",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(read_body(metrics).await).unwrap();
    assert!(metrics_text.contains("control_plane_up 1"));

    let bad_method = send(&app, Method::POST, "/healthz").await;
    assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);
}
