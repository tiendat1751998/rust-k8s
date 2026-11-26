#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Path;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use axum::routing::get;
use chrono::Utc;
use common::{DomainError, ErrorCode, IncidentId, NodeId, RuleId, WorkspaceId};
use control_plane::config::AppConfig;
use control_plane::error::AppError;
use control_plane::http::middleware::{REST_REQUEST_TIMEOUT, RequestId, apply_rest_timeout_with};
use control_plane::http::ok_json;
use control_plane::http::probes::{
    ReadinessChecks, ReadinessSnapshot, probe_once, spawn_readiness_probe,
};
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{
    AlertSeverity, AppState, EphemeralTokenStore, IncidentEventPayload, SystemEvent, TunnelHub,
    build_router, build_router_with,
};
use serde_json::Value;
use sqlx::error::{DatabaseError, ErrorKind};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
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
    Arc::new(cfg)
}

fn make_test_state() -> (AppState, watch::Sender<ReadinessSnapshot>) {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _event_rx) = broadcast::channel(32);
    let cfg = test_config();
    let state = AppState {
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
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    };
    (state, readiness_tx)
}

#[derive(Debug)]
struct MockPgDatabaseError {
    code: &'static str,
    message: &'static str,
}

impl fmt::Display for MockPgDatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}
impl StdError for MockPgDatabaseError {}

impl DatabaseError for MockPgDatabaseError {
    fn message(&self) -> &str {
        self.message
    }
    fn code(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.code))
    }
    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> ErrorKind {
        match self.code {
            "23505" => ErrorKind::UniqueViolation,
            "23503" => ErrorKind::ForeignKeyViolation,
            "23514" => ErrorKind::CheckViolation,
            _ => ErrorKind::Other,
        }
    }
}

async fn send_get(app: &Router, uri: &str) -> axum::response::Response {
    app.clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn read_body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let res = send_get(app, uri).await;
    let status = res.status();
    let body = serde_json::from_str(&read_body_text(res).await).unwrap();
    (status, body)
}

fn assert_security_headers(h: &HeaderMap) {
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        h.get("referrer-policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(
        h.get("strict-transport-security").unwrap(),
        "max-age=31536000; includeSubDomains"
    );
    assert_eq!(
        h.get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    );
    assert_eq!(
        h.get("content-security-policy").unwrap(),
        "default-src 'self'; connect-src 'self' wss:; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
    );
}

#[tokio::test]
async fn healthz_and_readyz_probe_state_transitions_and_stale_detection() {
    let (state, readiness_tx) = make_test_state();
    let app = build_router(state.clone());

    let (status, body) = get_json(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "control-plane");
    assert_eq!(body["version"], "0.1.0");

    // Initially 503 before first probe tick
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["checks"]["postgres"], "unknown");
    assert_eq!(body["stale"], false);

    // Healthy snapshot -> 200 without per-request DB SQL (lazy closed port 1)
    let ok_snap = ReadinessSnapshot {
        status: "ready",
        checks: ReadinessChecks {
            postgres: "ok",
            tunnel_hub: "ok",
        },
        checked_at: Utc::now(),
        stale: false,
    };
    readiness_tx.send(ok_snap.clone()).unwrap();
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
    assert_eq!(body["checks"]["postgres"], "ok");
    assert_eq!(body["stale"], false);

    // >30s old snapshot -> 503 stale: true
    readiness_tx
        .send(ReadinessSnapshot {
            checked_at: Utc::now() - chrono::Duration::seconds(31),
            ..ok_snap
        })
        .unwrap();
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["stale"], true);

    // Real probe_once against unreachable PG -> postgres: "error", 503
    probe_once(&state.pool, &state.tunnel_liveness, &readiness_tx).await;
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["checks"]["postgres"], "error");
    assert_eq!(body["stale"], false);

    // /metrics Prometheus exposition (fail-closed without Bearer token, 200 with Bearer token)
    assert_eq!(
        send_get(&app, "/metrics").await.status(),
        StatusCode::UNAUTHORIZED
    );
    let metrics_req = Request::builder()
        .uri("/metrics")
        .header(
            header::AUTHORIZATION,
            "Bearer test-metrics-scrape-token-32bytes!",
        )
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(metrics_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/plain"));
    let text = read_body_text(res).await;
    assert!(text.contains("control_plane_up 1"));
    assert!(text.contains("control_plane_http_requests_total"));
}

#[tokio::test]
async fn app_error_maps_sqlx_and_domain_variants_without_leaking_sql_or_paths() {
    let (state, _) = make_test_state();
    let rest = Router::new().route(
        "/err/{kind}",
        get(|Path(kind): Path<String>| async move {
            let db = |code: &'static str, message: &'static str| -> AppError {
                sqlx::Error::Database(Box::new(MockPgDatabaseError { code, message })).into()
            };
            let err = match kind.as_str() {
                "not-found" => sqlx::Error::RowNotFound.into(),
                "timeout" => sqlx::Error::PoolTimedOut.into(),
                "23505" => db("23505", "duplicate key violates \"users_email_key\""),
                "23503" => db("23503", "insert on table nodes violates fk"),
                "23514" => db("23514", "relation alert_rules violates check"),
                "22P02" => db("22P02", "invalid input syntax for uuid"),
                "42501" => db(
                    "42501",
                    "SELECT * FROM users WHERE /etc/k8s-control/secrets.env",
                ),
                _ => DomainError::Internal("path /etc/k8s-control/key".into()).into(),
            };
            Err::<(), AppError>(err)
        }),
    );

    let app = build_router_with(state, rest, Router::new());
    let req_uuid = Uuid::now_v7().to_string();
    let cases = [
        ("/err/not-found", StatusCode::NOT_FOUND, ErrorCode::NotFound),
        (
            "/err/timeout",
            StatusCode::GATEWAY_TIMEOUT,
            ErrorCode::UpstreamTimeout,
        ),
        ("/err/23505", StatusCode::CONFLICT, ErrorCode::Conflict),
        (
            "/err/23503",
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidInput,
        ),
        (
            "/err/23514",
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidInput,
        ),
        (
            "/err/22P02",
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidInput,
        ),
        (
            "/err/42501",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
        ),
        (
            "/err/internal",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
        ),
    ];

    for (path, expected_status, expected_code) in cases {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("x-request-id", &req_uuid)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), expected_status, "path {path}");
        assert_security_headers(res.headers());
        assert_eq!(res.headers().get("x-request-id").unwrap(), &req_uuid);
        let raw_text = read_body_text(res).await;
        for forbidden in [
            "users_email_key",
            "SELECT",
            "/etc/k8s-control",
            "alert_rules",
        ] {
            assert!(!raw_text.contains(forbidden), "leaked {forbidden}");
        }
        let json: Value = serde_json::from_str(&raw_text).unwrap();
        assert_eq!(json["error"]["code"], expected_code.as_str());
        assert_eq!(json["error"]["request_id"], req_uuid);
    }
}

#[tokio::test]
async fn middleware_sets_security_headers_request_id_cors_and_stream_exempt_from_timeout() {
    assert_eq!(REST_REQUEST_TIMEOUT, Duration::from_secs(15));
    let (state, _) = make_test_state();

    let slow_rest = apply_rest_timeout_with(
        Router::new().route(
            "/api/v1/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                "too late"
            }),
        ),
        Duration::from_millis(30),
    );
    let stream_routes =
        Router::new()
            .route(
                "/api/v1/logs/stream",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    "stream-ok"
                }),
            )
            .route(
                "/api/v1/envelope",
                get(|req_id: RequestId| async move {
                    ok_json(&req_id, serde_json::json!({ "ok": true }))
                }),
            );

    let app = build_router_with(state, slow_rest, stream_routes);

    let valid_id = Uuid::new_v4().to_string();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/envelope")
                .header("x-request-id", &valid_id)
                .header(header::ORIGIN, "https://console.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_security_headers(res.headers());
    assert_eq!(res.headers().get("x-request-id").unwrap(), &valid_id);
    assert_eq!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://console.example.com"
    );
    assert_eq!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );
    let env_json: Value = serde_json::from_str(&read_body_text(res).await).unwrap();
    assert_eq!(env_json["data"]["ok"], true);
    assert_eq!(env_json["meta"]["request_id"], valid_id);

    // Invalid X-Request-Id replaced & disallowed CORS origin omitted on preflight
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/healthz")
                .header(
                    HeaderName::from_static("x-request-id"),
                    HeaderValue::from_static("not-a-valid-uuid"),
                )
                .header(header::ORIGIN, "https://evil.example.net")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_security_headers(res.headers());
    let generated = res.headers().get("x-request-id").unwrap().to_str().unwrap();
    assert!(Uuid::parse_str(generated).is_ok());
    assert!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    let timed_out = send_get(&app, "/api/v1/slow").await;
    assert_eq!(timed_out.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_security_headers(timed_out.headers());
    let timeout_json: Value = serde_json::from_str(&read_body_text(timed_out).await).unwrap();
    assert_eq!(timeout_json["error"]["code"], "UPSTREAM_TIMEOUT");

    let not_found = send_get(&app, "/api/v1/does-not-exist").await;
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert_security_headers(not_found.headers());
    assert!(not_found.headers().get("x-request-id").is_some());

    let streamed = send_get(&app, "/api/v1/logs/stream").await;
    assert_eq!(streamed.status(), StatusCode::OK);
}

#[tokio::test]
async fn readiness_probe_and_server_shut_down_cleanly_on_cancellation_token() {
    let (state, readiness_tx) = make_test_state();
    let shutdown = state.shutdown.clone();
    let probe_handle = spawn_readiness_probe(
        state.pool.clone(),
        state.tunnel_liveness.clone(),
        readiness_tx,
        shutdown.child_token(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_shutdown = shutdown.child_token();
    let server_app = build_router(state.clone());
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, server_app)
            .with_graceful_shutdown(server_shutdown.cancelled_owned())
            .await
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let probe_req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    stream.write_all(probe_req).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.contains("\"service\":\"control-plane\""));

    let mut rx = state.event_tx.subscribe();
    let incident = SystemEvent::IncidentFired(IncidentEventPayload {
        workspace_id: WorkspaceId::new_v4(),
        incident_id: IncidentId::new_v4(),
        rule_id: RuleId::new_v4(),
        node_id: Some(NodeId::new_v4()),
        severity: AlertSeverity::Critical,
        fingerprint: "fp-1".to_owned(),
    });
    state.event_tx.send(incident.clone()).unwrap();
    assert_eq!(rx.recv().await.unwrap(), incident);

    shutdown.cancel();
    let (probe_res, server_res) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(probe_handle, server_handle)
    })
    .await
    .expect("graceful shutdown timed out");
    probe_res.unwrap();
    server_res.unwrap().unwrap();
}
