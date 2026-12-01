#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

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
use control_plane::db::begin_workspace_tx;
use control_plane::error::AppError;
use control_plane::http::middleware::{REST_REQUEST_TIMEOUT, RequestId, apply_rest_timeout_with};
use control_plane::http::ok_json;
use control_plane::http::probes::{
    ReadinessChecks, ReadinessSnapshot, probe_once, spawn_readiness_probe,
};
use control_plane::inventory::RuntimeKind;
use control_plane::{
    AlertSeverity, AppState, IncidentEventPayload, SystemEvent, build_router, build_router_with,
};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config(app_url: &str) -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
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

fn make_real_state(
    app_pool: PgPool,
    app_url: &str,
) -> (AppState, watch::Sender<ReadinessSnapshot>) {
    let (readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
    let state = AppState::try_new(
        app_pool,
        test_config(app_url),
        readiness_rx,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap();
    (state, readiness_tx)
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
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let (state, readiness_tx) = make_real_state(app_pool, &app_url);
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

    // Real probe_once against live PG16 -> 200 ready
    probe_once(&state.pool, &state.tunnel_liveness, &readiness_tx).await;
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
    assert_eq!(body["checks"]["postgres"], "ok");
    assert_eq!(body["stale"], false);

    // >30s old snapshot -> 503 stale: true
    let ok_snap = ReadinessSnapshot {
        status: "ready",
        checks: ReadinessChecks {
            postgres: "ok",
            tunnel_hub: "ok",
        },
        checked_at: Utc::now() - chrono::Duration::seconds(31),
        stale: false,
    };
    readiness_tx.send(ok_snap).unwrap();
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["stale"], true);

    // Real closed PG pool -> postgres: "error", 503
    state.pool.close().await;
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
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("probe-err-{suffix}"), None).await?;
            let (node_id, _) =
                create_test_node(&app_pool, ws, "probe-node-01", RuntimeKind::BareMetal, false)
                    .await?;

            let tiny_pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_millis(50))
                .connect(&app_url)
                .await
                .map_err(|e| format!("connect tiny_pool: {e}"))?;
            let held_conn = tiny_pool
                .acquire()
                .await
                .map_err(|e| format!("hold tiny_pool conn: {e}"))?;

            let (state, _) = make_real_state(app_pool.clone(), &app_url);
            let q_pool = app_pool.clone();
            let t_pool = tiny_pool.clone();
            let rest = Router::new().route(
                "/err/{kind}",
                get(move |Path(kind): Path<String>| {
                    let q_pool = q_pool.clone();
                    let t_pool = t_pool.clone();
                    async move {
                        let err: AppError = match kind.as_str() {
                            "not-found" => {
                                let mut tx = begin_workspace_tx(&q_pool, ws).await?;
                                let sql_err = sqlx::query_scalar::<_, Uuid>(
                                    "SELECT id FROM nodes WHERE id = $1",
                                )
                                .bind(Uuid::new_v4())
                                .fetch_one(&mut *tx)
                                .await
                                .unwrap_err();
                                sql_err.into()
                            }
                            "timeout" => sqlx::query("SELECT 1")
                                .execute(&t_pool)
                                .await
                                .unwrap_err()
                                .into(),
                            "23505" => {
                                let mut tx = begin_workspace_tx(&q_pool, ws).await?;
                                let sql_err = sqlx::query(
                                    "INSERT INTO nodes (id, workspace_id, hostname, agent_token_hash, runtime_kind, status) \
                                     VALUES ($1, $2, $3, $4, 'bare_metal', 'offline')",
                                )
                                .bind(node_id.as_uuid())
                                .bind(ws.as_uuid())
                                .bind("probe-dup")
                                .bind(format!("dup-hash-{suffix}"))
                                .execute(&mut *tx)
                                .await
                                .unwrap_err();
                                sql_err.into()
                            }
                            "23503" => {
                                let mut tx = begin_workspace_tx(&q_pool, ws).await?;
                                let sql_err = sqlx::query(
                                    "INSERT INTO backup_policies (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at, retention_count) \
                                     VALUES ($1, $2, $3, 'fk-test', 'volume_dir', '/var/lib', 'env:W', 'pk', 's3_worm', 's3://b/p', '0 * * * *', now(), 1)",
                                )
                                .bind(Uuid::new_v4())
                                .bind(ws.as_uuid())
                                .bind(Uuid::new_v4())
                                .execute(&mut *tx)
                                .await
                                .unwrap_err();
                                sql_err.into()
                            }
                            "23514" => {
                                let mut tx = begin_workspace_tx(&q_pool, ws).await?;
                                let sql_err = sqlx::query(
                                    "INSERT INTO nodes (id, workspace_id, hostname, agent_token_hash, runtime_kind, status) \
                                     VALUES ($1, $2, 'chk-host', $3, 'invalid_runtime_kind', 'offline')",
                                )
                                .bind(Uuid::new_v4())
                                .bind(ws.as_uuid())
                                .bind(format!("chk-hash-{suffix}"))
                                .execute(&mut *tx)
                                .await
                                .unwrap_err();
                                sql_err.into()
                            }
                            "22P02" => sqlx::query_scalar::<_, Uuid>("SELECT ('not-a-uuid')::uuid")
                                .fetch_one(&q_pool)
                                .await
                                .unwrap_err()
                                .into(),
                            "42501" => sqlx::query("TRUNCATE TABLE audit_events")
                                .execute(&q_pool)
                                .await
                                .unwrap_err()
                                .into(),
                            _ => DomainError::Internal("path /etc/k8s-control/key".into()).into(),
                        };
                        Err::<(), AppError>(err)
                    }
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
                    "nodes_pkey",
                    "backup_policies",
                    "nodes_runtime_kind_check",
                    "audit_events",
                    "TRUNCATE",
                    "SELECT",
                    "/etc/k8s-control",
                    "not-a-uuid",
                ] {
                    assert!(!raw_text.contains(forbidden), "leaked {forbidden} in {raw_text}");
                }
                let json: Value = serde_json::from_str(&raw_text).unwrap();
                assert_eq!(json["error"]["code"], expected_code.as_str());
                assert_eq!(json["error"]["request_id"], req_uuid);
            }

            drop(held_conn);
            tiny_pool.close().await;
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![]),
    )
    .await;
}

#[tokio::test]
async fn middleware_sets_security_headers_request_id_cors_and_stream_exempt_from_timeout() {
    assert_eq!(REST_REQUEST_TIMEOUT, Duration::from_secs(15));
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let (state, _) = make_real_state(app_pool, &app_url);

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
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let (state, readiness_tx) = make_real_state(app_pool, &app_url);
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
        rule_id: Some(RuleId::new_v4()),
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
