#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use common::{NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::auth::WsScope;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::totp::encrypt_totp_with_cipher;
use control_plane::build_router;
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use totp_rs::TOTP;
use tower::ServiceExt;
use uuid::Uuid;

pub fn test_config() -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap(),
    )
}

pub async fn api_json(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws);
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let payload = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(payload).unwrap()).await.unwrap();
    let st = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

pub async fn insert_user_with_totp(
    pool: &PgPool,
    state: &AppState,
    uid: UserId,
    email: &str,
    secret_raw: &[u8],
) -> Result<(), String> {
    let sealed = encrypt_totp_with_cipher(&state.crypto, uid, secret_raw)
        .await
        .map_err(|e| format!("encrypt totp: {e:?}"))?;
    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash, totp_secret_enc, totp_key_version, totp_enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, true)",
    )
    .bind(uid.as_uuid())
    .bind(email)
    .bind(format!("User-{uid}"))
    .bind("$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    .bind(sealed.ciphertext)
    .bind(sealed.key_version)
    .execute(pool)
    .await
    .map_err(|e| format!("insert user: {e}"))?;
    Ok(())
}

pub async fn add_ws_member(
    pool: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    role: &str,
    allowed_ns: Option<&[&str]>,
    allowed_cids: Option<&[Uuid]>,
) -> Result<(), String> {
    let ns_vec: Option<Vec<String>> =
        allowed_ns.map(|s| s.iter().map(|v| (*v).to_owned()).collect());
    let cid_vec: Option<Vec<Uuid>> = allowed_cids.map(|s| s.to_vec());
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role, allowed_namespaces, allowed_cluster_ids) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(ws.as_uuid())
    .bind(uid.as_uuid())
    .bind(role)
    .bind(ns_vec)
    .bind(cid_vec)
    .execute(pool)
    .await
    .map_err(|e| format!("insert workspace_member: {e}"))?;
    Ok(())
}

pub async fn issue_step_up_http(
    pool: &PgPool,
    uid: UserId,
    app: &Router,
    jwt: &str,
    ws: &str,
    totp: &TOTP,
    binding: Option<(&str, &str)>,
) -> String {
    sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
        .bind(uid.as_uuid())
        .execute(pool)
        .await
        .unwrap();
    let ts = (Utc::now().timestamp() / 30) * 30;
    let code = totp.generate(ts as u64);
    let mut body = json!({ "totp_code": code });
    if let Some((a, t)) = binding {
        body["action"] = json!(a);
        body["target_id"] = json!(t);
    }
    let (st, res) = api_json(
        app,
        Method::POST,
        "/api/v1/auth/step-up",
        jwt,
        ws,
        &[],
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "step-up failed: {res}");
    res["data"]["step_up_token"].as_str().unwrap().to_owned()
}

pub async fn create_and_approve(
    app: &Router,
    req_jwt: &str,
    app_jwt: &str,
    ws: &str,
    action_kind: &str,
    target_id: &str,
    payload: Value,
) -> String {
    let (st, cr) = api_json(
        app,
        Method::POST,
        "/api/v1/approvals",
        req_jwt,
        ws,
        &[],
        Some(json!({ "action_kind": action_kind, "target_id": target_id, "payload": payload })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create approval: {cr}");
    let id = cr["data"]["id"].as_str().unwrap().to_owned();
    let (st_app, ap) = api_json(
        app,
        Method::POST,
        &format!("/api/v1/approvals/{id}/approve"),
        app_jwt,
        ws,
        &[],
        None,
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "approve: {ap}");
    id
}

pub async fn spawn_router_server(app: Router, shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

pub async fn verify_csp_csrf_metrics_and_ws_protocol(
    app: &Router,
    addr: SocketAddr,
    state: &AppState,
    shutdown: &CancellationToken,
) {
    // 3. Tight CSP + Permissions-Policy (hsts=true disables ws:, !hsts allows ws: wss:)
    let hz = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csp = hz
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("connect-src 'self' wss:;") && !csp.contains("ws: "));
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("object-src 'none'"));
    assert_eq!(
        hz.headers().get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    );

    // 4. CSRF on /api/v1/auth/refresh
    for (hdr_name, hdr_val) in [
        ("sec-fetch-site", "cross-site"),
        ("origin", "https://evil.example.net"),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/refresh")
                    .header(hdr_name, hdr_val)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "CSRF failed for {hdr_name}: {hdr_val}"
        );
    }

    // 5. /metrics bearer auth + METRICS_PUBLIC_ALLOW=true
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer scrape-secret-token-32bytes-minimum"
                    )
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 6. WS ?ticket= query rejection vs Sec-WebSocket-Protocol acceptance
    let ws_id = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let t_logs = issue_ws_ticket(state, uid, false, ws_id, None, WsScope::Logs, false, None)
        .await
        .unwrap();
    assert!(matches!(
        connect_async(format!(
            "ws://{addr}/api/v1/logs/stream?ticket={t_logs}&workspace_id={ws_id}&node_id={}",
            NodeId::new_v4()
        ))
        .await
        .unwrap_err(),
        WsError::Http(r) if r.status() == StatusCode::UNAUTHORIZED
    ));
    let mut bad_q = format!(
        "ws://{addr}/api/v1/logs/stream?ticket={t_logs}&workspace_id={ws_id}&node_id={}",
        NodeId::new_v4()
    )
    .into_client_request()
    .unwrap();
    bad_q.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{t_logs}")
            .parse()
            .unwrap(),
    );
    assert!(
        matches!(connect_async(bad_q).await.unwrap_err(), WsError::Http(r) if r.status() == StatusCode::UNAUTHORIZED)
    );

    let mut proto_req = format!(
        "ws://{addr}/api/v1/logs/stream?workspace_id={ws_id}&node_id={}",
        NodeId::new_v4()
    )
    .into_client_request()
    .unwrap();
    proto_req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{t_logs}")
            .parse()
            .unwrap(),
    );
    assert!(
        matches!(connect_async(proto_req).await.unwrap_err(), WsError::Http(r) if r.status() != StatusCode::UNAUTHORIZED)
    );

    // Check !hsts_enabled CSP includes `ws: wss:` & METRICS_PUBLIC_ALLOW=true allows /metrics
    let pub_cfg = Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:1/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("APP_HSTS_ENABLED", "false"),
            ("METRICS_PUBLIC_ALLOW", "true"),
        ])
        .unwrap(),
    );
    let pub_pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let pub_state = AppState::try_new(
        pub_pool,
        pub_cfg,
        watch::channel(ReadinessSnapshot::initial()).1,
        Arc::new(AtomicBool::new(true)),
        shutdown.child_token(),
    )
    .unwrap();
    let pub_app = build_router(pub_state);
    let pub_m = pub_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_m.status(), StatusCode::OK);
    let pub_csp = pub_m
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(pub_csp.contains("connect-src 'self' ws: wss:;"));
}
