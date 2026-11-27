#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Extension, Router};
use common::{ErrorCode, UserId, WorkspaceId};
use control_plane::alerts::NotifierClient;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::automation::{ChannelKind, TestChannelRequest, execute_channel_test};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::HeartbeatTiming;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{AppState, TunnelHub, build_router_with};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

fn make_lazy_state() -> AppState {
    let cfg = Arc::new(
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
    );
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(16);
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        tunnel_hub: Arc::new(TunnelHub::with_timing(HeartbeatTiming::default())),
        ephemeral_tokens: Arc::new(control_plane::EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
        replica_id: uuid::Uuid::new_v4(),
        draining: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    }
}

fn authed_automation_router(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
) -> Router {
    let auth_layer = Extension(AuthUser {
        user_id,
        is_superadmin: false,
        session_id: Some(Uuid::new_v4()),
        token_session_id: None,
    });
    let ws_layer = Extension(WorkspaceContext {
        workspace_id: ws,
        role,
    });
    let routes = control_plane::automation::router()
        .layer(ws_layer)
        .layer(auth_layer.clone());
    let long_ops = control_plane::automation::long_ops_router()
        .layer(ws_layer)
        .layer(auth_layer);
    build_router_with(state, routes, long_ops)
}

async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[derive(Clone)]
struct HookCapture {
    hits: Arc<AtomicUsize>,
    meta_hits: Arc<AtomicUsize>,
    last_sig: Arc<Mutex<Option<String>>>,
    last_body: Arc<Mutex<Vec<u8>>>,
}

async fn ok_hook(
    AxumState(cap): AxumState<HookCapture>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    cap.hits.fetch_add(1, Ordering::SeqCst);
    *cap.last_sig.lock().unwrap() = headers
        .get("x-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *cap.last_body.lock().unwrap() = body.to_vec();
    StatusCode::OK
}

async fn redirect_hook(AxumState(cap): AxumState<HookCapture>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let _ = &cap;
    (
        StatusCode::FOUND,
        [(header::LOCATION, "http://169.254.169.254/latest/meta-data")],
        "redirect",
    )
        .into_response()
}

async fn meta_sink(AxumState(cap): AxumState<HookCapture>) -> StatusCode {
    cap.meta_hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

#[tokio::test]
async fn channel_test_blocks_ssrf_redirects_and_signs_valid_webhook() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap = HookCapture {
        hits: Arc::new(AtomicUsize::new(0)),
        meta_hits: Arc::new(AtomicUsize::new(0)),
        last_sig: Arc::new(Mutex::new(None)),
        last_body: Arc::new(Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route("/hook", post(ok_hook))
        .route("/redirect", post(redirect_hook))
        .route("/latest/meta-data", get(meta_sink))
        .with_state(cap.clone());

    let stop = CancellationToken::new();
    let srv_stop = stop.child_token();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(srv_stop.cancelled_owned())
            .await;
    });

    let prod_notifier = NotifierClient::new(Vec::new());
    let ws = WorkspaceId::new_v4();
    let stored = json!({});

    // Production SSRF blocks loopback & cloud metadata
    for blocked in [
        format!("https://{addr}/hook"),
        "https://127.0.0.1/hook".into(),
        "https://169.254.169.254/latest/meta-data".into(),
    ] {
        let req = TestChannelRequest {
            channel: ChannelKind::Webhook,
            webhook_url: Some(blocked.clone()),
            webhook_secret: None,
            telegram_bot_token: None,
            telegram_chat_id: None,
        };
        let err = execute_channel_test(&prod_notifier, ws, &stored, &req)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidInput, "blocked={blocked}");
    }

    // 302 redirect blocked even when loopback allowed for test server
    let test_notifier = NotifierClient::new_for_test();
    let redir_req = TestChannelRequest {
        channel: ChannelKind::Webhook,
        webhook_url: Some(format!("http://{addr}/redirect")),
        webhook_secret: None,
        telegram_bot_token: None,
        telegram_chat_id: None,
    };
    let redir_err = execute_channel_test(&test_notifier, ws, &stored, &redir_req)
        .await
        .unwrap_err();
    assert_eq!(redir_err.code(), ErrorCode::InvalidInput);
    assert_eq!(cap.meta_hits.load(Ordering::SeqCst), 0);

    // Valid delivery uses stored secret when masked placeholder matches
    let saved = json!({
        "webhook_url": format!("http://{addr}/hook"),
        "webhook_secret": "whsec_channel_test_secret_1234"
    });
    let ok_req = TestChannelRequest {
        channel: ChannelKind::Webhook,
        webhook_url: None,
        webhook_secret: Some("[CONFIGURED]".into()),
        telegram_bot_token: None,
        telegram_chat_id: None,
    };
    let outcome = execute_channel_test(&test_notifier, ws, &saved, &ok_req)
        .await
        .unwrap();
    assert!(outcome.ok);
    assert_eq!(cap.hits.load(Ordering::SeqCst), 1);

    let sent_body = cap.last_body.lock().unwrap().clone();
    let mut mac = HmacSha256::new_from_slice(b"whsec_channel_test_secret_1234").unwrap();
    mac.update(&sent_body);
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(
        cap.last_sig.lock().unwrap().as_deref(),
        Some(expected.as_str())
    );

    stop.cancel();
}

#[tokio::test]
async fn rbac_audit_immutability_and_http_boundary_rejections() {
    let state = make_lazy_state();
    let ws = WorkspaceId::new_v4();
    let pb_id = Uuid::new_v4();
    let target_uid = Uuid::new_v4();

    let viewer_app =
        authed_automation_router(state.clone(), UserId::new_v4(), ws, WorkspaceRole::Viewer);
    for (method, uri, body) in [
        (Method::GET, "/api/v1/settings".to_owned(), None),
        (Method::PUT, "/api/v1/settings".to_owned(), Some(json!({}))),
        (
            Method::POST,
            "/api/v1/settings/channels/test".to_owned(),
            Some(json!({ "channel": "webhook" })),
        ),
        (Method::GET, "/api/v1/workspaces/members".to_owned(), None),
        (
            Method::POST,
            "/api/v1/workspaces/members".to_owned(),
            Some(json!({ "email": "a@b.c", "role": "viewer" })),
        ),
        (
            Method::PATCH,
            format!("/api/v1/workspaces/members/{target_uid}"),
            Some(json!({ "role": "operator" })),
        ),
        (
            Method::DELETE,
            format!("/api/v1/workspaces/members/{target_uid}"),
            None,
        ),
        (Method::GET, "/api/v1/audit".to_owned(), None),
        (
            Method::POST,
            "/api/v1/automation/playbooks".to_owned(),
            Some(
                json!({ "name": "p", "trigger_kind": "incident", "compiled_command": { "kind": "inspect_host", "node_id": Uuid::new_v4() } }),
            ),
        ),
        (
            Method::POST,
            format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
            None,
        ),
    ] {
        let (st, err) = send_req(&viewer_app, method.clone(), &uri, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "viewer {method} {uri}");
        assert_eq!(err["error"]["code"], "FORBIDDEN");
    }

    let op_app =
        authed_automation_router(state.clone(), UserId::new_v4(), ws, WorkspaceRole::Operator);
    for (method, uri, body) in [
        (Method::GET, "/api/v1/settings".to_owned(), None),
        (Method::GET, "/api/v1/workspaces/members".to_owned(), None),
        (Method::GET, "/api/v1/audit".to_owned(), None),
        (
            Method::POST,
            "/api/v1/automation/playbooks".to_owned(),
            Some(json!({})),
        ),
        (
            Method::DELETE,
            format!("/api/v1/automation/playbooks/{pb_id}"),
            None,
        ),
    ] {
        let (st, _) = send_req(&op_app, method.clone(), &uri, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "operator {method} {uri}");
    }

    let admin_app = authed_automation_router(state, UserId::new_v4(), ws, WorkspaceRole::Admin);
    for bad_method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let (st, _) = send_req(
            &admin_app,
            bad_method.clone(),
            "/api/v1/audit",
            Some(json!({})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::METHOD_NOT_ALLOWED,
            "audit must reject {bad_method} with 405"
        );
    }

    for bad_payload in [
        json!({ "name": "bad-pty", "trigger_kind": "incident", "compiled_command": { "kind": "open_host_pty", "cols": 80, "rows": 24 } }),
        json!({ "name": "bad-cooldown", "trigger_kind": "incident", "trigger_filter": { "cooldown_secs": 30 }, "compiled_command": { "kind": "inspect_host", "node_id": Uuid::new_v4() } }),
    ] {
        let (st, err) = send_req(
            &admin_app,
            Method::POST,
            "/api/v1/automation/playbooks",
            Some(bad_payload),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"]["code"], "INVALID_INPUT");
    }

    for bad_audit_uri in [
        "/api/v1/audit?limit=0",
        "/api/v1/audit?limit=101",
        "/api/v1/audit?step_up=true&actor_user_id=not-a-uuid",
    ] {
        let (st, err) = send_req(&admin_app, Method::GET, bad_audit_uri, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri={bad_audit_uri}");
        assert_eq!(err["error"]["code"], "INVALID_INPUT");
    }
}
