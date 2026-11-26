#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::{Extension, Router};
use chrono::Utc;
use common::{ErrorCode, UserId, WorkspaceId};
use control_plane::auth::jwt::{
    ACCESS_TOKEN_TTL_SECS, issue_ws_ticket, sign_access_token, sign_mfa_challenge_token,
    verify_access_token, verify_access_token_at,
};
use control_plane::auth::password::{
    argon2_semaphore, hash_password, verify_password, verify_password_or_dummy,
};
use control_plane::auth::totp::{
    consume_recovery_code, decrypt_totp_secret, encrypt_totp_secret, generate_recovery_codes,
    generate_totp_enrollment, verify_totp_code_with_step,
};
use control_plane::auth::{
    AuthRateLimiter, AuthRuntime, AuthUser, JwtKeys, RateLimitConfig, StepUpVerified,
    WorkspaceRole, WsScope, consume_ws_ticket, router_with_runtime,
};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{
    AppState, EphemeralTokenKind, EphemeralTokenPayload, EphemeralTokenStore, TunnelHub,
    build_router, build_router_with,
};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes";
const TEST_MASTER_KEY_HEX: &str =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn test_config() -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", TEST_JWT_SECRET),
        ("MASTER_ENCRYPTION_KEY", TEST_MASTER_KEY_HEX),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    Arc::new(cfg)
}

fn make_lazy_state() -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(16);
    let cfg = test_config();
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: Arc::new(TunnelHub::new()),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
    }
}

async fn req_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let body_bytes = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body_bytes).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let raw = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        resp_headers,
        serde_json::from_slice(&raw).unwrap_or(Value::Null),
    )
}

async fn post_json(app: &Router, uri: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
    req_json(app, Method::POST, uri, vec![], Some(body)).await
}

#[tokio::test]
async fn argon2id_semaphore_and_dummy_verify_enforce_bounds() {
    assert!(argon2_semaphore().available_permits() >= 2);
    let hash = hash_password("correct-horse-battery-staple").await.unwrap();
    assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    assert!(
        verify_password("correct-horse-battery-staple", &hash)
            .await
            .unwrap()
    );
    assert!(!verify_password("wrong-password", &hash).await.unwrap());
    assert!(
        !verify_password_or_dummy("any-password", None)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn jwt_rejects_alg_none_wrong_alg_expired_nbf_and_mfa_challenge_bearer() {
    let app = build_router(make_lazy_state());
    let keys = JwtKeys::from_secret(TEST_JWT_SECRET).unwrap();
    let uid = UserId::new_v4();
    let sid = Some(Uuid::new_v4());

    let token = sign_access_token(&keys, uid, false, sid).unwrap();
    let claims = verify_access_token(&keys, &token).unwrap();
    assert_eq!((claims.sub, claims.sid), (uid, sid));

    let future = Utc::now().timestamp() + ACCESS_TOKEN_TTL_SECS + 5;
    assert_eq!(
        verify_access_token_at(&keys, &token, future)
            .unwrap_err()
            .code(),
        ErrorCode::TokenExpired
    );
    let early = Utc::now().timestamp() - 10;
    assert_eq!(
        verify_access_token_at(&keys, &token, early)
            .unwrap_err()
            .code(),
        ErrorCode::Unauthorized
    );

    // alg=none & HS384 must be rejected before DB
    let alg_none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIwMTkzNWE3Yi00ZjEwLTcwMDAtODAwMC0wMDAwMDAwMDAwNDIifQ.";
    let alg_hs384 = "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwMTkzNWE3Yi00ZjEwLTcwMDAtODAwMC0wMDAwMDAwMDAwNDIifQ.AAAA";
    for bad in [alg_none, alg_hs384] {
        let (st, _, body) = req_json(
            &app,
            Method::GET,
            "/api/v1/auth/me",
            vec![("authorization", &format!("Bearer {bad}"))],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "UNAUTHORIZED");
    }

    // mfa_challenge_token MUST NOT pass Bearer auth
    let mfa_chal = sign_mfa_challenge_token(&keys, uid, false).unwrap();
    assert!(verify_access_token(&keys, &mfa_chal).is_err());
    let (st, _, _) = req_json(
        &app,
        Method::GET,
        "/api/v1/auth/me",
        vec![("authorization", &format!("Bearer {mfa_chal}"))],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[test]
fn totp_aes_gcm_aad_tamper_and_recovery_codes_work() {
    let key = [0x42u8; 32];
    let (uid, other_uid) = (UserId::new_v4(), UserId::new_v4());
    let enrolled = generate_totp_enrollment(&key, uid, "admin@example.local").unwrap();
    assert!(enrolled.otpauth_uri.starts_with("otpauth://totp/"));

    let decrypted = decrypt_totp_secret(&key, uid, &enrolled.secret_enc).unwrap();
    assert!(decrypt_totp_secret(&key, other_uid, &enrolled.secret_enc).is_err());
    let mut tampered = enrolled.secret_enc.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(decrypt_totp_secret(&key, uid, &tampered).is_err());

    let raw_b32 = Secret::Encoded(enrolled.secret_base32.clone())
        .to_bytes()
        .unwrap();
    assert_eq!(&*decrypted, raw_b32.as_slice());

    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, raw_b32, None, String::new()).unwrap();
    let step_now = 57_000_000i64;
    let code = totp.generate((step_now * 30) as u64);
    assert_eq!(
        verify_totp_code_with_step(&decrypted, &code, step_now * 30, None).unwrap(),
        step_now
    );
    assert!(verify_totp_code_with_step(&decrypted, &code, step_now * 30, Some(step_now)).is_err());

    let (plain_codes, mut hashed_codes) = generate_recovery_codes().unwrap();
    assert_eq!(plain_codes.len(), 8);
    assert!(consume_recovery_code(&mut hashed_codes, &plain_codes[0]).unwrap());
    assert_eq!(hashed_codes.len(), 7);
    assert!(!consume_recovery_code(&mut hashed_codes, &plain_codes[0]).unwrap());
}

#[tokio::test]
async fn step_up_ws_ticket_and_rate_limiter_work_without_pg() {
    async fn put_su(s: &AppState, k: &str, u: UserId, w: WorkspaceId, sid: Uuid) {
        s.ephemeral_tokens
            .insert_async(
                k,
                EphemeralTokenPayload::step_up(u, w, sid),
                Duration::from_secs(30),
            )
            .await
            .unwrap();
    }
    let state = make_lazy_state();
    let (uid, other_uid) = (UserId::new_v4(), UserId::new_v4());
    let (ws1, ws2) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let sid = Uuid::new_v4();

    // StepUpVerified single-use, replay, cross-kind WsTicket, and wrong-user rejection
    put_su(&state, "su-1", uid, ws1, sid).await;
    let mut headers = HeaderMap::new();
    headers.insert("x-step-up-token", HeaderValue::from_static("su-1"));
    assert!(
        StepUpVerified::consume_from_headers(&state.ephemeral_tokens, &headers, uid, ws1)
            .await
            .is_ok()
    );
    assert_eq!(
        StepUpVerified::consume_from_headers(&state.ephemeral_tokens, &headers, uid, ws1)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::StepUpRequired
    );

    let t_pty = issue_ws_ticket(&state, uid, false, ws1, Some(sid), WsScope::Pty, true)
        .await
        .unwrap();
    headers.insert("x-step-up-token", HeaderValue::from_str(&t_pty).unwrap());
    let su_pty =
        StepUpVerified::consume_from_headers(&state.ephemeral_tokens, &headers, uid, ws1).await;
    assert_eq!(su_pty.unwrap_err().code(), ErrorCode::StepUpRequired);
    let (pty_user, pty_step) = consume_ws_ticket(&state, &t_pty, WsScope::Pty, ws1)
        .await
        .unwrap();
    assert_eq!((pty_user.user_id, pty_step), (uid, true));

    put_su(&state, "su-2", uid, ws1, sid).await;
    headers.insert("x-step-up-token", HeaderValue::from_static("su-2"));
    let su_other =
        StepUpVerified::consume_from_headers(&state.ephemeral_tokens, &headers, other_uid, ws1)
            .await;
    assert_eq!(su_other.unwrap_err().code(), ErrorCode::StepUpRequired);

    // ws-ticket single-use + scope/workspace mismatch + cross-kind
    let t_logs = issue_ws_ticket(&state, uid, false, ws1, Some(sid), WsScope::Logs, false)
        .await
        .unwrap();
    let (auth_user, step_up) = consume_ws_ticket(&state, &t_logs, WsScope::Logs, ws1)
        .await
        .unwrap();
    assert_eq!((auth_user.user_id, step_up), (uid, false));
    let replay_logs = consume_ws_ticket(&state, &t_logs, WsScope::Logs, ws1).await;
    assert_eq!(replay_logs.unwrap_err().code(), ErrorCode::Unauthorized);

    let t_exec = issue_ws_ticket(&state, uid, false, ws1, Some(sid), WsScope::Exec, false)
        .await
        .unwrap();
    let mismatch_scope = consume_ws_ticket(&state, &t_exec, WsScope::Pty, ws1).await;
    assert_eq!(mismatch_scope.unwrap_err().code(), ErrorCode::Forbidden);
    let t_ws = issue_ws_ticket(&state, uid, false, ws1, Some(sid), WsScope::Logs, false)
        .await
        .unwrap();
    assert_eq!(
        consume_ws_ticket(&state, &t_ws, WsScope::Logs, ws2)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::Forbidden
    );
    state
        .ephemeral_tokens
        .insert_async(
            "su-kind",
            EphemeralTokenPayload::step_up(uid, ws1, sid),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let kind_check = state
        .ephemeral_tokens
        .consume_async("su-kind", EphemeralTokenKind::WsTicket)
        .await;
    assert!(kind_check.is_none());

    // Rate-limiter 429 RATE_LIMITED + Retry-After on POST /api/v1/auth/login
    let runtime = Arc::new(AuthRuntime::with_rate_limiter(AuthRateLimiter::new(
        RateLimitConfig {
            login_ip_max: 2,
            login_email_max: 2,
            mfa_max: 2,
            step_up_max: 2,
            window: Duration::from_secs(60),
        },
    )));
    let app = build_router_with(
        state,
        Router::new().nest("/api/v1/auth", router_with_runtime(runtime)),
        Router::new(),
    );
    for idx in 0..3 {
        let (st, hdrs, body) = req_json(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            vec![],
            Some(json!({ "email": format!("user{idx}@local"), "password": "pw" })),
        )
        .await;
        if idx < 2 {
            assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(body["error"]["code"], "RATE_LIMITED");
            assert!(hdrs.get(header::RETRY_AFTER).is_some());
        }
    }
    assert!(
        WorkspaceRole::Admin > WorkspaceRole::Operator
            && WorkspaceRole::Operator > WorkspaceRole::Viewer
    );
    assert!(encrypt_totp_secret(&[1u8; 32], uid, &[2u8; 20]).is_ok());
}

#[tokio::test]
async fn login_bounds_and_totp_verify_rate_limit_work_without_pg() {
    let runtime = Arc::new(AuthRuntime::with_rate_limiter(AuthRateLimiter::new(
        RateLimitConfig {
            login_ip_max: 2,
            login_email_max: 1,
            mfa_max: 2,
            step_up_max: 2,
            window: Duration::from_secs(60),
        },
    )));
    let authed_user = AuthUser {
        user_id: UserId::new_v4(),
        is_superadmin: false,
        session_id: Some(Uuid::new_v4()),
    };
    let app = build_router_with(
        make_lazy_state(),
        Router::new().nest(
            "/api/v1/auth",
            router_with_runtime(Arc::clone(&runtime)).layer(Extension(authed_user)),
        ),
        Router::new(),
    );

    // Oversized email (> 254 bytes) & oversized password (> 1024 bytes) reject before email-key allocation,
    // while still incrementing IP bucket so repeated spam hits 429 RATE_LIMITED.
    let (big_email, big_pw) = (format!("{}@local", "a".repeat(250)), "p".repeat(1025));
    let (st1, _, b1) = post_json(
        &app,
        "/api/v1/auth/login",
        json!({ "email": big_email, "password": "pw" }),
    )
    .await;
    assert_eq!(
        (st1, b1["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
    );
    let (st2, _, b2) = post_json(
        &app,
        "/api/v1/auth/login",
        json!({ "email": "valid@local", "password": big_pw }),
    )
    .await;
    assert_eq!(
        (st2, b2["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
    );
    let (st3, h3, b3) = post_json(
        &app,
        "/api/v1/auth/login",
        json!({ "email": "valid@local", "password": "pw" }),
    )
    .await;
    assert_eq!(
        (st3, b3["error"]["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("RATE_LIMITED"))
    );
    assert!(h3.get(header::RETRY_AFTER).is_some());

    // Ensure oversized email never touches email rate-limiter bucket (400 even past login_email_max: 1).
    let email_app = build_router_with(
        make_lazy_state(),
        Router::new().nest(
            "/api/v1/auth",
            router_with_runtime(Arc::new(AuthRuntime::with_rate_limiter(
                AuthRateLimiter::new(RateLimitConfig {
                    login_ip_max: 10,
                    login_email_max: 1,
                    mfa_max: 2,
                    step_up_max: 2,
                    window: Duration::from_secs(60),
                }),
            ))),
        ),
        Router::new(),
    );
    for _ in 0..2 {
        let (st, _, b) = post_json(
            &email_app,
            "/api/v1/auth/login",
            json!({ "email": big_email, "password": "pw" }),
        )
        .await;
        assert_eq!(
            (st, b["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );
    }

    // POST /api/v1/auth/totp/verify: disable password > 1024 rejects before DB, and 3rd attempt hits 429 RATE_LIMITED + Retry-After.
    let (tv1, _, tv1_b) = post_json(
        &app,
        "/api/v1/auth/totp/verify",
        json!({ "code": "123456", "disable": true, "password": big_pw }),
    )
    .await;
    assert_eq!(
        (tv1, tv1_b["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
    );
    let (tv2, _, _) = post_json(
        &app,
        "/api/v1/auth/totp/verify",
        json!({ "code": "123456" }),
    )
    .await;
    assert_ne!(tv2, StatusCode::TOO_MANY_REQUESTS);
    let (tv3, tv3_h, tv3_b) = post_json(
        &app,
        "/api/v1/auth/totp/verify",
        json!({ "code": "123456" }),
    )
    .await;
    assert_eq!(
        (tv3, tv3_b["error"]["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("RATE_LIMITED"))
    );
    assert!(tv3_h.get(header::RETRY_AFTER).is_some());
}
