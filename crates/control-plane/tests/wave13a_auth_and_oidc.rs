#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, Method, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use common::{UserId, WorkspaceId};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::password::{hash_password, validate_password_policy};
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, EphemeralTokenKind, EphemeralTokenPayload, build_router};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use uuid::Uuid;

fn test_config(extra: &[(&str, &str)]) -> Arc<AppConfig> {
    let mut vars = vec![
        ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,10.0.0.0/8"),
        ("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com"),
    ];
    vars.extend_from_slice(extra);
    Arc::new(AppConfig::from_vars(vars).unwrap())
}

async fn req_http(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let body_bytes = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            axum::body::Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => axum::body::Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body_bytes).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let raw = axum::body::to_bytes(resp.into_body(), 1_048_576)
        .await
        .unwrap();
    (
        status,
        hdrs,
        serde_json::from_slice(&raw).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn pg16_ephemeral_tokens_sid_strictness_and_api_key_hardening() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let (suffix, ws, admin_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("ak-admin-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("ak-{suffix}"),
                Some((admin_id, &email)),
            )
            .await?;
            sqlx::query("UPDATE users SET is_superadmin = true WHERE id = $1")
                .bind(admin_id.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(&[]),
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let tok = format!("ephem-{suffix}");
            state
                .ephemeral_tokens
                .insert_async(
                    &tok,
                    EphemeralTokenPayload::step_up(admin_id, ws, Uuid::new_v4()),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            assert!(
                state
                    .ephemeral_tokens
                    .consume_async(&tok, EphemeralTokenKind::WsTicket)
                    .await
                    .is_none()
            );
            assert!(
                state
                    .ephemeral_tokens
                    .consume_async(&tok, EphemeralTokenKind::StepUp)
                    .await
                    .is_some()
            );
            assert!(
                state
                    .ephemeral_tokens
                    .consume_async(&tok, EphemeralTokenKind::StepUp)
                    .await
                    .is_none()
            );

            let no_sid_jwt = sign_access_token(&state.jwt_keys, admin_id, true, None).unwrap();
            let (st_nosid, _, _) = req_http(
                &app,
                Method::GET,
                "/api/v1/auth/me",
                vec![("authorization", &format!("Bearer {no_sid_jwt}"))],
                None,
            )
            .await;
            assert_eq!(st_nosid, StatusCode::UNAUTHORIZED);

            let jwt = create_test_session_jwt(&app_pool, &state, admin_id, ws, true).await?;
            let ws_s = ws.to_string();
            let too_long = (Utc::now() + ChronoDuration::days(366)).to_rfc3339();
            let (st_ttl, _, _) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/api-keys",
                vec![
                    ("authorization", &format!("Bearer {jwt}")),
                    ("x-workspace-id", &ws_s),
                ],
                Some(json!({ "label": "too-long", "expires_at": too_long })),
            )
            .await;
            assert_eq!(st_ttl, StatusCode::BAD_REQUEST);

            let (st_ak, _, ak_body) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/api-keys",
                vec![
                    ("authorization", &format!("Bearer {jwt}")),
                    ("x-workspace-id", &ws_s),
                ],
                Some(json!({
                    "label": "ro-ci-key",
                    "max_role": "viewer",
                    "allowed_cidrs": ["203.0.113.0/24"]
                })),
            )
            .await;
            assert_eq!(st_ak, StatusCode::CREATED);
            let ak_id: Uuid = ak_body["data"]["id"].as_str().unwrap().parse().unwrap();
            let raw_ak = ak_body["data"]["api_key"].as_str().unwrap().to_owned();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let sh = state.shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(sh.cancelled_owned())
                .await;
            });
            let client = Client::builder().no_proxy().build().unwrap();

            let bad_ip_resp = client
                .get(format!("http://{addr}/api/v1/auth/me"))
                .header("authorization", format!("Bearer {raw_ak}"))
                .header("x-workspace-id", &ws_s)
                .header("x-forwarded-for", "198.51.100.5")
                .send()
                .await
                .unwrap();
            assert_eq!(bad_ip_resp.status(), StatusCode::FORBIDDEN);

            let ok_me: Value = client
                .get(format!("http://{addr}/api/v1/auth/me"))
                .header("authorization", format!("Bearer {raw_ak}"))
                .header("x-workspace-id", &ws_s)
                .header("x-forwarded-for", "203.0.113.44")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(ok_me["data"]["is_superadmin"], false);
            assert_eq!(ok_me["data"]["role"], "viewer");
            let last_used: Option<chrono::DateTime<Utc>> =
                sqlx::query_scalar("SELECT last_used_at FROM auth_sessions WHERE id = $1")
                    .bind(ak_id)
                    .fetch_one(&app_pool)
                    .await
                    .unwrap();
            assert!(last_used.is_some());

            let put_st = client
                .put(format!("http://{addr}/api/v1/settings"))
                .header("authorization", format!("Bearer {raw_ak}"))
                .header("x-workspace-id", &ws_s)
                .header("x-forwarded-for", "203.0.113.44")
                .json(&json!({ "name": "blocked" }))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(put_st, StatusCode::FORBIDDEN);

            let step_st = client
                .post(format!("http://{addr}/api/v1/auth/step-up"))
                .header("authorization", format!("Bearer {raw_ak}"))
                .header("x-workspace-id", &ws_s)
                .header("x-forwarded-for", "203.0.113.44")
                .json(&json!({ "totp_code": "123456" }))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(step_st, StatusCode::FORBIDDEN);
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]),
    )
    .await;
}

#[tokio::test]
async fn pg16_password_policy_lockout_failed_audits_and_require_mfa_enforcement() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    assert!(validate_password_policy("Short99!", Some("alice@ex.test")).is_err());
    assert!(validate_password_policy("Alice12345!!long", Some("alice@ex.test")).is_err());
    assert!(validate_password_policy("X1abcdeY!234", None).is_err());
    assert!(validate_password_policy("CorrectHorse99!", Some("alice@ex.test")).is_ok());

    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("lock-mfa-{suffix}@example.test");
    let pw = "CorrectHorseBattery99!";

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("lmfa-{suffix}"),
                Some((uid, &email)),
            )
            .await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            let pw_hash = hash_password(pw).await.unwrap();
            sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
                .bind(uid.as_uuid())
                .bind(&pw_hash)
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(&[
                    ("AUTH_LOGIN_IP_MAX", "100"),
                    ("AUTH_LOGIN_EMAIL_MAX", "100"),
                ]),
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());
            let ws_s = ws.to_string();

            for attempt in 1..=5 {
                let (st, _, _) = req_http(
                    &app,
                    Method::POST,
                    "/api/v1/auth/login",
                    vec![("x-workspace-id", &ws_s)],
                    Some(json!({ "email": &email, "password": format!("WrongPass{attempt}XXXX!") })),
                )
                .await;
                assert_eq!(st, StatusCode::UNAUTHORIZED);
            }
            let (st_locked, _, lock_body) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/login",
                vec![("x-workspace-id", &ws_s)],
                Some(json!({ "email": &email, "password": pw })),
            )
            .await;
            assert_eq!(
                (st_locked, lock_body["error"]["code"].as_str()),
                (StatusCode::TOO_MANY_REQUESTS, Some("RATE_LIMITED"))
            );

            sqlx::query("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1")
                .bind(uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_mfa}', 'true'::jsonb) WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (st_req_mfa, _, mfa_enr) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/login",
                vec![("x-workspace-id", &ws_s)],
                Some(json!({ "email": &email, "password": pw })),
            )
            .await;
            assert_eq!(st_req_mfa, StatusCode::OK);
            assert_eq!(mfa_enr["data"]["mfa_enrollment_required"], true);
            let mfa_token = mfa_enr["data"]["mfa_token"].as_str().unwrap().to_owned();

            let (st_me_enr, _, _) = req_http(
                &app,
                Method::GET,
                "/api/v1/auth/me",
                vec![("authorization", &format!("Bearer {mfa_token}"))],
                None,
            )
            .await;
            assert_eq!(st_me_enr, StatusCode::UNAUTHORIZED);

            let (st_enr, _, enr_dto) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/totp/enroll",
                vec![("authorization", &format!("Bearer {mfa_token}"))],
                None,
            )
            .await;
            assert_eq!(st_enr, StatusCode::OK);
            let secret_b32 = enr_dto["data"]["secret_base32"].as_str().unwrap();
            let totp = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap(),
                None,
                String::new(),
            )
            .unwrap();
            let code = totp.generate_current().unwrap();

            let (st_bad_v, _, _) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/totp/verify",
                vec![
                    ("authorization", &format!("Bearer {mfa_token}")),
                    ("x-workspace-id", &ws_s),
                ],
                Some(json!({ "code": "000000" })),
            )
            .await;
            assert_eq!(st_bad_v, StatusCode::UNAUTHORIZED);

            let (st_ok_v, _, _) = req_http(
                &app,
                Method::POST,
                "/api/v1/auth/totp/verify",
                vec![
                    ("authorization", &format!("Bearer {mfa_token}")),
                    ("x-workspace-id", &ws_s),
                ],
                Some(json!({ "code": code })),
            )
            .await;
            assert_eq!(st_ok_v, StatusCode::OK);

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let login_fails: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.login.failed'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let mfa_fails: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.mfa.failed'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert!(login_fails >= 5);
            assert!(mfa_fails >= 1);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
