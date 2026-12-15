#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod auth_security_helpers;
mod pg_test_helpers;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::{Extension, Router};
use chrono::Utc;
use common::{ErrorCode, UserId, WorkspaceId};
use control_plane::auth::jwt::{
    ACCESS_TOKEN_TTL_SECS, JWT_ISSUER, issue_ws_ticket, sign_access_token,
    sign_mfa_challenge_token_with_ttl, verify_access_token, verify_access_token_at,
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
use control_plane::{
    AppState, EphemeralTokenKind, EphemeralTokenPayload, build_router, build_router_with,
};
use pg_test_helpers::{live_db_urls, live_pg_pools, run_with_lifo_cleanup};
use serde_json::json;
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use auth_security_helpers::{TEST_JWT_SECRET, build_real_state, post_json, req_json};

static RATE_LIMIT_IP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let app = build_router(build_real_state(app_pool, &app_url));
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
    let mfa_chal = sign_mfa_challenge_token_with_ttl(&keys, JWT_ISSUER, uid, false, 300).unwrap();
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
async fn step_up_ws_ticket_and_rate_limiter_enforced_with_pg16() {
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
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let (uid, other_uid) = (UserId::new_v4(), UserId::new_v4());
    let (ws1, ws2) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let sid = Uuid::new_v4();
    let (su1_key, su2_key, su_kind_key) = (
        format!("su-1-{sid}"),
        format!("su-2-{sid}"),
        format!("su-kind-{sid}"),
    );
    let cleanup_pool = app_pool.clone();
    let cleanup_keys = [su1_key.clone(), su2_key.clone(), su_kind_key.clone()];

    run_with_lifo_cleanup(
        || async {
            let _ = sqlx::query(
                "DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0' OR bucket_key LIKE 'login_email:%'",
            )
            .execute(&app_pool)
            .await;

            let state = build_real_state(app_pool.clone(), &app_url);

            // StepUpVerified single-use, replay, cross-kind WsTicket, and wrong-user rejection
            put_su(&state, &su1_key, uid, ws1, sid).await;
            let mut headers = HeaderMap::new();
            headers.insert("x-step-up-token", HeaderValue::from_str(&su1_key).unwrap());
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

            let pty_target = Uuid::new_v4().to_string();
            let t_pty = issue_ws_ticket(
                &state,
                uid,
                false,
                ws1,
                Some(sid),
                WsScope::Pty,
                true,
                Some(&pty_target),
            )
            .await
            .unwrap();
            headers.insert("x-step-up-token", HeaderValue::from_str(&t_pty).unwrap());
            let su_pty =
                StepUpVerified::consume_from_headers(&state.ephemeral_tokens, &headers, uid, ws1)
                    .await;
            assert_eq!(su_pty.unwrap_err().code(), ErrorCode::StepUpRequired);
            let (pty_user, pty_step, pty_bound) =
                consume_ws_ticket(&state, &t_pty, WsScope::Pty, ws1)
                    .await
                    .unwrap();
            assert_eq!(
                (pty_user.user_id, pty_step, pty_bound.as_deref()),
                (uid, true, Some(pty_target.as_str()))
            );

            put_su(&state, &su2_key, uid, ws1, sid).await;
            headers.insert("x-step-up-token", HeaderValue::from_str(&su2_key).unwrap());
            let su_other = StepUpVerified::consume_from_headers(
                &state.ephemeral_tokens,
                &headers,
                other_uid,
                ws1,
            )
            .await;
            assert_eq!(su_other.unwrap_err().code(), ErrorCode::StepUpRequired);

            // ws-ticket single-use + scope/workspace mismatch + cross-kind
            let t_logs = issue_ws_ticket(
                &state,
                uid,
                false,
                ws1,
                Some(sid),
                WsScope::Logs,
                false,
                None,
            )
            .await
            .unwrap();
            let (auth_user, step_up, logs_target) =
                consume_ws_ticket(&state, &t_logs, WsScope::Logs, ws1)
                    .await
                    .unwrap();
            assert_eq!(
                (auth_user.user_id, step_up, logs_target),
                (uid, false, None)
            );
            let replay_logs = consume_ws_ticket(&state, &t_logs, WsScope::Logs, ws1).await;
            assert_eq!(replay_logs.unwrap_err().code(), ErrorCode::Unauthorized);

            let t_exec = issue_ws_ticket(
                &state,
                uid,
                false,
                ws1,
                Some(sid),
                WsScope::Exec,
                false,
                Some("c1"),
            )
            .await
            .unwrap();
            let mismatch_scope = consume_ws_ticket(&state, &t_exec, WsScope::Pty, ws1).await;
            assert_eq!(mismatch_scope.unwrap_err().code(), ErrorCode::Forbidden);
            let t_ws = issue_ws_ticket(
                &state,
                uid,
                false,
                ws1,
                Some(sid),
                WsScope::Logs,
                false,
                None,
            )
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
                    &su_kind_key,
                    EphemeralTokenPayload::step_up(uid, ws1, sid),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let kind_check = state
                .ephemeral_tokens
                .consume_async(&su_kind_key, EphemeralTokenKind::WsTicket)
                .await;
            assert!(kind_check.is_none());

            // Rate-limiter 429 RATE_LIMITED + Retry-After on POST /api/v1/auth/login
            let _rl_guard = RATE_LIMIT_IP_LOCK.lock().await;
            let _ = sqlx::query(
                "DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0' OR bucket_key LIKE 'login_email:%'",
            )
            .execute(&app_pool)
            .await;
            let runtime = Arc::new(AuthRuntime::with_rate_limiter(AuthRateLimiter::with_pool(
                RateLimitConfig {
                    login_ip_max: 2,
                    login_email_max: 2,
                    mfa_max: 2,
                    step_up_max: 2,
                    window: Duration::from_secs(60),
                },
                app_pool.clone(),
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
            Ok(())
        },
        || async move {
            let _ = sqlx::query(
                "DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0' OR bucket_key LIKE 'login_email:%'",
            )
            .execute(&cleanup_pool)
            .await;
            let hashes: Vec<Vec<u8>> = cleanup_keys
                .iter()
                .map(|k| Sha256::digest(k.as_bytes()).to_vec())
                .collect();
            let _ = sqlx::query("DELETE FROM ephemeral_tokens WHERE token_hash = ANY($1)")
                .bind(&hashes)
                .execute(&cleanup_pool)
                .await;
        },
    )
    .await;
}

#[tokio::test]
async fn login_bounds_and_totp_verify_rate_limit_enforced_with_pg16() {
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let authed_uid = UserId::new_v4();
    let cleanup_pool = app_pool.clone();

    run_with_lifo_cleanup(
        || async {
            let _rl_guard = RATE_LIMIT_IP_LOCK.lock().await;
            let mfa_bucket = format!("mfa:{authed_uid}");
            let _ = sqlx::query(
                "DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0' OR bucket_key = $1 OR bucket_key LIKE 'login_email:%'",
            )
            .bind(&mfa_bucket)
            .execute(&app_pool)
            .await;

            let runtime = Arc::new(AuthRuntime::with_rate_limiter(AuthRateLimiter::with_pool(
                RateLimitConfig {
                    login_ip_max: 2,
                    login_email_max: 1,
                    mfa_max: 2,
                    step_up_max: 2,
                    window: Duration::from_secs(60),
                },
                app_pool.clone(),
            )));
            let authed_user = AuthUser {
                user_id: authed_uid,
                is_superadmin: false,
                session_id: Some(Uuid::new_v4()),
                token_session_id: None,
            };
            let app = build_router_with(
                build_real_state(app_pool.clone(), &app_url),
                Router::new().nest(
                    "/api/v1/auth",
                    router_with_runtime(Arc::clone(&runtime)).layer(Extension(authed_user)),
                ),
                Router::new(),
            );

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
                build_real_state(app_pool.clone(), &app_url),
                Router::new().nest(
                    "/api/v1/auth",
                    router_with_runtime(Arc::new(AuthRuntime::with_rate_limiter(
                        AuthRateLimiter::with_pool(
                            RateLimitConfig {
                                login_ip_max: 10,
                                login_email_max: 1,
                                mfa_max: 2,
                                step_up_max: 2,
                                window: Duration::from_secs(60),
                            },
                            app_pool.clone(),
                        ),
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
            Ok(())
        },
        || async move {
            let _ = sqlx::query(
                "DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0' OR bucket_key LIKE 'mfa:%' OR bucket_key LIKE 'login_email:%'",
            )
            .execute(&cleanup_pool)
            .await;
        },
    )
    .await;
}
