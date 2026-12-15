#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{DateTime, Utc};
use common::{UserId, WorkspaceId};
use control_plane::auth::password::hash_password;
use control_plane::aws::{AwsClientError, AwsCredentialProvider};
use control_plane::config::aws::AwsEnvConfig;
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    begin_workspace_tx, ensure_upcoming_partitions, prune_expired_ephemeral_and_rate_limits,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, build_router};
use futures_util::future::join_all;
use pg_test_helpers::{live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn pg16_concurrent_login_lockout_serializes_at_five_attempts_and_resets_after_expiry() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("burst-lock-{suffix}@example.test");
    let right_pw = "CorrectBurstPass!123";

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("lock-{suffix}"), Some((uid, &email)))
                .await?;
            let pw_hash = hash_password(right_pw).await.unwrap();
            sqlx::query(
                "UPDATE users SET password_hash = $2, failed_login_count = 0, locked_until = NULL WHERE id = $1",
            )
            .bind(uid.as_uuid())
            .bind(&pw_hash)
            .execute(&migrator_pool)
            .await
            .unwrap();
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .unwrap();
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'")
                .execute(&app_pool)
                .await
                .unwrap();

            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "100"),
                    ("AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX", "100"),
                ])
                .unwrap(),
            );
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            // 1. Fire 12 parallel wrong-password attempts: PG atomic slot reservation allows at most 5!
            let futs = (0..12).map(|i| {
                let app_c = app.clone();
                let em = email.clone();
                async move {
                    let req = Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "email": em,
                                "password": format!("WrongBurstAttempt_{i}!")
                            }))
                            .unwrap(),
                        ))
                        .unwrap();
                    app_c.oneshot(req).await.unwrap().status()
                }
            });
            let statuses = join_all(futs).await;
            let unauth_cnt = statuses
                .iter()
                .filter(|&&s| s == StatusCode::UNAUTHORIZED)
                .count();
            // Account-level lockout normalizes to 401 UNAUTHORIZED (zero 429 email enumeration oracle!)
            // while PG atomic slot reservation caps `failed_login_count` strictly at 5 and emits
            // 7 `reason = "account_locked"` audit entries.
            assert_eq!(unauth_cnt, 12, "statuses={statuses:?}");

            let row = sqlx::query("SELECT failed_login_count, locked_until FROM users WHERE id = $1")
                .bind(uid.as_uuid())
                .fetch_one(&migrator_pool)
                .await
                .unwrap();
            let db_count: i32 = row.try_get("failed_login_count").unwrap();
            let db_locked: Option<DateTime<Utc>> = row.try_get("locked_until").unwrap();
            assert_eq!(db_count, 5);
            assert!(db_locked.is_some_and(|t| t > Utc::now()));
            let mut tx_aud = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let locked_audit_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE workspace_id = $1 AND actor_user_id = $2 \
                   AND action = 'auth.login.failed' \
                   AND metadata->>'reason' = 'account_locked'",
            )
            .bind(ws.as_uuid())
            .bind(uid.as_uuid())
            .fetch_one(&mut *tx_aud)
            .await
            .unwrap();
            tx_aud.commit().await.unwrap();
            assert_eq!(locked_audit_cnt, 7, "expected 7 account_locked audit rows");

            // 2. After lockout expires, first bad password resets count cleanly to 1 and clears locked_until.
            sqlx::query(
                "UPDATE users SET locked_until = now() - interval '1 minute' WHERE id = $1",
            )
            .bind(uid.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();
            let bad_after_exp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({ "email": email, "password": "StillWrong!123" }))
                                .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_after_exp.status(), StatusCode::UNAUTHORIZED);

            let row_after_exp =
                sqlx::query("SELECT failed_login_count, locked_until FROM users WHERE id = $1")
                    .bind(uid.as_uuid())
                    .fetch_one(&migrator_pool)
                    .await
                    .unwrap();
            assert_eq!(row_after_exp.try_get::<i32, _>("failed_login_count").unwrap(), 1);
            assert!(row_after_exp.try_get::<Option<DateTime<Utc>>, _>("locked_until").unwrap().is_none());

            // 3. Valid password login clears failed_login_count back to 0.
            let ok_resp = app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({ "email": email, "password": right_pw }))
                                .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::OK);
            let final_count: i32 =
                sqlx::query_scalar("SELECT failed_login_count FROM users WHERE id = $1")
                    .bind(uid.as_uuid())
                    .fetch_one(&migrator_pool)
                    .await
                    .unwrap();
            assert_eq!(final_count, 0);

            state.shutdown.cancel();
            Ok(())
        },
        || {
            let pool = migrator_pool.clone();
            async move {
                let _ = sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'")
                    .execute(&pool)
                    .await;
                teardown_lifo(pool, vec![ws], vec![uid]).await;
            }
        },
    )
    .await;
}

#[tokio::test]
async fn pg16_prune_expired_ephemeral_and_rate_limits_removes_only_stale_rows() {
    let (_, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let exp_tok_1 = Sha256::digest(format!("gc-exp-1-{suffix}").as_bytes()).to_vec();
    let exp_tok_2 = Sha256::digest(format!("gc-exp-2-{suffix}").as_bytes()).to_vec();
    let act_tok = Sha256::digest(format!("gc-act-{suffix}").as_bytes()).to_vec();
    let exp_rl_1 = format!("gc_exp_1_{suffix}");
    let exp_rl_2 = format!("gc_exp_2_{suffix}");
    let act_rl = format!("gc_act_{suffix}");

    for (hash, offset_sql) in [
        (&exp_tok_1, "now() - interval '5 minutes'"),
        (&exp_tok_2, "now() - interval '2 minutes'"),
        (&act_tok, "now() + interval '5 minutes'"),
    ] {
        let q = format!(
            "INSERT INTO ephemeral_tokens (token_hash, kind, payload, expires_at) \
             VALUES ($1, 'oidc_state', '{{}}'::jsonb, {offset_sql})"
        );
        sqlx::query(&q).bind(hash).execute(&app_pool).await.unwrap();
    }

    for (key, offset_sql) in [
        (&exp_rl_1, "now() - interval '5 minutes'"),
        (&exp_rl_2, "now() - interval '2 minutes'"),
        (&act_rl, "now()"),
    ] {
        let q = format!(
            "INSERT INTO auth_rate_limits (bucket_key, window_start, hit_count) \
             VALUES ($1, {offset_sql}, 3)"
        );
        sqlx::query(&q).bind(key).execute(&app_pool).await.unwrap();
    }

    let (del_tok, del_rl) =
        prune_expired_ephemeral_and_rate_limits(&app_pool, Duration::from_secs(60))
            .await
            .unwrap();
    assert!(
        del_tok >= 2,
        "expected >= 2 expired tokens deleted, got {del_tok}"
    );
    assert!(
        del_rl >= 2,
        "expected >= 2 expired rate buckets deleted, got {del_rl}"
    );

    let remaining_toks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ephemeral_tokens WHERE token_hash = ANY($1)")
            .bind(vec![exp_tok_1, exp_tok_2, act_tok.clone()])
            .fetch_one(&app_pool)
            .await
            .unwrap();
    assert_eq!(remaining_toks, 1);

    let remaining_rl: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auth_rate_limits WHERE bucket_key = ANY($1)")
            .bind(vec![exp_rl_1, exp_rl_2, act_rl.clone()])
            .fetch_one(&app_pool)
            .await
            .unwrap();
    assert_eq!(remaining_rl, 1);

    sqlx::query("DELETE FROM ephemeral_tokens WHERE token_hash = $1")
        .bind(act_tok)
        .execute(&app_pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
        .bind(act_rl)
        .execute(&app_pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn irsa_requires_valid_aws_region() {
    let tmp_dir = std::env::temp_dir().join(format!("aws-irsa-reg-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tok_file = tmp_dir.join("jwt");
    std::fs::write(&tok_file, "irsa.jwt.token").unwrap();

    for bad_region in [
        None,
        Some("   ".to_owned()),
        Some("us-east-1@evil.com".to_owned()),
    ] {
        let cfg = AwsEnvConfig {
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            web_identity_token_file: Some(tok_file.clone()),
            role_arn: Some("arn:aws:iam::123456789012:role/k8sagents-cp".to_owned()),
            role_session_name: "cp-test".to_owned(),
            container_credentials_full_uri: None,
            container_authorization_token_file: None,
            container_authorization_token: None,
            container_credentials_relative_uri: None,
            ec2_metadata_disabled: true,
            region: bad_region,
            secrets_manager_secret_id: None,
            sts_endpoint_override: Some("http://127.0.0.1:9".to_owned()),
            ecs_endpoint_override: None,
            imds_endpoint_override: None,
            kms_endpoint_override: None,
            secrets_manager_endpoint_override: None,
        };
        let err = AwsCredentialProvider::new(cfg)
            .unwrap()
            .resolve_credentials()
            .await
            .unwrap_err();
        assert!(
            matches!(err, AwsClientError::InvalidInput(_)),
            "unexpected error: {err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
