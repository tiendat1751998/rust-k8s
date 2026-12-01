#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod backups_e2e_support;
mod pg_test_helpers;

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use backups_e2e_support::{
    TempDirGuard, spawn_current_thread_agent, spawn_split_s3_mock, wait_connected,
};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use futures_util::FutureExt;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[tokio::test]
async fn pg16_live_http_trigger_verify_and_presigned_restore_over_tunnel() {
    let (_, app_url) = pg_test_helpers::live_db_urls();
    let (mig_pool, app_pool) = pg_test_helpers::live_pg_pools().await;
    let (s3_addr, s3_store, s3_cancel) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");

    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let node_id = NodeId::new_v4();
    let token = control_plane::inventory::tokens::generate_agent_token(ws);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));

    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("S3_AUDITOR_ACCESS_KEY_ID", "AKIAREADONLYAUDITOR1"),
        ("S3_AUDITOR_SECRET_ACCESS_KEY", "read-only-secret"),
        ("S3_AUDITOR_ENDPOINT_URL", s3_ep.as_str()),
        ("S3_AUDITOR_REGION", "us-east-1"),
    ])
    .unwrap();
    cfg.allow_insecure_s3_for_tests = true;
    let cfg = Arc::new(cfg);

    run_with_cleanup(
        || async {
            seed_pg(&mig_pool, ws, admin_id, node_id, &token_hash).await?;
            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let shutdown = CancellationToken::new();
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            )
            .unwrap();
            let app = build_router(state.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let app_srv = app.clone();
            let srv_stop = shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app_srv.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let agent_thread = spawn_current_thread_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                token,
                "pg-ct-node".into(),
                s3_ep.clone(),
                shutdown.child_token(),
            );
            wait_connected(&state.tunnel_hub, ws, node_id).await;

            let sid = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(sid)
            .bind(admin_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("e2e-sess-{sid}"))
            .execute(&app_pool)
            .await
            .map_err(|e| e.to_string())?;
            let jwt = control_plane::auth::jwt::sign_access_token(
                &state.jwt_keys,
                admin_id,
                false,
                Some(sid),
            )
            .unwrap();
            let tmp = TempDirGuard::new("k8s-pg-e2e");
            let src_dir = tmp.0.join("src");
            fs::create_dir_all(&src_dir).unwrap();
            fs::write(src_dir.join("e2e.txt"), b"e2e-live-http-tunnel").unwrap();

            let mut raw_priv = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(raw_priv.as_mut());
            let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*raw_priv));

            let create_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/backups/policies")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "node_id": node_id,
                                "name": "s3-e2e",
                                "driver": "volume_dir",
                                "target_path_or_db": src_dir.to_string_lossy(),
                                "secret_ref": "env:VOL_REF",
                                "x25519_public_key": pub_hex,
                                "dest_kind": "s3_worm",
                                "dest_uri": "s3://worm-bucket/pg-e2e",
                                "cron_expr": "0 * * * *",
                                "retention_count": 2
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let p_json: Value =
                serde_json::from_slice(&to_bytes(create_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let policy_id = p_json["data"]["id"].as_str().unwrap();

            let trig_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/policies/{policy_id}/trigger"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(trig_resp.status(), StatusCode::ACCEPTED);
            let trig_json: Value =
                serde_json::from_slice(&to_bytes(trig_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let run_id = trig_json["data"]["id"].as_str().unwrap();
            let mut trig_done = false;
            for _ in 0..80 {
                let st_resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(Method::GET)
                            .uri(format!("/api/v1/backups/runs/{run_id}"))
                            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                            .header("x-workspace-id", ws.to_string())
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let st_json: Value =
                    serde_json::from_slice(&to_bytes(st_resp.into_body(), 65_536).await.unwrap())
                        .unwrap();
                let status = st_json["data"]["status"].as_str().unwrap();
                if status == "succeeded" {
                    trig_done = true;
                    break;
                }
                assert_ne!(status, "failed", "trigger run failed unexpectedly: {st_json}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(trig_done, "timed out waiting for async backup trigger completion");

            let ver_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{run_id}/verify"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ver_resp.status(), StatusCode::OK);

            fs::remove_dir_all(&src_dir).unwrap();
            state
                .ephemeral_tokens
                .insert_async(
                    "sup-e2e",
                    EphemeralTokenPayload::step_up_with_binding(
                        admin_id,
                        ws,
                        sid,
                        Some(
                            control_plane::auth::step_up_handlers::step_up_binding_sha256(
                                control_plane::approvals::ACTION_BACKUP_RESTORE,
                                run_id,
                            ),
                        ),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let rest_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{run_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "sup-e2e")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "secret_ref": null,
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rest_resp.status(), StatusCode::ACCEPTED);
            let rest_json: Value =
                serde_json::from_slice(&to_bytes(rest_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let rst_id = rest_json["data"]["run"]["id"].as_str().unwrap();
            let mut rst_done = false;
            for _ in 0..80 {
                let st_resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(Method::GET)
                            .uri(format!("/api/v1/backups/runs/{rst_id}"))
                            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                            .header("x-workspace-id", ws.to_string())
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let st_json: Value =
                    serde_json::from_slice(&to_bytes(st_resp.into_body(), 65_536).await.unwrap())
                        .unwrap();
                let status = st_json["data"]["status"].as_str().unwrap();
                if status == "succeeded" {
                    rst_done = true;
                    break;
                }
                assert_ne!(status, "failed", "restore run failed unexpectedly: {st_json}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(rst_done, "timed out waiting for async restore completion");
            assert_eq!(s3_store.presigned_gets.load(Ordering::Relaxed), 1);
            assert_eq!(
                fs::read(src_dir.join("e2e.txt")).unwrap(),
                b"e2e-live-http-tunnel"
            );

            shutdown.cancel();
            let _ = agent_thread.join();
            Ok(())
        },
        || async { cleanup_pg(&mig_pool, ws, admin_id).await },
    )
    .await;

    s3_cancel.cancel();
    mig_pool.close().await;
    app_pool.close().await;
}

async fn run_with_cleanup<F, Fut, C, CFut>(f: F, c: C)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), String>>,
    C: FnOnce() -> CFut,
    CFut: Future<Output = ()>,
{
    let outcome = AssertUnwindSafe(f()).catch_unwind().await;
    c().await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{e}"),
        Err(payload) => resume_unwind(payload),
    }
}

async fn seed_pg(
    pool: &PgPool,
    ws: WorkspaceId,
    admin: UserId,
    node: NodeId,
    hash: &str,
) -> Result<(), String> {
    sqlx::query("INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, 'E2E')")
        .bind(ws.as_uuid())
        .bind(format!("e2e-{}", ws.as_uuid()))
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'E2E', 'h')",
    )
    .bind(admin.as_uuid())
    .bind(format!("e2e-{}@t", admin.as_uuid()))
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')",
    )
    .bind(ws.as_uuid())
    .bind(admin.as_uuid())
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    let mut tx = begin_workspace_tx(pool, ws)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, status, agent_token_hash) VALUES ($1, $2, 'pg-ct-node', 'docker', 'online', $3)")
        .bind(node.as_uuid())
        .bind(ws.as_uuid())
        .bind(hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn cleanup_pg(pool: &PgPool, ws: WorkspaceId, admin: UserId) {
    if let Ok(mut tx) = begin_workspace_tx(pool, ws).await {
        for q in [
            "DELETE FROM audit_events WHERE workspace_id = $1",
            "DELETE FROM backup_runs WHERE workspace_id = $1",
            "DELETE FROM backup_policies WHERE workspace_id = $1",
            "DELETE FROM incidents WHERE workspace_id = $1",
            "DELETE FROM nodes WHERE workspace_id = $1",
        ] {
            let _ = sqlx::query(q).bind(ws.as_uuid()).execute(&mut *tx).await;
        }
        let _ = tx.commit().await;
    }
    for q in [
        "DELETE FROM workspace_members WHERE workspace_id = $1",
        "DELETE FROM workspaces WHERE id = $1",
    ] {
        let _ = sqlx::query(q).bind(ws.as_uuid()).execute(pool).await;
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(admin.as_uuid())
        .execute(pool)
        .await;
}
