#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    BackupDestKind, BackupDriver, BackupRunId, NodeId, PolicyId, SecretRefName, UserId, WorkspaceId,
};
use control_plane::backups::scheduler::{claim_due_policies_for_workspace, prune_policy_retention};
use control_plane::backups::verify::execute_verify_run;
use control_plane::backups::{BackupRunStatus, BackupTriggerKind};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use k8s_agent::backup::{BackupRequest, BackupRuntimeConfig, execute_run_backup};
use pg_test_helpers::{
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pg_app_config(db_url: &str) -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            ("DATABASE_URL", db_url),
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

#[tokio::test]
async fn pg16_backups_policy_skip_locked_retention_verify_and_restore_audit() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let node_id = NodeId::new_v4();
    let slug = format!("bk-pg-{}", Uuid::new_v4());
    let email = format!("admin-{}@test.local", Uuid::new_v4());

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &slug, Some((admin_id, &email)))
                .await
                .map_err(|e| format!("setup ws: {e}"))?;

            let mut tx_node = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("node tx: {e}"))?;
            sqlx::query(
                "INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, status, agent_token_hash) \
                 VALUES ($1, $2, 'pg-bk-node-01', 'bare_metal', 'online', $3)",
            )
            .bind(node_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("hash-{}", Uuid::new_v4()))
            .execute(&mut *tx_node)
            .await
            .map_err(|e| format!("insert node: {e}"))?;
            tx_node.commit().await.map_err(|e| format!("commit node: {e}"))?;

            let cfg = pg_app_config(&app_url);
            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let sid = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(sid)
            .bind(admin_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("pg-bk-sess-{sid}"))
            .execute(&app_pool)
            .await
            .map_err(|e| format!("insert session: {e}"))?;
            let jwt = control_plane::auth::jwt::sign_access_token(
                &state.jwt_keys,
                admin_id,
                false,
                Some(sid),
            )
            .map_err(|e| format!("sign jwt: {e:?}"))?;

            let mut raw_priv = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(raw_priv.as_mut());
            let sec = StaticSecret::from(*raw_priv);
            let pub_hex = hex::encode(PublicKey::from(&sec).as_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*raw_priv));

            let tmp = TempDirGuard::new("k8s-pg-bk");
            let src_dir = tmp.0.join("src");
            let nfs_dir = tmp.0.join("nfs");
            fs::create_dir_all(&src_dir).unwrap();
            fs::create_dir_all(&nfs_dir).unwrap();
            fs::write(src_dir.join("hello.txt"), b"pg-integration-payload").unwrap();

            // 1. Reject non-env:* secret_ref (400 INVALID_INPUT)
            let bad_resp = app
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
                                "name": "bad-raw-dsn",
                                "driver": "postgres",
                                "target_path_or_db": "appdb",
                                "secret_ref": "postgres://user:pass@127.0.0.1/appdb",
                                "x25519_public_key": pub_hex,
                                "dest_kind": "local_nfs",
                                "dest_uri": nfs_dir.to_string_lossy(),
                                "cron_expr": "* * * * *",
                                "retention_count": 2
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

            // 2. Create valid local_nfs policy via API (201)
            let ok_resp = app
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
                                "name": "nfs-vol",
                                "driver": "volume_dir",
                                "target_path_or_db": src_dir.to_string_lossy(),
                                "secret_ref": "env:VOL_REF",
                                "x25519_public_key": pub_hex,
                                "dest_kind": "local_nfs",
                                "dest_uri": nfs_dir.to_string_lossy(),
                                "cron_expr": "* * * * *",
                                "retention_count": 1
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::CREATED);
            let created: Value =
                serde_json::from_slice(&to_bytes(ok_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let policy_id: PolicyId = created["data"]["id"].as_str().unwrap().parse().unwrap();

            // Force policy due in the past, then race 2 concurrent SKIP LOCKED workers
            let mut tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            sqlx::query(
                "UPDATE backup_policies SET next_run_at = now() - interval '2 minutes' WHERE id = $1",
            )
            .bind(policy_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;

            let now = Utc::now();
            let (c1, c2) = tokio::join!(
                claim_due_policies_for_workspace(
                    &app_pool,
                    state.audit_chain_key.as_bytes(),
                    ws,
                    now,
                    10,
                ),
                claim_due_policies_for_workspace(
                    &app_pool,
                    state.audit_chain_key.as_bytes(),
                    ws,
                    now,
                    10,
                ),
            );
            let total_claimed = c1.unwrap().len() + c2.unwrap().len();
            assert_eq!(
                total_claimed, 1,
                "SKIP LOCKED must claim due policy strictly once across 2 workers"
            );

            // 3. Seed 2 succeeded runs + prune with retention=1 and edge=0 -> >= 1 preserved
            let agent_cfg = BackupRuntimeConfig {
                workspace_id: ws,
                secrets_env_path: None,
                s3_writer: None,
                aws_creds: None,
                secret_overrides: Default::default(),
                allowed_volume_roots: vec![std::env::temp_dir()],
                allowed_local_nfs_roots: vec![std::env::temp_dir()],
            };
            let run_old = BackupRunId::new_v4();
            let run_new = BackupRunId::new_v4();
            let m_old = execute_run_backup(
                &agent_cfg,
                BackupRequest {
                    run_id: run_old,
                    policy_id,
                    driver: BackupDriver::VolumeDir,
                    target_path_or_db: src_dir.to_string_lossy().into_owned(),
                    secret_ref: SecretRefName::parse("env:VOL_REF").unwrap(),
                    x25519_public_key: pub_hex.clone(),
                    dest_kind: BackupDestKind::LocalNfs,
                    dest_uri: nfs_dir.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap();
            let m_new = execute_run_backup(
                &agent_cfg,
                BackupRequest {
                    run_id: run_new,
                    policy_id,
                    driver: BackupDriver::VolumeDir,
                    target_path_or_db: src_dir.to_string_lossy().into_owned(),
                    secret_ref: SecretRefName::parse("env:VOL_REF").unwrap(),
                    x25519_public_key: pub_hex,
                    dest_kind: BackupDestKind::LocalNfs,
                    dest_uri: nfs_dir.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap();

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            for (rid, m, mins_ago) in [(run_old, &m_old, 10), (run_new, &m_new, 1)] {
                sqlx::query(
                    "INSERT INTO backup_runs \
                     (id, workspace_id, policy_id, node_id, trigger_kind, status, artifact_uri, \
                      sha256_manifest, bytes_uncompressed, bytes_compressed, started_at, finished_at) \
                     VALUES ($1,$2,$3,$4,'manual','succeeded',$5,$6,$7,$8,$9,$9)",
                )
                .bind(rid.as_uuid())
                .bind(ws.as_uuid())
                .bind(policy_id.as_uuid())
                .bind(node_id.as_uuid())
                .bind(&m.artifact_uri)
                .bind(&m.sha256_manifest)
                .bind(m.bytes_uncompressed as i64)
                .bind(m.bytes_compressed as i64)
                .bind(now - ChronoDuration::minutes(mins_ago))
                .execute(&mut *tx)
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();

            prune_policy_retention(&app_pool, ws, policy_id, 0)
                .await
                .unwrap();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let surviving: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM backup_runs WHERE policy_id = $1 AND status = 'succeeded'",
            )
            .bind(policy_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(surviving, 1, "retention must always keep >= 1 succeeded run");

            // 4. Verify run_new creates trigger_kind = 'verify' + succeeded
            let verify_res = execute_verify_run(
                &app_pool,
                *state.audit_chain_key.as_bytes(),
                ws,
                Some(admin_id),
                None,
                None,
                run_new,
                None,
            )
            .await
            .unwrap();
            assert!(verify_res.verified);
            assert_eq!(verify_res.run.trigger_kind, BackupTriggerKind::Verify);
            assert_eq!(verify_res.run.status, BackupRunStatus::Succeeded);

            // 5. Admin + Step-Up /restore records step_up=true audit_event & never logs priv key
            let restore_bind = control_plane::auth::step_up_handlers::step_up_binding_sha256(
                control_plane::approvals::ACTION_BACKUP_RESTORE,
                &run_new.to_string(),
            );
            state
                .ephemeral_tokens
                .insert_async(
                    "sup-pg-restore",
                    EphemeralTokenPayload::step_up_with_binding(
                        admin_id,
                        ws,
                        sid,
                        Some(restore_bind),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let restore_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{run_new}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "sup-pg-restore")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": true,
                                "secret_ref": null,
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            // Tunnel isn't connected in this HTTP test -> 202 Accepted queued immediately, then transitions to failed while restore_dispatched audit row exists!
            assert_eq!(restore_resp.status(), StatusCode::ACCEPTED);
            let rst_json: Value =
                serde_json::from_slice(&to_bytes(restore_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let rst_run_id = rst_json["data"]["run"]["id"].as_str().unwrap();
            let mut rst_terminal = None;
            for _ in 0..40 {
                let st_resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(Method::GET)
                            .uri(format!("/api/v1/backups/runs/{rst_run_id}"))
                            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                            .header("x-workspace-id", ws.to_string())
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let body: Value =
                    serde_json::from_slice(&to_bytes(st_resp.into_body(), 65_536).await.unwrap())
                        .unwrap();
                let st = body["data"]["status"].as_str().unwrap().to_owned();
                if st == "failed" || st == "succeeded" {
                    rst_terminal = Some(st);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(rst_terminal.as_deref(), Some("failed"));

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit = sqlx::query(
                "SELECT step_up, metadata::text AS meta FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'backup_run.restore_dispatched' \
                 ORDER BY occurred_at DESC LIMIT 1",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert!(audit.get::<bool, _>("step_up"));
            assert!(!audit.get::<String, _>("meta").contains(priv_hex.as_str()));

            Ok(())
        },
        move || async move {
            teardown_lifo(cleanup_pool, vec![ws], vec![admin_id]).await;
        },
    )
    .await;

    migrator_pool.close().await;
    app_pool.close().await;
}
