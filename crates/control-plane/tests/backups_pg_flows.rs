#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::future::Future;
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
use control_plane::db::{begin_workspace_tx, build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::HeartbeatTiming;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{
    AppState, EphemeralTokenPayload, EphemeralTokenStore, TunnelHub, build_router,
};
use k8s_agent::backup::{BackupRequest, BackupRuntimeConfig, execute_run_backup};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::sync::{broadcast, watch};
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

fn live_db_urls() -> Option<(String, String)> {
    let m = std::env::var("MIGRATOR_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let a = std::env::var("DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    match (m, a) {
        (Some(migrator), Some(app)) => Some((migrator, app)),
        (None, None) => {
            eprintln!(
                "[SKIPPED: live PostgreSQL 16 env vars MIGRATOR_DATABASE_URL / DATABASE_URL not set]"
            );
            None
        }
        _ => panic!("both MIGRATOR_DATABASE_URL and DATABASE_URL must be set together"),
    }
}

async fn run_with_lifo_cleanup<F, Fut, C, CFut>(test_fn: F, cleanup_fn: C)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), String>>,
    C: FnOnce() -> CFut,
    CFut: Future<Output = ()>,
{
    let result = test_fn().await;
    cleanup_fn().await;
    if let Err(err) = result {
        panic!("{err}");
    }
}

async fn setup_ws_and_user(
    pool: &PgPool,
    ws: WorkspaceId,
    slug: &str,
    user: Option<(UserId, &str)>,
) -> Result<(), String> {
    sqlx::query("INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, $3)")
        .bind(ws.as_uuid())
        .bind(slug)
        .bind(format!("Test {slug}"))
        .execute(pool)
        .await
        .map_err(|e| format!("insert workspace {slug}: {e}"))?;
    if let Some((uid, email)) = user {
        sqlx::query("INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'Test', $3)")
            .bind(uid.as_uuid())
            .bind(email)
            .bind("$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .execute(pool)
            .await
            .map_err(|e| format!("insert user {email}: {e}"))?;
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')",
        )
        .bind(ws.as_uuid())
        .bind(uid.as_uuid())
        .execute(pool)
        .await
        .map_err(|e| format!("insert member: {e}"))?;
    }
    Ok(())
}

async fn teardown_lifo(pool: PgPool, ws_ids: Vec<WorkspaceId>, user_ids: Vec<UserId>) {
    let ws_uuids: Vec<Uuid> = ws_ids.iter().map(WorkspaceId::as_uuid).collect();
    let user_uuids: Vec<Uuid> = user_ids.iter().map(UserId::as_uuid).collect();
    let _ = sqlx::query("DELETE FROM audit_events WHERE workspace_id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM backup_runs WHERE workspace_id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM backup_policies WHERE workspace_id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM nodes WHERE workspace_id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM workspaces WHERE id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(&user_uuids)
        .execute(&pool)
        .await;
}

#[tokio::test]
async fn pg16_backups_policy_skip_locked_retention_verify_and_restore_audit() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };

    run_migrations(&migrator_url).await.expect("migrate pg16");
    let migrator_pool = build_pg_pool(&migrator_url).await.expect("migrator pool");
    let app_pool = build_pg_pool(&app_url).await.expect("app pool");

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

            sqlx::query(
                "INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, status, token_hash) \
                 VALUES ($1, $2, 'pg-bk-node-01', 'bare_metal', 'online', $3)",
            )
            .bind(node_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("hash-{}", Uuid::new_v4()))
            .execute(&migrator_pool)
            .await
            .map_err(|e| format!("insert node: {e}"))?;

            let cfg = pg_app_config(&app_url);
            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let (event_tx, _rx) = broadcast::channel(16);
            let state = AppState {
                pool: app_pool.clone(),
                config: cfg.clone(),
                readiness,
                tunnel_liveness: Arc::new(AtomicBool::new(true)),
                tunnel_hub: Arc::new(TunnelHub::with_timing(HeartbeatTiming::default())),
                ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
                event_tx,
                telemetry_ingest: TelemetryIngestBuffer::new(),
                shutdown: CancellationToken::new(),
            };
            let app = build_router(state.clone());

            let jwt = control_plane::auth::jwt::sign_access_token(
                cfg.jwt_secret(),
                admin_id,
                false,
                None,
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
                claim_due_policies_for_workspace(&app_pool, ws, now, 10),
                claim_due_policies_for_workspace(&app_pool, ws, now, 10),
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
                secret_overrides: Default::default(),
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
            state
                .ephemeral_tokens
                .insert(
                    "sup-pg-restore",
                    EphemeralTokenPayload::step_up(admin_id, ws, Uuid::new_v4()),
                    Duration::from_secs(30),
                )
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
            // Tunnel isn't connected in this HTTP test (502 AGENT_UNREACHABLE), but restore_dispatched audit row MUST exist!
            assert_eq!(restore_resp.status(), StatusCode::BAD_GATEWAY);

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
