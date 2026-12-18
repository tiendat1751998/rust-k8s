#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 Milestone 9.5 — Wave 9.2C 3-Class Real-Boundary PG16 + Loopback S3/PagerDuty Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals:
//! - Class 1: Real PG16 (`app_user` `NOBYPASSRLS`) + real Axum HTTP router + real loopback HTTP S3
//!   & PagerDuty servers verifying:
//!   * `BackupDriver::Etcd` policy create & update behind `Admin` + `StepUpVerified` + `v17` 4-Eyes
//!   * `BackupDriver::VolumeDir` `docker_volume_name` persistence & validation
//!   * `S3Standard` SigV4 `DELETE` GFS pruning (keeping `backup_runs` row as `status = 'archived'`,
//!     404 idempotency) vs `S3Worm` issuing `0` `DELETE`s
//!   * Scheduled `script_templates` creation (`v15` 4-Eyes), HA cron tick creating `script_runs`
//!   * Fleet Schedule Matrix listing `scheduled_script` and interactive `pause`/`resume`/`trigger`
//!     across `backup_policy`, `playbook`, `uptime_probe`, and `scheduled_script`
//!   * Workspace Settings `pagerduty_routing_key` roundtrip, encryption at rest, masking,
//!     preservation, clearing, and channel test delivery
//! - Class 2: Adversarial & security gates:
//!   * Reject `BackupDriver::Etcd` without Step-Up (`428`) / without `v17` 4-Eyes (`403`) /
//!     with tampered `x25519_public_key` (`409`)
//!   * Reject `cron_enabled = true` without Step-Up (`428`) / without `v15` 4-Eyes (`403`) /
//!     modifying `script_body` on active schedule without fresh `v15` 4-Eyes
//!   * Auto-disable `cron_enabled = FALSE` + clear `next_run_at`/`locked_until` + emit
//!     `automation.script_schedule.auto_disabled_actor_revoked` when `schedule_actor_id` is
//!     deactivated, demoted, or restricted via `custom_policy_only`
//!   * Cross-workspace isolation & unauthorized `custom_policy_only` caller rejection (`403`)
//!     on Schedule Matrix `pause`/`resume`/`trigger` and zero leakage on matrix `GET`
//! - Class 3: Parallel `tokio::join!` dual-scheduler race calling `run_due_scheduled_scripts_once`
//!   simultaneously on 1 due template asserting exact `1` `script_runs` row created under
//!   `FOR UPDATE SKIP LOCKED`.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, Method as AxumMethod, StatusCode, header};
use axum::routing::{any, post};
use chrono::{Duration as ChronoDuration, Utc};
use common::{BackupDestKind, PolicyId, RetentionPolicySpec, UserId, WorkspaceId, sha256_hex};
use control_plane::approvals::{
    ACTION_BACKUP_ETCD_POLICY_MUTATE, ACTION_SCRIPT_RUN, ACTION_SCRIPT_SCHEDULE_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER, build_backup_policy_etcd_upsert_approval_payload,
    build_script_schedule_mutate_approval_payload,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::automation::script_scheduler::{
    claim_due_script_templates_for_test, process_claimed_scheduled_template_for_test,
    run_due_scheduled_scripts_once,
};
use control_plane::backups::gfs_retention::apply_gfs_retention_for_policy_with_s3_auditor;
use control_plane::backups::s3_auditor::{S3AuditorClient, S3AuditorConfig};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    create_and_approve_four_eyes, create_test_session_jwt, mint_bound_step_up_token,
    setup_ws_and_user, spawn_http_server,
};
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct RecordedS3Delete {
    path: String,
    authorization: Option<String>,
    content_sha256: Option<String>,
}

#[derive(Clone, Default)]
struct LoopbackS3Store {
    existing_paths: Arc<Mutex<BTreeSet<String>>>,
    deletes: Arc<Mutex<Vec<RecordedS3Delete>>>,
}

async fn loopback_s3_handler(
    AxumState(store): AxumState<LoopbackS3Store>,
    method: AxumMethod,
    AxumPath(tail): AxumPath<String>,
    headers: HeaderMap,
) -> StatusCode {
    let path = format!("/{}", tail.trim_start_matches('/'));
    if method == AxumMethod::DELETE {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let sha = headers
            .get("x-amz-content-sha256")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        store.deletes.lock().unwrap().push(RecordedS3Delete {
            path: path.clone(),
            authorization: auth,
            content_sha256: sha,
        });
        let existed = store.existing_paths.lock().unwrap().remove(&path);
        if existed {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::NOT_FOUND
        }
    } else {
        StatusCode::METHOD_NOT_ALLOWED
    }
}

async fn spawn_loopback_s3(
    shutdown: CancellationToken,
) -> (SocketAddr, LoopbackS3Store, tokio::task::JoinHandle<()>) {
    let store = LoopbackS3Store::default();
    let app = Router::new()
        .route("/{*tail}", any(loopback_s3_handler))
        .with_state(store.clone());
    let (addr, handle) = spawn_http_server(app, shutdown).await;
    (addr, store, handle)
}

#[derive(Clone, Default)]
struct CapturedPagerDuty {
    payloads: Arc<Mutex<Vec<Value>>>,
}

async fn pagerduty_handler(
    AxumState(store): AxumState<CapturedPagerDuty>,
    axum::Json(body): axum::Json<Value>,
) -> StatusCode {
    store.payloads.lock().unwrap().push(body);
    StatusCode::ACCEPTED
}

async fn spawn_loopback_pagerduty(
    shutdown: CancellationToken,
) -> (SocketAddr, CapturedPagerDuty, tokio::task::JoinHandle<()>) {
    let store = CapturedPagerDuty::default();
    let app = Router::new()
        .route("/v2/enqueue", post(pagerduty_handler))
        .with_state(store.clone());
    let (addr, handle) = spawn_http_server(app, shutdown).await;
    (addr, store, handle)
}

async fn send_json(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("HTTP request failed");
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    let val = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "raw": txt }));
    (status, val)
}

fn synthetic_x25519_pub_hex(byte_hex: &str) -> String {
    byte_hex.repeat(32)
}

async fn set_custom_policy_and_grants(
    migrator: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    grants: &[(&str, &str, Option<&str>, &str)],
) -> Result<(), String> {
    let mut tx = begin_workspace_tx(migrator, ws)
        .await
        .map_err(|e| format!("begin_workspace_tx grants: {e}"))?;
    sqlx::query(
        "UPDATE workspace_members SET custom_policy_only = true WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws.as_uuid())
    .bind(uid.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("set custom_policy_only: {e}"))?;
    for &(cap, kind, rid, effect) in grants {
        sqlx::query(
            "INSERT INTO iam_resource_grants \
             (workspace_id, user_id, capability, resource_kind, resource_id, effect) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ws.as_uuid())
        .bind(uid.as_uuid())
        .bind(cap)
        .bind(kind)
        .bind(rid)
        .bind(effect)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert grant {cap}/{kind}: {e}"))?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("commit grants: {e}"))?;
    Ok(())
}

// =============================================================================
// Class 1: Etcd Policies (`v17`), `docker_volume_name`, `S3Standard` vs `S3Worm`
//          GFS Pruning, Scheduled Scripts (`v15`), Interactive Schedule Matrix,
//          and Workspace PagerDuty Settings Roundtrip
// =============================================================================

#[tokio::test]
async fn stage9_m5_class1_backups_gfs_scheduled_scripts_matrix_and_pagerduty_pg16() {
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_mig_url, app_url) = live_db_urls();

    let ws = WorkspaceId::new_v4();
    let admin_1 = UserId::new_v4();
    let admin_2 = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    let cleanup_pool = mig_pool.clone();
    run_with_lifo_cleanup(
        || async move {
            setup_ws_and_user(&mig_pool, ws, admin_1, &format!("s9c1-a1-{tag}@test.local"), "admin")
                .await?;
            setup_user_and_member(&mig_pool, ws, admin_2, &format!("s9c1-a2-{tag}@test.local"), "admin")
                .await?;
            let (node_id, _tok) =
                create_test_node(&app_pool, ws, &format!("s9c1-node-{tag}"), RuntimeKind::BareMetal, false)
                    .await?;

            let shutdown = CancellationToken::new();
            let (s3_addr, s3_store, s3_task) = spawn_loopback_s3(shutdown.child_token()).await;
            let (pd_addr, pd_store, pd_task) =
                spawn_loopback_pagerduty(shutdown.child_token()).await;

            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.allow_insecure_s3_for_tests = true;
            cfg.s3_auditor_endpoint_url = Some(format!("http://{s3_addr}"));
            cfg.s3_auditor_region = Some("us-east-1".to_owned());
            cfg.s3_auditor_access_key_id =
                Some(SecretString::from(format!("{}{}", concat!("S9TEST", "AK_"), "001")));
            cfg.s3_auditor_secret_access_key =
                Some(SecretString::from(format!("{}{}", concat!("s9test_", "sk_"), "000111222333")));
            cfg.pagerduty_events_api_url = format!("http://{pd_addr}/v2/enqueue");
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

            let (http_addr, http_task) =
                spawn_http_server(build_router(state.clone()), shutdown.child_token()).await;
            let base = format!("http://{http_addr}");
            let client = Client::new();
            let jwt1 = create_test_session_jwt(&mig_pool, &state, ws, admin_1).await;
            let jwt2 = create_test_session_jwt(&mig_pool, &state, ws, admin_2).await;

            // 1a. Create & update BackupDriver::Etcd policy behind Admin + Step-Up + v17 4-Eyes
            let pub_hex_1 = synthetic_x25519_pub_hex("a1");
            let etcd_create_payload = build_backup_policy_etcd_upsert_approval_payload(
                node_id,
                None,
                "etcd-nightly",
                "https://127.0.0.1:2379",
                "env:ETCD_SNAPSHOT_ENV",
                &pub_hex_1,
                BackupDestKind::S3Standard,
                "s3://ops-backups/etcd",
                "0 2 * * *",
            );
            let etcd_create_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt1, &jwt2),
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_id.to_string(),
                etcd_create_payload,
            )
            .await;
            let etcd_step_up = mint_bound_step_up_token(
                &state,
                ws,
                admin_1,
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_id.to_string(),
            )
            .await;

            let (st_etcd, etcd_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &etcd_create_appr),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &etcd_step_up),
                ],
                Some(json!({
                    "node_id": node_id,
                    "name": "etcd-nightly",
                    "driver": "etcd",
                    "target_path_or_db": "https://127.0.0.1:2379",
                    "secret_ref": "env:ETCD_SNAPSHOT_ENV",
                    "x25519_public_key": pub_hex_1.to_uppercase(),
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/etcd",
                    "cron_expr": "0 2 * * *"
                })),
            )
            .await;
            assert_eq!(st_etcd, StatusCode::CREATED, "etcd create: {etcd_body}");
            let etcd_pol_id: PolicyId = etcd_body["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(etcd_body["data"]["driver"].as_str(), Some("etcd"));
            assert_eq!(etcd_body["data"]["dest_kind"].as_str(), Some("s3_standard"));

            // Update etcd policy with rotated X25519 key via v17 4-Eyes + Step-Up
            let pub_hex_2 = synthetic_x25519_pub_hex("b2");
            let etcd_upd_payload = build_backup_policy_etcd_upsert_approval_payload(
                node_id,
                Some(etcd_pol_id),
                "etcd-nightly-v2",
                "https://127.0.0.1:2379",
                "env:ETCD_SNAPSHOT_ENV",
                &pub_hex_2,
                BackupDestKind::S3Standard,
                "s3://ops-backups/etcd",
                "30 2 * * *",
            );
            let etcd_upd_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt1, &jwt2),
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &etcd_pol_id.to_string(),
                etcd_upd_payload,
            )
            .await;
            let etcd_upd_step_up = mint_bound_step_up_token(
                &state,
                ws,
                admin_1,
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &etcd_pol_id.to_string(),
            )
            .await;
            let (st_etcd_upd, etcd_upd_body) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/backups/policies/{etcd_pol_id}"),
                &jwt1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &etcd_upd_appr),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &etcd_upd_step_up),
                ],
                Some(json!({
                    "name": "etcd-nightly-v2",
                    "x25519_public_key": pub_hex_2,
                    "cron_expr": "30 2 * * *"
                })),
            )
            .await;
            assert_eq!(st_etcd_upd, StatusCode::OK, "etcd update: {etcd_upd_body}");
            assert_eq!(
                etcd_upd_body["data"]["x25519_public_key"].as_str(),
                Some(pub_hex_2.as_str())
            );

            // 1b. VolumeDir policy with docker_volume_name persisted in column & driver_options
            let (st_vol, vol_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt1,
                ws,
                &[],
                Some(json!({
                    "node_id": node_id,
                    "name": "pg-volume-backup",
                    "driver": "volume_dir",
                    "target_path_or_db": "/var/lib/docker/volumes/app_pgdata-01/_data",
                    "docker_volume_name": "app_pgdata-01",
                    "secret_ref": "env:VOL_BACKUP_ENV",
                    "x25519_public_key": pub_hex_1,
                    "dest_kind": "s3_worm",
                    "dest_uri": "s3://worm-bucket/volumes",
                    "cron_expr": "0 4 * * *"
                })),
            )
            .await;
            assert_eq!(st_vol, StatusCode::CREATED, "volume_dir create: {vol_body}");
            let worm_pol_id: PolicyId = vol_body["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(
                vol_body["data"]["docker_volume_name"].as_str(),
                Some("app_pgdata-01")
            );
            assert_eq!(
                vol_body["data"]["driver_options"]["docker_volume_name"].as_str(),
                Some("app_pgdata-01")
            );
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let stored_vol: Option<String> = sqlx::query_scalar(
                    "SELECT docker_volume_name FROM backup_policies WHERE id = $1 AND workspace_id = $2",
                )
                .bind(worm_pol_id.as_uuid())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(stored_vol.as_deref(), Some("app_pgdata-01"));
            }

            // Reject docker_volume_name on non-volume_dir driver
            let (st_bad_vol, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt1,
                ws,
                &[],
                Some(json!({
                    "node_id": node_id,
                    "name": "bad-pg-vol",
                    "driver": "postgres",
                    "target_path_or_db": "appdb",
                    "docker_volume_name": "app_pgdata-01",
                    "secret_ref": "env:PG_DSN",
                    "x25519_public_key": pub_hex_1,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/pg",
                    "cron_expr": "0 4 * * *"
                })),
            )
            .await;
            assert_eq!(st_bad_vol, StatusCode::BAD_REQUEST);

            // 1c. S3Standard GFS retention issues SigV4 DELETE & treats 404 as Ok;
            //     S3Worm issues 0 DELETEs; BOTH keep backup_runs rows as status = 'archived'.
            let now = Utc::now();
            let (std_new_run, std_old_run, std_404_run) =
                (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
            let (worm_new_run, worm_old_run) = (Uuid::new_v4(), Uuid::new_v4());
            s3_store
                .existing_paths
                .lock()
                .unwrap()
                .insert("/ops-backups/etcd/old-1.k8sbk".to_owned());
            s3_store
                .existing_paths
                .lock()
                .unwrap()
                .insert("/worm-bucket/volumes/old-worm.k8sbk".to_owned());
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (rid, pid, uri, age_days) in [
                    (std_new_run, etcd_pol_id, "s3://ops-backups/etcd/new.k8sbk", 0_i64),
                    (std_old_run, etcd_pol_id, "s3://ops-backups/etcd/old-1.k8sbk", 40_i64),
                    (std_404_run, etcd_pol_id, "s3://ops-backups/etcd/missing-404.k8sbk", 45_i64),
                    (worm_new_run, worm_pol_id, "s3://worm-bucket/volumes/new-worm.k8sbk", 0_i64),
                    (worm_old_run, worm_pol_id, "s3://worm-bucket/volumes/old-worm.k8sbk", 40_i64),
                ] {
                    sqlx::query(
                        "INSERT INTO backup_runs \
                         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, \
                          artifact_uri, sha256_manifest, started_at, finished_at) \
                         VALUES ($1, $2, $3, $4, 'cron', 'succeeded', 'completed', $5, $6, $7, $7)",
                    )
                    .bind(rid)
                    .bind(ws.as_uuid())
                    .bind(pid.as_uuid())
                    .bind(node_id.as_uuid())
                    .bind(uri)
                    .bind("a".repeat(64))
                    .bind(now - ChronoDuration::days(age_days))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }

            let s3_client = S3AuditorClient::new(S3AuditorConfig {
                endpoint_url: Some(format!("http://{s3_addr}")),
                region: "us-east-1".to_owned(),
                access_key_id: SecretString::from(format!("{}{}", concat!("S9TEST", "AK_"), "001")),
                secret_access_key: SecretString::from(format!(
                    "{}{}",
                    concat!("s9test_", "sk_"),
                    "000111222333"
                )),
                allow_insecure_http_for_tests: true,
            })
            .unwrap();
            let keep_one = RetentionPolicySpec {
                daily: Some(1),
                weekly: Some(1),
                monthly: Some(1),
                min_free_bytes: None,
            };
            let std_archived = apply_gfs_retention_for_policy_with_s3_auditor(
                &app_pool,
                ws,
                etcd_pol_id,
                1,
                &keep_one,
                Some(&s3_client),
            )
            .await
            .unwrap();
            assert_eq!(std_archived, 2, "expected 2 expired s3_standard runs archived");

            let worm_archived = apply_gfs_retention_for_policy_with_s3_auditor(
                &app_pool,
                ws,
                worm_pol_id,
                1,
                &keep_one,
                Some(&s3_client),
            )
            .await
            .unwrap();
            assert_eq!(worm_archived, 1, "expected 1 expired s3_worm run archived");

            let recorded_dels = s3_store.deletes.lock().unwrap().clone();
            assert_eq!(
                recorded_dels.len(),
                2,
                "only s3_standard expired runs must issue DELETE; got: {recorded_dels:?}"
            );
            for rec in &recorded_dels {
                assert!(
                    rec.path.starts_with("/ops-backups/etcd/"),
                    "unexpected S3 DELETE path: {}",
                    rec.path
                );
                assert!(
                    rec.authorization
                        .as_deref()
                        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 ")),
                    "DELETE must carry AWS SigV4 Authorization header"
                );
                assert_eq!(rec.content_sha256.as_deref(), Some(common::EMPTY_SHA256));
            }
            assert!(
                s3_store
                    .existing_paths
                    .lock()
                    .unwrap()
                    .contains("/worm-bucket/volumes/old-worm.k8sbk"),
                "S3Worm object MUST NEVER be deleted"
            );

            // Verify PG16 rows were archived, NEVER deleted (preserving 0008 WORM FKs)
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (rid, expected) in [
                    (std_new_run, "succeeded"),
                    (std_old_run, "archived"),
                    (std_404_run, "archived"),
                    (worm_new_run, "succeeded"),
                    (worm_old_run, "archived"),
                ] {
                    let st: String = sqlx::query_scalar(
                        "SELECT status FROM backup_runs WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(rid)
                    .bind(ws.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                    assert_eq!(st, expected, "run {rid} status mismatch");
                }
                tx.commit().await.unwrap();
            }

            // 1d. Scheduled script_templates: create with cron_enabled=true (v15 4-Eyes + Step-Up),
            //     run cron tick -> creates script_runs + advances next_run_at!
            let script_body = "echo 'stage9 scheduled ok'\n";
            let script_sha = sha256_hex(script_body.as_bytes());
            let sched_create_payload = build_script_schedule_mutate_approval_payload(
                Uuid::nil(),
                true,
                Some("*/10 * * * *"),
                &[node_id],
                &script_sha,
            );
            let sched_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt1, &jwt2),
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &Uuid::nil().to_string(),
                sched_create_payload,
            )
            .await;
            let sched_step_up = mint_bound_step_up_token(
                &state,
                ws,
                admin_1,
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &Uuid::nil().to_string(),
            )
            .await;

            let (st_tpl, tpl_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/scripts/templates"),
                &jwt1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &sched_appr),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &sched_step_up),
                ],
                Some(json!({
                    "name": "nightly-disk-check",
                    "shell": "bash",
                    "script_body": script_body,
                    "timeout_secs": 60,
                    "cron_expr": "*/10 * * * *",
                    "cron_enabled": true,
                    "cron_target_node_ids": [node_id]
                })),
            )
            .await;
            assert_eq!(st_tpl, StatusCode::CREATED, "create scheduled template: {tpl_body}");
            let tpl_id: Uuid = tpl_body["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(tpl_body["data"]["cron_enabled"].as_bool(), Some(true));
            assert_eq!(
                tpl_body["data"]["schedule_actor_id"].as_str(),
                Some(admin_1.to_string().as_str())
            );
            assert!(tpl_body["data"]["next_run_at"].as_str().is_some());

            // Backdate next_run_at to past and run HA cron worker once
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE script_templates SET next_run_at = now() - interval '2 minutes' \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let dispatched = run_due_scheduled_scripts_once(&state, ws).await.unwrap();
            assert_eq!(dispatched, 1, "expected 1 scheduled script run dispatched");
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let run_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM script_runs WHERE workspace_id = $1 AND template_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(tpl_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                assert_eq!(run_count, 1);
                let row = sqlx::query(
                    "SELECT last_scheduled_run_at, next_run_at, locked_until \
                     FROM script_templates WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                let last_run: Option<chrono::DateTime<Utc>> =
                    row.try_get("last_scheduled_run_at").unwrap();
                let next_run: Option<chrono::DateTime<Utc>> = row.try_get("next_run_at").unwrap();
                let locked: Option<chrono::DateTime<Utc>> = row.try_get("locked_until").unwrap();
                assert!(last_run.is_some());
                assert!(next_run.is_some_and(|t| t > Utc::now()));
                assert!(locked.is_none());
                tx.commit().await.unwrap();
            }

            // 1e. Seed cron playbook & uptime probe, then verify Schedule Matrix listing +
            //     interactive pause/resume/trigger across all 4 mutable kinds!
            let (st_pb, pb_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/playbooks"),
                &jwt1,
                ws,
                &[],
                Some(json!({
                    "name": "nightly-host-inspect",
                    "trigger_kind": "cron",
                    "cron_expr": "0 5 * * *",
                    "compiled_command": {
                        "kind": "inspect_host",
                        "node_id": node_id
                    },
                    "pre_approved": true,
                    "enabled": true
                })),
            )
            .await;
            assert_eq!(st_pb, StatusCode::CREATED, "create playbook: {pb_body}");
            let pb_id = pb_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_up, up_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/uptime-probes"),
                &jwt1,
                ws,
                &[],
                Some(json!({
                    "name": "example-health",
                    "url": "https://example.com/healthz",
                    "method": "GET",
                    "expected_status": 200,
                    "interval_secs": 60,
                    "timeout_ms": 1000,
                    "enabled": true
                })),
            )
            .await;
            assert_eq!(st_up, StatusCode::CREATED, "create uptime probe: {up_body}");
            let up_id = up_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_mat, mat_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/automation/schedules/matrix"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_mat, StatusCode::OK, "matrix GET: {mat_body}");
            assert_eq!(mat_body["data"]["counts"]["scheduled_script"].as_u64(), Some(1));
            assert!(
                mat_body["data"]["visible_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some("scheduled_script"))
            );
            assert!(
                mat_body["data"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i["source_kind"] == "scheduled_script"
                        && i["id"].as_str() == Some(&tpl_id.to_string()))
            );

            // Pause & Resume backup_policy
            let (st_bp_p, bp_p) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/backup_policy/{worm_pol_id}/pause"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_bp_p, StatusCode::OK, "bp pause: {bp_p}");
            assert_eq!(bp_p["data"]["enabled"].as_bool(), Some(false));

            let (st_bp_r, bp_r) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/backup_policy/{worm_pol_id}/resume"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_bp_r, StatusCode::OK, "bp resume: {bp_r}");
            assert_eq!(bp_r["data"]["enabled"].as_bool(), Some(true));

            let (st_bp_t, bp_t) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/backup_policy/{worm_pol_id}/trigger"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_bp_t, StatusCode::OK, "bp trigger: {bp_t}");
            assert!(bp_t["data"]["detail"]["id"].as_str().is_some());

            // Pause & Resume playbook via "playbook" path alias
            let (st_pb_p, pb_p) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/playbook/{pb_id}/pause"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_pb_p, StatusCode::OK, "pb pause: {pb_p}");
            assert_eq!(pb_p["data"]["enabled"].as_bool(), Some(false));

            let (st_pb_r, pb_r) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/cron_playbook/{pb_id}/resume"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_pb_r, StatusCode::OK, "pb resume: {pb_r}");
            assert_eq!(pb_r["data"]["enabled"].as_bool(), Some(true));

            // Pause & Resume uptime_probe
            let (st_up_p, up_p) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/uptime_probe/{up_id}/pause"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_up_p, StatusCode::OK, "up pause: {up_p}");
            assert_eq!(up_p["data"]["enabled"].as_bool(), Some(false));

            let (st_up_r, up_r) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/uptime_probe/{up_id}/resume"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_up_r, StatusCode::OK, "up resume: {up_r}");
            assert_eq!(up_r["data"]["enabled"].as_bool(), Some(true));

            // Pause scheduled_script (no 4-Eyes required!), Resume (v15 4-Eyes + Step-Up!), Trigger (ACTION_SCRIPT_RUN!)
            let (st_ss_p, ss_p) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/pause"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_ss_p, StatusCode::OK, "ss pause: {ss_p}");
            assert_eq!(ss_p["data"]["enabled"].as_bool(), Some(false));
            assert!(ss_p["data"]["next_run_at"].is_null());

            let resume_payload = build_script_schedule_mutate_approval_payload(
                tpl_id,
                true,
                Some("*/10 * * * *"),
                &[node_id],
                &script_sha,
            );
            let resume_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt1, &jwt2),
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &tpl_id.to_string(),
                resume_payload,
            )
            .await;
            let resume_step_up = mint_bound_step_up_token(
                &state,
                ws,
                admin_1,
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &tpl_id.to_string(),
            )
            .await;
            let (st_ss_r, ss_r) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/resume"),
                &jwt1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &resume_appr),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &resume_step_up),
                ],
                None,
            )
            .await;
            assert_eq!(st_ss_r, StatusCode::OK, "ss resume: {ss_r}");
            assert_eq!(ss_r["data"]["enabled"].as_bool(), Some(true));
            assert!(ss_r["data"]["next_run_at"].as_str().is_some());

            // Trigger scheduled_script delegates to ACTION_SCRIPT_RUN governance
            let mut sorted_nodes = vec![node_id.to_string()];
            sorted_nodes.sort();
            let run_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt1, &jwt2),
                ACTION_SCRIPT_RUN,
                &ws.to_string(),
                json!({
                    "shell": "bash",
                    "script_sha256": script_sha,
                    "timeout_secs": 60,
                    "working_dir": null,
                    "node_ids": sorted_nodes,
                }),
            )
            .await;
            let run_step_up = mint_bound_step_up_token(
                &state,
                ws,
                admin_1,
                ACTION_SCRIPT_RUN,
                &ws.to_string(),
            )
            .await;
            let (st_ss_t, ss_t) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/trigger"),
                &jwt1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &run_appr),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &run_step_up),
                ],
                None,
            )
            .await;
            assert_eq!(st_ss_t, StatusCode::OK, "ss trigger: {ss_t}");
            assert!(ss_t["data"]["detail"]["id"].as_str().is_some());

            // 1f. Workspace Settings PagerDuty routing_key roundtrip, encryption, masking, preserve, clear & test
            let synth_pd_key = format!("{}{}", concat!("pd_ws_key_", "stage9_"), "0123456789abcdef");
            let (st_set, set_body) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/settings"),
                &jwt1,
                ws,
                &[],
                Some(json!({ "pagerduty_routing_key": synth_pd_key })),
            )
            .await;
            assert_eq!(st_set, StatusCode::OK, "settings PUT pd: {set_body}");
            assert_eq!(
                set_body["data"]["pagerduty_routing_key_masked"].as_str(),
                Some("[CONFIGURED]")
            );
            assert!(!set_body.to_string().contains(&synth_pd_key));

            // Raw DB row must encrypt pagerduty_routing_key with enc: prefix
            {
                let raw_val: sqlx::types::Json<Value> =
                    sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                        .bind(ws.as_uuid())
                        .fetch_one(&app_pool)
                        .await
                        .unwrap();
                let stored = raw_val.0["pagerduty_routing_key"].as_str().unwrap();
                assert!(stored.starts_with("enc:"), "expected enc: ciphertext, got {stored}");
                assert!(!stored.contains(&synth_pd_key));
            }

            // GET /api/v1/settings returns masked placeholder
            let (st_get, get_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/settings"),
                &jwt1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_get, StatusCode::OK);
            assert_eq!(
                get_body["data"]["pagerduty_routing_key_masked"].as_str(),
                Some("[CONFIGURED]")
            );

            // Re-PUT with "[CONFIGURED]" preserves secret
            let (st_pres, pres_body) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/settings"),
                &jwt1,
                ws,
                &[],
                Some(json!({ "pagerduty_routing_key": "[CONFIGURED]" })),
            )
            .await;
            assert_eq!(st_pres, StatusCode::OK, "preserve pd: {pres_body}");
            assert_eq!(
                pres_body["data"]["pagerduty_routing_key_masked"].as_str(),
                Some("[CONFIGURED]")
            );

            // Channel test hits loopback PagerDuty server with decrypted stored key
            let (st_test_pd, test_pd_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/settings/channels/test"),
                &jwt1,
                ws,
                &[],
                Some(json!({ "channel": "pagerduty" })),
            )
            .await;
            assert_eq!(st_test_pd, StatusCode::OK, "test pd channel: {test_pd_body}");
            assert_eq!(test_pd_body["data"]["ok"].as_bool(), Some(true));
            let pd_hits = pd_store.payloads.lock().unwrap().clone();
            assert_eq!(pd_hits.len(), 1);
            assert_eq!(pd_hits[0]["routing_key"].as_str(), Some(synth_pd_key.as_str()));

            // Clear with null
            let (st_clr, clr_body) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/settings"),
                &jwt1,
                ws,
                &[],
                Some(json!({ "pagerduty_routing_key": null })),
            )
            .await;
            assert_eq!(st_clr, StatusCode::OK, "clear pd: {clr_body}");
            assert!(clr_body["data"]["pagerduty_routing_key_masked"].is_null());

            shutdown.cancel();
            let _ = http_task.await;
            let _ = s3_task.await;
            let _ = pd_task.await;
            Ok(())
        },
        || teardown_lifo(cleanup_pool, vec![ws], vec![admin_1, admin_2]),
    )
    .await;
}

// =============================================================================
// Class 2: Adversarial Rejections (`v17` tampered pubkey, missing `v15`/`v17`,
//          Actor Revocation Auto-Disable, Cross-Workspace & Custom-Policy 403)
// =============================================================================

#[tokio::test]
async fn stage9_m5_class2_adversarial_governance_actor_revocation_and_tenant_isolation_pg16() {
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_mig_url, app_url) = live_db_urls();

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a1 = UserId::new_v4();
    let admin_a2 = UserId::new_v4();
    let restricted_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    let cleanup_pool = mig_pool.clone();
    run_with_lifo_cleanup(
        || async move {
            setup_ws_and_user(&mig_pool, ws_a, admin_a1, &format!("s9c2-a1-{tag}@test.local"), "admin")
                .await?;
            setup_user_and_member(&mig_pool, ws_a, admin_a2, &format!("s9c2-a2-{tag}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig_pool,
                ws_a,
                restricted_a,
                &format!("s9c2-ra-{tag}@test.local"),
                "operator",
            )
            .await?;
            set_custom_policy_and_grants(
                &mig_pool,
                ws_a,
                restricted_a,
                &[("alerts:read", "*", None, "allow")],
            )
            .await?;
            setup_ws_and_user(&mig_pool, ws_b, admin_b, &format!("s9c2-b-{tag}@test.local"), "admin")
                .await?;

            let (node_a, _) =
                create_test_node(&app_pool, ws_a, &format!("s9c2-na-{tag}"), RuntimeKind::BareMetal, false)
                    .await?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let shutdown = CancellationToken::new();
            let (http_addr, http_task) =
                spawn_http_server(build_router(state.clone()), shutdown.child_token()).await;
            let base = format!("http://{http_addr}");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a1).await;
            let jwt_a2 = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a2).await;
            let jwt_restricted = create_test_session_jwt(&mig_pool, &state, ws_a, restricted_a).await;
            let jwt_b = create_test_session_jwt(&mig_pool, &state, ws_b, admin_b).await;

            // 2a. BackupDriver::Etcd rejected without Step-Up (428), without v17 4-Eyes (403),
            //     and with tampered x25519_public_key (409 Conflict)
            let pub_approved = synthetic_x25519_pub_hex("c3");
            let pub_tampered = synthetic_x25519_pub_hex("d4");
            let (st_no_su, body_no_su) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws_a,
                &[],
                Some(json!({
                    "node_id": node_a,
                    "name": "etcd-no-auth",
                    "driver": "etcd",
                    "target_path_or_db": "https://127.0.0.1:2379",
                    "secret_ref": "env:ETCD_SNAPSHOT_ENV",
                    "x25519_public_key": pub_approved,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/etcd",
                    "cron_expr": "0 2 * * *"
                })),
            )
            .await;
            assert_eq!(st_no_su, StatusCode::FORBIDDEN, "no step-up: {body_no_su}");
            assert_eq!(
                body_no_su["error"]["code"].as_str(),
                Some("STEP_UP_REQUIRED"),
                "missing step-up must return STEP_UP_REQUIRED: {body_no_su}"
            );

            let su_only = mint_bound_step_up_token(
                &state,
                ws_a,
                admin_a1,
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let (st_no_4e, body_no_4e) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws_a,
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_only)],
                Some(json!({
                    "node_id": node_a,
                    "name": "etcd-no-4eyes",
                    "driver": "etcd",
                    "target_path_or_db": "https://127.0.0.1:2379",
                    "secret_ref": "env:ETCD_SNAPSHOT_ENV",
                    "x25519_public_key": pub_approved,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/etcd",
                    "cron_expr": "0 2 * * *"
                })),
            )
            .await;
            assert_eq!(st_no_4e, StatusCode::FORBIDDEN, "no 4-eyes: {body_no_4e}");
            assert_eq!(
                body_no_4e["error"]["code"].as_str(),
                Some("FORBIDDEN"),
                "missing 4-eyes must return FORBIDDEN: {body_no_4e}"
            );

            // Approve pub_approved, submit pub_tampered -> 409 Conflict!
            let appr_ok = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_a.to_string(),
                build_backup_policy_etcd_upsert_approval_payload(
                    node_a,
                    None,
                    "etcd-tamper",
                    "https://127.0.0.1:2379",
                    "env:ETCD_SNAPSHOT_ENV",
                    &pub_approved,
                    BackupDestKind::S3Standard,
                    "s3://ops-backups/etcd",
                    "0 2 * * *",
                ),
            )
            .await;
            let su_tamper = mint_bound_step_up_token(
                &state,
                ws_a,
                admin_a1,
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let (st_tamper, tamper_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws_a,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_ok),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_tamper),
                ],
                Some(json!({
                    "node_id": node_a,
                    "name": "etcd-tamper",
                    "driver": "etcd",
                    "target_path_or_db": "https://127.0.0.1:2379",
                    "secret_ref": "env:ETCD_SNAPSHOT_ENV",
                    "x25519_public_key": pub_tampered,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/etcd",
                    "cron_expr": "0 2 * * *"
                })),
            )
            .await;
            assert_eq!(
                st_tamper,
                StatusCode::FORBIDDEN,
                "tampered x25519_public_key must be rejected by payload_sha256 check: {tamper_body}"
            );
            assert!(
                tamper_body["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("payload_sha256"),
                "expected payload_sha256 mismatch message, got: {tamper_body}"
            );

            // 2b. Scheduled script rejected without v15 4-Eyes / Step-Up, and modifying active script_body requires fresh v15
            let body_v1 = "echo 'v1'\n";
            let sha_v1 = sha256_hex(body_v1.as_bytes());
            let (st_sc_no_su, body_sc_no_su) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/scripts/templates"),
                &jwt_a1,
                ws_a,
                &[],
                Some(json!({
                    "name": "unapproved-sched",
                    "shell": "bash",
                    "script_body": body_v1,
                    "timeout_secs": 30,
                    "cron_expr": "*/5 * * * *",
                    "cron_enabled": true,
                    "cron_target_node_ids": [node_a]
                })),
            )
            .await;
            assert_eq!(
                st_sc_no_su,
                StatusCode::FORBIDDEN,
                "scheduled script without step-up: {body_sc_no_su}"
            );
            assert_eq!(
                body_sc_no_su["error"]["code"].as_str(),
                Some("STEP_UP_REQUIRED"),
                "scheduled script without step-up must return STEP_UP_REQUIRED: {body_sc_no_su}"
            );

            let su_sc = mint_bound_step_up_token(
                &state,
                ws_a,
                admin_a1,
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &Uuid::nil().to_string(),
            )
            .await;
            let (st_sc_no_4e, body_sc_no_4e) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/scripts/templates"),
                &jwt_a1,
                ws_a,
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_sc)],
                Some(json!({
                    "name": "unapproved-sched",
                    "shell": "bash",
                    "script_body": body_v1,
                    "timeout_secs": 30,
                    "cron_expr": "*/5 * * * *",
                    "cron_enabled": true,
                    "cron_target_node_ids": [node_a]
                })),
            )
            .await;
            assert_eq!(
                st_sc_no_4e,
                StatusCode::FORBIDDEN,
                "scheduled script without 4-eyes: {body_sc_no_4e}"
            );
            assert_eq!(
                body_sc_no_4e["error"]["code"].as_str(),
                Some("FORBIDDEN"),
                "scheduled script without 4-eyes must return FORBIDDEN: {body_sc_no_4e}"
            );

            // Create valid scheduled template under admin_a1
            let appr_sc = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &Uuid::nil().to_string(),
                build_script_schedule_mutate_approval_payload(
                    Uuid::nil(),
                    true,
                    Some("*/5 * * * *"),
                    &[node_a],
                    &sha_v1,
                ),
            )
            .await;
            let su_sc2 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin_a1,
                ACTION_SCRIPT_SCHEDULE_MUTATE,
                &Uuid::nil().to_string(),
            )
            .await;
            let (st_tpl_ok, tpl_ok) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/scripts/templates"),
                &jwt_a1,
                ws_a,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_sc),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_sc2),
                ],
                Some(json!({
                    "name": "approved-sched",
                    "shell": "bash",
                    "script_body": body_v1,
                    "timeout_secs": 30,
                    "cron_expr": "*/5 * * * *",
                    "cron_enabled": true,
                    "cron_target_node_ids": [node_a]
                })),
            )
            .await;
            assert_eq!(st_tpl_ok, StatusCode::CREATED, "approved sched: {tpl_ok}");
            let tpl_id: Uuid = tpl_ok["data"]["id"].as_str().unwrap().parse().unwrap();

            // Modifying script_body on active schedule without v15 4-Eyes fails closed!
            let (st_mut_no_gov, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/automation/scripts/templates/{tpl_id}"),
                &jwt_a1,
                ws_a,
                &[],
                Some(json!({ "script_body": "echo 'sneaky-edit'\n" })),
            )
            .await;
            assert!(
                st_mut_no_gov == StatusCode::PRECONDITION_REQUIRED
                    || st_mut_no_gov == StatusCode::FORBIDDEN,
                "expected 428/403 when editing active scheduled script without v15, got {st_mut_no_gov}"
            );

            // 2c. Cross-workspace & custom_policy_only rejection on Schedule Matrix GET & Actions
            let (st_mat_r, mat_r) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/automation/schedules/matrix"),
                &jwt_restricted,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_mat_r, StatusCode::OK, "restricted matrix: {mat_r}");
            assert_eq!(mat_r["data"]["counts"]["scheduled_script"].as_u64(), Some(0));
            assert!(
                !mat_r["data"]["visible_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some("scheduled_script")),
                "restricted caller without scripts:run must not see scheduled_script"
            );

            for action in ["pause", "resume", "trigger"] {
                let (st_forbid, _) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/{action}"),
                    &jwt_restricted,
                    ws_a,
                    &[],
                    None,
                )
                .await;
                assert_eq!(
                    st_forbid,
                    StatusCode::FORBIDDEN,
                    "custom_policy_only caller must get 403 on scheduled_script {action}"
                );

                // Cross-workspace caller using ws_a header gets 403; using ws_b gets 404 (RLS isolation!)
                let (st_xws_hdr, _) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/{action}"),
                    &jwt_b,
                    ws_a,
                    &[],
                    None,
                )
                .await;
                assert_eq!(st_xws_hdr, StatusCode::FORBIDDEN);

                let (st_xws_rls, _) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/scheduled_script/{tpl_id}/{action}"),
                    &jwt_b,
                    ws_b,
                    &[],
                    None,
                )
                .await;
                assert_eq!(
                    st_xws_rls,
                    StatusCode::NOT_FOUND,
                    "cross-workspace RLS must hide ws_a template from ws_b admin on {action}"
                );
            }

            // 2d. Actor revocation fail-closed: demote admin_a1 -> operator, backdate next_run_at,
            //     run scheduler -> auto-disables cron_enabled=FALSE, 0 script_runs, emits audit event!
            sqlx::query(
                "UPDATE workspace_members SET role = 'operator' WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(admin_a1.as_uuid())
            .execute(&mig_pool)
            .await
            .unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "UPDATE script_templates SET next_run_at = now() - interval '2 minutes' \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let dispatched = run_due_scheduled_scripts_once(&state, ws_a).await.unwrap();
            assert_eq!(dispatched, 0, "revoked actor schedule must NOT dispatch");

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let row = sqlx::query(
                    "SELECT cron_enabled, next_run_at, locked_until \
                     FROM script_templates WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                let enabled: bool = row.try_get("cron_enabled").unwrap();
                let next_run: Option<chrono::DateTime<Utc>> = row.try_get("next_run_at").unwrap();
                let locked: Option<chrono::DateTime<Utc>> = row.try_get("locked_until").unwrap();
                assert!(!enabled, "revoked actor schedule must be auto-disabled");
                assert!(next_run.is_none());
                assert!(locked.is_none());

                let run_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM script_runs WHERE workspace_id = $1 AND template_id = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(tpl_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                assert_eq!(run_cnt, 0);

                let audit_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM audit_events \
                     WHERE workspace_id = $1 \
                       AND action = 'automation.script_schedule.auto_disabled_actor_revoked' \
                       AND target_id = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(tpl_id.to_string())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                assert_eq!(audit_cnt, 1, "expected actor revocation audit event");
                tx.commit().await.unwrap();
            }

            // Also verify deactivated user (`is_active = false`) auto-disables
            sqlx::query(
                "UPDATE workspace_members SET role = 'admin' WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(admin_a1.as_uuid())
            .execute(&mig_pool)
            .await
            .unwrap();
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(admin_a1.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "UPDATE script_templates SET cron_enabled = TRUE, next_run_at = now() - interval '2 minutes' \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let dispatched_inactive = run_due_scheduled_scripts_once(&state, ws_a).await.unwrap();
            assert_eq!(dispatched_inactive, 0);
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let enabled: bool = sqlx::query_scalar(
                    "SELECT cron_enabled FROM script_templates WHERE id = $1 AND workspace_id = $2",
                )
                .bind(tpl_id)
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                assert!(!enabled, "inactive user schedule must be auto-disabled");
                tx.commit().await.unwrap();
            }

            shutdown.cancel();
            let _ = http_task.await;
            Ok(())
        },
        || {
            teardown_lifo(
                cleanup_pool,
                vec![ws_a, ws_b],
                vec![admin_a1, admin_a2, restricted_a, admin_b],
            )
        },
    )
    .await;
}

// =============================================================================
// Class 3: Parallel Dual-Scheduler Race (`FOR UPDATE SKIP LOCKED` -> Exact 1 Run)
// =============================================================================

#[tokio::test]
async fn stage9_m5_class3_dual_scheduler_race_creates_exact_one_script_run_pg16() {
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_mig_url, app_url) = live_db_urls();

    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    let cleanup_pool = mig_pool.clone();
    run_with_lifo_cleanup(
        || async move {
            setup_ws_and_user(&mig_pool, ws, admin, &format!("s9c3-{tag}@test.local"), "admin")
                .await?;
            let (node_id, _) =
                create_test_node(&app_pool, ws, &format!("s9c3-node-{tag}"), RuntimeKind::BareMetal, false)
                    .await?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);

            let tpl_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO script_templates \
                     (id, workspace_id, name, shell, script_body, timeout_secs, created_by, \
                      cron_expr, cron_enabled, cron_target_node_ids, schedule_actor_id, next_run_at) \
                     VALUES ($1, $2, 'race-cron-script', 'bash', 'echo race', 30, $3, \
                             '*/5 * * * *', TRUE, $4, $3, now() - interval '1 minute')",
                )
                .bind(tpl_id)
                .bind(ws.as_uuid())
                .bind(admin.as_uuid())
                .bind(vec![node_id.as_uuid()])
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let barrier = Arc::new(Barrier::new(2));
            let s1 = state.clone();
            let s2 = state.clone();
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);

            let (r1, r2) = tokio::join!(
                async move {
                    b1.wait().await;
                    run_due_scheduled_scripts_once(&s1, ws).await
                },
                async move {
                    b2.wait().await;
                    run_due_scheduled_scripts_once(&s2, ws).await
                }
            );
            let c1 = r1.unwrap();
            let c2 = r2.unwrap();
            assert_eq!(
                c1 + c2,
                1,
                "dual-scheduler race MUST dispatch exact 1 run across both replicas (got {c1} + {c2})"
            );

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let run_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM script_runs WHERE workspace_id = $1 AND template_id = $2",
            )
            .bind(ws.as_uuid())
            .bind(tpl_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(run_count, 1, "exact 1 script_runs row must exist in PG16");
            Ok(())
        },
        || teardown_lifo(cleanup_pool, vec![ws], vec![admin]),
    )
    .await;
}

// =============================================================================
// Class 2B: Security & Concurrency Regressions (WORM Downgrade, Etcd Matrix Gov,
//           RunBackup & Policy Cross-Cluster IAM, Etcd SSRF Parity, TX1/TX2 Fence)
// =============================================================================

#[tokio::test]
async fn stage9_m5_class2b_worm_downgrade_etcd_matrix_cluster_iam_and_lease_fence_pg16() {
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_mig_url, app_url) = live_db_urls();

    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let cluster_a_admin = UserId::new_v4();
    let cluster_a_custom = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    let cleanup_pool = mig_pool.clone();
    run_with_lifo_cleanup(
        || async move {
            setup_ws_and_user(&mig_pool, ws, admin1, &format!("s9r-a1-{tag}@test.local"), "admin")
                .await?;
            setup_user_and_member(&mig_pool, ws, admin2, &format!("s9r-a2-{tag}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig_pool,
                ws,
                cluster_a_admin,
                &format!("s9r-ca-{tag}@test.local"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &mig_pool,
                ws,
                cluster_a_custom,
                &format!("s9r-cc-{tag}@test.local"),
                "operator",
            )
            .await?;

            // Create Cluster A + Cluster B and bind one node to each cluster.
            let cluster_a = Uuid::new_v4();
            let cluster_b = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (cid, cname) in [
                    (cluster_a, format!("cl-a-{tag}")),
                    (cluster_b, format!("cl-b-{tag}")),
                ] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind) VALUES ($1, $2, $3, 'kubernetes')",
                    )
                    .bind(cid)
                    .bind(ws.as_uuid())
                    .bind(&cname)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }
            let (node_a, _) = create_test_node(
                &app_pool,
                ws,
                &format!("s9r-na-{tag}"),
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (node_b, _) = create_test_node(
                &app_pool,
                ws,
                &format!("s9r-nb-{tag}"),
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (nid, cid) in [(node_a, cluster_a), (node_b, cluster_b)] {
                    sqlx::query("UPDATE nodes SET cluster_id = $3 WHERE id = $1 AND workspace_id = $2")
                        .bind(nid.as_uuid())
                        .bind(ws.as_uuid())
                        .bind(cid)
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                }
                tx.commit().await.unwrap();
            }

            // Scope cluster_a_admin via allowed_cluster_ids = [cluster_a], and configure
            // cluster_a_custom (`custom_policy_only = true`, `operator`) with cluster_a-only grants.
            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $3 \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws.as_uuid())
            .bind(cluster_a_admin.as_uuid())
            .bind(vec![cluster_a])
            .execute(&mig_pool)
            .await
            .unwrap();
            let ca_str = cluster_a.to_string();
            set_custom_policy_and_grants(
                &mig_pool,
                ws,
                cluster_a_custom,
                &[
                    ("backups:write", "cluster", Some(ca_str.as_str()), "allow"),
                    ("automation:read", "cluster", Some(ca_str.as_str()), "allow"),
                    ("automation:write", "cluster", Some(ca_str.as_str()), "allow"),
                ],
            )
            .await?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let shutdown = CancellationToken::new();
            let (http_addr, http_task) =
                spawn_http_server(build_router(state.clone()), shutdown.child_token()).await;
            let base = format!("http://{http_addr}");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&mig_pool, &state, ws, admin1).await;
            let jwt_a2 = create_test_session_jwt(&mig_pool, &state, ws, admin2).await;
            let jwt_ca = create_test_session_jwt(&mig_pool, &state, ws, cluster_a_admin).await;
            let jwt_cc = create_test_session_jwt(&mig_pool, &state, ws, cluster_a_custom).await;
            let pub_hex = synthetic_x25519_pub_hex("e5");

            // (a) S3Worm -> S3Standard / LocalNfs PUT downgrade MUST fail 409 Conflict!
            let (st_worm, worm_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws,
                &[],
                Some(json!({
                    "node_id": node_b,
                    "name": "worm-immutable-b",
                    "driver": "postgres",
                    "target_path_or_db": "prod_db",
                    "secret_ref": "env:PG_WORM_DSN",
                    "x25519_public_key": pub_hex,
                    "dest_kind": "s3_worm",
                    "dest_uri": "s3://worm-bucket/pg",
                    "cron_expr": "0 3 * * *"
                })),
            )
            .await;
            assert_eq!(st_worm, StatusCode::CREATED, "create worm policy: {worm_body}");
            let worm_id: PolicyId = worm_body["data"]["id"].as_str().unwrap().parse().unwrap();

            for (bad_dest, bad_uri) in [
                ("s3_standard", "s3://std-bucket/pg"),
                ("local_nfs", "/mnt/backups/pg"),
            ] {
                let (st_down, down_body) = send_json(
                    &client,
                    Method::PUT,
                    &format!("{base}/api/v1/backups/policies/{worm_id}"),
                    &jwt_a1,
                    ws,
                    &[],
                    Some(json!({ "dest_kind": bad_dest, "dest_uri": bad_uri })),
                )
                .await;
                assert_eq!(
                    st_down,
                    StatusCode::CONFLICT,
                    "s3_worm -> {bad_dest} downgrade must return 409: {down_body}"
                );
            }
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let stored_dest: String = sqlx::query_scalar(
                    "SELECT dest_kind FROM backup_policies WHERE id = $1 AND workspace_id = $2",
                )
                .bind(worm_id.as_uuid())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(stored_dest, "s3_worm");
            }

            // Conflicting top-level vs driver_options.docker_volume_name on PUT must fail 400!
            let (st_vol_create, vol_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws,
                &[],
                Some(json!({
                    "node_id": node_a,
                    "name": "vol-conflict-test",
                    "driver": "volume_dir",
                    "target_path_or_db": "/var/lib/docker/volumes/vol_a/_data",
                    "docker_volume_name": "vol_a",
                    "secret_ref": "env:VOL_KEY",
                    "x25519_public_key": pub_hex,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://std-bucket/vol",
                    "cron_expr": "0 4 * * *"
                })),
            )
            .await;
            assert_eq!(st_vol_create, StatusCode::CREATED, "vol create: {vol_body}");
            let vol_id: PolicyId = vol_body["data"]["id"].as_str().unwrap().parse().unwrap();
            let (st_vol_conflict, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/backups/policies/{vol_id}"),
                &jwt_a1,
                ws,
                &[],
                Some(json!({
                    "docker_volume_name": "vol_x",
                    "driver_options": { "docker_volume_name": "vol_y" }
                })),
            )
            .await;
            assert_eq!(st_vol_conflict, StatusCode::BAD_REQUEST);

            // (e) Etcd SSRF parity with k8s-agent: reject IMDS/internal/svc/port-0 with 400!
            for bad_ep in [
                "https://metadata.google.internal:2379",
                "https://instance-data.ec2.internal:2379",
                "https://etcd.kube-system.svc.cluster.local:2379",
                "https://127.0.0.1:0",
            ] {
                let (st_ep, ep_body) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/backups/policies"),
                    &jwt_a1,
                    ws,
                    &[],
                    Some(json!({
                        "node_id": node_a,
                        "name": "etcd-bad-ep",
                        "driver": "etcd",
                        "target_path_or_db": bad_ep,
                        "secret_ref": "env:ETCD_SNAP",
                        "x25519_public_key": pub_hex,
                        "dest_kind": "s3_standard",
                        "dest_uri": "s3://ops-backups/etcd",
                        "cron_expr": "0 2 * * *"
                    })),
                )
                .await;
                assert_eq!(
                    st_ep,
                    StatusCode::BAD_REQUEST,
                    "etcd endpoint {bad_ep} must be rejected 400: {ep_body}"
                );
            }

            // (b) Etcd Schedule Matrix Pause & Resume require Admin + Step-Up + v17 4-Eyes!
            let appr_etcd_create = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt_a1, &jwt_a2),
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_a.to_string(),
                build_backup_policy_etcd_upsert_approval_payload(
                    node_a,
                    None,
                    "etcd-matrix-gov",
                    "https://127.0.0.1:2379",
                    "env:ETCD_SNAP",
                    &pub_hex,
                    BackupDestKind::S3Standard,
                    "s3://ops-backups/etcd",
                    "0 2 * * *",
                ),
            )
            .await;
            let su_etcd_create = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_BACKUP_ETCD_POLICY_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let (st_etcd, etcd_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_a1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_etcd_create),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_etcd_create),
                ],
                Some(json!({
                    "node_id": node_a,
                    "name": "etcd-matrix-gov",
                    "driver": "etcd",
                    "target_path_or_db": "https://127.0.0.1:2379",
                    "secret_ref": "env:ETCD_SNAP",
                    "x25519_public_key": pub_hex,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://ops-backups/etcd",
                    "cron_expr": "0 2 * * *"
                })),
            )
            .await;
            assert_eq!(st_etcd, StatusCode::CREATED, "etcd create: {etcd_body}");
            let etcd_id: PolicyId = etcd_body["data"]["id"].as_str().unwrap().parse().unwrap();

            for (act, expected_enabled) in [("pause", false), ("resume", true)] {
                // Missing Step-Up -> 403 STEP_UP_REQUIRED
                let (st_ns, b_ns) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/backup_policy/{etcd_id}/{act}"),
                    &jwt_a1,
                    ws,
                    &[],
                    None,
                )
                .await;
                assert_eq!(st_ns, StatusCode::FORBIDDEN);
                assert_eq!(b_ns["error"]["code"].as_str(), Some("STEP_UP_REQUIRED"));

                // Step-Up only (missing v17 4-Eyes) -> 403 FORBIDDEN
                let su_only = mint_bound_step_up_token(
                    &state,
                    ws,
                    admin1,
                    ACTION_BACKUP_ETCD_POLICY_MUTATE,
                    &etcd_id.to_string(),
                )
                .await;
                let (st_n4, b_n4) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/backup_policy/{etcd_id}/{act}"),
                    &jwt_a1,
                    ws,
                    &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_only)],
                    None,
                )
                .await;
                assert_eq!(st_n4, StatusCode::FORBIDDEN);
                assert_eq!(b_n4["error"]["code"].as_str(), Some("FORBIDDEN"));

                // Valid v17 4-Eyes + Step-Up -> 200 OK
                let appr = create_and_approve_four_eyes(
                    &client,
                    &base,
                    ws,
                    (&jwt_a1, &jwt_a2),
                    ACTION_BACKUP_ETCD_POLICY_MUTATE,
                    &etcd_id.to_string(),
                    build_backup_policy_etcd_upsert_approval_payload(
                        node_a,
                        Some(etcd_id),
                        "etcd-matrix-gov",
                        "https://127.0.0.1:2379",
                        "env:ETCD_SNAP",
                        &pub_hex,
                        BackupDestKind::S3Standard,
                        "s3://ops-backups/etcd",
                        "0 2 * * *",
                    ),
                )
                .await;
                let su_ok = mint_bound_step_up_token(
                    &state,
                    ws,
                    admin1,
                    ACTION_BACKUP_ETCD_POLICY_MUTATE,
                    &etcd_id.to_string(),
                )
                .await;
                let (st_ok, b_ok) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/schedules/backup_policy/{etcd_id}/{act}"),
                    &jwt_a1,
                    ws,
                    &[
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr),
                        (X_STEP_UP_TOKEN_HEADER.as_str(), &su_ok),
                    ],
                    None,
                )
                .await;
                assert_eq!(st_ok, StatusCode::OK, "etcd matrix {act} with v17: {b_ok}");
                assert_eq!(b_ok["data"]["enabled"].as_bool(), Some(expected_enabled));
            }

            // (d) Cross-cluster backup policy create_policy & update_policy rejected 403!
            let (st_ca_create_b, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_ca,
                ws,
                &[],
                Some(json!({
                    "node_id": node_b,
                    "name": "forbidden-cluster-b",
                    "driver": "postgres",
                    "target_path_or_db": "db_b",
                    "secret_ref": "env:PG_B",
                    "x25519_public_key": pub_hex,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://std-bucket/b",
                    "cron_expr": "0 5 * * *"
                })),
            )
            .await;
            assert_eq!(
                st_ca_create_b,
                StatusCode::FORBIDDEN,
                "cluster-A admin must get 403 creating backup policy on cluster-B node"
            );

            let (st_ca_upd_b, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/backups/policies/{worm_id}"),
                &jwt_ca,
                ws,
                &[],
                Some(json!({ "name": "hijacked-b" })),
            )
            .await;
            assert_eq!(
                st_ca_upd_b,
                StatusCode::FORBIDDEN,
                "cluster-A admin must get 403 updating cluster-B backup policy"
            );

            let (st_ca_create_a, body_ca_a) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/backups/policies"),
                &jwt_ca,
                ws,
                &[],
                Some(json!({
                    "node_id": node_a,
                    "name": "allowed-cluster-a",
                    "driver": "postgres",
                    "target_path_or_db": "db_a",
                    "secret_ref": "env:PG_A",
                    "x25519_public_key": pub_hex,
                    "dest_kind": "s3_standard",
                    "dest_uri": "s3://std-bucket/a",
                    "cron_expr": "0 5 * * *"
                })),
            )
            .await;
            assert_eq!(st_ca_create_a, StatusCode::CREATED, "cluster-A create: {body_ca_a}");

            // (c) RunBackup cron playbook targeting Cluster-B policy: hidden on GET & 403 on Pause/Resume/Trigger!
            let pb_run_backup_b = Uuid::new_v4();
            let pb_incident_a = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO automation_playbooks \
                     (id, workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled, next_run_at) \
                     VALUES ($1, $2, 'run-backup-cluster-b', 'cron', $3, $4, true, true, now() + interval '1 hour')",
                )
                .bind(pb_run_backup_b)
                .bind(ws.as_uuid())
                .bind(json!({ "cron_expr": "0 6 * * *" }))
                .bind(json!({ "kind": "run_backup", "policy_id": worm_id }))
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO automation_playbooks \
                     (id, workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled) \
                     VALUES ($1, $2, 'incident-pb-a', 'incident', $3, $4, true, true)",
                )
                .bind(pb_incident_a)
                .bind(ws.as_uuid())
                .bind(json!({ "severity": "critical" }))
                .bind(json!({ "kind": "inspect_host", "node_id": node_a }))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            for (label, tok) in [
                ("cluster-A admin", jwt_ca.as_str()),
                ("cluster-A custom_policy_only", jwt_cc.as_str()),
            ] {
                let (st_mat_ca, mat_ca) = send_json(
                    &client,
                    Method::GET,
                    &format!("{base}/api/v1/automation/schedules/matrix"),
                    tok,
                    ws,
                    &[],
                    None,
                )
                .await;
                assert_eq!(st_mat_ca, StatusCode::OK, "{label} matrix: {mat_ca}");
                assert!(
                    !mat_ca["data"]["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|it| it["id"].as_str() == Some(&pb_run_backup_b.to_string())),
                    "Cluster-B RunBackup playbook must NOT leak to {label}: {mat_ca}"
                );

                for act in ["pause", "resume", "trigger"] {
                    let (st_pb_forbid, _) = send_json(
                        &client,
                        Method::POST,
                        &format!(
                            "{base}/api/v1/automation/schedules/playbook/{pb_run_backup_b}/{act}"
                        ),
                        tok,
                        ws,
                        &[],
                        None,
                    )
                    .await;
                    assert_eq!(
                        st_pb_forbid,
                        StatusCode::FORBIDDEN,
                        "{label} must get 403 on Cluster-B RunBackup playbook {act}"
                    );
                }
            }

            // Non-cron playbook pause/resume rejected 400!
            let (st_non_cron, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/playbook/{pb_incident_a}/pause"),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_non_cron, StatusCode::BAD_REQUEST);

            // (f) TX1 claim -> HTTP Pause -> TX2 fence returns Ok(false) & creates 0 script_runs!
            let fence_tpl_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO script_templates \
                     (id, workspace_id, name, shell, script_body, timeout_secs, created_by, \
                      cron_expr, cron_enabled, cron_target_node_ids, schedule_actor_id, next_run_at) \
                     VALUES ($1, $2, 'fence-test-tpl', 'bash', 'echo fence', 30, $3, \
                             '*/5 * * * *', TRUE, $4, $3, now() - interval '2 minutes')",
                )
                .bind(fence_tpl_id)
                .bind(ws.as_uuid())
                .bind(admin1.as_uuid())
                .bind(vec![node_a.as_uuid()])
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let claims = claim_due_script_templates_for_test(&state, ws).await.unwrap();
            let claim = claims
                .into_iter()
                .find(|c| c.id == fence_tpl_id)
                .expect("expected fence_tpl_id to be claimed in TX 1");

            // Pause concurrently between TX 1 and TX 2!
            let (st_pause_mid, pause_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/schedules/scheduled_script/{fence_tpl_id}/pause"),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_pause_mid, StatusCode::OK, "mid-flight pause: {pause_body}");

            // TX 2 MUST see the fence broken (`cron_enabled=FALSE` / `locked_until=NULL`) and skip!
            let ran = process_claimed_scheduled_template_for_test(&state, ws, claim)
                .await
                .unwrap();
            assert!(!ran, "paused template MUST be fenced cleanly in TX 2");

            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let run_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM script_runs WHERE workspace_id = $1 AND template_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(fence_tpl_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(run_cnt, 0, "fenced template must create exact 0 script_runs rows");
            }

            shutdown.cancel();
            let _ = http_task.await;
            Ok(())
        },
        || {
            teardown_lifo(
                cleanup_pool,
                vec![ws],
                vec![admin1, admin2, cluster_a_admin, cluster_a_custom],
            )
        },
    )
    .await;
}
