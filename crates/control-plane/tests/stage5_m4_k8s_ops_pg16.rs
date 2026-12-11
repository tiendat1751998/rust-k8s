#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;
mod stage5_m4_support;

use axum::http::{Method, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::ClusterId;
use control_plane::auth::WorkspaceRole;
use control_plane::auth::rbac::X_STEP_UP_TOKEN_HEADER;
use control_plane::db::begin_workspace_tx;
use control_plane::workloads::k8s_secrets::{STEP_UP_K8S_SECRET_MUTATE, STEP_UP_K8S_SECRET_REVEAL};
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::Row;
use stage5_m4_support::{
    add_ws_member, build_m4_state, call_as, create_ws_with_admin, layered_m4_app,
    mint_step_up_token, seed_default_k8s_store, send_req, set_workspace_governance_mode,
    spawn_stateful_k8s_server, synth_secret,
};
use std::sync::{Arc, Mutex};

// =============================================================================
// Test 1 (Class 1): Pillars 1 (YAML Editor), 2 (Secrets), 3 (Lifecycle + CronJob)
// =============================================================================

#[tokio::test]
async fn class1_yaml_editor_secrets_lifecycle_and_cronjob_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let secret_sentinel = synth_secret("utf8_secret");
    let updated_sentinel = synth_secret("updated_secret");
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;
    let op = add_ws_member(&mig_pool, ws, WorkspaceRole::Operator).await;
    let viewer = add_ws_member(&mig_pool, ws, WorkspaceRole::Viewer).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store(&secret_sentinel)));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid, "prod-eks", k8s_addr, "tok-1").await;

            // 1. Live YAML GET strips managedFields/status/uid AND preserves `#` block scalar!
            let (st, body) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "get yaml: {body}");
            let yaml = body["data"]["yaml"].as_str().unwrap();
            assert!(!yaml.contains("managedFields") && !yaml.contains("last-applied-configuration") && !yaml.contains("transient"));
            assert!(yaml.contains("# keep this shell comment"), "yaml={yaml}");
            assert_eq!(body["data"]["resource_version"], "10");
            assert_eq!(body["data"]["masked"], false);

            // Cluster-scoped Node YAML GET with ns="_"
            let (st, node_yaml) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/node/_/worker-01/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "node yaml: {node_yaml}");
            assert_eq!(node_yaml["data"]["resource_version"], "30");

            // Secret YAML GET returns masked values ONLY!
            let (st, sec_yaml) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/app-secret/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "secret yaml: {sec_yaml}");
            assert_eq!(sec_yaml["data"]["masked"], true);
            let sy = sec_yaml["data"]["yaml"].as_str().unwrap();
            assert!(!sy.contains(&secret_sentinel) && !sy.contains(&B64.encode(secret_sentinel.as_bytes())));

            // 2. SSA Dry-Run Unified Diff + CAS Apply
            let edited_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: prod\ndata:\n  init.sh: |\n    #!/bin/sh\n    # updated comment\n    echo v2\n";
            let (st, diff_resp) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/dry-run-diff",
                Some(json!({ "yaml": edited_yaml, "expected_resource_version": "10", "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "dry-run-diff: {diff_resp}");
            assert_eq!(diff_resp["data"]["changed"], true);
            assert_eq!(diff_resp["data"]["stale"], false);
            assert!(diff_resp["data"]["unified_diff"].as_str().unwrap().contains("+    # updated comment"));

            let (st, apply_resp) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/apply",
                Some(json!({ "yaml": edited_yaml, "expected_resource_version": "10", "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "apply: {apply_resp}");
            assert_eq!(apply_resp["data"]["applied"], true);
            assert_ne!(apply_resp["data"]["resource_version"], "10");

            // 3. Pillar 2: Explorer Secret metadata-only + /secrets list + audited /reveal + CAS PUT
            let (st, exp_sec) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources?kind=secret&namespace=prod&cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "explorer secret: {exp_sec}");
            assert!(!exp_sec.to_string().contains(&secret_sentinel) && !exp_sec.to_string().contains(&B64.encode(secret_sentinel.as_bytes())));

            let (st, list_sec) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/secrets?namespace=prod&cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "list secrets: {list_sec}");
            assert!(!list_sec.to_string().contains(&secret_sentinel));

            // Operator MUST be denied Secret reveal (`Admin` only); Admin succeeds with `Cache-Control: no-store`.
            let reveal_target = format!("{cid}:prod:app-secret");
            let stp_op_rev = mint_step_up_token(&state, op, ws, STEP_UP_K8S_SECRET_REVEAL, &reveal_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(state.clone(), op, ws, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_op_rev)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator must be denied Secret reveal");

            let stp_reveal = mint_step_up_token(&state, admin, ws, STEP_UP_K8S_SECRET_REVEAL, &reveal_target).await;
            let (st, hdrs, rev_resp) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_reveal)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "reveal secret: {rev_resp}");
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            let entries = rev_resp["data"]["entries"].as_array().unwrap();
            let api_entry = entries.iter().find(|e| e["key"] == "api_key").unwrap();
            assert_eq!(api_entry["encoding"], "utf8");
            assert_eq!(api_entry["value"], secret_sentinel);
            let bin_entry = entries.iter().find(|e| e["key"] == "raw_cert").unwrap();
            assert_eq!(bin_entry["encoding"], "base64_binary");

            // CAS PUT update (merge mode) using solo_devops interactive Admin
            let stp_mut =
                mint_step_up_token(&state, admin, ws, STEP_UP_K8S_SECRET_MUTATE, &reveal_target).await;
            let (st, _, upd_resp) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "40",
                    "mode": "merge",
                    "entries": [{ "key": "api_key", "encoding": "utf8", "value": updated_sentinel }],
                    "remove_keys": []
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_mut)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "update secret: {upd_resp}");
            assert_eq!(upd_resp["data"]["updated"], true);

            // Verify ZERO secret plaintext anywhere in audit_events!
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_rows: Vec<(String, Value)> = sqlx::query(
                "SELECT action, metadata FROM audit_events WHERE workspace_id = $1 AND action IN ('k8s.secret.revealed', 'k8s.secret.updated')",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("action"), r.get("metadata")))
            .collect();
            tx.commit().await.unwrap();
            assert_eq!(audit_rows.len(), 2);
            for (_, meta) in &audit_rows {
                let s = meta.to_string();
                assert!(!s.contains(&secret_sentinel), "leaked secret_sentinel in audit!");
                assert!(!s.contains(&updated_sentinel), "leaked updated_sentinel in audit!");
            }

            // 4. Pillar 3: Scale (Deployment + StatefulSet), Restart + Revisions + Rollback (all 3), CronJob Trigger
            for (kind, name) in [("deployment", "web"), ("statefulset", "db")] {
                let (st, sc) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/scale"),
                    Some(json!({ "replicas": 4, "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "scale {kind}: {sc}");
            }
            assert!(store.lock().unwrap().scale_subresource_hits >= 2);

            let (st, leg_sc) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/statefulset:prod:db/scale",
                Some(json!({ "replicas": 3, "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "legacy sts scale: {leg_sc}");

            for (kind, name) in [("deployment", "web"), ("statefulset", "db"), ("daemonset", "fluentd")] {
                let (st, rst) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/restart"),
                    Some(json!({ "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "restart {kind}: {rst}");

                let (st, revs) = call_as(
                    &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/revisions?cluster_id={cid}"), None,
                ).await;
                assert_eq!(st, StatusCode::OK, "revisions {kind}: {revs}");
                let rev_arr = revs["data"]["revisions"].as_array().unwrap();
                assert_eq!(rev_arr.len(), 2, "must filter by ownerReferences uid: {revs}");
                assert_eq!((&rev_arr[0]["revision"], &rev_arr[1]["revision"]), (&json!(2), &json!(1)));

                let (st, rb) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/rollback"),
                    Some(json!({ "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "rollback {kind}: {rb}");
                assert_eq!(rb["data"]["revision"], 1);
            }
            let dep_after = store.lock().unwrap().deployments.get(&("prod".to_owned(), "web".to_owned())).unwrap().clone();
            assert!(dep_after.pointer("/spec/template/metadata/labels/pod-template-hash").is_none());

            // Manual CronJob Trigger
            let (st, cj) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/cronjobs/prod/nightly-backup/trigger",
                Some(json!({ "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::CREATED, "cronjob trigger: {cj}");
            let created_job = store.lock().unwrap().created_jobs.first().unwrap().clone();
            assert_eq!(
                created_job.pointer("/metadata/annotations/cronjob.kubernetes.io~1instantiate"),
                Some(&json!("manual"))
            );
            assert_eq!(
                created_job.pointer("/metadata/ownerReferences/0/uid"),
                Some(&json!("cj-uid-9"))
            );
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin, op, viewer]).await;
        },
    )
    .await;
}

// =============================================================================
// Test 2 (Class 1 + Class 3): Pillar 4 Node Drain, PDB 429 Retry, Concurrent PG Lease
// =============================================================================

#[tokio::test]
async fn class1_and_class3_node_drain_pdb_backoff_and_concurrent_pg_lease() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store("unused")));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid, "drain-eks", k8s_addr, "tok-d").await;

            // 1. Dry-run requires NO Step-Up / 4-Eyes and classifies every pod disposition accurately!
            let (st, _, dry) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({ "cluster_id": cid, "dry_run": true })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "drain dry-run: {dry}");
            assert_eq!(dry["data"]["dry_run"], true);
            assert_eq!(dry["data"]["cordoned"], false);
            let pods = dry["data"]["pods"].as_array().unwrap();
            let disp = |name: &str| {
                pods.iter().find(|p| p["name"] == name).unwrap()["disposition"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            assert_eq!(disp("ds-pod"), "skip_daemonset");
            assert_eq!(disp("mirror-pod"), "skip_mirror");
            assert_eq!(disp("done-pod"), "skip_completed");
            assert_eq!(disp("emptydir-pod"), "blocked_empty_dir");
            assert_eq!(disp("standalone-pod"), "blocked_standalone");
            assert_eq!(disp("pdb-pod"), "evict");

            // 2. Real drain with emptyDir/standalone blockers returns 422 BEFORE cordoning!
            let (st, _, blk) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({ "cluster_id": cid, "dry_run": false })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "blocked drain: {blk}");
            assert_eq!(
                store.lock().unwrap().nodes["worker-01"]["spec"]["unschedulable"],
                json!(false)
            );

            // 3. Real drain with flags enabled: PDB 429 retries twice -> evicted, 404 pod tolerated, DaemonSet/mirror/completed skipped!
            let (st, _, drained) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({
                    "cluster_id": cid,
                    "dry_run": false,
                    "ignore_empty_dir": true,
                    "force_delete_standalone": true,
                    "timeout_secs": 30
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "real drain: {drained}");
            assert_eq!(drained["data"]["cordoned"], true);
            assert_eq!(drained["data"]["evicted_count"], 4); // emptydir, standalone, pdb, gone(404)
            assert_eq!(drained["data"]["skipped_count"], 3); // ds, mirror, completed
            assert_eq!(drained["data"]["pdb_blocked_count"], 0);
            let pdb_pod = drained["data"]["pods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "pdb-pod")
                .unwrap();
            assert_eq!(pdb_pod["disposition"], "evicted");
            assert_eq!(pdb_pod["attempts"], 3);

            // 4. Class 3 Concurrency: 2 parallel drains on same node -> 1 wins (200), 1 gets 409 CONFLICT via PG lease!
            store.lock().unwrap().drain_eviction_delay_ms = 250;
            let app1 = layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true);
            let app2 = layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true);
            let drain_payload = json!({
                "cluster_id": cid,
                "dry_run": false,
                "ignore_empty_dir": true,
                "force_delete_standalone": true,
                "timeout_secs": 30
            });
            let (r1, r2) = tokio::join!(
                send_req(
                    app1,
                    Method::POST,
                    "/api/v1/workloads/k8s/nodes/worker-01/drain",
                    Some(drain_payload.clone()),
                    &[]
                ),
                send_req(
                    app2,
                    Method::POST,
                    "/api/v1/workloads/k8s/nodes/worker-01/drain",
                    Some(drain_payload.clone()),
                    &[]
                )
            );
            let mut statuses = [r1.0, r2.0];
            statuses.sort();
            assert_eq!(
                statuses,
                [StatusCode::OK, StatusCode::CONFLICT],
                "r1={r1:?} r2={r2:?}"
            );

            // Lease is cleanly released after completion so a follow-up drain succeeds!
            store.lock().unwrap().drain_eviction_delay_ms = 0;
            let (st, _, after) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(drain_payload),
                &[],
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "follow-up drain after lease release: {after}"
            );
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin]).await;
        },
    )
    .await;
}

// =============================================================================
