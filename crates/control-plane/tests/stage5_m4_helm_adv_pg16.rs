#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;
mod stage5_m4_support;

use axum::http::{Method, StatusCode};
use common::{ClusterId, sha256_hex};
use control_plane::approvals::{
    ACTION_HELM_INSTALL, ACTION_HELM_REPO_DELETE, ACTION_HELM_REPO_MUTATE, ACTION_HOST_DRAIN,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_SECRET_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::WorkspaceRole;
use control_plane::auth::rbac::X_STEP_UP_TOKEN_HEADER;
use control_plane::workloads::k8s_helm_repos::{
    STEP_UP_HELM_REPO_DELETE, STEP_UP_HELM_REPO_MUTATE,
};
use control_plane::workloads::k8s_secrets::{STEP_UP_K8S_SECRET_MUTATE, STEP_UP_K8S_SECRET_REVEAL};
use control_plane::workloads::k8s_yaml_editor::STEP_UP_K8S_RESOURCE_APPLY;
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, teardown_lifo,
};
use serde_json::json;
use stage5_m4_support::{
    TempDirGuard, add_ws_member, build_m4_state, call_as, compile_fake_helm_shim,
    create_ws_with_admin, insert_approved_change_request, layered_m4_app, mint_step_up_token,
    seed_default_k8s_store, send_req, set_member_allowed_namespaces, set_workspace_governance_mode,
    spawn_loopback_helm_repo, spawn_stateful_k8s_server, synth_secret,
};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

// Test 3 (Class 1): Pillar 5 Helm Repos, Archive Inspect, Dual Render Install & Upgrade
// =============================================================================

#[tokio::test]
async fn class1_helm_repos_inspect_and_dual_render_install_upgrade_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let repo_pass = synth_secret("helm_repo_pw");
    let vals_secret = synth_secret("helm_values_secret");
    let shim_dir = TempDirGuard::new("s5m4_helm_shim");
    let helm_bin = compile_fake_helm_shim(shim_dir.path());
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;
    let op = add_ws_member(&mig_pool, ws, WorkspaceRole::Operator).await;
    let viewer = add_ws_member(&mig_pool, ws, WorkspaceRole::Viewer).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store("unused")));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let helm_addr = spawn_loopback_helm_repo("helmuser", &repo_pass).await;

            // State WITHOUT HELM_BIN_PATH first to verify fail-closed 422
            let state_no_bin = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state_no_bin, ws, cid, "helm-eks", k8s_addr, "tok-h").await;

            // 1. Create Helm Repo (EnvelopeCipher v2)
            let (st, created) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({
                    "name": "internal-charts", "url": format!("http://{helm_addr}"),
                    "auth_kind": "basic", "username": "helmuser", "secret": repo_pass
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create repo: {created}");
            let repo_id: Uuid = created["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(created["data"]["has_auth"], true);
            assert!(!created.to_string().contains(&repo_pass));

            // 2. Sync Repo + Search + Inspect `.tgz`
            let (st, synced) = call_as(
                &state_no_bin, op, ws, WorkspaceRole::Operator, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "sync repo: {synced}");
            assert_eq!(synced["data"]["charts_count"], 4);
            assert_eq!(synced["data"]["repo"]["last_sync_status"], "ok");
            assert_eq!(synced["data"]["repo"]["index_etag"], "\"etag-v2\"");

            let (st, charts) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts?q=demo"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "search charts: {charts}");
            assert_eq!(charts["data"]["total"], 1);
            assert_eq!(charts["data"]["charts"][0]["latest_version"], "2.0.0");

            let (st, inspected) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/demo-web/1.0.0"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect chart: {inspected}");
            assert!(inspected["data"]["chart_yaml"].as_str().unwrap().contains("version: 1.0.0"));
            assert!(inspected["data"]["values_yaml"].as_str().unwrap().contains("replicaCount: 1"));
            assert!(inspected["data"]["readme_md"].as_str().unwrap().contains("Demo Web Chart v1"));

            // 3. Fail-closed 422 when neither HELM_BIN_PATH nor rendered_manifest is present
            let (st, no_bin_err) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "repo_id": repo_id, "chart": "demo-web", "version": "1.0.0"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "no renderer: {no_bin_err}");
            assert!(no_bin_err["error"]["message"].as_str().unwrap().contains("HELM_RENDERER_UNAVAILABLE"));

            // 4. Install v1 via `rendered_manifest` (dry_run first, then real install, then duplicate 409)
            let manifest_v1 = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo-app-cfg\n  namespace: prod\ndata:\n  ver: \"1.0.0\"\n";
            let (st, dry_inst) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "chart": "demo-web", "version": "1.0.0", "rendered_manifest": manifest_v1, "dry_run": true
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "helm install dry_run: {dry_inst}");
            assert_eq!(dry_inst["data"]["next_revision"], 1);

            let (st, inst_v1) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "chart": "demo-web", "version": "1.0.0",
                    "values_yaml": format!("apiPassword: \"{vals_secret}\"\n"),
                    "rendered_manifest": manifest_v1
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "helm install v1: {inst_v1}");
            assert_eq!(inst_v1["data"]["revision"], 1);
            assert_eq!(inst_v1["data"]["renderer"], "rendered_manifest");

            // Duplicate install returns 409 CONFLICT
            let (st, dup_inst) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "demo-app", "namespace": "prod", "cluster_id": cid, "rendered_manifest": manifest_v1 })),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "duplicate install: {dup_inst}");

            // 5. Upgrade v1 -> v2 via REAL compiled `HELM_BIN_PATH` fake-helm shim (`env_clear()` verified!)
            let state_with_bin = build_m4_state(app_pool.clone(), &app_url, true, Some(helm_bin));
            let (st, upg_v2) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/prod/demo-app/upgrade",
                Some(json!({
                    "cluster_id": cid, "repo_id": repo_id, "chart": "demo-web", "version": "2.0.0",
                    "values_yaml": format!("dbPassword: \"{vals_secret}\"\n")
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "helm upgrade v2: {upg_v2}");
            assert_eq!(upg_v2["data"]["revision"], 2);
            assert_eq!(upg_v2["data"]["renderer"], "helm_bin_template");

            // Verify existing `k8s_helm.rs` inspects v2 as deployed & v1 as superseded (and redacts values)!
            let (st, rel_info) = call_as(
                &state_with_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/releases/prod/demo-app?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect release: {rel_info}");
            assert_eq!(rel_info["data"]["release"]["revision"], 2);
            assert_eq!(rel_info["data"]["release"]["status"], "deployed");
            let hist = rel_info["data"]["history"].as_array().unwrap();
            assert_eq!(hist.len(), 2);
            assert_eq!(hist[0]["revision"], 2);
            assert_eq!(hist[0]["status"], "deployed");
            assert_eq!(hist[1]["revision"], 1);
            assert_eq!(hist[1]["status"], "superseded");
            assert!(!rel_info.to_string().contains(&vals_secret));

            // 5b. Partial-apply failure persists revision 1 with `status="failed"` + rejects helm.sh/release.v1 Secret in manifest!
            let helm_sec_manifest = "apiVersion: v1\nkind: Secret\ntype: helm.sh/release.v1\nmetadata:\n  name: forge-rel\n  namespace: prod\n";
            let (st, _) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "forge-app", "namespace": "prod", "cluster_id": cid, "rendered_manifest": helm_sec_manifest })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "chart-rendered helm.sh/release.v1 Secret must 400");

            let fail_manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ok-cm\n  namespace: prod\ndata:\n  a: \"1\"\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: fail-apply-cm\n  namespace: prod\ndata:\n  b: \"2\"\n";
            let (st, _) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "fail-rel", "namespace": "prod", "cluster_id": cid, "rendered_manifest": fail_manifest })),
            )
            .await;
            assert!(st.is_server_error(), "partial apply must return error status, got {st}");
            let (st, fail_info) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/releases/prod/fail-rel?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect failed release: {fail_info}");
            assert_eq!(fail_info["data"]["release"]["status"], "failed");

            // 6. Update & Delete Helm Repo (solo_devops interactive Admin)
            let (st, upd_repo) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::PUT,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"),
                Some(json!({ "name": "internal-charts-v2" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "update repo: {upd_repo}");
            assert_eq!(upd_repo["data"]["name"], "internal-charts-v2");

            let (st, del_repo) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "delete repo: {del_repo}");
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin, op, viewer]).await;
        },
    )
    .await;
}

// =============================================================================
// Test 4 (Class 2 + Class 3): RLS, SSRF, RBAC, Governance, Pre-Gate CAS, Tar-Slip
// =============================================================================

#[tokio::test]
async fn class2_and_class3_adversarial_rls_ssrf_rbac_governance_cas_and_tarslip() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let repo_pass = synth_secret("adv_repo_pw");
    let secret_val = synth_secret("adv_secret");
    let (ws_a, admin_a) = create_ws_with_admin(&mig_pool).await;
    let admin_a2 = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Admin).await;
    let op_a = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Operator).await;
    let viewer_a = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Viewer).await;
    let (ws_b, admin_b) = create_ws_with_admin(&mig_pool).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws_a, "team_four_eyes", true).await;
            set_member_allowed_namespaces(&app_pool, ws_a, op_a, Some(&["prod"])).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store(&secret_val)));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let helm_addr = spawn_loopback_helm_repo("helmuser", &repo_pass).await;

            let strict_state = build_m4_state(app_pool.clone(), &app_url, false, None);
            let test_state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &test_state, ws_a, cid, "adv-eks", k8s_addr, "tok-a").await;

            // 1. SSRF blocks on repo creation (strict_state rejects IMDS, 127.0.0.1, http://)
            for bad_url in [
                "https://169.254.169.254/charts",
                "https://127.0.0.1/charts",
                "http://charts.example.com/repo",
            ] {
                let (st, _) = call_as(
                    &strict_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                    "/api/v1/workloads/helm/repos", Some(json!({ "name": "bad-ssrf", "url": bad_url })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "SSRF must reject {bad_url}");
            }

            // Create valid loopback repo in ws_a; duplicate name -> 409 CONFLICT
            let (st, created_a) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({
                    "name": "primary-repo", "url": format!("http://{helm_addr}"),
                    "auth_kind": "basic", "username": "helmuser", "secret": repo_pass
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let repo_id: Uuid = created_a["data"]["id"].as_str().unwrap().parse().unwrap();

            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({ "name": "primary-repo", "url": format!("http://{helm_addr}") })),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "duplicate repo name must return 409");

            // 2. Cross-Workspace RLS isolation on helm_repositories
            let (st, list_b) = call_as(
                &test_state, admin_b, ws_b, WorkspaceRole::Admin, Method::GET,
                "/api/v1/workloads/helm/repos", None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(list_b["data"].as_array().unwrap().len(), 0);

            let (st, _) = call_as(
                &test_state, admin_b, ws_b, WorkspaceRole::Admin, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "cross-workspace sync must 404");

            // 3. Poisoned index.yaml SSRF (.tgz -> 169.254.169.254), SSRF/non-HTTPS/>3-hop redirects, tar-slip, valid cross-origin redirect stripping Authorization, and >4 MiB index.yaml
            for (chart, ver, label) in [
                ("evil-ssrf", "1.0.0", "poisoned IMDS tgz"),
                ("evil-redirect", "1.0.0", "302 IMDS redirect tgz"),
                ("evil-redirect", "1.0.1", "302 non-HTTPS redirect tgz"),
                ("evil-redirect", "1.0.2", "302 >3-hop redirect loop"),
                ("evil-tarslip", "1.0.0", "tar-slip ../"),
            ] {
                let (st, err_b) = call_as(
                    &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::GET,
                    &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/{chart}/{ver}"), None,
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{label} must return 400: {err_b}");
            }
            let (st, cdn_ok) = call_as(
                &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/evil-redirect/1.0.3"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "valid cross-origin redirect must succeed with auth stripped: {cdn_ok}");

            // > 4 MiB index.yaml rejection
            let (st, big_repo) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({ "name": "oversize-repo", "url": format!("http://{helm_addr}/oversize") })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let big_id = big_repo["data"]["id"].as_str().unwrap();
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{big_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, ">4 MiB index.yaml must fail 400");

            // 4. Viewer 403 + Namespace-scoped Operator 403 cross-ns & Node Drain
            let (st, _) = call_as(
                &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal", Some(json!({ "cluster_id": cid })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/workloads/deployment/staging/web/restart", Some(json!({ "cluster_id": cid })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "cross-ns operator must 403");

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain", Some(json!({ "cluster_id": cid, "dry_run": true })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "operator cannot drain");

            // 5. helm.sh/release.v1 & immutable Secret rejection + YAML confused-deputy & PSS Restricted rejection
            let helm_sec_target = format!("{cid}:prod:sh.helm.release.v1.existing.v1");
            let stp_h = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_REVEAL, &helm_sec_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/sh.helm.release.v1.existing.v1/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_h)],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "helm release secret reveal must 400");

            let imm_target = format!("{cid}:prod:imm-secret");
            let stp_imm = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &imm_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/imm-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "41",
                    "mode": "merge",
                    "entries": [{ "key": "k", "encoding": "utf8", "value": "v2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_imm)],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "immutable secret update must 400");

            // Confused-deputy path/manifest mismatch + PSS privileged rejection
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/dry-run-diff",
                Some(json!({
                    "cluster_id": cid,
                    "yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: DIFFERENT\n  namespace: prod\n"
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "confused deputy must 400");

            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/pod/prod/evil/dry-run-diff",
                Some(json!({
                    "cluster_id": cid,
                    "yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: evil\n  namespace: prod\nspec:\n  containers:\n  - name: c\n    image: alpine:3\n    securityContext:\n      privileged: true\n"
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "PSS privileged pod must 400");

            // 5b. Explorer DELETE /resources/secret/... & SA-token Admin + 4-Eyes enforcement
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/sh.helm.release.v1.existing.v1?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "Explorer delete helm release secret must 400");

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/app-secret?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Explorer delete secret without Step-Up/4-Eyes must 403");

            let sa_target = format!("{cid}:prod:sa-token-sec");
            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec",
                Some(json!({ "cluster_id": cid, "expected_resource_version": "43", "mode": "merge", "entries": [{ "key": "k", "encoding": "utf8", "value": "v" }] })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator cannot mutate SA token secret");

            let stp_sa_rev = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_REVEAL, &sa_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sa_rev)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "SA token reveal in team_four_eyes requires 4-Eyes");

            let stp_sa_mut = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &sa_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec",
                Some(json!({ "cluster_id": cid, "expected_resource_version": "43", "mode": "merge", "entries": [{ "key": "k", "encoding": "utf8", "value": "v" }] })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sa_mut)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "SA token update in team_four_eyes requires 4-Eyes");

            // 6. Governance: solo_devops NEVER bypasses for API-key Admin (`interactive_session=false`),
            //    while interactive Admin CAN delete a non-Helm Secret cleanly via Explorer!
            set_workspace_governance_mode(&app_pool, ws_a, "solo_devops", false).await;
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/imm-secret?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "Explorer delete secret works for interactive Admin in solo_devops");
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, false),
                Method::DELETE,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"),
                None,
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "API-key Admin must NOT bypass Step-Up in solo_devops");

            // 7. Class 3 Pre-Gate CAS (`LES-012`): stale RV returns 409 WITHOUT burning Step-Up token!
            set_workspace_governance_mode(&app_pool, ws_a, "team_four_eyes", true).await;
            let ks_target = format!("{cid}:config_map:kube-system:sys-cfg");
            let ks_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sys-cfg\n  namespace: kube-system\ndata:\n  mode: v2\n";
            let stp_ks = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_RESOURCE_APPLY, &ks_target).await;
            let appr_ks = insert_approved_change_request(
                &app_pool,
                ws_a,
                admin_a,
                admin_a2,
                ACTION_K8S_KUBE_SYSTEM_MUTATE,
                &ks_target,
                &json!({
                    "action": "apply_yaml",
                    "cluster_id": cid,
                    "kind": "config_map",
                    "namespace": "kube-system",
                    "name": "sys-cfg",
                    "expected_resource_version": "20",
                    "yaml_sha256": sha256_hex(ks_yaml.as_bytes()),
                }),
            )
            .await;

            // First try with stale RV "999" -> 409 CONFLICT, Step-Up token MUST stay unconsumed!
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/kube-system/sys-cfg/apply",
                Some(json!({ "yaml": ks_yaml, "expected_resource_version": "999", "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_ks)],
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "stale RV must 409");

            // Retry with live RV "20" using the EXACT SAME Step-Up token + approved 4-Eyes -> 200 OK!
            let (st, _, ok_ks) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/kube-system/sys-cfg/apply",
                Some(json!({ "yaml": ks_yaml, "expected_resource_version": "20", "cluster_id": cid })),
                &[
                    (X_STEP_UP_TOKEN_HEADER, &stp_ks),
                    (X_APPROVAL_REQUEST_ID_HEADER, &appr_ks.to_string()),
                ],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "same Step-Up token must still work after stale 409: {ok_ks}");

            // Same Pre-Gate CAS proof for Secret PUT (as Operator in solo_devops: Operator NEVER bypasses Step-Up!).
            set_workspace_governance_mode(&app_pool, ws_a, "solo_devops", false).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator must NEVER bypass Step-Up in solo_devops");

            let sec_target = format!("{cid}:prod:app-secret");
            let stp_sec = mint_step_up_token(&test_state, op_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &sec_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "999",
                    "mode": "merge",
                    "entries": [{ "key": "k2", "encoding": "utf8", "value": "val2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sec)],
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "stale Secret RV must 409");

            let (st, _, ok_sec) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "40",
                    "mode": "merge",
                    "entries": [{ "key": "k2", "encoding": "utf8", "value": "val2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sec)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "Operator Step-Up token must survive stale 409: {ok_sec}");

            // Silence unused constant imports sanity check (verify exact wire action names)
            assert_eq!(ACTION_K8S_SECRET_MUTATE, "k8s.secret.mutate");
            assert_eq!(ACTION_HELM_REPO_MUTATE, "helm.repo.mutate");
            assert_eq!(ACTION_HELM_REPO_DELETE, "helm.repo.delete");
            assert_eq!(ACTION_HELM_INSTALL, "helm.install");
            assert_eq!(ACTION_HOST_DRAIN, "host.drain");
            assert_eq!(STEP_UP_HELM_REPO_MUTATE, "helm.repo.mutate");
            assert_eq!(STEP_UP_HELM_REPO_DELETE, "helm.repo.delete");
            Ok(())
        },
        || async {
            teardown_lifo(
                mig_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, admin_a2, op_a, viewer_a, admin_b],
            )
            .await;
        },
    )
    .await;
}
