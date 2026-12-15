#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 7/8/9/10 Permanent Security Gate — PG16 51-Table Auto-RLS Invariant Suite & Red-Team Regressions.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals:
//! 1. Verifies exact 51 logical public tables = 42 `ENABLE+FORCE` RLS tenant tables (with active
//!    non-permissive policies, including `alert_maintenance_windows`, `node_capability_leases`,
//!    and `vault_secrets`) + 9 allowlisted global tables, and `app_user` `NOBYPASSRLS`/`NOSUPERUSER`.
//! 2. Verifies systemic `MemberRbacScope` (`allowed_cluster_ids`) `403` enforcement across all 5
//!    per-node endpoint families (Host PTY, Script Runner, Host File Manager, Linux SysOps, K8s Rescue/Journal).
//! 3. Verifies Stage 6 DB Workbench 4-Eyes target-substitution rejection (`staging` approval CANNOT
//!    be replayed against `prod` across `dump/stream`, `activity/signal`, and `redis/mutate`).
//! 4. Verifies privileged host port (`< 1024`) gating on Docker container create & Compose Studio,
//!    plus composite container ID conflict (`{nodeA}:{cid}?node_id={nodeB}` -> `400 INVALID_INPUT`).

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, header};
use common::{
    ClusterId, DbAccessMode, DbEngine, DbTargetSpec, DbTlsMode, UserId, WorkspaceId, sha256_hex,
};
use control_plane::approvals::{
    ACTION_DB_CONN_DUMP, ACTION_DB_SESSION_SIGNAL, ACTION_DOCKER_CONTAINER_BIND_MOUNT,
    ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_HOST_PTY, ACTION_REDIS_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::WsScope;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::db_ops::compute_db_target_sha256;
use control_plane::inventory::RuntimeKind;
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::Row;
use stage6_t3b_support::{
    PeerTrace, build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, spawn_workbench_agent_peer,
    wait_node_online,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const EXPECTED_GLOBAL_NON_RLS_TABLES: &[&str] = &[
    "auth_rate_limits",
    "auth_sessions",
    "control_plane_replicas",
    "ephemeral_tokens",
    "node_tunnel_routes",
    "user_identities",
    "users",
    "workspace_members",
    "workspaces",
];

// =============================================================================
// 1. Live PG16 51-Table Auto-RLS & `app_user` `NOBYPASSRLS` Catalog Gate
// =============================================================================

#[test]
fn stage10_test_db_guard_rewrites_prod_db_and_rejects_non_test_db() {
    let syn_pw = format!("{}pw", concat!("syn_", "pg_"));
    let prod_url = format!("postgres://app_user:{syn_pw}@127.0.0.1:5432/k8sagents?sslmode=require");
    let rewritten = pg_test_helpers::enforce_test_database_url("DATABASE_URL", &prod_url);
    assert!(
        rewritten.ends_with("/k8sagents_test?sslmode=require"),
        "expected /k8sagents rewrite to preserve query params, got path mismatch"
    );

    let already_test = format!("postgres://app_user:{syn_pw}@127.0.0.1:5432/k8sagents_test");
    assert_eq!(
        pg_test_helpers::enforce_test_database_url("DATABASE_URL", &already_test),
        already_test
    );

    let non_test = format!("postgres://app_user:{syn_pw}@127.0.0.1:5432/production_db");
    let panic_res = std::panic::catch_unwind(|| {
        let _ = pg_test_helpers::enforce_test_database_url("DATABASE_URL", &non_test);
    });
    assert!(
        panic_res.is_err(),
        "enforce_test_database_url MUST panic on non-*_test database"
    );
}

#[tokio::test]
async fn stage7_pg16_43_table_auto_rls_and_app_user_invariants() {
    let (_mig_pool, app_pool) = live_pg_pools_with_partitions().await;

    // 1a. Verify app_pool connects as non-superuser NOBYPASSRLS role (`app_user`)
    let role_row = sqlx::query(
        "SELECT current_user::text AS role_name, r.rolbypassrls, r.rolsuper \
         FROM pg_roles r WHERE r.rolname = current_user",
    )
    .fetch_one(&app_pool)
    .await
    .expect("pg_roles lookup for current_user must succeed");
    let role_name: String = role_row.try_get("role_name").unwrap();
    let rolbypassrls: bool = role_row.try_get("rolbypassrls").unwrap();
    let rolsuper: bool = role_row.try_get("rolsuper").unwrap();
    assert_eq!(
        role_name, "app_user",
        "control-plane runtime pool MUST run as app_user"
    );
    assert!(
        !rolbypassrls,
        "app_user MUST have rolbypassrls = false (NOBYPASSRLS)"
    );
    assert!(
        !rolsuper,
        "app_user MUST have rolsuper = false (NOSUPERUSER)"
    );

    // 1b. Enumerate ALL logical public tables (regular + partitioned parents, excluding _sqlx_migrations & child partitions)
    let table_rows = sqlx::query(
        "SELECT c.relname::text AS table_name, c.relrowsecurity, c.relforcerowsecurity \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' \
           AND c.relkind IN ('r', 'p') \
           AND c.relname <> '_sqlx_migrations' \
           AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid) \
         ORDER BY c.relname",
    )
    .fetch_all(&app_pool)
    .await
    .expect("pg_class catalog query must succeed");

    let global_allowlist: BTreeSet<&str> = EXPECTED_GLOBAL_NON_RLS_TABLES.iter().copied().collect();
    assert_eq!(global_allowlist.len(), 9);

    let mut seen_global = BTreeSet::new();
    let mut tenant_tables = Vec::new();
    let mut rls_violations = Vec::new();

    for row in &table_rows {
        let name: String = row.try_get("table_name").unwrap();
        let enabled: bool = row.try_get("relrowsecurity").unwrap();
        let forced: bool = row.try_get("relforcerowsecurity").unwrap();

        if global_allowlist.contains(name.as_str()) {
            seen_global.insert(name);
            continue;
        }
        tenant_tables.push(name.clone());
        if !enabled || !forced {
            rls_violations.push(format!("{name} (enabled={enabled}, forced={forced})"));
        }
    }

    assert_eq!(
        table_rows.len(),
        51,
        "expected exactly 51 logical public tables (42 FORCE-RLS tenant + 9 global); found {}: {:?}",
        table_rows.len(),
        table_rows
            .iter()
            .map(|r| r.try_get::<String, _>("table_name").unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        seen_global.len(),
        9,
        "expected all 9 allowlisted global tables, found: {seen_global:?}"
    );
    assert_eq!(
        tenant_tables.len(),
        42,
        "expected exactly 42 tenant tables with ENABLE+FORCE RLS, found {}: {tenant_tables:?}",
        tenant_tables.len()
    );
    for required_tbl in [
        "alert_maintenance_windows",
        "node_capability_leases",
        "vault_secrets",
    ] {
        assert!(
            tenant_tables.iter().any(|t| t == required_tbl),
            "{required_tbl} MUST be in the 42 FORCE-RLS tenant tables"
        );
    }
    assert!(
        rls_violations.is_empty(),
        "tenant tables missing ENABLE+FORCE ROW LEVEL SECURITY: {rls_violations:?}"
    );

    // 1c. Verify every tenant table has >= 1 active pg_policies entry and 0 permissive USING (true) policies
    let policy_rows = sqlx::query(
        "SELECT tablename::text AS table_name, policyname::text AS policy_name, \
                COALESCE(qual, '') AS qual, COALESCE(with_check, '') AS with_check \
         FROM pg_policies WHERE schemaname = 'public'",
    )
    .fetch_all(&app_pool)
    .await
    .expect("pg_policies catalog query must succeed");

    let mut tables_with_policy = BTreeSet::new();
    for row in &policy_rows {
        let tbl: String = row.try_get("table_name").unwrap();
        let pol: String = row.try_get("policy_name").unwrap();
        let qual: String = row.try_get("qual").unwrap();
        let with_check: String = row.try_get("with_check").unwrap();

        let q_norm = qual.trim().trim_matches(|c| c == '(' || c == ')').trim();
        let wc_norm = with_check
            .trim()
            .trim_matches(|c| c == '(' || c == ')')
            .trim();
        assert!(
            !q_norm.eq_ignore_ascii_case("true"),
            "table '{tbl}' policy '{pol}' has forbidden permissive USING (true): {qual}"
        );
        assert!(
            !wc_norm.eq_ignore_ascii_case("true"),
            "table '{tbl}' policy '{pol}' has forbidden permissive WITH CHECK (true): {with_check}"
        );
        tables_with_policy.insert(tbl);
    }

    for tbl in &tenant_tables {
        assert!(
            tables_with_policy.contains(tbl),
            "FORCE-RLS tenant table '{tbl}' has zero active policies in pg_policies"
        );
    }

    // 1d. Verify Stage 10 migration 0026 structural security invariants on live PG16 catalog:
    // - vault_secrets.scoped_node_id FK MUST use ON DELETE CASCADE (confdeltype = 'c') so node deletion never widens scope to NULL
    // - idx_vault_secrets_scoped_node partial index exists
    // - node_capability_leases enforces UNIQUE (workspace_id, node_id, lease_seq)
    let vault_fk_deltype: String = sqlx::query_scalar(
        "SELECT c.confdeltype::text \
         FROM pg_constraint c \
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND c.conkey = ARRAY[a.attnum] \
         WHERE c.conrelid = 'vault_secrets'::regclass \
           AND c.contype = 'f' \
           AND a.attname = 'scoped_node_id'",
    )
    .fetch_one(&app_pool)
    .await
    .expect("vault_secrets.scoped_node_id FK must exist");
    assert_eq!(
        vault_fk_deltype, "c",
        "vault_secrets.scoped_node_id FK MUST be ON DELETE CASCADE (confdeltype='c')"
    );

    let scoped_idx_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
            SELECT 1 FROM pg_indexes \
            WHERE schemaname = 'public' \
              AND tablename = 'vault_secrets' \
              AND indexname = 'idx_vault_secrets_scoped_node' \
         )",
    )
    .fetch_one(&app_pool)
    .await
    .expect("pg_indexes check for idx_vault_secrets_scoped_node must succeed");
    assert!(
        scoped_idx_exists,
        "idx_vault_secrets_scoped_node partial index MUST exist on vault_secrets"
    );

    let lease_seq_unique_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
            SELECT 1 FROM pg_constraint c \
            WHERE c.conrelid = 'node_capability_leases'::regclass \
              AND c.contype = 'u' \
              AND ( \
                SELECT array_agg(a.attname::text ORDER BY u.ord) \
                FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord) \
                JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = u.attnum \
              ) = ARRAY['workspace_id', 'node_id', 'lease_seq'] \
         )",
    )
    .fetch_one(&app_pool)
    .await
    .expect("pg_constraint check for node_capability_leases unique seq must succeed");
    assert!(
        lease_seq_unique_exists,
        "node_capability_leases MUST enforce UNIQUE (workspace_id, node_id, lease_seq)"
    );
}

// =============================================================================
// 2. P1 Systemic `MemberRbacScope` (`allowed_cluster_ids`) Across All 5 Families
// =============================================================================

#[tokio::test]
async fn stage7_p1_member_rbac_scope_blocks_cross_cluster_across_all_5_families_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let owner_admin = UserId::new_v4();
    let scoped_admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, owner_admin, &format!("s7o_{ws}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig,
                ws,
                scoped_admin,
                &format!("s7s_{ws}@test.local"),
                "admin",
            )
            .await?;

            // Create two clusters (cluster_a allowed, cluster_b forbidden for scoped_admin)
            let cluster_a = ClusterId::new_v4();
            let cluster_b = ClusterId::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws)
                    .await
                    .map_err(|e| format!("begin tx clusters: {e}"))?;
                for (cid, cname) in [(cluster_a, "cluster-a"), (cluster_b, "cluster-b")] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind, status) \
                         VALUES ($1, $2, $3, 'docker_swarm', 'healthy')",
                    )
                    .bind(cid.as_uuid())
                    .bind(ws.as_uuid())
                    .bind(cname)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("insert cluster {cname}: {e}"))?;
                }
                tx.commit()
                    .await
                    .map_err(|e| format!("commit clusters: {e}"))?;
            }

            // Restrict scoped_admin to ONLY cluster_a
            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = ARRAY[$1::uuid] \
                 WHERE workspace_id = $2 AND user_id = $3",
            )
            .bind(cluster_a.as_uuid())
            .bind(ws.as_uuid())
            .bind(scoped_admin.as_uuid())
            .execute(&mig)
            .await
            .map_err(|e| format!("set allowed_cluster_ids: {e}"))?;

            let (node_a, _) =
                create_test_node(&app, ws, "s7-node-a", RuntimeKind::Docker, true).await?;
            let (node_b, _) =
                create_test_node(&app, ws, "s7-node-b", RuntimeKind::Docker, true).await?;
            let run_id = Uuid::new_v4();
            let deleted_node_run_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws)
                    .await
                    .map_err(|e| format!("begin tx nodes/scripts: {e}"))?;
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2")
                    .bind(cluster_a.as_uuid())
                    .bind(node_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("assign node_a cluster: {e}"))?;
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2")
                    .bind(cluster_b.as_uuid())
                    .bind(node_b.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("assign node_b cluster: {e}"))?;

                // Seed a script_run targeting node_b AND a second run whose target node was deleted (node_id IS NULL via ON DELETE SET NULL)
                for (rid, rname) in [
                    (run_id, "scoped-check"),
                    (deleted_node_run_id, "deleted-node-check"),
                ] {
                    sqlx::query(
                        "INSERT INTO script_runs (id, workspace_id, name, shell, script_sha256, script_body, \
                         timeout_secs, working_dir, status, target_count, owner_replica_id, triggered_by) \
                         VALUES ($1, $2, $3, 'sh', $4, 'echo hi', 30, '/tmp', 'running', 1, $5, $6)",
                    )
                    .bind(rid)
                    .bind(ws.as_uuid())
                    .bind(rname)
                    .bind(sha256_hex(b"echo hi"))
                    .bind(Uuid::new_v4())
                    .bind(owner_admin.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("seed script_runs {rname}: {e}"))?;
                }
                sqlx::query(
                    "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status) \
                     VALUES ($1, $2, $3, 's7-node-b', 'pending')",
                )
                .bind(run_id)
                .bind(ws.as_uuid())
                .bind(node_b.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("seed script_run_targets: {e}"))?;
                sqlx::query(
                    "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status) \
                     VALUES ($1, $2, NULL, 's7-deleted-node', 'pending')",
                )
                .bind(deleted_node_run_id)
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("seed deleted script_run_targets: {e}"))?;
                tx.commit()
                    .await
                    .map_err(|e| format!("commit nodes/scripts: {e}"))?;
            }

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let owner_jwt = create_test_session_jwt(&mig, &state, ws, owner_admin).await;
            let scoped_jwt =
                create_test_session_jwt(&mig, &state, ws, scoped_admin).await;

            // Family 1a: Host PTY WS-ticket issuance -> 403 FORBIDDEN on node_b
            let pty_su = mint_bound_step_up_token(
                &state,
                ws,
                scoped_admin,
                ACTION_HOST_PTY,
                &node_b.to_string(),
            )
            .await;
            let r_pty_ticket = client
                .post(format!("{base}/api/v1/auth/ws-ticket"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, pty_su)
                .json(&json!({ "scope": "pty", "target_id": node_b.to_string() }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_pty_ticket.status(),
                StatusCode::FORBIDDEN,
                "Family 1a (ws-ticket PTY) must reject cross-cluster node_b with 403"
            );

            // Family 1b: Defense-in-depth PTY proxy route even with an already-issued ticket -> 403
            let forged_ticket = issue_ws_ticket(
                &state,
                scoped_admin,
                false,
                ws,
                None,
                WsScope::Pty,
                true,
                Some(&node_b.to_string()),
            )
            .await
            .unwrap();
            let r_pty_ws = client
                .get(format!("{base}/api/v1/hosts/{node_b}/pty"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(
                    "sec-websocket-protocol",
                    format!("k8sagents-ticket.{forged_ticket}"),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_pty_ws.status(),
                StatusCode::FORBIDDEN,
                "Family 1b (host_pty_ws) must reject cross-cluster node_b with 403"
            );

            // Family 2: Multi-Host Script Runner (run, get_script_run, cancel_script_run) -> 403
            let r_script_run = client
                .post(format!("{base}/api/v1/automation/scripts/run"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "name": "s7-scope-test",
                    "shell": "sh",
                    "script_body": "echo hi",
                    "node_ids": [node_b],
                    "timeout_secs": 30,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_script_run.status(),
                StatusCode::FORBIDDEN,
                "Family 2a (run_script) must reject cross-cluster node_b with 403"
            );

            let r_script_get = client
                .get(format!("{base}/api/v1/automation/scripts/runs/{run_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_script_get.status(),
                StatusCode::FORBIDDEN,
                "Family 2b (get_script_run) must reject cross-cluster node_b run with 403"
            );

            let r_script_cancel = client
                .post(format!(
                    "{base}/api/v1/automation/scripts/runs/{run_id}/cancel"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_script_cancel.status(),
                StatusCode::FORBIDDEN,
                "Family 2c (cancel_script_run) must reject cross-cluster node_b run with 403"
            );

            // Family 2d: Deleted target node (`node_id IS NULL` via ON DELETE SET NULL) MUST fail closed
            //            with 403 for cluster-scoped members, while unrestricted owner_admin still reads 200 OK.
            let r_del_get_scoped = client
                .get(format!(
                    "{base}/api/v1/automation/scripts/runs/{deleted_node_run_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_del_get_scoped.status(),
                StatusCode::FORBIDDEN,
                "Family 2d (get_script_run w/ NULL node_id) must fail closed 403 for cluster-scoped member"
            );
            let r_del_cancel_scoped = client
                .post(format!(
                    "{base}/api/v1/automation/scripts/runs/{deleted_node_run_id}/cancel"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_del_cancel_scoped.status(),
                StatusCode::FORBIDDEN,
                "Family 2d (cancel_script_run w/ NULL node_id) must fail closed 403 for cluster-scoped member"
            );
            let r_del_get_owner = client
                .get(format!(
                    "{base}/api/v1/automation/scripts/runs/{deleted_node_run_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {owner_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_del_get_owner.status(),
                StatusCode::OK,
                "unrestricted owner_admin must still be able to inspect historical run with NULL node_id"
            );

            // Family 3: Host File Manager (`GET /api/v1/hosts/{node_b}/files`) -> 403
            let r_files = client
                .get(format!("{base}/api/v1/hosts/{node_b}/files?path=/tmp"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_files.status(),
                StatusCode::FORBIDDEN,
                "Family 3 (host_files) must reject cross-cluster node_b with 403"
            );

            // Family 4: Linux SysOps (nginx, firewall, nginx wizard preview, nginx revision detail) -> 403
            for (label, url) in [
                ("nginx inspect", format!("{base}/api/v1/hosts/{node_b}/nginx")),
                (
                    "firewall inspect",
                    format!("{base}/api/v1/hosts/{node_b}/firewall"),
                ),
                (
                    "nginx revision detail",
                    format!(
                        "{base}/api/v1/hosts/{node_b}/nginx/revisions/{}",
                        Uuid::new_v4()
                    ),
                ),
            ] {
                let r = client
                    .get(&url)
                    .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    StatusCode::FORBIDDEN,
                    "Family 4 ({label}) must reject cross-cluster node_b with 403"
                );
            }
            let r_wiz = client
                .post(format!("{base}/api/v1/hosts/{node_b}/nginx/wizard/preview"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "vhost_filename": "app.conf",
                    "server_names": ["app.example.com"],
                    "upstream_url": "http://127.0.0.1:3000",
                    "enable_tls": false,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_wiz.status(),
                StatusCode::FORBIDDEN,
                "Family 4 (nginx wizard preview) must reject cross-cluster node_b with 403"
            );

            // Family 5: K8s Node Rescue & Journal (`journal`, `k8s-rescue/inspect`, `k8s-rescue/remediate`) -> 403
            let r_journal = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_b}/journal?unit=kubelet.service&lines=20"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_journal.status(),
                StatusCode::FORBIDDEN,
                "Family 5a (journal) must reject cross-cluster node_b with 403"
            );

            let r_rescue_inspect = client
                .post(format!("{base}/api/v1/hosts/{node_b}/k8s-rescue/inspect"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_rescue_inspect.status(),
                StatusCode::FORBIDDEN,
                "Family 5b (k8s-rescue/inspect) must reject cross-cluster node_b with 403"
            );

            let r_rescue_rem = client
                .post(format!("{base}/api/v1/hosts/{node_b}/k8s-rescue/remediate"))
                .header(header::AUTHORIZATION, format!("Bearer {scoped_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "action": common::K8sRemediationAction::RestartKubelet }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_rescue_rem.status(),
                StatusCode::FORBIDDEN,
                "Family 5c (k8s-rescue/remediate) must reject cross-cluster node_b with 403"
            );

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![owner_admin, scoped_admin]),
    )
    .await;
}

// =============================================================================
// 3. P1 DB Workbench 4-Eyes Target-Substitution Rejection (`staging` != `prod`)
// =============================================================================

#[tokio::test]
async fn stage7_p1_db_workbench_4eyes_blocks_target_substitution_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("s7d1_{ws}@test.local"), "admin").await?;
            setup_user_and_member(&mig, ws, admin2, &format!("s7d2_{ws}@test.local"), "admin")
                .await?;
            let (node_id, agent_tok) =
                create_test_node(&app, ws, "s7-db-node", RuntimeKind::Docker, false).await?;

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_tok,
                None,
                trace,
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            let a1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            wait_node_online(&client, &base, &a1_jwt, ws, node_id).await;

            let staging_pg = DbTargetSpec {
                engine: DbEngine::Postgres,
                access_mode: DbAccessMode::DockerContainer,
                container_name: Some("pg-staging".to_owned()),
                host: None,
                port: None,
                database: Some("appdb".to_owned()),
                redis_db: None,
                tls_mode: DbTlsMode::Prefer,
            };
            let prod_pg = DbTargetSpec {
                container_name: Some("pg-production".to_owned()),
                ..staging_pg.clone()
            };
            let staging_pg_sha = compute_db_target_sha256(node_id, &staging_pg);
            assert_ne!(staging_pg_sha, compute_db_target_sha256(node_id, &prod_pg));

            // 3a. stream_pg_dump: approve staging -> replay against prod MUST fail closed (403/409)
            let dump_bind = node_id.to_string();
            let dump_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_CONN_DUMP,
                &dump_bind,
                json!({
                    "node_id": node_id,
                    "connection_id": null,
                    "database": "appdb",
                    "access_mode": "docker_container",
                    "target_sha256": &staging_pg_sha,
                }),
            )
            .await;
            let dump_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_DB_CONN_DUMP, &dump_bind).await;
            let r_dump_sub = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &dump_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &dump_app)
                .json(&json!({ "target": prod_pg }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_dump_sub.status(),
                    StatusCode::FORBIDDEN | StatusCode::CONFLICT
                ),
                "pg_dump target substitution MUST reject with 403/409, got {}",
                r_dump_sub.status()
            );

            // 3b. signal_pg_session: approve staging -> replay against prod MUST fail closed (403/409)
            let sig_bind = format!("{node_id}:4242");
            let sig_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_SESSION_SIGNAL,
                &sig_bind,
                json!({
                    "node_id": node_id,
                    "database": "appdb",
                    "pid": 4242,
                    "signal": "cancel",
                    "target_sha256": &staging_pg_sha,
                }),
            )
            .await;
            let sig_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_DB_SESSION_SIGNAL, &sig_bind)
                    .await;
            let r_sig_sub = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/activity/signal"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &sig_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &sig_app)
                .json(&json!({ "target": prod_pg, "pid": 4242, "signal": "cancel" }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_sig_sub.status(),
                    StatusCode::FORBIDDEN | StatusCode::CONFLICT
                ),
                "signal_pg_session target substitution MUST reject with 403/409, got {}",
                r_sig_sub.status()
            );

            // 3c. mutate_redis_key: approve staging -> replay against prod MUST fail closed (403/409)
            let staging_redis = DbTargetSpec {
                engine: DbEngine::Redis,
                access_mode: DbAccessMode::DockerContainer,
                container_name: Some("redis-staging".to_owned()),
                host: None,
                port: None,
                database: None,
                redis_db: Some(0),
                tls_mode: DbTlsMode::Disable,
            };
            let prod_redis = DbTargetSpec {
                container_name: Some("redis-production".to_owned()),
                ..staging_redis.clone()
            };
            let staging_redis_sha = compute_db_target_sha256(node_id, &staging_redis);
            let redis_val = format!("{}s7_val", concat!("syn_", "redis_"));
            let redis_bind = format!("{node_id}:session:99");
            let rmut_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_REDIS_MUTATE,
                &redis_bind,
                json!({
                    "node_id": node_id,
                    "redis_db": 0,
                    "key": "session:99",
                    "action": "set",
                    "value_sha256": sha256_hex(redis_val.as_bytes()),
                    "ttl_secs": 60,
                    "target_sha256": &staging_redis_sha,
                }),
            )
            .await;
            let rmut_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_REDIS_MUTATE, &redis_bind)
                    .await;
            let r_rmut_sub = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/mutate"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &rmut_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &rmut_app)
                .json(&json!({
                    "target": prod_redis,
                    "key": "session:99",
                    "action": "set",
                    "value": &redis_val,
                    "ttl_secs": 60,
                }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_rmut_sub.status(),
                    StatusCode::FORBIDDEN | StatusCode::CONFLICT
                ),
                "mutate_redis_key target substitution MUST reject with 403/409, got {}",
                r_rmut_sub.status()
            );

            // Control check: exact approved staging Redis target STILL succeeds (200 OK)
            let r_rmut_ok = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/mutate"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &rmut_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &rmut_app)
                .json(&json!({
                    "target": staging_redis,
                    "key": "session:99",
                    "action": "set",
                    "value": &redis_val,
                    "ttl_secs": 60,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_rmut_ok.status(), StatusCode::OK);

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2]),
    )
    .await;
}

// =============================================================================
// 4. P1 Privileged Ports (`< 1024`) + Composite Container ID Conflict Hardening
// =============================================================================

#[tokio::test]
async fn stage7_p1_privileged_ports_and_composite_container_id_hardening_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("s7p1_{ws}@test.local"), "admin").await?;
            // Enable team 4-Eyes enforcement on the workspace so 4-Eyes canonical hash checks execute live!
            sqlx::query(
                "UPDATE workspaces \
                 SET governance_mode = 'team_four_eyes', \
                     settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb) \
                 WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .execute(&mig)
            .await
            .map_err(|e| format!("enable require_four_eyes: {e}"))?;
            setup_user_and_member(&mig, ws, admin2, &format!("s7p2_{ws}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig,
                ws,
                oper,
                &format!("s7op_{ws}@test.local"),
                "operator",
            )
            .await?;

            let (node_a, _) =
                create_test_node(&app, ws, "s7-ctr-a", RuntimeKind::Docker, false)
                    .await?;
            let (node_b, _) =
                create_test_node(&app, ws, "s7-ctr-b", RuntimeKind::Docker, false)
                    .await?;

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();

            let a1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let op_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;

            // 4a. CreateContainer with privileged port 80: Operator -> 403; Admin w/o flag -> 403;
            // Admin w/ allow_privileged_ports=true w/o 4-Eyes -> rejected (403/428)
            let priv_ctr_body = json!({
                "node_id": node_a,
                "name": "edge-http",
                "image": "nginx:1.27",
                "ports": [{ "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
            });
            let r_op_ctr = client
                .post(format!("{base}/api/v1/workloads/docker/containers"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&priv_ctr_body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_op_ctr.status(), StatusCode::FORBIDDEN);

            let r_adm_no_flag = client
                .post(format!("{base}/api/v1/workloads/docker/containers"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&priv_ctr_body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_adm_no_flag.status(),
                StatusCode::FORBIDDEN,
                "Admin create with port < 1024 without allow_privileged_ports=true MUST fail closed"
            );

            let priv_ctr_flagged = json!({
                "node_id": node_a,
                "name": "edge-http",
                "image": "nginx:1.27",
                "ports": [{ "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                "allow_privileged_ports": true,
            });
            let r_adm_no_gov = client
                .post(format!("{base}/api/v1/workloads/docker/containers"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&priv_ctr_flagged)
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_adm_no_gov.status(),
                    StatusCode::FORBIDDEN | StatusCode::PRECONDITION_REQUIRED
                ),
                "Admin create with allow_privileged_ports=true MUST require Step-Up + 4-Eyes, got {}",
                r_adm_no_gov.status()
            );

            // 4b. Compose Studio with privileged port 80: Operator -> 403; Admin w/o gov -> rejected;
            // Admin w/ Step-Up + 4-Eyes -> 200 OK!
            let priv_compose = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"80:8080\"\n";
            let r_op_comp = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/compose"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "edge-stack",
                    "compose_yaml": priv_compose,
                    "deploy": false,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_op_comp.status(), StatusCode::FORBIDDEN);

            let r_adm_comp_no_gov = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/compose"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "edge-stack",
                    "compose_yaml": priv_compose,
                    "deploy": false,
                }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_adm_comp_no_gov.status(),
                    StatusCode::FORBIDDEN | StatusCode::PRECONDITION_REQUIRED
                ),
                "Compose with port < 1024 MUST require Step-Up + 4-Eyes, got {}",
                r_adm_comp_no_gov.status()
            );

            let comp_target = format!("{node_a}:edge-stack");
            let comp_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DOCKER_STACK_BIND_MOUNT,
                &comp_target,
                json!({
                    "node_id": node_a,
                    "name": "edge-stack",
                    "spec_sha256": sha256_hex(priv_compose.as_bytes()),
                    "bind_sources": [],
                    "deploy": false,
                    "registry_ids": [],
                }),
            )
            .await;
            let comp_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DOCKER_STACK_BIND_MOUNT,
                &comp_target,
            )
            .await;
            let r_adm_comp_ok = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/compose"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, comp_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, comp_app)
                .json(&json!({
                    "node_id": node_a,
                    "name": "edge-stack",
                    "compose_yaml": priv_compose,
                    "deploy": false,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_adm_comp_ok.status(), StatusCode::OK);

            // Verify conditional allow_privileged_ports canonical payload matches create_docker_container
            // under live team 4-Eyes enforcement (offline node MUST return exact 503 SERVICE_UNAVAILABLE
            // AFTER passing Step-Up + 4-Eyes SHA-256 verification!).
            let ctr_target = format!("{node_a}:edge-http");
            let ctr_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &ctr_target,
                json!({
                    "node_id": node_a,
                    "name": "edge-http",
                    "image": "nginx:1.27",
                    "pull_policy": "missing",
                    "restart_policy": "no",
                    "restart_max_retries": null,
                    "mounts": [],
                    "ports": [{ "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                    "network": null,
                    "extra_networks": [],
                    "cmd": [],
                    "entrypoint": [],
                    "working_dir": null,
                    "hostname": null,
                    "labels": {},
                    "memory_limit_bytes": null,
                    "nano_cpus": null,
                    "start": true,
                    "env_keys": [],
                    "registry_id": null,
                    "allow_privileged_ports": true,
                }),
            )
            .await;
            let ctr_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &ctr_target,
            )
            .await;
            let r_ctr_gov_ok = client
                .post(format!("{base}/api/v1/workloads/docker/containers"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, ctr_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ctr_app)
                .json(&priv_ctr_flagged)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_ctr_gov_ok.status(),
                StatusCode::BAD_GATEWAY,
                "valid 4-Eyes + Step-Up create_docker_container must pass governance and reach offline-node AGENT_UNREACHABLE (502)"
            );
            let ctr_ok_body: Value = r_ctr_gov_ok.json().await.unwrap();
            assert_eq!(ctr_ok_body["error"]["code"], "AGENT_UNREACHABLE");

            // 4d. Legacy structured Docker stacks (`POST /api/v1/workloads/docker/stacks`) with port < 1024:
            //     Operator -> 403; Admin w/o allow_privileged_ports -> 403; Admin w/ flag & no gov -> 403/428;
            //     Admin w/ flag + valid Step-Up + 4-Eyes -> passes governance and hits offline-node 503!
            let r_op_legacy = client
                .post(format!("{base}/api/v1/workloads/docker/stacks"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "compose_yaml": priv_compose,
                    "allow_privileged_ports": true,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_op_legacy.status(), StatusCode::FORBIDDEN);

            let r_adm_legacy_no_flag = client
                .post(format!("{base}/api/v1/workloads/docker/stacks"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "compose_yaml": priv_compose,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_adm_legacy_no_flag.status(),
                StatusCode::FORBIDDEN,
                "legacy structured stack with port < 1024 MUST fail closed 403 when allow_privileged_ports=false"
            );

            let r_adm_legacy_no_gov = client
                .post(format!("{base}/api/v1/workloads/docker/stacks"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "compose_yaml": priv_compose,
                    "allow_privileged_ports": true,
                }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_adm_legacy_no_gov.status(),
                    StatusCode::FORBIDDEN | StatusCode::PRECONDITION_REQUIRED
                ),
                "legacy structured stack with allow_privileged_ports=true MUST require Step-Up + 4-Eyes"
            );

            // Preview to obtain exact normalized spec_sha256, then pass full Step-Up + 4-Eyes -> exact 503
            let prev_resp: Value = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/preview"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "compose_yaml": priv_compose,
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let legacy_spec_sha = prev_resp["data"]["spec_sha256"].as_str().unwrap();
            let legacy_target = format!("{node_a}:legacy-edge");
            let legacy_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DOCKER_STACK_BIND_MOUNT,
                &legacy_target,
                json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "spec_sha256": legacy_spec_sha,
                    "registry_ids": [],
                    "allow_privileged_ports": true,
                }),
            )
            .await;
            let legacy_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                "stack.deploy_bind_mounts",
                &legacy_target,
            )
            .await;
            let r_adm_legacy_ok = client
                .post(format!("{base}/api/v1/workloads/docker/stacks"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, legacy_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, legacy_app)
                .json(&json!({
                    "node_id": node_a,
                    "name": "legacy-edge",
                    "compose_yaml": priv_compose,
                    "allow_privileged_ports": true,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_adm_legacy_ok.status(),
                StatusCode::BAD_GATEWAY,
                "valid 4-Eyes + Step-Up legacy structured stack deploy must pass governance and reach offline-node AGENT_UNREACHABLE (502)"
            );
            let legacy_ok_body: Value = r_adm_legacy_ok.json().await.unwrap();
            assert_eq!(legacy_ok_body["error"]["code"], "AGENT_UNREACHABLE");

            // 4c. Composite container ID defense-in-depth (`{nodeA}:{cid}?node_id={nodeB}` -> 400!)
            let r_conflict = client
                .post(format!(
                    "{base}/api/v1/workloads/docker/containers/{node_a}:web-01/start?node_id={node_b}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_conflict.status(),
                StatusCode::BAD_REQUEST,
                "mismatched composite node prefix and query node_id MUST return 400 INVALID_INPUT"
            );
            let conflict_body: Value = r_conflict.json().await.unwrap();
            assert_eq!(conflict_body["error"]["code"], "INVALID_INPUT");

            // Idempotent matching prefix + query (`{nodeA}:{cid}?node_id={nodeA}`) MUST NOT return 400!
            let r_match = client
                .post(format!(
                    "{base}/api/v1/workloads/docker/containers/{node_a}:web-01/start?node_id={node_a}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_ne!(
                r_match.status(),
                StatusCode::BAD_REQUEST,
                "matching composite prefix and query node_id must not fail ID parsing"
            );

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper]),
    )
    .await;
}

// =============================================================================
// 5. Stage 9 `alert_maintenance_windows` FORCE-RLS Isolation & CHECK Invariants
// =============================================================================

#[tokio::test]
async fn stage9_alert_maintenance_windows_rls_and_check_invariants_pg16() {
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, user_a, &format!("s9ma_{ws_a}@test.local"), "admin")
                .await?;
            setup_ws_and_user(&mig, ws_b, user_b, &format!("s9mb_{ws_b}@test.local"), "admin")
                .await?;

            // Class 1: Valid manual workspace-scoped maintenance window succeeds under app_user RLS
            let win_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws_a)
                    .await
                    .map_err(|e| format!("begin tx ws_a: {e}"))?;
                sqlx::query(
                    "INSERT INTO alert_maintenance_windows \
                     (id, workspace_id, name, scope_kind, scope_target_id, reason, source_kind, \
                      starts_at, ends_at, created_by) \
                     VALUES ($1, $2, 'Nightly DB patch', 'workspace', NULL, 'planned', 'manual', \
                             NOW(), NOW() + INTERVAL '30 minutes', $3)",
                )
                .bind(win_id)
                .bind(ws_a.as_uuid())
                .bind(user_a.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert valid maintenance window: {e}"))?;
                tx.commit().await.map_err(|e| format!("commit ws_a: {e}"))?;
            }

            // Class 2a: Cross-tenant SELECT under ws_b MUST see 0 rows and cross-tenant INSERT MUST fail RLS WITH CHECK
            {
                let mut tx_b = begin_workspace_tx(&app, ws_b)
                    .await
                    .map_err(|e| format!("begin tx ws_b: {e}"))?;
                let visible: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_maintenance_windows WHERE id = $1",
                )
                .bind(win_id)
                .fetch_one(&mut *tx_b)
                .await
                .map_err(|e| format!("select cross-tenant: {e}"))?;
                assert_eq!(visible, 0, "ws_b MUST NOT read ws_a maintenance window");

                let cross_insert = sqlx::query(
                    "INSERT INTO alert_maintenance_windows \
                     (workspace_id, name, scope_kind, scope_target_id, source_kind, starts_at, ends_at) \
                     VALUES ($1, 'Forged cross-tenant', 'workspace', NULL, 'manual', NOW(), NOW() + INTERVAL '10 minutes')",
                )
                .bind(ws_a.as_uuid())
                .execute(&mut *tx_b)
                .await;
                assert!(
                    cross_insert.is_err(),
                    "ws_b tx inserting ws_a maintenance window MUST fail FORCE-RLS WITH CHECK"
                );
                let _ = tx_b.rollback().await;
            }

            // Class 2b: DB CHECK constraints fail closed (ends_at <= starts_at, workspace+target_id, scheduled without cron)
            for (label, sql) in [
                (
                    "ends_at <= starts_at",
                    "INSERT INTO alert_maintenance_windows \
                     (workspace_id, name, scope_kind, scope_target_id, source_kind, starts_at, ends_at) \
                     VALUES ($1, 'bad bounds', 'workspace', NULL, 'manual', NOW(), NOW())",
                ),
                (
                    "workspace scope with non-null target_id",
                    "INSERT INTO alert_maintenance_windows \
                     (workspace_id, name, scope_kind, scope_target_id, source_kind, starts_at, ends_at) \
                     VALUES ($1, 'bad scope', 'workspace', gen_random_uuid(), 'manual', NOW(), NOW() + INTERVAL '5 minutes')",
                ),
                (
                    "node scope with null target_id",
                    "INSERT INTO alert_maintenance_windows \
                     (workspace_id, name, scope_kind, scope_target_id, source_kind, starts_at, ends_at) \
                     VALUES ($1, 'missing target', 'node', NULL, 'manual', NOW(), NOW() + INTERVAL '5 minutes')",
                ),
                (
                    "scheduled source without cron_expr/duration_secs",
                    "INSERT INTO alert_maintenance_windows \
                     (workspace_id, name, scope_kind, scope_target_id, source_kind, starts_at, ends_at) \
                     VALUES ($1, 'bad sched', 'workspace', NULL, 'scheduled', NOW(), NOW() + INTERVAL '5 minutes')",
                ),
            ] {
                let mut tx_bad = begin_workspace_tx(&app, ws_a)
                    .await
                    .map_err(|e| format!("begin tx check {label}: {e}"))?;
                let res = sqlx::query(sql)
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx_bad)
                    .await;
                let _ = tx_bad.rollback().await;
                assert!(
                    res.is_err(),
                    "CHECK constraint '{label}' MUST reject invalid alert_maintenance_windows row"
                );
            }

            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a, ws_b], vec![user_a, user_b]),
    )
    .await;
}
