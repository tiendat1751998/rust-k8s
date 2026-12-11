#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use chrono::{Datelike, Duration, Months, NaiveDate, TimeZone, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::config::RetentionConfig;
use control_plane::db::{
    AuditEventInsert, begin_workspace_tx, ensure_upcoming_partitions, prune_expired_partitions,
    record_audit_event,
};
use pg_test_helpers::{
    live_pg_pools, monthly_part_name, raw_part_name, regclass_exists, run_with_lifo_cleanup,
    seed_tenant_rows, setup_ws_and_user, teardown_lifo,
};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn migrations_create_14_tables_seed_default_workspace_and_enforce_roles() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let role =
        sqlx::query("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&app_pool)
            .await
            .expect("query app_user role");
    assert!(!role.get::<bool, _>("rolsuper"));
    assert!(!role.get::<bool, _>("rolbypassrls"));

    let expected_tables = [
        "workspaces",
        "users",
        "workspace_members",
        "auth_sessions",
        "control_plane_replicas",
        "node_tunnel_routes",
        "ephemeral_tokens",
        "auth_rate_limits",
        "user_identities",
        "clusters",
        "nodes",
        "node_metrics_raw",
        "node_metrics_1m",
        "alert_rules",
        "incidents",
        "backup_policies",
        "backup_runs",
        "automation_playbooks",
        "audit_events",
        "workspace_invitations",
        "change_requests",
        "enroll_tokens",
        "node_certificates",
        "audit_chain_state",
        "docker_stacks",
        "container_registries",
        "log_archives",
        "otel_spans",
        "cert_radar_endpoints",
        "config_drift_baselines",
        "pg_ha_clusters",
        "incident_rca_reports",
        "gitops_webhook_endpoints",
        "script_templates",
        "script_runs",
        "script_run_targets",
        "host_nginx_revisions",
        "helm_repositories",
        "deploy_apps",
        "deploy_env_vars",
        "deploy_releases",
        "db_connections",
        "http_uptime_probes",
    ];
    assert_eq!(expected_tables.len(), 43);
    assert_eq!(expected_tables[9..].len(), 34);
    for table in expected_tables {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1)",
        )
        .bind(table)
        .fetch_one(&migrator_pool)
        .await
        .expect("check table existence");
        assert!(exists, "missing table `{table}`");
    }

    let slug: String = sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1")
        .bind(Uuid::from_u128(1))
        .fetch_one(&migrator_pool)
        .await
        .expect("default workspace seeded");
    assert_eq!(slug, "default");

    for table in &expected_tables[9..] {
        let r = sqlx::query(
            "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = $1",
        )
        .bind(table)
        .fetch_one(&migrator_pool)
        .await
        .expect("query pg_class RLS flags");
        assert!(
            r.get::<bool, _>("relrowsecurity"),
            "{table} must enable RLS"
        );
        assert!(
            r.get::<bool, _>("relforcerowsecurity"),
            "{table} must FORCE RLS"
        );
    }
}

#[tokio::test]
async fn app_user_rls_isolates_workspaces_and_rejects_empty_context() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws_a, ws_b) = (Uuid::new_v4(), WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (user_a, user_b) = (UserId::new_v4(), UserId::new_v4());
    let (node_a, node_b) = (NodeId::new_v4(), NodeId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("ws-a-{suffix}"),
                Some((user_a, &format!("a-{suffix}@example.test"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("ws-b-{suffix}"),
                Some((user_b, &format!("b-{suffix}@example.test"))),
            )
            .await?;

            let (inc_a, bp_a) = seed_tenant_rows(&app_pool, ws_a, user_a, node_a, suffix, "alpha").await?;
            let _ = seed_tenant_rows(&app_pool, ws_b, user_b, node_b, suffix, "beta").await?;

            let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("tx_a: {e}"))?;
            let nodes_a: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM nodes").fetch_all(&mut *tx_a).await.map_err(|e| format!("nodes: {e}"))?;
            let inc_rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM incidents").fetch_all(&mut *tx_a).await.map_err(|e| format!("incidents: {e}"))?;
            let bp_rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM backup_policies").fetch_all(&mut *tx_a).await.map_err(|e| format!("policies: {e}"))?;
            let audit_ws: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT workspace_id FROM audit_events").fetch_all(&mut *tx_a).await.map_err(|e| format!("audit: {e}"))?;
            if nodes_a != vec![node_a.as_uuid()] || inc_rows != vec![inc_a] || bp_rows != vec![bp_a] || audit_ws != vec![ws_a.as_uuid()] {
                return Err("workspace A saw cross-workspace rows".to_owned());
            }

            let cross_insert = sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash) VALUES ($1, $2, $3, 'bare_metal', $4)")
                .bind(Uuid::new_v4()).bind(ws_b.as_uuid()).bind(format!("cross-{suffix}")).bind(format!("cross-tok-{suffix}"))
                .execute(&mut *tx_a).await;
            if cross_insert.is_ok() {
                return Err("cross-workspace INSERT succeeded under RLS".to_owned());
            }
            tx_a.rollback().await.map_err(|e| format!("rollback tx_a: {e}"))?;

            // Prove `http_uptime_probes` strict FORCE-RLS isolation as `app_user` (`NOBYPASSRLS`)
            let probe_a = Uuid::new_v4();
            let probe_b = Uuid::new_v4();
            {
                let mut ptx_a = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("ptx_a: {e}"))?;
                sqlx::query("INSERT INTO http_uptime_probes (id, workspace_id, name, url) VALUES ($1, $2, $3, 'https://a.example.com/healthz')")
                    .bind(probe_a)
                    .bind(ws_a.as_uuid())
                    .bind(format!("probe-a-{suffix}"))
                    .execute(&mut *ptx_a)
                    .await
                    .map_err(|e| format!("insert probe_a: {e}"))?;
                ptx_a.commit().await.map_err(|e| format!("commit ptx_a: {e}"))?;

                let mut ptx_b = begin_workspace_tx(&app_pool, ws_b)
                    .await
                    .map_err(|e| format!("ptx_b: {e}"))?;
                sqlx::query("INSERT INTO http_uptime_probes (id, workspace_id, name, url) VALUES ($1, $2, $3, 'https://b.example.com/healthz')")
                    .bind(probe_b)
                    .bind(ws_b.as_uuid())
                    .bind(format!("probe-b-{suffix}"))
                    .execute(&mut *ptx_b)
                    .await
                    .map_err(|e| format!("insert probe_b: {e}"))?;
                let cross_probe_insert = sqlx::query("INSERT INTO http_uptime_probes (id, workspace_id, name, url) VALUES ($1, $2, $3, 'https://cross.example.com')")
                    .bind(Uuid::new_v4())
                    .bind(ws_a.as_uuid())
                    .bind(format!("probe-cross-{suffix}"))
                    .execute(&mut *ptx_b)
                    .await;
                if cross_probe_insert.is_ok() {
                    return Err("cross-workspace http_uptime_probes INSERT succeeded under RLS".to_owned());
                }
                ptx_b.rollback().await.map_err(|e| format!("rollback ptx_b: {e}"))?;

                let mut check_a = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("check_a: {e}"))?;
                let seen_a: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM http_uptime_probes")
                    .fetch_all(&mut *check_a)
                    .await
                    .map_err(|e| format!("select probes a: {e}"))?;
                check_a.commit().await.map_err(|e| format!("commit check_a: {e}"))?;
                if seen_a != vec![probe_a] {
                    return Err(format!("workspace A saw unexpected http_uptime_probes: {seen_a:?}"));
                }
            }

            let mut raw_tx = app_pool.begin().await.map_err(|e| format!("raw_tx: {e}"))?;
            let leaked: Option<String> = sqlx::query_scalar("SELECT NULLIF(current_setting('app.workspace_id', true), '')")
                .fetch_one(&mut *raw_tx).await.map_err(|e| format!("check leak: {e}"))?;
            if leaked.is_some() {
                return Err(format!("app.workspace_id leaked across pool transaction: {leaked:?}"));
            }
            sqlx::query("SELECT set_config('app.workspace_id', '', true)").execute(&mut *raw_tx).await.map_err(|e| format!("set empty: {e}"))?;
            for tbl in ["nodes", "incidents", "backup_policies", "audit_events", "http_uptime_probes"] {
                let cnt: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {tbl}")).fetch_one(&mut *raw_tx).await.map_err(|e| format!("count {tbl}: {e}"))?;
                if cnt != 0 {
                    return Err(format!("expected 0 rows from {tbl} on empty context, got {cnt}"));
                }
            }
            raw_tx.rollback().await.map_err(|e| format!("rollback raw_tx: {e}"))?;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![user_a, user_b]),
    )
    .await;
}

#[tokio::test]
async fn app_user_cannot_update_delete_truncate_or_access_child_audit_partitions() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let current_audit_part = monthly_part_name("audit_events", Utc::now().date_naive());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("ws-audit-{suffix}"),
                Some((uid, &format!("audit-{suffix}@example.test"))),
            )
            .await?;
            let mut tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("begin tx: {e}"))?;
            let test_chain_key = [0x42_u8; 32];
            record_audit_event(
                &mut tx,
                &test_chain_key,
                AuditEventInsert {
                    workspace_id: ws,
                    actor_user_id: Some(uid),
                    request_id: None,
                    step_up: true,
                    action: "audit.append_only.probe",
                    target_type: "workspace",
                    target_id: &ws.to_string(),
                    metadata: json!({ "probe": true }),
                    ip_addr: None,
                },
            )
            .await
            .map_err(|e| format!("insert audit: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit: {e}"))?;

            for stmt in [
                "UPDATE audit_events SET action = 'tampered' WHERE workspace_id = $1".to_owned(),
                "DELETE FROM audit_events WHERE workspace_id = $1".to_owned(),
                format!("SELECT id FROM {current_audit_part} WHERE workspace_id = $1"),
                format!("DELETE FROM {current_audit_part} WHERE workspace_id = $1"),
            ] {
                let mut bad_tx = begin_workspace_tx(&app_pool, ws)
                    .await
                    .map_err(|e| format!("bad_tx: {e}"))?;
                if sqlx::query(&stmt)
                    .bind(ws.as_uuid())
                    .execute(&mut *bad_tx)
                    .await
                    .is_ok()
                {
                    return Err(format!("expected permission error for `{stmt}`"));
                }
                let _ = bad_tx.rollback().await;
            }

            let mut trunc_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("trunc_tx: {e}"))?;
            if sqlx::query("TRUNCATE audit_events")
                .execute(&mut *trunc_tx)
                .await
                .is_ok()
            {
                return Err("expected permission error for TRUNCATE audit_events".to_owned());
            }
            let _ = trunc_tx.rollback().await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn partition_precreation_and_instant_drop_pruning() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let now = Utc.with_ymd_and_hms(2026, 11, 23, 12, 0, 0).unwrap();
    let (suffix, ws, node_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), NodeId::new_v4());
    let raw_expired = raw_part_name(now.date_naive() - Duration::days(10));
    let raw_boundary = raw_part_name(now.date_naive() - Duration::days(6));
    let otel_expired = format!(
        "otel_spans_{}",
        (now.date_naive() - Duration::days(10)).format("%Y_%m_%d")
    );
    let otel_boundary = format!(
        "otel_spans_{}",
        (now.date_naive() - Duration::days(6)).format("%Y_%m_%d")
    );
    let m1_expired = monthly_part_name(
        "node_metrics_1m",
        NaiveDate::from_ymd_opt(2026, 7, 1).unwrap(),
    );
    let audit_expired = monthly_part_name(
        "audit_events",
        NaiveDate::from_ymd_opt(2025, 10, 1).unwrap(),
    );
    let extra_parts = vec![
        raw_expired.clone(),
        raw_boundary.clone(),
        otel_expired.clone(),
        otel_boundary.clone(),
        m1_expired.clone(),
        audit_expired.clone(),
    ];

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("ws-part-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, now, &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("ensure_upcoming_partitions: {e}"))?;

            let month_2 = NaiveDate::from_ymd_opt(now.year(), now.month(), 1)
                .unwrap()
                .checked_add_months(Months::new(2))
                .unwrap();
            let audit_future = monthly_part_name("audit_events", month_2);
            let otel_future = format!(
                "otel_spans_{}",
                (now.date_naive() + Duration::days(3)).format("%Y_%m_%d")
            );
            for part in [
                raw_part_name(now.date_naive() + Duration::days(3)),
                otel_future.clone(),
                monthly_part_name("node_metrics_1m", month_2),
                audit_future.clone(),
            ] {
                if !regclass_exists(&migrator_pool, &part).await? {
                    return Err(format!("expected pre-created partition `{part}`"));
                }
            }

            // Prove `app_user` cannot directly SELECT/DELETE newly pre-created child partitions
            for stmt in [
                format!("SELECT id FROM {audit_future}"),
                format!("DELETE FROM {audit_future}"),
                format!("SELECT trace_id FROM {otel_future}"),
                format!("DELETE FROM {otel_future}"),
            ] {
                let mut child_tx = begin_workspace_tx(&app_pool, ws)
                    .await
                    .map_err(|e| format!("child_tx: {e}"))?;
                if sqlx::query(&stmt).execute(&mut *child_tx).await.is_ok() {
                    return Err(format!("expected child partition denial for `{stmt}`"));
                }
                let _ = child_tx.rollback().await;
            }

            let mut tx = begin_workspace_tx(&app_pool, ws).await.map_err(|e| format!("begin tx: {e}"))?;
            sqlx::query("INSERT INTO node_metrics_raw (workspace_id, node_id, recorded_at, checked_at, cpu_pct, mem_used_bytes, mem_total_bytes, disk_used_bytes, disk_total_bytes) VALUES ($1, $2, $3, $3, 42.5, 1024, 4096, 2048, 8192)")
                .bind(ws.as_uuid()).bind(node_id.as_uuid()).bind(now).execute(&mut *tx).await.map_err(|e| format!("insert metrics: {e}"))?;
            sqlx::query("INSERT INTO otel_spans (started_at, trace_id, span_id, workspace_id, service_name, span_name, status_code, duration_us) VALUES ($1, $2, $3, $4, 'control-plane', 'http_request', 'ok', 1200)")
                .bind(now).bind("a".repeat(32)).bind("b".repeat(16)).bind(ws.as_uuid()).execute(&mut *tx).await.map_err(|e| format!("insert otel span: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit: {e}"))?;

            for ddl in [
                format!("CREATE TABLE IF NOT EXISTS {raw_expired} PARTITION OF node_metrics_raw FOR VALUES FROM ('2026-11-13T00:00:00Z') TO ('2026-11-14T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {raw_boundary} PARTITION OF node_metrics_raw FOR VALUES FROM ('2026-11-17T00:00:00Z') TO ('2026-11-18T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {otel_expired} PARTITION OF otel_spans FOR VALUES FROM ('2026-11-13T00:00:00Z') TO ('2026-11-14T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {otel_boundary} PARTITION OF otel_spans FOR VALUES FROM ('2026-11-17T00:00:00Z') TO ('2026-11-18T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {m1_expired} PARTITION OF node_metrics_1m FOR VALUES FROM ('2026-07-01T00:00:00Z') TO ('2026-08-01T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {audit_expired} PARTITION OF audit_events FOR VALUES FROM ('2025-10-01T00:00:00Z') TO ('2025-11-01T00:00:00Z')"),
            ] {
                sqlx::query(&ddl).execute(&migrator_pool).await.map_err(|e| format!("create part: {e}"))?;
            }

            let dropped = prune_expired_partitions(&migrator_pool, now, &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("prune: {e}"))?;
            if dropped < 4 {
                return Err(format!("expected >= 4 dropped partitions, got {dropped}"));
            }
            for expired in [&raw_expired, &otel_expired, &m1_expired, &audit_expired] {
                if regclass_exists(&migrator_pool, expired).await? {
                    return Err(format!("expected `{expired}` to be dropped"));
                }
            }
            if !regclass_exists(&migrator_pool, &raw_boundary).await?
                || !regclass_exists(&migrator_pool, &otel_boundary).await?
            {
                return Err("boundary partition within 7d retention was wrongly dropped".to_owned());
            }
            Ok(())
        },
        || async {
            for part in &extra_parts {
                let _ = sqlx::query(&format!("DROP TABLE IF EXISTS {part}")).execute(&migrator_pool).await;
            }
            teardown_lifo(migrator_pool.clone(), vec![ws], vec![]).await;
        },
    )
    .await;
}
