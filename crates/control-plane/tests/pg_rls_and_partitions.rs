#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{Datelike, Duration, Months, NaiveDate, TimeZone, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::db::{
    AuditEventInsert, begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions,
    prune_expired_partitions, record_audit_event, run_migrations,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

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

fn raw_part_name(d: NaiveDate) -> String {
    format!(
        "node_metrics_raw_{:04}_{:02}_{:02}",
        d.year(),
        d.month(),
        d.day()
    )
}

fn monthly_part_name(prefix: &str, d: NaiveDate) -> String {
    format!("{prefix}_{:04}_{:02}", d.year(), d.month())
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

async fn regclass_exists(pool: &PgPool, name: &str) -> Result<bool, String> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(name)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("to_regclass {name}: {e}"))
}

async fn seed_tenant_rows(
    app_pool: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    nid: NodeId,
    suffix: Uuid,
    tag: &str,
) -> Result<(Uuid, Uuid), String> {
    let (inc_id, bp_id) = (Uuid::new_v4(), Uuid::new_v4());
    let mut tx = begin_workspace_tx(app_pool, ws)
        .await
        .map_err(|e| format!("begin tx: {e}"))?;

    sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash) VALUES ($1, $2, $3, 'bare_metal', $4)")
        .bind(nid.as_uuid())
        .bind(ws.as_uuid())
        .bind(format!("host-{tag}-{suffix}"))
        .bind(format!("tok-{tag}-{suffix}"))
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert node {tag}: {e}"))?;

    sqlx::query("INSERT INTO incidents (id, workspace_id, node_id, fingerprint, severity, title, summary) VALUES ($1, $2, $3, $4, 'warning', $5, $6)")
        .bind(inc_id)
        .bind(ws.as_uuid())
        .bind(nid.as_uuid())
        .bind(format!("fp-{tag}-{suffix}"))
        .bind(format!("Title {tag}"))
        .bind(format!("Summary {tag}"))
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert incident {tag}: {e}"))?;

    sqlx::query("INSERT INTO backup_policies (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at) VALUES ($1, $2, $3, $4, 'postgres', 'app_db', 'env:PG_BACKUP_DSN', 'x25519-pub', 's3_worm', 's3://bkt', '0 2 * * *', now())")
        .bind(bp_id)
        .bind(ws.as_uuid())
        .bind(nid.as_uuid())
        .bind(format!("policy-{tag}-{suffix}"))
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert backup_policy {tag}: {e}"))?;

    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id: ws,
            actor_user_id: Some(uid),
            request_id: Some(Uuid::new_v4()),
            step_up: false,
            action: "test.workspace.seed",
            target_type: "node",
            target_id: &nid.to_string(),
            metadata: json!({ "tag": tag }),
            ip_addr: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        },
    )
    .await
    .map_err(|e| format!("record_audit_event {tag}: {e}"))?;

    tx.commit()
        .await
        .map_err(|e| format!("commit {tag}: {e}"))?;
    Ok((inc_id, bp_id))
}

async fn teardown_lifo(pool: PgPool, ws_ids: Vec<WorkspaceId>, user_ids: Vec<UserId>) {
    let ws_uuids: Vec<Uuid> = ws_ids.into_iter().map(Uuid::from).collect();
    let user_uuids: Vec<Uuid> = user_ids.into_iter().map(Uuid::from).collect();

    for table in [
        "audit_events",
        "node_metrics_1m",
        "node_metrics_raw",
        "automation_playbooks",
        "backup_runs",
        "backup_policies",
        "incidents",
        "alert_rules",
        "nodes",
        "clusters",
        "auth_sessions",
        "workspace_members",
    ] {
        let _ = sqlx::query(&format!("DELETE FROM {table} WHERE workspace_id = ANY($1)"))
            .bind(&ws_uuids)
            .execute(&pool)
            .await;
    }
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
async fn migrations_create_14_tables_seed_default_workspace_and_enforce_roles() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };

    run_migrations(&migrator_url)
        .await
        .expect("sqlx::migrate! must run cleanly");
    let migrator_pool = build_pg_pool(&migrator_url).await.expect("migrator pool");
    let app_pool = build_pg_pool(&app_url).await.expect("app_user pool");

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
    ];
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
        .bind(WorkspaceId::default_workspace().as_uuid())
        .fetch_one(&migrator_pool)
        .await
        .expect("default workspace seeded");
    assert_eq!(slug, "default");

    for table in &expected_tables[4..] {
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
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };

    run_migrations(&migrator_url).await.expect("run migrations");
    let migrator_pool = build_pg_pool(&migrator_url).await.expect("migrator pool");
    let app_pool = build_pg_pool(&app_url).await.expect("app pool");

    let (suffix, ws_a, ws_b) = (Uuid::new_v4(), WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (user_a, user_b) = (UserId::new_v4(), UserId::new_v4());
    let (node_a, node_b) = (NodeId::new_v4(), NodeId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("ws-a-{suffix}"), Some((user_a, &format!("a-{suffix}@example.test")))).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("ws-b-{suffix}"), Some((user_b, &format!("b-{suffix}@example.test")))).await?;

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

            // Confirm `is_local = true` did not bleed onto subsequent transactions AND empty/unset setting returns 0 rows
            let mut raw_tx = app_pool.begin().await.map_err(|e| format!("raw_tx: {e}"))?;
            let leaked: Option<String> = sqlx::query_scalar("SELECT NULLIF(current_setting('app.workspace_id', true), '')")
                .fetch_one(&mut *raw_tx).await.map_err(|e| format!("check leak: {e}"))?;
            if leaked.is_some() {
                return Err(format!("app.workspace_id leaked across pool transaction: {leaked:?}"));
            }
            sqlx::query("SELECT set_config('app.workspace_id', '', true)").execute(&mut *raw_tx).await.map_err(|e| format!("set empty: {e}"))?;
            for tbl in ["nodes", "incidents", "backup_policies", "audit_events"] {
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
async fn app_user_cannot_update_delete_or_truncate_audit_events() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };

    run_migrations(&migrator_url).await.expect("run migrations");
    let migrator_pool = build_pg_pool(&migrator_url).await.expect("migrator pool");
    let app_pool = build_pg_pool(&app_url).await.expect("app pool");
    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());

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
            record_audit_event(
                &mut tx,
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
                "UPDATE audit_events SET action = 'tampered' WHERE workspace_id = $1",
                "DELETE FROM audit_events WHERE workspace_id = $1",
            ] {
                let mut bad_tx = begin_workspace_tx(&app_pool, ws)
                    .await
                    .map_err(|e| format!("bad_tx: {e}"))?;
                if sqlx::query(stmt)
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
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };

    run_migrations(&migrator_url).await.expect("run migrations");
    let migrator_pool = build_pg_pool(&migrator_url).await.expect("migrator pool");
    let app_pool = build_pg_pool(&app_url).await.expect("app pool");

    let now = Utc.with_ymd_and_hms(2026, 11, 23, 12, 0, 0).unwrap();
    let (suffix, ws, node_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), NodeId::new_v4());
    let raw_expired = raw_part_name(now.date_naive() - Duration::days(10));
    let raw_boundary = raw_part_name(now.date_naive() - Duration::days(6));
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
        m1_expired.clone(),
        audit_expired.clone(),
    ];

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("ws-part-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, now).await.map_err(|e| format!("ensure_upcoming_partitions: {e}"))?;

            let month_2 = NaiveDate::from_ymd_opt(now.year(), now.month(), 1).unwrap().checked_add_months(Months::new(2)).unwrap();
            for part in [
                raw_part_name(now.date_naive() + Duration::days(3)),
                monthly_part_name("node_metrics_1m", month_2),
                monthly_part_name("audit_events", month_2),
            ] {
                if !regclass_exists(&migrator_pool, &part).await? {
                    return Err(format!("expected pre-created partition `{part}`"));
                }
            }

            let mut tx = begin_workspace_tx(&app_pool, ws).await.map_err(|e| format!("begin tx: {e}"))?;
            sqlx::query("INSERT INTO node_metrics_raw (workspace_id, node_id, recorded_at, checked_at, cpu_pct, mem_used_bytes, mem_total_bytes, disk_used_bytes, disk_total_bytes) VALUES ($1, $2, $3, $3, 42.5, 1024, 4096, 2048, 8192)")
                .bind(ws.as_uuid()).bind(node_id.as_uuid()).bind(now).execute(&mut *tx).await.map_err(|e| format!("insert metrics: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit: {e}"))?;

            for ddl in [
                format!("CREATE TABLE IF NOT EXISTS {raw_expired} PARTITION OF node_metrics_raw FOR VALUES FROM ('2026-11-13T00:00:00Z') TO ('2026-11-14T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {raw_boundary} PARTITION OF node_metrics_raw FOR VALUES FROM ('2026-11-17T00:00:00Z') TO ('2026-11-18T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {m1_expired} PARTITION OF node_metrics_1m FOR VALUES FROM ('2026-07-01T00:00:00Z') TO ('2026-08-01T00:00:00Z')"),
                format!("CREATE TABLE IF NOT EXISTS {audit_expired} PARTITION OF audit_events FOR VALUES FROM ('2025-10-01T00:00:00Z') TO ('2025-11-01T00:00:00Z')"),
            ] {
                sqlx::query(&ddl).execute(&migrator_pool).await.map_err(|e| format!("create part: {e}"))?;
            }

            let dropped = prune_expired_partitions(&migrator_pool, now).await.map_err(|e| format!("prune: {e}"))?;
            if dropped < 3 {
                return Err(format!("expected >= 3 dropped partitions, got {dropped}"));
            }
            for expired in [&raw_expired, &m1_expired, &audit_expired] {
                if regclass_exists(&migrator_pool, expired).await? {
                    return Err(format!("expected `{expired}` to be dropped"));
                }
            }
            if !regclass_exists(&migrator_pool, &raw_boundary).await? {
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
