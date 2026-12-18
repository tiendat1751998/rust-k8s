#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use common::{BackupRunId, PolicyId, UserId, WorkspaceId};
use pg_test_helpers::{
    create_test_node, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;

#[tokio::test]
async fn migration_0009_extends_backup_schema_preserving_24_tables_worm_and_archived() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    // 1. Verify migrations 1..=14 prefix applied and >= 46 logical PostgreSQL 16 tables exist.
    let applied_versions: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM _sqlx_migrations WHERE success = true ORDER BY version",
    )
    .fetch_all(&migrator_pool)
    .await
    .expect("query _sqlx_migrations");
    let required_prefix: Vec<i64> = (1..=14).collect();
    assert!(
        applied_versions.starts_with(&required_prefix),
        "expected migrations 1..=14 prefix; found {applied_versions:?}"
    );

    let table_names: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = current_schema() \
           AND c.relkind IN ('r', 'p') \
           AND NOT c.relispartition \
           AND c.relname <> '_sqlx_migrations' \
         ORDER BY c.relname",
    )
    .fetch_all(&migrator_pool)
    .await
    .expect("query logical tables");
    assert!(
        table_names.len() >= 48,
        "migrations through 0022 must yield >= 48 PG16 tables; found {}: {table_names:?}",
        table_names.len()
    );
    for required in [
        "log_archives",
        "otel_spans",
        "docker_stacks",
        "container_registries",
        "pg_ha_clusters",
        "incident_rca_reports",
        "gitops_webhook_endpoints",
        "git_providers",
        "git_webhook_deliveries",
    ] {
        assert!(
            table_names.iter().any(|t| t == required),
            "missing {required} in {table_names:?}"
        );
    }

    // 2. Verify app_user is NOSUPERUSER NOBYPASSRLS and backup tables FORCE RLS.
    let role =
        sqlx::query("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&app_pool)
            .await
            .expect("query app_user role");
    assert!(!role.get::<bool, _>("rolsuper"));
    assert!(!role.get::<bool, _>("rolbypassrls"));

    for tbl in ["backup_policies", "backup_runs"] {
        let flags = sqlx::query(
            "SELECT c.relrowsecurity, c.relforcerowsecurity \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND c.relname = $1",
        )
        .bind(tbl)
        .fetch_one(&migrator_pool)
        .await
        .expect("query RLS flags");
        assert!(flags.get::<bool, _>("relrowsecurity"), "{tbl} needs RLS");
        assert!(
            flags.get::<bool, _>("relforcerowsecurity"),
            "{tbl} needs FORCE RLS"
        );
    }

    // 3. Verify all 3 new partial indexes on backup_runs exist.
    for (idx_name, expected_pred) in [
        ("idx_backup_runs_active", "queued"),
        ("idx_backup_runs_verified", "verified_at IS NOT NULL"),
        ("idx_backup_runs_source", "source_run_id IS NOT NULL"),
    ] {
        let indexdef: Option<String> = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes \
             WHERE schemaname = current_schema() AND tablename = 'backup_runs' AND indexname = $1",
        )
        .bind(idx_name)
        .fetch_optional(&migrator_pool)
        .await
        .expect("query pg_indexes");
        let def = indexdef.unwrap_or_else(|| panic!("missing index {idx_name}"));
        assert!(
            def.contains(expected_pred),
            "index {idx_name} missing predicate `{expected_pred}`: {def}"
        );
    }

    // 4. Exercise constraints, defaults, WORM FK, 'archived', self-FK SET NULL, and cross-tenant RLS.
    let (suffix, ws_a, ws_b) = (Uuid::new_v4(), WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (user_a, user_b) = (UserId::new_v4(), UserId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("m9-a-{suffix}"),
                Some((user_a, &format!("m9a-{suffix}@example.test"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("m9-b-{suffix}"),
                Some((user_b, &format!("m9b-{suffix}@example.test"))),
            )
            .await?;

            let (node_a, _) =
                create_test_node(&app_pool, ws_a, "m9-node-a", RuntimeKind::BareMetal, false)
                    .await?;

            let mut tx = begin_workspace_tx(&app_pool, ws_a)
                .await
                .map_err(|e| format!("begin tx ws_a: {e}"))?;

            // Insert mysql policy with defaults; verify all 0009 defaults.
            let pol_mysql = PolicyId::new_v4();
            let row = sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at) \
                 VALUES ($1,$2,$3,'mysql-p','mysql','app_db','env:MYSQL_DSN','pub','s3_worm','s3://b/p','0 2 * * *',now()) \
                 RETURNING timeout_secs, bwlimit_kbps, auto_verify, retention_policy, driver_options",
            )
            .bind(pol_mysql.as_uuid())
            .bind(ws_a.as_uuid())
            .bind(node_a.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("insert mysql policy: {e}"))?;
            assert_eq!(row.get::<i32, _>("timeout_secs"), 1800);
            assert_eq!(row.get::<Option<i32>, _>("bwlimit_kbps"), None);
            assert!(row.get::<bool, _>("auto_verify"));
            assert_eq!(row.get::<serde_json::Value, _>("retention_policy"), json!({}));
            assert_eq!(row.get::<serde_json::Value, _>("driver_options"), json!({}));

            // All 5 drivers + boundary timeout_secs & bwlimit_kbps succeed.
            for (driver, timeout, bw) in [
                ("postgres", 60_i32, Some(256_i32)),
                ("volume_dir", 14_400, Some(10_485_760)),
                ("mongodb", 1800, None),
                ("valkey", 3600, Some(51_200)),
            ] {
                let pid = PolicyId::new_v4();
                sqlx::query(
                    "INSERT INTO backup_policies \
                     (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                      x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at, \
                      timeout_secs, bwlimit_kbps, auto_verify, retention_policy, driver_options) \
                     VALUES ($1,$2,$3,$4,$5,'target','env:DSN','pub','local_nfs','/var/backups','0 * * * *',now(),$6,$7,false,$8,$9)",
                )
                .bind(pid.as_uuid())
                .bind(ws_a.as_uuid())
                .bind(node_a.as_uuid())
                .bind(format!("p-{driver}"))
                .bind(driver)
                .bind(timeout)
                .bind(bw)
                .bind(json!({"daily": 7, "weekly": 4}))
                .bind(json!({"prefer_replica": true}))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert {driver} policy: {e}"))?;
            }

            // Invalid driver / timeout_secs / bwlimit_kbps must be rejected by CHECK constraints.
            for (bad_driver, bad_timeout, bad_bw) in [
                ("sqlite", 1800_i32, None),
                ("postgres", 59, None),
                ("postgres", 14_401, None),
                ("postgres", 1800, Some(255)),
                ("postgres", 1800, Some(10_485_761)),
            ] {
                sqlx::query("SAVEPOINT bad_pol")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("sp: {e}"))?;
                let res = sqlx::query(
                    "INSERT INTO backup_policies \
                     (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                      x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at, timeout_secs, bwlimit_kbps) \
                     VALUES ($1,$2,$3,'bad',$4,'db','env:DSN','pub','local_nfs','/b','0 * * * *',now(),$5,$6)",
                )
                .bind(Uuid::new_v4())
                .bind(ws_a.as_uuid())
                .bind(node_a.as_uuid())
                .bind(bad_driver)
                .bind(bad_timeout)
                .bind(bad_bw)
                .execute(&mut *tx)
                .await;
                if res.is_ok() {
                    return Err(format!(
                        "expected CHECK failure for driver={bad_driver}, timeout={bad_timeout}, bw={bad_bw:?}"
                    ));
                }
                sqlx::query("ROLLBACK TO SAVEPOINT bad_pol")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("rb: {e}"))?;
            }

            // Insert pre_restore run & check 0009 defaults + all 11 phases + 0006 'archived'.
            let snap_run = BackupRunId::new_v4();
            let pre_run = BackupRunId::new_v4();
            let restore_run = BackupRunId::new_v4();

            let r_def = sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, verified_at, run_metadata) \
                 VALUES ($1,$2,$3,$4,'pre_restore','archived',now(),$5) \
                 RETURNING phase, progress_bytes, throughput_bps",
            )
            .bind(pre_run.as_uuid())
            .bind(ws_a.as_uuid())
            .bind(pol_mysql.as_uuid())
            .bind(node_a.as_uuid())
            .bind(json!({"effective_target_path_or_db": "app_db"}))
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("insert pre_restore run: {e}"))?;
            assert_eq!(r_def.get::<String, _>("phase"), "queued");
            assert_eq!(r_def.get::<i64, _>("progress_bytes"), 0);
            assert_eq!(r_def.get::<Option<i64>, _>("throughput_bps"), None);

            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, progress_bytes, throughput_bps) \
                 VALUES ($1,$2,$3,$4,'manual','succeeded','completed',1024,512)",
            )
            .bind(snap_run.as_uuid())
            .bind(ws_a.as_uuid())
            .bind(pol_mysql.as_uuid())
            .bind(node_a.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("insert snap_run: {e}"))?;

            for trig in ["cron", "manual", "verify", "restore", "pre_restore"] {
                sqlx::query("UPDATE backup_runs SET trigger_kind = $1 WHERE id = $2")
                    .bind(trig)
                    .bind(snap_run.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("update trigger_kind {trig}: {e}"))?;
            }

            for phase in [
                "queued",
                "preflight",
                "dumping",
                "encrypting",
                "uploading",
                "verifying",
                "restoring",
                "swapping",
                "rolled_back",
                "completed",
                "failed",
            ] {
                sqlx::query("UPDATE backup_runs SET phase = $1 WHERE id = $2")
                    .bind(phase)
                    .bind(snap_run.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("update phase {phase}: {e}"))?;
            }

            // Invalid trigger_kind / status / phase / negative progress must be rejected.
            for (bad_trig, bad_stat, bad_phase, bad_prog, bad_tput) in [
                ("adhoc", "queued", "queued", 0_i64, None),
                ("manual", "bogus", "queued", 0, None),
                ("manual", "queued", "bogus_phase", 0, None),
                ("manual", "queued", "queued", -1, None),
                ("manual", "queued", "queued", 0, Some(-1_i64)),
            ] {
                sqlx::query("SAVEPOINT bad_run")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("sp run: {e}"))?;
                let bad = sqlx::query(
                    "INSERT INTO backup_runs \
                     (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, progress_bytes, throughput_bps) \
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                )
                .bind(Uuid::new_v4())
                .bind(ws_a.as_uuid())
                .bind(pol_mysql.as_uuid())
                .bind(node_a.as_uuid())
                .bind(bad_trig)
                .bind(bad_stat)
                .bind(bad_phase)
                .bind(bad_prog)
                .bind(bad_tput)
                .execute(&mut *tx)
                .await;
                if bad.is_ok() {
                    return Err(format!(
                        "expected CHECK rejection for ({bad_trig}, {bad_stat}, {bad_phase}, {bad_prog}, {bad_tput:?})"
                    ));
                }
                sqlx::query("ROLLBACK TO SAVEPOINT bad_run")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("rb run: {e}"))?;
            }

            // Verify 0008 ON DELETE RESTRICT WORM FK on policy_id is strictly preserved.
            sqlx::query("SAVEPOINT worm_del")
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("sp worm: {e}"))?;
            let worm_res = sqlx::query("DELETE FROM backup_policies WHERE id = $1")
                .bind(pol_mysql.as_uuid())
                .execute(&mut *tx)
                .await;
            let Err(sqlx::Error::Database(db_err)) = worm_res else {
                return Err("expected 0008 ON DELETE RESTRICT error when deleting policy with runs".to_owned());
            };
            if db_err.code().as_deref() != Some("23503") {
                return Err(format!("expected SQLSTATE 23503, got {:?}", db_err.code()));
            }
            sqlx::query("ROLLBACK TO SAVEPOINT worm_del")
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("rb worm: {e}"))?;

            // Verify source_run_id and pre_restore_run_id FK ON DELETE SET NULL.
            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, source_run_id, pre_restore_run_id) \
                 VALUES ($1,$2,$3,$4,'restore','running',$5,$6)",
            )
            .bind(restore_run.as_uuid())
            .bind(ws_a.as_uuid())
            .bind(pol_mysql.as_uuid())
            .bind(node_a.as_uuid())
            .bind(snap_run.as_uuid())
            .bind(pre_run.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("insert restore_run: {e}"))?;

            sqlx::query("DELETE FROM backup_runs WHERE id = ANY($1::uuid[])")
                .bind(&[snap_run.as_uuid(), pre_run.as_uuid()][..])
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("delete linked runs: {e}"))?;

            let linked = sqlx::query(
                "SELECT source_run_id, pre_restore_run_id FROM backup_runs WHERE id = $1",
            )
            .bind(restore_run.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("query restore_run: {e}"))?;
            assert_eq!(linked.get::<Option<Uuid>, _>("source_run_id"), None);
            assert_eq!(linked.get::<Option<Uuid>, _>("pre_restore_run_id"), None);

            tx.commit().await.map_err(|e| format!("commit ws_a: {e}"))?;

            // Verify cross-tenant FORCE RLS isolation for workspace B as app_user.
            let mut tx_b = begin_workspace_tx(&app_pool, ws_b)
                .await
                .map_err(|e| format!("begin tx ws_b: {e}"))?;
            let pol_b_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_policies")
                .fetch_one(&mut *tx_b)
                .await
                .map_err(|e| format!("count bp b: {e}"))?;
            let run_b_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_runs")
                .fetch_one(&mut *tx_b)
                .await
                .map_err(|e| format!("count br b: {e}"))?;
            assert_eq!(pol_b_cnt, 0);
            assert_eq!(run_b_cnt, 0);

            let cross_run = sqlx::query(
                "INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status) \
                 VALUES ($1,$2,$3,$4,'manual','queued')",
            )
            .bind(Uuid::new_v4())
            .bind(ws_a.as_uuid())
            .bind(pol_mysql.as_uuid())
            .bind(node_a.as_uuid())
            .execute(&mut *tx_b)
            .await;
            if cross_run.is_ok() {
                return Err("cross-workspace backup_runs INSERT succeeded under RLS".to_owned());
            }
            tx_b.rollback()
                .await
                .map_err(|e| format!("rollback tx_b: {e}"))?;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![user_a, user_b]),
    )
    .await;
}
