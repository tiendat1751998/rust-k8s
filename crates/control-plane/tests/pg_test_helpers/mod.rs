use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::{AssertUnwindSafe, resume_unwind};

use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::auth::jwt::sign_access_token;
use control_plane::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use futures_util::FutureExt;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

pub fn live_db_urls() -> Option<(String, String)> {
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

pub async fn run_with_lifo_cleanup<F, Fut, C, CFut>(test_fn: F, cleanup_fn: C)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), String>>,
    C: FnOnce() -> CFut,
    CFut: Future<Output = ()>,
{
    let outcome = AssertUnwindSafe(test_fn()).catch_unwind().await;
    cleanup_fn().await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{err}"),
        Err(payload) => resume_unwind(payload),
    }
}

pub fn raw_part_name(d: NaiveDate) -> String {
    format!(
        "node_metrics_raw_{:04}_{:02}_{:02}",
        d.year(),
        d.month(),
        d.day()
    )
}

pub fn monthly_part_name(prefix: &str, d: NaiveDate) -> String {
    format!("{prefix}_{:04}_{:02}", d.year(), d.month())
}

pub async fn setup_ws_and_user(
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

pub async fn regclass_exists(pool: &PgPool, name: &str) -> Result<bool, String> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(name)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("to_regclass {name}: {e}"))
}

pub async fn seed_tenant_rows(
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

    let test_chain_key = [0x42_u8; 32];
    record_audit_event(
        &mut tx,
        &test_chain_key,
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

pub async fn teardown_lifo(pool: PgPool, ws_ids: Vec<WorkspaceId>, user_ids: Vec<UserId>) {
    // Tables 5..14 enforce FORCE ROW LEVEL SECURITY even on `k8sagents_migrator`, so delete under local `app.workspace_id`.
    for ws_id in &ws_ids {
        if let Ok(mut tx) = begin_workspace_tx(&pool, *ws_id).await {
            for table in [
                "change_requests",
                "workspace_invitations",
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
            ] {
                let _ = sqlx::query(&format!("DELETE FROM {table} WHERE workspace_id = $1"))
                    .bind(ws_id.as_uuid())
                    .execute(&mut *tx)
                    .await;
            }
            let _ = tx.commit().await;
        }
    }

    let ws_uuids: Vec<Uuid> = ws_ids.into_iter().map(Uuid::from).collect();
    let user_uuids: Vec<Uuid> = user_ids.into_iter().map(Uuid::from).collect();

    for table in ["auth_sessions", "workspace_members"] {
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

#[allow(dead_code)]
pub async fn create_test_session_jwt(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    workspace_id: WorkspaceId,
    is_superadmin: bool,
) -> Result<String, String> {
    let sid = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(format!("test-sess-hash-{sid}"))
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(|e| format!("insert test session: {e}"))?;

    sign_access_token(&state.jwt_keys, user_id, is_superadmin, Some(sid))
        .map_err(|e| format!("sign test jwt: {e:?}"))
}

#[allow(dead_code)]
pub fn make_in_memory_state(
    store: std::sync::Arc<control_plane::inventory::InMemoryNodeStore>,
    cfg: std::sync::Arc<control_plane::config::AppConfig>,
) -> Result<(AppState, std::sync::Arc<control_plane::TunnelHub>), String> {
    use std::sync::{Arc, atomic::AtomicBool};
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .map_err(|e| format!("connect_lazy: {e}"))?;
    let (_tx, readiness) =
        tokio::sync::watch::channel(control_plane::http::probes::ReadinessSnapshot::initial());
    let (event_tx, _rx) = tokio::sync::broadcast::channel(32);
    let hub = Arc::new(control_plane::TunnelHub::new_in_memory(
        store,
        control_plane::inventory::HeartbeatTiming::default(),
    ));
    let crypto = Arc::new(
        control_plane::EnvelopeCipher::from_config(&cfg).map_err(|e| format!("crypto: {e:?}"))?,
    );
    let jwt_keys = Arc::new(
        control_plane::auth::JwtKeys::from_config(&cfg).map_err(|e| format!("jwt: {e:?}"))?,
    );
    let state = AppState {
        pool,
        config: cfg.clone(),
        crypto,
        jwt_keys,
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: hub.clone(),
        ephemeral_tokens: Arc::new(control_plane::EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: control_plane::telemetry::ingest::TelemetryIngestBuffer::new(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        replica_id: Uuid::new_v4(),
        draining: Arc::new(AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    };
    Ok((state, hub))
}
