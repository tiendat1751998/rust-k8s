#![allow(dead_code)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::auth::jwt::sign_access_token;
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    AuditEventInsert, begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions,
    record_audit_event, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::tokens::generate_agent_token;
use futures_util::FutureExt;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::{OnceCell, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

static MIGRATIONS_READY: OnceCell<()> = OnceCell::const_new();
static PARTITIONS_READY: OnceCell<()> = OnceCell::const_new();

/// Rewrites production `/k8sagents` database URLs to `/k8sagents_test` (preserving query parameters)
/// and fails closed (`panic!`) if the final database name does not end with `_test`.
pub fn enforce_test_database_url(env_name: &str, raw: &str) -> String {
    let mut parsed = url::Url::parse(raw).unwrap_or_else(|_| {
        panic!("{env_name} must be a valid PostgreSQL connection URL for integration tests");
    });
    let current_db = parsed.path().trim_start_matches('/').to_owned();
    if current_db == "k8sagents" {
        parsed.set_path("/k8sagents_test");
    }
    let final_db = parsed.path().trim_start_matches('/');
    assert!(
        !final_db.is_empty() && !final_db.contains('/') && final_db.ends_with("_test"),
        "{env_name} MUST target a PostgreSQL *_test database (resolved database='{final_db}'); refusing to run integration tests against non-test database"
    );
    parsed.to_string()
}

/// Returns `(MIGRATOR_DATABASE_URL, DATABASE_URL)` fail-closed; rewrites `/k8sagents` -> `/k8sagents_test`
/// and panics if either is missing/blank or targets a non-`*_test` database.
pub fn live_db_urls() -> (String, String) {
    let m_raw = std::env::var("MIGRATOR_DATABASE_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .expect(
            "MIGRATOR_DATABASE_URL must be set and non-empty for PostgreSQL 16 integration tests",
        );
    let a_raw = std::env::var("DATABASE_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .expect("DATABASE_URL must be set and non-empty for PostgreSQL 16 integration tests");
    (
        enforce_test_database_url("MIGRATOR_DATABASE_URL", &m_raw),
        enforce_test_database_url("DATABASE_URL", &a_raw),
    )
}

/// Ensures SQLx migrations `0001..0008` have been executed once per test process.
pub async fn ensure_live_migrated() -> (String, String) {
    let (migrator_url, app_url) = live_db_urls();
    MIGRATIONS_READY
        .get_or_init(|| async {
            run_migrations(&migrator_url)
                .await
                .expect("PG16 migrations must succeed");
        })
        .await;
    (migrator_url, app_url)
}

/// Runs migrations once (`OnceCell`-cached) and builds fresh `(migrator_pool, app_pool)` for the current runtime.
pub async fn live_pg_pools() -> (PgPool, PgPool) {
    let (migrator_url, app_url) = ensure_live_migrated().await;
    let migrator_pool = build_pg_pool(&migrator_url)
        .await
        .expect("connect migrator PG16 pool");
    let app_pool = build_pg_pool(&app_url)
        .await
        .expect("connect app_user PG16 pool");
    (migrator_pool, app_pool)
}

/// Ensures migrations and current/upcoming metrics+audit partitions exist (cached once per test binary).
pub async fn live_pg_pools_with_partitions() -> (PgPool, PgPool) {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    PARTITIONS_READY
        .get_or_init(|| async {
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .expect("ensure upcoming partitions");
        })
        .await;
    (migrator_pool, app_pool)
}

/// Canonical `AppConfig` pointing at live `app_url` (and optional `migrator_url`).
pub fn base_test_config(app_url: &str, migrator_url: Option<&str>) -> Arc<AppConfig> {
    let mut vars = vec![
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
    ];
    if let Some(m) = migrator_url {
        vars.push(("MIGRATOR_DATABASE_URL", m));
    }
    Arc::new(AppConfig::from_vars(vars).expect("valid test AppConfig"))
}

/// Builds a production [`AppState`] wired strictly to real PostgreSQL `app_pool`.
pub fn build_real_test_state(app_pool: PgPool, cfg: Arc<AppConfig>) -> AppState {
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    AppState::try_new(
        app_pool,
        cfg,
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .expect("AppState::try_new must succeed")
}

/// Seeds a real node row in PostgreSQL `nodes` under workspace RLS and returns `(node_id, raw_agent_token)`.
pub async fn create_test_node(
    app_pool: &PgPool,
    ws: WorkspaceId,
    hostname: &str,
    runtime_kind: RuntimeKind,
    host_shell_enabled: bool,
) -> Result<(NodeId, String), String> {
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let mut tx = begin_workspace_tx(app_pool, ws)
        .await
        .map_err(|e| format!("begin_workspace_tx create_test_node: {e}"))?;
    sqlx::query(
        "INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status, host_shell_enabled, host_shell_approved) \
         VALUES ($1, $2, $3, $4, $5, 'offline', $6, $6)",
    )
    .bind(node_id.as_uuid())
    .bind(ws.as_uuid())
    .bind(hostname)
    .bind(runtime_kind.as_str())
    .bind(token_hash)
    .bind(host_shell_enabled)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("insert node {hostname}: {e}"))?;
    tx.commit()
        .await
        .map_err(|e| format!("commit node {hostname}: {e}"))?;
    Ok((node_id, token))
}

/// Ensures user + workspace membership exists with an explicit role (`admin`, `operator`, `viewer`).
pub async fn setup_user_and_member(
    migrator_pool: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    email: &str,
    role: &str,
) -> Result<(), String> {
    sqlx::query("INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'Test', $3) ON CONFLICT (id) DO NOTHING")
        .bind(uid.as_uuid())
        .bind(email)
        .bind("$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .execute(migrator_pool)
        .await
        .map_err(|e| format!("insert user {email}: {e}"))?;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, $3) \
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(ws.as_uuid())
    .bind(uid.as_uuid())
    .bind(role)
    .execute(migrator_pool)
    .await
    .map_err(|e| format!("insert workspace_member: {e}"))?;
    Ok(())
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
    let mut errs: Vec<String> = Vec::new();

    // Tables enforcing FORCE ROW LEVEL SECURITY must be deleted inside local `app.workspace_id`.
    for ws_id in &ws_ids {
        match begin_workspace_tx(&pool, *ws_id).await {
            Ok(mut tx) => {
                for table in [
                    "iam_resource_grants",
                    "iam_member_roles",
                    "iam_roles",
                    "db_connections",
                    "git_webhook_deliveries",
                    "deploy_releases",
                    "deploy_env_vars",
                    "deploy_apps",
                    "git_providers",
                    "helm_repositories",
                    "host_nginx_revisions",
                    "script_run_targets",
                    "script_runs",
                    "script_templates",
                    "gitops_webhook_endpoints",
                    "incident_rca_reports",
                    "pg_ha_clusters",
                    "node_certificates",
                    "enroll_tokens",
                    "change_requests",
                    "workspace_invitations",
                    "audit_events",
                    "audit_chain_state",
                    "node_metrics_1m",
                    "node_metrics_raw",
                    "config_drift_baselines",
                    "cert_radar_endpoints",
                    "otel_spans",
                    "log_archives",
                    "automation_playbooks",
                    "backup_runs",
                    "backup_policies",
                    "incidents",
                    "http_uptime_probes",
                    "alert_maintenance_windows",
                    "alert_rules",
                    "docker_stacks",
                    "container_registries",
                    "node_capability_leases",
                    "vault_secrets",
                    "nodes",
                    "clusters",
                ] {
                    if let Err(err) = sqlx::query("SAVEPOINT teardown_tbl")
                        .execute(&mut *tx)
                        .await
                    {
                        errs.push(format!("savepoint {table} (ws {ws_id}): {err}"));
                        break;
                    }
                    match sqlx::query(&format!("DELETE FROM {table} WHERE workspace_id = $1"))
                        .bind(ws_id.as_uuid())
                        .execute(&mut *tx)
                        .await
                    {
                        Ok(_) => {
                            if let Err(err) = sqlx::query("RELEASE SAVEPOINT teardown_tbl")
                                .execute(&mut *tx)
                                .await
                            {
                                errs.push(format!("release savepoint {table} (ws {ws_id}): {err}"));
                                break;
                            }
                        }
                        Err(err) => {
                            errs.push(format!("DELETE FROM {table} (ws {ws_id}): {err}"));
                            if let Err(rb_err) = sqlx::query("ROLLBACK TO SAVEPOINT teardown_tbl")
                                .execute(&mut *tx)
                                .await
                            {
                                errs.push(format!(
                                    "rollback savepoint {table} (ws {ws_id}): {rb_err}"
                                ));
                                break;
                            }
                        }
                    }
                }
                if let Err(err) = tx.commit().await {
                    errs.push(format!("tx.commit (ws {ws_id}): {err}"));
                }
            }
            Err(err) => {
                errs.push(format!("begin_workspace_tx (ws {ws_id}): {err}"));
            }
        }
    }

    let ws_uuids: Vec<Uuid> = ws_ids.into_iter().map(Uuid::from).collect();
    let user_uuids: Vec<Uuid> = user_ids.into_iter().map(Uuid::from).collect();
    let ws_strs: Vec<String> = ws_uuids.iter().map(Uuid::to_string).collect();
    let user_strs: Vec<String> = user_uuids.iter().map(Uuid::to_string).collect();

    if let Err(err) = sqlx::query("DELETE FROM node_tunnel_routes WHERE workspace_id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await
    {
        errs.push(format!("DELETE FROM node_tunnel_routes: {err}"));
    }
    if let Err(err) = sqlx::query(
        "DELETE FROM ephemeral_tokens \
         WHERE (payload->>'workspace_id') = ANY($1) OR (payload->>'user_id') = ANY($2)",
    )
    .bind(&ws_strs)
    .bind(&user_strs)
    .execute(&pool)
    .await
    {
        errs.push(format!("DELETE FROM ephemeral_tokens: {err}"));
    }
    if let Err(err) = sqlx::query(
        "DELETE FROM auth_rate_limits \
         WHERE split_part(bucket_key, ':', 2) = ANY($1) \
            OR split_part(bucket_key, ':', 3) = ANY($1) \
            OR bucket_key IN ('ip:0.0.0.0', 'ip:127.0.0.1')",
    )
    .bind(&user_strs)
    .execute(&pool)
    .await
    {
        errs.push(format!("DELETE FROM auth_rate_limits: {err}"));
    }
    if let Err(err) = sqlx::query("DELETE FROM user_identities WHERE user_id = ANY($1)")
        .bind(&user_uuids)
        .execute(&pool)
        .await
    {
        errs.push(format!("DELETE FROM user_identities: {err}"));
    }
    if let Err(err) =
        sqlx::query("DELETE FROM auth_sessions WHERE workspace_id = ANY($1) OR user_id = ANY($2)")
            .bind(&ws_uuids)
            .bind(&user_uuids)
            .execute(&pool)
            .await
    {
        errs.push(format!("DELETE FROM auth_sessions: {err}"));
    }
    if let Err(err) = sqlx::query(
        "DELETE FROM workspace_members WHERE workspace_id = ANY($1) OR user_id = ANY($2)",
    )
    .bind(&ws_uuids)
    .bind(&user_uuids)
    .execute(&pool)
    .await
    {
        errs.push(format!("DELETE FROM workspace_members: {err}"));
    }
    if let Err(err) = sqlx::query("DELETE FROM workspaces WHERE id = ANY($1)")
        .bind(&ws_uuids)
        .execute(&pool)
        .await
    {
        errs.push(format!("DELETE FROM workspaces: {err}"));
    }
    if let Err(err) = sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(&user_uuids)
        .execute(&pool)
        .await
    {
        errs.push(format!("DELETE FROM users: {err}"));
    }

    assert!(errs.is_empty(), "teardown_lifo failed: {}", errs.join("; "));
}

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

pub async fn mint_bound_step_up_token(
    state: &AppState,
    user_id: UserId,
    workspace_id: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let session_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth_sessions \
         WHERE user_id = $1 AND workspace_id = $2 AND token_kind = 'refresh' AND revoked_at IS NULL \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&state.pool)
    .await
    .expect("lookup active session for bound step-up token");
    mint_bound_step_up_token_for_session(
        state,
        user_id,
        workspace_id,
        session_id.unwrap_or_else(Uuid::new_v4),
        action,
        target_id,
    )
    .await
}

pub async fn mint_bound_step_up_token_for_session(
    state: &AppState,
    user_id: UserId,
    workspace_id: WorkspaceId,
    session_id: Uuid,
    action: &str,
    target_id: &str,
) -> String {
    let raw = control_plane::auth::rbac::generate_opaque_token("stp_");
    let binding_sha =
        control_plane::auth::step_up_handlers::step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &raw,
            control_plane::EphemeralTokenPayload {
                kind: control_plane::EphemeralTokenKind::StepUp,
                user_id,
                workspace_id,
                session_id,
                metadata: json!({ "binding_sha256": binding_sha }),
            },
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("insert bound step-up token");
    raw
}
