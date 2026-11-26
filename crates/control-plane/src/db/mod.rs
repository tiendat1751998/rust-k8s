//! PostgreSQL 16 connection pool, embedded `sqlx::migrate!`, RLS transactions, and audit writer.

pub mod audit_chain;
pub mod partitions;

use std::net::IpAddr;
#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use common::{UserId, WorkspaceId};
use secrecy::ExposeSecret;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use sqlx::postgres::PgSslMode;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub use audit_chain::{
    AuditChainKey, AuditChainVerification, AuditHashFields, compute_audit_entry_hash,
    verify_workspace_audit_chain,
};
pub use partitions::{
    ensure_upcoming_partitions, prune_expired_ephemeral_and_rate_limits, prune_expired_partitions,
};

use crate::aws::{AwsCredentialProvider, fetch_rds_auth_token};
use crate::config::{AppConfig, DatabasePoolConfig, RdsAuthMode, RdsConfig};

/// Embedded SQLx migrator resolving `crates/control-plane/migrations/0001..0008_*.sql`.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Immutable audit row payload inserted via [`record_audit_event`] inside an active RLS transaction.
#[derive(Debug, Clone)]
pub struct AuditEventInsert<'a> {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: Option<UserId>,
    pub request_id: Option<Uuid>,
    pub step_up: bool,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub metadata: serde_json::Value,
    pub ip_addr: Option<IpAddr>,
}

fn parse_pg_connect_options(database_url: &str) -> anyhow::Result<PgConnectOptions> {
    database_url
        .parse::<PgConnectOptions>()
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection URL"))
}

/// Builds `PgConnectOptions` applying RDS TLS (`Require` default in prod; `VerifyFull` + CA bundle if set) and optional IAM token.
pub fn build_pg_connect_options(
    database_url: &str,
    rds: &RdsConfig,
    iam_password: Option<&str>,
    enforce_prod_tls: bool,
) -> anyhow::Result<PgConnectOptions> {
    let mut options = parse_pg_connect_options(database_url)?;
    if let Some(pw) = iam_password {
        options = options.password(pw);
    }
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        if let Some(ref ca_path) = rds.ca_bundle_path {
            options = options
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert(ca_path);
        } else if enforce_prod_tls {
            options = options.ssl_mode(PgSslMode::Require);
        }
    }
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    let _ = (rds, enforce_prod_tls);
    Ok(options)
}

/// Builds the runtime PostgreSQL 16 pool from [`AppConfig`] (RDS TLS + optional RDS IAM auth).
#[tracing::instrument(skip(config))]
pub async fn connect_pool_from_config(config: &AppConfig) -> anyhow::Result<PgPool> {
    let enforce_prod_tls = !cfg!(any(test, feature = "test-support"));
    let base_opts =
        build_pg_connect_options(config.database_url(), &config.rds, None, enforce_prod_tls)?;
    let options = if config.rds.auth_mode == RdsAuthMode::Iam {
        let region = config
            .aws
            .region
            .as_deref()
            .context("AWS_REGION is required when RDS_AUTH_MODE=iam")?;
        let provider = AwsCredentialProvider::new(config.aws.clone())?;
        let token = fetch_rds_auth_token(
            &provider,
            base_opts.get_host(),
            base_opts.get_port(),
            region,
            base_opts.get_username(),
        )
        .await?;
        base_opts.password(token.expose_secret())
    } else {
        base_opts
    };
    connect_pool_with_options(options, &config.db_pool).await
}

async fn connect_pool_with_options(
    options: PgConnectOptions,
    cfg: &DatabasePoolConfig,
) -> anyhow::Result<PgPool> {
    PgPoolOptions::new()
        .min_connections(cfg.min_connections)
        .max_connections(cfg.max_connections)
        .acquire_timeout(cfg.acquire_timeout)
        .idle_timeout(Some(cfg.idle_timeout))
        .max_lifetime(Some(cfg.max_lifetime))
        .test_before_acquire(true)
        .connect_with(options)
        .await
        .map_err(|err| anyhow::anyhow!("connecting PostgreSQL pool: {err}"))
}

/// Builds the runtime PostgreSQL 16 connection pool from [`DatabasePoolConfig`].
#[tracing::instrument(skip(database_url, cfg))]
pub async fn connect_pool(database_url: &str, cfg: &DatabasePoolConfig) -> anyhow::Result<PgPool> {
    let options = parse_pg_connect_options(database_url)?;
    connect_pool_with_options(options, cfg).await
}

/// Builds the dedicated migrator PostgreSQL 16 pool from [`DatabasePoolConfig`].
#[tracing::instrument(skip(migrator_url, cfg))]
pub async fn connect_migrator_pool(
    migrator_url: &str,
    cfg: &DatabasePoolConfig,
) -> anyhow::Result<PgPool> {
    let options = parse_pg_connect_options(migrator_url)?;
    connect_migrator_pool_with_options(options, cfg).await
}

/// Builds the dedicated migrator PostgreSQL 16 pool honoring [`RdsConfig`] TLS verification.
#[tracing::instrument(skip(migrator_url, cfg, rds))]
pub async fn connect_migrator_pool_with_rds(
    migrator_url: &str,
    cfg: &DatabasePoolConfig,
    rds: &RdsConfig,
) -> anyhow::Result<PgPool> {
    let options = build_pg_connect_options(
        migrator_url,
        rds,
        None,
        !cfg!(any(test, feature = "test-support")),
    )?;
    connect_migrator_pool_with_options(options, cfg).await
}

async fn connect_migrator_pool_with_options(
    options: PgConnectOptions,
    cfg: &DatabasePoolConfig,
) -> anyhow::Result<PgPool> {
    PgPoolOptions::new()
        .min_connections(1)
        .max_connections(cfg.migrator_max_connections)
        .acquire_timeout(cfg.acquire_timeout)
        .connect_with(options)
        .await
        .map_err(|err| anyhow::anyhow!("connecting PostgreSQL migrator pool: {err}"))
}

/// Applies all embedded schema migrations using [`DatabasePoolConfig`].
#[tracing::instrument(skip(migrator_url, cfg))]
pub async fn run_migrations_with_config(
    migrator_url: &str,
    cfg: &DatabasePoolConfig,
) -> anyhow::Result<()> {
    let pool = connect_migrator_pool(migrator_url, cfg).await?;
    let result = MIGRATOR
        .run(&pool)
        .await
        .context("applying embedded PostgreSQL schema migrations");
    pool.close().await;
    result
}

/// Applies all embedded schema migrations honoring [`RdsConfig`] TLS verification.
#[tracing::instrument(skip(migrator_url, cfg, rds))]
pub async fn run_migrations_with_rds(
    migrator_url: &str,
    cfg: &DatabasePoolConfig,
    rds: &RdsConfig,
) -> anyhow::Result<()> {
    let pool = connect_migrator_pool_with_rds(migrator_url, cfg, rds).await?;
    let result = MIGRATOR
        .run(&pool)
        .await
        .context("applying embedded PostgreSQL schema migrations");
    pool.close().await;
    result
}

#[cfg(any(test, feature = "test-support"))]
fn default_test_pool_config() -> DatabasePoolConfig {
    DatabasePoolConfig {
        min_connections: 5,
        max_connections: 25,
        acquire_timeout: Duration::from_secs(3),
        idle_timeout: Duration::from_secs(600),
        max_lifetime: Duration::from_secs(1800),
        migrator_max_connections: 2,
    }
}

/// Integration-test pool builder using default pool bounds.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(database_url))]
pub async fn build_pg_pool(database_url: &str) -> anyhow::Result<PgPool> {
    connect_pool(database_url, &default_test_pool_config()).await
}

/// Integration-test migration helper using default migrator bounds.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(migrator_url))]
pub async fn run_migrations(migrator_url: &str) -> anyhow::Result<()> {
    run_migrations_with_config(migrator_url, &default_test_pool_config()).await
}

/// Begins a short PostgreSQL transaction scoped locally (`is_local = true`) to `workspace_id` for RLS.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id))]
pub async fn begin_workspace_tx(
    pool: &PgPool,
    workspace_id: WorkspaceId,
) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(workspace_id.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Begins a `REPEATABLE READ` PostgreSQL transaction scoped locally (`is_local = true`) to `workspace_id`.
///
/// `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ` runs BEFORE `set_config` because PostgreSQL
/// forbids changing isolation level after any query executes in a transaction.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id))]
pub async fn begin_workspace_repeatable_read_tx(
    pool: &PgPool,
    workspace_id: WorkspaceId,
) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(workspace_id.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Appends a hash-chained immutable row to `audit_events` under `audit_chain_state` `FOR UPDATE` lock.
#[tracing::instrument(
    skip(tx, chain_key, input),
    fields(
        workspace_id = %input.workspace_id,
        action = input.action,
        target_type = input.target_type,
        step_up = input.step_up
    )
)]
pub async fn record_audit_event(
    tx: &mut Transaction<'_, Postgres>,
    chain_key: &[u8; 32],
    input: AuditEventInsert<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_chain_state (workspace_id) VALUES ($1) \
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(input.workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;

    let chain_row = sqlx::query(
        "SELECT last_seq, last_hash FROM audit_chain_state \
         WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(input.workspace_id.as_uuid())
    .fetch_one(&mut **tx)
    .await?;

    let last_seq: i64 = chain_row.try_get("last_seq")?;
    let prev_hash: Vec<u8> = chain_row.try_get("last_hash")?;
    let chain_seq = last_seq + 1;
    let occurred_at_micros = Utc::now().timestamp_micros();
    let occurred_at = DateTime::from_timestamp_micros(occurred_at_micros).unwrap_or_else(Utc::now);

    let entry_hash = compute_audit_entry_hash(
        chain_key,
        &AuditHashFields {
            workspace_id: input.workspace_id,
            chain_seq,
            prev_hash: &prev_hash,
            occurred_at_micros,
            actor_user_id: input.actor_user_id,
            request_id: input.request_id,
            step_up: input.step_up,
            action: input.action,
            target_type: input.target_type,
            target_id: input.target_id,
            metadata: &input.metadata,
            ip_addr: input.ip_addr,
        },
    );

    sqlx::query(
        "INSERT INTO audit_events \
         (workspace_id, actor_user_id, request_id, step_up, action, target_type, target_id, \
          metadata, ip_addr, occurred_at, chain_seq, prev_hash, entry_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(input.workspace_id.as_uuid())
    .bind(input.actor_user_id.map(Uuid::from))
    .bind(input.request_id)
    .bind(input.step_up)
    .bind(input.action)
    .bind(input.target_type)
    .bind(input.target_id)
    .bind(sqlx::types::Json(&input.metadata))
    .bind(input.ip_addr)
    .bind(occurred_at)
    .bind(chain_seq)
    .bind(&prev_hash)
    .bind(entry_hash.as_slice())
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE audit_chain_state SET last_seq = $2, last_hash = $3 WHERE workspace_id = $1",
    )
    .bind(input.workspace_id.as_uuid())
    .bind(chain_seq)
    .bind(entry_hash.as_slice())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn migrator_resolves_all_canonical_migrations() {
        let migrations: Vec<(i64, &str)> = MIGRATOR
            .iter()
            .map(|m| (m.version, m.description.as_ref()))
            .collect();
        assert_eq!(
            migrations,
            vec![
                (1, "identity and rbac"),
                (2, "inventory clusters nodes"),
                (3, "telemetry partitioned"),
                (4, "alerts backups automation"),
                (5, "audit and rls"),
                (6, "aws ha and zero trust"),
                (7, "change requests approval check"),
                (8, "siem watermark and worm guard"),
            ]
        );
    }

    #[test]
    fn embedded_migrations_define_14_tables_10_rls_policies_seed_and_revokes() {
        let all_sql: String = MIGRATOR
            .iter()
            .map(|m| m.sql.as_ref())
            .collect::<Vec<_>>()
            .join("\n");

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
        assert_eq!(expected_tables.len(), 14);
        for table in expected_tables {
            assert!(
                all_sql.contains(&format!("CREATE TABLE {table} (")),
                "missing CREATE TABLE for {table}"
            );
        }

        // Critical columns, indexes, and default workspace seed
        assert!(all_sql.contains("'00000000-0000-0000-0000-000000000001', 'default'"));
        assert!(all_sql.contains("ON CONFLICT (id) DO NOTHING"));
        assert!(all_sql.contains("is_superadmin"));
        assert!(all_sql.contains("recovery_codes_hash JSONB NOT NULL DEFAULT '[]'::jsonb"));
        assert!(all_sql.contains("totp_last_step      BIGINT"));
        assert!(
            all_sql.contains("window_secs     INTEGER NOT NULL DEFAULT 60 CHECK (window_secs > 0)")
        );
        assert!(all_sql.contains("idx_incidents_open_fp"));
        assert!(
            all_sql.contains("secret_ref        TEXT NOT NULL CHECK (secret_ref LIKE 'env:%')")
        );
        assert!(all_sql.contains("idx_backup_policies_due"));
        assert!(all_sql.contains("('cron', 'manual', 'verify', 'restore')"));

        // All 10 workspace-scoped tables enforce ENABLE + FORCE ROW LEVEL SECURITY
        let rls_tables = &expected_tables[4..];
        assert_eq!(rls_tables.len(), 10);
        for table in rls_tables {
            assert!(all_sql.contains(&format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")));
            assert!(all_sql.contains(&format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")));
            assert!(all_sql.contains(&format!("CREATE POLICY {table}_ws_isolation ON {table}")));
        }
        assert!(
            all_sql
                .contains("(SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid)")
        );
        assert!(all_sql.contains("REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;"));
        assert!(all_sql.contains("EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);"));
        assert!(all_sql.contains("EXECUTE format('REVOKE ALL ON %I FROM app_user', part_name);"));
    }

    #[tokio::test]
    async fn pool_and_migration_errors_never_leak_dsn_passwords() {
        let secret = "SuperSecretDbPass_9981";
        let malformed_url = format!("://user:{secret}@127.0.0.1/db");
        let parse_err = build_pg_pool(&malformed_url).await.unwrap_err();
        assert!(!parse_err.to_string().contains(secret));
        assert!(!format!("{parse_err:?}").contains(secret));

        let unreachable_url = format!("postgres://app_user:{secret}@127.0.0.1:1/k8sagents");
        let conn_err = run_migrations(&unreachable_url).await.unwrap_err();
        assert!(!conn_err.to_string().contains(secret));
        assert!(!format!("{conn_err:?}").contains(secret));
    }

    #[test]
    fn rds_pg_connect_options_enforces_require_and_verify_full() {
        let base_rds = RdsConfig {
            ca_bundle_path: None,
            auth_mode: RdsAuthMode::Password,
        };
        let opts_req = build_pg_connect_options(
            "postgres://app_user:pw@db.internal:5432/k8sagents",
            &base_rds,
            Some("iam-tok-123"),
            true,
        )
        .unwrap();
        assert_eq!(opts_req.get_host(), "db.internal");
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        assert_eq!(opts_req.get_ssl_mode(), PgSslMode::Require);

        let verify_rds = RdsConfig {
            ca_bundle_path: Some("/etc/ssl/rds-ca.pem".to_owned()),
            auth_mode: RdsAuthMode::Iam,
        };
        let opts_vf = build_pg_connect_options(
            "postgres://app_user:pw@db.internal:5432/k8sagents",
            &verify_rds,
            None,
            false,
        )
        .unwrap();
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        assert_eq!(opts_vf.get_ssl_mode(), PgSslMode::VerifyFull);
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        let _ = opts_vf;
    }
}
