//! `control-plane` HTTP/WS server entrypoint with fail-fast config and graceful shutdown.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Context;
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use control_plane::aws::spawn_rds_iam_token_refresher_for_pools;
use control_plane::backups::spawn_workers as spawn_backup_workers;
use control_plane::config::{
    AwsEnvConfig, DatabasePoolConfig, MigratorCliConfig, RdsConfig, RetentionConfig,
};
use control_plane::db::{
    connect_migrator_pool_with_rds, connect_pool_from_config, ensure_upcoming_partitions,
    prune_expired_partitions, run_migrations_with_rds,
};
use control_plane::ha::drain::{
    DrainHandles, run_healthcheck_cli, run_until_shutdown, start_cluster_ha,
};
use control_plane::http::probes::spawn_readiness_probe_with_interval;
use control_plane::telemetry::{spawn_ingest_worker, spawn_rollup_worker_only};
use control_plane::{
    AppConfig, AppState, OtelPgSink, OtlpExporter, ReadinessSnapshot, build_router,
    init_tracing_parts, init_tracing_with_pg_sink, service_info,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|arg| arg == "--healthcheck") {
        return run_healthcheck_cli().await;
    }
    if std::env::args().any(|arg| arg == "--migrate-only") {
        return run_migrate_only_cli().await;
    }

    let config = Arc::new(
        AppConfig::load_from_env()
            .await
            .context("loading control-plane configuration")?,
    );
    let otlp_exporter = config.observability.otlp_endpoint.as_ref().map(|ep| {
        Arc::new(OtlpExporter::with_config(
            ep.clone(),
            config.observability.allow_private_cidrs.clone(),
        ))
    });
    let otel_pg_sink = Arc::new(OtelPgSink::new());
    init_tracing_with_pg_sink(&config, otlp_exporter.as_deref(), Some(&otel_pg_sink))?;

    if !config.security.cookie_secure {
        tracing::warn!("APP_COOKIE_SECURE is false; refresh cookies will NOT carry Secure flag");
    }
    if !config.security.hsts_enabled {
        tracing::warn!("APP_HSTS_ENABLED is false; Strict-Transport-Security header is disabled");
    }

    let migrator_pool = run_migrator_boot_with_url(
        config.migrator_database_url(),
        &config.db_pool,
        &config.retention,
        &config.rds,
        &config.aws,
    )
    .await?;
    let pool = connect_pool_from_config(&config)
        .await
        .context("connecting PostgreSQL 16 runtime pool")?;
    let chain_key = config.derive_audit_chain_key();
    control_plane::auth::bootstrap_first_admin_with(&pool, &config.bootstrap, &chain_key)
        .await
        .context("bootstrapping optional initial admin account")?;

    let shutdown = CancellationToken::new();
    let (readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
    let tunnel_liveness = Arc::new(AtomicBool::new(true));

    let probe_handle = spawn_readiness_probe_with_interval(
        pool.clone(),
        tunnel_liveness.clone(),
        readiness_tx,
        shutdown.child_token(),
        config.timings.readiness_probe_interval,
    );

    let state = AppState::try_new_with_telemetry(
        pool.clone(),
        config.clone(),
        readiness_rx,
        tunnel_liveness.clone(),
        shutdown.clone(),
        otlp_exporter.clone(),
        otel_pg_sink.clone(),
    )
    .context("initializing control-plane runtime state")?;

    let http_shutdown = shutdown.child_token();
    let mesh_shutdown = shutdown.child_token();
    let ingest_shutdown = shutdown.child_token();
    let worker_shutdown = shutdown.child_token();

    let cluster_runtime = start_cluster_ha(&state, &mesh_shutdown, &worker_shutdown).await?;
    let ingest_handle = spawn_ingest_worker(
        state.pool.clone(),
        state.telemetry_ingest.clone(),
        ingest_shutdown.clone(),
    );
    let mut background_handles = vec![
        probe_handle,
        spawn_rollup_worker_only(&state, migrator_pool.clone()),
        control_plane::inventory::spawn_cluster_probe_worker(&state),
        control_plane::inventory::shell_approval::spawn_ws_revocation_listener(
            state.clone(),
            worker_shutdown.child_token(),
        ),
        control_plane::alerts::spawn_evaluator(&state),
        control_plane::alerts::uptime_probes::spawn_uptime_probe_worker(&state),
        control_plane::alerts::cert_radar::spawn_cert_radar_worker(&state),
        control_plane::alerts::rca::spawn_rca_worker(&state),
        control_plane::automation::spawn_runner(&state),
        control_plane::automation::scripts::spawn_stale_run_reconciler(&state),
        control_plane::automation::script_scheduler::spawn_script_scheduler_worker(&state),
        control_plane::deploy::spawn_stale_release_reconciler(&state),
    ];
    background_handles.extend(spawn_backup_workers(&state));
    if let Some(siem_handle) = control_plane::automation::spawn_audit_siem_worker(&state) {
        background_handles.push(siem_handle);
    }
    let mut iam_pools = vec![(
        pool.clone(),
        SecretString::from(config.database_url().to_owned()),
    )];
    if let (Some(mig), Some(url)) = (migrator_pool.as_ref(), config.migrator_database_url()) {
        iam_pools.push((mig.clone(), SecretString::from(url.to_owned())));
    }
    if let Some(iam_handle) = spawn_rds_iam_token_refresher_for_pools(
        iam_pools,
        config.rds.clone(),
        config.aws.clone(),
        worker_shutdown.child_token(),
    )
    .context("initializing RDS IAM token refresher")?
    {
        background_handles.push(iam_handle);
    }
    if let Some(ref otlp) = otlp_exporter
        && let Some(otlp_handle) = otlp.spawn_worker(worker_shutdown.child_token())
    {
        background_handles.push(otlp_handle);
    }
    if let Some(pg_trace_handle) =
        otel_pg_sink.spawn_worker(pool.clone(), worker_shutdown.child_token())
    {
        background_handles.push(pg_trace_handle);
    }
    let mesh_handle = cluster_runtime.map(|rt| {
        background_handles.extend(rt.background_handles);
        rt.mesh_handle
    });

    let router = build_router(state.clone());
    let listener = TcpListener::bind(config.control_plane_addr)
        .await
        .with_context(|| format!("binding HTTP server on {}", config.control_plane_addr))?;

    let (service, version) = service_info();
    tracing::info!(
        service,
        version,
        ha_mode = config.ha.mode.as_str(),
        replica_id = %state.replica_id,
        addr = %config.control_plane_addr,
        "control-plane HTTP kernel listening"
    );

    let mtls_handle = control_plane::http::server::bind_and_spawn_optional_agent_mtls_listener(
        &config,
        router.clone(),
        &http_shutdown,
    )
    .await?;
    let keepalive = config.ha.http_keepalive_timeout;
    let http_tok = http_shutdown.clone();
    let http_handle = tokio::spawn(async move {
        control_plane::http::server::serve_with_hardened_hyper_with_keepalive(
            listener, router, http_tok, keepalive,
        )
        .await
        .context("control-plane HTTP server exited with error")
    });

    let run_res = run_until_shutdown(DrainHandles {
        state,
        http_shutdown,
        mesh_shutdown,
        ingest_shutdown,
        worker_shutdown,
        http_handle,
        mtls_handle,
        mesh_handle,
        ingest_handle,
        background_handles,
    })
    .await;

    if let Some(mig_pool) = migrator_pool {
        mig_pool.close().await;
    }
    pool.close().await;

    run_res?;
    tracing::info!(service, "control-plane shutdown complete");
    Ok(())
}

async fn run_migrate_only_cli() -> anyhow::Result<()> {
    let cfg = MigratorCliConfig::from_env()
        .context("loading control-plane --migrate-only configuration")?;
    init_tracing_parts(&cfg.log_filter, cfg.log_format, None)?;
    run_migrate_only_with_config(&cfg).await
}

async fn run_migrate_only_with_config(cfg: &MigratorCliConfig) -> anyhow::Result<()> {
    let Some(migrator_pool) = run_migrator_boot_with_url(
        Some(cfg.migrator_database_url()),
        &cfg.db_pool,
        &cfg.retention,
        &cfg.rds,
        &cfg.aws,
    )
    .await?
    else {
        anyhow::bail!("MIGRATOR_DATABASE_URL must be non-empty for --migrate-only");
    };

    let prune_res = prune_expired_partitions(&migrator_pool, chrono::Utc::now(), &cfg.retention)
        .await
        .context("pruning expired PostgreSQL partitions");
    migrator_pool.close().await;

    let dropped_partitions = prune_res?;
    tracing::info!(
        dropped_partitions,
        raw_upcoming_days = cfg.retention.raw_upcoming_days,
        monthly_upcoming_months = cfg.retention.monthly_upcoming_months,
        "control-plane --migrate-only completed migrations and partition maintenance"
    );
    Ok(())
}

async fn run_migrator_boot_with_url(
    raw_url: Option<&str>,
    db_pool: &DatabasePoolConfig,
    retention: &RetentionConfig,
    rds: &RdsConfig,
    aws: &AwsEnvConfig,
) -> anyhow::Result<Option<sqlx::PgPool>> {
    let Some(trimmed) = raw_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };

    tracing::info!(
        "MIGRATOR_DATABASE_URL configured; applying schema migrations and upcoming partitions"
    );
    run_migrations_with_rds(trimmed, db_pool, rds, aws).await?;
    let migrator_pool = connect_migrator_pool_with_rds(trimmed, db_pool, rds, aws).await?;

    if let Err(err) = ensure_upcoming_partitions(&migrator_pool, chrono::Utc::now(), retention)
        .await
        .context("pre-creating upcoming PostgreSQL partitions")
    {
        migrator_pool.close().await;
        return Err(err);
    }
    Ok(Some(migrator_pool))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_db_cfg() -> DatabasePoolConfig {
        DatabasePoolConfig::with_default_timeouts(1, 5)
    }

    fn test_retention() -> RetentionConfig {
        RetentionConfig {
            raw_metrics_days: 7,
            metrics_1m_days: 90,
            audit_events_days: 365,
            otel_spans_days: 7,
            git_webhook_deliveries_days: 30,
            raw_upcoming_days: 3,
            monthly_upcoming_months: 2,
        }
    }

    #[tokio::test]
    async fn migrator_boot_skips_when_unset_or_blank_and_redacts_invalid_dsn() {
        use control_plane::config::RdsAuthMode;

        let (db, ret, aws) = (
            test_db_cfg(),
            test_retention(),
            AwsEnvConfig::empty_defaults(),
        );
        let rds = RdsConfig {
            ca_bundle_path: None,
            auth_mode: RdsAuthMode::Password,
        };
        assert!(
            run_migrator_boot_with_url(None, &db, &ret, &rds, &aws)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            run_migrator_boot_with_url(Some("   \t"), &db, &ret, &rds, &aws)
                .await
                .unwrap()
                .is_none()
        );

        let secret = "MigratorBootSecret_8821";
        let malformed = format!("://k8sagents_migrator:{secret}@127.0.0.1/k8sagents");
        let err = run_migrator_boot_with_url(Some(&malformed), &db, &ret, &rds, &aws)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains(secret) && !format!("{err:?}").contains(secret));
    }

    #[tokio::test]
    async fn migrate_only_redacts_unreachable_dsn_secret_and_reports_db_failure() {
        let secret = "MigrateOnlyUnreachableSecret_5512";
        let dsn = format!("postgres://k8sagents_migrator:{secret}@127.0.0.1:1/k8sagents");
        let cfg = MigratorCliConfig::from_vars([("MIGRATOR_DATABASE_URL", dsn.as_str())]).unwrap();
        let err = run_migrate_only_with_config(&cfg).await.unwrap_err();
        let msg = err.to_string();
        let dbg = format!("{err:?}");
        assert!(
            msg.contains("PostgreSQL") || msg.contains("connecting"),
            "unexpected error: {msg}"
        );
        assert!(!msg.contains(secret) && !dbg.contains(secret));
    }
}
