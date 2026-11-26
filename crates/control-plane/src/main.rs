//! `control-plane` HTTP/WS server entrypoint with fail-fast config and graceful shutdown.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use control_plane::backups::spawn_workers as spawn_backup_workers;
use control_plane::config::{DatabasePoolConfig, RetentionConfig};
use control_plane::db::{
    connect_migrator_pool, connect_pool, ensure_upcoming_partitions, run_migrations_with_config,
};
use control_plane::http::probes::spawn_readiness_probe_with_interval;
use control_plane::telemetry::spawn_workers as spawn_telemetry_workers;
use control_plane::{AppConfig, AppState, ReadinessSnapshot, build_router, service_info};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Arc::new(
        AppConfig::load_from_env()
            .await
            .context("loading control-plane configuration")?,
    );
    let filter = EnvFilter::try_new(&config.log_filter)
        .with_context(|| format!("invalid RUST_LOG filter '{}'", config.log_filter))?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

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
    )
    .await?;
    let pool = connect_pool(config.database_url(), &config.db_pool)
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

    let state = AppState::try_new(
        pool.clone(),
        config.clone(),
        readiness_rx,
        tunnel_liveness.clone(),
        shutdown.clone(),
    )
    .context("initializing control-plane runtime state")?;
    let telemetry_handles = spawn_telemetry_workers(&state, migrator_pool.clone());
    let backup_handles = spawn_backup_workers(&state);
    let cluster_probe_handle = control_plane::inventory::spawn_cluster_probe_worker(&state);
    let alerts_handle = control_plane::alerts::spawn_evaluator(&state);
    let automation_handle = control_plane::automation::spawn_runner(&state);
    let siem_handle = control_plane::automation::spawn_audit_siem_worker(&state);
    let router = build_router(state);

    let listener = TcpListener::bind(config.control_plane_addr)
        .await
        .with_context(|| format!("binding HTTP server on {}", config.control_plane_addr))?;

    let (service, version) = service_info();
    tracing::info!(
        service,
        version,
        addr = %config.control_plane_addr,
        "control-plane HTTP kernel listening"
    );

    let signal_handle = tokio::spawn(wait_for_shutdown(shutdown.clone()));
    let serve_res =
        control_plane::http::server::serve_with_hardened_hyper(listener, router, shutdown.clone())
            .await
            .context("control-plane HTTP server exited with error");

    tunnel_liveness.store(false, Ordering::Relaxed);
    shutdown.cancel();
    if let Err(err) = signal_handle.await {
        tracing::warn!(error = %err, "shutdown signal listener join failed");
    }

    for handle in telemetry_handles {
        if let Err(err) = handle.await {
            tracing::warn!(error = %err, "telemetry background worker join failed");
        }
    }
    for handle in backup_handles {
        if let Err(err) = handle.await {
            tracing::warn!(error = %err, "backup background worker join failed");
        }
    }
    if let Err(err) = cluster_probe_handle.await {
        tracing::warn!(error = %err, "cluster probe background worker join failed");
    }
    if let Err(err) = alerts_handle.await {
        tracing::warn!(error = %err, "alerts evaluator worker join failed");
    }
    if let Err(err) = automation_handle.await {
        tracing::warn!(error = %err, "automation runner worker join failed");
    }
    if let Some(handle) = siem_handle
        && let Err(err) = handle.await
    {
        tracing::warn!(error = %err, "audit SIEM exporter worker join failed");
    }
    if let Err(err) = probe_handle.await {
        tracing::warn!(error = %err, "readiness probe task join failed");
    }
    if let Some(mig_pool) = migrator_pool {
        mig_pool.close().await;
    }
    pool.close().await;

    serve_res?;
    tracing::info!(service, "control-plane shutdown complete");
    Ok(())
}

async fn wait_for_shutdown(shutdown: CancellationToken) {
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        biased;
        () = shutdown.cancelled() => {}
        res = tokio::signal::ctrl_c() => {
            if let Err(err) = res {
                tracing::warn!(error = %err, "failed to listen for Ctrl+C signal");
            }
            tracing::info!("received SIGINT/Ctrl+C, initiating graceful shutdown");
            shutdown.cancel();
        }
        () = terminate => {
            tracing::info!("received SIGTERM, initiating graceful shutdown");
            shutdown.cancel();
        }
    }
}

async fn run_migrator_boot_with_url(
    raw_url: Option<&str>,
    db_pool: &DatabasePoolConfig,
    retention: &RetentionConfig,
) -> anyhow::Result<Option<sqlx::PgPool>> {
    let Some(trimmed) = raw_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };

    tracing::info!(
        "MIGRATOR_DATABASE_URL configured; applying schema migrations and upcoming partitions"
    );
    run_migrations_with_config(trimmed, db_pool).await?;
    let migrator_pool = connect_migrator_pool(trimmed, db_pool).await?;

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
    use std::time::Duration;

    fn test_db_cfg() -> DatabasePoolConfig {
        DatabasePoolConfig {
            min_connections: 1,
            max_connections: 5,
            acquire_timeout: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(600),
            max_lifetime: Duration::from_secs(1800),
            migrator_max_connections: 2,
        }
    }

    fn test_retention() -> RetentionConfig {
        RetentionConfig {
            raw_metrics_days: 7,
            metrics_1m_days: 90,
            audit_events_days: 365,
            raw_upcoming_days: 3,
            monthly_upcoming_months: 2,
        }
    }

    #[tokio::test]
    async fn migrator_boot_skips_when_unset_or_blank_and_redacts_invalid_dsn() {
        let db = test_db_cfg();
        let ret = test_retention();
        assert!(
            run_migrator_boot_with_url(None, &db, &ret)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            run_migrator_boot_with_url(Some("   \t"), &db, &ret)
                .await
                .unwrap()
                .is_none()
        );

        let secret = "MigratorBootSecret_8821";
        let malformed = format!("://k8sagents_migrator:{secret}@127.0.0.1/k8sagents");
        let err = run_migrator_boot_with_url(Some(&malformed), &db, &ret)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }
}
