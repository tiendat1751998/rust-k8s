//! `control-plane` HTTP/WS server entrypoint with fail-fast config and graceful shutdown.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroize;

use control_plane::backups::spawn_workers as spawn_backup_workers;
use control_plane::db::{
    POOL_ACQUIRE_TIMEOUT, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::spawn_readiness_probe;
use control_plane::telemetry::spawn_workers as spawn_telemetry_workers;
use control_plane::{AppConfig, AppState, ReadinessSnapshot, build_router, service_info};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,control_plane=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Arc::new(AppConfig::from_env().context("loading control-plane configuration")?);
    let migrator_pool = run_optional_migrator_boot().await?;
    let pool = build_pg_pool(config.database_url())
        .await
        .context("connecting PostgreSQL 16 runtime pool")?;
    control_plane::auth::bootstrap_first_admin_from_env(&pool)
        .await
        .context("bootstrapping optional initial admin account")?;

    let shutdown = CancellationToken::new();
    let (readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
    let tunnel_liveness = Arc::new(AtomicBool::new(true));

    let probe_handle = spawn_readiness_probe(
        pool.clone(),
        tunnel_liveness.clone(),
        readiness_tx,
        shutdown.child_token(),
    );

    let state = AppState::new(
        pool.clone(),
        config.clone(),
        readiness_rx,
        tunnel_liveness.clone(),
        shutdown.clone(),
    );
    let telemetry_handles = spawn_telemetry_workers(&state, migrator_pool.clone());
    let backup_handles = spawn_backup_workers(&state);
    let cluster_probe_handle = control_plane::inventory::spawn_cluster_probe_worker(&state);
    let alerts_handle = control_plane::alerts::spawn_evaluator(&state);
    let automation_handle = control_plane::automation::spawn_runner(&state);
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

    let serve_res = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(wait_for_shutdown(shutdown.clone()))
    .await
    .context("control-plane HTTP server exited with error");

    tunnel_liveness.store(false, Ordering::Relaxed);
    shutdown.cancel();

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

async fn run_optional_migrator_boot() -> anyhow::Result<Option<sqlx::PgPool>> {
    let mut raw = match std::env::var("MIGRATOR_DATABASE_URL") {
        Ok(val) => val,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("MIGRATOR_DATABASE_URL must be valid UTF-8");
        }
    };
    let res = run_migrator_boot_with_url(Some(&raw)).await;
    raw.zeroize();
    res
}

async fn run_migrator_boot_with_url(raw_url: Option<&str>) -> anyhow::Result<Option<sqlx::PgPool>> {
    let Some(trimmed) = raw_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let migrator_url = SecretString::from(trimmed.to_owned());

    tracing::info!(
        "MIGRATOR_DATABASE_URL configured; applying schema migrations and upcoming partitions"
    );
    run_migrations(migrator_url.expose_secret()).await?;

    let options = migrator_url
        .expose_secret()
        .parse::<PgConnectOptions>()
        .map_err(|_| anyhow::anyhow!("invalid MIGRATOR_DATABASE_URL"))?;
    let migrator_pool = PgPoolOptions::new()
        .min_connections(1)
        .max_connections(2)
        .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
        .connect_with(options)
        .await
        .map_err(|err| anyhow::anyhow!("connecting PostgreSQL migrator pool: {err}"))?;

    if let Err(err) = ensure_upcoming_partitions(&migrator_pool, chrono::Utc::now())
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

    #[tokio::test]
    async fn migrator_boot_skips_when_unset_or_blank_and_redacts_invalid_dsn() {
        assert!(run_migrator_boot_with_url(None).await.unwrap().is_none());
        assert!(
            run_migrator_boot_with_url(Some("   \t"))
                .await
                .unwrap()
                .is_none()
        );

        let secret = "MigratorBootSecret_8821";
        let malformed = format!("://k8sagents_migrator:{secret}@127.0.0.1/k8sagents");
        let err = run_migrator_boot_with_url(Some(&malformed))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }
}
