//! `control-plane` HTTP/WS server entrypoint with fail-fast config and graceful shutdown.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use control_plane::http::probes::spawn_readiness_probe;
use control_plane::{AppConfig, AppState, ReadinessSnapshot, build_router, service_info};

const PG_POOL_MIN_CONNECTIONS: u32 = 5;
const PG_POOL_MAX_CONNECTIONS: u32 = 25;
const PG_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,control_plane=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Arc::new(AppConfig::from_env().context("loading control-plane configuration")?);
    let pool = PgPoolOptions::new()
        .min_connections(PG_POOL_MIN_CONNECTIONS)
        .max_connections(PG_POOL_MAX_CONNECTIONS)
        .acquire_timeout(PG_POOL_ACQUIRE_TIMEOUT)
        .connect(config.database_url())
        .await
        .context("connecting PostgreSQL 16 runtime pool")?;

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

    if let Err(err) = probe_handle.await {
        tracing::warn!(error = %err, "readiness probe task join failed");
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
