//! Edge daemon binary entrypoint (`current_thread` Tokio runtime, loopback-only diagnostics, outbound tunnel).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use k8s_agent::config::AgentConfig;
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::{AgentTelemetryState, bind_health_server};
use k8s_agent::logs_watcher::LogSourceSpec;
use k8s_agent::telemetry_proc::{DEFAULT_METRICS_INTERVAL, spawn_proc_collector};
use k8s_agent::tunnel_client::{AgentDispatcher, TunnelClientConfig, run_tunnel_client};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,k8s_agent=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Arc::new(AgentConfig::from_env().context("loading k8s-agent configuration")?);
    let telemetry = Arc::new(AgentTelemetryState::new());
    let docker = DockerOps::connect_default().await;
    telemetry.set_docker_status(docker.is_available(), docker.is_swarm_active());
    let shutdown = CancellationToken::new();

    let (health_addr, health_handle) = bind_health_server(
        config.health_bind,
        telemetry.clone(),
        shutdown.child_token(),
    )
    .await
    .context("starting loopback health/metrics endpoint")?;

    tracing::info!(
        service = "k8s-agent",
        version = env!("CARGO_PKG_VERSION"),
        health_bind = %health_addr,
        control_plane_url = %config.control_plane_url,
        host_shell_enabled = config.enable_host_shell,
        docker_available = docker.is_available(),
        swarm_active = docker.is_swarm_active(),
        "k8s-agent initialized"
    );

    let collector_handle = spawn_proc_collector(
        PathBuf::from("/proc"),
        PathBuf::from("/"),
        telemetry.clone(),
        DEFAULT_METRICS_INTERVAL,
        shutdown.child_token(),
    );

    let log_sources = default_log_sources();
    let dispatcher = Arc::new(
        AgentDispatcher::try_from_config_with_docker(
            &config,
            telemetry.clone(),
            log_sources,
            docker,
        )
        .context("initializing k8s-agent 4 MiB log ring slab")?,
    );
    let log_handle = dispatcher
        .start_log_pipeline(shutdown.child_token())
        .context("starting k8s-agent log watcher pipeline")?;
    let tunnel_handle = tokio::spawn(run_tunnel_client(
        config,
        telemetry,
        dispatcher,
        TunnelClientConfig::default(),
        shutdown.child_token(),
    ));

    wait_for_shutdown(shutdown.clone()).await;
    shutdown.cancel();

    if let Some(handle) = log_handle
        && let Err(err) = handle.await
    {
        tracing::warn!(error = %err, "log pipeline task join failed");
    }
    if let Err(err) = collector_handle.await {
        tracing::warn!(error = %err, "proc telemetry collector task join failed");
    }
    if let Err(err) = tunnel_handle.await {
        tracing::warn!(error = %err, "tunnel client task join failed");
    }
    if let Err(err) = health_handle.await {
        tracing::warn!(error = %err, "health server task join failed");
    }
    tracing::info!("k8s-agent shutdown complete");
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
            tracing::info!("received SIGINT/Ctrl+C, initiating k8s-agent shutdown");
        }
        () = terminate => {
            tracing::info!("received SIGTERM, initiating k8s-agent shutdown");
        }
    }
}

fn default_log_sources() -> Vec<LogSourceSpec> {
    if let Ok(raw) = std::env::var("AGENT_LOG_PATHS") {
        let parsed: Vec<LogSourceSpec> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|entry| match entry.split_once('=') {
                Some((src, path)) => LogSourceSpec {
                    source: src.trim().to_owned(),
                    path: PathBuf::from(path.trim()),
                },
                None => LogSourceSpec {
                    source: format!("host:{entry}"),
                    path: PathBuf::from(entry),
                },
            })
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }

    ["/var/log/syslog", "/var/log/messages"]
        .into_iter()
        .filter(|p| std::path::Path::new(p).exists())
        .map(|p| LogSourceSpec {
            source: format!("host:{p}"),
            path: PathBuf::from(p),
        })
        .collect()
}
