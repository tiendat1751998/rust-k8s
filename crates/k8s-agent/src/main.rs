//! Edge daemon binary entrypoint (`current_thread` Tokio runtime, loopback-only diagnostics, outbound tunnel).

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use k8s_agent::config::AgentConfig;
use k8s_agent::config::host_telemetry::HEALTH_SUMMARY_SAMPLE_INTERVAL;
use k8s_agent::config::zero_ssh::{
    DEFAULT_DISCOVERY_REFRESH_INTERVAL, DEFAULT_K8S_MANIFESTS_DIR, ETCD_QUARANTINE_SUBDIR,
};
use k8s_agent::discovery::{DiscoveryProbePaths, spawn_discovery_probe};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::{AgentTelemetryState, bind_health_server};
use k8s_agent::health_summary::spawn_health_summary_sampler;
use k8s_agent::mtls;
use k8s_agent::telemetry_proc::spawn_proc_collector;
use k8s_agent::token_rotation::LiveAgentToken;
use k8s_agent::tunnel_client::{AgentDispatcher, run_tunnel_client_with_mtls};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|arg| arg == "--healthcheck") {
        return k8s_agent::health::run_healthcheck_cli().await;
    }

    let config = Arc::new(AgentConfig::from_env().context("loading k8s-agent configuration")?);
    let filter = EnvFilter::try_new(&config.log_filter)
        .with_context(|| format!("invalid RUST_LOG filter '{}'", config.log_filter))?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let _swept_etcd =
        k8s_agent::backup::sweep_orphan_etcd_snapshots(&config.etcd_backup.scratch_dir);
    let etcd_quarantine_dir = config.zero_ssh.state_dir.join(ETCD_QUARANTINE_SUBDIR);
    match k8s_agent::k8s_rescue::recover_orphaned_etcd_manifest(
        Path::new(DEFAULT_K8S_MANIFESTS_DIR),
        &etcd_quarantine_dir,
    ) {
        Ok(true) => {
            tracing::warn!(
                manifests_dir = DEFAULT_K8S_MANIFESTS_DIR,
                quarantine_dir = %etcd_quarantine_dir.display(),
                "recovered orphaned etcd.yaml.paused manifest on agent startup"
            );
        }
        Ok(false) => {}
        Err(err) => {
            tracing::error!(
                manifests_dir = DEFAULT_K8S_MANIFESTS_DIR,
                quarantine_dir = %etcd_quarantine_dir.display(),
                error = %err,
                "failed recovering orphaned etcd.yaml.paused manifest on agent startup"
            );
        }
    }

    let telemetry = Arc::new(AgentTelemetryState::new());
    let docker = DockerOps::connect_with_exec_idle_timeout(
        &config.docker_sock_path,
        config.exec_idle_timeout,
    )
    .await;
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
        k8s_in_cluster = config.k8s_in_cluster,
        token_file_configured = config.token_file.is_some(),
        docker_available = docker.is_available(),
        swarm_active = docker.is_swarm_active(),
        git_deploy_enabled = config.git_deploy.enabled,
        db_ops_enabled = config.db_ops.enabled,
        allow_sysctl_write = config.sysops.allow_sysctl_write,
        allow_etcd_snapshot = config.etcd_backup.allow_etcd_snapshot,
        "k8s-agent initialized"
    );

    let collector_handle = spawn_proc_collector(
        config.proc_root.clone(),
        config.root_mount.clone(),
        telemetry.clone(),
        config.metrics_interval,
        shutdown.child_token(),
    );

    let health_summary_handle = spawn_health_summary_sampler(
        docker.clone(),
        telemetry.clone(),
        HEALTH_SUMMARY_SAMPLE_INTERVAL,
        shutdown.child_token(),
    );

    let sysops_startup = k8s_agent::sysops::HostSysOpsService::from_agent_config(&config);
    sysops_startup
        .reconcile_persisted_hardening_on_startup(docker.is_swarm_active())
        .await;
    sysops_startup
        .reconcile_persisted_ip_banlist_on_startup()
        .await;

    let discovery_paths = DiscoveryProbePaths::from_agent_paths(
        config.proc_root.clone(),
        config.zero_ssh.admin_kubeconfig_path.clone(),
        config.zero_ssh.state_dir.clone(),
    );
    let discovery_handle = spawn_discovery_probe(
        discovery_paths,
        docker.clone(),
        telemetry.clone(),
        DEFAULT_DISCOVERY_REFRESH_INTERVAL,
        shutdown.child_token(),
    );

    let live_token = Arc::new(LiveAgentToken::from_config(&config));
    let log_sources = config.resolve_log_sources();
    let dispatcher = Arc::new(
        AgentDispatcher::try_from_config_with_docker(
            &config,
            telemetry.clone(),
            log_sources,
            docker,
        )
        .context("initializing k8s-agent 4 MiB log ring slab")?
        .with_live_token(live_token),
    );
    let log_handle = dispatcher
        .start_log_pipeline(shutdown.child_token())
        .context("starting k8s-agent log watcher pipeline")?;
    let initial_mtls = mtls::bootstrap_mtls_identity(&config)
        .await
        .context("bootstrapping k8s-agent mTLS identity")?;
    if let Some(ref identity) = initial_mtls {
        dispatcher
            .set_node_identity(identity.workspace_id, identity.node_id)
            .map_err(anyhow::Error::msg)
            .context("pinning mTLS SPIFFE node identity")?;
        if !config.zero_ssh.command_verify_pubkey_from_env
            && let Some(vk) = identity.command_verify_pubkey
        {
            dispatcher
                .set_command_verify_pubkey(vk)
                .map_err(anyhow::Error::msg)
                .context("pinning control-plane command verify pubkey from mTLS enrollment")?;
        }
    }
    let (mtls_state, renewal_handle) = if initial_mtls.is_some() {
        let state = Arc::new(RwLock::new(initial_mtls));
        let handle =
            mtls::spawn_renewal_task(config.clone(), Arc::clone(&state), shutdown.child_token());
        (Some(state), Some(handle))
    } else {
        (None, None)
    };

    let tunnel_cfg = config.tunnel_config;
    let tunnel_handle = tokio::spawn(run_tunnel_client_with_mtls(
        config,
        telemetry,
        dispatcher,
        tunnel_cfg,
        mtls_state,
        shutdown.child_token(),
    ));

    wait_for_shutdown(shutdown.clone()).await;
    shutdown.cancel();

    if let Some(handle) = renewal_handle
        && let Err(err) = handle.await
    {
        tracing::warn!(error = %err, "mTLS renewal task join failed");
    }

    if let Some(handle) = log_handle
        && let Err(err) = handle.await
    {
        tracing::warn!(error = %err, "log pipeline task join failed");
    }
    if let Err(err) = collector_handle.await {
        tracing::warn!(error = %err, "proc telemetry collector task join failed");
    }
    if let Err(err) = health_summary_handle.await {
        tracing::warn!(error = %err, "health summary sampler task join failed");
    }
    if let Err(err) = discovery_handle.await {
        tracing::warn!(error = %err, "capability discovery probe task join failed");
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
