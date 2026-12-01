use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Context;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::AppState;

use super::event_bus;
use super::mesh::{MeshServerState, MeshVerifier, bind_mesh_listener, serve_mesh};

const HTTP_SHUTDOWN_BOUND: Duration = Duration::from_secs(10);
const INGEST_FLUSH_BOUND: Duration = Duration::from_secs(10);
const REPLICA_DB_OP_BOUND: Duration = Duration::from_secs(3);
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Handles started by cluster HA mode (`:8081` mesh server + replica heartbeat + leader + event bus).
pub struct ClusterHaRuntime {
    pub mesh_handle: JoinHandle<anyhow::Result<()>>,
    pub background_handles: Vec<JoinHandle<()>>,
}

/// Task and token handles orchestrated during native `SIGTERM`/`SIGINT` graceful drain.
pub struct DrainHandles {
    pub state: AppState,
    pub http_shutdown: CancellationToken,
    pub mesh_shutdown: CancellationToken,
    pub ingest_shutdown: CancellationToken,
    pub worker_shutdown: CancellationToken,
    pub http_handle: JoinHandle<anyhow::Result<()>>,
    pub mtls_handle: Option<JoinHandle<anyhow::Result<()>>>,
    pub mesh_handle: Option<JoinHandle<anyhow::Result<()>>>,
    pub ingest_handle: Option<JoinHandle<()>>,
    pub background_handles: Vec<JoinHandle<()>>,
}

/// Executes `control-plane --healthcheck` against `127.0.0.1:<CONTROL_PLANE_ADDR_PORT>/healthz`.
pub async fn run_healthcheck_cli() -> anyhow::Result<()> {
    let addr = crate::config::AppConfig::parse_healthcheck_addr_from_env()
        .context("parsing CONTROL_PLANE_ADDR for --healthcheck")?;
    run_healthcheck_against_port(addr.port()).await
}

pub(crate) async fn run_healthcheck_against_port(port: u16) -> anyhow::Result<()> {
    let url = format!("http://127.0.0.1:{port}/healthz");
    let client = reqwest::Client::builder()
        .timeout(HEALTHCHECK_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building healthcheck HTTP client")?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    anyhow::ensure!(
        resp.status() == reqwest::StatusCode::OK,
        "GET {url} returned HTTP {}",
        resp.status()
    );
    Ok(())
}

/// Registers this replica and starts `:8081` internal mesh, PG advisory leader, and event bus in cluster mode.
pub async fn start_cluster_ha(
    state: &AppState,
    mesh_shutdown: &CancellationToken,
    worker_shutdown: &CancellationToken,
) -> anyhow::Result<Option<ClusterHaRuntime>> {
    if !state.config.ha.is_cluster() {
        return Ok(None);
    }

    let advertise_url = state
        .config
        .ha
        .replica_advertise_url
        .as_deref()
        .context("REPLICA_ADVERTISE_URL required in HA_MODE=cluster")?;
    super::register_replica(&state.pool, state.replica_id, advertise_url)
        .await
        .context("registering replica in control_plane_replicas")?;

    let (mesh_listener, mesh_addr) = bind_mesh_listener(state.config.ha.internal_mesh_bind_addr)
        .await
        .with_context(|| {
            format!(
                "binding :8081 internal mesh listener on {}",
                state.config.ha.internal_mesh_bind_addr
            )
        })?;
    tracing::info!(
        replica_id = %state.replica_id,
        mesh_addr = %mesh_addr,
        advertise_url = advertise_url,
        "HA cluster internal mesh listening"
    );

    let mesh_state = MeshServerState {
        tunnel_hub: std::sync::Arc::clone(&state.tunnel_hub),
        active_ws: std::sync::Arc::clone(&state.active_ws),
        pool: state.pool.clone(),
        verifier: MeshVerifier::new(state.config.ha.internal_mesh_shared_secret.clone()),
        shutdown: mesh_shutdown.child_token(),
    };
    let mesh_tok = mesh_shutdown.child_token();
    let mesh_handle = tokio::spawn(serve_mesh(
        mesh_listener,
        mesh_state,
        mesh_tok,
        state.config.ha.http_keepalive_timeout,
    ));

    let heartbeat_handle = super::spawn_replica_heartbeat_worker(
        state.pool.clone(),
        state.replica_id,
        std::sync::Arc::clone(&state.draining),
        worker_shutdown.child_token(),
    );
    let leader_handle = state
        .advisory_leader
        .spawn(&state.pool, worker_shutdown.child_token());
    let bus_handle = event_bus::spawn_event_bus_listener(
        state.pool.clone(),
        state.replica_id,
        state.config.ha.internal_mesh_shared_secret.clone(),
        state.event_tx.clone(),
        worker_shutdown.child_token(),
    );

    Ok(Some(ClusterHaRuntime {
        mesh_handle,
        background_handles: vec![heartbeat_handle, leader_handle, bus_handle],
    }))
}

/// Runs the control plane until `SIGTERM`/`SIGINT` triggers graceful drain or HTTP server exits.
pub async fn run_until_shutdown(mut handles: DrainHandles) -> anyhow::Result<()> {
    let signal_wait = wait_for_shutdown();
    tokio::pin!(signal_wait);

    let early_exit = tokio::select! {
        () = &mut signal_wait => None,
        res = &mut handles.http_handle => Some(res),
    };

    if let Some(http_res) = early_exit {
        // Server terminated on its own (bind/accept fatal error); still flush ingest & clean replica row.
        handles.http_handle = tokio::spawn(async move {
            match http_res {
                Ok(inner) => inner,
                Err(join_err) => Err(anyhow::anyhow!("HTTP task panicked: {join_err}")),
            }
        });
        execute_graceful_drain(handles).await;
        anyhow::bail!("control-plane HTTP server exited unexpectedly");
    }

    execute_graceful_drain(handles).await;
    Ok(())
}

/// Executes the deterministic ALB + agent tunnel + telemetry UNNEST drain choreography.
pub async fn execute_graceful_drain(handles: DrainHandles) {
    let DrainHandles {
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
    } = handles;

    let replica_id = state.replica_id;
    let is_cluster = state.config.ha.is_cluster();

    // 1. Immediately mark draining -> /readyz returns 503 and /api/v1/agents/tunnel rejects new agents.
    state.draining.store(true, Ordering::Release);
    tracing::info!(replica_id = %replica_id, cluster = is_cluster, "graceful drain started");

    // 2. Flip control_plane_replicas.draining = true in cluster mode.
    if is_cluster
        && let Err(err) = tokio::time::timeout(
            REPLICA_DB_OP_BOUND,
            super::mark_replica_draining(&state.pool, replica_id),
        )
        .await
    {
        tracing::warn!(replica_id = %replica_id, error = %err, "timed out marking replica draining");
    }

    // 3. Wait DRAIN_READY_GRACE_SECS so ALB deregistration / 2x failed /readyz probes settle.
    if !state.config.ha.drain_ready_grace.is_zero() {
        tokio::time::sleep(state.config.ha.drain_ready_grace).await;
    }

    // 4. Stagger Close(1001 GoingAway) across active agent tunnels.
    state
        .tunnel_hub
        .drain_staggered(state.config.ha.drain_tunnel_stagger)
        .await;

    // 5. Shut down external HTTP/WS server and internal :8081 mesh server within <= 10s.
    state.tunnel_liveness.store(false, Ordering::Relaxed);
    http_shutdown.cancel();
    mesh_shutdown.cancel();

    match tokio::time::timeout(HTTP_SHUTDOWN_BOUND, http_handle).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => tracing::warn!(error = %err, "HTTP server exit error during drain"),
        Ok(Err(err)) => tracing::warn!(error = %err, "HTTP server task join error during drain"),
        Err(_) => tracing::warn!("HTTP/WS server shutdown exceeded 10s drain bound"),
    }

    if let Some(mtls_join) = mtls_handle {
        match tokio::time::timeout(HTTP_SHUTDOWN_BOUND, mtls_join).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => {
                tracing::warn!(error = %err, "agent mTLS server exit error during drain");
            }
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "agent mTLS server task join error during drain");
            }
            Err(_) => tracing::warn!("agent mTLS server shutdown exceeded 10s drain bound"),
        }
    }

    if let Some(mesh_join) = mesh_handle {
        match tokio::time::timeout(HTTP_SHUTDOWN_BOUND, mesh_join).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => tracing::warn!(error = %err, "mesh server exit error during drain"),
            Ok(Err(err)) => tracing::warn!(error = %err, "mesh server join error during drain"),
            Err(_) => tracing::warn!(":8081 mesh server shutdown exceeded 10s drain bound"),
        }
    }

    // 6. Close TelemetryIngestBuffer and await final PG UNNEST flush so 0 samples are dropped.
    ingest_shutdown.cancel();
    if let Some(ingest_join) = ingest_handle {
        match tokio::time::timeout(INGEST_FLUSH_BOUND, ingest_join).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(error = %err, "ingest flush task join error"),
            Err(_) => tracing::warn!("TelemetryIngestBuffer flush exceeded 10s drain bound"),
        }
    }

    // 7. Flush OTLP/PG spans if enabled, then stop remaining background workers.
    if let Some(ref otlp) = state.otlp_exporter {
        otlp.flush().await;
    }
    state.otel_pg_sink.flush().await;
    worker_shutdown.cancel();
    state.shutdown.cancel();
    for handle in background_handles {
        match tokio::time::timeout(Duration::from_secs(5), handle).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::debug!(error = %err, "background worker join error"),
            Err(_) => tracing::debug!("background worker shutdown timed out"),
        }
    }

    // 8. Remove replica registration row cleanly in cluster mode.
    if is_cluster {
        match tokio::time::timeout(
            REPLICA_DB_OP_BOUND,
            super::delete_replica(&state.pool, replica_id),
        )
        .await
        {
            Ok(Ok(())) => tracing::info!(replica_id = %replica_id, "deleted cluster replica row"),
            Ok(Err(err)) => {
                tracing::warn!(replica_id = %replica_id, error = %err, "failed deleting replica row")
            }
            Err(_) => tracing::warn!(replica_id = %replica_id, "timed out deleting replica row"),
        }
    }

    tracing::info!(replica_id = %replica_id, "graceful drain finished");
}

async fn wait_for_shutdown() {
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
        res = tokio::signal::ctrl_c() => {
            if let Err(err) = res {
                tracing::warn!(error = %err, "failed to listen for Ctrl+C signal");
            }
            tracing::info!("received SIGINT/Ctrl+C, initiating graceful drain");
        }
        () = terminate => {
            tracing::info!("received SIGTERM, initiating graceful drain");
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn healthcheck_against_port_validates_200_and_rejects_503() -> anyhow::Result<()> {
        let l_ok = TcpListener::bind("127.0.0.1:0").await?;
        let port_ok = l_ok.local_addr()?.port();
        let app_ok = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
        let s1 = tokio::spawn(async move {
            let _res = axum::serve(l_ok, app_ok).await;
        });
        assert!(run_healthcheck_against_port(port_ok).await.is_ok());
        s1.abort();

        let l_bad = TcpListener::bind("127.0.0.1:0").await?;
        let port_bad = l_bad.local_addr()?.port();
        let app_bad = Router::new().route(
            "/healthz",
            get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        );
        let s2 = tokio::spawn(async move {
            let _res = axum::serve(l_bad, app_bad).await;
        });
        assert!(run_healthcheck_against_port(port_bad).await.is_err());
        s2.abort();
        Ok(())
    }
}
