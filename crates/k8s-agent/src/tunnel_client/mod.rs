//! Persistent outbound WebSocket/WSS Keep-Alive client, backoff, and multiplexed RPC dispatcher.

mod io;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{MAX_TUNNEL_FRAME_BYTES, TunnelFrame, TunnelHeartbeat};
use rand::Rng as _;
use tokio::sync::RwLock;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;

use crate::config::AgentConfig;
pub use crate::dispatcher::{
    AgentDispatcher, CommandHandler, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_MAX_BACKOFF, DEFAULT_SERVER_SILENCE_TIMEOUT, SessionEndReason, StreamRegistry,
    TunnelClientConfig, TunnelConnectError, fast_reconnect_delay, next_backoff_duration,
    next_backoff_duration_with_max,
};
use crate::health::AgentTelemetryState;
use crate::mtls::MtlsIdentity;

pub const OUTBOUND_CHANNEL_CAPACITY: usize = 64;

fn sample_backoff(attempt: u32, max_backoff: Duration) -> Duration {
    let jitter: f64 = rand::thread_rng().gen_range(0.0..=1.0);
    next_backoff_duration_with_max(attempt, jitter, max_backoff)
}

pub(super) fn build_heartbeat_frame(
    config: &AgentConfig,
    telemetry: &AgentTelemetryState,
) -> Option<TunnelFrame> {
    let hb = TunnelHeartbeat {
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        os_arch: std::env::consts::ARCH.to_owned(),
        host_shell_enabled: config.enable_host_shell,
        dropped_logs_total: telemetry.dropped_logs_total(),
        sent_at_ms: Some(Utc::now().timestamp_millis()),
        docker_available: Some(telemetry.docker_available()),
        swarm_active: Some(telemetry.swarm_active()),
    };
    match TunnelFrame::encode_heartbeat(&hb) {
        Ok(frame) => Some(frame),
        Err(err) => {
            tracing::error!(error = %err, "failed to encode TunnelHeartbeat frame");
            None
        }
    }
}

/// Runs the persistent outbound WebSocket tunnel loop with jittered `1s -> 30s` backoff until cancelled.
pub async fn run_tunnel_client<H>(
    config: Arc<AgentConfig>,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    shutdown: CancellationToken,
) where
    H: CommandHandler + 'static,
{
    run_tunnel_client_with_mtls(config, telemetry, handler, client_cfg, None, shutdown).await;
}

/// Runs the persistent outbound WebSocket/WSS tunnel loop with mTLS support and `Close(1001)` fast reconnect.
pub async fn run_tunnel_client_with_mtls<H>(
    config: Arc<AgentConfig>,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    mtls_state: Option<Arc<RwLock<Option<MtlsIdentity>>>>,
    shutdown: CancellationToken,
) where
    H: CommandHandler + 'static,
{
    let mut attempt: u32 = 0;

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let mtls_snapshot = match mtls_state {
            Some(ref state) => state.read().await.clone(),
            None => None,
        };
        let connected_start = Instant::now();
        let mut draining = false;
        match connect_once_with_mtls(
            &config,
            telemetry.clone(),
            handler.clone(),
            client_cfg,
            mtls_snapshot.as_ref(),
            shutdown.clone(),
        )
        .await
        {
            Ok(SessionEndReason::Shutdown) => break,
            Ok(SessionEndReason::ServerDraining) => {
                draining = true;
                attempt = 0;
            }
            Ok(reason) => {
                tracing::info!(
                    ?reason,
                    "outbound tunnel session ended; scheduling reconnect"
                );
                if connected_start.elapsed() >= client_cfg.heartbeat_interval {
                    attempt = 0;
                }
            }
            Err(TunnelConnectError::HttpRejected { status, ref body }) => {
                tracing::warn!(status, body = %body, "control-plane rejected tunnel handshake");
            }
            Err(TunnelConnectError::Transport(ref msg)) => {
                tracing::warn!(error = %msg, attempt, "outbound tunnel connection error");
            }
        }

        if shutdown.is_cancelled() {
            break;
        }

        telemetry.inc_reconnects();
        let delay = if draining {
            let jitter: f64 = rand::thread_rng().gen_range(0.0..=1.0);
            fast_reconnect_delay(jitter)
        } else {
            let d = sample_backoff(attempt, client_cfg.max_backoff);
            attempt = attempt.saturating_add(1);
            d
        };

        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Establishes a single authenticated outbound WebSocket session and runs it until close or error.
pub async fn connect_once<H>(
    config: &AgentConfig,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    H: CommandHandler + 'static,
{
    connect_once_with_mtls(config, telemetry, handler, client_cfg, None, shutdown).await
}

#[tracing::instrument(skip(config, telemetry, handler, mtls_identity), fields(url = %config.control_plane_url))]
pub async fn connect_once_with_mtls<H>(
    config: &AgentConfig,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    mtls_identity: Option<&MtlsIdentity>,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    H: CommandHandler + 'static,
{
    let mut request = config
        .control_plane_url
        .as_str()
        .into_client_request()
        .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
    if let Some(token) = config.auth_token() {
        let auth_header = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
        request.headers_mut().insert(AUTHORIZATION, auth_header);
    }

    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_TUNNEL_FRAME_BYTES))
        .max_frame_size(Some(MAX_TUNNEL_FRAME_BYTES));

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let connect_fut = async {
        if config.control_plane_url.starts_with("wss://") {
            let rustls_cfg = crate::mtls::build_rustls_client_config(
                config.ca_cert_path.as_deref(),
                mtls_identity,
            )
            .await
            .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
            let connector = tokio_tungstenite::Connector::Rustls(Arc::new(rustls_cfg));
            tokio_tungstenite::connect_async_tls_with_config(
                request,
                Some(ws_cfg),
                true,
                Some(connector),
            )
            .await
            .map_err(|err| map_ws_connect_error(err))
        } else {
            connect_async_with_config(request, Some(ws_cfg), true)
                .await
                .map_err(|err| map_ws_connect_error(err))
        }
    };

    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    let connect_fut = async {
        let _ = mtls_identity;
        connect_async_with_config(request, Some(ws_cfg), true)
            .await
            .map_err(map_ws_connect_error)
    };

    let (ws_stream, _resp) = tokio::time::timeout(client_cfg.connect_timeout, connect_fut)
        .await
        .map_err(|_| TunnelConnectError::Transport("WebSocket connect timed out".to_owned()))??;

    telemetry.set_tunnel_connected(true);
    tracing::info!("outbound agent tunnel connected");

    let result =
        io::run_active_session(ws_stream, config, &telemetry, handler, client_cfg, shutdown).await;
    telemetry.set_tunnel_connected(false);
    result
}

fn map_ws_connect_error(err: WsError) -> TunnelConnectError {
    match err {
        WsError::Http(resp) => {
            let status = resp.status().as_u16();
            let body = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            TunnelConnectError::HttpRejected { status, body }
        }
        other => TunnelConnectError::Transport(other.to_string()),
    }
}
