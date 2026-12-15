//! Strictly loopback-only HTTP health and Prometheus metrics server (`127.0.0.1:9100`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use common::{NodeDiscoveredCapabilities, NodeHealthSummary, NodeMetricsSample};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MAX_HTTP_REQ_BYTES: usize = 4096;
const HTTP_CONN_TIMEOUT: Duration = Duration::from_secs(2);

/// Lock-free atomic telemetry counters and latest `/proc` snapshot exposed by `k8s-agent`.
#[derive(Debug)]
pub struct AgentTelemetryState {
    tunnel_connected: AtomicBool,
    docker_available: AtomicBool,
    swarm_active: AtomicBool,
    tunnel_reconnects_total: AtomicU64,
    dropped_logs_total: AtomicU64,
    started_at: Instant,
    metrics_tx: watch::Sender<Option<NodeMetricsSample>>,
    health_summary: RwLock<Option<NodeHealthSummary>>,
    discovered_capabilities_tx: watch::Sender<Option<NodeDiscoveredCapabilities>>,
    discovery_refresh: Arc<Notify>,
}

impl AgentTelemetryState {
    pub fn new() -> Self {
        let (metrics_tx, _metrics_rx) = watch::channel(None);
        let (discovered_capabilities_tx, _caps_rx) = watch::channel(None);
        Self {
            tunnel_connected: AtomicBool::new(false),
            docker_available: AtomicBool::new(false),
            swarm_active: AtomicBool::new(false),
            tunnel_reconnects_total: AtomicU64::new(0),
            dropped_logs_total: AtomicU64::new(0),
            started_at: Instant::now(),
            metrics_tx,
            health_summary: RwLock::new(None),
            discovered_capabilities_tx,
            discovery_refresh: Arc::new(Notify::new()),
        }
    }

    /// Publishes the latest background-probed [`NodeDiscoveredCapabilities`] snapshot.
    pub fn set_discovered_capabilities(&self, caps: Option<NodeDiscoveredCapabilities>) {
        let _prev = self.discovered_capabilities_tx.send_replace(caps);
    }

    /// Returns a clone of the latest cached [`NodeDiscoveredCapabilities`], if probed.
    pub fn discovered_capabilities(&self) -> Option<NodeDiscoveredCapabilities> {
        self.discovered_capabilities_tx.borrow().clone()
    }

    /// Subscribes to live [`NodeDiscoveredCapabilities`] updates over `tokio::sync::watch`.
    pub fn subscribe_discovered_capabilities(
        &self,
    ) -> watch::Receiver<Option<NodeDiscoveredCapabilities>> {
        self.discovered_capabilities_tx.subscribe()
    }

    /// Signals the background discovery task to re-probe immediately (e.g., after hardening or etcd repair).
    pub fn trigger_discovery_refresh(&self) {
        self.discovery_refresh.notify_one();
    }

    /// Returns the shared [`Notify`] handle awaited by the background capability discovery loop.
    pub fn discovery_refresh_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.discovery_refresh)
    }

    /// Updates the cached best-effort [`NodeHealthSummary`] read non-blockingly by heartbeat framing.
    pub fn set_health_summary(&self, summary: Option<NodeHealthSummary>) {
        let mut guard = self
            .health_summary
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = summary;
    }

    /// Returns a clone of the latest cached [`NodeHealthSummary`], if available.
    pub fn health_summary(&self) -> Option<NodeHealthSummary> {
        self.health_summary
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Overwrites the single latest `/proc` metrics snapshot without queuing unbounded backlog.
    pub fn publish_metrics_sample(&self, sample: NodeMetricsSample) {
        let _prev = self.metrics_tx.send_replace(Some(sample));
    }

    /// Subscribes to newly published `/proc` metrics snapshots over `tokio::sync::watch`.
    pub fn subscribe_metrics(&self) -> watch::Receiver<Option<NodeMetricsSample>> {
        self.metrics_tx.subscribe()
    }

    /// Returns a clone of the most recent `/proc` metrics snapshot, if any.
    pub fn latest_metrics_sample(&self) -> Option<NodeMetricsSample> {
        self.metrics_tx.borrow().clone()
    }

    pub fn set_tunnel_connected(&self, connected: bool) {
        self.tunnel_connected.store(connected, Ordering::Relaxed);
    }

    pub fn is_tunnel_connected(&self) -> bool {
        self.tunnel_connected.load(Ordering::Relaxed)
    }

    pub fn set_docker_status(&self, docker_available: bool, swarm_active: bool) {
        self.docker_available
            .store(docker_available, Ordering::Relaxed);
        self.swarm_active.store(swarm_active, Ordering::Relaxed);
    }

    pub fn docker_available(&self) -> bool {
        self.docker_available.load(Ordering::Relaxed)
    }

    pub fn swarm_active(&self) -> bool {
        self.swarm_active.load(Ordering::Relaxed)
    }

    pub fn inc_reconnects(&self) {
        self.tunnel_reconnects_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn reconnects_total(&self) -> u64 {
        self.tunnel_reconnects_total.load(Ordering::Relaxed)
    }

    pub fn inc_dropped_logs(&self, delta: u64) {
        self.dropped_logs_total.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn dropped_logs_total(&self) -> u64 {
        self.dropped_logs_total.load(Ordering::Relaxed)
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Formats Prometheus text exposition for agent tunnel, log backpressure, and RSS budget.
    pub fn render_prometheus_metrics(&self) -> String {
        let connected = u8::from(self.is_tunnel_connected());
        let reconnects = self.reconnects_total();
        let dropped = self.dropped_logs_total();
        let rss_bytes = read_process_rss_bytes();
        let uptime = self.uptime_seconds();

        format!(
            "# HELP agent_tunnel_connected Whether the outbound control-plane tunnel is connected.\n\
             # TYPE agent_tunnel_connected gauge\n\
             agent_tunnel_connected {connected}\n\
             # HELP agent_tunnel_reconnects_total Total outbound tunnel reconnection attempts.\n\
             # TYPE agent_tunnel_reconnects_total counter\n\
             agent_tunnel_reconnects_total {reconnects}\n\
             # HELP agent_dropped_logs_total Total log lines dropped due to bounded channel backpressure.\n\
             # TYPE agent_dropped_logs_total counter\n\
             agent_dropped_logs_total {dropped}\n\
             # HELP agent_rss_bytes Resident set size of k8s-agent in bytes.\n\
             # TYPE agent_rss_bytes gauge\n\
             agent_rss_bytes {rss_bytes}\n\
             # HELP agent_uptime_seconds Edge agent process uptime in seconds.\n\
             # TYPE agent_uptime_seconds gauge\n\
             agent_uptime_seconds {uptime}\n"
        )
    }
}

impl Default for AgentTelemetryState {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads resident set size (`VmRSS`) on Linux from `/proc/self/status`; returns `0` on non-Linux hosts.
pub fn read_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/self/status") {
            return parse_proc_status_vmrss_bytes(&content);
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_vmrss_bytes(status: &str) -> u64 {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[derive(Serialize)]
struct AgentHealthzPayload {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    tunnel_connected: bool,
}

/// Executes `k8s-agent --healthcheck` against the configured loopback `/healthz` endpoint.
pub async fn run_healthcheck_cli() -> anyhow::Result<()> {
    let addr = crate::config::parse_healthcheck_bind_from_env()
        .context("parsing AGENT_HEALTH_BIND for --healthcheck")?;
    run_healthcheck_cli_with_addr(addr).await
}

/// Probes `GET /healthz` over TCP on `addr` with a 2s timeout, verifying HTTP `200`.
pub async fn run_healthcheck_cli_with_addr(addr: SocketAddr) -> anyhow::Result<()> {
    ensure!(
        addr.ip().is_loopback(),
        "refusing non-loopback healthcheck target: {addr}"
    );
    tokio::time::timeout(HTTP_CONN_TIMEOUT, probe_loopback_healthz(addr))
        .await
        .with_context(|| format!("healthcheck GET http://{addr}/healthz timed out"))?
}

async fn probe_loopback_healthz(addr: SocketAddr) -> anyhow::Result<()> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to agent health endpoint {addr}"))?;
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .context("writing /healthz healthcheck request")?;
    stream
        .flush()
        .await
        .context("flushing /healthz healthcheck request")?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .context("reading /healthz healthcheck response")?;
        if n == 0 {
            break;
        }
        let take = n.min(MAX_HTTP_REQ_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&chunk[..take]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HTTP_REQ_BYTES {
            break;
        }
    }

    let resp = String::from_utf8_lossy(&buf);
    let status_line = resp
        .lines()
        .next()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .context("empty HTTP response from /healthz")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_code = parts.next().unwrap_or("");
    ensure!(
        version.starts_with("HTTP/1.") && status_code == "200",
        "GET http://{addr}/healthz returned unexpected status '{status_line}'"
    );
    Ok(())
}

/// Binds the strictly loopback HTTP health server (`127.0.0.1:9100` or `127.0.0.1:0` in tests).
pub async fn bind_health_server(
    bind_addr: SocketAddr,
    telemetry: Arc<AgentTelemetryState>,
    shutdown: CancellationToken,
) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    ensure!(
        bind_addr.ip().is_loopback(),
        "refusing non-loopback agent health bind address: {bind_addr}"
    );

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("binding agent loopback health endpoint on {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("reading bound loopback health socket address")?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("agent loopback health server shutting down");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let tel = telemetry.clone();
                            tokio::spawn(async move {
                                match tokio::time::timeout(HTTP_CONN_TIMEOUT, handle_http_conn(stream, tel)).await {
                                    Ok(Ok(())) => {}
                                    Ok(Err(err)) => {
                                        tracing::debug!(error = %err, "loopback health connection error");
                                    }
                                    Err(_) => {
                                        tracing::debug!("loopback health connection timed out");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "loopback health accept failed");
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, handle))
}

async fn handle_http_conn(
    mut stream: TcpStream,
    telemetry: Arc<AgentTelemetryState>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let take = n.min(MAX_HTTP_REQ_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&chunk[..take]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HTTP_REQ_BYTES {
            break;
        }
    }

    let req_text = String::from_utf8_lossy(&buf);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    let (status_line, content_type, body) = match (method, path) {
        ("GET", "/healthz") => {
            let payload = AgentHealthzPayload {
                status: "ok",
                service: "k8s-agent",
                version: env!("CARGO_PKG_VERSION"),
                tunnel_connected: telemetry.is_tunnel_connected(),
            };
            let json = serde_json::to_string(&payload)
                .unwrap_or_else(|_| "{\"status\":\"ok\"}".to_owned());
            ("200 OK", "application/json", json)
        }
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            telemetry.render_prometheus_metrics(),
        ),
        ("GET", _) => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_owned(),
        ),
        _ => (
            "405 Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}".to_owned(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_status_vmrss_safely() {
        let sample = "Name:\tk8s-agent\nVmRSS:\t   11240 kB\nThreads:\t2\n";
        assert_eq!(parse_proc_status_vmrss_bytes(sample), 11_240 * 1024);
        assert_eq!(parse_proc_status_vmrss_bytes("Name:\tx\n"), 0);
    }

    #[tokio::test]
    async fn loopback_health_server_rejects_non_loopback_and_serves_healthz_and_metrics() {
        let telemetry = Arc::new(AgentTelemetryState::new());
        telemetry.set_tunnel_connected(true);
        telemetry.inc_reconnects();
        telemetry.inc_dropped_logs(7);

        let shutdown = CancellationToken::new();
        let bad = SocketAddr::from(([0, 0, 0, 0], 9100));
        assert!(
            bind_health_server(bad, telemetry.clone(), shutdown.clone())
                .await
                .is_err()
        );

        let (addr, handle) = bind_health_server(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            telemetry,
            shutdown.clone(),
        )
        .await
        .unwrap();
        assert!(addr.ip().is_loopback());

        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK"));
        assert!(resp1.contains("\"service\":\"k8s-agent\""));
        assert!(resp1.contains("\"tunnel_connected\":true"));

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"));
        assert!(resp2.contains("agent_tunnel_connected 1"));
        assert!(resp2.contains("agent_tunnel_reconnects_total 1"));
        assert!(resp2.contains("agent_dropped_logs_total 7"));
        assert!(resp2.contains("agent_rss_bytes "));

        assert!(run_healthcheck_cli_with_addr(addr).await.is_ok());

        shutdown.cancel();
        handle.await.unwrap();

        assert!(run_healthcheck_cli_with_addr(addr).await.is_err());

        // Non-200 status and non-loopback target must both fail cleanly.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await {
                let mut tmp = [0u8; 256];
                let _ = conn.read(&mut tmp).await;
                let _ = conn
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        assert!(run_healthcheck_cli_with_addr(err_addr).await.is_err());
        let _ = srv.await;
        assert!(
            run_healthcheck_cli_with_addr(SocketAddr::from(([0, 0, 0, 0], 9100)))
                .await
                .is_err()
        );
    }
}
