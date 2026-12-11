//! Real loopback HTTP/1.1, TCP, and Container readiness prober for blue-green zero-downtime deployments.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use common::HealthcheckKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

#[cfg(any(unix, test, feature = "test-support"))]
use crate::config::git_deploy::HEALTHCHECK_CONTAINER_STABLE_WINDOW;
use crate::config::git_deploy::{HEALTHCHECK_POLL_INTERVAL, HEALTHCHECK_PROBE_IO_TIMEOUT};

const MAX_HTTP_STATUS_HEAD_BYTES: usize = 1024;

/// Parameters controlling a candidate container readiness probe.
#[derive(Debug, Clone, Copy)]
pub struct ReadinessProbeSpec<'a> {
    pub kind: HealthcheckKind,
    pub host_port: Option<u16>,
    pub path: &'a str,
    pub timeout: Duration,
}

/// Failure modes returned by [`probe_endpoint_readiness`] / [`probe_container_readiness`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadinessProbeError {
    #[error("readiness probe cancelled")]
    Cancelled,
    #[error("candidate container exited prematurely (status={status}, exit_code={exit_code:?})")]
    ContainerExited {
        status: String,
        exit_code: Option<i64>,
    },
    #[error("readiness probe timed out: {last_error}")]
    TimedOut { last_error: String },
    #[error("readiness probe configuration invalid: {0}")]
    InvalidConfig(String),
}

/// Performs a single real HTTP/1.1 `GET <path>` probe against loopback `127.0.0.1:<port>` (0 extra crates).
/// Returns `Ok(status_code)` ONLY when the upstream replies with HTTP `200..=399`.
pub async fn probe_http_once(port: u16, path: &str, io_timeout: Duration) -> Result<u16, String> {
    common::validate_healthcheck_path(path)
        .map_err(|err| format!("invalid healthcheck path: {err}"))?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = tokio::time::timeout(io_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("HTTP connect timed out on port {port}"))?
        .map_err(|err| format!("HTTP connect failed on port {port}: {err}"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: k8sagents-probe/1\r\nConnection: close\r\n\r\n",
        Ipv4Addr::LOCALHOST
    );
    tokio::time::timeout(io_timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| format!("HTTP write timed out on port {port}"))?
        .map_err(|err| format!("HTTP write failed on port {port}: {err}"))?;

    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    let read_fut = async {
        while buf.len() < MAX_HTTP_STATUS_HEAD_BYTES {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_HTTP_STATUS_HEAD_BYTES - buf.len());
            buf.extend_from_slice(&tmp[..take]);
            if buf.windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::time::timeout(io_timeout, read_fut)
        .await
        .map_err(|_| format!("HTTP read timed out on port {port}"))?
        .map_err(|err| format!("HTTP read failed on port {port}: {err}"))?;

    let status_line = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let code = parse_http_status_code(&status_line)
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;
    if (200..=399).contains(&code) {
        Ok(code)
    } else {
        Err(format!("HTTP {code} on {path}"))
    }
}

/// Performs a single real TCP connect readiness check against loopback `127.0.0.1:<port>`.
pub async fn probe_tcp_once(port: u16, io_timeout: Duration) -> Result<(), String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    tokio::time::timeout(io_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("TCP connect timed out on port {port}"))?
        .map_err(|err| format!("TCP connect failed on port {port}: {err}"))?;
    Ok(())
}

/// Polls loopback `127.0.0.1:<port>` using `Http` or `Tcp` every `500ms` until ready, timed out, or cancelled.
pub async fn probe_endpoint_readiness(
    kind: HealthcheckKind,
    port: u16,
    path: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), ReadinessProbeError> {
    let deadline = Instant::now() + timeout;
    let mut last_error = "probe did not complete".to_owned();

    loop {
        if cancel.is_cancelled() {
            return Err(ReadinessProbeError::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ReadinessProbeError::TimedOut { last_error });
        }
        let io_budget = rem.min(HEALTHCHECK_PROBE_IO_TIMEOUT);
        let attempt = match kind {
            HealthcheckKind::Http => tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
                res = probe_http_once(port, path, io_budget) => res.map(|_| ()),
            },
            HealthcheckKind::Tcp => tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
                res = probe_tcp_once(port, io_budget) => res,
            },
            HealthcheckKind::Container => {
                return Err(ReadinessProbeError::InvalidConfig(
                    "Container readiness probe requires Docker inspection".to_owned(),
                ));
            }
        };
        match attempt {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_error = err;
            }
        }
        let sleep_dur = deadline
            .saturating_duration_since(Instant::now())
            .min(HEALTHCHECK_POLL_INTERVAL);
        if sleep_dur.is_zero() {
            return Err(ReadinessProbeError::TimedOut { last_error });
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
            () = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

/// Probes candidate container readiness via HTTP (`200..=399`), TCP connect, or `>= 2s` stable running inspection.
#[cfg(any(unix, test, feature = "test-support"))]
pub async fn probe_container_readiness(
    docker: &bollard::Docker,
    container_id: &str,
    spec: ReadinessProbeSpec<'_>,
    cancel: &CancellationToken,
) -> Result<(), ReadinessProbeError> {
    let deadline = Instant::now() + spec.timeout;

    if spec.kind == HealthcheckKind::Container {
        let stable_target = HEALTHCHECK_CONTAINER_STABLE_WINDOW.min(spec.timeout);
        let stable_started = Instant::now();
        loop {
            if cancel.is_cancelled() {
                return Err(ReadinessProbeError::Cancelled);
            }
            check_container_alive(docker, container_id).await?;
            if stable_started.elapsed() >= stable_target {
                return Ok(());
            }
            let sleep_dur = stable_target
                .saturating_sub(stable_started.elapsed())
                .min(HEALTHCHECK_POLL_INTERVAL);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
                () = tokio::time::sleep(sleep_dur) => {}
            }
        }
    }

    let Some(port) = spec.host_port.filter(|&p| p > 0) else {
        return Err(ReadinessProbeError::InvalidConfig(format!(
            "{} readiness probe requires an allocated ephemeral host port",
            spec.kind
        )));
    };

    let mut last_error = "readiness probe did not pass".to_owned();
    loop {
        if cancel.is_cancelled() {
            return Err(ReadinessProbeError::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ReadinessProbeError::TimedOut { last_error });
        }
        let io_budget = rem.min(HEALTHCHECK_PROBE_IO_TIMEOUT);
        let attempt = match spec.kind {
            HealthcheckKind::Http => tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
                res = probe_http_once(port, spec.path, io_budget) => res.map(|_| ()),
            },
            HealthcheckKind::Tcp => tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
                res = probe_tcp_once(port, io_budget) => res,
            },
            HealthcheckKind::Container => Ok(()),
        };
        match attempt {
            Ok(()) => {
                check_container_alive(docker, container_id).await?;
                return Ok(());
            }
            Err(err) => {
                last_error = err;
                check_container_alive(docker, container_id).await?;
            }
        }
        let sleep_dur = deadline
            .saturating_duration_since(Instant::now())
            .min(HEALTHCHECK_POLL_INTERVAL);
        if sleep_dur.is_zero() {
            return Err(ReadinessProbeError::TimedOut { last_error });
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ReadinessProbeError::Cancelled),
            () = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn check_container_alive(
    docker: &bollard::Docker,
    container_id: &str,
) -> Result<(), ReadinessProbeError> {
    use bollard::models::ContainerStateStatusEnum;

    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    let info =
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(container_id, None))
            .await
        {
            Ok(Ok(info)) => info,
            Ok(Err(err)) => {
                return Err(ReadinessProbeError::ContainerExited {
                    status: format!("inspect_error: {err}"),
                    exit_code: None,
                });
            }
            Err(_) => {
                return Err(ReadinessProbeError::TimedOut {
                    last_error: "docker inspect_container timed out during readiness probe"
                        .to_owned(),
                });
            }
        };
    if let Some(st) = info.state {
        let unhealthy = st.running == Some(false)
            || st.dead == Some(true)
            || st.oom_killed == Some(true)
            || st.restarting == Some(true)
            || matches!(
                st.status,
                Some(ContainerStateStatusEnum::EXITED | ContainerStateStatusEnum::DEAD)
            );
        if unhealthy {
            let status_label = st
                .status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "exited".to_owned());
            return Err(ReadinessProbeError::ContainerExited {
                status: status_label,
                exit_code: st.exit_code,
            });
        }
    }
    Ok(())
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_ascii_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn probe_http_passes_200_and_rejects_503_and_respects_cancel() {
        let ok_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = ok_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let cancel = CancellationToken::new();
        assert!(
            probe_endpoint_readiness(
                HealthcheckKind::Http,
                ok_port,
                "/healthz",
                Duration::from_secs(3),
                &cancel
            )
            .await
            .is_ok()
        );
        assert!(
            probe_endpoint_readiness(
                HealthcheckKind::Tcp,
                ok_port,
                "/healthz",
                Duration::from_secs(3),
                &cancel
            )
            .await
            .is_ok()
        );

        let fail_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let fail_port = fail_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = fail_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let err = probe_endpoint_readiness(
            HealthcheckKind::Http,
            fail_port,
            "/healthz",
            Duration::from_millis(700),
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ReadinessProbeError::TimedOut { ref last_error } if last_error.contains("503"))
        );

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        assert_eq!(
            probe_endpoint_readiness(
                HealthcheckKind::Http,
                fail_port,
                "/healthz",
                Duration::from_secs(5),
                &pre_cancel
            )
            .await,
            Err(ReadinessProbeError::Cancelled)
        );
    }
}
