//! Hardened Hyper 1.x HTTP/1.1 + HTTP/2 connection server with Slowloris timeout and TCP connection cap.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

pub const MAX_TCP_CONNECTIONS: usize = 4096;
pub const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_HTTP_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(75);
const GRACEFUL_CONN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serves `router` over `listener` using default Slowloris (`5s`), keepalive (`75s`), & connection (`4096`) bounds.
pub async fn serve_with_hardened_hyper(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    serve_with_hardened_hyper_with_keepalive(
        listener,
        router,
        shutdown,
        DEFAULT_HTTP_KEEPALIVE_TIMEOUT,
    )
    .await
}

/// Serves `router` over `listener` with configurable HTTP keep-alive timeout (`HTTP_KEEPALIVE_TIMEOUT_SECS`).
pub async fn serve_with_hardened_hyper_with_keepalive(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
    http_keepalive_timeout: Duration,
) -> anyhow::Result<()> {
    serve_with_hardened_hyper_full(
        listener,
        router,
        shutdown,
        HTTP1_HEADER_READ_TIMEOUT,
        http_keepalive_timeout,
        MAX_TCP_CONNECTIONS,
    )
    .await
}

/// Serves `router` over `listener` with configurable Slowloris `header_read_timeout` and TCP concurrency cap.
pub async fn serve_with_hardened_hyper_config(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
    header_read_timeout: Duration,
    max_connections: usize,
) -> anyhow::Result<()> {
    serve_with_hardened_hyper_full(
        listener,
        router,
        shutdown,
        header_read_timeout,
        DEFAULT_HTTP_KEEPALIVE_TIMEOUT,
        max_connections,
    )
    .await
}

/// Serves `router` over `listener` with full Hyper HTTP/1.1 + HTTP/2 keepalive and concurrency bounds.
///
/// Note on Hyper 1.x behavior: `http_builder.http1()` enables persistent connections (`.keep_alive(true)`)
/// plus `header_read_timeout(5s)` and does not expose a separate HTTP/1.1 idle keepalive timeout setter, so
/// upstream ALB idle pool timers govern HTTP/1.1 connection reuse while `.http2()` enforces explicit HTTP/2
/// `keep_alive_interval` and `keep_alive_timeout` (`http_keepalive_timeout`, default 75s).
pub async fn serve_with_hardened_hyper_full(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
    header_read_timeout: Duration,
    http_keepalive_timeout: Duration,
    max_connections: usize,
) -> anyhow::Result<()> {
    let mut http_builder = AutoBuilder::new(TokioExecutor::new());
    http_builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .keep_alive(true);
    let keepalive_interval = (http_keepalive_timeout / 3).max(Duration::from_secs(1));
    http_builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(keepalive_interval))
        .keep_alive_timeout(http_keepalive_timeout);
    let http_builder = Arc::new(http_builder);
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut active_tasks = JoinSet::new();

    loop {
        while active_tasks.try_join_next().is_some() {}

        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            res = listener.accept() => res,
        };

        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "TCP accept error; backing off briefly");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            tracing::warn!(
                max_connections,
                %peer_addr,
                "dropping TCP connection: max concurrent TCP connections reached"
            );
            drop(stream);
            continue;
        };

        let conn_router = router.clone();
        let builder = Arc::clone(&http_builder);
        let conn_shutdown = shutdown.child_token();

        active_tasks.spawn(async move {
            let _permit = permit;
            let service = service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                let svc = conn_router.clone();
                async move { svc.oneshot(req).await }
            });
            let io = TokioIo::new(stream);
            let conn = builder.serve_connection_with_upgrades(io, service);
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, %peer_addr, "HTTP connection ended");
                    }
                }
                () = conn_shutdown.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    if tokio::time::timeout(GRACEFUL_CONN_DRAIN_TIMEOUT, conn)
                        .await
                        .is_err()
                    {
                        tracing::debug!(%peer_addr, "HTTP graceful connection drain timed out");
                    }
                }
            }
        });
    }

    while let Some(joined) = active_tasks.join_next().await {
        if let Err(err) = joined {
            tracing::warn!(error = %err, "HTTP connection task panicked or cancelled");
        }
    }
    Ok(())
}
