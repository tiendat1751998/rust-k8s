//! Hardened Hyper 1.x HTTP/1.1 + HTTP/2 connection server with Slowloris timeout and TCP connection cap.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

/// Verified client leaf X.509 DER extracted directly from a `tokio_rustls` mTLS socket.
#[derive(Clone, Debug)]
pub struct DirectMtlsPeerCert(pub Vec<u8>);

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
    let http_builder = build_http_auto_builder(header_read_timeout, http_keepalive_timeout);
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
        active_tasks.spawn(serve_accepted_io(
            stream,
            peer_addr,
            None,
            conn_router,
            builder,
            conn_shutdown,
            permit,
        ));
    }

    drain_active_connections(&mut active_tasks).await;
    Ok(())
}

/// Builds a `tokio_rustls::TlsAcceptor` requiring and verifying client certs against `client_ca_pem`.
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub fn build_rustls_mtls_acceptor(
    server_cert_pem: &str,
    server_key_pem: &str,
    client_ca_pem: &str,
) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    use anyhow::Context as _;
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::CertificateDer;

    let cert_chain: Vec<CertificateDer<'static>> =
        decode_pem_blocks(server_cert_pem, "CERTIFICATE")?
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = decode_private_key_der(server_key_pem)?;

    let mut client_roots = RootCertStore::empty();
    for der in decode_pem_blocks(client_ca_pem, "CERTIFICATE")? {
        client_roots
            .add(CertificateDer::from(der))
            .context("adding client CA root cert")?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .context("building WebPkiClientVerifier")?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring TLS protocol versions")?
    .with_client_cert_verifier(verifier)
    .with_single_cert(cert_chain, key)
    .context("configuring TLS server certificate")?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn decode_private_key_der(
    server_key_pem: &str,
) -> anyhow::Result<rustls_pki_types::PrivateKeyDer<'static>> {
    use rustls_pki_types::{
        PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };

    if let Ok(mut blocks) = decode_pem_blocks(server_key_pem, "PRIVATE KEY")
        && let Some(der) = blocks.pop()
    {
        return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
    }
    if let Ok(mut blocks) = decode_pem_blocks(server_key_pem, "EC PRIVATE KEY")
        && let Some(der) = blocks.pop()
    {
        return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
    }
    if let Ok(mut blocks) = decode_pem_blocks(server_key_pem, "RSA PRIVATE KEY")
        && let Some(der) = blocks.pop()
    {
        return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
    }
    anyhow::bail!(
        "server private key PEM missing PRIVATE KEY, EC PRIVATE KEY, or RSA PRIVATE KEY block"
    )
}

/// Optionally binds and spawns the dedicated direct-mTLS agent HTTP/WS listener when configured.
pub async fn bind_and_spawn_optional_agent_mtls_listener(
    config: &crate::config::AppConfig,
    router: Router,
    shutdown: &CancellationToken,
) -> anyhow::Result<Option<tokio::task::JoinHandle<anyhow::Result<()>>>> {
    let Some(bind_addr) = config.agent_pki.mtls_bind_addr else {
        return Ok(None);
    };
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    {
        let _unused = (bind_addr, router, shutdown);
        anyhow::bail!("AGENT_MTLS_BIND_ADDR is not supported on windows-gnu targets");
    }
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        use anyhow::Context as _;
        use secrecy::ExposeSecret as _;

        let srv_cert = config
            .agent_pki
            .mtls_server_cert_pem
            .as_deref()
            .context("AGENT_MTLS_SERVER_CERT_PATH missing")?;
        let srv_key = config
            .agent_pki
            .mtls_server_key_pem
            .as_ref()
            .context("AGENT_MTLS_SERVER_KEY_PATH missing")?;
        let ca_cert = config
            .agent_pki
            .ca_cert_pem
            .as_deref()
            .context("AGENT_CA_CERT_(PEM|PATH) required for AGENT_MTLS_BIND_ADDR")?;

        let acceptor = build_rustls_mtls_acceptor(srv_cert, srv_key.expose_secret(), ca_cert)?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("binding direct mTLS agent listener on {bind_addr}"))?;
        let local_addr = listener.local_addr().unwrap_or(bind_addr);
        tracing::info!(addr = %local_addr, "direct agent mTLS TLS listener listening");

        let keepalive = config.ha.http_keepalive_timeout;
        let tok = shutdown.child_token();
        Ok(Some(tokio::spawn(async move {
            serve_with_hardened_hyper_tls(
                listener,
                acceptor,
                router,
                tok,
                HTTP1_HEADER_READ_TIMEOUT,
                keepalive,
                MAX_TCP_CONNECTIONS,
            )
            .await
            .context("control-plane direct mTLS HTTP server exited with error")
        })))
    }
}

/// Serves `router` over `listener` terminating direct mTLS via `acceptor` and attaching [`DirectMtlsPeerCert`].
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub async fn serve_with_hardened_hyper_tls(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    router: Router,
    shutdown: CancellationToken,
    header_read_timeout: Duration,
    http_keepalive_timeout: Duration,
    max_connections: usize,
) -> anyhow::Result<()> {
    let http_builder = Arc::new(build_http_auto_builder(
        header_read_timeout,
        http_keepalive_timeout,
    ));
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
            tracing::warn!(max_connections, %peer_addr, "dropping TLS connection: cap reached");
            drop(stream);
            continue;
        };

        let conn_acceptor = acceptor.clone();
        let conn_router = router.clone();
        let builder = Arc::clone(&http_builder);
        let conn_shutdown = shutdown.child_token();

        active_tasks.spawn(async move {
            let tls_res = tokio::select! {
                biased;
                () = conn_shutdown.cancelled() => return,
                res = tokio::time::timeout(header_read_timeout, conn_acceptor.accept(stream)) => res,
            };
            let tls_stream = match tls_res {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, %peer_addr, "direct mTLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer_addr, "direct mTLS handshake timed out");
                    return;
                }
            };
            let peer_cert = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|der| DirectMtlsPeerCert(der.as_ref().to_vec()));
            serve_accepted_io(
                tls_stream,
                peer_addr,
                peer_cert,
                conn_router,
                builder,
                conn_shutdown,
                permit,
            )
            .await;
        });
    }

    drain_active_connections(&mut active_tasks).await;
    Ok(())
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn decode_pem_blocks(pem: &str, label: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    use base64::Engine as _;

    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            in_block = true;
            b64.clear();
        } else if trimmed == end && in_block {
            in_block = false;
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|err| anyhow::anyhow!("invalid base64 in {label} PEM: {err}"))?;
            blocks.push(der);
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    anyhow::ensure!(!blocks.is_empty(), "PEM missing '{begin}' block");
    Ok(blocks)
}

fn build_http_auto_builder(
    header_read_timeout: Duration,
    http_keepalive_timeout: Duration,
) -> AutoBuilder<TokioExecutor> {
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
    http_builder
}

async fn serve_accepted_io<IO>(
    stream: IO,
    peer_addr: SocketAddr,
    peer_cert: Option<DirectMtlsPeerCert>,
    conn_router: Router,
    builder: Arc<AutoBuilder<TokioExecutor>>,
    conn_shutdown: CancellationToken,
    permit: OwnedSemaphorePermit,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _permit = permit;
    let service = service_fn(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer_addr));
        if let Some(ref cert) = peer_cert {
            req.extensions_mut().insert(cert.clone());
        }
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
}

async fn drain_active_connections(active_tasks: &mut JoinSet<()>) {
    while let Some(joined) = active_tasks.join_next().await {
        if let Err(err) = joined {
            tracing::warn!(error = %err, "HTTP connection task panicked or cancelled");
        }
    }
}
