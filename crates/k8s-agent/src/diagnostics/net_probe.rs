//! Bounded zero-SSH active network diagnostics (`DNS`, `TCP`, `HTTP`, `TLS`) with strict SSRF & port-9100 protection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    AgentResponse, ErrorCode, InStreamRedactor, IpCidr, MAX_NET_PROBE_BODY_SNIPPET_BYTES,
    MAX_NET_PROBE_RESOLVED_IPS, NetProbeHttpMethod, NetProbeKind, NetProbeRequest, NetProbeResult,
    is_blocked_domain, is_ssrf_blocked_ip,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use url::Url;

use crate::config::DEFAULT_HEALTH_PORT;
use crate::config::sysops::{
    NET_PROBE_BANNER_READ_TIMEOUT, NET_PROBE_MAX_TIMEOUT_MS, NET_PROBE_MIN_TIMEOUT_MS,
};
use crate::sysops::truncate_utf8_bytes;

const MAX_TCP_BANNER_BYTES: usize = 512;
const MAX_PROBE_ERROR_BYTES: usize = 1_024;
const DEFAULT_DNS_LOOKUP_PORT: u16 = 80;
const DEFAULT_TLS_PORT: u16 = 443;

const RFC1918_CIDRS: [IpCidr; 3] = [
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 8,
    },
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
        prefix_len: 12,
    },
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
        prefix_len: 16,
    },
];

/// Execution context for bounded node-side network probes.
pub(super) struct NetProbeContext<'a> {
    pub sem: &'a Arc<Semaphore>,
    pub agent_metrics_port: u16,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback_for_test: bool,
}

/// Executes a bounded active diagnostic probe (`DNS`, `TCP`, `HTTP`, `TLS`) from the edge agent.
pub(super) async fn run_node_net_probe(
    ctx: &NetProbeContext<'_>,
    req: NetProbeRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    let Ok(_permit) = Arc::clone(ctx.sem).try_acquire_owned() else {
        return AgentResponse::Error {
            code: ErrorCode::RateLimited,
            message: "network probe concurrency limit reached; retry shortly".to_owned(),
        };
    };

    let clamped_ms =
        u64::from(req.timeout_ms).clamp(NET_PROBE_MIN_TIMEOUT_MS, NET_PROBE_MAX_TIMEOUT_MS);
    let timeout = Duration::from_millis(clamped_ms);
    let started = Instant::now();
    let deadline = started + timeout;

    let (host, port, parsed_url) = match extract_host_and_port(&req) {
        Ok(parts) => parts,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };

    if is_probe_domain_blocked(&host) {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!("network probe target host `{host}` is blocked by SSRF policy"),
        };
    }

    let resolved_ips = match resolve_and_validate_ips(
        ctx,
        &host,
        port,
        req.allow_private_targets,
        remaining_until(deadline),
    )
    .await
    {
        Ok(ips) => ips,
        Err(ResolveOutcome::PolicyBlocked(msg)) => {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: msg,
            };
        }
        Err(ResolveOutcome::LookupFailed(msg)) => {
            return finish_probe_result(NetProbeResult {
                probe_kind: req.probe_kind,
                target: req.target,
                ok: false,
                latency_ms: elapsed_ms(started),
                resolved_ips: Vec::new(),
                http_status: None,
                tls_subject: None,
                tls_issuer: None,
                tls_not_after: None,
                tls_days_remaining: None,
                tls_protocol: None,
                body_snippet: None,
                error: Some(scrub_error(&msg)),
            });
        }
    };

    let resolved_strings: Vec<String> = resolved_ips
        .iter()
        .take(MAX_NET_PROBE_RESOLVED_IPS)
        .map(ToString::to_string)
        .collect();

    let result = match req.probe_kind {
        NetProbeKind::Dns => NetProbeResult {
            probe_kind: NetProbeKind::Dns,
            target: req.target,
            ok: !resolved_strings.is_empty(),
            latency_ms: elapsed_ms(started),
            resolved_ips: resolved_strings,
            http_status: None,
            tls_subject: None,
            tls_issuer: None,
            tls_not_after: None,
            tls_days_remaining: None,
            tls_protocol: None,
            body_snippet: None,
            error: None,
        },
        NetProbeKind::Tcp => {
            probe_tcp(
                &req.target,
                &resolved_ips,
                &resolved_strings,
                port,
                started,
                deadline,
            )
            .await
        }
        NetProbeKind::Http => {
            let Some(url) = parsed_url else {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "missing parsed URL for http probe".to_owned(),
                };
            };
            probe_http(
                &req.target,
                &host,
                url,
                req.http_method.unwrap_or_default(),
                &resolved_ips,
                &resolved_strings,
                port,
                started,
                deadline,
            )
            .await
        }
        NetProbeKind::Tls => {
            probe_tls(
                &req.target,
                &host,
                &resolved_ips,
                &resolved_strings,
                port,
                started,
                deadline,
            )
            .await
        }
    };

    finish_probe_result(result)
}

fn finish_probe_result(result: NetProbeResult) -> AgentResponse {
    if let Err(err) = result.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("net probe result failed validation: {err}"),
        };
    }
    AgentResponse::NodeNetProbeResult(result)
}

fn extract_host_and_port(
    req: &NetProbeRequest,
) -> Result<(String, u16, Option<Url>), (ErrorCode, String)> {
    match req.probe_kind {
        NetProbeKind::Http => {
            let parsed = Url::parse(&req.target)
                .map_err(|err| (ErrorCode::InvalidInput, format!("invalid HTTP URL: {err}")))?;
            let raw_host = parsed.host_str().ok_or_else(|| {
                (
                    ErrorCode::InvalidInput,
                    "HTTP probe target missing host".to_owned(),
                )
            })?;
            let host = unbracket_host(raw_host).to_owned();
            if parsed.port() == Some(0) {
                return Err((
                    ErrorCode::InvalidInput,
                    "http net probe URL port must be between 1 and 65535".to_owned(),
                ));
            }
            let port = parsed
                .port_or_known_default()
                .unwrap_or(DEFAULT_DNS_LOOKUP_PORT);
            if port == 0 {
                return Err((
                    ErrorCode::InvalidInput,
                    "http net probe URL port must be between 1 and 65535".to_owned(),
                ));
            }
            if let Some(req_port) = req.port
                && req_port != port
            {
                return Err((
                    ErrorCode::InvalidInput,
                    format!(
                        "http probe explicit port ({req_port}) conflicts with URL port ({port})"
                    ),
                ));
            }
            Ok((host, port, Some(parsed)))
        }
        NetProbeKind::Tcp => {
            let port = req.port.ok_or_else(|| {
                (
                    ErrorCode::InvalidInput,
                    "tcp probe requires an explicit port".to_owned(),
                )
            })?;
            Ok((unbracket_host(&req.target).to_owned(), port, None))
        }
        NetProbeKind::Tls => {
            let port = req.port.unwrap_or(DEFAULT_TLS_PORT);
            Ok((unbracket_host(&req.target).to_owned(), port, None))
        }
        NetProbeKind::Dns => {
            let port = req.port.unwrap_or(DEFAULT_DNS_LOOKUP_PORT);
            Ok((unbracket_host(&req.target).to_owned(), port, None))
        }
    }
}

fn unbracket_host(raw: &str) -> &str {
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

fn is_probe_domain_blocked(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    is_blocked_domain(&lower)
        || lower == "metadata.goog"
        || lower.ends_with(".metadata.goog")
        || lower == "instance-data"
}

enum ResolveOutcome {
    PolicyBlocked(String),
    LookupFailed(String),
}

async fn resolve_and_validate_ips(
    ctx: &NetProbeContext<'_>,
    host: &str,
    port: u16,
    allow_private_targets: bool,
    remaining: Duration,
) -> Result<Vec<IpAddr>, ResolveOutcome> {
    let mut ips: Vec<IpAddr> = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        ips.push(ip);
    } else {
        if remaining.is_zero() {
            return Err(ResolveOutcome::LookupFailed(
                "DNS lookup timed out before starting".to_owned(),
            ));
        }
        let looked_up = tokio::time::timeout(remaining, lookup_host((host, port)))
            .await
            .map_err(|_| {
                ResolveOutcome::LookupFailed(format!("DNS lookup timed out for `{host}`"))
            })?
            .map_err(|err| {
                ResolveOutcome::LookupFailed(format!("DNS lookup failed for `{host}`: {err}"))
            })?;
        for addr in looked_up {
            let ip = addr.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
            if ips.len() >= MAX_NET_PROBE_RESOLVED_IPS {
                break;
            }
        }
        if ips.is_empty() {
            return Err(ResolveOutcome::LookupFailed(format!(
                "DNS lookup returned zero addresses for `{host}`"
            )));
        }
    }

    for &ip in &ips {
        validate_probe_ip_and_port(ctx, ip, port, allow_private_targets)
            .map_err(ResolveOutcome::PolicyBlocked)?;
    }

    Ok(ips)
}

fn validate_probe_ip_and_port(
    ctx: &NetProbeContext<'_>,
    ip: IpAddr,
    port: u16,
    allow_private_targets: bool,
) -> Result<(), String> {
    if is_blocked_agent_metrics_target(ip, port, ctx.agent_metrics_port) {
        return Err(format!(
            "network probe target {ip}:{port} is blocked (agent metrics port protection)"
        ));
    }

    let allowed_private: &[IpCidr] = if allow_private_targets {
        &RFC1918_CIDRS
    } else {
        &[]
    };

    #[cfg(any(test, feature = "test-support"))]
    let blocked = if ctx.allow_loopback_for_test {
        common::is_ssrf_blocked_ip_allowing_loopback_for_test(ip, allowed_private)
    } else {
        is_ssrf_blocked_ip(ip, allowed_private)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let blocked = is_ssrf_blocked_ip(ip, allowed_private);

    if blocked {
        return Err(format!(
            "network probe target IP {ip} is blocked by SSRF policy"
        ));
    }
    Ok(())
}

fn is_blocked_agent_metrics_target(ip: IpAddr, port: u16, agent_metrics_port: u16) -> bool {
    if port != DEFAULT_HEALTH_PORT && port != agent_metrics_port {
        return false;
    }
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    if normalized.is_loopback() || normalized.is_unspecified() {
        return true;
    }
    if let IpAddr::V4(v4) = normalized
        && v4.is_private()
    {
        return true;
    }
    std::net::UdpSocket::bind(SocketAddr::new(normalized, 0)).is_ok()
}

async fn probe_tcp(
    target: &str,
    resolved_ips: &[IpAddr],
    resolved_strings: &[String],
    port: u16,
    started: Instant,
    deadline: Instant,
) -> NetProbeResult {
    let mut last_err = String::new();
    for &ip in resolved_ips {
        let rem = remaining_until(deadline);
        if rem.is_zero() {
            last_err = "TCP connect timed out".to_owned();
            break;
        }
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout(rem, TcpStream::connect(addr)).await {
            Ok(Ok(mut stream)) => {
                let banner_rem = remaining_until(deadline).min(NET_PROBE_BANNER_READ_TIMEOUT);
                let banner = read_optional_tcp_banner(&mut stream, banner_rem).await;
                return NetProbeResult {
                    probe_kind: NetProbeKind::Tcp,
                    target: target.to_owned(),
                    ok: true,
                    latency_ms: elapsed_ms(started),
                    resolved_ips: resolved_strings.to_vec(),
                    http_status: None,
                    tls_subject: None,
                    tls_issuer: None,
                    tls_not_after: None,
                    tls_days_remaining: None,
                    tls_protocol: None,
                    body_snippet: banner,
                    error: None,
                };
            }
            Ok(Err(err)) => {
                last_err = format!("TCP connect to {addr} failed: {err}");
            }
            Err(_) => {
                last_err = format!("TCP connect to {addr} timed out");
                break;
            }
        }
    }

    NetProbeResult {
        probe_kind: NetProbeKind::Tcp,
        target: target.to_owned(),
        ok: false,
        latency_ms: elapsed_ms(started),
        resolved_ips: resolved_strings.to_vec(),
        http_status: None,
        tls_subject: None,
        tls_issuer: None,
        tls_not_after: None,
        tls_days_remaining: None,
        tls_protocol: None,
        body_snippet: None,
        error: Some(scrub_error(&last_err)),
    }
}

async fn read_optional_tcp_banner(stream: &mut TcpStream, timeout: Duration) -> Option<String> {
    if timeout.is_zero() {
        return None;
    }
    let mut buf = [0u8; MAX_TCP_BANNER_BYTES];
    match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let raw = String::from_utf8_lossy(&buf[..n]).replace('\0', "");
            let scrubbed = scrub_body_snippet(&raw);
            if scrubbed.is_empty() {
                None
            } else {
                Some(scrubbed)
            }
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_http(
    target: &str,
    host: &str,
    url: Url,
    method: NetProbeHttpMethod,
    resolved_ips: &[IpAddr],
    resolved_strings: &[String],
    port: u16,
    started: Instant,
    deadline: Instant,
) -> NetProbeResult {
    let rem = remaining_until(deadline);
    if rem.is_zero() {
        return failed_probe(
            NetProbeKind::Http,
            target,
            resolved_strings,
            started,
            "HTTP probe timed out before connect",
        );
    }

    let pinned_addrs: Vec<SocketAddr> = resolved_ips
        .iter()
        .map(|&ip| SocketAddr::new(ip, port))
        .collect();

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(rem)
        .timeout(rem);
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(host, &pinned_addrs);
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => {
            return failed_probe(
                NetProbeKind::Http,
                target,
                resolved_strings,
                started,
                &format!("failed to build HTTP probe client: {err}"),
            );
        }
    };

    let req_builder = match method {
        NetProbeHttpMethod::Get => client.get(url),
        NetProbeHttpMethod::Head => client.head(url),
    };

    let send_rem = remaining_until(deadline);
    let mut response = match tokio::time::timeout(send_rem, req_builder.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            return failed_probe(
                NetProbeKind::Http,
                target,
                resolved_strings,
                started,
                &format!("HTTP request failed: {err}"),
            );
        }
        Err(_) => {
            return failed_probe(
                NetProbeKind::Http,
                target,
                resolved_strings,
                started,
                "HTTP request timed out",
            );
        }
    };

    let status = response.status();
    let status_u16 = status.as_u16();
    let snippet = if method == NetProbeHttpMethod::Head {
        let line = status
            .canonical_reason()
            .map(|r| format!("{status_u16} {r}"))
            .unwrap_or_else(|| status_u16.to_string());
        Some(scrub_body_snippet(&line))
    } else {
        read_bounded_http_body(&mut response, deadline).await
    };

    NetProbeResult {
        probe_kind: NetProbeKind::Http,
        target: target.to_owned(),
        ok: true,
        latency_ms: elapsed_ms(started),
        resolved_ips: resolved_strings.to_vec(),
        http_status: Some(status_u16),
        tls_subject: None,
        tls_issuer: None,
        tls_not_after: None,
        tls_days_remaining: None,
        tls_protocol: None,
        body_snippet: snippet,
        error: None,
    }
}

async fn read_bounded_http_body(
    response: &mut reqwest::Response,
    deadline: Instant,
) -> Option<String> {
    let mut collected = Vec::with_capacity(MAX_NET_PROBE_BODY_SNIPPET_BYTES.min(1024));
    while collected.len() < MAX_NET_PROBE_BODY_SNIPPET_BYTES {
        let rem = remaining_until(deadline);
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let take = (MAX_NET_PROBE_BODY_SNIPPET_BYTES - collected.len()).min(chunk.len());
                collected.extend_from_slice(&chunk[..take]);
            }
            _ => break,
        }
    }
    if collected.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(&collected).replace('\0', "");
    let scrubbed = scrub_body_snippet(&raw);
    if scrubbed.is_empty() {
        None
    } else {
        Some(scrubbed)
    }
}

async fn probe_tls(
    target: &str,
    host: &str,
    resolved_ips: &[IpAddr],
    resolved_strings: &[String],
    port: u16,
    started: Instant,
    deadline: Instant,
) -> NetProbeResult {
    if resolved_ips.is_empty() {
        return failed_probe(
            NetProbeKind::Tls,
            target,
            resolved_strings,
            started,
            "no resolved address for TLS probe",
        );
    }
    let rem = remaining_until(deadline);
    if rem.is_zero() {
        return failed_probe(
            NetProbeKind::Tls,
            target,
            resolved_strings,
            started,
            "TLS probe timed out before connect",
        );
    }

    let addrs: Vec<SocketAddr> = resolved_ips
        .iter()
        .map(|&ip| SocketAddr::new(ip, port))
        .collect();
    let host_owned = host.to_owned();
    let outcome = tokio::time::timeout(
        rem,
        tokio::task::spawn_blocking(move || {
            tls_impl::run_tls_handshake(&host_owned, &addrs, deadline)
        }),
    )
    .await;

    match outcome {
        Ok(Ok(tls_out)) => NetProbeResult {
            probe_kind: NetProbeKind::Tls,
            target: target.to_owned(),
            ok: tls_out.ok,
            latency_ms: elapsed_ms(started),
            resolved_ips: resolved_strings.to_vec(),
            http_status: None,
            tls_subject: tls_out.subject,
            tls_issuer: tls_out.issuer,
            tls_not_after: tls_out.not_after,
            tls_days_remaining: tls_out.days_remaining,
            tls_protocol: tls_out.protocol,
            body_snippet: None,
            error: tls_out.error.map(|e| scrub_error(&e)),
        },
        Ok(Err(join_err)) => failed_probe(
            NetProbeKind::Tls,
            target,
            resolved_strings,
            started,
            &format!("TLS probe task failed: {join_err}"),
        ),
        Err(_) => failed_probe(
            NetProbeKind::Tls,
            target,
            resolved_strings,
            started,
            "TLS handshake timed out",
        ),
    }
}

struct TlsProbeOutcome {
    ok: bool,
    subject: Option<String>,
    issuer: Option<String>,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    days_remaining: Option<i64>,
    protocol: Option<String>,
    error: Option<String>,
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
mod tls_impl {
    use std::net::{SocketAddr, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use chrono::Utc;
    use common::inspect_cert_der;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    use super::TlsProbeOutcome;
    use crate::sysops::sanitize_single_line;

    const MAX_TLS_DN_BYTES: usize = 512;

    #[derive(Debug)]
    struct CaptureLeafVerifier {
        inner: Arc<WebPkiServerVerifier>,
        captured_der: Arc<Mutex<Option<Vec<u8>>>>,
    }

    impl ServerCertVerifier for CaptureLeafVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            let mut guard = self
                .captured_der
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(end_entity.as_ref().to_vec());
            drop(guard);
            self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    pub(super) fn run_tls_handshake(
        host: &str,
        addrs: &[SocketAddr],
        deadline: Instant,
    ) -> TlsProbeOutcome {
        let mut connected: Option<TcpStream> = None;
        let mut last_connect_err = String::from("no target addresses for TLS connect");
        for &addr in addrs {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return err_outcome("TLS TCP connect timed out".to_owned());
            }
            match TcpStream::connect_timeout(&addr, rem) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(err) => {
                    last_connect_err = format!("TLS TCP connect to {addr} failed: {err}");
                }
            }
        }
        let Some(mut tcp) = connected else {
            return err_outcome(last_connect_err);
        };

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner =
            match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
            {
                Ok(v) => v,
                Err(err) => return err_outcome(format!("TLS verifier build failed: {err}")),
            };
        let captured_der: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let verifier = Arc::new(CaptureLeafVerifier {
            inner,
            captured_der: Arc::clone(&captured_der),
        });
        let client_cfg = match rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        {
            Ok(b) => b
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
            Err(err) => return err_outcome(format!("TLS config build failed: {err}")),
        };

        let server_name = match ServerName::try_from(host.to_owned()) {
            Ok(sn) => sn,
            Err(err) => return err_outcome(format!("invalid TLS server name `{host}`: {err}")),
        };
        let mut conn = match rustls::ClientConnection::new(Arc::new(client_cfg), server_name) {
            Ok(c) => c,
            Err(err) => return err_outcome(format!("TLS client init failed: {err}")),
        };

        let mut handshake_err: Option<String> = None;
        while conn.is_handshaking() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                handshake_err = Some("TLS handshake timed out".to_owned());
                break;
            }
            if let Err(err) = tcp.set_read_timeout(Some(rem)) {
                handshake_err = Some(format!("set_read_timeout failed: {err}"));
                break;
            }
            if let Err(err) = tcp.set_write_timeout(Some(rem)) {
                handshake_err = Some(format!("set_write_timeout failed: {err}"));
                break;
            }
            match conn.complete_io(&mut tcp) {
                Ok((0, 0)) if conn.is_handshaking() => {
                    handshake_err =
                        Some("TLS peer closed connection during handshake (EOF)".to_owned());
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    handshake_err = Some(format!("TLS handshake failed: {err}"));
                    break;
                }
            }
        }

        let protocol = conn.protocol_version().map(|v| format!("{v:?}"));
        let leaf_der = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec())
            .or_else(|| {
                captured_der
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
            });

        let (subject, issuer, not_after, days_remaining) = match leaf_der {
            Some(ref der) => match inspect_cert_der(der) {
                Ok(details) => {
                    let days = (details.not_after - Utc::now()).num_days();
                    let subj = sanitize_single_line(&details.subject, MAX_TLS_DN_BYTES);
                    let iss = sanitize_single_line(&details.issuer, MAX_TLS_DN_BYTES);
                    (
                        (!subj.is_empty()).then_some(subj),
                        (!iss.is_empty()).then_some(iss),
                        Some(details.not_after),
                        Some(days),
                    )
                }
                Err(_) => (None, None, None, None),
            },
            None => (None, None, None, None),
        };

        TlsProbeOutcome {
            ok: handshake_err.is_none(),
            subject,
            issuer,
            not_after,
            days_remaining,
            protocol,
            error: handshake_err,
        }
    }

    fn err_outcome(message: String) -> TlsProbeOutcome {
        TlsProbeOutcome {
            ok: false,
            subject: None,
            issuer: None,
            not_after: None,
            days_remaining: None,
            protocol: None,
            error: Some(message),
        }
    }
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
mod tls_impl {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Instant;

    use super::TlsProbeOutcome;

    pub(super) fn run_tls_handshake(
        _host: &str,
        addrs: &[SocketAddr],
        deadline: Instant,
    ) -> TlsProbeOutcome {
        let mut detail = "no target addresses for TLS connect".to_owned();
        for &addr in addrs {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                detail = "TLS TCP connect timed out".to_owned();
                break;
            }
            match TcpStream::connect_timeout(&addr, rem) {
                Ok(_) => {
                    detail = "TLS handshake inspection requires non-windows-gnu rustls target"
                        .to_owned();
                    break;
                }
                Err(err) => {
                    detail = format!("TLS TCP connect to {addr} failed: {err}");
                }
            }
        }
        TlsProbeOutcome {
            ok: false,
            subject: None,
            issuer: None,
            not_after: None,
            days_remaining: None,
            protocol: None,
            error: Some(detail),
        }
    }
}

fn failed_probe(
    kind: NetProbeKind,
    target: &str,
    resolved_strings: &[String],
    started: Instant,
    err_msg: &str,
) -> NetProbeResult {
    NetProbeResult {
        probe_kind: kind,
        target: target.to_owned(),
        ok: false,
        latency_ms: elapsed_ms(started),
        resolved_ips: resolved_strings.to_vec(),
        http_status: None,
        tls_subject: None,
        tls_issuer: None,
        tls_not_after: None,
        tls_days_remaining: None,
        tls_protocol: None,
        body_snippet: None,
        error: Some(scrub_error(err_msg)),
    }
}

fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn scrub_body_snippet(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    truncate_utf8_bytes(&scrubbed, MAX_NET_PROBE_BODY_SNIPPET_BYTES)
}

fn scrub_error(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    truncate_utf8_bytes(&scrubbed, MAX_PROBE_ERROR_BYTES)
}
