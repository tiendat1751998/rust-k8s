//! SSRF-hardened DNS-pinned HTTP/HTTPS synthetic uptime probe execution engine:
//! `tokio-rustls` + `x509-parser` leaf certificate expiry inspection, custom encrypted headers,
//! and `64 KiB`-capped response body substring assertions.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::pki::inspect_cert_der;
use common::ssrf::{IpCidr, is_blocked_domain};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Url, redirect};

use crate::alerts::channels::{is_disallowed_ip, strip_ipv6_brackets};
use crate::alerts::uptime_probes::{
    HttpProbeMethod, MAX_TLS_WARN_DAYS, MAX_UPTIME_BODY_SCAN_BYTES, MIN_TLS_WARN_DAYS,
    ProbeOutcome, UptimeFailureKind, UptimeProbeOptions, body_contains_within_cap,
    validate_uptime_request_headers,
};

const MIN_TIMEOUT_MS: i32 = 500;
const FALLBACK_TIMEOUT_MS: u64 = 5_000;
const MAX_LAST_ERROR_LEN: usize = 2048;

/// Leaf X.509 expiry inspection result returned by [`inspect_https_leaf_at_addrs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TlsLeafInspection {
    days_remaining: i32,
    expired: bool,
}

/// Parses a DER-encoded leaf X.509 certificate via `x509-parser` (`common::pki::inspect_cert_der`)
/// and returns whole days remaining until `not_after` relative to `now` (negative when expired).
pub fn compute_tls_expiry_days_from_der(
    leaf_der: &[u8],
    now: DateTime<Utc>,
) -> Result<i32, String> {
    let details = inspect_cert_der(leaf_der).map_err(|err| err.to_string())?;
    let secs = (details.not_after - now).num_seconds();
    let days = secs.div_euclid(86_400);
    Ok(i32::try_from(days.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(i32::MAX))
}

fn truncate_error(msg: &str) -> String {
    let clean = common::InStreamRedactor::redact_str(msg).replace('\0', "");
    clean.chars().take(MAX_LAST_ERROR_LEN).collect()
}

fn fail_outcome(
    latency_ms: i32,
    status_code: Option<i32>,
    tls_expiry_days: Option<i32>,
    failure_kind: UptimeFailureKind,
    error: String,
) -> ProbeOutcome {
    ProbeOutcome {
        ok: false,
        status_code,
        latency_ms,
        error: Some(error),
        tls_expiry_days,
        failure_kind: Some(failure_kind),
    }
}

async fn read_body_bounded(
    mut resp: reqwest::Response,
    deadline: Instant,
) -> Result<Vec<u8>, (UptimeFailureKind, String)> {
    let mut buf = Vec::with_capacity(4096);
    while buf.len() < MAX_UPTIME_BODY_SCAN_BYTES {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((
                UptimeFailureKind::Timeout,
                "probe body read timed out".to_owned(),
            ));
        };
        match tokio::time::timeout(remaining, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let take = (MAX_UPTIME_BODY_SCAN_BYTES - buf.len()).min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= MAX_UPTIME_BODY_SCAN_BYTES {
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => {
                return Err((
                    UptimeFailureKind::BodyReadError,
                    truncate_error(&err.without_url().to_string()),
                ));
            }
            Err(_) => {
                return Err((
                    UptimeFailureKind::Timeout,
                    "probe body read timed out".to_owned(),
                ));
            }
        }
    }
    Ok(buf)
}

/// Executes one SSRF-hardened HTTP uptime probe outside any DB transaction (loopback unconditionally blocked).
pub async fn execute_http_probe(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
) -> ProbeOutcome {
    execute_http_probe_deep_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        &UptimeProbeOptions::default(),
        false,
    )
    .await
}

/// Executes one deep SSRF-hardened HTTP/HTTPS uptime probe (TLS leaf expiry + custom headers + `64 KiB` body assertion).
pub async fn execute_http_probe_deep(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
    opts: &UptimeProbeOptions,
) -> ProbeOutcome {
    execute_http_probe_deep_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        opts,
        false,
    )
    .await
}

/// Test-only HTTP uptime probe helper allowing loopback targets while keeping IMDS/ULA/CGNAT blocks intact.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_http_probe_allowing_loopback_for_test(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
) -> ProbeOutcome {
    execute_http_probe_deep_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        &UptimeProbeOptions::default(),
        true,
    )
    .await
}

/// Test-only deep HTTP/HTTPS uptime probe helper allowing loopback targets and custom test root CA.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_http_probe_deep_allowing_loopback_for_test(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
    opts: &UptimeProbeOptions,
) -> ProbeOutcome {
    execute_http_probe_deep_inner(
        raw_url,
        method,
        expected_status,
        timeout_ms,
        allowed_private,
        opts,
        true,
    )
    .await
}

pub(crate) async fn execute_http_probe_deep_inner(
    raw_url: &str,
    method: HttpProbeMethod,
    expected_status: i32,
    timeout_ms: i32,
    allowed_private: &[IpCidr],
    opts: &UptimeProbeOptions,
    allow_loopback: bool,
) -> ProbeOutcome {
    let started = Instant::now();
    let timeout = Duration::from_millis(
        u64::try_from(timeout_ms.max(MIN_TIMEOUT_MS)).unwrap_or(FALLBACK_TIMEOUT_MS),
    );
    let deadline = started + timeout;
    let elapsed_ms = || i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

    let parsed = match Url::parse(raw_url.trim()) {
        Ok(u)
            if matches!(u.scheme(), "http" | "https")
                && u.username().is_empty()
                && u.password().is_none() =>
        {
            u
        }
        _ => {
            return fail_outcome(
                elapsed_ms(),
                None,
                None,
                UptimeFailureKind::InvalidUrl,
                "invalid probe URL".to_owned(),
            );
        }
    };
    let Some(host_raw) = parsed.host_str() else {
        return fail_outcome(
            elapsed_ms(),
            None,
            None,
            UptimeFailureKind::InvalidUrl,
            "probe URL missing host".to_owned(),
        );
    };
    let Some(port) = parsed.port_or_known_default() else {
        return fail_outcome(
            elapsed_ms(),
            None,
            None,
            UptimeFailureKind::InvalidUrl,
            "probe URL missing port".to_owned(),
        );
    };
    let host = strip_ipv6_brackets(host_raw).to_owned();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip, allow_loopback, allowed_private) {
            return fail_outcome(
                elapsed_ms(),
                None,
                None,
                UptimeFailureKind::SsrfBlocked,
                format!("SSRF blocked target IP {ip}"),
            );
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        if !allow_loopback && is_blocked_domain(&host) {
            return fail_outcome(
                elapsed_ms(),
                None,
                None,
                UptimeFailureKind::SsrfBlocked,
                format!("SSRF blocked target host {host}"),
            );
        }
        match tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), port))).await {
            Ok(Ok(iter)) => {
                let resolved: Vec<SocketAddr> = iter.collect();
                if resolved.is_empty() {
                    return fail_outcome(
                        elapsed_ms(),
                        None,
                        None,
                        UptimeFailureKind::DnsError,
                        "DNS returned zero addresses".to_owned(),
                    );
                }
                for a in &resolved {
                    if is_disallowed_ip(a.ip(), allow_loopback, allowed_private) {
                        return fail_outcome(
                            elapsed_ms(),
                            None,
                            None,
                            UptimeFailureKind::SsrfBlocked,
                            format!("SSRF blocked resolved IP {}", a.ip()),
                        );
                    }
                }
                resolved
            }
            Ok(Err(err)) => {
                return fail_outcome(
                    elapsed_ms(),
                    None,
                    None,
                    UptimeFailureKind::DnsError,
                    truncate_error(&format!("DNS lookup failed: {err}")),
                );
            }
            Err(_) => {
                return fail_outcome(
                    elapsed_ms(),
                    None,
                    None,
                    UptimeFailureKind::Timeout,
                    "DNS lookup timed out".to_owned(),
                );
            }
        }
    };

    let tls_warn_days = opts
        .tls_warn_days
        .clamp(MIN_TLS_WARN_DAYS, MAX_TLS_WARN_DAYS);
    let mut tls_expiry_days: Option<i32> = None;
    if parsed.scheme() == "https" {
        if deadline.checked_duration_since(Instant::now()).is_none() {
            return fail_outcome(
                elapsed_ms(),
                None,
                None,
                UptimeFailureKind::Timeout,
                format!("probe timed out after {timeout_ms}ms"),
            );
        }
        #[cfg(any(test, feature = "test-support"))]
        let test_root = opts.custom_test_root_der.as_deref();
        #[cfg(not(any(test, feature = "test-support")))]
        let test_root: Option<&[u8]> = None;

        match impl_rustls::inspect_https_leaf_at_addrs(
            &host,
            &addrs,
            deadline,
            test_root,
            Utc::now(),
        )
        .await
        {
            Ok(leaf) => {
                tls_expiry_days = Some(leaf.days_remaining);
                if leaf.expired || leaf.days_remaining < 0 {
                    return fail_outcome(
                        elapsed_ms(),
                        None,
                        tls_expiry_days,
                        UptimeFailureKind::TlsExpiry,
                        format!(
                            "TLS certificate expired ({} days remaining)",
                            leaf.days_remaining
                        ),
                    );
                }
            }
            Err(err) => {
                return fail_outcome(
                    elapsed_ms(),
                    None,
                    None,
                    UptimeFailureKind::TlsError,
                    truncate_error(&err),
                );
            }
        }
    }

    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return fail_outcome(
            elapsed_ms(),
            None,
            tls_expiry_days,
            UptimeFailureKind::Timeout,
            format!("probe timed out after {timeout_ms}ms"),
        );
    };

    let mut builder = Client::builder()
        .redirect(redirect::Policy::none())
        .no_proxy()
        .connect_timeout(rem)
        .timeout(rem);
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&host, &addrs);
    }
    #[cfg(all(
        any(test, feature = "test-support"),
        not(all(target_os = "windows", target_env = "gnu"))
    ))]
    if let Some(ref der) = opts.custom_test_root_der
        && let Ok(cert) = reqwest::Certificate::from_der(der)
    {
        builder = builder.add_root_certificate(cert);
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => {
            return fail_outcome(
                elapsed_ms(),
                None,
                tls_expiry_days,
                UptimeFailureKind::ConnectError,
                truncate_error(&err.without_url().to_string()),
            );
        }
    };

    let mut header_map = HeaderMap::new();
    if let Ok(clean_headers) = validate_uptime_request_headers(&opts.request_headers) {
        for (k, v) in clean_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                header_map.insert(hn, hv);
            }
        }
    }

    let req_method = match method {
        HttpProbeMethod::Get => Method::GET,
        HttpProbeMethod::Head => Method::HEAD,
    };
    let request = client.request(req_method, parsed).headers(header_map);
    match tokio::time::timeout(rem, request.send()).await {
        Ok(Ok(resp)) => {
            let status = i32::from(resp.status().as_u16());
            if status != expected_status {
                return fail_outcome(
                    elapsed_ms(),
                    Some(status),
                    tls_expiry_days,
                    UptimeFailureKind::StatusMismatch,
                    format!("unexpected HTTP status {status} (expected {expected_status})"),
                );
            }
            if let Some(ref needle) = opts.expected_body_contains
                && method == HttpProbeMethod::Get
            {
                match read_body_bounded(resp, deadline).await {
                    Ok(buf) => {
                        if !body_contains_within_cap(&buf, needle) {
                            return fail_outcome(
                                elapsed_ms(),
                                Some(status),
                                tls_expiry_days,
                                UptimeFailureKind::BodyMismatch,
                                "response body did not contain expected_body_contains within 64 KiB cap"
                                    .to_owned(),
                            );
                        }
                    }
                    Err((kind, msg)) => {
                        return fail_outcome(
                            elapsed_ms(),
                            Some(status),
                            tls_expiry_days,
                            kind,
                            msg,
                        );
                    }
                }
            }
            if let Some(days) = tls_expiry_days
                && days <= tls_warn_days
            {
                return fail_outcome(
                    elapsed_ms(),
                    Some(status),
                    tls_expiry_days,
                    UptimeFailureKind::TlsExpiry,
                    format!(
                        "TLS certificate expires in {days} day(s) (threshold <= {tls_warn_days} day(s))"
                    ),
                );
            }
            ProbeOutcome {
                ok: true,
                status_code: Some(status),
                latency_ms: elapsed_ms(),
                error: None,
                tls_expiry_days,
                failure_kind: None,
            }
        }
        Ok(Err(err)) => fail_outcome(
            elapsed_ms(),
            None,
            tls_expiry_days,
            UptimeFailureKind::ConnectError,
            truncate_error(&err.without_url().to_string()),
        ),
        Err(_) => fail_outcome(
            elapsed_ms(),
            None,
            tls_expiry_days,
            UptimeFailureKind::Timeout,
            format!("probe timed out after {timeout_ms}ms"),
        ),
    }
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
mod impl_rustls {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use chrono::{DateTime, Utc};
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::{TlsLeafInspection, compute_tls_expiry_days_from_der};

    #[derive(Debug)]
    struct CaptureLeafVerifier {
        inner: Arc<WebPkiServerVerifier>,
        captured_der: Arc<Mutex<Option<Vec<u8>>>>,
        saw_expired: Arc<AtomicBool>,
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
            let res = self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
            if matches!(
                &res,
                Err(RustlsError::InvalidCertificate(CertificateError::Expired))
            ) {
                self.saw_expired.store(true, Ordering::Release);
            }
            res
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

    async fn connect_first_addr(
        addrs: &[SocketAddr],
        deadline: Instant,
    ) -> Result<TcpStream, String> {
        let mut last_err = "no target addresses resolved".to_owned();
        for addr in addrs {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("TCP connect timed out".to_owned());
            };
            match tokio::time::timeout(rem, TcpStream::connect(*addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last_err = format!("TCP connect to {addr} failed: {err}"),
                Err(_) => last_err = format!("TCP connect to {addr} timed out"),
            }
        }
        Err(last_err)
    }

    pub(super) async fn inspect_https_leaf_at_addrs(
        host: &str,
        addrs: &[SocketAddr],
        deadline: Instant,
        _custom_test_root_der: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> Result<TlsLeafInspection, String> {
        let stream = connect_first_addr(addrs, deadline).await?;

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[cfg(any(test, feature = "test-support"))]
        if let Some(der) = _custom_test_root_der {
            roots
                .add(CertificateDer::from(der.to_vec()))
                .map_err(|err| format!("invalid test root CA DER: {err}"))?;
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|err| format!("webpki verifier build failed: {err}"))?;
        let captured_der: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let saw_expired = Arc::new(AtomicBool::new(false));
        let verifier = Arc::new(CaptureLeafVerifier {
            inner,
            captured_der: captured_der.clone(),
            saw_expired: saw_expired.clone(),
        });

        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("TLS protocol config failed: {err}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let server_name = ServerName::try_from(clean_host)
            .map_err(|err| format!("invalid TLS server name: {err}"))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err("TLS handshake timed out".to_owned());
        };
        match tokio::time::timeout(rem, connector.connect(server_name, stream)).await {
            Ok(Ok(mut tls_stream)) => {
                let der = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|c| c.as_ref().to_vec());
                if let Err(err) = tls_stream.shutdown().await {
                    tracing::debug!(error = %err, "uptime TLS probe shutdown closed");
                }
                let leaf_der =
                    der.ok_or_else(|| "TLS server presented no certificate".to_owned())?;
                let days_remaining = compute_tls_expiry_days_from_der(&leaf_der, now)?;
                Ok(TlsLeafInspection {
                    days_remaining,
                    expired: days_remaining < 0,
                })
            }
            Ok(Err(err)) => {
                let maybe_der = captured_der
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                if saw_expired.load(Ordering::Acquire)
                    && let Some(leaf_der) = maybe_der
                {
                    let days_remaining = compute_tls_expiry_days_from_der(&leaf_der, now)?;
                    return Ok(TlsLeafInspection {
                        days_remaining,
                        expired: true,
                    });
                }
                Err(format!("TLS handshake failed: {err}"))
            }
            Err(_) => Err("TLS handshake timed out".to_owned()),
        }
    }
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
mod impl_rustls {
    use std::net::SocketAddr;
    use std::time::Instant;

    use chrono::{DateTime, Utc};

    use super::TlsLeafInspection;

    pub(super) async fn inspect_https_leaf_at_addrs(
        _host: &str,
        _addrs: &[SocketAddr],
        _deadline: Instant,
        _custom_test_root_der: Option<&[u8]>,
        _now: DateTime<Utc>,
    ) -> Result<TlsLeafInspection, String> {
        Err("HTTPS TLS certificate inspection requires non-windows-gnu rustls target".to_owned())
    }
}
