//! DNS-pinned TCP/TLS stream wrapper and `rustls` mTLS/ALPN configuration for direct Kubernetes API access.

#![forbid(unsafe_code)]

use std::pin::Pin;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use base64::Engine as _;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use base64::engine::general_purpose::STANDARD as B64;
use common::ErrorCode;
use common::ssrf::IpCidr;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::error::AppError;
use crate::workloads::k8s_client::{
    K8sEndpointPolicy, KubeconfigCredentials, ValidatedEndpoint, resolve_and_pin_with_cidrs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NegotiatedProto {
    Http1,
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    Http2,
}

pub enum PinnedStream {
    Plain(TcpStream),
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for PinnedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PinnedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn connect_pinned_stream_with_options(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
    creds: &KubeconfigCredentials,
    allow_insecure_tls: bool,
    enable_h2: bool,
    connect_timeout: Duration,
) -> Result<(PinnedStream, NegotiatedProto), AppError> {
    if creds.insecure_skip_tls_verify && !allow_insecure_tls {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig insecure-skip-tls-verify is disallowed (ALLOW_INSECURE_K8S_TLS=false)",
        ));
    }
    let addrs = resolve_and_pin_with_cidrs(endpoint, policy, allowed_private).await?;
    tokio::time::timeout(connect_timeout, async {
        let mut last_err: Option<std::io::Error> = None;
        let mut connected: Option<TcpStream> = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = connected.ok_or_else(|| {
            tracing::warn!(error = ?last_err, "k8s tcp connect failed");
            AppError::new(
                ErrorCode::AgentUnreachable,
                "Kubernetes API TCP connection failed",
            )
        })?;

        if !endpoint.scheme_https {
            return Ok((PinnedStream::Plain(tcp), NegotiatedProto::Http1));
        }
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        {
            let tls_cfg = build_rustls_config(creds, allow_insecure_tls, enable_h2)?;
            let server_name = rustls_pki_types::ServerName::try_from(endpoint.host.clone())
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "invalid Kubernetes TLS server name",
                    )
                })?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                tracing::warn!(error = %err, "k8s TLS handshake failed");
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "Kubernetes API TLS handshake failed",
                )
            })?;
            let proto = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                NegotiatedProto::Http2
            } else {
                NegotiatedProto::Http1
            };
            Ok((PinnedStream::Tls(Box::new(tls)), proto))
        }
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        {
            let _unused = (tcp, creds, enable_h2);
            Err(AppError::new(
                ErrorCode::InternalError,
                "HTTPS TLS transport to Kubernetes requires non-windows-gnu build",
            ))
        }
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorCode::UpstreamTimeout,
            "Kubernetes API TCP dial timed out after 800ms",
        )
    })?
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn parse_pem_blocks(pem: &[u8]) -> Result<Vec<(String, Vec<u8>)>, AppError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "PEM data must be UTF-8"))?;
    let mut blocks = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            cur_label = Some(label.trim().to_owned());
            cur_b64.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ")
            && rest.ends_with("-----")
        {
            if let Some(label) = cur_label.take() {
                let der = B64.decode(cur_b64.as_bytes()).map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid PEM base64 body")
                })?;
                blocks.push((label, der));
                cur_b64.clear();
            }
        } else if cur_label.is_some() {
            cur_b64.push_str(line);
        }
    }
    Ok(blocks)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
#[derive(Debug)]
struct InsecureSkipVerifier;

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
impl rustls::client::danger::ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn build_rustls_config(
    creds: &KubeconfigCredentials,
    allow_insecure_tls: bool,
    enable_h2: bool,
) -> Result<rustls::ClientConfig, AppError> {
    use rustls_pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };

    if creds.insecure_skip_tls_verify && !allow_insecure_tls {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig insecure-skip-tls-verify is forbidden when ALLOW_INSECURE_K8S_TLS=false",
        ));
    }

    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = &creds.ca_pem {
        for (label, der) in parse_pem_blocks(ca)? {
            if label == "CERTIFICATE"
                && let Err(err) = roots.add(CertificateDer::from(der))
            {
                tracing::warn!(error = %err, "ignoring invalid CA certificate in kubeconfig");
            }
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::new(ErrorCode::InternalError, "TLS protocol init failed"))?;
    let wants_auth = if creds.insecure_skip_tls_verify {
        tracing::warn!("kubeconfig insecure-skip-tls-verify enabled for cluster");
        base.dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier))
    } else {
        base.with_root_certificates(roots)
    };
    let mut cfg =
        if let (Some(cert_pem), Some(key_pem)) = (&creds.client_cert_pem, &creds.client_key_pem) {
            let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(cert_pem)?
                .into_iter()
                .filter(|(l, _)| l == "CERTIFICATE")
                .map(|(_, d)| CertificateDer::from(d))
                .collect();
            let key = parse_pem_blocks(key_pem)?
                .into_iter()
                .find_map(|(l, d)| match l.as_str() {
                    "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d))),
                    "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(d))),
                    "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(d))),
                    _ => None,
                })
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "kubeconfig client-key-data missing valid private key",
                    )
                })?;
            wants_auth.with_client_auth_cert(certs, key).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid kubeconfig client certificate/key pair",
                )
            })?
        } else {
            wants_auth.with_no_client_auth()
        };
    if enable_h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(cfg)
}

#[cfg(all(test, not(all(target_os = "windows", target_env = "gnu"))))]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier as _;

    #[test]
    fn insecure_skip_verifier_and_rustls_config_gate_enforced() -> Result<(), AppError> {
        assert!(!InsecureSkipVerifier.supported_verify_schemes().is_empty());

        let creds = KubeconfigCredentials {
            parsed_server: None,
            bearer_token: None,
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: true,
        };
        assert!(build_rustls_config(&creds, false, true).is_err());
        let cfg = build_rustls_config(&creds, true, true)?;
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        Ok(())
    }
}
