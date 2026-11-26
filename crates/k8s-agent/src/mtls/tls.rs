use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use reqwest::Client;

use super::MtlsIdentity;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

async fn read_ca_pem_async(ca_cert_path: Option<&Path>) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(path) = ca_cert_path.map(Path::to_path_buf) else {
        return Ok(None);
    };
    let bytes = tokio::task::spawn_blocking(move || {
        fs::read(&path).with_context(|| format!("reading AGENT_CA_CERT_PATH at {}", path.display()))
    })
    .await
    .context("reading AGENT_CA_CERT_PATH join failed")??;
    Ok(Some(bytes))
}

pub(super) async fn build_http_client(
    ca_cert_path: Option<&Path>,
    _identity: Option<&MtlsIdentity>,
) -> anyhow::Result<Client> {
    let _ca_bytes = read_ca_pem_async(ca_cert_path).await?;
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT);
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let builder = {
        let tls_cfg = build_rustls_client_config_from_pem(_ca_bytes.as_deref(), _identity)?;
        builder.use_preconfigured_tls(tls_cfg)
    };
    builder.build().context("building mTLS HTTP client")
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub async fn build_rustls_client_config(
    ca_cert_path: Option<&Path>,
    identity: Option<&MtlsIdentity>,
) -> anyhow::Result<rustls::ClientConfig> {
    let ca_bytes = read_ca_pem_async(ca_cert_path).await?;
    build_rustls_client_config_from_pem(ca_bytes.as_deref(), identity)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub fn build_rustls_client_config_from_pem(
    ca_pem_bytes: Option<&[u8]>,
    identity: Option<&MtlsIdentity>,
) -> anyhow::Result<rustls::ClientConfig> {
    use std::sync::Arc;

    use anyhow::ensure;
    use rustls::RootCertStore;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use x509_parser::pem::Pem;

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem_bytes) = ca_pem_bytes {
        add_ca_certs_from_pem(&mut roots, pem_bytes)?;
    }
    if let Some(id) = identity
        && !id.ca_chain_pem.trim().is_empty()
    {
        add_ca_certs_from_pem(&mut roots, id.ca_chain_pem.as_bytes())?;
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring rustls protocol versions")?
    .with_root_certificates(roots);

    if let Some(id) = identity {
        let mut cert_chain = Vec::new();
        for item in Pem::iter_from_buffer(id.cert_pem.as_bytes()) {
            let pem = item.map_err(|e| anyhow::anyhow!("invalid client.crt PEM: {e}"))?;
            if pem.label == "CERTIFICATE" {
                cert_chain.push(CertificateDer::from(pem.contents));
            }
        }
        ensure!(!cert_chain.is_empty(), "client.crt contains no CERTIFICATE");

        let mut priv_key: Option<PrivateKeyDer<'static>> = None;
        for item in Pem::iter_from_buffer(id.key_pem.as_bytes()) {
            let pem = item.map_err(|e| anyhow::anyhow!("invalid client.key PEM: {e}"))?;
            if pem.label == "PRIVATE KEY" {
                priv_key = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pem.contents)));
                break;
            }
        }
        let key_der = priv_key.context("client.key lacks PKCS#8 PRIVATE KEY")?;
        builder
            .with_client_auth_cert(cert_chain, key_der)
            .context("configuring mTLS client certificate")
    } else {
        Ok(builder.with_no_client_auth())
    }
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn add_ca_certs_from_pem(roots: &mut rustls::RootCertStore, bytes: &[u8]) -> anyhow::Result<()> {
    use rustls_pki_types::CertificateDer;
    use x509_parser::pem::Pem;

    for item in Pem::iter_from_buffer(bytes) {
        let pem = item.map_err(|e| anyhow::anyhow!("invalid CA PEM block: {e}"))?;
        if pem.label == "CERTIFICATE" {
            roots
                .add(CertificateDer::from(pem.contents))
                .context("adding CA certificate to root store")?;
        }
    }
    Ok(())
}
