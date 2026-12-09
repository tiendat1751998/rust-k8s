//! Zero-secret local Kubernetes cluster discovery (API endpoint URL + public X.509 CA cert only).

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, InspectK8sClusterDiscoveryRequest, K8sClusterDiscoverySnapshot,
    MAX_K8S_DISCOVERY_CA_CERT_BYTES, contains_forbidden_discovery_secret,
    validate_public_ca_pem_only,
};
use tokio::net::TcpStream;
use url::{Host, Url};

const MAX_KUBECONFIG_BYTES: u64 = 128 * 1024;
const APISERVER_PROBE_TIMEOUT: Duration = Duration::from_millis(800); // hardcode-allow: fixed local apiserver TCP probe timeout
#[cfg(unix)]
const DEFAULT_APISERVER_PORT: u16 = 6443;
#[cfg(unix)]
const DEFAULT_KUBECONFIG_CANDIDATES: &[&str] =
    &["/etc/kubernetes/kubelet.conf", "/etc/kubernetes/admin.conf"];
#[cfg(unix)]
const DEFAULT_CA_CERT_PATH: &str = "/etc/kubernetes/pki/ca.crt";

/// Configurable paths and probe target for deterministic testing and Linux production discovery.
#[derive(Debug, Clone)]
pub struct DiscoveryPaths {
    pub kubeconfig_candidates: Vec<PathBuf>,
    pub ca_cert_path: PathBuf,
    pub probe_port: u16,
    pub lan_ip_override: Option<Option<String>>,
}

/// Extracts ONLY the first valid `server:` URL from a kubeconfig YAML document without retaining secrets.
pub fn extract_kubeconfig_server_url(yaml: &str) -> Option<String> {
    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let after_list = trimmed.strip_prefix('-').map_or(trimmed, str::trim_start);
        let Some(rest) = after_list.strip_prefix("server:") else {
            continue;
        };
        let without_comment = rest.split(" #").next().unwrap_or(rest).trim();
        let unquoted = without_comment.trim_matches('"').trim_matches('\'').trim();
        if unquoted.is_empty() || unquoted.len() > 512 {
            continue;
        }
        let Ok(parsed) = Url::parse(unquoted) else {
            continue;
        };
        if !matches!(parsed.scheme(), "https" | "http")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            continue;
        }
        return Some(unquoted.to_owned());
    }
    None
}

/// Rewrites loopback (`127.0.0.1`, `localhost`, `[::1]`) server URL hosts to `lan_ip`, keeping scheme & port.
pub fn rewrite_loopback_server_url(server: &str, lan_ip: Option<&str>) -> String {
    let Some(lan_str) = lan_ip.map(str::trim).filter(|s| !s.is_empty()) else {
        return server.to_owned();
    };
    let Ok(target_ip) = lan_str.parse::<IpAddr>() else {
        return server.to_owned();
    };
    if target_ip.is_loopback() || target_ip.is_unspecified() {
        return server.to_owned();
    }
    let Ok(mut parsed) = Url::parse(server) else {
        return server.to_owned();
    };
    let is_loopback_host = match parsed.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => v6.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback_host {
        return server.to_owned();
    }
    let had_trailing_slash = server.ends_with('/');
    if parsed.set_ip_host(target_ip).is_err() {
        return server.to_owned();
    }
    let rewritten = parsed.as_str();
    if !had_trailing_slash
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
    {
        rewritten.trim_end_matches('/').to_owned()
    } else {
        rewritten.to_owned()
    }
}

/// Derives a DNS-safe suggested cluster name from the host's configured hostname.
pub fn suggest_cluster_name(hostname: &str) -> String {
    let cleaned: String = hostname
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        return "k8s-cluster".to_owned();
    }
    let candidate = if trimmed.starts_with("k8s-") {
        trimmed.to_owned()
    } else {
        format!("k8s-{trimmed}")
    };
    candidate.chars().take(63).collect()
}

/// Performs TOCTOU-safe regular-file read of a `.crt` CA bundle (`<= 64 KiB`), enforcing zero private keys.
pub fn read_verified_ca_crt_pem(path: &Path) -> Result<Option<String>, String> {
    let pre = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("unable to stat CA certificate: {err}")),
    };
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err("CA certificate path must be a regular non-symlink file".to_owned());
    }
    let has_crt_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("crt"));
    if !has_crt_ext {
        return Err("CA certificate path must have .crt extension".to_owned());
    }
    let max_bytes = MAX_K8S_DISCOVERY_CA_CERT_BYTES as u64;
    if pre.len() > max_bytes {
        return Err("CA certificate exceeds 64 KiB size limit".to_owned());
    }
    let file = File::open(path).map_err(|err| format!("unable to open CA certificate: {err}"))?;
    let fd = file
        .metadata()
        .map_err(|err| format!("unable to inspect open CA certificate: {err}"))?;
    let post = fs::symlink_metadata(path)
        .map_err(|err| format!("unable to re-stat CA certificate: {err}"))?;
    if post.file_type().is_symlink() || !fd.is_file() || fd.len() > max_bytes {
        return Err("CA certificate changed or exceeded limits during read".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd.dev(), fd.ino()) != (post.dev(), post.ino()) {
            return Err("CA certificate inode changed during read".to_owned());
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("unable to read CA certificate: {err}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err("CA certificate exceeded 64 KiB during read".to_owned());
    }
    let pem = String::from_utf8(buf).map_err(|_| "CA certificate is not valid UTF-8".to_owned())?;
    validate_public_ca_pem_only(&pem)
        .map_err(|_| "CA certificate failed public X.509 certificate validation".to_owned())?;
    Ok(Some(pem))
}

fn read_regular_kubeconfig_server(path: &Path) -> Result<Option<String>, String> {
    let pre = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("unable to stat kubeconfig: {err}")),
    };
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err("kubeconfig path must be a regular non-symlink file".to_owned());
    }
    if pre.len() > MAX_KUBECONFIG_BYTES {
        return Err("kubeconfig exceeds 128 KiB limit".to_owned());
    }
    let file = File::open(path).map_err(|err| format!("unable to open kubeconfig: {err}"))?;
    let fd = file
        .metadata()
        .map_err(|err| format!("unable to inspect open kubeconfig: {err}"))?;
    let post =
        fs::symlink_metadata(path).map_err(|err| format!("unable to re-stat kubeconfig: {err}"))?;
    if post.file_type().is_symlink() || !fd.is_file() || fd.len() > MAX_KUBECONFIG_BYTES {
        return Err("kubeconfig changed during read".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd.dev(), fd.ino()) != (post.dev(), post.ino()) {
            return Err("kubeconfig inode changed during read".to_owned());
        }
    }
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_KUBECONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("unable to read kubeconfig: {err}"))?;
    if (buf.len() as u64) > MAX_KUBECONFIG_BYTES {
        return Err("kubeconfig exceeded 128 KiB during read".to_owned());
    }
    let text = String::from_utf8_lossy(&buf);
    Ok(extract_kubeconfig_server_url(&text))
}

fn detect_primary_lan_ipv4() -> Option<String> {
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    sock.connect(SocketAddr::from((Ipv4Addr::new(10, 255, 255, 255), 80)))
        .ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4.to_string()),
        _ => None,
    }
}

/// Runs bounded local discovery against explicit paths and loopback probe port (cross-platform testable).
pub async fn discover_from_paths(
    hostname: &str,
    paths: &DiscoveryPaths,
) -> K8sClusterDiscoverySnapshot {
    let candidates = paths.kubeconfig_candidates.clone();
    let ca_path = paths.ca_cert_path.clone();
    let lan_override = paths.lan_ip_override.clone();

    let fs_res = tokio::task::spawn_blocking(move || {
        let mut notes = Vec::new();
        let mut source_path = None;
        let mut raw_server = None;

        for candidate in &candidates {
            match read_regular_kubeconfig_server(candidate) {
                Ok(Some(url)) => {
                    source_path = Some(candidate.to_string_lossy().into_owned());
                    raw_server = Some(url);
                    break;
                }
                Ok(None) => {}
                Err(reason) => {
                    notes.push(format!("Skipped kubeconfig candidate: {reason}"));
                }
            }
        }

        let ca_cert_pem = match read_verified_ca_crt_pem(&ca_path) {
            Ok(cert) => cert,
            Err(reason) => {
                notes.push(format!("Skipped CA certificate: {reason}"));
                None
            }
        };

        let detected_lan_ip = match lan_override {
            Some(ov) => ov,
            None => detect_primary_lan_ipv4(),
        };

        (source_path, raw_server, ca_cert_pem, detected_lan_ip, notes)
    })
    .await;

    let (source_path, raw_server, ca_cert_pem, detected_lan_ip, mut notes) = match fs_res {
        Ok(tuple) => tuple,
        Err(err) => (
            None,
            None,
            None,
            None,
            vec![format!("Local discovery blocking task failed: {err}")],
        ),
    };

    let apiserver_port_listening = if paths.probe_port > 0 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, paths.probe_port));
        matches!(
            tokio::time::timeout(APISERVER_PROBE_TIMEOUT, TcpStream::connect(addr)).await,
            Ok(Ok(_))
        )
    } else {
        false
    };

    let kubeconfig_found = source_path.is_some();
    let api_server_url = raw_server
        .as_deref()
        .map(|s| rewrite_loopback_server_url(s, detected_lan_ip.as_deref()));

    if !kubeconfig_found {
        notes.push("No local kubelet.conf or admin.conf server URL discovered".to_owned());
    }
    if ca_cert_pem.is_none() {
        notes.push("No valid local Kubernetes CA certificate discovered".to_owned());
    }

    let mut snap = K8sClusterDiscoverySnapshot {
        checked_at: Utc::now(),
        kubeconfig_found,
        source_path,
        api_server_url,
        ca_cert_pem,
        apiserver_port_listening,
        detected_lan_ip,
        suggested_cluster_name: suggest_cluster_name(hostname),
        notes: notes
            .into_iter()
            .map(|n| {
                if contains_forbidden_discovery_secret(&n) {
                    "Skipped discovery artifact failing zero-secret policy".to_owned()
                } else {
                    n
                }
            })
            .collect(),
    };
    snap.redact_in_place();
    snap
}

/// Discovers local Kubernetes cluster API URL and public X.509 CA cert (zero private keys/tokens).
pub async fn inspect_k8s_cluster_discovery(
    req: InspectK8sClusterDiscoveryRequest,
    hostname: &str,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    #[cfg(unix)]
    {
        let paths = DiscoveryPaths {
            kubeconfig_candidates: DEFAULT_KUBECONFIG_CANDIDATES
                .iter()
                .map(PathBuf::from)
                .collect(),
            ca_cert_path: PathBuf::from(DEFAULT_CA_CERT_PATH),
            probe_port: DEFAULT_APISERVER_PORT,
            lan_ip_override: None,
        };
        let snap = discover_from_paths(hostname, &paths).await;
        match snap.validate() {
            Ok(()) => AgentResponse::K8sClusterDiscovery(snap),
            Err(err) => AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            },
        }
    }

    #[cfg(not(unix))]
    {
        let _ = hostname;
        AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: Kubernetes cluster discovery requires Linux host"
                .to_owned(),
        }
    }
}
