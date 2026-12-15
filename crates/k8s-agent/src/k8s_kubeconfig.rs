//! Pure-Rust local kubeconfig loader (`/etc/kubernetes/admin.conf`) for Zero-SSH `HostLocalKubeconfig` relay.
//!
//! Enforces `O_NOFOLLOW`, `<= 512 KiB` file cap, strict `is_host_kubeconfig_https_endpoint` SSRF guard,
//! and keeps all client private key material wrapped in `Zeroizing<String>` strictly in local agent RAM.

#[cfg(not(unix))]
use std::fs;
use std::fs::File;
use std::io::Read;
use std::mem;
#[cfg(any(test, feature = "test-support"))]
use std::net::IpAddr;
use std::path::{Component, Path};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::is_host_kubeconfig_https_endpoint;
use serde::Deserialize;
#[cfg(any(test, feature = "test-support"))]
use url::{Host, Url};
use zeroize::Zeroizing;

/// Hard size limit (`512 KiB`) for `/etc/kubernetes/admin.conf` kubeconfig files.
pub const MAX_HOST_KUBECONFIG_BYTES: usize = 512 * 1024;
/// Hard size limit (`128 KiB`) for referenced certificate/key files in a kubeconfig.
pub const MAX_KUBECONFIG_MATERIAL_BYTES: usize = 128 * 1024;
/// Default Kubernetes PKI root confining file-based kubeconfig cert/key references.
pub const DEFAULT_K8S_PKI_ROOT: &str = "/etc/kubernetes/pki";

/// Validated credentials & endpoint parsed locally from a host kubeconfig file.
#[derive(Clone)]
pub struct HostLocalKubeconfigCreds {
    pub server_url: String,
    pub ca_pem: Option<String>,
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<Zeroizing<String>>,
    pub bearer_token: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for HostLocalKubeconfigCreds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostLocalKubeconfigCreds")
            .field("server_url", &self.server_url)
            .field("has_ca_pem", &self.ca_pem.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("has_client_key", &self.client_key_pem.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish()
    }
}

#[derive(Default)]
struct RawClusterEntry {
    name: String,
    server: Option<String>,
    ca_data: Option<String>,
    ca_file: Option<String>,
}

#[derive(Default)]
struct RawContextEntry {
    name: String,
    cluster: Option<String>,
    user: Option<String>,
}

#[derive(Default)]
struct RawUserEntry {
    name: String,
    client_cert_data: Option<String>,
    client_cert_file: Option<String>,
    client_key_data: Option<String>,
    client_key_file: Option<String>,
    token: Option<String>,
}

#[derive(Default)]
struct ParsedKubeconfigDoc {
    current_context: Option<String>,
    clusters: Vec<RawClusterEntry>,
    contexts: Vec<RawContextEntry>,
    users: Vec<RawUserEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None,
    Clusters,
    Contexts,
    Users,
}

#[derive(Deserialize)]
struct JsonKubeconfig {
    #[serde(rename = "current-context", default)]
    current_context: Option<String>,
    #[serde(default)]
    clusters: Vec<JsonNamedCluster>,
    #[serde(default)]
    contexts: Vec<JsonNamedContext>,
    #[serde(default)]
    users: Vec<JsonNamedUser>,
}

#[derive(Deserialize)]
struct JsonNamedCluster {
    #[serde(default)]
    name: String,
    #[serde(default)]
    cluster: JsonClusterSpec,
}

#[derive(Default, Deserialize)]
struct JsonClusterSpec {
    #[serde(default)]
    server: Option<String>,
    #[serde(rename = "certificate-authority-data", default)]
    ca_data: Option<String>,
    #[serde(rename = "certificate-authority", default)]
    ca_file: Option<String>,
}

#[derive(Deserialize)]
struct JsonNamedContext {
    #[serde(default)]
    name: String,
    #[serde(default)]
    context: JsonContextSpec,
}

#[derive(Default, Deserialize)]
struct JsonContextSpec {
    #[serde(default)]
    cluster: Option<String>,
    #[serde(default)]
    user: Option<String>,
}

#[derive(Deserialize)]
struct JsonNamedUser {
    #[serde(default)]
    name: String,
    #[serde(default)]
    user: JsonUserSpec,
}

#[derive(Default, Deserialize)]
struct JsonUserSpec {
    #[serde(rename = "client-certificate-data", default)]
    client_cert_data: Option<String>,
    #[serde(rename = "client-certificate", default)]
    client_cert_file: Option<String>,
    #[serde(rename = "client-key-data", default)]
    client_key_data: Option<String>,
    #[serde(rename = "client-key", default)]
    client_key_file: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

/// Reads and validates `/etc/kubernetes/admin.conf` (or configured kubeconfig path) using `O_NOFOLLOW`,
/// confining any file-based cert/key references strictly inside `pki_root`.
pub fn load_host_local_kubeconfig(
    path: &Path,
    pki_root: &Path,
) -> Result<HostLocalKubeconfigCreds, String> {
    let raw = read_regular_nofollow_utf8(path, MAX_HOST_KUBECONFIG_BYTES, "host kubeconfig")?;
    parse_host_local_kubeconfig_inner(&raw, pki_root, false)
}

/// Test-only kubeconfig loader supporting ephemeral loopback ports on local test TLS servers.
#[cfg(any(test, feature = "test-support"))]
pub fn load_host_local_kubeconfig_for_tests(
    path: &Path,
    pki_root: &Path,
    allow_loopback_ephemeral_port: bool,
) -> Result<HostLocalKubeconfigCreds, String> {
    let raw = read_regular_nofollow_utf8(path, MAX_HOST_KUBECONFIG_BYTES, "host kubeconfig")?;
    parse_host_local_kubeconfig_inner(&raw, pki_root, allow_loopback_ephemeral_port)
}

/// Pure-Rust kubeconfig YAML/JSON parser & SSRF endpoint validator using default `/etc/kubernetes/pki` confinement.
pub fn parse_host_local_kubeconfig_str(raw: &str) -> Result<HostLocalKubeconfigCreds, String> {
    parse_host_local_kubeconfig_inner(raw, Path::new(DEFAULT_K8S_PKI_ROOT), false)
}

/// Pure-Rust kubeconfig YAML/JSON parser & SSRF endpoint validator confining file-based certs/keys to `pki_root`.
pub fn parse_host_local_kubeconfig_str_with_pki_root(
    raw: &str,
    pki_root: &Path,
) -> Result<HostLocalKubeconfigCreds, String> {
    parse_host_local_kubeconfig_inner(raw, pki_root, false)
}

/// Test-only kubeconfig parser supporting ephemeral loopback ports alongside explicit `pki_root` confinement.
#[cfg(any(test, feature = "test-support"))]
pub fn parse_host_local_kubeconfig_str_for_tests(
    raw: &str,
    pki_root: &Path,
    allow_loopback_ephemeral_port: bool,
) -> Result<HostLocalKubeconfigCreds, String> {
    parse_host_local_kubeconfig_inner(raw, pki_root, allow_loopback_ephemeral_port)
}

fn parse_host_local_kubeconfig_inner(
    raw: &str,
    pki_root: &Path,
    allow_loopback_ephemeral_port: bool,
) -> Result<HostLocalKubeconfigCreds, String> {
    if raw.len() > MAX_HOST_KUBECONFIG_BYTES {
        return Err(format!(
            "host kubeconfig exceeds {MAX_HOST_KUBECONFIG_BYTES} byte limit"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("host kubeconfig is empty".to_owned());
    }
    let doc = if trimmed.starts_with('{') {
        parse_json_kubeconfig(trimmed)?
    } else {
        parse_yaml_kubeconfig(trimmed)
    };

    let selected_ctx = doc
        .current_context
        .as_deref()
        .and_then(|cc| doc.contexts.iter().find(|c| c.name == cc))
        .or_else(|| doc.contexts.first());

    let cluster = selected_ctx
        .and_then(|ctx| ctx.cluster.as_deref())
        .and_then(|cname| doc.clusters.iter().find(|c| c.name == cname))
        .or_else(|| doc.clusters.first())
        .ok_or_else(|| "host kubeconfig contains no cluster entry".to_owned())?;

    let server_url = cluster
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host kubeconfig cluster is missing server URL".to_owned())?
        .to_owned();

    validate_kubeconfig_server_url(&server_url, allow_loopback_ephemeral_port)?;

    let ca_pem = resolve_pem_material(
        cluster.ca_data.as_deref(),
        cluster.ca_file.as_deref(),
        pki_root,
        "certificate-authority",
    )?
    .map(|z| z.as_str().to_owned());

    let user = selected_ctx
        .and_then(|ctx| ctx.user.as_deref())
        .and_then(|uname| doc.users.iter().find(|u| u.name == uname))
        .or_else(|| doc.users.first());

    let (client_cert_pem, client_key_pem, bearer_token) = if let Some(u) = user {
        let cert = resolve_pem_material(
            u.client_cert_data.as_deref(),
            u.client_cert_file.as_deref(),
            pki_root,
            "client-certificate",
        )?
        .map(|z| z.as_str().to_owned());
        let key = resolve_pem_material(
            u.client_key_data.as_deref(),
            u.client_key_file.as_deref(),
            pki_root,
            "client-key",
        )?;
        let token = u
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.to_owned()));
        (cert, key, token)
    } else {
        (None, None, None)
    };

    if client_cert_pem.is_some() != client_key_pem.is_some() {
        return Err(
            "host kubeconfig must supply both client-certificate and client-key together"
                .to_owned(),
        );
    }
    if client_cert_pem.is_none() && bearer_token.is_none() {
        return Err(
            "host kubeconfig user must provide mTLS client cert+key or bearer token".to_owned(),
        );
    }

    Ok(HostLocalKubeconfigCreds {
        server_url,
        ca_pem,
        client_cert_pem,
        client_key_pem,
        bearer_token,
    })
}

fn validate_kubeconfig_server_url(
    raw: &str,
    allow_loopback_ephemeral_port: bool,
) -> Result<(), String> {
    if is_host_kubeconfig_https_endpoint(raw) {
        return Ok(());
    }
    #[cfg(any(test, feature = "test-support"))]
    if allow_loopback_ephemeral_port && is_loopback_https_test_origin(raw) {
        return Ok(());
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = allow_loopback_ephemeral_port;
    Err(format!(
        "host kubeconfig server URL '{raw}' rejected by SSRF guard (must be https:// literal loopback or RFC1918 IP on port 443/6443/8443)"
    ))
}

#[cfg(any(test, feature = "test-support"))]
fn is_loopback_https_test_origin(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return false;
    }
    let Some(port) = parsed.port_or_known_default() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(Host::Domain(dom)) => dom
            .trim_end_matches('.')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

fn parse_json_kubeconfig(raw: &str) -> Result<ParsedKubeconfigDoc, String> {
    let parsed: JsonKubeconfig =
        serde_json::from_str(raw).map_err(|err| format!("invalid JSON kubeconfig: {err}"))?;
    Ok(ParsedKubeconfigDoc {
        current_context: parsed.current_context,
        clusters: parsed
            .clusters
            .into_iter()
            .map(|c| RawClusterEntry {
                name: c.name,
                server: c.cluster.server,
                ca_data: c.cluster.ca_data,
                ca_file: c.cluster.ca_file,
            })
            .collect(),
        contexts: parsed
            .contexts
            .into_iter()
            .map(|c| RawContextEntry {
                name: c.name,
                cluster: c.context.cluster,
                user: c.context.user,
            })
            .collect(),
        users: parsed
            .users
            .into_iter()
            .map(|u| RawUserEntry {
                name: u.name,
                client_cert_data: u.user.client_cert_data,
                client_cert_file: u.user.client_cert_file,
                client_key_data: u.user.client_key_data,
                client_key_file: u.user.client_key_file,
                token: u.user.token,
            })
            .collect(),
    })
}

fn parse_yaml_kubeconfig(raw: &str) -> ParsedKubeconfigDoc {
    let mut doc = ParsedKubeconfigDoc::default();
    let mut section = TopSection::None;

    for raw_line in raw.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let indent = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        let body = &trimmed_end[indent..];

        let is_list_item = body.starts_with("- ") || body == "-";
        if indent == 0 && !is_list_item {
            if let Some((key, val)) = split_yaml_kv(body) {
                match key {
                    "clusters" => section = TopSection::Clusters,
                    "contexts" => section = TopSection::Contexts,
                    "users" => section = TopSection::Users,
                    "current-context" => {
                        section = TopSection::None;
                        if !val.is_empty() {
                            doc.current_context = Some(val);
                        }
                    }
                    _ => section = TopSection::None,
                }
            }
            continue;
        }

        let (is_item_start, content) = if let Some(rest) = body.strip_prefix("- ") {
            (true, rest.trim_start())
        } else if body == "-" {
            (true, "")
        } else {
            (false, body)
        };

        if is_item_start {
            match section {
                TopSection::Clusters => doc.clusters.push(RawClusterEntry::default()),
                TopSection::Contexts => doc.contexts.push(RawContextEntry::default()),
                TopSection::Users => doc.users.push(RawUserEntry::default()),
                TopSection::None => continue,
            }
        }

        if content.is_empty() {
            continue;
        }
        let Some((key, val)) = split_yaml_kv(content) else {
            continue;
        };
        if val.is_empty() {
            continue;
        }

        match section {
            TopSection::Clusters => {
                if let Some(entry) = doc.clusters.last_mut() {
                    match key {
                        "name" => entry.name = val,
                        "server" => entry.server = Some(val),
                        "certificate-authority-data" => entry.ca_data = Some(val),
                        "certificate-authority" => entry.ca_file = Some(val),
                        _ => {}
                    }
                }
            }
            TopSection::Contexts => {
                if let Some(entry) = doc.contexts.last_mut() {
                    match key {
                        "name" => entry.name = val,
                        "cluster" => entry.cluster = Some(val),
                        "user" => entry.user = Some(val),
                        _ => {}
                    }
                }
            }
            TopSection::Users => {
                if let Some(entry) = doc.users.last_mut() {
                    match key {
                        "name" => entry.name = val,
                        "client-certificate-data" => entry.client_cert_data = Some(val),
                        "client-certificate" => entry.client_cert_file = Some(val),
                        "client-key-data" => entry.client_key_data = Some(val),
                        "client-key" => entry.client_key_file = Some(val),
                        "token" => entry.token = Some(val),
                        _ => {}
                    }
                }
            }
            TopSection::None => {}
        }
    }

    doc
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_yaml_kv(line: &str) -> Option<(&str, String)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    let val_trimmed = v.trim();
    let unquoted = if (val_trimmed.starts_with('"')
        && val_trimmed.ends_with('"')
        && val_trimmed.len() >= 2)
        || (val_trimmed.starts_with('\'') && val_trimmed.ends_with('\'') && val_trimmed.len() >= 2)
    {
        &val_trimmed[1..val_trimmed.len() - 1]
    } else {
        val_trimmed
    };
    Some((key, unquoted.to_owned()))
}

fn resolve_pem_material(
    inline_b64: Option<&str>,
    file_path: Option<&str>,
    pki_root: &Path,
    field_name: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(b64) = inline_b64.map(str::trim).filter(|s| !s.is_empty()) {
        let compact = Zeroizing::new(
            b64.chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        );
        let mut decoded =
            Zeroizing::new(B64.decode(compact.as_bytes()).map_err(|_| {
                format!("host kubeconfig {field_name}-data contains invalid base64")
            })?);
        if decoded.is_empty() || decoded.len() > MAX_KUBECONFIG_MATERIAL_BYTES {
            return Err(format!(
                "host kubeconfig {field_name}-data decoded size out of bounds"
            ));
        }
        let pem_str = String::from_utf8(mem::take(&mut *decoded))
            .map_err(|_| format!("host kubeconfig {field_name}-data is not valid UTF-8 PEM"))?;
        return Ok(Some(Zeroizing::new(pem_str)));
    }

    if let Some(raw_path) = file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let path = Path::new(raw_path);
        if raw_path.contains('\0')
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            || !path.is_absolute()
        {
            return Err(format!(
                "host kubeconfig {field_name} file path must be an absolute normalized path inside `{}`",
                pki_root.display()
            ));
        }
        #[cfg(unix)]
        if raw_path.contains('\\') {
            return Err(format!(
                "host kubeconfig {field_name} file path must not contain backslashes"
            ));
        }
        let rel = path.strip_prefix(pki_root).map_err(|_| {
            format!(
                "host kubeconfig {field_name} file `{}` is outside confined PKI root `{}`",
                path.display(),
                pki_root.display()
            )
        })?;
        let components: Vec<&std::ffi::OsStr> = rel
            .components()
            .map(|c| match c {
                Component::Normal(seg) => Ok(seg),
                _ => Err(format!(
                    "host kubeconfig {field_name} file `{}` contains invalid path component",
                    path.display()
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        if components.is_empty() {
            return Err(format!(
                "host kubeconfig {field_name} file `{}` cannot point to PKI root directory itself",
                path.display()
            ));
        }
        let file = open_confined_regular_nofollow(pki_root, &components).map_err(|err| {
            format!(
                "failed opening confined {field_name} `{}` under `{}`: {err}",
                path.display(),
                pki_root.display()
            )
        })?;
        let pem =
            read_bounded_utf8_zeroizing(file, path, MAX_KUBECONFIG_MATERIAL_BYTES, field_name)?;
        return Ok(Some(pem));
    }

    Ok(None)
}

fn read_regular_nofollow_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let file = open_regular_nofollow(path)
        .map_err(|err| format!("failed opening {label} `{}`: {err}", path.display()))?;
    read_bounded_utf8_zeroizing(file, path, max_bytes, label)
}

fn read_bounded_utf8_zeroizing(
    file: File,
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let meta = file
        .metadata()
        .map_err(|err| format!("failed inspecting {label} `{}`: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{label} `{}` must be a regular file",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} `{}` exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading {label} `{}`: {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} `{}` exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let utf8 = String::from_utf8(mem::take(&mut *buf))
        .map_err(|_| format!("{label} `{}` must be valid UTF-8", path.display()))?;
    Ok(Zeroizing::new(utf8))
}

#[cfg(unix)]
fn open_confined_regular_nofollow(
    root: &Path,
    components: &[&std::ffi::OsStr],
) -> std::io::Result<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let mut cur_fd = openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let root_st =
        fstat(&cur_fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(root_st.st_mode) != FileType::Directory {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PKI root is not a regular directory",
        ));
    }

    let (leaf, dirs) = components
        .split_last()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty path"))?;
    for dir_seg in dirs {
        let next_fd = openat(
            &cur_fd,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        let st =
            fstat(&next_fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "intermediate path component is not a directory",
            ));
        }
        cur_fd = next_fd;
    }

    let leaf_fd = openat(
        &cur_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let leaf_st =
        fstat(&leaf_fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(leaf_st.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(File::from(leaf_fd))
}

#[cfg(not(unix))]
fn open_confined_regular_nofollow(
    root: &Path,
    components: &[&std::ffi::OsStr],
) -> std::io::Result<File> {
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PKI root is not a regular non-symlink directory",
        ));
    }
    let mut cur = root.to_path_buf();
    let (leaf, dirs) = components
        .split_last()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty path"))?;
    for dir_seg in dirs {
        cur.push(dir_seg);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "intermediate path component is a symlink or not a directory",
            ));
        }
    }
    cur.push(leaf);
    let leaf_meta = fs::symlink_metadata(&cur)?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular non-symlink file",
        ));
    }
    File::open(&cur)
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let st = fstat(&fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular non-symlink file",
        ));
    }
    File::open(path)
}
