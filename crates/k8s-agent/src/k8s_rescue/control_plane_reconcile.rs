//! Post-etcd-recovery Kubernetes control-plane reconciliation:
//! - Break-glass `super-admin.conf` -> `kubeadm:cluster-admins` ClusterRoleBinding restoration
//!   (strictly sibling file, `O_NOFOLLOW`, `pki_dir`-confined, in-RAM `Zeroizing` only)
//! - Shell-free `kubeadm` ConfigMap / bootstrap-token / core addon reconciliation with
//!   `HOME=/tmp` and `KUBECONFIG` child sandbox hygiene
//! - Zero-SSH CNI DaemonSet reconciliation (`cilium` CLI with `helm` fallback & cached `ctr` image detection)
//! - `kubelet` CrashLoopBackOff reset & live node readiness logging.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use common::InStreamRedactor;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use crate::config::zero_ssh::K8S_RECONCILE_HTTP_TIMEOUT;
use crate::config::zero_ssh::{
    CILIUM_HELM_REPO_URL, ETCD_REPAIR_CTR_TIMEOUT, ETCD_REPAIR_KUBEADM_TIMEOUT,
    K8S_RECONCILE_RBAC_PROBE_RETRY_DELAY,
};
use crate::k8s_kubeconfig::HostLocalKubeconfigCreds;
#[cfg(not(any(test, feature = "test-support")))]
use crate::k8s_kubeconfig::load_host_local_kubeconfig;
#[cfg(any(test, feature = "test-support"))]
use crate::k8s_kubeconfig::load_host_local_kubeconfig_for_tests;

use super::etcd_repair::{
    EtcdRepairPaths, combine_non_empty, list_cni_configs, open_regular_nofollow,
    restart_kubelet_best_effort, tcp_port_listening,
};
use super::{CommandExecError, run_bounded_command, run_bounded_command_with_env};

/// Sibling break-glass kubeconfig filename created by `kubeadm` (`v1.29+`) in `/etc/kubernetes/`.
pub const SUPER_ADMIN_KUBECONFIG_FILENAME: &str = "super-admin.conf";
/// Parent base directory under which per-run `0700` ephemeral sandbox `HOME` directories are created on Unix.
pub const CHILD_SANDBOX_HOME: &str = "/tmp";

const MAX_RECONCILE_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_STATIC_MANIFEST_BYTES: u64 = 256 * 1024;
const RBAC_PROBE_MAX_ATTEMPTS: usize = 4;
const KNOWN_CNI_DAEMONSETS: [&str; 4] = ["cilium", "kube-flannel-ds", "calico-node", "kindnet"];
const CLUSTER_ROLE_BINDINGS_PATH: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
const CLUSTER_ADMINS_CRB_NAME: &str = "kubeadm:cluster-admins";
const KUBEADM_CONFIGMAP_PATH: &str = "/api/v1/namespaces/kube-system/configmaps/kubeadm-config";
const KUBE_SYSTEM_DAEMONSETS_PATH: &str = "/apis/apps/v1/namespaces/kube-system/daemonsets";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KubeadmConfigMapState {
    Exists,
    Missing,
    Unknown,
}

struct ReconcileK8sHttp {
    client: Client,
    server_url: String,
    bearer_token: Option<Zeroizing<String>>,
}

impl ReconcileK8sHttp {
    async fn request_json(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), String> {
        let url = format!("{}{path_and_query}", self.server_url);
        let mut req = self
            .client
            .request(method, &url)
            .header(ACCEPT, HeaderValue::from_static("application/json"));

        if let Some(ref tok) = self.bearer_token {
            let mut bearer = Zeroizing::new(format!("Bearer {}", tok.trim()));
            let mut hdr = HeaderValue::from_str(&bearer)
                .map_err(|_| "kubeconfig bearer token contains invalid header bytes".to_owned())?;
            hdr.set_sensitive(true);
            bearer.clear();
            req = req.header(AUTHORIZATION, hdr);
        }

        if let Some(payload) = body {
            let encoded = serde_json::to_vec(payload)
                .map_err(|err| format!("failed encoding JSON request body: {err}"))?;
            req = req
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(encoded);
        }

        let mut resp = req.send().await.map_err(|err| {
            InStreamRedactor::redact_str(&format!("k8s API request {path_and_query} failed: {err}"))
        })?;
        let status = resp.status();
        let mut raw = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            InStreamRedactor::redact_str(&format!(
                "reading k8s API response {path_and_query} failed: {err}"
            ))
        })? {
            if raw.len().saturating_add(chunk.len()) > MAX_RECONCILE_HTTP_BODY_BYTES {
                return Err(format!(
                    "k8s API response {path_and_query} exceeded {MAX_RECONCILE_HTTP_BODY_BYTES} byte cap"
                ));
            }
            raw.extend_from_slice(&chunk);
        }
        let parsed = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap_or(Value::Null)
        };
        Ok((status, parsed))
    }
}

/// RAII guard for ephemeral `0600` `/tmp/k8sagents-kubeadm-reconcile-<uuid>.yaml` configuration files.
struct EphemeralKubeadmConfigFile(PathBuf);

impl EphemeralKubeadmConfigFile {
    fn create_0600(contents: &str) -> io::Result<Self> {
        let base_dir = ephemeral_config_base_dir();
        let path = base_dir.join(format!(
            "k8sagents-kubeadm-reconcile-{}.yaml",
            Uuid::new_v4().simple()
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        let guard = Self(path);
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralKubeadmConfigFile {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.0.display(),
                error = %err,
                "failed removing ephemeral kubeadm reconcile config file"
            );
        }
    }
}

#[cfg(unix)]
fn ephemeral_config_base_dir() -> PathBuf {
    PathBuf::from(CHILD_SANDBOX_HOME)
}

#[cfg(not(unix))]
fn ephemeral_config_base_dir() -> PathBuf {
    std::env::temp_dir()
}

/// RAII guard for an ephemeral private `0700` per-run sandbox directory injected as
/// `HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, and `XDG_DATA_HOME` for child CLIs.
struct EphemeralSandboxHomeDir {
    root: PathBuf,
    root_str: String,
    xdg_cache_str: String,
    xdg_config_str: String,
    xdg_data_str: String,
}

#[cfg(unix)]
fn create_private_dir_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir_0700(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().create(path)
}

impl EphemeralSandboxHomeDir {
    fn create_0700() -> io::Result<Self> {
        let base_dir = ephemeral_config_base_dir();
        let root = base_dir.join(format!(
            "k8sagents-reconcile-home-{}",
            Uuid::new_v4().simple()
        ));
        create_private_dir_0700(&root)?;
        let cache_dir = root.join("cache");
        let config_dir = root.join("config");
        let data_dir = root.join("data");
        let guard = Self {
            root_str: root.to_string_lossy().into_owned(),
            xdg_cache_str: cache_dir.to_string_lossy().into_owned(),
            xdg_config_str: config_dir.to_string_lossy().into_owned(),
            xdg_data_str: data_dir.to_string_lossy().into_owned(),
            root,
        };
        for sub in [&cache_dir, &config_dir, &data_dir] {
            create_private_dir_0700(sub)?;
        }
        Ok(guard)
    }

    #[cfg(test)]
    fn path(&self) -> &Path {
        &self.root
    }

    fn child_envs<'a>(&'a self, admin_kubeconfig: &'a str) -> [(&'a str, &'a str); 5] {
        [
            ("HOME", self.root_str.as_str()),
            ("XDG_CACHE_HOME", self.xdg_cache_str.as_str()),
            ("XDG_CONFIG_HOME", self.xdg_config_str.as_str()),
            ("XDG_DATA_HOME", self.xdg_data_str.as_str()),
            ("KUBECONFIG", admin_kubeconfig),
        ]
    }
}

impl Drop for EphemeralSandboxHomeDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.root)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.root.display(),
                error = %err,
                "failed removing ephemeral reconcile sandbox home directory"
            );
        }
    }
}

async fn create_sandbox_home(log_lines: &mut Vec<String>) -> Option<EphemeralSandboxHomeDir> {
    match tokio::task::spawn_blocking(EphemeralSandboxHomeDir::create_0700).await {
        Ok(Ok(guard)) => Some(guard),
        Ok(Err(err)) => {
            log_lines.push(format!(
                "[reconcile] warning: creating private 0700 sandbox HOME dir failed: {err}; skipped child CLI execution"
            ));
            None
        }
        Err(err) => {
            log_lines.push(format!(
                "[reconcile] warning: sandbox HOME creation task join failed: {err}; skipped child CLI execution"
            ));
            None
        }
    }
}

/// Reconciles Kubernetes control-plane RBAC (`kubeadm:cluster-admins`), `kubeadm` ConfigMaps/addons,
/// CNI DaemonSets (`cilium` / `helm`), and `kubelet` readiness after Tier-1 or Tier-2 etcd recovery.
pub async fn reconcile_control_plane_after_etcd_recovery(
    paths: &EtcdRepairPaths,
    is_tier2: bool,
    log_lines: &mut Vec<String>,
) {
    let super_admin_path = resolve_sibling_super_admin_path(&paths.admin_kubeconfig_path);
    if is_unsafe_kubeconfig_path(&paths.admin_kubeconfig_path) {
        log_lines.push(
            "[reconcile] security warning: symlinked or non-regular kubeconfig rejected; skipped control-plane RBAC/addon reconciliation"
                .to_owned(),
        );
        return;
    }
    let admin_exists = is_regular_non_symlink(&paths.admin_kubeconfig_path);
    let super_exists = super_admin_path
        .as_deref()
        .is_some_and(is_regular_non_symlink);

    if !admin_exists && !super_exists {
        if is_symlink_path(&paths.admin_kubeconfig_path)
            || super_admin_path
                .as_deref()
                .is_some_and(is_unsafe_kubeconfig_path)
        {
            log_lines.push(
                "[reconcile] security warning: symlinked or non-regular kubeconfig rejected; skipped control-plane RBAC/addon reconciliation"
                    .to_owned(),
            );
            return;
        }
        log_lines.push(
            "[reconcile] no host kubeconfig present; skipped control-plane RBAC/addon reconciliation"
                .to_owned(),
        );
        if is_tier2 {
            if let Some(sandbox_home) = create_sandbox_home(log_lines).await {
                let admin_kc_str = paths.admin_kubeconfig_path.to_string_lossy().into_owned();
                let envs = sandbox_home.child_envs(&admin_kc_str);
                run_kubeadm_phases(
                    paths,
                    &envs,
                    &[
                        &["init", "phase", "upload-config", "all"],
                        &["init", "phase", "addon", "all"],
                    ],
                    log_lines,
                )
                .await;
            }
            let _cni_files = read_cni_configs_logged(paths, log_lines).await;
            restart_kubelet_best_effort(paths, log_lines).await;
        }
        return;
    }

    if !ensure_apiserver_listening(paths, log_lines).await {
        return;
    }

    let admin_http =
        match load_kubeconfig_http_client(&paths.admin_kubeconfig_path, &paths.pki_dir).await {
            Ok(client) => client,
            Err(err) => {
                log_lines.push(format!(
                    "[reconcile] warning: failed loading admin kubeconfig `{}`: {}",
                    paths.admin_kubeconfig_path.display(),
                    InStreamRedactor::redact_str(&err)
                ));
                return;
            }
        };

    reconcile_cluster_admins_rbac(
        &admin_http,
        super_admin_path.as_deref(),
        &paths.pki_dir,
        log_lines,
    )
    .await;

    if let Some(sandbox_home) = create_sandbox_home(log_lines).await {
        let admin_kc_str = paths.admin_kubeconfig_path.to_string_lossy().into_owned();
        let envs = sandbox_home.child_envs(&admin_kc_str);
        reconcile_kubeadm_config_and_addons(paths, &admin_http, &envs, log_lines).await;
        reconcile_cni_daemonset(paths, &admin_http, &envs, log_lines).await;
    }

    restart_kubelet_best_effort(paths, log_lines).await;
    log_live_node_readiness(&admin_http, log_lines).await;
}

async fn ensure_apiserver_listening(paths: &EtcdRepairPaths, log_lines: &mut Vec<String>) -> bool {
    if tcp_port_listening(paths.apiserver_probe_addr).await {
        return true;
    }
    log_lines.push(format!(
        "[reconcile] apiserver {} not listening yet; restarting kubelet to clear CrashLoopBackOff",
        paths.apiserver_probe_addr
    ));
    restart_kubelet_best_effort(paths, log_lines).await;

    let deadline = tokio::time::Instant::now() + paths.tier2_probe_budget;
    loop {
        if tcp_port_listening(paths.apiserver_probe_addr).await {
            log_lines.push(format!(
                "[reconcile] apiserver {} is listening",
                paths.apiserver_probe_addr
            ));
            return true;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            log_lines.push(format!(
                "[reconcile] warning: apiserver {} remained unreachable after {}s; skipped RBAC/addon reconciliation",
                paths.apiserver_probe_addr,
                paths.tier2_probe_budget.as_secs()
            ));
            return false;
        }
        let sleep_for = paths
            .probe_interval
            .min(deadline.saturating_duration_since(now));
        if sleep_for.is_zero() {
            return false;
        }
        tokio::time::sleep(sleep_for).await;
    }
}

async fn reconcile_cluster_admins_rbac(
    admin_http: &ReconcileK8sHttp,
    super_admin_path: Option<&Path>,
    pki_dir: &Path,
    log_lines: &mut Vec<String>,
) {
    let mut nodes_probe = Err("not attempted".to_owned());
    for attempt in 1..=RBAC_PROBE_MAX_ATTEMPTS {
        nodes_probe = admin_http
            .request_json(Method::GET, "/api/v1/nodes?limit=1", None)
            .await;
        let transient = match &nodes_probe {
            Ok((st, _)) => st.is_server_error(),
            Err(_) => true,
        };
        if !transient || attempt == RBAC_PROBE_MAX_ATTEMPTS {
            break;
        }
        log_lines.push(format!(
            "[reconcile] admin.conf /api/v1/nodes?limit=1 transient failure (attempt {attempt}/{RBAC_PROBE_MAX_ATTEMPTS}); retrying in {}s",
            K8S_RECONCILE_RBAC_PROBE_RETRY_DELAY.as_secs()
        ));
        tokio::time::sleep(K8S_RECONCILE_RBAC_PROBE_RETRY_DELAY).await;
    }
    let needs_crb = match nodes_probe {
        Ok((StatusCode::FORBIDDEN, _)) => {
            log_lines.push(
                "[reconcile] admin.conf GET /api/v1/nodes?limit=1 returned 403 Forbidden; kubeadm:cluster-admins RBAC restoration required"
                    .to_owned(),
            );
            true
        }
        Ok((st, _)) if st.is_success() => {
            let crb_path = format!("{CLUSTER_ROLE_BINDINGS_PATH}/{CLUSTER_ADMINS_CRB_NAME}");
            match admin_http.request_json(Method::GET, &crb_path, None).await {
                Ok((StatusCode::FORBIDDEN | StatusCode::NOT_FOUND, _)) => {
                    log_lines.push(format!(
                        "[reconcile] ClusterRoleBinding {CLUSTER_ADMINS_CRB_NAME} missing/inaccessible; restoring via super-admin.conf"
                    ));
                    true
                }
                Ok((crb_st, _)) => {
                    log_lines.push(format!(
                        "[reconcile] admin.conf RBAC healthy (nodes={}, crb={})",
                        st.as_u16(),
                        crb_st.as_u16()
                    ));
                    false
                }
                Err(err) => {
                    log_lines.push(format!("[reconcile] CRB check warning: {err}"));
                    false
                }
            }
        }
        Ok((other, _)) => {
            log_lines.push(format!(
                "[reconcile] admin.conf /api/v1/nodes?limit=1 returned HTTP {}",
                other.as_u16()
            ));
            false
        }
        Err(err) => {
            log_lines.push(format!(
                "[reconcile] admin.conf /api/v1/nodes?limit=1 probe warning: {err}"
            ));
            false
        }
    };

    if !needs_crb {
        return;
    }

    let Some(super_path) = super_admin_path else {
        log_lines.push(
            "[reconcile] warning: could not resolve sibling super-admin.conf path; cannot restore RBAC"
                .to_owned(),
        );
        return;
    };
    if !is_regular_non_symlink(super_path) {
        log_lines.push(format!(
            "[reconcile] warning: sibling `{}` missing or symlink; refused break-glass RBAC restore",
            super_path.display()
        ));
        return;
    }

    // Tight lexical scope guarantees `super-admin.conf` client key (`Zeroizing`) and HTTP client
    // are zeroized and dropped immediately after restoring `kubeadm:cluster-admins`.
    {
        match load_kubeconfig_http_client(super_path, pki_dir).await {
            Ok(super_http) => {
                let crb_payload = build_cluster_admins_crb_json();
                match super_http
                    .request_json(Method::POST, CLUSTER_ROLE_BINDINGS_PATH, Some(&crb_payload))
                    .await
                {
                    Ok((st, _)) if st.is_success() => {
                        log_lines.push(format!(
                            "[reconcile] break-glass super-admin.conf created ClusterRoleBinding {CLUSTER_ADMINS_CRB_NAME} (HTTP {})",
                            st.as_u16()
                        ));
                    }
                    Ok((StatusCode::CONFLICT, _)) => {
                        let put_path =
                            format!("{CLUSTER_ROLE_BINDINGS_PATH}/{CLUSTER_ADMINS_CRB_NAME}");
                        match super_http
                            .request_json(Method::PUT, &put_path, Some(&crb_payload))
                            .await
                        {
                            Ok((put_st, _)) => {
                                log_lines.push(format!(
                                    "[reconcile] break-glass super-admin.conf idempotently updated ClusterRoleBinding {CLUSTER_ADMINS_CRB_NAME} after 409 Conflict (HTTP {})",
                                    put_st.as_u16()
                                ));
                            }
                            Err(err) => {
                                log_lines.push(format!(
                                    "[reconcile] break-glass CRB PUT after 409 failed: {err}"
                                ));
                            }
                        }
                    }
                    Ok((st, _)) => {
                        log_lines.push(format!(
                            "[reconcile] warning: break-glass CRB POST returned HTTP {}",
                            st.as_u16()
                        ));
                    }
                    Err(err) => {
                        log_lines.push(format!(
                            "[reconcile] warning: break-glass CRB POST failed: {err}"
                        ));
                    }
                }
            }
            Err(err) => {
                log_lines.push(format!(
                    "[reconcile] warning: failed loading sibling super-admin.conf: {}",
                    InStreamRedactor::redact_str(&err)
                ));
                return;
            }
        }
    }

    match admin_http
        .request_json(Method::GET, "/api/v1/nodes?limit=1", None)
        .await
    {
        Ok((st, _)) => {
            log_lines.push(format!(
                "[reconcile] post-RBAC verification admin.conf /api/v1/nodes?limit=1 -> HTTP {}",
                st.as_u16()
            ));
        }
        Err(err) => {
            log_lines.push(format!("[reconcile] post-RBAC verification warning: {err}"));
        }
    }
}

async fn reconcile_kubeadm_config_and_addons(
    paths: &EtcdRepairPaths,
    admin_http: &ReconcileK8sHttp,
    envs: &[(&str, &str)],
    log_lines: &mut Vec<String>,
) {
    let manifests_dir = paths.manifests_dir.clone();
    let (pod_cidr, svc_cidr) = tokio::task::spawn_blocking(move || {
        let pod = extract_manifest_flag_value(
            &manifests_dir.join("kube-controller-manager.yaml"),
            "--cluster-cidr=",
        );
        let svc = extract_manifest_flag_value(
            &manifests_dir.join("kube-apiserver.yaml"),
            "--service-cluster-ip-range=",
        );
        (pod, svc)
    })
    .await
    .unwrap_or((None, None));

    let git_version = match admin_http.request_json(Method::GET, "/version", None).await {
        Ok((st, val)) if st.is_success() => val
            .get("gitVersion")
            .and_then(Value::as_str)
            .filter(|v| is_safe_k8s_git_version(v))
            .map(ToOwned::to_owned),
        _ => None,
    };

    let cm_state = match admin_http
        .request_json(Method::GET, KUBEADM_CONFIGMAP_PATH, None)
        .await
    {
        Ok((st, _)) if st.is_success() => {
            log_lines.push(format!(
                "[reconcile] kubeadm-config ConfigMap already present (HTTP {}); preserving existing cluster configuration",
                st.as_u16()
            ));
            KubeadmConfigMapState::Exists
        }
        Ok((StatusCode::NOT_FOUND, _)) => KubeadmConfigMapState::Missing,
        Ok((st, _)) => {
            log_lines.push(format!(
                "[reconcile] kubeadm-config ConfigMap check returned HTTP {}",
                st.as_u16()
            ));
            KubeadmConfigMapState::Unknown
        }
        Err(err) => {
            log_lines.push(format!(
                "[reconcile] kubeadm-config ConfigMap check warning: {err}"
            ));
            KubeadmConfigMapState::Unknown
        }
    };

    let mut custom_upload_ok = false;
    if cm_state == KubeadmConfigMapState::Missing && (pod_cidr.is_some() || svc_cidr.is_some()) {
        let yaml = render_kubeadm_cluster_config_yaml(
            git_version.as_deref(),
            pod_cidr.as_deref(),
            svc_cidr.as_deref(),
        );
        let guard_res =
            tokio::task::spawn_blocking(move || EphemeralKubeadmConfigFile::create_0600(&yaml))
                .await;
        match guard_res {
            Ok(Ok(ephemeral_cfg)) => {
                let cfg_path_str = ephemeral_cfg.path().to_string_lossy().into_owned();
                let args = vec![
                    "init".to_owned(),
                    "phase".to_owned(),
                    "upload-config".to_owned(),
                    "kubeadm".to_owned(),
                    "--config".to_owned(),
                    cfg_path_str,
                ];
                match run_bounded_command_with_env(
                    &paths.kubeadm_bin,
                    &args,
                    envs,
                    ETCD_REPAIR_KUBEADM_TIMEOUT,
                )
                .await
                {
                    Ok(out) => {
                        custom_upload_ok = true;
                        let text = combine_non_empty(&out.stdout, &out.stderr);
                        log_lines.push(format!(
                            "[reconcile] kubeadm init phase upload-config kubeadm ok: {}",
                            if text.is_empty() { "done" } else { &text }
                        ));
                    }
                    Err(err) => {
                        log_lines.push(format!(
                            "[reconcile] kubeadm upload-config kubeadm fallback to upload-config all: {}",
                            err.into_agent_err(&paths.kubeadm_bin).1
                        ));
                    }
                }
                drop(ephemeral_cfg);
            }
            Ok(Err(err)) => {
                log_lines.push(format!(
                    "[reconcile] warning: creating ephemeral kubeadm config failed: {err}"
                ));
            }
            Err(err) => {
                log_lines.push(format!(
                    "[reconcile] warning: ephemeral kubeadm config task join failed: {err}"
                ));
            }
        }
    }

    let mut phases: Vec<&[&str]> = Vec::with_capacity(3);
    if cm_state == KubeadmConfigMapState::Missing && !custom_upload_ok {
        // `upload-config all` covers both kubeadm and kubelet ConfigMaps; do not invoke `upload-config kubelet` twice.
        phases.push(&["init", "phase", "upload-config", "all"]);
    } else {
        // Never overwrite an existing `kubeadm-config` (or freshly uploaded custom config) with default `upload-config all`.
        phases.push(&["init", "phase", "upload-config", "kubelet"]);
    }
    phases.push(&["init", "phase", "bootstrap-token"]);
    phases.push(&["init", "phase", "addon", "all"]);

    run_kubeadm_phases(paths, envs, &phases, log_lines).await;
}

async fn run_kubeadm_phases(
    paths: &EtcdRepairPaths,
    envs: &[(&str, &str)],
    phases: &[&[&str]],
    log_lines: &mut Vec<String>,
) {
    for &phase_args in phases {
        let args: Vec<String> = phase_args.iter().map(|s| (*s).to_owned()).collect();
        match run_bounded_command_with_env(
            &paths.kubeadm_bin,
            &args,
            envs,
            ETCD_REPAIR_KUBEADM_TIMEOUT,
        )
        .await
        {
            Ok(out) => {
                let text = combine_non_empty(&out.stdout, &out.stderr);
                log_lines.push(format!(
                    "[reconcile] kubeadm {} ok: {}",
                    phase_args.join(" "),
                    if text.is_empty() { "done" } else { &text }
                ));
            }
            Err(CommandExecError::NotFound(_)) => {
                log_lines.push(format!(
                    "[reconcile] kubeadm binary '{}' not found; skipped {}",
                    paths.kubeadm_bin,
                    phase_args.join(" ")
                ));
                break;
            }
            Err(CommandExecError::ExitFailed { code, detail }) => {
                let non_fatal = detail.to_ascii_lowercase().contains("already exists");
                log_lines.push(format!(
                    "[reconcile] kubeadm {} exited {code} (non_fatal={non_fatal}): {detail}",
                    phase_args.join(" ")
                ));
            }
            Err(err) => {
                log_lines.push(format!(
                    "[reconcile] kubeadm {} warning: {}",
                    phase_args.join(" "),
                    err.into_agent_err(&paths.kubeadm_bin).1
                ));
            }
        }
    }
}

async fn read_cni_configs_logged(
    paths: &EtcdRepairPaths,
    log_lines: &mut Vec<String>,
) -> Vec<String> {
    let cni_dir = paths.cni_dir.clone();
    let cni_files = tokio::task::spawn_blocking(move || list_cni_configs(&cni_dir))
        .await
        .unwrap_or_default();
    log_lines.push(format!(
        "[reconcile] CNI configs under {}: {}",
        paths.cni_dir.display(),
        if cni_files.is_empty() {
            "none found".to_owned()
        } else {
            cni_files.join(", ")
        }
    ));
    cni_files
}

async fn reconcile_cni_daemonset(
    paths: &EtcdRepairPaths,
    admin_http: &ReconcileK8sHttp,
    envs: &[(&str, &str)],
    log_lines: &mut Vec<String>,
) {
    let cni_files = read_cni_configs_logged(paths, log_lines).await;

    let existing_cni = match admin_http
        .request_json(Method::GET, KUBE_SYSTEM_DAEMONSETS_PATH, None)
        .await
    {
        Ok((st, val)) if st.is_success() => find_existing_cni_daemonset(&val),
        Ok((st, _)) => {
            log_lines.push(format!(
                "[reconcile] kube-system daemonsets probe returned HTTP {}; skipped CNI install",
                st.as_u16()
            ));
            return;
        }
        Err(err) => {
            log_lines.push(format!(
                "[reconcile] kube-system daemonsets probe warning: {err}; skipped CNI install"
            ));
            return;
        }
    };

    if let Some(ds_name) = existing_cni {
        log_lines.push(format!(
            "[reconcile] CNI DaemonSet '{ds_name}' already present in kube-system"
        ));
        return;
    }

    let cni_has_cilium = cni_files
        .iter()
        .any(|f| f.to_ascii_lowercase().contains("cilium"));
    let ctr_args = ["-n", "k8s.io", "images", "ls", "-q"].map(str::to_owned);
    let cached_cilium_ver =
        match run_bounded_command(&paths.ctr_bin, &ctr_args, ETCD_REPAIR_CTR_TIMEOUT).await {
            Ok(out) => extract_cached_cilium_version(&out.stdout),
            Err(_) => None,
        };

    if !cni_has_cilium && cached_cilium_ver.is_none() {
        log_lines.push(
            "[reconcile] no CNI DaemonSet present in kube-system and no Cilium indicators found"
                .to_owned(),
        );
        return;
    }

    let cilium_res = if let Some(ref ver) = cached_cilium_ver {
        let ver_args = vec![
            "install".to_owned(),
            "--version".to_owned(),
            ver.clone(),
            "--wait=false".to_owned(),
        ];
        match run_bounded_command_with_env(
            &paths.cilium_bin,
            &ver_args,
            envs,
            ETCD_REPAIR_KUBEADM_TIMEOUT,
        )
        .await
        {
            Err(CommandExecError::ExitFailed { code, detail }) => {
                log_lines.push(format!(
                    "[reconcile] cilium install --version {ver} exited {code} ({detail}); retrying without --version"
                ));
                let fallback_args = vec!["install".to_owned(), "--wait=false".to_owned()];
                run_bounded_command_with_env(
                    &paths.cilium_bin,
                    &fallback_args,
                    envs,
                    ETCD_REPAIR_KUBEADM_TIMEOUT,
                )
                .await
            }
            other => other,
        }
    } else {
        let args = vec!["install".to_owned(), "--wait=false".to_owned()];
        run_bounded_command_with_env(&paths.cilium_bin, &args, envs, ETCD_REPAIR_KUBEADM_TIMEOUT)
            .await
    };

    match cilium_res {
        Ok(out) => {
            let text = combine_non_empty(&out.stdout, &out.stderr);
            log_lines.push(format!(
                "[reconcile] cilium install ok: {}",
                if text.is_empty() { "done" } else { &text }
            ));
        }
        Err(CommandExecError::NotFound(_)) => {
            let mut helm_args = vec![
                "upgrade".to_owned(),
                "--install".to_owned(),
                "cilium".to_owned(),
                "cilium".to_owned(),
                "--repo".to_owned(),
                CILIUM_HELM_REPO_URL.to_owned(),
                "--namespace".to_owned(),
                "kube-system".to_owned(),
            ];
            if let Some(ref ver) = cached_cilium_ver {
                helm_args.push("--version".to_owned());
                helm_args.push(ver.clone());
            }
            match run_bounded_command_with_env(
                &paths.helm_bin,
                &helm_args,
                envs,
                ETCD_REPAIR_KUBEADM_TIMEOUT,
            )
            .await
            {
                Ok(out) => {
                    let text = combine_non_empty(&out.stdout, &out.stderr);
                    log_lines.push(format!(
                        "[reconcile] helm upgrade --install cilium ok: {}",
                        if text.is_empty() { "done" } else { &text }
                    ));
                }
                Err(CommandExecError::NotFound(_)) => {
                    let ver_note = cached_cilium_ver.as_deref().unwrap_or("unknown");
                    log_lines.push(format!(
                        "[reconcile] warning: neither cilium ('{}') nor helm ('{}') binary installed; cached cilium image version={ver_note}",
                        paths.cilium_bin, paths.helm_bin
                    ));
                }
                Err(err) => {
                    log_lines.push(format!(
                        "[reconcile] helm cilium install warning: {}",
                        err.into_agent_err(&paths.helm_bin).1
                    ));
                }
            }
        }
        Err(err) => {
            log_lines.push(format!(
                "[reconcile] cilium install warning: {}",
                err.into_agent_err(&paths.cilium_bin).1
            ));
        }
    }
}

async fn log_live_node_readiness(admin_http: &ReconcileK8sHttp, log_lines: &mut Vec<String>) {
    match admin_http
        .request_json(Method::GET, "/api/v1/nodes", None)
        .await
    {
        Ok((st, val)) if st.is_success() => {
            let summary = summarize_nodes_readiness(&val);
            log_lines.push(format!(
                "[reconcile] live nodes: {}",
                if summary.is_empty() {
                    "none reported".to_owned()
                } else {
                    summary.join(", ")
                }
            ));
        }
        Ok((st, _)) => {
            log_lines.push(format!(
                "[reconcile] live nodes probe returned HTTP {}",
                st.as_u16()
            ));
        }
        Err(err) => {
            log_lines.push(format!("[reconcile] live nodes probe warning: {err}"));
        }
    }
}

fn resolve_sibling_super_admin_path(admin_kubeconfig_path: &Path) -> Option<PathBuf> {
    admin_kubeconfig_path
        .parent()
        .map(|parent| parent.join(SUPER_ADMIN_KUBECONFIG_FILENAME))
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn is_unsafe_kubeconfig_path(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
}

async fn load_kubeconfig_http_client(
    kubeconfig_path: &Path,
    pki_dir: &Path,
) -> Result<ReconcileK8sHttp, String> {
    let kc = kubeconfig_path.to_path_buf();
    let pki = pki_dir.to_path_buf();
    let creds = tokio::task::spawn_blocking(move || {
        #[cfg(any(test, feature = "test-support"))]
        {
            load_host_local_kubeconfig_for_tests(&kc, &pki, true)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            load_host_local_kubeconfig(&kc, &pki)
        }
    })
    .await
    .map_err(|err| format!("kubeconfig reader task failed: {err}"))??;

    build_reconcile_http_client(&creds)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn build_reconcile_http_client(
    creds: &HostLocalKubeconfigCreds,
) -> Result<ReconcileK8sHttp, String> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .connect_timeout(K8S_RECONCILE_HTTP_TIMEOUT)
        .timeout(K8S_RECONCILE_HTTP_TIMEOUT);

    if let Some(ca_pem) = creds.ca_pem.as_deref() {
        builder = builder.tls_built_in_root_certs(false);
        let certs = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
            .map_err(|err| format!("invalid kubeconfig CA PEM: {err}"))?;
        if certs.is_empty() {
            return Err("kubeconfig CA PEM contains no X.509 certificates".to_owned());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let (Some(cert_pem), Some(key_pem)) = (
        creds.client_cert_pem.as_deref(),
        creds.client_key_pem.as_ref(),
    ) {
        let mut combined = Zeroizing::new(Vec::with_capacity(cert_pem.len() + key_pem.len() + 2));
        combined.extend_from_slice(cert_pem.as_bytes());
        if !cert_pem.ends_with('\n') {
            combined.push(b'\n');
        }
        combined.extend_from_slice(key_pem.as_bytes());
        let identity = reqwest::Identity::from_pem(&combined)
            .map_err(|err| format!("invalid kubeconfig mTLS client identity PEM: {err}"))?;
        builder = builder.identity(identity);
    }

    let client = builder
        .build()
        .map_err(|err| format!("failed building reconcile HTTPS client: {err}"))?;
    Ok(ReconcileK8sHttp {
        client,
        server_url: creds.server_url.trim_end_matches('/').to_owned(),
        bearer_token: creds.bearer_token.clone(),
    })
}

#[cfg(all(target_os = "windows", target_env = "gnu", not(test)))]
fn build_reconcile_http_client(
    _creds: &HostLocalKubeconfigCreds,
) -> Result<ReconcileK8sHttp, String> {
    Err("control-plane reconcile HTTPS client requires non-windows-gnu build".to_owned())
}

#[cfg(all(target_os = "windows", target_env = "gnu", test))]
fn build_reconcile_http_client(
    creds: &HostLocalKubeconfigCreds,
) -> Result<ReconcileK8sHttp, String> {
    let trimmed = creds.server_url.trim_end_matches('/');
    let server_url = if let Some(rest) = trimmed.strip_prefix("https://127.0.0.1:") {
        format!("http://127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("https://[::1]:") {
        format!("http://[::1]:{rest}")
    } else {
        return Err(
            "windows-gnu test transport only rewrites loopback https://127.0.0.1 / [::1]"
                .to_owned(),
        );
    };
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(K8S_RECONCILE_HTTP_TIMEOUT)
        .timeout(K8S_RECONCILE_HTTP_TIMEOUT)
        .build()
        .map_err(|err| format!("failed building windows-gnu test HTTP client: {err}"))?;
    Ok(ReconcileK8sHttp {
        client,
        server_url,
        bearer_token: creds.bearer_token.clone(),
    })
}

fn build_cluster_admins_crb_json() -> Value {
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": { "name": CLUSTER_ADMINS_CRB_NAME },
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "cluster-admin"
        },
        "subjects": [{
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Group",
            "name": CLUSTER_ADMINS_CRB_NAME
        }]
    })
}

fn extract_manifest_flag_value(manifest_path: &Path, flag_prefix: &str) -> Option<String> {
    let file = open_regular_nofollow(manifest_path).ok()?;
    let mut raw = String::new();
    file.take(MAX_STATIC_MANIFEST_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_STATIC_MANIFEST_BYTES {
        return None;
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let item = trimmed.strip_prefix('-').map_or(trimmed, str::trim_start);
        let unquoted = item.trim_matches('"').trim_matches('\'').trim();
        if let Some(val) = unquoted.strip_prefix(flag_prefix) {
            let cleaned = val.trim_matches('"').trim_matches('\'').trim();
            if is_safe_cidr_list(cleaned) {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn is_safe_cidr_list(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.contains('/')
        && raw
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/' | b','))
}

fn is_safe_k8s_git_version(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && t.starts_with('v')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

fn render_kubeadm_cluster_config_yaml(
    git_version: Option<&str>,
    pod_cidr: Option<&str>,
    svc_cidr: Option<&str>,
) -> String {
    let mut out = String::from("apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\n");
    if let Some(ver) = git_version {
        out.push_str(&format!("kubernetesVersion: \"{ver}\"\n"));
    }
    if pod_cidr.is_some() || svc_cidr.is_some() {
        out.push_str("networking:\n");
        if let Some(pod) = pod_cidr {
            out.push_str(&format!("  podSubnet: \"{pod}\"\n"));
        }
        if let Some(svc) = svc_cidr {
            out.push_str(&format!("  serviceSubnet: \"{svc}\"\n"));
        }
    }
    out
}

fn find_existing_cni_daemonset(val: &Value) -> Option<String> {
    let items = val.get("items")?.as_array()?;
    for item in items {
        let Some(name) = item.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        if KNOWN_CNI_DAEMONSETS.contains(&name) {
            return Some(name.to_owned());
        }
    }
    None
}

fn extract_cached_cilium_version(images_stdout: &str) -> Option<String> {
    for raw_line in images_stdout.lines() {
        let line = raw_line.trim();
        let Some((_, after)) = line.split_once("cilium/cilium:") else {
            continue;
        };
        let tag = after.split('@').next().unwrap_or(after).trim();
        let ver = tag.strip_prefix('v').unwrap_or(tag);
        if is_safe_semver_tag(ver) {
            return Some(ver.to_owned());
        }
    }
    None
}

fn is_safe_semver_tag(ver: &str) -> bool {
    let mut parts = ver.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        count += 1;
        if count > 3
            || part.is_empty()
            || part.len() > 8
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    count == 3
}

fn summarize_nodes_readiness(val: &Value) -> Vec<String> {
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(64) {
        let name = item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let ready_val = item
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .and_then(|conds| {
                conds.iter().find_map(|c| {
                    let cond_type = c.get("type").and_then(Value::as_str)?;
                    if cond_type == "Ready" {
                        c.get("status").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or("Unknown");
        out.push(InStreamRedactor::redact_str(&format!(
            "{name}(Ready={ready_val})"
        )));
    }
    out
}

#[cfg(test)]
#[path = "control_plane_reconcile_test.rs"]
mod tests;
