//! Two-tier `:6443`-independent `etcd` bbolt corruption repair engine with RAII manifest restore guard,
//! `0700` forensic quarantine snapshots, PKI preservation, and shell-free `kubeadm` reconciliation.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use common::{ErrorCode, ValidatedUnitName};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

use crate::config::K8sRescueAgentConfig;
use crate::config::zero_ssh::{
    DEFAULT_ETCD_DATA_DIR, DEFAULT_K8S_CNI_DIR, DEFAULT_K8S_MANIFESTS_DIR,
    DEFAULT_K8S_POD_LOGS_DIR, ETCD_QUARANTINE_SUBDIR, ETCD_REPAIR_CTR_TIMEOUT,
    ETCD_REPAIR_KUBEADM_TIMEOUT, ETCD_REPAIR_PAUSE_WAIT, ETCD_REPAIR_PROBE_INTERVAL,
    ETCD_REPAIR_TCP_TIMEOUT, ETCD_REPAIR_TIER1_PROBE_BUDGET, ETCD_REPAIR_TIER2_PAUSE_WAIT,
    ETCD_REPAIR_TIER2_PROBE_BUDGET,
};
use crate::host_ops::validate_systemd_unit_denylist_only;

use super::static_pods::detect_etcd_bbolt_corruption_since;
use super::{CommandExecError, run_bounded_command};

const ETCD_MANIFEST_NAME: &str = "etcd.yaml";
const ETCD_PAUSED_MANIFEST_NAME: &str = "etcd.yaml.paused";
const MAX_FORENSIC_COPY_FILES: usize = 8_192;
const MAX_ETCD_MANIFEST_BYTES: u64 = 256 * 1024;

/// Parameterizable filesystem paths, probe addresses, and timings for [`execute_repair_etcd_data_dir`].
#[derive(Debug, Clone)]
pub struct EtcdRepairPaths {
    pub manifests_dir: PathBuf,
    pub etcd_data_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub pod_logs_dir: PathBuf,
    pub pki_dir: PathBuf,
    pub cni_dir: PathBuf,
    pub admin_kubeconfig_path: PathBuf,
    pub etcd_probe_addr: SocketAddr,
    pub apiserver_probe_addr: SocketAddr,
    pub pause_wait: Duration,
    pub tier2_pause_wait: Duration,
    pub tier1_probe_budget: Duration,
    pub tier2_probe_budget: Duration,
    pub probe_interval: Duration,
    pub ctr_bin: String,
    pub kubeadm_bin: String,
    pub systemctl_bin: String,
}

impl EtcdRepairPaths {
    /// Builds production Linux paths from agent configuration without touching host files.
    pub fn from_agent_paths(
        cfg: &K8sRescueAgentConfig,
        state_dir: &Path,
        admin_kubeconfig_path: &Path,
    ) -> Self {
        let apiserver_probe_addr = derive_apiserver_probe_addr(admin_kubeconfig_path)
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443));
        Self {
            manifests_dir: PathBuf::from(DEFAULT_K8S_MANIFESTS_DIR),
            etcd_data_dir: PathBuf::from(DEFAULT_ETCD_DATA_DIR),
            quarantine_dir: state_dir.join(ETCD_QUARANTINE_SUBDIR),
            pod_logs_dir: PathBuf::from(DEFAULT_K8S_POD_LOGS_DIR),
            pki_dir: cfg.pki_dir.clone(),
            cni_dir: PathBuf::from(DEFAULT_K8S_CNI_DIR),
            admin_kubeconfig_path: admin_kubeconfig_path.to_path_buf(),
            etcd_probe_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2379),
            apiserver_probe_addr,
            pause_wait: ETCD_REPAIR_PAUSE_WAIT,
            tier2_pause_wait: ETCD_REPAIR_TIER2_PAUSE_WAIT,
            tier1_probe_budget: ETCD_REPAIR_TIER1_PROBE_BUDGET,
            tier2_probe_budget: ETCD_REPAIR_TIER2_PROBE_BUDGET,
            probe_interval: ETCD_REPAIR_PROBE_INTERVAL,
            ctr_bin: resolve_existing_bin(&["/usr/bin/ctr", "/usr/local/bin/ctr"], "ctr"),
            kubeadm_bin: resolve_existing_bin(
                &["/usr/bin/kubeadm", "/usr/local/bin/kubeadm"],
                "kubeadm",
            ),
            systemctl_bin: resolve_existing_bin(
                &["/usr/bin/systemctl", "/bin/systemctl"],
                "systemctl",
            ),
        }
    }
}

/// Recovers an orphaned `$quarantine_dir/etcd.yaml.paused` back to `$manifests_dir/etcd.yaml`
/// if a prior repair was terminated (e.g. SIGKILL / host reboot) while the manifest was paused.
///
/// Never overwrites an already-present `etcd.yaml`. Returns `Ok(true)` when recovery occurred.
pub fn recover_orphaned_etcd_manifest(
    manifests_dir: &Path,
    quarantine_dir: &Path,
) -> Result<bool, String> {
    let manifest_path = manifests_dir.join(ETCD_MANIFEST_NAME);
    let paused_path = quarantine_dir.join(ETCD_PAUSED_MANIFEST_NAME);

    match fs::symlink_metadata(&manifest_path) {
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed inspecting `{}` during orphan recovery: {err}",
                manifest_path.display()
            ));
        }
    }

    let paused_meta = match fs::symlink_metadata(&paused_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "failed inspecting `{}` during orphan recovery: {err}",
                paused_path.display()
            ));
        }
    };
    if paused_meta.file_type().is_symlink() || !paused_meta.is_file() {
        return Err(format!(
            "orphaned paused manifest `{}` is not a regular non-symlink file",
            paused_path.display()
        ));
    }

    move_file_atomic_with_exdev_fallback(&paused_path, &manifest_path, true).map_err(|err| {
        format!(
            "failed restoring orphaned `{}` to `{}`: {err}",
            paused_path.display(),
            manifest_path.display()
        )
    })?;
    Ok(true)
}

/// RAII guard guaranteeing `/etc/kubernetes/manifests/etcd.yaml` is ALWAYS restored from quarantine
/// if an error, timeout, or Tokio task cancellation aborts repair mid-flight.
pub(crate) struct EtcdManifestPauseGuard {
    manifest_path: PathBuf,
    paused_path: PathBuf,
    is_paused: bool,
}

impl EtcdManifestPauseGuard {
    pub(crate) fn new(manifests_dir: &Path, quarantine_dir: &Path) -> Self {
        Self {
            manifest_path: manifests_dir.join(ETCD_MANIFEST_NAME),
            paused_path: quarantine_dir.join(ETCD_PAUSED_MANIFEST_NAME),
            is_paused: false,
        }
    }

    pub(crate) fn pause(&mut self) -> Result<(), (ErrorCode, String)> {
        if self.is_paused {
            return Ok(());
        }
        // If a prior crash/SIGKILL left `etcd.yaml` stranded at `quarantine/etcd.yaml.paused`,
        // recover it first so `pause()` proceeds cleanly and `Drop` always restores it!
        if let (Some(manifests_dir), Some(quarantine_dir)) =
            (self.manifest_path.parent(), self.paused_path.parent())
        {
            match recover_orphaned_etcd_manifest(manifests_dir, quarantine_dir) {
                Ok(true) => {
                    tracing::warn!(
                        manifest = %self.manifest_path.display(),
                        paused = %self.paused_path.display(),
                        "recovered orphaned etcd.yaml.paused before pausing for repair"
                    );
                }
                Ok(false) => {}
                Err(err) => return Err((ErrorCode::InternalError, err)),
            }
        }
        let meta = fs::symlink_metadata(&self.manifest_path).map_err(|err| {
            (
                ErrorCode::NotFound,
                format!(
                    "etcd static manifest `{}` missing: {err}",
                    self.manifest_path.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "etcd static manifest `{}` must be a regular non-symlink file",
                    self.manifest_path.display()
                ),
            ));
        }
        if let Some(parent) = self.paused_path.parent() {
            ensure_private_dir_0700(parent)?;
        }
        // Move manifest first (best-effort chmod inside helper never turns a completed move into Err),
        // then mark `is_paused = true` immediately so `Drop` ALWAYS restores `etcd.yaml`!
        move_file_atomic_with_exdev_fallback(&self.manifest_path, &self.paused_path, true)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed pausing etcd manifest to quarantine: {err}"),
                )
            })?;
        self.is_paused = true;
        Ok(())
    }

    pub(crate) fn restore(&mut self) -> Result<(), (ErrorCode, String)> {
        if !self.is_paused {
            return Ok(());
        }
        move_file_atomic_with_exdev_fallback(&self.paused_path, &self.manifest_path, true)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed restoring etcd manifest from quarantine: {err}"),
                )
            })?;
        self.is_paused = false;
        Ok(())
    }
}

impl Drop for EtcdManifestPauseGuard {
    fn drop(&mut self) {
        if self.is_paused
            && let Err((_, msg)) = self.restore()
        {
            tracing::error!(
                manifest = %self.manifest_path.display(),
                paused = %self.paused_path.display(),
                error = %msg,
                "RAII drop guard failed to restore paused etcd.yaml manifest"
            );
        }
    }
}

/// Executes 2-Tier `RepairEtcdDataDir`:
/// - Tier 1: pause `etcd.yaml` -> forensic `0700` quarantine copy of `/var/lib/etcd` -> optional bounded
///   offline `ctr` check -> restore `etcd.yaml` -> probe `:2379` + logs.
/// - Tier 2 (only if Tier 1 fails AND `allow_clean_rebootstrap_on_unrecoverable == true`):
///   pause `etcd.yaml` -> move `/var/lib/etcd/member` into quarantine & recreate clean `0700` `/var/lib/etcd`
///   (preserving 100% of `/etc/kubernetes/pki/**` and all other static manifests!) -> restore `etcd.yaml` ->
///   poll `:2379` + `:6443` -> run shell-free `kubeadm init phase upload-config all` + `addon all` + CNI check +
///   restart `kubelet.service`.
pub async fn execute_repair_etcd_data_dir(
    paths: &EtcdRepairPaths,
    allow_clean_rebootstrap_on_unrecoverable: bool,
) -> Result<(bool, String, String), (ErrorCode, String)> {
    let mut log_lines: Vec<String> = Vec::new();
    let ts_tag = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let uniq_suffix = &Uuid::new_v4().simple().to_string()[..8];
    let forensic_dir = paths
        .quarantine_dir
        .join(format!("etcd-corrupt-{ts_tag}-{uniq_suffix}"));

    ensure_private_dir_0700(&paths.quarantine_dir)?;
    verify_not_symlink(&paths.etcd_data_dir, "etcd_data_dir")?;

    let mut manifest_guard =
        EtcdManifestPauseGuard::new(&paths.manifests_dir, &paths.quarantine_dir);

    // === Tier 1: Pause -> Forensic Backup -> Optional Offline ctr Check -> Restore -> Probe ===
    manifest_guard.pause()?;
    log_lines.push(format!(
        "[tier1] paused {} -> {}",
        paths.manifests_dir.join(ETCD_MANIFEST_NAME).display(),
        paths
            .quarantine_dir
            .join(ETCD_PAUSED_MANIFEST_NAME)
            .display()
    ));

    if !paths.pause_wait.is_zero() {
        tokio::time::sleep(paths.pause_wait).await;
    }

    let src_etcd = paths.etcd_data_dir.clone();
    let dst_forensic = forensic_dir.clone();
    let copied_bytes =
        tokio::task::spawn_blocking(move || copy_dir_forensic_0700(&src_etcd, &dst_forensic))
            .await
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("etcd forensic backup join failed: {err}"),
                )
            })?
            .map_err(|err| (ErrorCode::InternalError, err))?;
    log_lines.push(format!(
        "[tier1] forensic backup copied {copied_bytes} bytes into 0700 {}",
        forensic_dir.display()
    ));

    let ctr_note = try_offline_ctr_etcd_check(&paths.ctr_bin, &paths.etcd_data_dir).await;
    log_lines.push(format!("[tier1] offline ctr check: {ctr_note}"));

    let tier1_restore_time = SystemTime::now();
    manifest_guard.restore()?;
    log_lines.push("[tier1] restored etcd.yaml manifest".to_owned());

    let tier1_healthy = poll_etcd_readiness(
        paths.etcd_probe_addr,
        &paths.pod_logs_dir,
        tier1_restore_time,
        paths.tier1_probe_budget,
        paths.probe_interval,
    )
    .await;

    if tier1_healthy {
        log_lines.push(format!(
            "[tier1] {} healthy without bbolt corruption panic",
            paths.etcd_probe_addr
        ));
        return Ok((
            false,
            "Recovered etcd via Tier 1 forensic quarantine & manifest restart".to_owned(),
            log_lines.join("\n"),
        ));
    }

    log_lines.push(format!(
        "[tier1] {} did not become healthy within {}s",
        paths.etcd_probe_addr,
        paths.tier1_probe_budget.as_secs()
    ));

    if !allow_clean_rebootstrap_on_unrecoverable {
        return Err((
            ErrorCode::UnprocessableEntity,
            format!(
                "Tier 1 etcd quarantine completed (forensic backup at {}), but {} remained unhealthy; re-run with allow_clean_rebootstrap_on_unrecoverable=true for Tier 2 clean re-bootstrap",
                forensic_dir.display(),
                paths.etcd_probe_addr
            ),
        ));
    }

    // === Tier 2: Pause -> Quarantine /var/lib/etcd/member -> Recreate 0700 /var/lib/etcd (PKI untouched!) -> Restore -> Poll :2379 & :6443 -> kubeadm reconcile -> restart kubelet ===
    manifest_guard.pause()?;
    log_lines.push("[tier2] paused etcd.yaml for clean data-dir re-bootstrap".to_owned());

    if !paths.tier2_pause_wait.is_zero() {
        tokio::time::sleep(paths.tier2_pause_wait).await;
    }

    let etcd_dir_t2 = paths.etcd_data_dir.clone();
    let quarantine_member_dst = forensic_dir.join("member-rebootstrap");
    let member_moved = tokio::task::spawn_blocking(move || {
        quarantine_and_recreate_etcd_data_dir(&etcd_dir_t2, &quarantine_member_dst)
    })
    .await
    .map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("tier2 etcd data dir quarantine join failed: {err}"),
        )
    })?
    .map_err(|err| (ErrorCode::InternalError, err))?;
    log_lines.push(format!(
        "[tier2] quarantined member dir (moved={member_moved}) and recreated clean 0700 {} (PKI at {} preserved untouched)",
        paths.etcd_data_dir.display(),
        paths.pki_dir.display()
    ));

    let tier2_restore_time = SystemTime::now();
    manifest_guard.restore()?;
    log_lines.push("[tier2] restored etcd.yaml manifest".to_owned());

    let (etcd_up, api_up) = poll_control_plane_readiness(
        paths.etcd_probe_addr,
        paths.apiserver_probe_addr,
        &paths.pod_logs_dir,
        tier2_restore_time,
        paths.tier2_probe_budget,
        paths.probe_interval,
    )
    .await;
    log_lines.push(format!(
        "[tier2] readiness probe: etcd({})={} apiserver({})={}",
        paths.etcd_probe_addr, etcd_up, paths.apiserver_probe_addr, api_up
    ));

    if !etcd_up || !api_up {
        return Err((
            ErrorCode::UpstreamTimeout,
            format!(
                "Tier 2 clean etcd re-bootstrap completed (quarantine: {}), but readiness timed out (etcd_up={etcd_up}, apiserver_up={api_up})\n{}",
                forensic_dir.display(),
                log_lines.join("\n")
            ),
        ));
    }

    reconcile_kubeadm_and_kubelet(paths, &mut log_lines).await;

    Ok((
        false,
        format!(
            "Recovered etcd & Kubernetes control plane via Tier 2 clean re-bootstrap (forensic backup at {})",
            forensic_dir.display()
        ),
        log_lines.join("\n"),
    ))
}

async fn try_offline_ctr_etcd_check(ctr_bin: &str, etcd_data_dir: &Path) -> String {
    let list_args = ["-n", "k8s.io", "images", "ls", "-q"].map(str::to_owned);
    let images_out = match run_bounded_command(ctr_bin, &list_args, ETCD_REPAIR_CTR_TIMEOUT).await {
        Ok(out) => out,
        Err(CommandExecError::NotFound(_)) => {
            return "ctr binary not installed; skipping offline defrag check".to_owned();
        }
        Err(err) => {
            return format!(
                "ctr images ls unavailable ({}); skipping offline defrag check",
                err.into_agent_err(ctr_bin).1
            );
        }
    };

    let cached_etcd_img = images_out
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| line.contains("registry.k8s.io/etcd:"))
        .or_else(|| {
            images_out
                .stdout
                .lines()
                .map(str::trim)
                .find(|line| line.contains("/etcd:") && !line.contains("sha256:"))
        });
    let Some(image_ref) = cached_etcd_img else {
        return "no cached registry.k8s.io/etcd image in k8s.io namespace; skipped".to_owned();
    };

    let container_id = format!("k8sagents-etcd-chk-{}", Uuid::new_v4().simple());
    let mount_spec = format!(
        "type=bind,src={},dst=/var/lib/etcd,options=rbind:ro",
        etcd_data_dir.display()
    );
    let run_args = vec![
        "-n".to_owned(),
        "k8s.io".to_owned(),
        "run".to_owned(),
        "--rm".to_owned(),
        "--mount".to_owned(),
        mount_spec,
        image_ref.to_owned(),
        container_id,
        "etcdutl".to_owned(),
        "snapshot".to_owned(),
        "status".to_owned(),
        "/var/lib/etcd/member/snap/db".to_owned(),
    ];
    match run_bounded_command(ctr_bin, &run_args, ETCD_REPAIR_CTR_TIMEOUT).await {
        Ok(out) => format!("etcdutl check ok ({image_ref}): {}", out.stdout.trim()),
        Err(err) => format!(
            "etcdutl offline check reported error ({image_ref}): {}",
            err.into_agent_err(ctr_bin).1
        ),
    }
}

async fn poll_etcd_readiness(
    etcd_addr: SocketAddr,
    pod_logs_dir: &Path,
    since_time: SystemTime,
    budget: Duration,
    interval: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if tcp_port_listening(etcd_addr).await {
            let logs_dir = pod_logs_dir.to_path_buf();
            let fresh_corrupt = tokio::task::spawn_blocking(move || {
                detect_etcd_bbolt_corruption_since(&logs_dir, Some(since_time))
            })
            .await
            .ok()
            .flatten();
            if fresh_corrupt.is_none() {
                return true;
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let sleep_for = interval.min(deadline.saturating_duration_since(now));
        if sleep_for.is_zero() {
            return false;
        }
        tokio::time::sleep(sleep_for).await;
    }
}

async fn poll_control_plane_readiness(
    etcd_addr: SocketAddr,
    apiserver_addr: SocketAddr,
    pod_logs_dir: &Path,
    since_time: SystemTime,
    budget: Duration,
    interval: Duration,
) -> (bool, bool) {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let etcd_up = tcp_port_listening(etcd_addr).await;
        let api_up = tcp_port_listening(apiserver_addr).await;
        if etcd_up && api_up {
            let logs_dir = pod_logs_dir.to_path_buf();
            let fresh_corrupt = tokio::task::spawn_blocking(move || {
                detect_etcd_bbolt_corruption_since(&logs_dir, Some(since_time))
            })
            .await
            .ok()
            .flatten();
            if fresh_corrupt.is_none() {
                return (true, true);
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return (etcd_up, api_up);
        }
        let sleep_for = interval.min(deadline.saturating_duration_since(now));
        if sleep_for.is_zero() {
            return (etcd_up, api_up);
        }
        tokio::time::sleep(sleep_for).await;
    }
}

async fn reconcile_kubeadm_and_kubelet(paths: &EtcdRepairPaths, log_lines: &mut Vec<String>) {
    for phase_args in [
        ["init", "phase", "upload-config", "all"],
        ["init", "phase", "addon", "all"],
    ] {
        let args: Vec<String> = phase_args.iter().map(|s| (*s).to_owned()).collect();
        match run_bounded_command(&paths.kubeadm_bin, &args, ETCD_REPAIR_KUBEADM_TIMEOUT).await {
            Ok(out) => {
                let text = combine_non_empty(&out.stdout, &out.stderr);
                log_lines.push(format!(
                    "[tier2] kubeadm {} ok: {}",
                    phase_args.join(" "),
                    if text.is_empty() { "done" } else { &text }
                ));
            }
            Err(CommandExecError::NotFound(_)) => {
                log_lines.push(format!(
                    "[tier2] kubeadm binary '{}' not found; skipped {}",
                    paths.kubeadm_bin,
                    phase_args.join(" ")
                ));
                break;
            }
            Err(CommandExecError::ExitFailed { code, detail }) => {
                let non_fatal = detail.to_ascii_lowercase().contains("already exists");
                log_lines.push(format!(
                    "[tier2] kubeadm {} exited {code} (non_fatal={non_fatal}): {detail}",
                    phase_args.join(" ")
                ));
            }
            Err(err) => {
                log_lines.push(format!(
                    "[tier2] kubeadm {} warning: {}",
                    phase_args.join(" "),
                    err.into_agent_err(&paths.kubeadm_bin).1
                ));
            }
        }
    }

    let cni_dir = paths.cni_dir.clone();
    let cni_files = tokio::task::spawn_blocking(move || list_cni_configs(&cni_dir))
        .await
        .unwrap_or_default();
    log_lines.push(format!(
        "[tier2] CNI configs under {}: {}",
        paths.cni_dir.display(),
        if cni_files.is_empty() {
            "none found".to_owned()
        } else {
            cni_files.join(", ")
        }
    ));

    if let Ok(kubelet_unit) = ValidatedUnitName::parse("kubelet.service")
        && validate_systemd_unit_denylist_only(&kubelet_unit).is_ok()
    {
        let args = ["restart".to_owned(), "kubelet.service".to_owned()];
        match run_bounded_command(&paths.systemctl_bin, &args, ETCD_REPAIR_KUBEADM_TIMEOUT).await {
            Ok(_) => {
                log_lines.push("[tier2] systemctl restart kubelet.service completed".to_owned())
            }
            Err(err) => log_lines.push(format!(
                "[tier2] systemctl restart kubelet.service warning: {}",
                err.into_agent_err(&paths.systemctl_bin).1
            )),
        }
    }
}

async fn tcp_port_listening(addr: SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(ETCD_REPAIR_TCP_TIMEOUT, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

fn derive_apiserver_probe_addr(admin_kubeconfig_path: &Path) -> Option<SocketAddr> {
    let meta = fs::symlink_metadata(admin_kubeconfig_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 * 1024 {
        return None;
    }
    let raw = fs::read_to_string(admin_kubeconfig_path).ok()?;
    let server = crate::k8s_discovery::extract_kubeconfig_server_url(&raw)?;
    if !common::is_host_kubeconfig_https_endpoint(&server) {
        return None;
    }
    let parsed = Url::parse(&server).ok()?;
    let port = parsed.port_or_known_default()?;
    let ip = match parsed.host()? {
        url::Host::Ipv4(v4) => IpAddr::V4(v4),
        url::Host::Ipv6(v6) => IpAddr::V6(v6),
        url::Host::Domain(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    Some(SocketAddr::new(ip, port))
}

fn resolve_existing_bin(candidates: &[&str], fallback: &str) -> String {
    for &cand in candidates {
        // Use Path::is_file() so Debian/Ubuntu /etc/alternatives symlinks resolve cleanly.
        if Path::new(cand).is_file() {
            return cand.to_owned();
        }
    }
    fallback.to_owned()
}

fn list_cni_configs(cni_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(cni_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.take(64).flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".conf") || name.ends_with(".conflist") {
            out.push(name);
        }
    }
    out.sort();
    out
}

fn verify_not_symlink(path: &Path, label: &str) -> Result<(), (ErrorCode, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err((
            ErrorCode::Forbidden,
            format!("{label} `{}` must not be a symlink", path.display()),
        ));
    }
    Ok(())
}

fn ensure_private_dir_0700(dir: &Path) -> Result<(), (ErrorCode, String)> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "directory `{}` must be a regular non-symlink directory",
                        dir.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| {
                (
                    ErrorCode::InternalError,
                    format!("creating directory `{}` failed: {e}", dir.display()),
                )
            })?;
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                format!("stat directory `{}` failed: {err}", dir.display()),
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            (
                ErrorCode::InternalError,
                format!("chmod 0700 `{}` failed: {e}", dir.display()),
            )
        })?;
    }
    Ok(())
}

fn move_file_atomic_with_exdev_fallback(
    src: &Path,
    dst: &Path,
    secret_0600: bool,
) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => {
            // Once `rename` has succeeded, `src` is already at `dst`; log non-fatal chmod errors
            // instead of returning `Err` so `EtcdManifestPauseGuard::is_paused` stays accurate!
            #[cfg(unix)]
            if secret_0600 {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) = fs::set_permissions(dst, fs::Permissions::from_mode(0o600)) {
                    tracing::warn!(
                        path = %dst.display(),
                        error = %err,
                        "non-fatal chmod 0600 warning after atomic manifest move"
                    );
                }
            }
            Ok(())
        }
        Err(_) => {
            let file = open_regular_nofollow(src)?;
            let mut bytes = Vec::new();
            file.take(MAX_ETCD_MANIFEST_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_ETCD_MANIFEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "manifest `{}` exceeds {MAX_ETCD_MANIFEST_BYTES} byte limit",
                        src.display()
                    ),
                ));
            }
            crate::mtls::write_atomic_file(dst, &bytes, secret_0600)?;
            fs::remove_file(src)?;
            Ok(())
        }
    }
}

fn copy_dir_forensic_0700(src_root: &Path, dst_root: &Path) -> Result<u64, String> {
    ensure_private_dir_0700(dst_root).map_err(|(_, m)| m)?;
    let src_meta = match fs::symlink_metadata(src_root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(format!("stat `{}` failed: {err}", src_root.display())),
    };
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        return Err(format!(
            "etcd data dir `{}` must be a regular directory",
            src_root.display()
        ));
    }

    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    let mut files_copied = 0usize;
    let mut total_bytes = 0u64;

    while let Some((cur_src, cur_dst)) = stack.pop() {
        ensure_private_dir_0700(&cur_dst).map_err(|(_, m)| m)?;
        let entries = fs::read_dir(&cur_src)
            .map_err(|e| format!("reading `{}` failed: {e}", cur_src.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let target = cur_dst.join(entry.file_name());
            if meta.is_dir() {
                stack.push((path, target));
            } else if meta.is_file() {
                files_copied += 1;
                if files_copied > MAX_FORENSIC_COPY_FILES {
                    return Err(format!(
                        "forensic copy exceeded {MAX_FORENSIC_COPY_FILES} file safety cap"
                    ));
                }
                let n = copy_regular_file_0600(&path, &target)?;
                total_bytes = total_bytes.saturating_add(n);
            }
        }
    }
    Ok(total_bytes)
}

fn copy_regular_file_0600(src: &Path, dst: &Path) -> Result<u64, String> {
    let mut in_f = open_regular_nofollow(src)
        .map_err(|e| format!("opening `{}` failed: {e}", src.display()))?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut out_f = opts
        .open(dst)
        .map_err(|e| format!("creating `{}` failed: {e}", dst.display()))?;
    let mut buf = [0u8; 32 * 1024];
    let mut copied = 0u64;
    loop {
        let n = in_f
            .read(&mut buf)
            .map_err(|e| format!("reading `{}` failed: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        out_f
            .write_all(&buf[..n])
            .map_err(|e| format!("writing `{}` failed: {e}", dst.display()))?;
        copied = copied.saturating_add(n as u64);
    }
    out_f
        .sync_all()
        .map_err(|e| format!("fsyncing `{}` failed: {e}", dst.display()))?;
    Ok(copied)
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let st = fstat(&fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular non-symlink file",
        ));
    }
    File::open(path)
}

fn quarantine_and_recreate_etcd_data_dir(
    etcd_data_dir: &Path,
    member_quarantine_dst: &Path,
) -> Result<bool, String> {
    let member_src = etcd_data_dir.join("member");
    let moved = match fs::symlink_metadata(&member_src) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to touch symlinked etcd member path `{}`",
                    member_src.display()
                ));
            }
            if fs::rename(&member_src, member_quarantine_dst).is_err() {
                copy_dir_forensic_0700(&member_src, member_quarantine_dst)?;
                fs::remove_dir_all(&member_src).map_err(|e| {
                    format!(
                        "removing quarantined member dir `{}` failed: {e}",
                        member_src.display()
                    )
                })?;
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "inspecting `{}` failed: {err}",
                member_src.display()
            ));
        }
    };
    ensure_private_dir_0700(etcd_data_dir).map_err(|(_, m)| m)?;
    Ok(moved)
}

fn combine_non_empty(stdout: &str, stderr: &str) -> String {
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.trim().to_owned(),
        (true, false) => stderr.trim().to_owned(),
        (false, false) => format!("{}\n{}", stdout.trim(), stderr.trim()),
    }
}
