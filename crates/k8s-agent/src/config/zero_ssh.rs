//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 10 Zero-SSH edge capabilities,
//! Ed25519 RPC verification keys, anti-replay state persistence, discovery probes, etcd repair, and hardening.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ed25519_dalek::VerifyingKey;

/// Default agent state directory holding `0600` pinned verify key, replay watermark, and quarantine data.
pub const DEFAULT_AGENT_STATE_DIR: &str = "/var/lib/k8s-agent";
/// Filename inside `AGENT_STATE_DIR` storing the pinned Ed25519 control-plane command verify public key (`0600`).
pub const CP_COMMAND_VERIFY_PUB_FILENAME: &str = "cp_command_verify.pub";
/// Filename inside `AGENT_STATE_DIR` storing monotonic anti-replay sequence state (`0600`).
pub const RPC_REPLAY_STATE_FILENAME: &str = "rpc_seq.json";
/// Filename inside `AGENT_STATE_DIR` storing reboot-persistent host hardening policy (`0600`).
pub const HARDENING_POLICY_FILENAME: &str = "hardening_policy.json";
/// Sliding window width (sequence numbers) enforced by `RpcReplayGuard`.
pub const RPC_REPLAY_WINDOW_SIZE: u64 = 256;
/// Bounded timeout for Docker baseline metadata & privileged-container inspection (`3s`).
pub const DOCKER_BASELINE_TIMEOUT: Duration = Duration::from_secs(3);

/// Periodic background refresh cadence for `NodeDiscoveredCapabilities` probes (`30s`).
pub const DEFAULT_DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Bounded TCP connect probe timeout used during live capability auto-discovery (`1.5s`).
pub const DISCOVERY_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Bounded subprocess timeout for lightweight discovery probes (`iptables -S`, `ufw status`, `systemctl is-active`).
pub const DISCOVERY_CMD_TIMEOUT: Duration = Duration::from_secs(3);
/// Poll slice while awaiting a bounded subprocess inside `spawn_blocking` discovery probes (`25ms`).
pub const DISCOVERY_CMD_POLL_SLICE: Duration = Duration::from_millis(25);

/// Default kubeadm admin kubeconfig path used by `HostLocalKubeconfig` relay.
pub const DEFAULT_ADMIN_KUBECONFIG_PATH: &str = "/etc/kubernetes/admin.conf";
/// Default Kubernetes kubelet kubeconfig path used by worker discovery.
pub const DEFAULT_KUBELET_KUBECONFIG_PATH: &str = "/etc/kubernetes/kubelet.conf";
/// Default static pod manifest directory on kubeadm control-plane nodes.
pub const DEFAULT_K8S_MANIFESTS_DIR: &str = "/etc/kubernetes/manifests";
/// Default Kubernetes pod log directory on bare-metal Linux nodes.
pub const DEFAULT_K8S_POD_LOGS_DIR: &str = "/var/log/pods";
/// Default kubeadm etcd data directory.
pub const DEFAULT_ETCD_DATA_DIR: &str = "/var/lib/etcd";
/// Default Kubernetes CNI configuration directory.
pub const DEFAULT_K8S_CNI_DIR: &str = "/etc/cni/net.d";
/// Default quarantine subdirectory created inside `AGENT_STATE_DIR` (`0700`) for etcd forensic snapshots.
pub const ETCD_QUARANTINE_SUBDIR: &str = "quarantine";

/// Wait duration after pausing `etcd.yaml` during Tier-1 repair so crashlooping etcd releases locks (`6s`).
pub const ETCD_REPAIR_PAUSE_WAIT: Duration = Duration::from_secs(6);
/// Wait duration after pausing `etcd.yaml` during Tier-2 clean re-bootstrap (`4s`).
pub const ETCD_REPAIR_TIER2_PAUSE_WAIT: Duration = Duration::from_secs(4);
/// Bounded timeout for offline `ctr` etcd check/defrag attempts (`20s`).
pub const ETCD_REPAIR_CTR_TIMEOUT: Duration = Duration::from_secs(20);
/// Readiness probe budget after Tier-1 restore (`12s`).
pub const ETCD_REPAIR_TIER1_PROBE_BUDGET: Duration = Duration::from_secs(12);
/// Readiness probe budget after Tier-2 clean re-bootstrap (`45s`).
pub const ETCD_REPAIR_TIER2_PROBE_BUDGET: Duration = Duration::from_secs(45);
/// Interval between readiness probe iterations during etcd repair (`1s`).
pub const ETCD_REPAIR_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Per-attempt TCP connect timeout during etcd/apiserver readiness polling (`800ms`).
pub const ETCD_REPAIR_TCP_TIMEOUT: Duration = Duration::from_millis(800);
/// Bounded timeout for shell-free `kubeadm init phase ...` reconciliation steps (`60s`).
pub const ETCD_REPAIR_KUBEADM_TIMEOUT: Duration = Duration::from_secs(60);
/// Short-lived HTTPS request timeout during post-etcd control-plane RBAC/addon reconciliation (`5s`).
pub const K8S_RECONCILE_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Backoff delay between transient `5xx`/connection retries on the initial `admin.conf` RBAC probe (`1s`).
pub const K8S_RECONCILE_RBAC_PROBE_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Official upstream Cilium Helm chart repository URL used as fallback when `cilium` CLI is absent.
pub const CILIUM_HELM_REPO_URL: &str = "https://helm.cilium.io/";

/// Default safe operational file roots unlocked ONLY when a signed `HostFilesMutate` lease is presented
/// and static `AGENT_ALLOWED_FILE_ROOTS` is empty (permanent secret/system denylist remains enforced).
pub const LEASED_DEFAULT_HOST_FILE_ROOTS: [&str; 5] = [
    "/var/log",
    "/opt",
    "/srv",
    "/etc/nginx",
    "/etc/kubernetes/manifests",
];

/// RFC1918 private LAN CIDRs allowed to reach host Redis `:6379` and internal/K8s control services during hardening.
pub const HARDENING_RFC1918_CIDRS: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
/// IPv6 loopback source CIDR explicitly allowed on `lo` for dedicated IPv6 hardening chains.
pub const HARDENING_IPV6_LOOPBACK_CIDR: &str = "::1/128";
/// IPv6 private ULA (`fc00::/7`) and link-local (`fe80::/10`) CIDRs allowed in LAN-restricted chains.
pub const HARDENING_IPV6_LAN_CIDRS: [&str; 2] = ["fc00::/7", "fe80::/10"];
/// Dedicated iptables/ip6tables chain locking exposed `/tmp` HTTP `:8765` to loopback only.
pub const HARDENING_CHAIN_LOCAL_8765: &str = "K8SAGENTS_LOCAL_8765";
/// Dedicated iptables/ip6tables chain restricting internal data/registry/broker services to loopback + LAN.
pub const HARDENING_CHAIN_INTERNAL_SVC: &str = "K8SAGENTS_INTERNAL_SVC";
/// Dedicated iptables/ip6tables chain restricting Kubernetes control-plane & kubelet ports to loopback + LAN.
pub const HARDENING_CHAIN_K8S_PLANE: &str = "K8SAGENTS_K8S_PLANE";
/// Dedicated iptables/ip6tables chain applying `xt_hashlimit` brute-force throttling to SSH `:22`.
pub const HARDENING_CHAIN_SSH_22_GUARD: &str = "K8SAGENTS_SSH_22_GUARD";
/// TCP port guarded by [`HARDENING_CHAIN_LOCAL_8765`].
pub const HARDENING_PORT_LOCAL_8765: [u16; 1] = [8765];
/// Internal service TCP ports guarded by [`HARDENING_CHAIN_INTERNAL_SVC`] (registry, NATS, PG, ProxySQL/PgBouncer).
pub const HARDENING_PORTS_INTERNAL_SVC: [u16; 8] = [5000, 4222, 8222, 5432, 6032, 6033, 6132, 6133];
/// Kubernetes control-plane & kubelet TCP ports guarded by [`HARDENING_CHAIN_K8S_PLANE`].
pub const HARDENING_PORTS_K8S_PLANE: [u16; 5] = [2379, 2380, 10250, 10257, 10259];
/// SSH TCP port guarded by [`HARDENING_CHAIN_SSH_22_GUARD`].
pub const HARDENING_PORT_SSH_22: [u16; 1] = [22];
/// `xt_hashlimit` rate ceiling for new SSH `:22` connections per source IP.
pub const HARDENING_SSH_HASHLIMIT_ABOVE: &str = "12/min";
/// `xt_hashlimit` burst allowance for new SSH `:22` connections per source IP.
pub const HARDENING_SSH_HASHLIMIT_BURST: &str = "12";
/// `xt_hashlimit` table entry expiry (`60s` in ms) for SSH `:22` tracking.
pub const HARDENING_SSH_HASHLIMIT_EXPIRE_MS: &str = "60000";
/// IPv4 `xt_hashlimit` table name for [`HARDENING_CHAIN_SSH_22_GUARD`].
pub const HARDENING_SSH_HASHLIMIT_NAME_V4: &str = "k8sa_ssh22_v4";
/// IPv6 `xt_hashlimit` table name for [`HARDENING_CHAIN_SSH_22_GUARD`].
pub const HARDENING_SSH_HASHLIMIT_NAME_V6: &str = "k8sa_ssh22_v6";
/// Private LAN CIDR preserved for PostgreSQL `:5432/tcp` access during host firewall hardening.
pub const HARDENING_PG_LAN_CIDR: &str = "10.10.10.0/24";
/// Canonical preserved management, Swarm, and LAN database port descriptions verified prior to hardening.
pub const HARDENING_PRESERVED_PORT_SPECS: [&str; 8] = [
    "22/tcp (ssh)",
    "443/tcp (https)",
    "8443/tcp (agent-mtls)",
    "2377/tcp (swarm-mgmt)",
    "7946/tcp (swarm-gossip)",
    "7946/udp (swarm-gossip)",
    "4789/udp (swarm-vxlan)",
    "5432/tcp (pg-lan 10.10.10.0/24)",
];
/// Bounded timeout per firewall/systemd command executed during `ApplyHostSecurityHardening` (`10s`).
pub const HARDENING_CMD_TIMEOUT: Duration = Duration::from_secs(10);
/// Standard Linux `docker.service` unit locations inspected when generating zero-downtime TCP 2375 drop-ins.
pub const DEFAULT_DOCKER_SERVICE_PATHS: [&str; 2] = [
    "/usr/lib/systemd/system/docker.service",
    "/lib/systemd/system/docker.service",
];
/// Standard systemd drop-in directory for `docker.service`.
pub const DEFAULT_DOCKER_DROPIN_DIR: &str = "/etc/systemd/system/docker.service.d";
/// Managed drop-in filename stripping `-H tcp://...:2375` without restarting live Swarm containers.
pub const DOCKER_NO_TCP_DROPIN_FILENAME: &str = "10-k8sagents-no-tcp.conf";

/// Bounded timeout for APT security-upgradable snapshot during `ScanHostSecOpsPosture` (`3s`).
pub const SECOPS_APT_SCAN_TIMEOUT: Duration = Duration::from_secs(3);
/// Bounded timeout for `journalctl` SSH/PAM fallback during `InspectAuthIntrusionRadar` (`3s`).
pub const SECOPS_JOURNAL_FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
/// Bounded DNS timeout when resolving control-plane peer IP for anti-lockout banlist checks (`2s`).
pub const IP_BANLIST_PEER_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded timeout for node-local Docker Registry v2 HTTP calls (`5s`).
pub const REGISTRY_V2_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent Docker Registry v2 inspection requests per edge agent.
pub const REGISTRY_V2_MAX_CONCURRENCY: usize = 4;
/// Maximum config blob size fetched when extracting image architecture/OS (`64 KiB`).
pub const REGISTRY_V2_MAX_CONFIG_BLOB_BYTES: usize = 64 * 1024;
/// Maximum Bearer realm token response body size (`64 KiB`).
pub const REGISTRY_V2_MAX_TOKEN_BODY_BYTES: usize = 64 * 1024;

/// Validated Stage 10 Zero-SSH edge configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroSshAgentConfig {
    pub command_verify_pubkey: Option<VerifyingKey>,
    pub command_verify_pubkey_from_env: bool,
    pub state_dir: PathBuf,
    pub allow_host_local_kubeconfig: bool,
    pub admin_kubeconfig_path: PathBuf,
    pub allow_host_hardening: bool,
}

impl core::fmt::Debug for ZeroSshAgentConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZeroSshAgentConfig")
            .field(
                "command_verify_pubkey_hex",
                &self
                    .command_verify_pubkey
                    .as_ref()
                    .map(|vk| hex::encode(vk.to_bytes())),
            )
            .field(
                "command_verify_pubkey_from_env",
                &self.command_verify_pubkey_from_env,
            )
            .field("state_dir", &self.state_dir)
            .field(
                "allow_host_local_kubeconfig",
                &self.allow_host_local_kubeconfig,
            )
            .field("admin_kubeconfig_path", &self.admin_kubeconfig_path)
            .field("allow_host_hardening", &self.allow_host_hardening)
            .finish()
    }
}

/// Parses Stage 10 Zero-SSH environment variables and optionally loads pinned `$AGENT_STATE_DIR/cp_command_verify.pub`.
pub(crate) fn parse_zero_ssh_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<ZeroSshAgentConfig> {
    let state_dir = parse_abs_path(
        map.remove("AGENT_STATE_DIR"),
        DEFAULT_AGENT_STATE_DIR,
        "AGENT_STATE_DIR",
    )?;
    let env_pubkey = match map
        .remove("AGENT_COMMAND_VERIFY_PUBKEY")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(parse_verifying_key_hex(
            &raw,
            "AGENT_COMMAND_VERIFY_PUBKEY",
        )?),
        None => None,
    };
    let (command_verify_pubkey, command_verify_pubkey_from_env) = match env_pubkey {
        Some(vk) => (Some(vk), true),
        None => (load_pinned_command_verify_pubkey(&state_dir)?, false),
    };
    let allow_host_local_kubeconfig = parse_bool_default(
        map.remove("AGENT_K8S_ALLOW_HOST_KUBECONFIG"),
        false,
        "AGENT_K8S_ALLOW_HOST_KUBECONFIG",
    )?;
    let admin_kubeconfig_path = parse_abs_path(
        map.remove("AGENT_K8S_ADMIN_KUBECONFIG_PATH"),
        DEFAULT_ADMIN_KUBECONFIG_PATH,
        "AGENT_K8S_ADMIN_KUBECONFIG_PATH",
    )?;
    let allow_host_hardening = parse_bool_default(
        map.remove("AGENT_ALLOW_HOST_HARDENING"),
        false,
        "AGENT_ALLOW_HOST_HARDENING",
    )?;

    Ok(ZeroSshAgentConfig {
        command_verify_pubkey,
        command_verify_pubkey_from_env,
        state_dir,
        allow_host_local_kubeconfig,
        admin_kubeconfig_path,
        allow_host_hardening,
    })
}

/// Parses a strict 64-character lowercase hex Ed25519 verifying key.
pub fn parse_verifying_key_hex(raw: &str, label: &str) -> anyhow::Result<VerifyingKey> {
    let trimmed = raw.trim();
    ensure!(
        trimmed.len() == 64
            && trimmed
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{label} must be 64 lowercase hexadecimal characters"
    );
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut bytes)
        .with_context(|| format!("{label} contains invalid hex bytes"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|err| anyhow::anyhow!("{label} is not a valid Ed25519 public key: {err}"))
}

/// Maximum byte size accepted for `$state_dir/cp_command_verify.pub`.
const MAX_VERIFY_PUBKEY_FILE_BYTES: u64 = 256;

/// Loads pinned `$state_dir/cp_command_verify.pub` if present, using `O_NOFOLLOW` + `fstat`
/// (regular non-symlink file and `0600` owner-only permissions on Unix) to prevent TOCTOU.
pub fn load_pinned_command_verify_pubkey(state_dir: &Path) -> anyhow::Result<Option<VerifyingKey>> {
    let path = state_dir.join(CP_COMMAND_VERIFY_PUB_FILENAME);
    let Some(file) = open_0600_regular_nofollow_opt(&path)? else {
        return Ok(None);
    };
    let mut raw = String::new();
    file.take(MAX_VERIFY_PUBKEY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed reading {}", path.display()))?;
    ensure!(
        raw.len() as u64 <= MAX_VERIFY_PUBKEY_FILE_BYTES,
        "pinned verify key at {} exceeds {MAX_VERIFY_PUBKEY_FILE_BYTES} byte cap",
        path.display()
    );
    parse_verifying_key_hex(raw.trim(), CP_COMMAND_VERIFY_PUB_FILENAME).map(Some)
}

#[cfg(unix)]
fn open_0600_regular_nofollow_opt(path: &Path) -> anyhow::Result<Option<File>> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;

    let fd = match openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            bail!(
                "pinned verify key at {} must not be a symlink",
                path.display()
            );
        }
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed opening {}: {}",
                path.display(),
                io::Error::from_raw_os_error(err.raw_os_error())
            ));
        }
    };
    let st = fstat(&fd).map_err(|err| {
        anyhow::anyhow!(
            "failed fstat on {}: {}",
            path.display(),
            io::Error::from_raw_os_error(err.raw_os_error())
        )
    })?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "pinned verify key at {} must be a regular file",
        path.display()
    );
    let mode = st.st_mode & 0o777;
    ensure!(
        (mode & 0o077) == 0,
        "pinned verify key at {} has insecure mode {:03o}; require 0600",
        path.display(),
        mode
    );
    Ok(Some(File::from(fd)))
}

#[cfg(not(unix))]
fn open_0600_regular_nofollow_opt(path: &Path) -> anyhow::Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed inspecting {}: {err}",
                path.display()
            ));
        }
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "pinned verify key at {} must be a regular non-symlink file",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
    Ok(Some(file))
}

/// Validates and atomically persists `cp_command_verify.pub` (`0600`) inside `state_dir` using
/// strict TOFU immutability: if a different key is already pinned on disk, fails closed without overwriting!
pub fn persist_pinned_command_verify_pubkey(
    state_dir: &Path,
    pubkey_hex: &str,
) -> anyhow::Result<VerifyingKey> {
    let incoming = parse_verifying_key_hex(pubkey_hex, "command_verify_pubkey_hex")?;
    if let Some(existing) = load_pinned_command_verify_pubkey(state_dir)? {
        ensure!(
            existing == incoming,
            "control-plane command verify key mismatch against existing TOFU pin at {}; refusing to overwrite pinned key",
            state_dir.join(CP_COMMAND_VERIFY_PUB_FILENAME).display()
        );
        return Ok(existing);
    }
    ensure_private_state_dir(state_dir)?;
    let path = state_dir.join(CP_COMMAND_VERIFY_PUB_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink at {}",
            path.display()
        );
    }
    let content = format!("{}\n", pubkey_hex.trim());
    crate::mtls::write_atomic_file(&path, content.as_bytes(), true)
        .with_context(|| format!("persisting {}", path.display()))?;
    Ok(incoming)
}

/// Verifies an incoming control-plane verify pubkey against either an explicitly configured
/// `AGENT_COMMAND_VERIFY_PUBKEY` env pin (skipping disk overwrite) or strict TOFU disk pinning.
pub fn verify_or_pin_command_verify_pubkey(
    state_dir: &Path,
    env_pinned: Option<VerifyingKey>,
    pubkey_hex: &str,
) -> anyhow::Result<VerifyingKey> {
    let incoming = parse_verifying_key_hex(pubkey_hex, "command_verify_pubkey_hex")?;
    if let Some(env_vk) = env_pinned {
        ensure!(
            env_vk == incoming,
            "control-plane command_verify_pubkey_hex mismatches explicitly configured AGENT_COMMAND_VERIFY_PUBKEY"
        );
        return Ok(env_vk);
    }
    persist_pinned_command_verify_pubkey(state_dir, pubkey_hex)
}

pub(crate) fn ensure_private_state_dir(dir: &Path) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "state dir {} must be a regular non-symlink directory",
            dir.display()
        );
    } else {
        fs::create_dir_all(dir).with_context(|| format!("creating state dir {}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

fn parse_bool_default(
    raw: Option<String>,
    default_val: bool,
    var_name: &str,
) -> anyhow::Result<bool> {
    let Some(val) = raw else {
        return Ok(default_val);
    };
    match val.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_val),
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => bail!("{var_name} must be true/false/1/0, got '{other}'"),
    }
}

fn parse_abs_path(
    raw: Option<String>,
    default_path: &str,
    var_name: &str,
) -> anyhow::Result<PathBuf> {
    let Some(val) = raw else {
        return Ok(PathBuf::from(default_path));
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(PathBuf::from(default_path));
    }
    ensure!(
        !trimmed.contains('\0') && !trimmed.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    let path = Path::new(trimmed);
    ensure!(
        !trimmed.split(['/', '\\']).any(|seg| seg == "..")
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "{var_name} must not contain '..' path traversal"
    );
    #[cfg(unix)]
    ensure!(path.is_absolute(), "{var_name} must be an absolute path");
    #[cfg(not(unix))]
    ensure!(
        trimmed.starts_with('/') || path.is_absolute(),
        "{var_name} must be an absolute path"
    );
    Ok(PathBuf::from(trimmed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use uuid::Uuid;

    #[test]
    fn parses_zero_ssh_config_defaults_env_key_and_pinned_file() {
        let dir = std::env::temp_dir().join(format!("zero-ssh-cfg-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let mut empty = HashMap::from([(
            "AGENT_STATE_DIR".to_owned(),
            dir.to_string_lossy().into_owned(),
        )]);
        let def = parse_zero_ssh_config(&mut empty).unwrap();
        assert!(def.command_verify_pubkey.is_none());
        assert!(!def.command_verify_pubkey_from_env);
        assert!(!def.allow_host_local_kubeconfig);
        assert!(!def.allow_host_hardening);

        let sk = SigningKey::generate(&mut OsRng);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let persisted = persist_pinned_command_verify_pubkey(&dir, &pub_hex).unwrap();
        assert_eq!(persisted, sk.verifying_key());

        let mut pinned_map = HashMap::from([(
            "AGENT_STATE_DIR".to_owned(),
            dir.to_string_lossy().into_owned(),
        )]);
        let from_pin = parse_zero_ssh_config(&mut pinned_map).unwrap();
        assert_eq!(from_pin.command_verify_pubkey, Some(sk.verifying_key()));
        assert!(!from_pin.command_verify_pubkey_from_env);

        let sk2 = SigningKey::generate(&mut OsRng);
        let pub_hex2 = hex::encode(sk2.verifying_key().to_bytes());
        let mut env_override = HashMap::from([
            (
                "AGENT_STATE_DIR".to_owned(),
                dir.to_string_lossy().into_owned(),
            ),
            ("AGENT_COMMAND_VERIFY_PUBKEY".to_owned(), pub_hex2.clone()),
            (
                "AGENT_K8S_ALLOW_HOST_KUBECONFIG".to_owned(),
                "true".to_owned(),
            ),
            ("AGENT_ALLOW_HOST_HARDENING".to_owned(), "true".to_owned()),
        ]);
        let from_env = parse_zero_ssh_config(&mut env_override).unwrap();
        assert_eq!(from_env.command_verify_pubkey, Some(sk2.verifying_key()));
        assert!(from_env.command_verify_pubkey_from_env);
        assert!(from_env.allow_host_local_kubeconfig);
        assert!(from_env.allow_host_hardening);

        assert!(parse_verifying_key_hex(&pub_hex2.to_uppercase(), "TEST").is_err());
        assert!(parse_verifying_key_hex("abcd", "TEST").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
