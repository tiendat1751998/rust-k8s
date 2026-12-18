//! Stage 10 Zero-SSH edge RPC authorization engine: Ed25519 `SignedRpcAuth` + `SignedCapabilityLeaseWire`
//! verification, bounded 256-seq sliding-window anti-replay with `0600` persistence, and ephemeral in-RAM
//! `X25519` secret unsealing into `Zeroizing<String>`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use common::{
    AgentCommand, DomainError, ErrorCode, NodeId, NodeLeaseCapability, SealedSecretEnvelope,
    SignedRpcAuth, SystemdAction, WorkspaceId, compute_rpc_cmd_digest, unseal_secret_for_agent,
    verify_capability_lease, verify_rpc_auth,
};
use ed25519_dalek::VerifyingKey;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::config::zero_ssh::{
    RPC_REPLAY_STATE_FILENAME, RPC_REPLAY_WINDOW_SIZE, ensure_private_state_dir,
};

/// Ephemeral per-process in-RAM X25519 keypair (never written to disk; zeroized on drop).
#[derive(ZeroizeOnDrop)]
pub struct AgentEphemeralX25519 {
    secret: StaticSecret,
    #[zeroize(skip)]
    pubkey_hex: String,
}

impl fmt::Debug for AgentEphemeralX25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentEphemeralX25519")
            .field("pubkey_hex", &self.pubkey_hex)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl AgentEphemeralX25519 {
    /// Generates a fresh ephemeral X25519 keypair strictly in RAM via OS CSPRNG.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let pubkey = PublicKey::from(&secret);
        let pubkey_hex = hex::encode(pubkey.as_bytes());
        Self { secret, pubkey_hex }
    }

    /// Returns the 64-character lowercase hex public key published on every `TunnelHeartbeat`.
    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    /// Unseals a per-RPC [`SealedSecretEnvelope`] bound to `(node_id, secret_ref)` into `Zeroizing<String>`.
    pub fn unseal_secret(
        &self,
        node_id: NodeId,
        secret_ref: &str,
        envelope: &SealedSecretEnvelope,
    ) -> Result<Zeroizing<String>, DomainError> {
        unseal_secret_for_agent(&self.secret, node_id, secret_ref, envelope)
    }
}

/// Verified per-RPC execution context threaded across all 6 `dispatcher/` modules.
#[derive(Default, Clone)]
pub struct RpcExecutionContext {
    pub granted_capabilities: BTreeSet<NodeLeaseCapability>,
    pub unsealed_secrets: BTreeMap<String, Zeroizing<String>>,
}

impl fmt::Debug for RpcExecutionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_keys: Vec<&str> = self.unsealed_secrets.keys().map(String::as_str).collect();
        f.debug_struct("RpcExecutionContext")
            .field("granted_capabilities", &self.granted_capabilities)
            .field("unsealed_secret_refs", &secret_keys)
            .finish()
    }
}

impl RpcExecutionContext {
    /// Returns `true` when the verified capability lease grants `cap`.
    pub fn has_capability(&self, cap: NodeLeaseCapability) -> bool {
        self.granted_capabilities.contains(&cap)
    }

    /// Returns an unsealed in-RAM secret for `secret_ref` (`vault:<uuid>`), if present.
    pub fn get_unsealed_secret(&self, secret_ref: &str) -> Option<&Zeroizing<String>> {
        self.unsealed_secrets.get(secret_ref)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReplayState {
    max_rpc_seq: u64,
    seen_window: [u64; 4],
    max_lease_seq: u64,
}

impl ReplayState {
    fn has_bit(&self, offset: u64) -> bool {
        if offset >= RPC_REPLAY_WINDOW_SIZE {
            return true;
        }
        let word = (offset / 64) as usize;
        let bit = (offset % 64) as u32;
        ((self.seen_window[word] >> bit) & 1) != 0
    }

    fn set_bit(&mut self, offset: u64) {
        if offset < RPC_REPLAY_WINDOW_SIZE {
            let word = (offset / 64) as usize;
            let bit = (offset % 64) as u32;
            self.seen_window[word] |= 1_u64 << bit;
        }
    }

    fn shift_window_left(&mut self, delta: u64) {
        if delta == 0 {
            return;
        }
        if delta >= RPC_REPLAY_WINDOW_SIZE {
            self.seen_window = [0; 4];
            return;
        }
        let word_shift = (delta / 64) as usize;
        let bit_shift = (delta % 64) as u32;
        let mut next = [0_u64; 4];
        for i in (0..4).rev() {
            if i < word_shift {
                continue;
            }
            let src = i - word_shift;
            let mut val = self.seen_window[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                val |= self.seen_window[src - 1] >> (64 - bit_shift);
            }
            next[i] = val;
        }
        self.seen_window = next;
    }
}

const MAX_REPLAY_STATE_BYTES: u64 = 4096;

/// Thread-safe bounded anti-replay guard (`256`-sequence sliding window + monotonic `lease_seq` watermark)
/// with fail-closed `0600` load and serialized atomic persistence across agent restarts.
#[derive(Debug)]
pub struct RpcReplayGuard {
    state: Arc<Mutex<ReplayState>>,
    persist_lock: Arc<Mutex<()>>,
    state_path: Option<PathBuf>,
    load_error: Option<String>,
}

impl RpcReplayGuard {
    /// Creates an in-memory-only replay guard (for isolated tests without disk persistence).
    pub fn in_memory() -> Self {
        Self {
            state: Arc::new(Mutex::new(ReplayState::default())),
            persist_lock: Arc::new(Mutex::new(())),
            state_path: None,
            load_error: None,
        }
    }

    /// Creates a fail-closed replay guard that rejects all RPCs when disk state failed validation.
    pub fn poisoned(reason: String) -> Self {
        Self {
            state: Arc::new(Mutex::new(ReplayState::default())),
            persist_lock: Arc::new(Mutex::new(())),
            state_path: None,
            load_error: Some(reason),
        }
    }

    /// Loads persisted replay state from `$state_dir/rpc_seq.json` (`NotFound` -> default `(0, 0)`),
    /// failing closed if the file exists but is corrupt, symlinked, unreadable, or has loose permissions.
    pub fn from_state_dir(state_dir: &Path) -> anyhow::Result<Self> {
        let path = state_dir.join(RPC_REPLAY_STATE_FILENAME);
        let loaded = load_replay_state_file(&path)?;
        Ok(Self {
            state: Arc::new(Mutex::new(loaded)),
            persist_lock: Arc::new(Mutex::new(())),
            state_path: Some(path),
            load_error: None,
        })
    }

    /// Atomically verifies `rpc_seq` (sliding window of `256`) and optional `lease_seq` (monotonic floor),
    /// records accepted values in RAM, and persists the latest state synchronously under `persist_lock`.
    pub fn check_and_record(
        &self,
        rpc_seq: u64,
        lease_seq: Option<u64>,
    ) -> Result<(), DomainError> {
        self.check_and_record_mem(rpc_seq, lease_seq)?;
        if let Some(ref path) = self.state_path
            && let Err(err) = persist_latest_serialized(&self.persist_lock, &self.state, path)
        {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "best-effort persistence of RPC anti-replay state failed"
            );
        }
        Ok(())
    }

    /// Async counterpart running serialized `fsync` persistence inside `tokio::task::spawn_blocking`
    /// so the `current_thread` Tokio executor is never blocked and concurrent RPCs never regress disk state.
    pub async fn check_and_record_async(
        &self,
        rpc_seq: u64,
        lease_seq: Option<u64>,
    ) -> Result<(), DomainError> {
        self.check_and_record_mem(rpc_seq, lease_seq)?;
        if let Some(ref path) = self.state_path {
            let persist_lock = Arc::clone(&self.persist_lock);
            let state = Arc::clone(&self.state);
            let path_owned = path.clone();
            match tokio::task::spawn_blocking(move || {
                persist_latest_serialized(&persist_lock, &state, &path_owned)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "best-effort persistence of RPC anti-replay state failed"
                    );
                }
                Err(join_err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %join_err,
                        "RPC anti-replay persistence task join failed"
                    );
                }
            }
        }
        Ok(())
    }

    fn check_and_record_mem(
        &self,
        rpc_seq: u64,
        lease_seq: Option<u64>,
    ) -> Result<(), DomainError> {
        if let Some(ref reason) = self.load_error {
            return Err(DomainError::Forbidden(format!(
                "RPC anti-replay state failed closed on startup: {reason}"
            )));
        }
        if rpc_seq == 0 {
            return Err(DomainError::Forbidden(
                "RPC auth rpc_seq must be >= 1".to_owned(),
            ));
        }

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(ls) = lease_seq {
            if ls == 0 {
                return Err(DomainError::Forbidden(
                    "capability lease_seq must be >= 1".to_owned(),
                ));
            }
            if ls < guard.max_lease_seq {
                return Err(DomainError::Forbidden(format!(
                    "replayed or superseded capability lease_seq {ls} < watermark {}",
                    guard.max_lease_seq
                )));
            }
        }

        if guard.max_rpc_seq == 0 {
            guard.max_rpc_seq = rpc_seq;
            guard.seen_window = [1, 0, 0, 0];
        } else if rpc_seq > guard.max_rpc_seq {
            let delta = rpc_seq - guard.max_rpc_seq;
            guard.shift_window_left(delta);
            guard.set_bit(0);
            guard.max_rpc_seq = rpc_seq;
        } else {
            let offset = guard.max_rpc_seq - rpc_seq;
            if offset >= RPC_REPLAY_WINDOW_SIZE {
                return Err(DomainError::Forbidden(format!(
                    "RPC auth rpc_seq {rpc_seq} fell behind {RPC_REPLAY_WINDOW_SIZE}-seq anti-replay window (head {})",
                    guard.max_rpc_seq
                )));
            }
            if guard.has_bit(offset) {
                return Err(DomainError::Forbidden(format!(
                    "replayed RPC auth rpc_seq {rpc_seq} rejected"
                )));
            }
            guard.set_bit(offset);
        }

        if let Some(ls) = lease_seq
            && ls > guard.max_lease_seq
        {
            guard.max_lease_seq = ls;
        }
        Ok(())
    }

    /// Returns `(max_rpc_seq, max_lease_seq)` for observability and verification tests.
    pub fn watermarks(&self) -> (u64, u64) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.max_rpc_seq, guard.max_lease_seq)
    }
}

/// Serializes disk persistence via `persist_lock` and always snapshots the LATEST in-memory
/// watermark while holding `persist_lock`, preventing an older concurrent RPC from overwriting a newer watermark.
fn persist_latest_serialized(
    persist_lock: &Mutex<()>,
    state: &Mutex<ReplayState>,
    path: &Path,
) -> anyhow::Result<()> {
    let _io_guard = persist_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let latest = {
        let guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone()
    };
    persist_replay_state_file(path, &latest)
}

#[cfg(unix)]
fn open_replay_file_nofollow_opt(path: &Path) -> anyhow::Result<Option<File>> {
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
            anyhow::bail!("replay state path {} must not be a symlink", path.display());
        }
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed opening replay state {}: {}",
                path.display(),
                io::Error::from_raw_os_error(err.raw_os_error())
            ));
        }
    };
    let st = fstat(&fd).map_err(|err| {
        anyhow::anyhow!(
            "failed fstat on replay state {}: {}",
            path.display(),
            io::Error::from_raw_os_error(err.raw_os_error())
        )
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        anyhow::bail!(
            "replay state path {} must be a regular file",
            path.display()
        );
    }
    let mode = st.st_mode & 0o777;
    if (mode & 0o077) != 0 {
        anyhow::bail!(
            "replay state path {} has insecure permissions {:03o}; require 0600",
            path.display(),
            mode
        );
    }
    Ok(Some(File::from(fd)))
}

#[cfg(not(unix))]
fn open_replay_file_nofollow_opt(path: &Path) -> anyhow::Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        anyhow::bail!(
            "replay state path {} must be a regular file",
            path.display()
        );
    }
    Ok(Some(File::open(path)?))
}

fn load_replay_state_file(path: &Path) -> anyhow::Result<ReplayState> {
    let Some(file) = open_replay_file_nofollow_opt(path)? else {
        return Ok(ReplayState::default());
    };
    let mut raw = String::new();
    file.take(MAX_REPLAY_STATE_BYTES + 1)
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_REPLAY_STATE_BYTES {
        anyhow::bail!(
            "replay state path {} exceeds {MAX_REPLAY_STATE_BYTES} byte limit",
            path.display()
        );
    }
    let parsed: ReplayState = serde_json::from_str(&raw)?;
    Ok(parsed)
}

fn persist_replay_state_file(path: &Path, state: &ReplayState) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_state_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!("refusing to write replay state through symlink");
    }
    let bytes = serde_json::to_vec(state)?;
    crate::mtls::write_atomic_file(path, &bytes, true)?;
    Ok(())
}

/// Complete edge RPC verification, capability lease extraction, and ephemeral secret unsealing engine.
pub struct AgentRpcAuthEngine {
    verify_pubkey: RwLock<Option<VerifyingKey>>,
    x25519: Arc<AgentEphemeralX25519>,
    replay_guard: Arc<RpcReplayGuard>,
}

impl fmt::Debug for AgentRpcAuthEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_key = self
            .verify_pubkey
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        f.debug_struct("AgentRpcAuthEngine")
            .field("verify_pubkey_configured", &has_key)
            .field("x25519_pubkey_hex", &self.x25519.pubkey_hex())
            .field("watermarks", &self.replay_guard.watermarks())
            .finish()
    }
}

impl AgentRpcAuthEngine {
    /// Builds an auth engine from optional pinned/env Ed25519 verifying key and state directory,
    /// failing closed if an existing `rpc_seq.json` file is corrupt, symlinked, or insecurely readable.
    pub fn try_new(
        verify_pubkey: Option<VerifyingKey>,
        state_dir: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let replay_guard = match state_dir {
            Some(dir) => RpcReplayGuard::from_state_dir(dir)?,
            None => RpcReplayGuard::in_memory(),
        };
        Ok(Self {
            verify_pubkey: RwLock::new(verify_pubkey),
            x25519: Arc::new(AgentEphemeralX25519::generate()),
            replay_guard: Arc::new(replay_guard),
        })
    }

    /// Builds an auth engine that fails closed on signed RPCs if loading existing `rpc_seq.json` failed.
    pub fn new(verify_pubkey: Option<VerifyingKey>, state_dir: Option<&Path>) -> Self {
        match Self::try_new(verify_pubkey, state_dir) {
            Ok(engine) => engine,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "failed loading persisted RPC anti-replay state; poisoning replay guard fail-closed"
                );
                Self {
                    verify_pubkey: RwLock::new(verify_pubkey),
                    x25519: Arc::new(AgentEphemeralX25519::generate()),
                    replay_guard: Arc::new(RpcReplayGuard::poisoned(err.to_string())),
                }
            }
        }
    }

    /// Returns the agent's ephemeral X25519 64-char hex public key.
    pub fn x25519_pubkey_hex(&self) -> &str {
        self.x25519.pubkey_hex()
    }

    /// Pins the Ed25519 command-verifying key dynamically (e.g., after first `/enroll`), refusing
    /// to overwrite a different already-pinned key (TOFU immutability).
    pub fn set_verify_pubkey(&self, key: VerifyingKey) -> Result<(), String> {
        let mut guard = self
            .verify_pubkey
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = *guard
            && existing != key
        {
            return Err(
                "refusing to overwrite already-pinned Ed25519 command verify key with a different key"
                    .to_owned(),
            );
        }
        *guard = Some(key);
        Ok(())
    }

    /// Returns the currently configured Ed25519 verifying key, if any.
    pub fn verify_pubkey(&self) -> Option<VerifyingKey> {
        *self
            .verify_pubkey
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Verifies `SignedRpcAuth` (when present or required), enforces anti-replay synchronously,
    /// validates any embedded `SignedCapabilityLeaseWire`, and unseals per-RPC `vault:<uuid>` secrets.
    pub fn authorize_rpc(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        cmd: &AgentCommand,
        auth: Option<&SignedRpcAuth>,
        now_ms: i64,
    ) -> Result<RpcExecutionContext, (ErrorCode, String)> {
        let verified = self.verify_auth_crypto(workspace_id, node_id, cmd, auth, now_ms)?;
        let Some(v) = verified else {
            return Ok(RpcExecutionContext::default());
        };
        // Only record anti-replay sequence AFTER cryptographic verification passes so
        // forged frames with arbitrary `rpc_seq` cannot DoS the sliding window.
        self.replay_guard
            .check_and_record(
                v.signed_auth.rpc_seq,
                v.signed_auth.lease.as_ref().map(|l| l.lease_seq),
            )
            .map_err(|err| (err.error_code(), err.to_string()))?;
        self.unseal_rpc_secrets(v.node_id, v.signed_auth, v.granted_capabilities)
    }

    /// Async counterpart running `rpc_seq.json` disk persistence inside `tokio::task::spawn_blocking`
    /// so the `current_thread` Tokio executor is never blocked on `fsync`.
    pub async fn authorize_rpc_async(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        cmd: &AgentCommand,
        auth: Option<&SignedRpcAuth>,
        now_ms: i64,
    ) -> Result<RpcExecutionContext, (ErrorCode, String)> {
        let verified = self.verify_auth_crypto(workspace_id, node_id, cmd, auth, now_ms)?;
        let Some(v) = verified else {
            return Ok(RpcExecutionContext::default());
        };
        self.replay_guard
            .check_and_record_async(
                v.signed_auth.rpc_seq,
                v.signed_auth.lease.as_ref().map(|l| l.lease_seq),
            )
            .await
            .map_err(|err| (err.error_code(), err.to_string()))?;
        self.unseal_rpc_secrets(v.node_id, v.signed_auth, v.granted_capabilities)
    }

    fn verify_auth_crypto<'a>(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        cmd: &AgentCommand,
        auth: Option<&'a SignedRpcAuth>,
        now_ms: i64,
    ) -> Result<Option<VerifiedRpcAuth<'a>>, (ErrorCode, String)> {
        let configured_key = self.verify_pubkey();
        match (configured_key, auth) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err((
                ErrorCode::Forbidden,
                "signed RPC auth received but AGENT_COMMAND_VERIFY_PUBKEY is not configured"
                    .to_owned(),
            )),
            (Some(_), None) => {
                if is_read_only_command(cmd) {
                    Ok(None)
                } else {
                    Err((
                        ErrorCode::Forbidden,
                        "mutating or privileged RPC requires verified Ed25519 SignedRpcAuth"
                            .to_owned(),
                    ))
                }
            }
            (Some(vk), Some(signed_auth)) => {
                let Some(nid) = node_id else {
                    return Err((
                        ErrorCode::Forbidden,
                        "agent node_id is not established; refusing signed RPC without node binding"
                            .to_owned(),
                    ));
                };
                let (cmd_kind, cmd_sha256) = compute_rpc_cmd_digest(cmd)
                    .map_err(|err| (err.error_code(), err.to_string()))?;
                verify_rpc_auth(
                    &vk,
                    signed_auth,
                    workspace_id,
                    nid,
                    &cmd_kind,
                    &cmd_sha256,
                    now_ms,
                )
                .map_err(|err| (err.error_code(), err.to_string()))?;

                let mut granted_capabilities = BTreeSet::new();
                if let Some(ref lease) = signed_auth.lease {
                    verify_capability_lease(&vk, lease, workspace_id, nid, now_ms)
                        .map_err(|err| (err.error_code(), err.to_string()))?;
                    for &cap in &lease.capabilities {
                        granted_capabilities.insert(cap);
                    }
                }
                Ok(Some(VerifiedRpcAuth {
                    node_id: nid,
                    signed_auth,
                    granted_capabilities,
                }))
            }
        }
    }

    fn unseal_rpc_secrets(
        &self,
        nid: NodeId,
        signed_auth: &SignedRpcAuth,
        granted_capabilities: BTreeSet<NodeLeaseCapability>,
    ) -> Result<RpcExecutionContext, (ErrorCode, String)> {
        let mut unsealed_secrets = BTreeMap::new();
        for (secret_ref, envelope) in &signed_auth.sealed_secrets {
            let plaintext = self
                .x25519
                .unseal_secret(nid, secret_ref, envelope)
                .map_err(|err| (err.error_code(), err.to_string()))?;
            unsealed_secrets.insert(secret_ref.clone(), plaintext);
        }

        Ok(RpcExecutionContext {
            granted_capabilities,
            unsealed_secrets,
        })
    }
}

struct VerifiedRpcAuth<'a> {
    node_id: NodeId,
    signed_auth: &'a SignedRpcAuth,
    granted_capabilities: BTreeSet<NodeLeaseCapability>,
}

/// Exhaustive classification of read-only vs mutating/privileged `AgentCommand` variants.
/// When `AGENT_COMMAND_VERIFY_PUBKEY` is configured, EVERY command returning `false` MUST carry
/// a verified `SignedRpcAuth` envelope (fail-closed with `ErrorCode::Forbidden` if absent).
pub fn is_read_only_command(cmd: &AgentCommand) -> bool {
    match cmd {
        AgentCommand::InspectHost {}
        | AgentCommand::ReadJournal { .. }
        | AgentCommand::StreamLogs { .. }
        | AgentCommand::QueryLogs { .. }
        | AgentCommand::QueryLogHistogram { .. }
        | AgentCommand::ListLogSources
        | AgentCommand::ListHostDisks {}
        | AgentCommand::ListHostProcesses { .. }
        | AgentCommand::ListContainers { .. }
        | AgentCommand::InspectContainer { .. }
        | AgentCommand::ListSwarmServices {}
        | AgentCommand::InspectSwarmService { .. }
        | AgentCommand::ListSwarmNodes {}
        | AgentCommand::InspectDockerStack { .. }
        | AgentCommand::ListDockerVolumes
        | AgentCommand::ListDockerNetworks
        | AgentCommand::ListDockerImages
        | AgentCommand::CaptureHostBaseline(_)
        | AgentCommand::InspectK8sNodeHealth(_)
        | AgentCommand::InspectHostDeepTelemetry(_)
        | AgentCommand::ListSystemdUnits(_)
        | AgentCommand::InspectK8sClusterDiscovery(_)
        | AgentCommand::ReadContainerLogs { .. }
        | AgentCommand::ListHostDir(_)
        | AgentCommand::ReadHostFileChunk(_)
        | AgentCommand::InspectHostFirewall(_)
        | AgentCommand::ListHostPackages(_)
        | AgentCommand::ListHostSchedules(_)
        | AgentCommand::InspectHostNginx(_)
        | AgentCommand::ReadHostNginxVhost(_)
        | AgentCommand::StreamDockerLogs { .. }
        | AgentCommand::StreamHostJournal { .. }
        | AgentCommand::SearchHostFiles(_)
        | AgentCommand::InspectContainerLiveStats { .. }
        | AgentCommand::InspectDockerVolumeUsage
        | AgentCommand::InspectDockerNetworkDetail { .. }
        | AgentCommand::InspectHostNginxTraffic(_)
        | AgentCommand::QueryHostNginxLogs(_)
        | AgentCommand::RunNodeNetProbe(_)
        | AgentCommand::InspectTcpSocketSummary
        | AgentCommand::ReadKernelAndPriorityJournal(_)
        | AgentCommand::InspectSysctl(_)
        | AgentCommand::AuditHostSshAndUsers
        | AgentCommand::AnalyzeDiskUsage(_)
        | AgentCommand::ListSwarmTasks { .. }
        | AgentCommand::StreamSwarmServiceLogs { .. }
        | AgentCommand::ResolveDockerVolumeMount { .. }
        | AgentCommand::ScanHostSecOpsPosture(_)
        | AgentCommand::InspectAuthIntrusionRadar(_) => true,

        AgentCommand::InspectDockerRegistryV2(req) => req.auth.is_none() && !req.allow_private_lan,

        AgentCommand::SystemdOp { action, .. } => matches!(action, SystemdAction::Status),
        AgentCommand::K8sApiProxy(req) => {
            !req.use_host_local_kubeconfig && !req.use_in_cluster_sa && req.method == "GET"
        }

        AgentCommand::GitFetchManifest(_)
        | AgentCommand::DbInspect(_)
        | AgentCommand::DbQuery(_)
        | AgentCommand::DbExplain(_)
        | AgentCommand::DbListTables(_)
        | AgentCommand::DbInspectTable(_)
        | AgentCommand::DbListActivity(_)
        | AgentCommand::DbInspectLocks(_)
        | AgentCommand::RedisBrowseKeys(_)
        | AgentCommand::RedisGetKey(_)
        | AgentCommand::RedisInspectDiagnostics(_)
        | AgentCommand::InspectPgReplication(_)
        | AgentCommand::ShipLogArchives { .. }
        | AgentCommand::RestartContainer { .. }
        | AgentCommand::ScaleSwarmService { .. }
        | AgentCommand::DrainNode { .. }
        | AgentCommand::ExecContainer { .. }
        | AgentCommand::RunBackup { .. }
        | AgentCommand::RunRestore { .. }
        | AgentCommand::OpenHostPty { .. }
        | AgentCommand::DeployDockerStack { .. }
        | AgentCommand::RemoveDockerStack { .. }
        | AgentCommand::CreateDockerVolume { .. }
        | AgentCommand::RemoveDockerVolume { .. }
        | AgentCommand::PruneDockerVolumes
        | AgentCommand::CreateDockerNetwork { .. }
        | AgentCommand::RemoveDockerNetwork { .. }
        | AgentCommand::PruneDockerNetworks
        | AgentCommand::PullDockerImage { .. }
        | AgentCommand::RemoveDockerImage { .. }
        | AgentCommand::PruneDockerImages { .. }
        | AgentCommand::RotateAgentToken(_)
        | AgentCommand::PromotePgStandby(_)
        | AgentCommand::RemediateK8sNode(_)
        | AgentCommand::StartContainer { .. }
        | AgentCommand::StopContainer { .. }
        | AgentCommand::RemoveContainer { .. }
        | AgentCommand::WriteHostFile(_)
        | AgentCommand::BeginHostFileWrite(_)
        | AgentCommand::AppendHostFileChunk(_)
        | AgentCommand::CommitHostFileWrite(_)
        | AgentCommand::AbortHostFileWrite(_)
        | AgentCommand::CreateHostDir(_)
        | AgentCommand::DeleteHostPath(_)
        | AgentCommand::RunHostScript(_)
        | AgentCommand::CancelScriptRun { .. }
        | AgentCommand::SignalHostProcess(_)
        | AgentCommand::MutateHostIpBanlist(_)
        | AgentCommand::AddFirewallRule(_)
        | AgentCommand::DeleteFirewallRule(_)
        | AgentCommand::RefreshAptIndex(_)
        | AgentCommand::UpgradeHostPackages(_)
        | AgentCommand::UpsertManagedCronJob(_)
        | AgentCommand::DeleteManagedCronJob(_)
        | AgentCommand::ApplyHostNginxVhost(_)
        | AgentCommand::DeleteHostNginxVhost(_)
        | AgentCommand::CreateContainer(_)
        | AgentCommand::RecreateContainer(_)
        | AgentCommand::ComposeStackAction(_)
        | AgentCommand::GitDeployBuild(_)
        | AgentCommand::GitDeployRollback(_)
        | AgentCommand::DbDumpPrepare(_)
        | AgentCommand::DbDumpReadChunk(_)
        | AgentCommand::DbDumpAbort { .. }
        | AgentCommand::GitDeployTeardown(_)
        | AgentCommand::IssueNginxTlsCert(_)
        | AgentCommand::StreamGitDeployBuild(_)
        | AgentCommand::StreamScriptExecution(_)
        | AgentCommand::StreamComposeAction(_)
        | AgentCommand::StreamDockerPull(_)
        | AgentCommand::StreamAptUpgrade(_)
        | AgentCommand::MoveHostPath(_)
        | AgentCommand::CopyHostPath(_)
        | AgentCommand::ChmodHostPath(_)
        | AgentCommand::CompressHostPaths(_)
        | AgentCommand::ExtractHostArchive(_)
        | AgentCommand::DbSignalSession(_)
        | AgentCommand::StreamDbDump(_)
        | AgentCommand::DbRestoreBegin(_)
        | AgentCommand::DbRestoreChunk(_)
        | AgentCommand::DbRestoreCommit(_)
        | AgentCommand::DbRestoreAbort(_)
        | AgentCommand::RedisMutateKey(_)
        | AgentCommand::ApplySysctlDropIn(_)
        | AgentCommand::SetSwarmNodeAvailability { .. }
        | AgentCommand::UpdateSwarmService(_)
        | AgentCommand::PauseContainer { .. }
        | AgentCommand::UnpauseContainer { .. }
        | AgentCommand::ApplyHostSecurityHardening(_) => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::{
        CapabilityLeaseClaims, RpcAuthClaims, seal_secret_for_agent, sign_capability_lease,
        sign_rpc_auth,
    };
    use ed25519_dalek::SigningKey;
    use uuid::Uuid;

    #[test]
    fn replay_guard_enforces_256_window_monotonic_lease_and_disk_persistence() {
        let dir = std::env::temp_dir().join(format!("rpc-replay-unit-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let guard = RpcReplayGuard::from_state_dir(&dir).unwrap();
        assert!(guard.check_and_record(0, None).is_err());
        assert!(guard.check_and_record(10, Some(3)).is_ok());
        // Duplicate seq rejected.
        assert!(guard.check_and_record(10, Some(3)).is_err());
        // Same lease_seq allowed on a fresh rpc_seq; out-of-order within window allowed once.
        assert!(guard.check_and_record(9, Some(3)).is_ok());
        assert!(guard.check_and_record(9, Some(3)).is_err());
        // Advance lease_seq to 5, then stale lease_seq 4 is rejected without burning rpc_seq 11.
        assert!(guard.check_and_record(12, Some(5)).is_ok());
        assert!(guard.check_and_record(11, Some(4)).is_err());
        assert!(guard.check_and_record(11, Some(5)).is_ok());
        // Jump far ahead beyond 256-seq window.
        assert!(guard.check_and_record(500, Some(5)).is_ok());
        assert!(guard.check_and_record(244, Some(5)).is_err());
        assert!(guard.check_and_record(245, Some(5)).is_ok());

        // Reload from disk after simulated restart: replays MUST still be rejected!
        let reloaded = RpcReplayGuard::from_state_dir(&dir).unwrap();
        assert_eq!(reloaded.watermarks(), (500, 5));
        assert!(reloaded.check_and_record(500, Some(5)).is_err());
        assert!(reloaded.check_and_record(245, Some(5)).is_err());
        assert!(reloaded.check_and_record(501, Some(4)).is_err());
        assert!(reloaded.check_and_record(501, Some(5)).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_engine_verifies_ed25519_lease_and_unseals_vault_secrets() {
        let sk = SigningKey::generate(&mut OsRng);
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let engine = AgentRpcAuthEngine::new(Some(sk.verifying_key()), None);

        let cmd = AgentCommand::OpenHostPty { cols: 80, rows: 24 };
        // Unsigned mutating RPC fails closed when verify pubkey is set.
        let unsigned = engine.authorize_rpc(ws, Some(node), &cmd, None, 1_700_000_000_000);
        assert!(matches!(unsigned, Err((ErrorCode::Forbidden, _))));

        // Unsigned read-only InspectHost succeeds.
        let ro = engine.authorize_rpc(
            ws,
            Some(node),
            &AgentCommand::InspectHost {},
            None,
            1_700_000_000_000,
        );
        assert!(ro.is_ok());

        let now = 1_700_000_000_000_i64;
        let lease = sign_capability_lease(
            &sk,
            &CapabilityLeaseClaims {
                lease_id: Uuid::new_v4(),
                workspace_id: ws,
                node_id: node,
                capabilities: vec![NodeLeaseCapability::HostPty],
                issued_at_ms: now - 1_000,
                expires_at_ms: now + 60_000,
                lease_seq: 1,
            },
        )
        .unwrap();
        let vault_ref = format!("vault:{}", Uuid::new_v4());
        let synth_secret = format!("{}{}", concat!("syn_", "vault_"), "dsn_val");
        let sealed =
            seal_secret_for_agent(engine.x25519_pubkey_hex(), node, &vault_ref, &synth_secret)
                .unwrap();
        let mut sealed_secrets = BTreeMap::new();
        sealed_secrets.insert(vault_ref.clone(), sealed);

        let (cmd_kind, cmd_sha256) = compute_rpc_cmd_digest(&cmd).unwrap();
        let auth = sign_rpc_auth(
            &sk,
            RpcAuthClaims {
                workspace_id: ws,
                node_id: node,
                issued_at_ms: now - 1_000,
                expires_at_ms: now + 60_000,
                rpc_seq: 1,
                cmd_kind,
                cmd_sha256,
                lease: Some(lease),
                sealed_secrets,
            },
        )
        .unwrap();

        let ctx = engine
            .authorize_rpc(ws, Some(node), &cmd, Some(&auth), now)
            .unwrap();
        assert!(ctx.has_capability(NodeLeaseCapability::HostPty));
        assert_eq!(
            ctx.get_unsealed_secret(&vault_ref).map(|z| z.as_str()),
            Some(synth_secret.as_str())
        );
        // Debug output MUST NOT leak unsealed secret plaintext!
        assert!(!format!("{ctx:?}").contains(&synth_secret));

        // Exact replay rejected.
        let replay = engine.authorize_rpc(ws, Some(node), &cmd, Some(&auth), now);
        assert!(matches!(replay, Err((ErrorCode::Forbidden, _))));
    }
}
