//! Stage 10 Zero-SSH capability leases, Ed25519-signed RPC authorization envelopes,
//! X25519+HKDF-SHA256+AES-256-GCM ephemeral vault secret sealing, and host discovery telemetry.

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::DomainError;
use crate::ids::{NodeId, WorkspaceId};
use crate::tunnel::AgentCommand;

/// Maximum capability entries allowed inside a single [`SignedCapabilityLeaseWire`].
pub const MAX_NODE_LEASE_CAPABILITIES: usize = 16;
/// Maximum sealed secret envelopes carried inside a single [`SignedRpcAuth`].
pub const MAX_SEALED_SECRETS_PER_RPC: usize = 16;
/// Maximum UTF-8 plaintext size sealed for a single ephemeral secret delivery (`64 KiB`).
pub const MAX_SEALED_SECRET_PLAINTEXT_BYTES: usize = 64 * 1024;
/// Maximum base64 length accepted for an encrypted secret ciphertext (`64 KiB + 16B tag`).
pub const MAX_SEALED_SECRET_CIPHERTEXT_B64_LEN: usize =
    (MAX_SEALED_SECRET_PLAINTEXT_BYTES + 16).div_ceil(3) * 4;
/// Maximum byte length of a `secret_ref` key inside [`SignedRpcAuth::sealed_secrets`].
pub const MAX_SEALED_SECRET_REF_LEN: usize = 256;
/// Maximum byte length of `cmd_kind` inside [`SignedRpcAuth`].
pub const MAX_SIGNED_CMD_KIND_LEN: usize = 128;
/// Maximum tolerated forward clock skew (`60s`) when verifying `issued_at_ms`.
pub const MAX_SIGNED_CLOCK_SKEW_MS: i64 = 60_000;
/// Maximum TTL (`5 minutes`) for a per-RPC [`SignedRpcAuth`] authorization envelope.
pub const MAX_SIGNED_RPC_AUTH_TTL_MS: i64 = 300_000;
/// Maximum TTL (`366 days`) for a [`SignedCapabilityLeaseWire`] (accommodates 365d managed leases while blocking eternal leases).
pub const MAX_NODE_LEASE_TTL_MS: i64 = 366 * 86_400_000;

/// Domain separation prefix for Ed25519 capability lease signing.
pub const LEASE_SIGNING_DOMAIN: &str = "k8sagents.lease.v1";
/// Domain separation prefix for Ed25519 RPC authorization signing.
pub const RPC_SIGNING_DOMAIN: &str = "k8sagents.rpc.v1";
/// Domain separation prefix for X25519 + HKDF-SHA256 + AES-256-GCM vault secret sealing.
pub const VAULT_SEAL_DOMAIN: &str = "k8sagents.vault-seal.v1";

/// Strictly closed enum of privileged edge-agent capabilities grantable via signed leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLeaseCapability {
    K8sControlPlaneRescue,
    K8sLocalRelay,
    SysctlWrite,
    EtcdSnapshot,
    SystemdMutate,
    CertbotIssue,
    DbMutations,
    HostPty,
    ScriptRunner,
    HostFilesMutate,
    FirewallAndHardening,
    RootContainerExec,
}

impl NodeLeaseCapability {
    /// Returns the canonical `snake_case` wire and database identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K8sControlPlaneRescue => "k8s_control_plane_rescue",
            Self::K8sLocalRelay => "k8s_local_relay",
            Self::SysctlWrite => "sysctl_write",
            Self::EtcdSnapshot => "etcd_snapshot",
            Self::SystemdMutate => "systemd_mutate",
            Self::CertbotIssue => "certbot_issue",
            Self::DbMutations => "db_mutations",
            Self::HostPty => "host_pty",
            Self::ScriptRunner => "script_runner",
            Self::HostFilesMutate => "host_files_mutate",
            Self::FirewallAndHardening => "firewall_and_hardening",
            Self::RootContainerExec => "root_container_exec",
        }
    }
}

impl FromStr for NodeLeaseCapability {
    type Err = DomainError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "k8s_control_plane_rescue" => Ok(Self::K8sControlPlaneRescue),
            "k8s_local_relay" => Ok(Self::K8sLocalRelay),
            "sysctl_write" => Ok(Self::SysctlWrite),
            "etcd_snapshot" => Ok(Self::EtcdSnapshot),
            "systemd_mutate" => Ok(Self::SystemdMutate),
            "certbot_issue" => Ok(Self::CertbotIssue),
            "db_mutations" => Ok(Self::DbMutations),
            "host_pty" => Ok(Self::HostPty),
            "script_runner" => Ok(Self::ScriptRunner),
            "host_files_mutate" => Ok(Self::HostFilesMutate),
            "firewall_and_hardening" => Ok(Self::FirewallAndHardening),
            "root_container_exec" => Ok(Self::RootContainerExec),
            other => Err(DomainError::InvalidInput(format!(
                "unknown node lease capability '{other}'"
            ))),
        }
    }
}

impl fmt::Display for NodeLeaseCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Grant lifecycle mode persisted in `node_capability_leases.lease_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLeaseMode {
    Jit,
    WorkspaceManaged,
}

impl NodeLeaseMode {
    /// Returns the canonical `snake_case` wire and database identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jit => "jit",
            Self::WorkspaceManaged => "workspace_managed",
        }
    }
}

impl FromStr for NodeLeaseMode {
    type Err = DomainError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "jit" => Ok(Self::Jit),
            "workspace_managed" => Ok(Self::WorkspaceManaged),
            other => Err(DomainError::InvalidInput(format!(
                "invalid node lease mode '{other}'; expected jit or workspace_managed"
            ))),
        }
    }
}

impl fmt::Display for NodeLeaseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unsigned claims input used to mint a [`SignedCapabilityLeaseWire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLeaseClaims {
    pub lease_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub capabilities: Vec<NodeLeaseCapability>,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub lease_seq: u64,
}

/// Ed25519-signed node capability lease transported inside [`SignedRpcAuth`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCapabilityLeaseWire {
    pub lease_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub capabilities: Vec<NodeLeaseCapability>,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub lease_seq: u64,
    pub cp_ed25519_sig_hex: String,
}

impl SignedCapabilityLeaseWire {
    /// Validates structural bounds and hex encoding without performing signature verification.
    pub fn validate_structure(&self) -> Result<(), DomainError> {
        validate_lease_bounds(
            &self.capabilities,
            self.issued_at_ms,
            self.expires_at_ms,
            self.lease_seq,
        )?;
        let _sig = decode_hex_fixed::<64>(&self.cp_ed25519_sig_hex, "cp_ed25519_sig_hex")?;
        Ok(())
    }

    /// Returns `true` when this lease grants `capability`.
    pub fn has_capability(&self, capability: NodeLeaseCapability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM sealed secret payload bound to `(node_id, secret_ref)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSecretEnvelope {
    pub ephemeral_x25519_pub_hex: String,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
}

impl fmt::Debug for SealedSecretEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecretEnvelope")
            .field("ephemeral_x25519_pub_hex", &self.ephemeral_x25519_pub_hex)
            .field("nonce_hex", &self.nonce_hex)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .finish()
    }
}

impl SealedSecretEnvelope {
    /// Validates hex/base64 framing bounds for an encrypted secret envelope.
    pub fn validate_structure(&self) -> Result<(), DomainError> {
        let _pub =
            decode_hex_fixed::<32>(&self.ephemeral_x25519_pub_hex, "ephemeral_x25519_pub_hex")?;
        let _nonce = decode_hex_fixed::<12>(&self.nonce_hex, "nonce_hex")?;
        if self.ciphertext_b64.is_empty()
            || self.ciphertext_b64.len() > MAX_SEALED_SECRET_CIPHERTEXT_B64_LEN
            || self.ciphertext_b64.chars().any(char::is_whitespace)
        {
            return Err(DomainError::InvalidInput(
                "sealed secret ciphertext_b64 is empty, contains whitespace, or exceeds size limit"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Unsigned claims input used to mint a [`SignedRpcAuth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcAuthClaims {
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub rpc_seq: u64,
    pub cmd_kind: String,
    pub cmd_sha256: String,
    pub lease: Option<SignedCapabilityLeaseWire>,
    pub sealed_secrets: BTreeMap<String, SealedSecretEnvelope>,
}

/// Ed25519-signed per-RPC authorization envelope attached optionally to [`crate::RpcRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRpcAuth {
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub rpc_seq: u64,
    pub cmd_kind: String,
    pub cmd_sha256: String,
    pub cp_ed25519_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<SignedCapabilityLeaseWire>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sealed_secrets: BTreeMap<String, SealedSecretEnvelope>,
}

impl SignedRpcAuth {
    /// Validates envelope field bounds, embedded lease structure & binding, and sealed secret structure.
    pub fn validate_structure(&self) -> Result<(), DomainError> {
        validate_rpc_auth_bounds(
            self.workspace_id,
            self.node_id,
            self.issued_at_ms,
            self.expires_at_ms,
            self.rpc_seq,
            &self.cmd_kind,
            &self.cmd_sha256,
            self.lease.as_ref(),
            &self.sealed_secrets,
        )?;
        let _sig = decode_hex_fixed::<64>(&self.cp_ed25519_sig_hex, "cp_ed25519_sig_hex")?;
        Ok(())
    }
}

/// Auto-discovered host runtime, workload, and security posture signals sent inside [`crate::TunnelHeartbeat`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDiscoveredCapabilities {
    #[serde(default)]
    pub k8s_control_plane: bool,
    #[serde(default)]
    pub k8s_worker: bool,
    #[serde(default)]
    pub k8s_apiserver_healthy: bool,
    #[serde(default)]
    pub etcd_corrupt_detected: bool,
    #[serde(default)]
    pub kubeconfig_present: bool,
    #[serde(default)]
    pub docker_available: bool,
    #[serde(default)]
    pub docker_swarm_manager: bool,
    #[serde(default)]
    pub unauth_docker_tcp_2375: bool,
    #[serde(default)]
    pub postgres_listening: bool,
    #[serde(default)]
    pub redis_listening: bool,
    #[serde(default)]
    pub unprotected_redis_6379: bool,
    #[serde(default)]
    pub nginx_active: bool,
    #[serde(default)]
    pub ufw_installed: bool,
    #[serde(default)]
    pub ufw_active: bool,
    #[serde(default)]
    pub exposed_tmp_http_8765: bool,
    #[serde(default)]
    pub unprotected_internal_service_ports: Vec<u16>,
    #[serde(default)]
    pub unprotected_k8s_control_ports: Vec<u16>,
    #[serde(default)]
    pub ssh_port_22_unthrottled: bool,
    #[serde(default)]
    pub hardening_policy_persisted: bool,
    #[serde(default)]
    pub local_registry_5000: bool,
    #[serde(default)]
    pub active_ip_bans_count: u32,
}

/// Normalizes and signs a [`CapabilityLeaseClaims`] into a canonical [`SignedCapabilityLeaseWire`].
pub fn sign_capability_lease(
    signing_key: &SigningKey,
    claims: &CapabilityLeaseClaims,
) -> Result<SignedCapabilityLeaseWire, DomainError> {
    let canonical_caps = normalize_capabilities(&claims.capabilities)?;
    validate_lease_bounds(
        &canonical_caps,
        claims.issued_at_ms,
        claims.expires_at_ms,
        claims.lease_seq,
    )?;
    let transcript = canonical_lease_signing_bytes(
        claims.lease_id,
        claims.workspace_id,
        claims.node_id,
        &canonical_caps,
        claims.issued_at_ms,
        claims.expires_at_ms,
        claims.lease_seq,
    )?;
    let signature = signing_key.sign(&transcript);
    Ok(SignedCapabilityLeaseWire {
        lease_id: claims.lease_id,
        workspace_id: claims.workspace_id,
        node_id: claims.node_id,
        capabilities: canonical_caps,
        issued_at_ms: claims.issued_at_ms,
        expires_at_ms: claims.expires_at_ms,
        lease_seq: claims.lease_seq,
        cp_ed25519_sig_hex: hex::encode(signature.to_bytes()),
    })
}

/// Strictly verifies a [`SignedCapabilityLeaseWire`] against `verifying_key`, `expected_workspace_id`, `expected_node_id`, and `now_ms`.
pub fn verify_capability_lease(
    verifying_key: &VerifyingKey,
    lease: &SignedCapabilityLeaseWire,
    expected_workspace_id: WorkspaceId,
    expected_node_id: NodeId,
    now_ms: i64,
) -> Result<(), DomainError> {
    lease.validate_structure()?;
    if now_ms <= 0 {
        return Err(DomainError::InvalidInput(
            "capability lease verification now_ms must be > 0".to_owned(),
        ));
    }
    if lease.workspace_id != expected_workspace_id {
        return Err(DomainError::Forbidden(
            "capability lease workspace_id does not match target workspace".to_owned(),
        ));
    }
    if lease.node_id != expected_node_id {
        return Err(DomainError::Forbidden(
            "capability lease node_id does not match target node".to_owned(),
        ));
    }
    if lease.issued_at_ms > now_ms.saturating_add(MAX_SIGNED_CLOCK_SKEW_MS) {
        return Err(DomainError::Forbidden(
            "capability lease issued_at_ms exceeds maximum future clock skew".to_owned(),
        ));
    }
    if now_ms >= lease.expires_at_ms {
        return Err(DomainError::Forbidden(
            "capability lease has expired".to_owned(),
        ));
    }

    let sig_bytes = decode_hex_fixed::<64>(&lease.cp_ed25519_sig_hex, "cp_ed25519_sig_hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let transcript = canonical_lease_signing_bytes(
        lease.lease_id,
        lease.workspace_id,
        lease.node_id,
        &lease.capabilities,
        lease.issued_at_ms,
        lease.expires_at_ms,
        lease.lease_seq,
    )?;
    verifying_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| {
            DomainError::Forbidden(
                "capability lease Ed25519 signature verification failed".to_owned(),
            )
        })
}

/// Seals UTF-8 `plaintext` for `agent_pub_hex` bound via HKDF-SHA256 + AES-256-GCM AAD to `(node_id, secret_ref)`.
pub fn seal_secret_for_agent(
    agent_pub_hex: &str,
    node_id: NodeId,
    secret_ref: &str,
    plaintext: &str,
) -> Result<SealedSecretEnvelope, DomainError> {
    validate_secret_ref_key(secret_ref)?;
    if plaintext.len() > MAX_SEALED_SECRET_PLAINTEXT_BYTES {
        return Err(DomainError::InvalidInput(format!(
            "sealed secret plaintext exceeds maximum {MAX_SEALED_SECRET_PLAINTEXT_BYTES} bytes"
        )));
    }
    let agent_pub_bytes = decode_hex_fixed::<32>(agent_pub_hex, "agent_x25519_pubkey_hex")?;
    let agent_pub = PublicKey::from(agent_pub_bytes);

    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(&agent_pub);
    if !shared.was_contributory() {
        return Err(DomainError::InvalidInput(
            "agent X25519 public key produced non-contributory shared secret".to_owned(),
        ));
    }

    let aad = build_vault_aad(node_id, secret_ref)?;
    let key_bytes = derive_vault_aes_key(
        shared.as_bytes(),
        &aad,
        ephemeral_pub.as_bytes(),
        &agent_pub_bytes,
    )?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes.as_ref()));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| DomainError::Internal("AES-256-GCM secret sealing failed".to_owned()))?;

    Ok(SealedSecretEnvelope {
        ephemeral_x25519_pub_hex: hex::encode(ephemeral_pub.as_bytes()),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

/// Unseals a [`SealedSecretEnvelope`] using the agent's [`StaticSecret`] and strict `(node_id, secret_ref)` AAD binding.
pub fn unseal_secret_for_agent(
    agent_secret: &StaticSecret,
    node_id: NodeId,
    secret_ref: &str,
    env: &SealedSecretEnvelope,
) -> Result<Zeroizing<String>, DomainError> {
    validate_secret_ref_key(secret_ref)?;
    env.validate_structure()?;

    let eph_pub_bytes =
        decode_hex_fixed::<32>(&env.ephemeral_x25519_pub_hex, "ephemeral_x25519_pub_hex")?;
    let nonce_bytes = decode_hex_fixed::<12>(&env.nonce_hex, "nonce_hex")?;
    let ciphertext = B64.decode(&env.ciphertext_b64).map_err(|_| {
        DomainError::InvalidInput("sealed secret ciphertext_b64 is invalid base64".to_owned())
    })?;
    if ciphertext.len() > MAX_SEALED_SECRET_PLAINTEXT_BYTES + 16 {
        return Err(DomainError::InvalidInput(
            "sealed secret ciphertext exceeds maximum size".to_owned(),
        ));
    }

    let agent_pub = PublicKey::from(agent_secret);
    let ephemeral_pub = PublicKey::from(eph_pub_bytes);
    let shared = agent_secret.diffie_hellman(&ephemeral_pub);
    if !shared.was_contributory() {
        return Err(DomainError::Forbidden(
            "ephemeral X25519 public key produced non-contributory shared secret".to_owned(),
        ));
    }

    let aad = build_vault_aad(node_id, secret_ref)?;
    let key_bytes = derive_vault_aes_key(
        shared.as_bytes(),
        &aad,
        &eph_pub_bytes,
        agent_pub.as_bytes(),
    )?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes.as_ref()));
    let plaintext_bytes = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                DomainError::Forbidden(
                    "sealed secret authentication failed (key, node_id, or secret_ref mismatch)"
                        .to_owned(),
                )
            })?,
    );
    let plaintext = std::str::from_utf8(&plaintext_bytes).map_err(|_| {
        DomainError::InvalidInput("unsealed secret payload is not valid UTF-8".to_owned())
    })?;
    Ok(Zeroizing::new(plaintext.to_owned()))
}

/// Computes the deterministic `(cmd_kind, cmd_sha256_hex)` pair over the wire serialization of `cmd`.
pub fn compute_rpc_cmd_digest(cmd: &AgentCommand) -> Result<(String, String), DomainError> {
    cmd.validate()?;
    let val = crate::tunnel::serialize_wire_command_value(cmd)?;
    let kind = val
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SIGNED_CMD_KIND_LEN)
        .ok_or_else(|| {
            DomainError::Internal("serialized AgentCommand missing 'kind' tag".to_owned())
        })?
        .to_owned();
    let canonical_bytes = serde_json::to_vec(&val).map_err(|err| {
        DomainError::Internal(format!("canonical command digest encode failed: {err}"))
    })?;
    let digest = Sha256::digest(&canonical_bytes);
    Ok((kind, hex::encode(digest)))
}

/// Signs [`RpcAuthClaims`] using `signing_key`, cryptographically binding `workspace_id`, `node_id`, `cmd_sha256`, optional `lease`, and `sealed_secrets`.
pub fn sign_rpc_auth(
    signing_key: &SigningKey,
    claims: RpcAuthClaims,
) -> Result<SignedRpcAuth, DomainError> {
    validate_rpc_auth_bounds(
        claims.workspace_id,
        claims.node_id,
        claims.issued_at_ms,
        claims.expires_at_ms,
        claims.rpc_seq,
        &claims.cmd_kind,
        &claims.cmd_sha256,
        claims.lease.as_ref(),
        &claims.sealed_secrets,
    )?;
    let transcript = canonical_rpc_auth_signing_bytes(
        claims.workspace_id,
        claims.node_id,
        claims.issued_at_ms,
        claims.expires_at_ms,
        claims.rpc_seq,
        &claims.cmd_kind,
        &claims.cmd_sha256,
        claims.lease.as_ref(),
        &claims.sealed_secrets,
    )?;
    let signature = signing_key.sign(&transcript);
    Ok(SignedRpcAuth {
        workspace_id: claims.workspace_id,
        node_id: claims.node_id,
        issued_at_ms: claims.issued_at_ms,
        expires_at_ms: claims.expires_at_ms,
        rpc_seq: claims.rpc_seq,
        cmd_kind: claims.cmd_kind,
        cmd_sha256: claims.cmd_sha256,
        cp_ed25519_sig_hex: hex::encode(signature.to_bytes()),
        lease: claims.lease,
        sealed_secrets: claims.sealed_secrets,
    })
}

/// Verifies [`SignedRpcAuth`] signature, command digest binding, workspace & node binding, expiry, and any embedded capability lease.
pub fn verify_rpc_auth(
    verifying_key: &VerifyingKey,
    auth: &SignedRpcAuth,
    expected_workspace_id: WorkspaceId,
    expected_node_id: NodeId,
    expected_cmd_kind: &str,
    expected_cmd_sha256: &str,
    now_ms: i64,
) -> Result<(), DomainError> {
    auth.validate_structure()?;
    if now_ms <= 0 {
        return Err(DomainError::InvalidInput(
            "RPC auth verification now_ms must be > 0".to_owned(),
        ));
    }
    if auth.workspace_id != expected_workspace_id {
        return Err(DomainError::Forbidden(
            "RPC auth workspace_id does not match target workspace".to_owned(),
        ));
    }
    if auth.node_id != expected_node_id {
        return Err(DomainError::Forbidden(
            "RPC auth node_id does not match target node".to_owned(),
        ));
    }
    if auth.issued_at_ms > now_ms.saturating_add(MAX_SIGNED_CLOCK_SKEW_MS) {
        return Err(DomainError::Forbidden(
            "RPC auth issued_at_ms exceeds maximum future clock skew".to_owned(),
        ));
    }
    if now_ms >= auth.expires_at_ms {
        return Err(DomainError::Forbidden(
            "RPC auth envelope has expired".to_owned(),
        ));
    }
    if auth.cmd_kind != expected_cmd_kind {
        return Err(DomainError::Forbidden(
            "RPC auth cmd_kind does not match dispatched command".to_owned(),
        ));
    }
    let _expected_sha = decode_hex_fixed::<32>(expected_cmd_sha256, "expected_cmd_sha256")?;
    if auth.cmd_sha256 != expected_cmd_sha256 {
        return Err(DomainError::Forbidden(
            "RPC auth cmd_sha256 does not match dispatched command digest".to_owned(),
        ));
    }

    let sig_bytes = decode_hex_fixed::<64>(&auth.cp_ed25519_sig_hex, "cp_ed25519_sig_hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let transcript = canonical_rpc_auth_signing_bytes(
        auth.workspace_id,
        auth.node_id,
        auth.issued_at_ms,
        auth.expires_at_ms,
        auth.rpc_seq,
        &auth.cmd_kind,
        &auth.cmd_sha256,
        auth.lease.as_ref(),
        &auth.sealed_secrets,
    )?;
    verifying_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| {
            DomainError::Forbidden("RPC auth Ed25519 signature verification failed".to_owned())
        })?;

    if let Some(ref lease) = auth.lease {
        verify_capability_lease(
            verifying_key,
            lease,
            expected_workspace_id,
            expected_node_id,
            now_ms,
        )?;
    }
    Ok(())
}

/// Validates a 64-character lowercase hex X25519 public key string (used in heartbeats & node rows).
pub fn validate_x25519_pubkey_hex(raw: &str) -> Result<(), DomainError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DomainError::InvalidInput(
            "agent_x25519_pubkey_hex must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let bytes = decode_hex_fixed::<32>(raw, "agent_x25519_pubkey_hex")?;
    if bytes.iter().all(|&b| b == 0) {
        return Err(DomainError::InvalidInput(
            "agent_x25519_pubkey_hex must not be all-zero".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_capabilities(
    caps: &[NodeLeaseCapability],
) -> Result<Vec<NodeLeaseCapability>, DomainError> {
    let mut set = BTreeMap::new();
    for &cap in caps {
        set.insert(cap.as_str(), cap);
    }
    if set.is_empty() || set.len() > MAX_NODE_LEASE_CAPABILITIES {
        return Err(DomainError::InvalidInput(format!(
            "capabilities must contain 1..={MAX_NODE_LEASE_CAPABILITIES} unique entries"
        )));
    }
    Ok(set.into_values().collect())
}

fn validate_lease_bounds(
    capabilities: &[NodeLeaseCapability],
    issued_at_ms: i64,
    expires_at_ms: i64,
    lease_seq: u64,
) -> Result<(), DomainError> {
    if capabilities.is_empty() || capabilities.len() > MAX_NODE_LEASE_CAPABILITIES {
        return Err(DomainError::InvalidInput(format!(
            "capabilities count {} must be between 1 and {MAX_NODE_LEASE_CAPABILITIES}",
            capabilities.len()
        )));
    }
    if !capabilities
        .windows(2)
        .all(|w| w[0].as_str() < w[1].as_str())
    {
        return Err(DomainError::InvalidInput(
            "capability lease capabilities must be strictly sorted and unique".to_owned(),
        ));
    }
    if issued_at_ms <= 0 {
        return Err(DomainError::InvalidInput(
            "capability lease issued_at_ms must be > 0".to_owned(),
        ));
    }
    let ttl_ms = expires_at_ms.checked_sub(issued_at_ms).ok_or_else(|| {
        DomainError::InvalidInput("capability lease TTL arithmetic overflow".to_owned())
    })?;
    if ttl_ms <= 0 || ttl_ms > MAX_NODE_LEASE_TTL_MS {
        return Err(DomainError::InvalidInput(format!(
            "capability lease TTL {ttl_ms}ms must be within 1..={MAX_NODE_LEASE_TTL_MS}ms"
        )));
    }
    if lease_seq == 0 {
        return Err(DomainError::InvalidInput(
            "capability lease lease_seq must be >= 1".to_owned(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_rpc_auth_bounds(
    workspace_id: WorkspaceId,
    node_id: NodeId,
    issued_at_ms: i64,
    expires_at_ms: i64,
    rpc_seq: u64,
    cmd_kind: &str,
    cmd_sha256: &str,
    lease: Option<&SignedCapabilityLeaseWire>,
    sealed_secrets: &BTreeMap<String, SealedSecretEnvelope>,
) -> Result<(), DomainError> {
    if issued_at_ms <= 0 {
        return Err(DomainError::InvalidInput(
            "RPC auth issued_at_ms must be > 0".to_owned(),
        ));
    }
    let ttl_ms = expires_at_ms
        .checked_sub(issued_at_ms)
        .ok_or_else(|| DomainError::InvalidInput("RPC auth TTL arithmetic overflow".to_owned()))?;
    if ttl_ms <= 0 || ttl_ms > MAX_SIGNED_RPC_AUTH_TTL_MS {
        return Err(DomainError::InvalidInput(format!(
            "RPC auth TTL {ttl_ms}ms must be within 1..={MAX_SIGNED_RPC_AUTH_TTL_MS}ms"
        )));
    }
    if rpc_seq == 0 {
        return Err(DomainError::InvalidInput(
            "RPC auth rpc_seq must be >= 1".to_owned(),
        ));
    }
    if cmd_kind.is_empty()
        || cmd_kind.len() > MAX_SIGNED_CMD_KIND_LEN
        || !cmd_kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(DomainError::InvalidInput(
            "RPC auth cmd_kind must be 1..=128 snake_case ASCII bytes".to_owned(),
        ));
    }
    let _sha = decode_hex_fixed::<32>(cmd_sha256, "cmd_sha256")?;
    if let Some(l) = lease {
        l.validate_structure()?;
        if l.workspace_id != workspace_id || l.node_id != node_id {
            return Err(DomainError::Forbidden(
                "embedded capability lease workspace_id/node_id does not match RPC auth".to_owned(),
            ));
        }
    }
    if sealed_secrets.len() > MAX_SEALED_SECRETS_PER_RPC {
        return Err(DomainError::InvalidInput(format!(
            "sealed_secrets count {} exceeds maximum {MAX_SEALED_SECRETS_PER_RPC}",
            sealed_secrets.len()
        )));
    }
    for (k, env) in sealed_secrets {
        validate_secret_ref_key(k)?;
        env.validate_structure()?;
    }
    Ok(())
}

fn validate_secret_ref_key(secret_ref: &str) -> Result<(), DomainError> {
    if secret_ref.is_empty()
        || secret_ref.len() > MAX_SEALED_SECRET_REF_LEN
        || secret_ref.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidInput(format!(
            "secret_ref must be 1..={MAX_SEALED_SECRET_REF_LEN} printable bytes"
        )));
    }
    Ok(())
}

fn canonical_lease_signing_bytes(
    lease_id: Uuid,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    capabilities: &[NodeLeaseCapability],
    issued_at_ms: i64,
    expires_at_ms: i64,
    lease_seq: u64,
) -> Result<Vec<u8>, DomainError> {
    if capabilities.is_empty()
        || capabilities.len() > MAX_NODE_LEASE_CAPABILITIES
        || !capabilities
            .windows(2)
            .all(|w| w[0].as_str() < w[1].as_str())
    {
        return Err(DomainError::InvalidInput(
            "capabilities must be non-empty, bounded, strictly sorted, and unique".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(128 + capabilities.len() * 32);
    out.extend_from_slice(LEASE_SIGNING_DOMAIN.as_bytes());
    out.push(0);
    out.extend_from_slice(lease_id.as_bytes());
    out.extend_from_slice(workspace_id.as_uuid().as_bytes());
    out.extend_from_slice(node_id.as_uuid().as_bytes());
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(&lease_seq.to_be_bytes());
    let cap_count = u32::try_from(capabilities.len())
        .map_err(|_| DomainError::InvalidInput("capabilities count overflow".to_owned()))?;
    out.extend_from_slice(&cap_count.to_be_bytes());
    for cap in capabilities {
        let name = cap.as_str();
        let len = u32::try_from(name.len())
            .map_err(|_| DomainError::InvalidInput("capability name length overflow".to_owned()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn canonical_rpc_auth_signing_bytes(
    workspace_id: WorkspaceId,
    node_id: NodeId,
    issued_at_ms: i64,
    expires_at_ms: i64,
    rpc_seq: u64,
    cmd_kind: &str,
    cmd_sha256: &str,
    lease: Option<&SignedCapabilityLeaseWire>,
    sealed_secrets: &BTreeMap<String, SealedSecretEnvelope>,
) -> Result<Vec<u8>, DomainError> {
    let cmd_sha_bytes = decode_hex_fixed::<32>(cmd_sha256, "cmd_sha256")?;
    let mut out = Vec::with_capacity(208);
    out.extend_from_slice(RPC_SIGNING_DOMAIN.as_bytes());
    out.push(0);
    out.extend_from_slice(workspace_id.as_uuid().as_bytes());
    out.extend_from_slice(node_id.as_uuid().as_bytes());
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(&rpc_seq.to_be_bytes());
    let kind_len = u32::try_from(cmd_kind.len())
        .map_err(|_| DomainError::InvalidInput("cmd_kind length overflow".to_owned()))?;
    out.extend_from_slice(&kind_len.to_be_bytes());
    out.extend_from_slice(cmd_kind.as_bytes());
    out.extend_from_slice(&cmd_sha_bytes);

    match lease {
        Some(l) => {
            out.push(1);
            let lease_bytes = canonical_lease_signing_bytes(
                l.lease_id,
                l.workspace_id,
                l.node_id,
                &l.capabilities,
                l.issued_at_ms,
                l.expires_at_ms,
                l.lease_seq,
            )?;
            let lease_sig =
                decode_hex_fixed::<64>(&l.cp_ed25519_sig_hex, "lease.cp_ed25519_sig_hex")?;
            let mut lh = Sha256::new();
            lh.update(&lease_bytes);
            lh.update(lease_sig);
            out.extend_from_slice(&lh.finalize());
        }
        None => {
            out.push(0);
        }
    }

    let sec_count = u32::try_from(sealed_secrets.len())
        .map_err(|_| DomainError::InvalidInput("sealed_secrets count overflow".to_owned()))?;
    out.extend_from_slice(&sec_count.to_be_bytes());
    let mut sh = Sha256::new();
    for (secret_ref, env) in sealed_secrets {
        let ref_len = u32::try_from(secret_ref.len())
            .map_err(|_| DomainError::InvalidInput("secret_ref length overflow".to_owned()))?;
        sh.update(ref_len.to_be_bytes());
        sh.update(secret_ref.as_bytes());
        let eph = decode_hex_fixed::<32>(
            &env.ephemeral_x25519_pub_hex,
            "sealed_secret.ephemeral_x25519_pub_hex",
        )?;
        let nonce = decode_hex_fixed::<12>(&env.nonce_hex, "sealed_secret.nonce_hex")?;
        sh.update(eph);
        sh.update(nonce);
        let ct_len = u32::try_from(env.ciphertext_b64.len())
            .map_err(|_| DomainError::InvalidInput("ciphertext_b64 length overflow".to_owned()))?;
        sh.update(ct_len.to_be_bytes());
        sh.update(env.ciphertext_b64.as_bytes());
    }
    out.extend_from_slice(&sh.finalize());
    Ok(out)
}

fn build_vault_aad(node_id: NodeId, secret_ref: &str) -> Result<Vec<u8>, DomainError> {
    let ref_len = u32::try_from(secret_ref.len())
        .map_err(|_| DomainError::InvalidInput("secret_ref length overflow".to_owned()))?;
    let mut aad = Vec::with_capacity(VAULT_SEAL_DOMAIN.len() + 1 + 16 + 4 + secret_ref.len());
    aad.extend_from_slice(VAULT_SEAL_DOMAIN.as_bytes());
    aad.push(0);
    aad.extend_from_slice(node_id.as_uuid().as_bytes());
    aad.extend_from_slice(&ref_len.to_be_bytes());
    aad.extend_from_slice(secret_ref.as_bytes());
    Ok(aad)
}

fn derive_vault_aes_key(
    shared_secret: &[u8],
    aad: &[u8],
    ephemeral_pub: &[u8; 32],
    agent_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    let hkdf = Hkdf::<Sha256>::new(Some(VAULT_SEAL_DOMAIN.as_bytes()), shared_secret);
    let mut info = Vec::with_capacity(aad.len() + 64);
    info.extend_from_slice(aad);
    info.extend_from_slice(ephemeral_pub);
    info.extend_from_slice(agent_pub);
    let mut key_bytes = Zeroizing::new([0_u8; 32]);
    hkdf.expand(&info, key_bytes.as_mut())
        .map_err(|_| DomainError::Internal("HKDF-SHA256 key derivation failed".to_owned()))?;
    Ok(key_bytes)
}

fn decode_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], DomainError> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {} lowercase hexadecimal characters without whitespace",
            N * 2
        )));
    }
    let mut out = [0_u8; N];
    hex::decode_to_slice(raw, &mut out).map_err(|_| {
        DomainError::InvalidInput(format!("{field} contains invalid hexadecimal characters"))
    })?;
    Ok(out)
}
