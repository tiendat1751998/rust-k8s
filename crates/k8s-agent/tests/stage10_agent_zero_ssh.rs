//! Stage 10 Wave 10.1 — Edge `k8s-agent` Zero-SSH Engine 3-Class Real-Boundary Test Suite.
//!
//! - Class 1: Ed25519 `SignedRpcAuth` & `SignedCapabilityLeaseWire` verification, anti-replay (RAM +
//!   cross-restart `rpc_seq.json`), capability gating with all static `AGENT_ALLOW_*=false`,
//!   `remediate.rs` double-gate fix + immutable anti-brick denylists, in-RAM `vault:<uuid>` unsealing,
//!   kubeconfig SSRF/YAML parser, `sysctl` `/proc/sys` fallback, and capability discovery probe.
//! - Class 2: Real filesystem sandboxes for pure-Rust `ETCD_BBOLT_CORRUPTION` detection (zero `crictl`),
//!   2-tier `RepairEtcdDataDir` (`0700` quarantine, clean `/var/lib/etcd` re-bootstrap preserving PKI,
//!   and RAII manifest restore), and `ApplyHostSecurityHardening` (`dry_run` + sanitized `docker.service`
//!   drop-in with zero `"live-restore"` and preserved management/Swarm/LAN ports).
//! - Class 3: Live loopback `HostLocalKubeconfig` mTLS relay verification against real generated
//!   kubeconfig YAML and ephemeral `tokio-rustls` HTTPS mTLS server (fail-closed TLS on `windows-gnu`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ApplySysctlDropInRequest, CapabilityLeaseClaims, DbAccessMode,
    DbConnectionCredentials, DbEngine, DbInspectTableRequest, DbTargetSpec, DbTlsMode, ErrorCode,
    HostSecurityHardeningRequest, InspectK8sNodeHealthRequest, InspectPgReplicationRequest,
    K8sApiProxyRequest, K8sFindingCode, K8sRemediationAction, ListHostDirRequest,
    MANAGED_SYSCTL_FILENAME, NodeId, NodeLeaseCapability, RedisBrowseKeysRequest,
    RemediateK8sNodeRequest, RpcAuthClaims, RpcRequest, RunHostScriptRequest, ScriptShellKind,
    SecretRefName, SysctlKeyValue, SystemdAction, ValidatedUnitName, WorkspaceId,
    compute_rpc_cmd_digest, is_host_kubeconfig_https_endpoint, is_local_https_k8s_endpoint,
    seal_secret_for_agent, sign_capability_lease, sign_rpc_auth,
};
use ed25519_dalek::SigningKey;
use k8s_agent::backup::resolve_agent_secret_with_unsealed;
use k8s_agent::config::{
    AgentConfig, K8sRescueAgentConfig, load_pinned_command_verify_pubkey,
    persist_pinned_command_verify_pubkey, verify_or_pin_command_verify_pubkey,
};
use k8s_agent::discovery::{
    DiscoveryProbePaths, ListeningPortsSnapshot, has_external_drop_for_port,
    parse_proc_net_listening, probe_discovered_capabilities,
};
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::k8s_kubeconfig::{
    parse_host_local_kubeconfig_str, parse_host_local_kubeconfig_str_with_pki_root,
};
use k8s_agent::k8s_relay::K8sRelayConfig;
use k8s_agent::k8s_rescue::{
    EtcdRepairPaths, K8sRescueOverrides, execute_repair_etcd_data_dir,
    inspect_k8s_node_health_with_overrides, is_etcd_bbolt_corruption_line,
    recover_orphaned_etcd_manifest,
};
use k8s_agent::rpc_auth::{AgentRpcAuthEngine, RpcReplayGuard, is_read_only_command};
use k8s_agent::sysops::hardening::{
    HARDENING_CHAIN_DOCKER_2375, HARDENING_CHAIN_REDIS_6379, HardeningPaths,
    apply_host_security_hardening_with_paths, build_docker_2375_chain_plan,
    build_redis_6379_chain_plan, sanitize_docker_service_exec_start,
};
use rand::rngs::OsRng;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use uuid::Uuid;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_agent_token() -> String {
    format!("{}_{}_00", "k8sa", Uuid::new_v4())
}

fn synthetic_gh_token() -> String {
    format!(
        "{}{}",
        concat!("gh", "p_"),
        "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    )
}

fn write_temp_script(dir: &Path, name: &str, unix_body: &str, win_body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = win_body;
        let path = dir.join(format!("{name}.sh"));
        fs::write(&path, format!("#!/bin/sh\n{unix_body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{name}.cmd"));
        fs::write(&path, format!("@echo off\r\n{win_body}\r\n")).unwrap();
        path
    }
}

fn build_config(extra: &[(&str, String)]) -> AgentConfig {
    let tok = synthetic_agent_token();
    let mut vars: Vec<(String, String)> = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "ws://127.0.0.1:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), tok),
        ("AGENT_HOSTNAME".to_owned(), "edge-stage10-test".to_owned()),
    ];
    let tmp = std::env::temp_dir().join(format!("k8sagent-s10-cfg-{}", Uuid::new_v4()));
    for (key, sub) in [
        ("AGENT_STATE_DIR", "state"),
        ("AGENT_COMPOSE_STACKS_DIR", "stacks"),
        ("AGENT_DEPLOY_APPS_DIR", "apps"),
        ("AGENT_DB_OPS_DUMP_DIR", "db-dumps"),
        ("AGENT_MTLS_CERT_DIR", "certs"),
        ("AGENT_ETCD_SNAPSHOT_SCRATCH_DIR", "etcd-scratch"),
    ] {
        if !extra.iter().any(|(k, _)| *k == key) {
            vars.push((key.to_owned(), tmp.join(sub).to_string_lossy().into_owned()));
        }
    }
    for (k, v) in extra {
        vars.push(((*k).to_owned(), v.clone()));
    }
    AgentConfig::from_vars(vars).unwrap()
}

fn make_signed_rpc(
    sk: &SigningKey,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    rpc_seq: u64,
    cmd: AgentCommand,
    caps: Option<(u64, Vec<NodeLeaseCapability>)>,
    sealed_secrets: BTreeMap<String, common::SealedSecretEnvelope>,
) -> RpcRequest {
    let now_ms = Utc::now().timestamp_millis();
    let (cmd_kind, cmd_sha256) = compute_rpc_cmd_digest(&cmd).unwrap();
    let lease = caps.map(|(lease_seq, capabilities)| {
        sign_capability_lease(
            sk,
            &CapabilityLeaseClaims {
                lease_id: Uuid::new_v4(),
                workspace_id,
                node_id,
                capabilities,
                issued_at_ms: now_ms - 1_000,
                expires_at_ms: now_ms + 300_000,
                lease_seq,
            },
        )
        .unwrap()
    });
    let auth = sign_rpc_auth(
        sk,
        RpcAuthClaims {
            workspace_id,
            node_id,
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 60_000,
            rpc_seq,
            cmd_kind,
            cmd_sha256,
            lease,
            sealed_secrets,
        },
    )
    .unwrap();
    RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: Some(auth),
    }
}

// ---------------------------------------------------------------------------
// Class 1A: SignedRpcAuth Verification + Anti-Replay (RAM & Cross-Restart)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn signed_rpc_auth_valid_tampered_expired_replayed_cross_workspace_and_unsigned_mutating() {
    let dir = TempDirGuard::new("s10_rpc_auth");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex.clone()),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
    ]);
    let node_id = NodeId::new_v4();
    let ws_id = cfg.workspace_id;
    let disp = AgentDispatcher::from_config(&cfg).with_node_identity(node_id);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Ephemeral X25519 pubkey is published as 64 lowercase hex chars.
    let x_pub = disp.x25519_pubkey_hex();
    assert_eq!(x_pub.len(), 64);
    assert!(
        x_pub
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    // Unsigned read-only InspectHost succeeds even when verify key is configured.
    let ro_resp = disp
        .handle_rpc_request(
            1,
            RpcRequest {
                id: Uuid::new_v4(),
                cmd: AgentCommand::InspectHost {},
                auth: None,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(ro_resp, AgentResponse::HostInspect(_)));

    // Unsigned mutating command MUST fail closed with Forbidden when verify key is configured.
    let unsigned_mut = disp
        .handle_rpc_request(
            1,
            RpcRequest {
                id: Uuid::new_v4(),
                cmd: AgentCommand::ApplyHostSecurityHardening(HostSecurityHardeningRequest {
                    dry_run: true,
                    close_docker_tcp_2375: true,
                    restrict_redis_6379_to_local_and_lan: false,
                    ensure_lan_safe_host_firewall: true,
                    ..Default::default()
                }),
                auth: None,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        unsigned_mut,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Valid SignedRpcAuth succeeds on seq=10.
    let valid_req = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        10,
        AgentCommand::InspectHost {},
        None,
        BTreeMap::new(),
    );
    let ok = disp
        .handle_rpc_request(1, valid_req.clone(), tx.clone(), &streams)
        .await;
    assert!(matches!(ok, AgentResponse::HostInspect(_)));

    // Replaying exact seq=10 MUST fail with Forbidden.
    let replay = disp
        .handle_rpc_request(1, valid_req.clone(), tx.clone(), &streams)
        .await;
    assert!(matches!(
        replay,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Restarting dispatcher with the SAME AGENT_STATE_DIR MUST still reject replayed seq=10!
    let disp_restarted = AgentDispatcher::from_config(&cfg).with_node_identity(node_id);
    let replay_after_restart = disp_restarted
        .handle_rpc_request(1, valid_req, tx.clone(), &streams)
        .await;
    assert!(matches!(
        replay_after_restart,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Tampered payload (signed for InspectHost, sent with ListHostDisks) -> Forbidden.
    let mut tampered = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        11,
        AgentCommand::InspectHost {},
        None,
        BTreeMap::new(),
    );
    tampered.cmd = AgentCommand::ListHostDisks {};
    let tampered_resp = disp_restarted
        .handle_rpc_request(1, tampered, tx.clone(), &streams)
        .await;
    assert!(matches!(
        tampered_resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Expired SignedRpcAuth -> Forbidden.
    let now_ms = Utc::now().timestamp_millis();
    let (kind, digest) = compute_rpc_cmd_digest(&AgentCommand::InspectHost {}).unwrap();
    let expired_auth = sign_rpc_auth(
        &sk,
        RpcAuthClaims {
            workspace_id: ws_id,
            node_id,
            issued_at_ms: now_ms - 120_000,
            expires_at_ms: now_ms - 60_000,
            rpc_seq: 12,
            cmd_kind: kind,
            cmd_sha256: digest,
            lease: None,
            sealed_secrets: BTreeMap::new(),
        },
    )
    .unwrap();
    let expired_resp = disp_restarted
        .handle_rpc_request(
            1,
            RpcRequest {
                id: Uuid::new_v4(),
                cmd: AgentCommand::InspectHost {},
                auth: Some(expired_auth),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        expired_resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Cross-workspace SignedRpcAuth -> Forbidden.
    let wrong_ws = make_signed_rpc(
        &sk,
        WorkspaceId::new_v4(),
        node_id,
        13,
        AgentCommand::InspectHost {},
        None,
        BTreeMap::new(),
    );
    let wrong_ws_resp = disp_restarted
        .handle_rpc_request(1, wrong_ws, tx, &streams)
        .await;
    assert!(matches!(
        wrong_ws_resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Class 1B: Dynamic Signed Capability Leases + Double-Gate Fix + Immutable Denylists
// ---------------------------------------------------------------------------
#[tokio::test]
async fn signed_capability_leases_unlock_privileged_ops_while_enforcing_immutable_denylists() {
    let dir = TempDirGuard::new("s10_leases");
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    let dropin_dir = dir.path().join("sysctl.d");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(proc_root.join("sys/net/core")).unwrap();
    fs::create_dir_all(proc_root.join("sys/fs")).unwrap();
    fs::create_dir_all(&dropin_dir).unwrap();
    fs::write(proc_root.join("sys/net/core/somaxconn"), "1024\n").unwrap();
    fs::write(proc_root.join("sys/fs/suid_dumpable"), "0\n").unwrap();

    let sysctl_missing = dir.path().join("nonexistent-sysctl-bin");
    let systemctl_log = dir.path().join("systemctl.log");
    let fake_systemctl = write_temp_script(
        dir.path(),
        "fake-systemctl",
        &format!("echo \"$@\" >> '{}'\nexit 0", systemctl_log.display()),
        &format!("echo %* >> \"{}\"\r\nexit /b 0", systemctl_log.display()),
    );

    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    // ALL static AGENT_ALLOW_* / AGENT_ENABLE_* flags intentionally left at fail-closed defaults!
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
        ("AGENT_PROC_ROOT", proc_root.to_string_lossy().into_owned()),
        (
            "AGENT_SYSCTL_DROPIN_DIR",
            dropin_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let ws_id = cfg.workspace_id;
    let node_id = NodeId::new_v4();
    let mut disp = AgentDispatcher::from_config(&cfg)
        .with_node_identity(node_id)
        .with_diagnostics_overrides(
            None,
            false,
            None,
            None,
            Some(sysctl_missing.to_string_lossy().into_owned()),
        );
    disp.systemctl_override = Some(fake_systemctl.to_string_lossy().into_owned());

    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // 1. K8sControlPlaneRescue lease fixes remediate.rs:162 double-gate bug (empty AGENT_ALLOWED_SYSTEMD_UNITS)!
    let restart_req = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        1,
        AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
            action: K8sRemediationAction::RestartKubelet,
        }),
        Some((1, vec![NodeLeaseCapability::K8sControlPlaneRescue])),
        BTreeMap::new(),
    );
    let rem_resp = disp
        .handle_rpc_request(1, restart_req, tx.clone(), &streams)
        .await;
    assert!(
        matches!(rem_resp, AgentResponse::K8sNodeRemediation(ref r) if r.succeeded),
        "K8sControlPlaneRescue lease must restart kubelet even when AGENT_ALLOWED_SYSTEMD_UNITS is empty, got {rem_resp:?}"
    );
    let logged = fs::read_to_string(&systemctl_log).unwrap();
    assert!(logged.contains("restart") && logged.contains("kubelet.service"));

    // 2. SystemdMutate lease STILL enforces immutable anti-brick denylist (sshd/ssh/openssh/k8s-agent)!
    for (seq, denied_unit) in [
        (2, "sshd.service"),
        (3, "ssh.service"),
        (4, "openssh-server.service"),
        (5, "k8s-agent.service"),
    ] {
        let req = make_signed_rpc(
            &sk,
            ws_id,
            node_id,
            seq,
            AgentCommand::SystemdOp {
                unit: ValidatedUnitName::parse(denied_unit).unwrap(),
                action: SystemdAction::Restart,
            },
            Some((1, vec![NodeLeaseCapability::SystemdMutate])),
            BTreeMap::new(),
        );
        let resp = disp.handle_rpc_request(1, req, tx.clone(), &streams).await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "immutable denylist must block {denied_unit} even with SystemdMutate lease, got {resp:?}"
        );
    }

    // 3. SysctlWrite lease unlocks ApplySysctlDropIn AND falls back directly to /proc/sys when sysctl binary is missing!
    let sysctl_ok_req = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        6,
        AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
            entries: vec![SysctlKeyValue {
                key: "net.core.somaxconn".to_owned(),
                value: "4096".to_owned(),
            }],
            persist: true,
        }),
        Some((1, vec![NodeLeaseCapability::SysctlWrite])),
        BTreeMap::new(),
    );
    let sysctl_resp = disp
        .handle_rpc_request(1, sysctl_ok_req, tx.clone(), &streams)
        .await;
    assert!(
        matches!(sysctl_resp, AgentResponse::SysctlDropInApplied(ref r) if r.persisted),
        "SysctlWrite lease + /proc/sys fallback must succeed, got {sysctl_resp:?}"
    );
    assert_eq!(
        fs::read_to_string(proc_root.join("sys/net/core/somaxconn"))
            .unwrap()
            .trim(),
        "4096"
    );
    assert!(
        fs::read_to_string(dropin_dir.join(MANAGED_SYSCTL_FILENAME))
            .unwrap()
            .contains("net.core.somaxconn = 4096")
    );

    // Denylisted sysctl key remains permanently forbidden even WITH SysctlWrite lease!
    let sysctl_denied = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        7,
        AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
            entries: vec![SysctlKeyValue {
                key: "fs.suid_dumpable".to_owned(),
                value: "1".to_owned(),
            }],
            persist: true,
        }),
        Some((1, vec![NodeLeaseCapability::SysctlWrite])),
        BTreeMap::new(),
    );
    assert!(matches!(
        disp.handle_rpc_request(1, sysctl_denied, tx.clone(), &streams)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 4. HostFilesMutate lease keeps permanent secret/anti-brick paths strictly Forbidden!
    for (offset, denied_path) in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/admin",
        "/root/.ssh",
        "/boot",
        "/var/lib/k8s-agent",
        "/etc/kubernetes/pki",
        "/etc/kubernetes/admin.conf",
    ]
    .iter()
    .enumerate()
    {
        let req = make_signed_rpc(
            &sk,
            ws_id,
            node_id,
            10 + offset as u64,
            AgentCommand::ListHostDir(ListHostDirRequest {
                path: (*denied_path).to_owned(),
            }),
            Some((1, vec![NodeLeaseCapability::HostFilesMutate])),
            BTreeMap::new(),
        );
        let resp = disp.handle_rpc_request(1, req, tx.clone(), &streams).await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "HostFilesMutate lease must NEVER unlock {denied_path}, got {resp:?}"
        );
    }

    // 5. FirewallAndHardening lease unlocks ApplyHostSecurityHardening (dry_run), while missing lease -> Forbidden.
    let harden_no_lease = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        30,
        AgentCommand::ApplyHostSecurityHardening(HostSecurityHardeningRequest {
            dry_run: true,
            close_docker_tcp_2375: true,
            restrict_redis_6379_to_local_and_lan: true,
            ensure_lan_safe_host_firewall: true,
            ..Default::default()
        }),
        None,
        BTreeMap::new(),
    );
    assert!(matches!(
        disp.handle_rpc_request(1, harden_no_lease, tx.clone(), &streams)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    let harden_leased = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        31,
        AgentCommand::ApplyHostSecurityHardening(HostSecurityHardeningRequest {
            dry_run: true,
            close_docker_tcp_2375: true,
            restrict_redis_6379_to_local_and_lan: true,
            ensure_lan_safe_host_firewall: true,
            ..Default::default()
        }),
        Some((1, vec![NodeLeaseCapability::FirewallAndHardening])),
        BTreeMap::new(),
    );
    let harden_resp = disp
        .handle_rpc_request(1, harden_leased, tx.clone(), &streams)
        .await;
    assert!(matches!(
        harden_resp,
        AgentResponse::HostSecurityHardeningResult(ref r) if r.dry_run && r.preserved_ports.len() >= 8
    ));

    // 6. ScriptRunner lease unlocks RunHostScript when AGENT_ENABLE_SCRIPT_RUNNER=false.
    let script_cmd = AgentCommand::RunHostScript(RunHostScriptRequest {
        run_id: Uuid::new_v4(),
        shell: ScriptShellKind::Sh,
        script: "echo stage10-leased-script-ok".to_owned(),
        working_dir: None,
        timeout_secs: 15,
    });
    let script_no_lease =
        make_signed_rpc(&sk, ws_id, node_id, 32, script_cmd, None, BTreeMap::new());
    assert!(matches!(
        disp.handle_rpc_request(1, script_no_lease, tx.clone(), &streams)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    #[cfg(unix)]
    {
        let script_leased = make_signed_rpc(
            &sk,
            ws_id,
            node_id,
            33,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: "echo stage10-leased-script-ok".to_owned(),
                working_dir: None,
                timeout_secs: 15,
            }),
            Some((1, vec![NodeLeaseCapability::ScriptRunner])),
            BTreeMap::new(),
        );
        let script_resp = disp
            .handle_rpc_request(1, script_leased, tx, &streams)
            .await;
        assert!(matches!(
            script_resp,
            AgentResponse::HostScriptResult(ref out)
                if out.exit_code == Some(0) && out.stdout.contains("stage10-leased-script-ok")
        ));
    }
}

// ---------------------------------------------------------------------------
// Class 1C: In-RAM `vault:<uuid>` X25519 Secret Unsealing & Fail-Closed Missing Secret
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vault_uuid_ephemeral_secret_unseals_in_ram_and_fails_closed_when_missing() {
    let dir = TempDirGuard::new("s10_vault");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Synthetic fake psql verifying PGHOST/PGUSER/PGPASSWORD were populated strictly from unsealed RAM secret.
    // Returns standby recovery row (`t|...`) so overview query verifies unsealing without needing a second mock query.
    let synthetic_pw = format!("{}_{}", "ephemeralVaultPw", Uuid::new_v4().simple());
    let fake_psql = write_temp_script(
        dir.path(),
        "fake-psql",
        &format!(
            "if [ \"$PGPASSWORD\" != \"{synthetic_pw}\" ]; then echo \"wrong pw\" >&2; exit 2; fi\n\
             echo \"t|PostgreSQL 16.6|0/1A000000|0/1A000000|0|streaming\"\n\
             exit 0"
        ),
        &format!(
            "if not \"%PGPASSWORD%\"==\"{synthetic_pw}\" (echo wrong pw 1>&2 & exit /b 2)\r\n\
             echo t^|PostgreSQL 16.6^|0/1A000000^|0/1A000000^|0^|streaming\r\n\
             exit /b 0"
        ),
    );

    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
    ]);
    let ws_id = cfg.workspace_id;
    let node_id = NodeId::new_v4();
    let mut disp = AgentDispatcher::from_config(&cfg).with_node_identity(node_id);
    disp.psql_override = Some(fake_psql.to_string_lossy().into_owned());

    let vault_ref_str = format!("vault:{}", Uuid::new_v4().hyphenated());
    let vault_ref = SecretRefName::parse(&vault_ref_str).unwrap();
    let dsn = format!(
        "{}://pgadmin:{synthetic_pw}@127.0.0.1:5432/appdb",
        "postgres"
    );

    let agent_x25519_pub = disp.x25519_pubkey_hex();
    let sealed = seal_secret_for_agent(&agent_x25519_pub, node_id, &vault_ref_str, &dsn).unwrap();
    let mut secrets_map = BTreeMap::new();
    secrets_map.insert(vault_ref_str.clone(), sealed);

    let (tx, _rx) = mpsc::channel(4);
    let streams = StreamRegistry::standalone();

    // Direct helper test: present unsealed vault secret resolves; missing fails closed.
    let mut direct_ram = BTreeMap::new();
    direct_ram.insert(vault_ref_str.clone(), Zeroizing::new(dsn.clone()));
    let got =
        resolve_agent_secret_with_unsealed(&vault_ref, None, None, Some(&direct_ram)).unwrap();
    assert_eq!(got.as_str(), dsn);
    let missing_ref =
        SecretRefName::parse(&format!("vault:{}", Uuid::new_v4().hyphenated())).unwrap();
    assert!(
        resolve_agent_secret_with_unsealed(&missing_ref, None, None, Some(&direct_ram)).is_err()
    );

    // End-to-end signed RPC dispatch unseals vault:<uuid> strictly in RAM -> PG HA inspection succeeds!
    let ok_req = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        1,
        AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
            dsn_secret_ref: vault_ref,
        }),
        None,
        secrets_map,
    );
    let resp = disp
        .handle_rpc_request(1, ok_req, tx.clone(), &streams)
        .await;
    match resp {
        AgentResponse::PgReplication(snap) => {
            assert!(snap.is_in_recovery);
            assert!(snap.pg_version.contains("PostgreSQL 16.6"));
            assert_eq!(snap.wal_receiver_status.as_deref(), Some("streaming"));
        }
        other => panic!("expected PgReplication using unsealed vault secret, got {other:?}"),
    }

    // Missing vault:<uuid> in sealed_secrets fails closed with InvalidInput!
    let missing_req = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        2,
        AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
            dsn_secret_ref: missing_ref,
        }),
        None,
        BTreeMap::new(),
    );
    let missing_resp = disp.handle_rpc_request(1, missing_req, tx, &streams).await;
    assert!(matches!(
        missing_resp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Class 1D: Kubeconfig Parser, Endpoint Tightening & Discovery Probe
// ---------------------------------------------------------------------------
#[test]
fn kubeconfig_parser_and_endpoint_guards_allow_rfc1918_and_block_ssrf_and_traversal() {
    // Tightened is_local_https_k8s_endpoint rejects raw `\`, `..`, and non-literal `localhost`.
    assert!(is_local_https_k8s_endpoint("https://127.0.0.1:6443"));
    assert!(!is_local_https_k8s_endpoint("https://localhost:6443"));
    assert!(!is_local_https_k8s_endpoint("https://127.0.0.1:6443/.."));
    assert!(!is_local_https_k8s_endpoint("https://127.0.0.1:6443\\x"));

    // is_host_kubeconfig_https_endpoint allows loopback & RFC1918 on 443/6443/8443.
    assert!(is_host_kubeconfig_https_endpoint(
        "https://10.10.10.60:6443"
    ));
    assert!(is_host_kubeconfig_https_endpoint("https://127.0.0.1:6443"));
    assert!(is_host_kubeconfig_https_endpoint(
        "https://192.168.1.50:8443/"
    ));
    assert!(is_host_kubeconfig_https_endpoint("https://172.16.0.10:443"));

    // Rejects localhost, IMDS, public IPs, hostnames, userinfo, non-HTTPS, non-K8s ports, traversal.
    for bad in [
        "https://localhost:6443",
        "https://169.254.169.254:6443",
        "https://8.8.8.8:6443",
        "https://example.com:6443",
        "http://10.10.10.60:6443",
        "https://user:pass@10.10.10.60:6443",
        "https://10.10.10.60:9100",
        "https://10.10.10.60:6443/../api",
        "https://10.10.10.60:6443\\api",
        "https://10.10.10.60:6443/?a=1",
    ] {
        assert!(
            !is_host_kubeconfig_https_endpoint(bad),
            "must reject endpoint {bad}"
        );
    }

    // Parse realistic kubeadm admin.conf (indent-0 `- cluster:` and `- name:`, preserving YAML indentation!).
    let ca = common::generate_ca_cert("kubeadm-test-ca", 30).unwrap();
    let ca_b64 = B64.encode(ca.cert_pem.as_bytes());
    let key_b64 = B64.encode(ca.key_pem.as_bytes());
    let admin_yaml = [
        "apiVersion: v1".to_owned(),
        "clusters:".to_owned(),
        "- cluster:".to_owned(),
        format!("    certificate-authority-data: {ca_b64}"),
        "    server: https://10.10.10.60:6443".to_owned(),
        "  name: kubernetes".to_owned(),
        "contexts:".to_owned(),
        "- context:".to_owned(),
        "    cluster: kubernetes".to_owned(),
        "    user: kubernetes-admin".to_owned(),
        "  name: kubernetes-admin@kubernetes".to_owned(),
        "current-context: kubernetes-admin@kubernetes".to_owned(),
        "kind: Config".to_owned(),
        "users:".to_owned(),
        "- name: kubernetes-admin".to_owned(),
        "  user:".to_owned(),
        format!("    client-certificate-data: {ca_b64}"),
        format!("    client-key-data: {key_b64}"),
    ]
    .join("\n");
    let parsed = parse_host_local_kubeconfig_str(&admin_yaml).unwrap();
    assert_eq!(parsed.server_url, "https://10.10.10.60:6443");
    assert!(parsed.ca_pem.is_some());
    assert!(parsed.client_cert_pem.is_some());
    assert!(parsed.client_key_pem.is_some());
    let dbg_str = format!("{parsed:?}");
    assert!(!dbg_str.contains("PRIVATE KEY"));

    // Reject external SSRF server inside kubeconfig.
    let ssrf_yaml = admin_yaml.replace("https://10.10.10.60:6443", "https://8.8.8.8:6443");
    assert!(parse_host_local_kubeconfig_str(&ssrf_yaml).is_err());

    // Discovery probe: /proc/net/tcp parsing + firewall drop check clears exposure flags.
    let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0947 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000 0 0 10\n\
   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000 0 0 11\n";
    let mut snap = ListeningPortsSnapshot::default();
    let mut rem = 64;
    parse_proc_net_listening(proc_tcp.as_bytes(), false, &mut snap, &mut rem);
    assert!(snap.docker_2375_non_loopback);
    assert!(snap.redis_6379_non_loopback);
    assert!(!has_external_drop_for_port(2375, "-P INPUT ACCEPT\n", ""));
    assert!(has_external_drop_for_port(
        2375,
        "-A INPUT ! -i lo -p tcp --dport 2375 -j DROP\n",
        ""
    ));
}

// ---------------------------------------------------------------------------
// Class 2A: Pure-Rust Static-Pod `ETCD_BBOLT_CORRUPTION` Detection Without `crictl`
// ---------------------------------------------------------------------------
#[tokio::test]
async fn static_pod_inspect_detects_etcd_bbolt_corruption_without_crictl() {
    let dir = TempDirGuard::new("s10_static_pods");
    let manifests = dir.path().join("manifests");
    let pod_logs = dir.path().join("pods");
    let etcd_log_dir = pod_logs
        .join("kube-system_etcd-node60_deadbeef")
        .join("etcd");
    let api_log_dir = pod_logs
        .join("kube-system_kube-apiserver-node60_cafebabe")
        .join("kube-apiserver");
    let pki_dir = dir.path().join("pki");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&manifests).unwrap();
    fs::create_dir_all(&etcd_log_dir).unwrap();
    fs::create_dir_all(&api_log_dir).unwrap();
    fs::create_dir_all(&pki_dir).unwrap();
    fs::create_dir_all(&proc_root).unwrap();

    for pod in [
        "etcd",
        "kube-apiserver",
        "kube-controller-manager",
        "kube-scheduler",
    ] {
        fs::write(manifests.join(format!("{pod}.yaml")), "kind: Pod\n").unwrap();
    }
    let secret = synthetic_gh_token();
    fs::write(
        etcd_log_dir.join("0.log"),
        format!(
            "2026-12-15T10:00:00Z stderr F token={secret} panic: freepages: failed to get all reachable pages (page 99: multiple references)\n"
        ),
    )
    .unwrap();
    fs::write(
        api_log_dir.join("0.log"),
        "2026-12-15T10:00:01Z stderr F E1215 failed to connect to etcd: connection refused\n",
    )
    .unwrap();

    let fake_systemctl = write_temp_script(
        dir.path(),
        "fake-systemctl",
        "echo loaded\necho active\necho running\nexit 0",
        "echo loaded\r\necho active\r\necho running\r\nexit /b 0",
    );
    let fake_journalctl = write_temp_script(dir.path(), "fake-journalctl", "exit 0", "exit /b 0");
    let missing_crictl = dir.path().join("nonexistent-crictl");

    let cfg = K8sRescueAgentConfig {
        pki_dir,
        var_lib_dir: dir.path().to_path_buf(),
        crictl_endpoint: None,
        allowed_remediations: Default::default(),
    };
    let overrides = K8sRescueOverrides {
        systemctl_bin: Some(fake_systemctl.to_string_lossy().into_owned()),
        journalctl_bin: Some(fake_journalctl.to_string_lossy().into_owned()),
        crictl_bin: Some(missing_crictl.to_string_lossy().into_owned()),
        probe_ports: Some(vec![(1, "closed-test".to_owned())]),
        manifests_dir: Some(manifests.clone()),
        pod_logs_dir: Some(pod_logs.clone()),
        ..Default::default()
    };

    let resp = inspect_k8s_node_health_with_overrides(
        InspectK8sNodeHealthRequest { journal_lines: 20 },
        &proc_root,
        dir.path(),
        &cfg,
        Some(&overrides),
    )
    .await;

    match resp {
        AgentResponse::K8sNodeHealth(snap) => {
            assert!(!snap.crictl_available, "crictl must be unavailable in test");
            assert_eq!(snap.static_pod_diagnostics.len(), 4);
            let etcd_diag = snap
                .static_pod_diagnostics
                .iter()
                .find(|d| d.name == "etcd")
                .unwrap();
            assert!(etcd_diag.manifest_present);
            assert_eq!(etcd_diag.status, "crashloop_corrupt");
            let detail = snap
                .etcd_corruption_detail
                .as_deref()
                .expect("expected etcd_corruption_detail");
            assert!(detail.contains("freepages:"));
            assert!(
                !detail.contains(&secret),
                "synthetic secret leaked into etcd_corruption_detail"
            );
            let bbolt_finding = snap
                .findings
                .iter()
                .find(|f| f.code == K8sFindingCode::EtcdBboltCorruption)
                .expect("expected ETCD_BBOLT_CORRUPTION finding");
            assert_eq!(
                bbolt_finding.suggested_action,
                Some(K8sRemediationAction::RepairEtcdDataDir {
                    allow_clean_rebootstrap_on_unrecoverable: false
                })
            );
        }
        other => panic!("expected K8sNodeHealth snapshot, got {other:?}"),
    }

    // Verify background discovery probe also flags etcd_corrupt_detected on the same sandbox.
    let disc = probe_discovered_capabilities(
        &DiscoveryProbePaths {
            proc_root,
            manifests_dir: manifests,
            kubelet_conf_path: dir.path().join("kubelet.conf"),
            admin_kubeconfig_path: dir.path().join("admin.conf"),
            pod_logs_dir: pod_logs,
            state_dir: None,
            run_host_commands: false,
        },
        false,
        false,
    );
    assert!(disc.k8s_control_plane);
    assert!(disc.etcd_corrupt_detected);
}

// ---------------------------------------------------------------------------
// Class 2B: 2-Tier `RepairEtcdDataDir` Quarantine, Re-Bootstrap, PKI Preservation & RAII Restore
// ---------------------------------------------------------------------------
#[tokio::test]
async fn repair_etcd_data_dir_tier1_quarantine_tier2_rebootstrap_pki_preservation_and_raii_restore()
{
    let dir = TempDirGuard::new("s10_etcd_repair");
    let manifests = dir.path().join("manifests");
    let etcd_data = dir.path().join("etcd");
    let quarantine = dir.path().join("quarantine");
    let pod_logs = dir.path().join("pods");
    let pki_dir = dir.path().join("pki");
    let cni_dir = dir.path().join("cni");
    fs::create_dir_all(&manifests).unwrap();
    fs::create_dir_all(etcd_data.join("member/snap")).unwrap();
    fs::create_dir_all(etcd_data.join("member/wal")).unwrap();
    fs::create_dir_all(&pod_logs).unwrap();
    fs::create_dir_all(&pki_dir).unwrap();
    fs::create_dir_all(&cni_dir).unwrap();

    let etcd_manifest_body = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: etcd\n";
    let api_manifest_body = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: kube-apiserver\n";
    fs::write(manifests.join("etcd.yaml"), etcd_manifest_body).unwrap();
    fs::write(manifests.join("kube-apiserver.yaml"), api_manifest_body).unwrap();
    fs::write(
        etcd_data.join("member/snap/db"),
        b"CORRUPT_BBOLT_PAYLOAD_V1",
    )
    .unwrap();
    fs::write(etcd_data.join("member/wal/0000.wal"), b"WAL_BYTES").unwrap();
    fs::write(pki_dir.join("ca.crt"), "PKI_CA_CERT_PRESERVED").unwrap();
    fs::write(pki_dir.join("ca.key"), "PKI_CA_KEY_PRESERVED").unwrap();
    fs::write(cni_dir.join("10-flannel.conflist"), "{}").unwrap();

    let kubeadm_log = dir.path().join("kubeadm.log");
    let systemctl_log = dir.path().join("systemctl.log");
    let fake_kubeadm = write_temp_script(
        dir.path(),
        "fake-kubeadm",
        &format!("echo \"$@\" >> '{}'\nexit 0", kubeadm_log.display()),
        &format!("echo %* >> \"{}\"\r\nexit /b 0", kubeadm_log.display()),
    );
    let fake_systemctl = write_temp_script(
        dir.path(),
        "fake-systemctl",
        &format!("echo \"$@\" >> '{}'\nexit 0", systemctl_log.display()),
        &format!("echo %* >> \"{}\"\r\nexit /b 0", systemctl_log.display()),
    );

    // Reserve an unused closed loopback port for Tier-1 failure test.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let tier1_paths = EtcdRepairPaths {
        manifests_dir: manifests.clone(),
        etcd_data_dir: etcd_data.clone(),
        quarantine_dir: quarantine.clone(),
        pod_logs_dir: pod_logs.clone(),
        pki_dir: pki_dir.clone(),
        cni_dir: cni_dir.clone(),
        admin_kubeconfig_path: dir.path().join("admin.conf"),
        etcd_probe_addr: closed_addr,
        apiserver_probe_addr: closed_addr,
        pause_wait: Duration::from_millis(10),
        tier2_pause_wait: Duration::from_millis(10),
        tier1_probe_budget: Duration::from_millis(40),
        tier2_probe_budget: Duration::from_millis(40),
        probe_interval: Duration::from_millis(15),
        ctr_bin: dir
            .path()
            .join("nonexistent-ctr")
            .to_string_lossy()
            .into_owned(),
        kubeadm_bin: fake_kubeadm.to_string_lossy().into_owned(),
        systemctl_bin: fake_systemctl.to_string_lossy().into_owned(),
        cilium_bin: dir
            .path()
            .join("nonexistent-cilium")
            .to_string_lossy()
            .into_owned(),
        helm_bin: dir
            .path()
            .join("nonexistent-helm")
            .to_string_lossy()
            .into_owned(),
    };

    // Part (a): Tier-1 only (`allow_clean_rebootstrap_on_unrecoverable = false`).
    let t1_err = execute_repair_etcd_data_dir(&tier1_paths, false)
        .await
        .expect_err("Tier 1 must return UnprocessableEntity when :2379 stays down");
    assert_eq!(t1_err.0, ErrorCode::UnprocessableEntity);
    assert_eq!(
        fs::read_to_string(manifests.join("etcd.yaml")).unwrap(),
        etcd_manifest_body,
        "etcd.yaml must be restored after Tier 1"
    );
    // Forensic quarantine snapshot exists with copied corrupt db bytes.
    let q_dirs: Vec<PathBuf> = fs::read_dir(&quarantine)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    assert!(!q_dirs.is_empty(), "expected forensic quarantine directory");
    assert_eq!(
        fs::read(q_dirs[0].join("member/snap/db")).unwrap(),
        b"CORRUPT_BBOLT_PAYLOAD_V1"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&q_dirs[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "quarantine directory must be mode 0700");
    }

    // Part (b): Tier-2 clean re-bootstrap! Spawn listeners that come up AFTER etcd/member is moved out.
    let etcd_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let etcd_addr = etcd_sock.local_addr().unwrap();
    let api_addr = api_sock.local_addr().unwrap();
    // Drop & rebind after Tier-1 fails by letting Tier-1 fail on a closed port? Even cleaner:
    // keep etcd_sock closed during Tier-1? Instead, let's simulate Tier-1 failing via fresh corrupt
    // pod log while etcd_addr is bound, OR drop sockets and bind right when `etcd_data/member` disappears!
    drop(etcd_sock);
    drop(api_sock);

    let watch_member = etcd_data.join("member");
    let watcher_handle = tokio::spawn(async move {
        let mut bound = Vec::new();
        for _ in 0..80 {
            if !watch_member.exists() {
                if let Ok(l1) = TcpListener::bind(etcd_addr).await {
                    bound.push(l1);
                }
                if let Ok(l2) = TcpListener::bind(api_addr).await {
                    bound.push(l2);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bound
    });

    let mut tier2_paths = tier1_paths.clone();
    tier2_paths.etcd_probe_addr = etcd_addr;
    tier2_paths.apiserver_probe_addr = api_addr;
    tier2_paths.tier1_probe_budget = Duration::from_millis(50);
    tier2_paths.tier2_probe_budget = Duration::from_secs(3);
    tier2_paths.probe_interval = Duration::from_millis(30);

    let (dry_run, summary, output) = execute_repair_etcd_data_dir(&tier2_paths, true)
        .await
        .expect("Tier 2 clean re-bootstrap must succeed");
    assert!(!dry_run);
    assert!(summary.contains("Tier 2 clean re-bootstrap"));
    assert!(output.contains("10-flannel.conflist"));

    // Verify clean /var/lib/etcd (member moved out), manifests intact, PKI 100% untouched!
    assert!(!etcd_data.join("member").exists());
    assert!(etcd_data.is_dir());
    assert_eq!(
        fs::read_to_string(manifests.join("etcd.yaml")).unwrap(),
        etcd_manifest_body
    );
    assert_eq!(
        fs::read_to_string(manifests.join("kube-apiserver.yaml")).unwrap(),
        api_manifest_body
    );
    assert_eq!(
        fs::read_to_string(pki_dir.join("ca.crt")).unwrap(),
        "PKI_CA_CERT_PRESERVED"
    );
    assert_eq!(
        fs::read_to_string(pki_dir.join("ca.key")).unwrap(),
        "PKI_CA_KEY_PRESERVED"
    );

    let ka_log = fs::read_to_string(&kubeadm_log).unwrap();
    assert!(ka_log.contains("init phase upload-config all"));
    assert!(ka_log.contains("init phase addon all"));
    let sc_log = fs::read_to_string(&systemctl_log).unwrap();
    assert!(sc_log.contains("restart") && sc_log.contains("kubelet.service"));

    watcher_handle.abort();

    // Part (c): RAII restore guard ALWAYS restores etcd.yaml even if mid-flight error occurs!
    let bad_etcd_file = dir.path().join("not-a-dir-etcd");
    fs::write(&bad_etcd_file, b"regular file causes copy_dir error").unwrap();
    let mut err_paths = tier1_paths;
    err_paths.etcd_data_dir = bad_etcd_file;
    assert!(
        execute_repair_etcd_data_dir(&err_paths, false)
            .await
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(manifests.join("etcd.yaml")).unwrap(),
        etcd_manifest_body,
        "RAII drop guard must restore etcd.yaml on mid-flight error"
    );
}

// ---------------------------------------------------------------------------
// Class 2C: `ApplyHostSecurityHardening` Dry-Run & Sanitized Docker Drop-In (Zero live-restore)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn host_security_hardening_dry_run_and_docker_dropin_generation_zero_live_restore() {
    let dir = TempDirGuard::new("s10_hardening");
    let unit_path = dir.path().join("docker.service");
    let dropin_dir = dir.path().join("docker.service.d");

    let sample_unit = "\
[Unit]\n\
Description=Docker Application Container Engine\n\
\n\
[Service]\n\
Type=notify\n\
ExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n";
    fs::write(&unit_path, sample_unit).unwrap();

    // Pure parser check.
    let sanitized = sanitize_docker_service_exec_start(sample_unit)
        .unwrap()
        .expect("must strip -H tcp://0.0.0.0:2375");
    assert_eq!(
        sanitized,
        "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock"
    );
    assert!(!sanitized.contains("2375"));
    assert!(!sanitized.contains("tcp://"));

    let cfg = build_config(&[]);
    let sem = Arc::new(Semaphore::new(1));
    let paths = HardeningPaths {
        docker_service_candidates: vec![unit_path.clone()],
        docker_dropin_dir: dropin_dir.clone(),
        iptables_bin: "iptables".to_owned(),
        ip6tables_bin: "ip6tables".to_owned(),
        ufw_bin: "ufw".to_owned(),
        systemctl_bin: "systemctl".to_owned(),
        skip_host_firewall_cmds: true,
        state_dir: None,
    };

    let req_dry = HostSecurityHardeningRequest {
        dry_run: true,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        ..Default::default()
    };
    let dry_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req_dry,
        false,
        true,
        true,
        &paths,
    )
    .await;
    match dry_resp {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(rep.dry_run);
            assert!(rep.preserved_ports.iter().any(|p| p.contains("22/tcp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("443/tcp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("8443/tcp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("2377/tcp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("7946/tcp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("7946/udp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("4789/udp")));
            assert!(rep.preserved_ports.iter().any(|p| p.contains("5432/tcp")));
            assert!(
                !dropin_dir.join("10-k8sagents-no-tcp.conf").exists(),
                "dry_run must NOT mutate filesystem"
            );
        }
        other => panic!("expected dry_run HostSecurityHardeningResult, got {other:?}"),
    }

    // Live apply writes atomic drop-in without live-restore and without restarting Swarm!
    let req_apply = HostSecurityHardeningRequest {
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        ..Default::default()
    };
    let live_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req_apply,
        false,
        true,
        true,
        &paths,
    )
    .await;
    match live_resp {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(!rep.dry_run);
            assert!(rep.docker_tcp_2375_closed);
            assert!(rep.redis_6379_restricted);
            assert!(rep.firewall_safe_active);
            let dropin_content =
                fs::read_to_string(dropin_dir.join("10-k8sagents-no-tcp.conf")).unwrap();
            assert!(dropin_content.contains("ExecStart=\n"));
            assert!(dropin_content.contains(
                "ExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock"
            ));
            assert!(
                !dropin_content.contains("\"live-restore\""),
                "drop-in must NEVER write live-restore (breaks Docker Swarm)"
            );
            assert!(!dropin_content.contains("2375\n"));
        }
        other => panic!("expected live HostSecurityHardeningResult, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Class 3: Loopback `HostLocalKubeconfig` mTLS Relay Verification
// ---------------------------------------------------------------------------
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
#[tokio::test]
async fn host_local_kubeconfig_mtls_relay_succeeds_over_real_loopback_rustls_server() {
    use common::P256SigningKey;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, SanType, SerialNumber,
    };
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    fn parse_first_cert(pem_str: &str) -> CertificateDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        CertificateDer::from(parsed.contents)
    }

    fn parse_first_key(pem_str: &str) -> PrivateKeyDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(parsed.contents))
    }

    let dir = TempDirGuard::new("s10_k8s_local_mtls");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Generate ephemeral ECDSA P-256 CA + server cert (SAN=127.0.0.1) + mTLS client cert.
    let ca_kp = P256SigningKey::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.serial_number = Some(SerialNumber::from(1_u64));
    ca_params.key_identifier_method = KeyIdMethod::PreSpecified(ca_kp.subject_key_id());
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "s10-k8s-local-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::new(ca_params, ca_kp);
    let ca_pem = ca_cert.pem();

    let srv_kp = P256SigningKey::generate().unwrap();
    let mut srv_params = CertificateParams::default();
    srv_params.is_ca = IsCa::NoCa;
    srv_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv_params.use_authority_key_identifier_extension = true;
    srv_params.serial_number = Some(SerialNumber::from(2_u64));
    srv_params.key_identifier_method = KeyIdMethod::PreSpecified(srv_kp.subject_key_id());
    let srv_cert = srv_params.signed_by(&srv_kp, &issuer).unwrap();
    let srv_key_pem = (*srv_kp.to_pkcs8_pem().unwrap()).clone();

    let cli_kp = P256SigningKey::generate().unwrap();
    let mut cli_params = CertificateParams::default();
    cli_params.is_ca = IsCa::NoCa;
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    cli_params.use_authority_key_identifier_extension = true;
    cli_params.serial_number = Some(SerialNumber::from(3_u64));
    cli_params.key_identifier_method = KeyIdMethod::PreSpecified(cli_kp.subject_key_id());
    let mut cli_dn = DistinguishedName::new();
    cli_dn.push(DnType::CommonName, "kubernetes-admin");
    cli_params.distinguished_name = cli_dn;
    let cli_cert = cli_params.signed_by(&cli_kp, &issuer).unwrap();
    let cli_key_pem = (*cli_kp.to_pkcs8_pem().unwrap()).clone();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(parse_first_cert(&ca_pem)).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![parse_first_cert(&srv_cert.pem())],
            parse_first_key(&srv_key_pem),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            let mut req_buf = [0u8; 2048];
            let _ = tls.read(&mut req_buf).await;
            let body = r#"{"major":"1","minor":"32","gitVersion":"v1.32.0"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });

    // Write real kubeconfig YAML file containing CA + mTLS client cert + key.
    let kubeconfig_path = dir.path().join("admin.conf");
    let kc_yaml = [
        "apiVersion: v1".to_owned(),
        "clusters:".to_owned(),
        "- cluster:".to_owned(),
        format!(
            "    certificate-authority-data: {}",
            B64.encode(ca_pem.as_bytes())
        ),
        format!("    server: https://127.0.0.1:{}", addr.port()),
        "  name: kubernetes".to_owned(),
        "contexts:".to_owned(),
        "- context:".to_owned(),
        "    cluster: kubernetes".to_owned(),
        "    user: kubernetes-admin".to_owned(),
        "  name: kubernetes-admin@kubernetes".to_owned(),
        "current-context: kubernetes-admin@kubernetes".to_owned(),
        "kind: Config".to_owned(),
        "users:".to_owned(),
        "- name: kubernetes-admin".to_owned(),
        "  user:".to_owned(),
        format!(
            "    client-certificate-data: {}",
            B64.encode(cli_cert.pem().as_bytes())
        ),
        format!(
            "    client-key-data: {}",
            B64.encode(cli_key_pem.as_bytes())
        ),
    ]
    .join("\n");
    fs::write(&kubeconfig_path, &kc_yaml).unwrap();

    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
    ]);
    let ws_id = cfg.workspace_id;
    let node_id = NodeId::new_v4();
    let relay_cfg =
        K8sRelayConfig::for_tests_with_loopback(Vec::new(), false, dir.path().join("sa"))
            .with_host_kubeconfig(false, kubeconfig_path);
    let disp = AgentDispatcher::from_config(&cfg)
        .with_node_identity(node_id)
        .with_k8s_relay_config(relay_cfg);
    let (tx, _rx) = mpsc::channel(4);
    let streams = StreamRegistry::standalone();

    let proxy_cmd = AgentCommand::K8sApiProxy(K8sApiProxyRequest {
        api_server_url: String::new(),
        method: "GET".to_owned(),
        path_and_query: "/version".to_owned(),
        body_b64: None,
        content_type: None,
        accept: Some("application/json".to_owned()),
        bearer_token: None,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: false,
        use_host_local_kubeconfig: true,
    });

    // Without K8sLocalRelay lease -> Forbidden!
    let unleased = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        1,
        proxy_cmd.clone(),
        None,
        BTreeMap::new(),
    );
    assert!(matches!(
        disp.handle_rpc_request(1, unleased, tx.clone(), &streams)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // With K8sLocalRelay lease -> real mTLS HTTPS round-trip succeeds!
    let leased = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        2,
        proxy_cmd,
        Some((1, vec![NodeLeaseCapability::K8sLocalRelay])),
        BTreeMap::new(),
    );
    let resp = disp.handle_rpc_request(1, leased, tx, &streams).await;
    match resp {
        AgentResponse::K8sApiProxied(proxied) => {
            assert_eq!(proxied.status, 200);
            let decoded =
                String::from_utf8(B64.decode(proxied.body_b64.as_bytes()).unwrap()).unwrap();
            assert!(decoded.contains("v1.32.0"));
            assert!(!decoded.contains("PRIVATE KEY"));
        }
        other => panic!("expected K8sApiProxied 200 over mTLS loopback, got {other:?}"),
    }
    let _ = srv_task.await;
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[tokio::test]
async fn host_local_kubeconfig_relay_validates_lease_and_kubeconfig_on_windows_gnu() {
    let dir = TempDirGuard::new("s10_k8s_local_win_gnu");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let ca = common::generate_ca_cert("win-gnu-k8s-ca", 30).unwrap();
    let kubeconfig_path = dir.path().join("admin.conf");
    let kc_yaml = [
        "apiVersion: v1".to_owned(),
        "clusters:".to_owned(),
        "- cluster:".to_owned(),
        format!(
            "    certificate-authority-data: {}",
            B64.encode(ca.cert_pem.as_bytes())
        ),
        "    server: https://127.0.0.1:6443".to_owned(),
        "  name: kubernetes".to_owned(),
        "contexts:".to_owned(),
        "- context:".to_owned(),
        "    cluster: kubernetes".to_owned(),
        "    user: kubernetes-admin".to_owned(),
        "  name: kubernetes-admin@kubernetes".to_owned(),
        "current-context: kubernetes-admin@kubernetes".to_owned(),
        "kind: Config".to_owned(),
        "users:".to_owned(),
        "- name: kubernetes-admin".to_owned(),
        "  user:".to_owned(),
        format!(
            "    client-certificate-data: {}",
            B64.encode(ca.cert_pem.as_bytes())
        ),
        format!("    client-key-data: {}", B64.encode(ca.key_pem.as_bytes())),
    ]
    .join("\n");
    fs::write(&kubeconfig_path, &kc_yaml).unwrap();

    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
    ]);
    let ws_id = cfg.workspace_id;
    let node_id = NodeId::new_v4();
    let relay_cfg =
        K8sRelayConfig::for_tests_with_loopback(Vec::new(), false, dir.path().join("sa"))
            .with_host_kubeconfig(false, kubeconfig_path);
    let disp = AgentDispatcher::from_config(&cfg)
        .with_node_identity(node_id)
        .with_k8s_relay_config(relay_cfg);
    let (tx, _rx) = mpsc::channel(4);
    let streams = StreamRegistry::standalone();

    let proxy_cmd = AgentCommand::K8sApiProxy(K8sApiProxyRequest {
        api_server_url: String::new(),
        method: "GET".to_owned(),
        path_and_query: "/version".to_owned(),
        body_b64: None,
        content_type: None,
        accept: Some("application/json".to_owned()),
        bearer_token: None,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: false,
        use_host_local_kubeconfig: true,
    });

    // Unleased -> Forbidden!
    let unleased = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        1,
        proxy_cmd.clone(),
        None,
        BTreeMap::new(),
    );
    assert!(matches!(
        disp.handle_rpc_request(1, unleased, tx.clone(), &streams)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Leased -> parses kubeconfig + PEM certs/keys cleanly, then hits fail-closed windows-gnu TLS gate with zero key leak!
    let leased = make_signed_rpc(
        &sk,
        ws_id,
        node_id,
        2,
        proxy_cmd,
        Some((1, vec![NodeLeaseCapability::K8sLocalRelay])),
        BTreeMap::new(),
    );
    match disp.handle_rpc_request(1, leased, tx, &streams).await {
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message,
        } => {
            assert!(message.contains("non-windows-gnu"));
            assert!(!message.contains("PRIVATE KEY"));
        }
        other => panic!(
            "expected fail-closed non-windows-gnu TLS error after kubeconfig validation, got {other:?}"
        ),
    }
}

// ---------------------------------------------------------------------------
// Security & Reliability Review Regression Suite (P0/P1/P2 Audit Fixes)
// ---------------------------------------------------------------------------
#[test]
fn review_p0_kubeconfig_confines_file_refs_to_pki_root_and_blocks_symlinks() {
    let dir = TempDirGuard::new("s10_pki_confinement");
    let pki_root = dir.path().join("pki");
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(&pki_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let ca = common::generate_ca_cert("confined-ca", 30).unwrap();
    let pki_ca = pki_root.join("ca.crt");
    let pki_cert = pki_root.join("admin.crt");
    let pki_key = pki_root.join("admin.key");
    fs::write(&pki_ca, &ca.cert_pem).unwrap();
    fs::write(&pki_cert, &ca.cert_pem).unwrap();
    fs::write(&pki_key, ca.key_pem.as_str()).unwrap();

    let outside_key = outside_dir.join("stolen.key");
    fs::write(&outside_key, ca.key_pem.as_str()).unwrap();

    // 1. Valid files strictly inside pki_root succeed.
    let ok_yaml = [
        "apiVersion: v1".to_owned(),
        "clusters:".to_owned(),
        "- cluster:".to_owned(),
        format!("    certificate-authority: {}", pki_ca.display()),
        "    server: https://10.10.10.60:6443".to_owned(),
        "  name: kubernetes".to_owned(),
        "users:".to_owned(),
        "- name: kubernetes-admin".to_owned(),
        "  user:".to_owned(),
        format!("    client-certificate: {}", pki_cert.display()),
        format!("    client-key: {}", pki_key.display()),
    ]
    .join("\n");
    let ok = parse_host_local_kubeconfig_str_with_pki_root(&ok_yaml, &pki_root).unwrap();
    assert!(ok.ca_pem.is_some());
    assert!(ok.client_cert_pem.is_some());
    assert!(ok.client_key_pem.is_some());

    // 2. Arbitrary absolute path outside pki_root (e.g. /var/lib/k8s-agent/mtls/client.key or /etc/shadow) FAILS CLOSED!
    let escape_yaml = ok_yaml.replace(
        &pki_key.display().to_string(),
        &outside_key.display().to_string(),
    );
    let err = parse_host_local_kubeconfig_str_with_pki_root(&escape_yaml, &pki_root).unwrap_err();
    assert!(
        err.contains("outside confined PKI root"),
        "expected PKI root confinement error, got: {err}"
    );

    // 3. Intermediate symlinked/junctioned subdirectory inside pki_root FAILS CLOSED!
    let link_sub = pki_root.join("linked_sub");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, &link_sub).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_sub.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }
    let linked_key = link_sub.join("stolen.key");
    let sym_yaml = ok_yaml.replace(
        &pki_key.display().to_string(),
        &linked_key.display().to_string(),
    );
    assert!(
        parse_host_local_kubeconfig_str_with_pki_root(&sym_yaml, &pki_root).is_err(),
        "symlinked intermediate subdirectory inside PKI root must fail closed"
    );
}

#[test]
fn review_p1_tofu_verify_pubkey_pin_and_immutable_node_identity() {
    let dir = TempDirGuard::new("s10_tofu_and_node_id");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let sk_a = SigningKey::generate(&mut OsRng);
    let sk_b = SigningKey::generate(&mut OsRng);
    let hex_a = hex::encode(sk_a.verifying_key().to_bytes());
    let hex_b = hex::encode(sk_b.verifying_key().to_bytes());

    // 1. First TOFU pin writes key A cleanly; re-pinning identical key A is idempotent.
    assert_eq!(
        persist_pinned_command_verify_pubkey(&state_dir, &hex_a).unwrap(),
        sk_a.verifying_key()
    );
    assert_eq!(
        persist_pinned_command_verify_pubkey(&state_dir, &hex_a).unwrap(),
        sk_a.verifying_key()
    );

    // 2. Attempting to overwrite pinned key A with key B FAILS CLOSED and leaves key A intact on disk!
    assert!(
        persist_pinned_command_verify_pubkey(&state_dir, &hex_b).is_err(),
        "TOFU pin must reject mismatched key overwrite"
    );
    assert_eq!(
        load_pinned_command_verify_pubkey(&state_dir).unwrap(),
        Some(sk_a.verifying_key())
    );

    // 3. Explicit AGENT_COMMAND_VERIFY_PUBKEY env pin verifies equality without touching disk and rejects mismatch!
    let fresh_state = dir.path().join("env_only_state");
    fs::create_dir_all(&fresh_state).unwrap();
    assert_eq!(
        verify_or_pin_command_verify_pubkey(&fresh_state, Some(sk_a.verifying_key()), &hex_a)
            .unwrap(),
        sk_a.verifying_key()
    );
    assert!(
        load_pinned_command_verify_pubkey(&fresh_state)
            .unwrap()
            .is_none(),
        "env-pinned key must skip disk overwrite"
    );
    assert!(
        verify_or_pin_command_verify_pubkey(&fresh_state, Some(sk_a.verifying_key()), &hex_b)
            .is_err(),
        "env-pinned key must reject mismatched incoming key"
    );

    // 4. Immutable pinned node_id rejects mismatched node_id & workspace_id overwrites.
    let cfg = build_config(&[("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned())]);
    let ws_id = cfg.workspace_id;
    let node_a = NodeId::new_v4();
    let node_b = NodeId::new_v4();
    let disp = AgentDispatcher::from_config(&cfg).with_node_identity(node_a);

    assert!(disp.set_node_identity(ws_id, node_a).is_ok());
    assert!(
        disp.set_node_identity(ws_id, node_b).is_err(),
        "set_node_identity must reject mismatched node_id once pinned"
    );
    assert!(
        disp.set_node_identity(WorkspaceId::new_v4(), node_a)
            .is_err(),
        "set_node_identity must reject mismatched workspace_id"
    );
    assert_eq!(disp.node_identity(), (ws_id, Some(node_a)));

    // 5. In-memory command verify pubkey pin also rejects conflicting replacement.
    assert!(disp.set_command_verify_pubkey(sk_a.verifying_key()).is_ok());
    assert!(
        disp.set_command_verify_pubkey(sk_b.verifying_key())
            .is_err(),
        "set_command_verify_pubkey must refuse overwriting already-pinned key"
    );
}

#[tokio::test]
async fn review_p1_replay_guard_fail_closed_on_corrupt_file_and_concurrent_monotonicity() {
    let dir = TempDirGuard::new("s10_replay_hardening");
    let corrupt_dir = dir.path().join("corrupt_state");
    fs::create_dir_all(&corrupt_dir).unwrap();
    let corrupt_file = corrupt_dir.join("rpc_seq.json");
    fs::write(&corrupt_file, "{corrupt json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&corrupt_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 1. Corrupt rpc_seq.json fails closed at load time instead of resetting watermarks to 0!
    assert!(
        RpcReplayGuard::from_state_dir(&corrupt_dir).is_err(),
        "corrupt rpc_seq.json must fail closed"
    );
    let sk = SigningKey::generate(&mut OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let cfg = build_config(&[
        ("AGENT_COMMAND_VERIFY_PUBKEY", pub_hex),
        (
            "AGENT_STATE_DIR",
            corrupt_dir.to_string_lossy().into_owned(),
        ),
    ]);
    assert!(
        AgentDispatcher::try_from_config(
            &cfg,
            Arc::new(k8s_agent::health::AgentTelemetryState::new()),
            Vec::new()
        )
        .is_err(),
        "try_from_config must fail closed on corrupt rpc_seq.json"
    );
    // Even infallible AgentRpcAuthEngine::new poisons fail-closed instead of accepting seq=1!
    let engine = AgentRpcAuthEngine::new(Some(sk.verifying_key()), Some(&corrupt_dir));
    let ws = cfg.workspace_id;
    let node = NodeId::new_v4();
    let cmd = AgentCommand::OpenHostPty { cols: 80, rows: 24 };
    let signed = make_signed_rpc(&sk, ws, node, 1, cmd.clone(), None, BTreeMap::new());
    let poisoned_res = engine
        .authorize_rpc_async(
            ws,
            Some(node),
            &cmd,
            signed.auth.as_ref(),
            Utc::now().timestamp_millis(),
        )
        .await;
    assert!(matches!(poisoned_res, Err((ErrorCode::Forbidden, _))));

    // 2. Concurrent async persistence never regresses disk watermark!
    let conc_dir = dir.path().join("concurrent_state");
    fs::create_dir_all(&conc_dir).unwrap();
    let guard = Arc::new(RpcReplayGuard::from_state_dir(&conc_dir).unwrap());
    let mut set = JoinSet::new();
    for seq in 1_u64..=32 {
        let g = Arc::clone(&guard);
        set.spawn(async move { g.check_and_record_async(seq, Some(seq)).await });
    }
    let mut accepted = 0usize;
    while let Some(res) = set.join_next().await {
        if res.unwrap().is_ok() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 32);
    let reloaded = RpcReplayGuard::from_state_dir(&conc_dir).unwrap();
    assert_eq!(
        reloaded.watermarks(),
        (32, 32),
        "persisted watermark must equal exact highest accepted seq after concurrent writes"
    );

    // 3. Tightened is_read_only_command requires SignedRpcAuth on sensitive query/in-cluster commands.
    let in_cluster_get = AgentCommand::K8sApiProxy(K8sApiProxyRequest {
        api_server_url: "https://kubernetes.default.svc:443".to_owned(),
        method: "GET".to_owned(),
        path_and_query: "/api/v1/secrets".to_owned(),
        body_b64: None,
        content_type: None,
        accept: None,
        bearer_token: None,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: true,
        use_host_local_kubeconfig: false,
    });
    assert!(!is_read_only_command(&in_cluster_get));
    assert!(!is_read_only_command(&AgentCommand::InspectPgReplication(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_HA_DSN").unwrap(),
        }
    )));

    // ALL DB/Redis commands (including DbInspectTable & RedisBrowseKeys) MUST require SignedRpcAuth when verify pubkey is pinned!
    let db_inspect_table = AgentCommand::DbInspectTable(Box::new(DbInspectTableRequest {
        target: DbTargetSpec {
            engine: DbEngine::Postgres,
            access_mode: DbAccessMode::HostTcp,
            container_name: None,
            host: Some("127.0.0.1".to_owned()),
            port: Some(5432),
            database: Some("app".to_owned()),
            redis_db: None,
            tls_mode: DbTlsMode::Disable,
        },
        credentials: DbConnectionCredentials::default(),
        schema: "public".to_owned(),
        table: "users".to_owned(),
        preview_limit: 10,
        preview_offset: 0,
    }));
    let redis_browse = AgentCommand::RedisBrowseKeys(Box::new(RedisBrowseKeysRequest {
        target: DbTargetSpec {
            engine: DbEngine::Redis,
            access_mode: DbAccessMode::HostTcp,
            container_name: None,
            host: Some("127.0.0.1".to_owned()),
            port: Some(6379),
            database: None,
            redis_db: Some(0),
            tls_mode: DbTlsMode::Disable,
        },
        credentials: DbConnectionCredentials::default(),
        cursor: 0,
        pattern: "*".to_owned(),
        count: 50,
    }));
    assert!(!is_read_only_command(&db_inspect_table));
    assert!(!is_read_only_command(&redis_browse));

    let clean_engine = AgentRpcAuthEngine::try_new(Some(sk.verifying_key()), None).unwrap();
    let now_ms = Utc::now().timestamp_millis();
    assert!(matches!(
        clean_engine
            .authorize_rpc_async(ws, Some(node), &db_inspect_table, None, now_ms)
            .await,
        Err((ErrorCode::Forbidden, _))
    ));
    assert!(matches!(
        clean_engine
            .authorize_rpc_async(ws, Some(node), &redis_browse, None, now_ms)
            .await,
        Err((ErrorCode::Forbidden, _))
    ));
}

#[tokio::test]
async fn review_p1_hardening_uses_dedicated_chains_no_global_input_holes_and_fails_fast() {
    // 1. Pure chain plan verifies ALL pass-through RETURN rules precede DROP, with ZERO ACCEPT rules.
    let docker_plan = build_docker_2375_chain_plan(true);
    assert_eq!(docker_plan.chain_name, HARDENING_CHAIN_DOCKER_2375);
    assert_eq!(
        docker_plan.accept_rules,
        vec![vec!["-i", "lo", "-j", "RETURN"]]
    );
    assert_eq!(docker_plan.drop_rule, vec!["-j", "DROP"]);
    assert_eq!(docker_plan.parent_chains, vec!["INPUT", "DOCKER-USER"]);

    let redis_plan = build_redis_6379_chain_plan(true);
    assert_eq!(redis_plan.chain_name, HARDENING_CHAIN_REDIS_6379);
    assert_eq!(redis_plan.accept_rules.len(), 4);
    assert_eq!(redis_plan.accept_rules[0], vec!["-i", "lo", "-j", "RETURN"]);
    assert_eq!(
        redis_plan.accept_rules[1],
        vec!["-s", "10.0.0.0/8", "-j", "RETURN"]
    );
    assert_eq!(
        redis_plan.accept_rules[2],
        vec!["-s", "172.16.0.0/12", "-j", "RETURN"]
    );
    assert_eq!(
        redis_plan.accept_rules[3],
        vec!["-s", "192.168.0.0/16", "-j", "RETURN"]
    );
    assert_eq!(redis_plan.drop_rule, vec!["-j", "DROP"]);

    // 2. Live fake-iptables command transcript verifies exact rule ordering and ZERO 0.0.0.0/0 INPUT holes!
    let dir = TempDirGuard::new("s10_hardening_chains");
    let log_file = dir.path().join("iptables.log");
    let log_str = log_file.to_string_lossy().into_owned();
    let fake_iptables = write_temp_script(
        dir.path(),
        "fake-iptables",
        &format!(
            "echo \"$*\" >> \"{log_str}\"\n\
             case \"$1\" in\n\
               -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
               -L) if [ \"$2\" = \"DOCKER-USER\" ]; then exit 0; else exit 1; fi ;;\n\
               -C) exit 1 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{log_str}\"\r\n\
             if \"%1\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
             if \"%1\"==\"-L\" (if \"%2\"==\"DOCKER-USER\" (exit /b 0) else (exit /b 1))\r\n\
             if \"%1\"==\"-C\" exit /b 1\r\n\
             exit /b 0"
        ),
    );
    let missing_bin = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();

    let paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: fake_iptables.to_string_lossy().into_owned(),
        ip6tables_bin: missing_bin.clone(),
        ufw_bin: missing_bin.clone(),
        systemctl_bin: missing_bin,
        skip_host_firewall_cmds: false,
        state_dir: None,
    };
    let cfg = build_config(&[]);
    let sem = Arc::new(Semaphore::new(1));
    let req = HostSecurityHardeningRequest {
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        dry_run: false,
        ..Default::default()
    };
    let resp =
        apply_host_security_hardening_with_paths(&cfg.sysops, &sem, req, false, true, true, &paths)
            .await;
    match resp {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(rep.firewall_safe_active);
            assert!(rep.docker_tcp_2375_closed);
            assert!(rep.redis_6379_restricted);
        }
        other => panic!("expected HostSecurityHardeningResult, got {other:?}"),
    }

    let lines: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|l| l.trim().to_owned())
        .collect();
    // MUST NEVER insert unscoped 0.0.0.0/0 ACCEPT rules on management/Swarm ports into INPUT!
    for forbidden_port in ["22", "443", "8443", "2377", "7946", "4789"] {
        assert!(
            !lines.iter().any(|l| l.contains("-I INPUT")
                && l.contains(&format!("--dport {forbidden_port}"))
                && l.contains("-j ACCEPT")),
            "must NEVER insert unscoped INPUT ACCEPT hole for port {forbidden_port}: {lines:?}"
        );
    }
    // Verify K8SAGENTS_REDIS_6379: all RETURN rules strictly before DROP (ZERO -j ACCEPT!), and jump wired ONLY AFTER DROP!
    assert!(
        !lines.iter().any(|l| l.contains("-j ACCEPT")),
        "K8SAGENTS_* chains MUST NEVER emit -j ACCEPT: {lines:?}"
    );
    let idx_lo = lines
        .iter()
        .position(|l| l == &format!("-A {HARDENING_CHAIN_REDIS_6379} -i lo -j RETURN"))
        .expect("missing lo RETURN in K8SAGENTS_REDIS_6379");
    let idx_192 = lines
        .iter()
        .position(|l| l == &format!("-A {HARDENING_CHAIN_REDIS_6379} -s 192.168.0.0/16 -j RETURN"))
        .expect("missing 192.168.0.0/16 RETURN in K8SAGENTS_REDIS_6379");
    let idx_drop = lines
        .iter()
        .position(|l| l == &format!("-A {HARDENING_CHAIN_REDIS_6379} -j DROP"))
        .expect("missing DROP in K8SAGENTS_REDIS_6379");
    let idx_jump = lines
        .iter()
        .position(|l| {
            l == &format!("-I INPUT 1 -p tcp --dport 6379 -j {HARDENING_CHAIN_REDIS_6379}")
        })
        .expect("missing INPUT jump to K8SAGENTS_REDIS_6379");
    assert!(idx_lo < idx_drop && idx_192 < idx_drop && idx_drop < idx_jump);

    // 3. Discovery parser recognizes dedicated `-j RETURN -> -j DROP` chain jumps as active external drops.
    let dedicated_rules = format!(
        "-A INPUT -p tcp --dport 2375 -j {HARDENING_CHAIN_DOCKER_2375}\n\
         -A {HARDENING_CHAIN_DOCKER_2375} -i lo -j RETURN\n\
         -A {HARDENING_CHAIN_DOCKER_2375} -j DROP\n\
         -A INPUT -p tcp --dport 6379 -j {HARDENING_CHAIN_REDIS_6379}\n\
         -A {HARDENING_CHAIN_REDIS_6379} -i lo -j RETURN\n\
         -A {HARDENING_CHAIN_REDIS_6379} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_REDIS_6379} -j DROP\n"
    );
    assert!(has_external_drop_for_port(2375, &dedicated_rules, ""));
    assert!(has_external_drop_for_port(6379, &dedicated_rules, ""));

    // 4. Step 1 failure fails fast without executing Step 2/3!
    let fail_iptables = write_temp_script(dir.path(), "fail-iptables", "exit 1", "exit /b 1");
    let fail_paths = HardeningPaths {
        iptables_bin: fail_iptables.to_string_lossy().into_owned(),
        ..paths
    };
    let fail_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req,
        false,
        true,
        true,
        &fail_paths,
    )
    .await;
    match fail_resp {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(!rep.firewall_safe_active);
            assert!(!rep.docker_tcp_2375_closed);
            assert!(!rep.redis_6379_restricted);
            assert_eq!(rep.steps.len(), 1, "must fail fast on Step 1 error");
        }
        other => panic!("expected fail-fast HostSecurityHardeningResult, got {other:?}"),
    }
}

#[tokio::test]
async fn review_p1_p2_etcd_orphan_recovery_same_second_uniqueness_and_bbolt_info_guard() {
    // 1. Benign startup/info log line mentioning bare "bbolt" MUST NOT false-positive as corruption!
    assert!(!is_etcd_bbolt_corruption_line(
        "2026-12-15T10:00:00Z stdout F {\"level\":\"info\",\"msg\":\"opened bbolt backend\"}"
    ));
    assert!(is_etcd_bbolt_corruption_line(
        "panic: freepages: failed to get all reachable pages (multiple references)"
    ));

    // 2. Startup orphan recovery restores `quarantine/etcd.yaml.paused` when `manifests/etcd.yaml` is missing.
    let dir = TempDirGuard::new("s10_etcd_orphan");
    let manifests = dir.path().join("manifests");
    let quarantine = dir.path().join("quarantine");
    let etcd_data = dir.path().join("etcd-data");
    let pod_logs = dir.path().join("pods");
    let pki = dir.path().join("pki");
    let cni = dir.path().join("cni");
    for d in [&manifests, &quarantine, &etcd_data, &pod_logs, &pki, &cni] {
        fs::create_dir_all(d).unwrap();
    }
    let manifest_body = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: etcd\n";
    fs::write(quarantine.join("etcd.yaml.paused"), manifest_body).unwrap();
    assert!(!manifests.join("etcd.yaml").exists());

    assert!(recover_orphaned_etcd_manifest(&manifests, &quarantine).unwrap());
    assert_eq!(
        fs::read_to_string(manifests.join("etcd.yaml")).unwrap(),
        manifest_body
    );
    assert!(!quarantine.join("etcd.yaml.paused").exists());
    // Idempotent second call is a clean no-op.
    assert!(!recover_orphaned_etcd_manifest(&manifests, &quarantine).unwrap());

    // 3. Back-to-back RepairEtcdDataDir calls inside the same UTC second create distinct UUID-suffixed
    // forensic quarantine directories with zero EEXIST collision (and recover orphaned paused manifest too!).
    let etcd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let etcd_addr = etcd_listener.local_addr().unwrap();
    fs::create_dir_all(etcd_data.join("member/snap")).unwrap();
    fs::write(etcd_data.join("member/snap/db"), b"bbolt-sample").unwrap();

    // Simulate a crash leaving `etcd.yaml.paused` right before calling `execute_repair_etcd_data_dir`.
    fs::rename(
        manifests.join("etcd.yaml"),
        quarantine.join("etcd.yaml.paused"),
    )
    .unwrap();
    let missing_bin = dir.path().join("no-bin").to_string_lossy().into_owned();
    let paths = EtcdRepairPaths {
        manifests_dir: manifests.clone(),
        etcd_data_dir: etcd_data.clone(),
        quarantine_dir: quarantine.clone(),
        pod_logs_dir: pod_logs,
        pki_dir: pki,
        cni_dir: cni,
        admin_kubeconfig_path: dir.path().join("admin.conf"),
        etcd_probe_addr: etcd_addr,
        apiserver_probe_addr: etcd_addr,
        pause_wait: Duration::ZERO,
        tier2_pause_wait: Duration::ZERO,
        tier1_probe_budget: Duration::from_millis(200),
        tier2_probe_budget: Duration::from_millis(200),
        probe_interval: Duration::from_millis(20),
        ctr_bin: missing_bin.clone(),
        kubeadm_bin: missing_bin.clone(),
        systemctl_bin: missing_bin.clone(),
        cilium_bin: missing_bin.clone(),
        helm_bin: missing_bin,
    };

    let r1 = execute_repair_etcd_data_dir(&paths, false).await;
    assert!(
        r1.is_ok(),
        "first repair (from orphaned paused manifest) failed: {r1:?}"
    );
    let r2 = execute_repair_etcd_data_dir(&paths, false).await;
    assert!(
        r2.is_ok(),
        "back-to-back second repair within same second failed: {r2:?}"
    );
    assert!(manifests.join("etcd.yaml").exists());

    let forensic_dirs: Vec<_> = fs::read_dir(&quarantine)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("etcd-corrupt-"))
        .collect();
    assert_eq!(
        forensic_dirs.len(),
        2,
        "back-to-back calls must create 2 unique UUID-suffixed forensic dirs"
    );
    drop(etcd_listener);
}
