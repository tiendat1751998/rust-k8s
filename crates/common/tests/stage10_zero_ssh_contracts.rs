#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 10 Wave 10.0 — Pure-Rust Ed25519/X25519 Lease & RPC Auth Envelopes, Sealed Vault Secrets,
//! `AgentCommand` Deduplication Parity, `SecretRefName` Vault Support, Host Security Hardening,
//! Etcd Corrupt Recovery, and Host-Local Kubeconfig Wire Contracts.

use std::collections::BTreeMap;

use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, CapabilityLeaseClaims,
    HardeningStepOutcome, HostSecurityHardeningReport, HostSecurityHardeningRequest,
    K8sApiProxyRequest, K8sNodeHealthSnapshot, K8sRemediationAction, MAX_NODE_LEASE_TTL_MS,
    MAX_SIGNED_RPC_AUTH_TTL_MS, NodeDiscoveredCapabilities, NodeId, NodeLeaseCapability,
    NodeLeaseMode, RpcAuthClaims, RpcRequest, RpcResponse, SealedSecretEnvelope, SecretRefName,
    StaticPodDiagnostic, TunnelFrame, TunnelHeartbeat, WorkspaceId, compute_rpc_cmd_digest,
    is_local_https_k8s_endpoint, seal_secret_for_agent, sign_capability_lease, sign_rpc_auth,
    unseal_secret_for_agent, verify_capability_lease, verify_rpc_auth,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use secrecy::SecretString;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

#[test]
fn capability_lease_sign_verify_canonical_order_and_tamper_rejection() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let other_key = SigningKey::generate(&mut OsRng).verifying_key();
    let ws = WorkspaceId::new_v4();
    let other_ws = WorkspaceId::new_v4();
    let node_a = NodeId::new_v4();
    let node_b = NodeId::new_v4();
    let lease_id = Uuid::new_v4();

    // Unsorted with duplicates must normalize to deterministic sorted deduplicated capabilities.
    let claims = CapabilityLeaseClaims {
        lease_id,
        workspace_id: ws,
        node_id: node_a,
        capabilities: vec![
            NodeLeaseCapability::SysctlWrite,
            NodeLeaseCapability::EtcdSnapshot,
            NodeLeaseCapability::SysctlWrite,
            NodeLeaseCapability::K8sControlPlaneRescue,
        ],
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_000_900_000,
        lease_seq: 7,
    };
    let signed = sign_capability_lease(&signing_key, &claims).expect("sign lease");
    assert_eq!(
        signed.capabilities,
        vec![
            NodeLeaseCapability::EtcdSnapshot,
            NodeLeaseCapability::K8sControlPlaneRescue,
            NodeLeaseCapability::SysctlWrite,
        ]
    );
    assert_eq!(signed.cp_ed25519_sig_hex.len(), 128);
    assert!(signed.has_capability(NodeLeaseCapability::SysctlWrite));
    assert!(!signed.has_capability(NodeLeaseCapability::HostPty));

    // Valid at midpoint
    verify_capability_lease(&verifying_key, &signed, ws, node_a, 1_700_000_500_000)
        .expect("valid lease must verify");

    // Wrong verifying key fails closed
    assert!(verify_capability_lease(&other_key, &signed, ws, node_a, 1_700_000_500_000).is_err());

    // Wrong workspace_id fails closed (cross-workspace replay blocked)
    assert!(
        verify_capability_lease(&verifying_key, &signed, other_ws, node_a, 1_700_000_500_000)
            .is_err()
    );

    // Wrong node_id fails closed (cross-node replay blocked)
    assert!(
        verify_capability_lease(&verifying_key, &signed, ws, node_b, 1_700_000_500_000).is_err()
    );

    // Expired at exact expires_at_ms fails closed
    assert!(
        verify_capability_lease(&verifying_key, &signed, ws, node_a, 1_700_000_900_000).is_err()
    );

    // Tampered capability list fails closed
    let mut tampered_cap = signed.clone();
    tampered_cap.capabilities.push(NodeLeaseCapability::HostPty);
    assert!(
        verify_capability_lease(&verifying_key, &tampered_cap, ws, node_a, 1_700_000_500_000)
            .is_err()
    );

    // Unsorted or duplicate capabilities on wire fail closed (wire malleability blocked)
    let mut unsorted_cap = signed.clone();
    unsorted_cap.capabilities.reverse();
    assert!(unsorted_cap.validate_structure().is_err());
    assert!(
        verify_capability_lease(&verifying_key, &unsorted_cap, ws, node_a, 1_700_000_500_000)
            .is_err()
    );
    let mut dup_cap = signed.clone();
    dup_cap.capabilities = vec![
        NodeLeaseCapability::EtcdSnapshot,
        NodeLeaseCapability::EtcdSnapshot,
    ];
    assert!(dup_cap.validate_structure().is_err());
    assert!(
        verify_capability_lease(&verifying_key, &dup_cap, ws, node_a, 1_700_000_500_000).is_err()
    );

    // Uppercase or whitespace-padded signature hex rejected fail-closed
    let mut upper_sig = signed.clone();
    upper_sig.cp_ed25519_sig_hex = upper_sig.cp_ed25519_sig_hex.to_ascii_uppercase();
    assert!(upper_sig.validate_structure().is_err());
    let mut padded_sig = signed.clone();
    padded_sig.cp_ed25519_sig_hex = format!(" {}", padded_sig.cp_ed25519_sig_hex);
    assert!(padded_sig.validate_structure().is_err());

    // Tampered lease_seq fails closed
    let mut tampered_seq = signed.clone();
    tampered_seq.lease_seq = 8;
    assert!(
        verify_capability_lease(&verifying_key, &tampered_seq, ws, node_a, 1_700_000_500_000)
            .is_err()
    );

    // Empty capability list rejected at sign time
    let empty_claims = CapabilityLeaseClaims {
        capabilities: Vec::new(),
        ..claims.clone()
    };
    assert!(sign_capability_lease(&signing_key, &empty_claims).is_err());

    // Invalid bounds: expires <= issued, zero/negative issued_at_ms, > MAX_NODE_LEASE_TTL_MS, and i64::MAX overflow
    for (issued, expires) in [
        (claims.issued_at_ms, claims.issued_at_ms),
        (0, 1_000),
        (-5_000, 1_000),
        (
            claims.issued_at_ms,
            claims.issued_at_ms + MAX_NODE_LEASE_TTL_MS + 1,
        ),
        (claims.issued_at_ms, i64::MAX),
    ] {
        let bad = CapabilityLeaseClaims {
            issued_at_ms: issued,
            expires_at_ms: expires,
            ..claims.clone()
        };
        assert!(
            sign_capability_lease(&signing_key, &bad).is_err(),
            "expected sign_capability_lease rejection for issued={issued}, expires={expires}"
        );
    }
    // Exact MAX_NODE_LEASE_TTL_MS boundary succeeds
    let max_ttl_claims = CapabilityLeaseClaims {
        expires_at_ms: claims.issued_at_ms + MAX_NODE_LEASE_TTL_MS,
        ..claims.clone()
    };
    assert!(sign_capability_lease(&signing_key, &max_ttl_claims).is_ok());

    // Mode enum string parity
    assert_eq!(NodeLeaseMode::Jit.as_str(), "jit");
    assert_eq!(
        NodeLeaseMode::WorkspaceManaged.as_str(),
        "workspace_managed"
    );
    assert_eq!("jit".parse::<NodeLeaseMode>().unwrap(), NodeLeaseMode::Jit);
    assert_eq!(
        "workspace_managed".parse::<NodeLeaseMode>().unwrap(),
        NodeLeaseMode::WorkspaceManaged
    );
}

#[test]
fn sealed_secret_envelope_roundtrip_and_aad_binding() {
    let agent_secret = StaticSecret::random_from_rng(OsRng);
    let agent_pub_hex = hex::encode(PublicKey::from(&agent_secret).as_bytes());
    let wrong_agent_secret = StaticSecret::random_from_rng(OsRng);
    let node_a = NodeId::new_v4();
    let node_b = NodeId::new_v4();
    let vault_id = Uuid::new_v4();
    let secret_ref = format!("vault:{vault_id}");
    let other_ref = format!("vault:{}", Uuid::new_v4());
    let synthetic_val = format!("{}demo_secret_payload", concat!("syn_", "vault_"));

    let env = seal_secret_for_agent(&agent_pub_hex, node_a, &secret_ref, &synthetic_val)
        .expect("seal secret");
    assert_eq!(env.ephemeral_x25519_pub_hex.len(), 64);
    assert_eq!(env.nonce_hex.len(), 24);
    assert!(!env.ciphertext_b64.is_empty());

    // Debug output must not dump ciphertext or plaintext
    let dbg = format!("{env:?}");
    assert!(!dbg.contains(&synthetic_val));
    assert!(!dbg.contains(&env.ciphertext_b64));

    // Unseal with matching key + node_id + secret_ref succeeds
    let opened =
        unseal_secret_for_agent(&agent_secret, node_a, &secret_ref, &env).expect("unseal secret");
    assert_eq!(opened.as_str(), synthetic_val);

    // Wrong agent private key fails
    assert!(unseal_secret_for_agent(&wrong_agent_secret, node_a, &secret_ref, &env).is_err());

    // Cross-node AAD replay fails
    assert!(unseal_secret_for_agent(&agent_secret, node_b, &secret_ref, &env).is_err());

    // Cross-secret-ref AAD replay fails
    assert!(unseal_secret_for_agent(&agent_secret, node_a, &other_ref, &env).is_err());

    // 1-char ciphertext tamper fails
    let mut tampered = env.clone();
    let replacement = if tampered.ciphertext_b64.starts_with('A') {
        'B'
    } else {
        'A'
    };
    tampered
        .ciphertext_b64
        .replace_range(0..1, &replacement.to_string());
    assert!(unseal_secret_for_agent(&agent_secret, node_a, &secret_ref, &tampered).is_err());

    // Low-order all-zero public key rejected fail-closed
    assert!(seal_secret_for_agent(&"00".repeat(32), node_a, &secret_ref, &synthetic_val).is_err());

    // Uppercase and whitespace-padded hex rejected fail-closed on seal & unseal
    assert!(
        seal_secret_for_agent(
            &agent_pub_hex.to_ascii_uppercase(),
            node_a,
            &secret_ref,
            &synthetic_val
        )
        .is_err()
    );
    assert!(
        seal_secret_for_agent(
            &format!(" {agent_pub_hex}"),
            node_a,
            &secret_ref,
            &synthetic_val
        )
        .is_err()
    );
    let mut upper_nonce = env.clone();
    upper_nonce.nonce_hex = upper_nonce.nonce_hex.to_ascii_uppercase();
    assert!(unseal_secret_for_agent(&agent_secret, node_a, &secret_ref, &upper_nonce).is_err());
    let mut padded_eph = env;
    padded_eph.ephemeral_x25519_pub_hex = format!("{} ", padded_eph.ephemeral_x25519_pub_hex);
    assert!(unseal_secret_for_agent(&agent_secret, node_a, &secret_ref, &padded_eph).is_err());
}

#[test]
fn signed_rpc_auth_binds_cmd_lease_and_sealed_secrets_across_tunnel_frame() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let agent_secret = StaticSecret::random_from_rng(OsRng);
    let agent_pub_hex = hex::encode(PublicKey::from(&agent_secret).as_bytes());
    let ws = WorkspaceId::new_v4();
    let other_ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let other_node_id = NodeId::new_v4();

    let cmd = AgentCommand::ApplyHostSecurityHardening(HostSecurityHardeningRequest {
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        ..Default::default()
    });
    let (cmd_kind, cmd_sha256) = compute_rpc_cmd_digest(&cmd).expect("compute cmd digest");
    assert_eq!(cmd_kind, "apply_host_security_hardening");
    assert_eq!(cmd_sha256.len(), 64);

    let lease = sign_capability_lease(
        &signing_key,
        &CapabilityLeaseClaims {
            lease_id: Uuid::new_v4(),
            workspace_id: ws,
            node_id,
            capabilities: vec![NodeLeaseCapability::FirewallAndHardening],
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_600_000,
            lease_seq: 1,
        },
    )
    .expect("sign lease");

    let secret_ref = format!("vault:{}", Uuid::new_v4());
    let sealed = seal_secret_for_agent(
        &agent_pub_hex,
        node_id,
        &secret_ref,
        &format!("{}val", concat!("syn_", "token_")),
    )
    .expect("seal secret");
    let mut sealed_secrets = BTreeMap::new();
    sealed_secrets.insert(secret_ref.clone(), sealed);

    let auth = sign_rpc_auth(
        &signing_key,
        RpcAuthClaims {
            workspace_id: ws,
            node_id,
            issued_at_ms: 1_700_000_010_000,
            expires_at_ms: 1_700_000_070_000,
            rpc_seq: 42,
            cmd_kind: cmd_kind.clone(),
            cmd_sha256: cmd_sha256.clone(),
            lease: Some(lease.clone()),
            sealed_secrets: sealed_secrets.clone(),
        },
    )
    .expect("sign rpc auth");

    let req = RpcRequest {
        id: Uuid::new_v4(),
        cmd: cmd.clone(),
        auth: Some(auth),
    };
    let frame = TunnelFrame::encode_rpc_request(&req).expect("encode signed rpc");
    let wire = frame.encode().expect("encode tunnel frame");
    let decoded = TunnelFrame::decode(&wire)
        .expect("decode tunnel frame")
        .decode_rpc_request()
        .expect("decode signed rpc");

    let (rx_kind, rx_sha) = compute_rpc_cmd_digest(&decoded.cmd).expect("rx digest");
    let rx_auth = decoded.auth.as_ref().expect("auth preserved on wire");
    verify_rpc_auth(
        &verifying_key,
        rx_auth,
        ws,
        node_id,
        &rx_kind,
        &rx_sha,
        1_700_000_020_000,
    )
    .expect("signed rpc must verify");

    // Cross-workspace replay fails closed
    assert!(
        verify_rpc_auth(
            &verifying_key,
            rx_auth,
            other_ws,
            node_id,
            &rx_kind,
            &rx_sha,
            1_700_000_020_000,
        )
        .is_err()
    );

    // Cross-node replay fails closed
    assert!(
        verify_rpc_auth(
            &verifying_key,
            rx_auth,
            ws,
            other_node_id,
            &rx_kind,
            &rx_sha,
            1_700_000_020_000,
        )
        .is_err()
    );

    // Mismatched lease workspace_id or node_id rejected at sign time
    let wrong_ws_lease = sign_capability_lease(
        &signing_key,
        &CapabilityLeaseClaims {
            lease_id: Uuid::new_v4(),
            workspace_id: other_ws,
            node_id,
            capabilities: vec![NodeLeaseCapability::FirewallAndHardening],
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_600_000,
            lease_seq: 2,
        },
    )
    .expect("sign other_ws lease");
    assert!(
        sign_rpc_auth(
            &signing_key,
            RpcAuthClaims {
                workspace_id: ws,
                node_id,
                issued_at_ms: 1_700_000_010_000,
                expires_at_ms: 1_700_000_070_000,
                rpc_seq: 43,
                cmd_kind: cmd_kind.clone(),
                cmd_sha256: cmd_sha256.clone(),
                lease: Some(wrong_ws_lease.clone()),
                sealed_secrets: BTreeMap::new(),
            },
        )
        .is_err()
    );

    // Mismatched lease workspace_id rejected at verify/validate time too
    let mut swapped_lease_auth = rx_auth.clone();
    swapped_lease_auth.lease = Some(wrong_ws_lease);
    assert!(swapped_lease_auth.validate_structure().is_err());
    assert!(
        verify_rpc_auth(
            &verifying_key,
            &swapped_lease_auth,
            ws,
            node_id,
            &rx_kind,
            &rx_sha,
            1_700_000_020_000,
        )
        .is_err()
    );

    // Negative/zero issued_at_ms, > MAX_SIGNED_RPC_AUTH_TTL_MS, uppercase/padded cmd_sha256 rejected
    for (issued, expires) in [
        (0, 60_000),
        (-100, 60_000),
        (
            1_700_000_010_000,
            1_700_000_010_000 + MAX_SIGNED_RPC_AUTH_TTL_MS + 1,
        ),
        (1_700_000_010_000, i64::MAX),
    ] {
        assert!(
            sign_rpc_auth(
                &signing_key,
                RpcAuthClaims {
                    workspace_id: ws,
                    node_id,
                    issued_at_ms: issued,
                    expires_at_ms: expires,
                    rpc_seq: 44,
                    cmd_kind: cmd_kind.clone(),
                    cmd_sha256: cmd_sha256.clone(),
                    lease: None,
                    sealed_secrets: BTreeMap::new(),
                },
            )
            .is_err(),
            "expected sign_rpc_auth rejection for issued={issued}, expires={expires}"
        );
    }
    // Exact MAX_SIGNED_RPC_AUTH_TTL_MS boundary succeeds
    assert!(
        sign_rpc_auth(
            &signing_key,
            RpcAuthClaims {
                workspace_id: ws,
                node_id,
                issued_at_ms: 1_700_000_010_000,
                expires_at_ms: 1_700_000_010_000 + MAX_SIGNED_RPC_AUTH_TTL_MS,
                rpc_seq: 45,
                cmd_kind: cmd_kind.clone(),
                cmd_sha256: cmd_sha256.clone(),
                lease: Some(lease),
                sealed_secrets,
            },
        )
        .is_ok()
    );
    // Uppercase or whitespace-padded cmd_sha256 rejected fail-closed
    for bad_sha in [
        cmd_sha256.to_ascii_uppercase(),
        format!(" {cmd_sha256}"),
        format!("{cmd_sha256} "),
    ] {
        assert!(
            sign_rpc_auth(
                &signing_key,
                RpcAuthClaims {
                    workspace_id: ws,
                    node_id,
                    issued_at_ms: 1_700_000_010_000,
                    expires_at_ms: 1_700_000_070_000,
                    rpc_seq: 46,
                    cmd_kind: cmd_kind.clone(),
                    cmd_sha256: bad_sha,
                    lease: None,
                    sealed_secrets: BTreeMap::new(),
                },
            )
            .is_err()
        );
    }

    // Command digest mismatch fails closed
    assert!(
        verify_rpc_auth(
            &verifying_key,
            rx_auth,
            ws,
            node_id,
            &rx_kind,
            &"f".repeat(64),
            1_700_000_020_000,
        )
        .is_err()
    );

    // Tampered sealed_secrets fails closed
    let mut tampered_secrets = rx_auth.clone();
    tampered_secrets.sealed_secrets.insert(
        format!("vault:{}", Uuid::new_v4()),
        SealedSecretEnvelope {
            ephemeral_x25519_pub_hex: "11".repeat(32),
            nonce_hex: "22".repeat(12),
            ciphertext_b64: "AAAA".to_owned(),
        },
    );
    assert!(
        verify_rpc_auth(
            &verifying_key,
            &tampered_secrets,
            ws,
            node_id,
            &rx_kind,
            &rx_sha,
            1_700_000_020_000,
        )
        .is_err()
    );

    // Expired embedded lease fails closed even if outer RPC TTL is still active
    assert!(
        verify_rpc_auth(
            &verifying_key,
            rx_auth,
            ws,
            node_id,
            &rx_kind,
            &rx_sha,
            1_700_000_700_000,
        )
        .is_err()
    );
}

#[test]
fn secret_ref_name_accepts_env_and_canonical_lowercase_vault_uuid() {
    let env_ref = SecretRefName::parse("env:PG_BACKUP_DSN_1").expect("env ref valid");
    assert_eq!(env_ref.env_key(), Some("PG_BACKUP_DSN_1"));
    assert_eq!(env_ref.env_var_name(), "PG_BACKUP_DSN_1");
    assert_eq!(env_ref.vault_secret_id(), None);

    let uid = Uuid::new_v4();
    let vault_str = format!("vault:{uid}");
    let vault_ref = SecretRefName::parse(&vault_str).expect("vault ref valid");
    assert_eq!(vault_ref.vault_secret_id(), Some(uid));
    assert_eq!(vault_ref.env_key(), None);
    assert_eq!(vault_ref.as_str(), vault_str);

    // Reject nil UUID, uppercase UUID, unhyphenated UUID, empty, and unknown prefix
    let nil_vault = format!("vault:{}", Uuid::nil());
    let upper_vault = format!("vault:{}", uid.to_string().to_ascii_uppercase());
    let simple_vault = format!("vault:{}", uid.simple());
    for bad in [
        "",
        "env:",
        "env:lowercase",
        "vault:",
        "vault:not-a-uuid",
        nil_vault.as_str(),
        upper_vault.as_str(),
        simple_vault.as_str(),
        "file:/etc/shadow",
    ] {
        assert!(
            SecretRefName::parse(bad).is_err(),
            "expected SecretRefName::parse to reject '{bad}'"
        );
    }
}

#[test]
fn agent_command_dedup_preserves_redaction_unknown_field_rejection_and_validation() {
    // 1. RunRestore still redacts secrets on serde_json::to_string (non-wire)
    let synthetic_priv = format!("{}key_material", concat!("syn_", "x25519_"));
    let synthetic_url = format!("https://example.com/{}", concat!("syn_", "presigned"));
    let restore = AgentCommand::RunRestore {
        run_id: BackupRunId::new_v4(),
        source_run_id: BackupRunId::new_v4(),
        driver: BackupDriver::Postgres,
        target_path_or_db: "appdb".to_owned(),
        secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
        dest_kind: BackupDestKind::S3Worm,
        artifact_uri: "s3://bkt/obj".to_owned(),
        dry_run: true,
        x25519_private_key: SecretString::from(synthetic_priv.clone()),
        presigned_get_url: Some(SecretString::from(synthetic_url.clone())),
        expected_sha256_manifest: None,
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: Default::default(),
    };
    let redacted_json = serde_json::to_string(&restore).unwrap();
    assert!(!redacted_json.contains(&synthetic_priv));
    assert!(!redacted_json.contains(&synthetic_url));
    assert!(redacted_json.contains("[REDACTED]"));

    // 2. deny_unknown_fields still rejects injected keys
    assert!(
        serde_json::from_str::<AgentCommand>(r#"{"kind":"inspect_host","unexpected":1}"#).is_err()
    );

    // 3. Deserialize runs .validate() (all-false hardening request rejected)
    assert!(
        serde_json::from_str::<AgentCommand>(
            r#"{"kind":"apply_host_security_hardening","dry_run":true}"#
        )
        .is_err()
    );

    // 4. Valid ApplyHostSecurityHardening roundtrips + HostSecurityHardeningResult validates
    let resp = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::HostSecurityHardeningResult(HostSecurityHardeningReport {
            dry_run: false,
            docker_tcp_2375_closed: true,
            redis_6379_restricted: true,
            firewall_safe_active: true,
            preserved_ports: vec!["22/tcp".to_owned(), "6443/tcp".to_owned()],
            steps: vec![HardeningStepOutcome {
                step: "close_docker_tcp_2375".to_owned(),
                status: "applied".to_owned(),
                detail: "Removed tcp://0.0.0.0:2375 from dockerd config".to_owned(),
            }],
            ..Default::default()
        }),
    };
    let frame = TunnelFrame::encode_rpc_response(&resp).expect("encode hardening resp");
    let decoded = frame.decode_rpc_response().expect("decode hardening resp");
    assert_eq!(decoded, resp);
}

#[test]
fn k8s_rescue_etcd_repair_and_host_local_kubeconfig_and_heartbeat_discovery() {
    // 1. K8sRemediationAction::RepairEtcdDataDir
    let action = K8sRemediationAction::RepairEtcdDataDir {
        allow_clean_rebootstrap_on_unrecoverable: true,
    };
    assert_eq!(action.as_str(), "repair_etcd_data_dir");
    assert_eq!(action.as_allowlist_name(), "repair_etcd_data_dir");
    assert!(action.requires_four_eyes());
    let json = serde_json::to_string(&action).unwrap();
    let parsed: K8sRemediationAction = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, action);
    // Unexpected parameter on RestartKubelet still rejected
    assert!(
        serde_json::from_str::<K8sRemediationAction>(
            r#"{"kind":"restart_kubelet","allow_clean_rebootstrap_on_unrecoverable":true}"#
        )
        .is_err()
    );

    // 2. K8sNodeHealthSnapshot with static_pod_diagnostics + etcd_corruption_detail
    let snap = K8sNodeHealthSnapshot {
        checked_at: chrono::Utc::now(),
        services: Vec::new(),
        ports: Vec::new(),
        swap_active: false,
        swap_entries: Vec::new(),
        disk_checks: Vec::new(),
        static_pods: Vec::new(),
        static_pod_diagnostics: vec![StaticPodDiagnostic {
            name: "etcd-node1".to_owned(),
            manifest_present: true,
            status: "crash_loop".to_owned(),
            last_error: Some("freelist page corrupted".to_owned()),
        }],
        etcd_corruption_detail: Some("etcd WAL checksum mismatch".to_owned()),
        crictl_available: true,
        crictl_error: None,
        pki_certs: Vec::new(),
        pki_dir_present: true,
        journal_tails: Vec::new(),
        findings: Vec::new(),
    };
    snap.validate().expect("valid extended snapshot");
    let snap_roundtrip: K8sNodeHealthSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
    assert_eq!(snap_roundtrip, snap);

    // 3. K8sApiProxyRequest with use_host_local_kubeconfig
    let local_req = K8sApiProxyRequest {
        method: "GET".to_owned(),
        path_and_query: "/api/v1/nodes".to_owned(),
        content_type: None,
        accept: Some("application/json".to_owned()),
        body_b64: None,
        api_server_url: String::new(),
        ca_pem: None,
        bearer_token: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: false,
        use_host_local_kubeconfig: true,
    };
    local_req
        .validate()
        .expect("host_local_kubeconfig with empty api_server_url must validate");

    // Any non-empty api_server_url MUST fail closed when use_host_local_kubeconfig == true
    for bad_url in [
        "   ",
        "\n",
        "https://evil.example:6443",
        "https://127.0.0.1:6443",
        "https://@127.0.0.1:6443?x=1",
    ] {
        let mut bad_url_req = local_req.clone();
        bad_url_req.api_server_url = bad_url.to_owned();
        assert!(
            bad_url_req.validate().is_err(),
            "use_host_local_kubeconfig must reject non-empty api_server_url='{bad_url}'"
        );
    }

    // Strict local HTTPS kubeconfig server helper checks (literal loopback IP only; no DNS `localhost`)
    assert!(is_local_https_k8s_endpoint("https://127.0.0.1:6443"));
    assert!(is_local_https_k8s_endpoint("https://127.0.0.1:6443/"));
    assert!(is_local_https_k8s_endpoint("https://[::1]:6443"));
    for bad_ep in [
        "",
        "   ",
        " https://127.0.0.1:6443",
        "https://127.0.0.1:6443 ",
        "https://127.0.0.1:6443\r\n",
        "https://localhost:6443",
        "https://@127.0.0.1:6443",
        "https://@127.0.0.1:6443?x=1",
        "https://user@127.0.0.1:6443",
        "https://127.0.0.1:6443?x=1",
        "https://127.0.0.1:6443#frag",
        "https://127.0.0.1:6443/api",
        "https://evil.example:6443",
        "http://127.0.0.1:6443",
    ] {
        assert!(
            !is_local_https_k8s_endpoint(bad_ep),
            "is_local_https_k8s_endpoint must reject '{bad_ep}'"
        );
    }

    // Mutually exclusive with use_in_cluster_sa
    let mut bad_both = local_req.clone();
    bad_both.use_in_cluster_sa = true;
    assert!(bad_both.validate().is_err());

    // Rejects explicit bearer_token alongside use_host_local_kubeconfig
    let mut bad_cred = local_req;
    bad_cred.bearer_token = Some(zeroize::Zeroizing::new("tok".to_owned()));
    assert!(bad_cred.validate().is_err());

    // 4. TunnelHeartbeat with agent_x25519_pubkey_hex & discovered_capabilities
    let pub_hex = hex::encode(PublicKey::from(&StaticSecret::random_from_rng(OsRng)).as_bytes());
    let hb = TunnelHeartbeat {
        agent_version: "0.1.0".to_owned(),
        os_arch: "x86_64".to_owned(),
        host_shell_enabled: false,
        dropped_logs_total: 0,
        sent_at_ms: Some(1_700_000_000_000),
        docker_available: Some(true),
        swarm_active: Some(false),
        script_runner_enabled: false,
        file_manager_enabled: false,
        sysops_enabled: true,
        health_summary: None,
        agent_x25519_pubkey_hex: Some(pub_hex),
        discovered_capabilities: Some(NodeDiscoveredCapabilities {
            k8s_control_plane: true,
            etcd_corrupt_detected: true,
            unauth_docker_tcp_2375: true,
            unprotected_redis_6379: true,
            ..Default::default()
        }),
    };
    let hb_frame = TunnelFrame::encode_heartbeat(&hb).expect("encode hb");
    let decoded_hb = hb_frame.decode_heartbeat().expect("decode hb").unwrap();
    assert_eq!(decoded_hb, hb);

    // Invalid hex pubkey rejected on encode
    let mut bad_hb = hb;
    bad_hb.agent_x25519_pubkey_hex = Some("not-64-hex".to_owned());
    assert!(TunnelFrame::encode_heartbeat(&bad_hb).is_err());
}
