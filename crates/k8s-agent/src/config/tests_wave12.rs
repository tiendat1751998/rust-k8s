#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use common::{
    NodeId, P256SigningKey, WorkspaceId, format_enroll_spiffe_uri, generate_agent_csr,
    generate_ca_cert, sign_agent_leaf_cert, verify_agent_csr,
};
use secrecy::ExposeSecret;

use super::AgentConfig;

#[test]
fn accepts_enroll_token_without_auth_token_and_defaults_allowlists_empty() {
    let ws = WorkspaceId::new_v4();
    let enroll = format!("k8se_{ws}_{}", "b".repeat(64));
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_ENROLL_TOKEN", enroll.as_str()),
        ("AGENT_HOSTNAME", "edge-enroll-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .expect("enroll token alone must configure agent");

    assert!(cfg.auth_token().is_none());
    assert_eq!(
        cfg.enroll_token.as_ref().map(ExposeSecret::expose_secret),
        Some(enroll.as_str())
    );
    assert_eq!(cfg.workspace_id, ws);
    assert!(cfg.allowed_volume_roots.is_empty());
    assert!(cfg.allowed_local_nfs_roots.is_empty());
    assert!(cfg.allowed_systemd_units.is_empty());

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(&enroll));
}

#[test]
fn recovers_workspace_from_persisted_mtls_cert_without_tokens() {
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();
    let dir = tempfile_dir("cfg_cert_recover");
    let ca = generate_ca_cert("test-ca", 30).unwrap();
    let key = P256SigningKey::generate().unwrap();
    let uri = format_enroll_spiffe_uri(ws, "edge-node").unwrap();
    let csr = generate_agent_csr(&key, "edge-node", &uri).unwrap();
    let verified = verify_agent_csr(&csr).unwrap();
    let (leaf_pem, _) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 30).unwrap();

    std::fs::write(dir.join("client.crt"), leaf_pem).unwrap();
    std::fs::write(
        dir.join("client.key"),
        key.to_pkcs8_pem().unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::write(dir.join("ca.crt"), ca.cert_pem).unwrap();

    let dir_str = dir.to_string_lossy().into_owned();
    let ca_str = dir.join("ca.crt").to_string_lossy().into_owned();
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_MTLS_CERT_DIR", dir_str.as_str()),
        ("AGENT_CA_CERT_PATH", ca_str.as_str()),
        ("AGENT_HOSTNAME", "edge-node"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .expect("persisted client.crt + client.key must configure agent");

    assert_eq!(cfg.workspace_id, ws);
    assert!(cfg.auth_token().is_none());
    assert!(cfg.enroll_token.is_none());
    assert_eq!(cfg.mtls_cert_dir, dir);
    assert_eq!(cfg.ca_cert_path, Some(dir.join("ca.crt")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fails_fast_when_auth_enroll_and_cert_are_all_missing_or_mismatch() {
    let missing_dir = tempfile_dir("cfg_missing_cert");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let err = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_MTLS_CERT_DIR", missing_str.as_str()),
        ("AGENT_HOSTNAME", "edge-node"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap_err();
    assert!(err.to_string().contains("AGENT_AUTH_TOKEN"));

    let ws1 = WorkspaceId::new_v4();
    let ws2 = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws1}_secretvalue");
    let enroll = format!("k8se_{ws2}_{}", "a".repeat(64));
    let mismatch = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_ENROLL_TOKEN", enroll.as_str()),
        ("AGENT_HOSTNAME", "edge-node"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap_err();
    assert!(mismatch.to_string().contains("workspace"));
}

#[test]
fn parses_allowlists_and_all_aws_credential_env_vars_and_redacts_secrets() {
    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_secretvalue");
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_HOSTNAME", "edge-aws-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_VOLUME_ROOTS", "/srv/volumes, /var/lib/data"),
        ("AGENT_ALLOWED_LOCAL_NFS_ROOTS", "/mnt/backups"),
        ("AGENT_ALLOWED_SYSTEMD_UNITS", "nginx.service, postgres"),
        ("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.token"),
        ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/backup"),
        (
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "http://169.254.170.23/v1/credentials",
        ),
        (
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "/var/run/secrets/eks-pod-identity",
        ),
        ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "pod-identity-secret"),
        (
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "/v2/credentials/abc",
        ),
        ("AWS_SESSION_TOKEN", "sts-session-secret"),
        ("AWS_EC2_METADATA_DISABLED", "true"),
        ("AWS_REGION", "ap-southeast-1"),
    ])
    .expect("allowlists and AWS env vars must parse");

    assert_eq!(
        cfg.allowed_volume_roots,
        vec![
            PathBuf::from("/srv/volumes"),
            PathBuf::from("/var/lib/data")
        ]
    );
    assert_eq!(
        cfg.allowed_local_nfs_roots,
        vec![PathBuf::from("/mnt/backups")]
    );
    assert_eq!(
        cfg.allowed_systemd_units,
        vec!["nginx.service".to_string(), "postgres".to_string()]
    );
    assert_eq!(
        cfg.aws_creds.web_identity_token_file,
        Some(PathBuf::from("/var/run/secrets/eks.token"))
    );
    assert_eq!(
        cfg.aws_creds.role_arn.as_deref(),
        Some("arn:aws:iam::123456789012:role/backup")
    );
    assert!(cfg.aws_creds.ec2_metadata_disabled);
    assert_eq!(cfg.aws_creds.region.as_deref(), Some("ap-southeast-1"));
    assert_eq!(
        cfg.aws_creds.expose_session_token(),
        Some("sts-session-secret")
    );
    assert_eq!(
        cfg.aws_creds.expose_container_auth_token(),
        Some("pod-identity-secret")
    );

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("pod-identity-secret"));
    assert!(!dbg.contains("sts-session-secret"));

    // Invalid systemd unit names must fail fast.
    let bad = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_HOSTNAME", "edge-aws-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_SYSTEMD_UNITS", "../evil.service"),
    ])
    .unwrap_err();
    assert!(bad.to_string().contains("SYSTEMD"));
}

fn tempfile_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
