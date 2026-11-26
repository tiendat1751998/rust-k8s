#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod backups_e2e_support;

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use backups_e2e_support::{
    TempDirGuard, spawn_current_thread_agent, spawn_split_s3_mock, wait_connected,
};
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, NodeId, PolicyId,
    SecretRefName, WorkspaceId,
};
use control_plane::backups::verify::{
    S3AuditorClient, S3AuditorConfig, verify_s3_artifact_with_client,
};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind,
};
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{AppState, EphemeralTokenStore, TunnelHub, build_router};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[tokio::test]
async fn live_current_thread_tunnel_s3_backup_verify_and_presigned_restore() {
    let (s3_addr, s3_store, s3_cancel) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");

    let mem_store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    mem_store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: "ct-edge-01".into(),
        runtime_kind: RuntimeKind::Docker,
        agent_token_hash: hex::encode(Sha256::digest(token.as_bytes())),
        agent_version: None,
        os_arch: None,
        status: NodeStatus::Offline,
        host_shell_enabled: false,
        host_shell_approved: false,
        last_heartbeat_at: None,
        checked_at: None,
        metadata: json!({}),
    });

    let cfg = Arc::new(
        AppConfig::from_vars([
            ("DATABASE_URL", "postgres://app_user:sec@127.0.0.1:1/k8s"),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap(),
    );
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:sec@127.0.0.1:1/k8s")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(16);
    let hub = Arc::new(TunnelHub::new_in_memory(
        mem_store,
        HeartbeatTiming::default(),
    ));
    let shutdown = CancellationToken::new();
    let state = AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: Arc::clone(&hub),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: shutdown.clone(),
        replica_id: uuid::Uuid::new_v4(),
        draining: Arc::new(AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = listener.local_addr().unwrap();
    let srv_stop = shutdown.child_token();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(srv_stop.cancelled_owned())
        .await;
    });

    let agent_thread = spawn_current_thread_agent(
        format!("ws://{cp_addr}/api/v1/agents/tunnel"),
        token,
        "ct-edge-01".into(),
        s3_ep.clone(),
        shutdown.child_token(),
    );
    wait_connected(&hub, ws, node_id).await;

    let tmp = TempDirGuard::new("k8s-ct-e2e");
    let src_dir = tmp.0.join("src");
    let restore_dir = tmp.0.join("restored");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("payload.bin"), vec![0xA7u8; 190_000]).unwrap();

    let mut raw_priv = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_priv.as_mut());
    let pub_bytes = *PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes();
    let pub_hex = hex::encode(pub_bytes);
    let priv_hex = Zeroizing::new(hex::encode(*raw_priv));

    let source_run_id = BackupRunId::new_v4();
    let restore_run_id = BackupRunId::new_v4();
    let backup_resp = hub
        .dispatch_rpc_in_workspace(
            ws,
            node_id,
            AgentCommand::RunBackup {
                run_id: source_run_id,
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::VolumeDir,
                target_path_or_db: src_dir.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL_REF").unwrap(),
                x25519_public_key: pub_hex,
                dest_kind: BackupDestKind::S3Worm,
                dest_uri: "s3://worm-bucket/ct".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let AgentResponse::BackupManifest(manifest) = backup_resp else {
        panic!("expected BackupManifest, got {backup_resp:?}");
    };

    let auditor = S3AuditorClient::new(S3AuditorConfig {
        endpoint_url: Some(s3_ep),
        region: "us-east-1".into(),
        access_key_id: SecretString::from("AKIAREADONLYAUDITOR1"),
        secret_access_key: SecretString::from("read-only-secret"),
        allow_insecure_http_for_tests: true,
    })
    .unwrap();
    verify_s3_artifact_with_client(
        &auditor,
        &manifest.artifact_uri,
        &manifest.sha256_manifest,
        &pub_bytes,
    )
    .await
    .unwrap();

    let presigned = auditor
        .presign_get_url(&manifest.artifact_uri, 300)
        .unwrap();
    let restore_resp = hub
        .dispatch_rpc_in_workspace(
            ws,
            node_id,
            AgentCommand::RunRestore {
                run_id: restore_run_id,
                source_run_id,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: restore_dir.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL_REF").unwrap(),
                dest_kind: BackupDestKind::S3Worm,
                artifact_uri: manifest.artifact_uri,
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex.to_string()),
                presigned_get_url: Some(presigned),
                expected_sha256_manifest: Some(manifest.sha256_manifest.clone()),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert!(matches!(restore_resp, AgentResponse::CommandOk { .. }));
    assert_eq!(s3_store.presigned_gets.load(Ordering::Relaxed), 1);
    assert_eq!(
        fs::read(restore_dir.join("payload.bin")).unwrap(),
        vec![0xA7u8; 190_000]
    );

    shutdown.cancel();
    s3_cancel.cancel();
    let _ = agent_thread.join();
}
