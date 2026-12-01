#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod backups_e2e_support;
mod pg_test_helpers;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use backups_e2e_support::{
    TempDirGuard, spawn_current_thread_agent, spawn_split_s3_mock, wait_connected,
};
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, PolicyId,
    SecretRefName, WorkspaceId,
};
use control_plane::backups::verify::{
    S3AuditorClient, S3AuditorConfig, verify_s3_artifact_with_client,
};
use control_plane::build_router;
use control_plane::inventory::RuntimeKind;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[tokio::test]
async fn live_current_thread_tunnel_s3_backup_verify_and_presigned_restore() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (s3_addr, s3_store, s3_cancel) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");

    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("ct-e2e-{ws}"), None).await?;
            let (node_id, token) =
                create_test_node(&app_pool, ws, "ct-edge-01", RuntimeKind::Docker, false).await?;

            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let hub = Arc::clone(&state.tunnel_hub);
            let shutdown = state.shutdown.clone();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let srv_stop = shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    build_router(state)
                        .into_make_service_with_connect_info::<std::net::SocketAddr>(),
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
                        bwlimit_kbps: None,
                        timeout_secs: None,
                        driver_options: Default::default(),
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
                        bwlimit_kbps: None,
                        timeout_secs: None,
                        driver_options: Default::default(),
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
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![]),
    )
    .await;
}
