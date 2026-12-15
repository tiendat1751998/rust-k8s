#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
mod pg_test_helpers;

use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::put;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{TerminalStreamFrame, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole, WsScope};
use control_plane::config::AppConfig;
use control_plane::db::{begin_workspace_tx, verify_workspace_audit_chain};
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::pty_proxy::pty_stream_router_with_timeout;
use control_plane::{build_router, build_router_with};
use flate2::read::GzDecoder;
use futures_util::SinkExt;
use host_docker_helpers::{
    agent_cfg, await_ws_close, connect_ws_with_ticket, mk_ticket, pty_echo_stdin_bytes,
    pty_test_shell_spec, spawn_agent, wait_agent_online,
};
use k8s_agent::dispatcher::AgentDispatcher;
use k8s_agent::docker_ops::DockerOps;
use pg_test_helpers::{
    build_real_test_state, create_test_node, live_db_urls, live_pg_pools_with_partitions,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[tokio::test]
async fn h5_pty_idle_timeout_and_asciinema_s3_worm_recording() {
    type RecordedUpload = (String, HeaderMap, Vec<u8>);
    #[derive(Clone, Default)]
    struct MockRecS3(Arc<Mutex<Vec<RecordedUpload>>>);
    async fn put_rec(
        AxumState(store): AxumState<MockRecS3>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        store
            .0
            .lock()
            .unwrap()
            .push((format!("{bucket}/{key}"), headers, body.to_vec()));
        StatusCode::OK
    }

    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;

    let s3_store = MockRecS3::default();
    let s3_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_l.local_addr().unwrap();
    let s3_stop = CancellationToken::new();
    let s3_stop2 = s3_stop.child_token();
    let s3_app = Router::new()
        .route("/{bucket}/{*key}", put(put_rec))
        .with_state(s3_store.clone());
    tokio::spawn(async move {
        let _ = axum::serve(s3_l, s3_app)
            .with_graceful_shutdown(s3_stop2.cancelled_owned())
            .await;
    });

    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("w14b-rec-{ws}"),
                Some((admin_id, &format!("w14b-rec-{ws}@example.test"))),
            )
            .await?;
            let (node_id, tok) =
                create_test_node(&app_pool, ws, "host-rec", RuntimeKind::BareMetal, true).await?;

            let mut cfg = AppConfig::from_vars([
                ("DATABASE_URL", app_url.as_str()),
                ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                (
                    "MASTER_ENCRYPTION_KEY",
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                ),
                ("APP_CORS_ORIGINS", "https://console.example.com"),
                (
                    "TERMINAL_RECORDINGS_S3_URI",
                    "s3://term-rec-bucket/cast-prefix",
                ),
                (
                    "TERMINAL_RECORDINGS_ENDPOINT_URL",
                    format!("http://{s3_addr}").as_str(),
                ),
                ("TERMINAL_RECORDINGS_REGION", "ap-southeast-1"),
                ("AWS_ACCESS_KEY_ID", "AKIATESTREC"),
                ("AWS_SECRET_ACCESS_KEY", "secret-key-for-recording-test"),
                ("AWS_SESSION_TOKEN", "sts-tok-recording"),
            ])
            .unwrap();
            cfg.terminal.idle_timeout = Duration::from_millis(350);
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

            let tunnel_srv = {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let a = l.local_addr().unwrap();
                let st = state.shutdown.child_token();
                let r = build_router(state.clone());
                tokio::spawn(async move {
                    let _ = axum::serve(l, r)
                        .with_graceful_shutdown(st.cancelled_owned())
                        .await;
                });
                a
            };
            let mut disp = AgentDispatcher::from_config_with_docker(
                &agent_cfg("host-rec", true, &tok, &state.command_verify_pubkey_hex()),
                DockerOps::unavailable(),
            );
            disp.pty_command_override = Some(pty_test_shell_spec(60));
            let agent_stop = CancellationToken::new();
            spawn_agent(
                tunnel_srv,
                tok,
                "host-rec",
                true,
                Arc::new(disp),
                agent_stop.clone(),
            )
            .await;
            wait_agent_online(&state.tunnel_hub, ws, node_id).await;

            let rest = Router::new();
            let streams = pty_stream_router_with_timeout(Duration::from_secs(30))
                .layer(Extension(WorkspaceContext {
                    workspace_id: ws,
                    role: WorkspaceRole::Admin,
                }))
                .layer(Extension(AuthUser {
                    user_id: admin_id,
                    is_superadmin: false,
                    session_id: Some(Uuid::new_v4()),
                    token_session_id: None,
                }));
            let pty_app = build_router_with(state.clone(), rest, streams);
            let pty_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let pty_addr = pty_l.local_addr().unwrap();
            let pty_stop = state.shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(pty_l, pty_app)
                    .with_graceful_shutdown(pty_stop.cancelled_owned())
                    .await;
            });

            let t = mk_ticket(
                &state,
                admin_id,
                ws,
                WsScope::Pty,
                true,
                Some(&node_id.to_string()),
            )
            .await;
            let mut pty_ws = connect_ws_with_ticket(
                format!("ws://{pty_addr}/api/v1/hosts/{node_id}/pty?workspace_id={ws}"),
                &t,
            )
            .await;
            let stdin = serde_json::to_string(&TerminalStreamFrame::Stdin {
                data_b64: B64.encode(pty_echo_stdin_bytes("rec-marker token=supersecret999")),
            })
            .unwrap();
            pty_ws.send(Message::Text(stdin.into())).await.unwrap();

            // Expect idle timeout (~350ms) to automatically close WS even though max_duration=30s
            let t0 = std::time::Instant::now();
            await_ws_close(&mut pty_ws).await;
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "idle timeout did not close WS in time"
            );

            let audits = tokio::time::timeout(Duration::from_secs(4), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let rows: Vec<(String, Value)> = sqlx::query_as(
                        "SELECT action, metadata FROM audit_events \
                         WHERE workspace_id = $1 AND action IN ('host.pty.opened', 'host.pty.closed') \
                         ORDER BY chain_seq ASC",
                    )
                    .bind(ws.as_uuid())
                    .fetch_all(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    if !s3_store.0.lock().unwrap().is_empty() && rows.len() >= 2 {
                        break rows;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();

            let (obj_key, hdrs, encrypted_body) = {
                let rec_guard = s3_store.0.lock().unwrap();
                rec_guard[0].clone()
            };
            assert!(obj_key.starts_with(&format!(
                "term-rec-bucket/cast-prefix/recordings/{ws}/host-pty/"
            )));
            assert!(
                hdrs.get("x-amz-security-token")
                    .and_then(|v| v.to_str().ok())
                    == Some("sts-tok-recording")
            );
            assert_eq!(
                hdrs.get("x-amz-object-lock-mode")
                    .and_then(|v| v.to_str().ok()),
                Some("COMPLIANCE")
            );

            let envelope: Value = serde_json::from_slice(&encrypted_body).unwrap();
            assert_eq!(envelope["version"], 1);
            assert_eq!(envelope["format"], "asciinema-v2+gzip+aes256gcm");
            let ciphertext = B64
                .decode(envelope["ciphertext_b64"].as_str().unwrap())
                .unwrap();
            let gzipped = state
                .crypto
                .decrypt(ws, "terminal_recording", &ciphertext)
                .await
                .unwrap();
            let mut cast_text = String::new();
            GzDecoder::new(gzipped.as_slice())
                .read_to_string(&mut cast_text)
                .unwrap();
            let first_line: Value =
                serde_json::from_str(cast_text.lines().next().unwrap()).unwrap();
            assert_eq!(first_line["version"], 2);
            assert!(cast_text.contains("rec-marker") && !cast_text.contains("supersecret999"));

            assert_eq!(audits[1].0, "host.pty.closed");
            assert!(
                audits[1].1["recording_uri"]
                    .as_str()
                    .unwrap()
                    .starts_with("s3://term-rec-bucket/cast-prefix/")
            );
            assert!(audits[1].1["bytes"].as_u64().unwrap() > 0);
            let mut vtx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let verified =
                verify_workspace_audit_chain(&mut vtx, state.audit_chain_key.as_bytes(), ws)
                    .await
                    .unwrap()
                    .verified;
            vtx.commit().await.unwrap();
            assert!(verified);

            agent_stop.cancel();
            s3_stop.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin_id]),
    )
    .await;
}
