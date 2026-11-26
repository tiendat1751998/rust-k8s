#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, P256SigningKey,
    format_enroll_spiffe_uri, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
};
use common::{TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::{build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use futures_util::SinkExt;
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn pg16_proxy_headers_anti_spoof_and_reenroll_crl() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();
    let ca = generate_ca_cert("hardening-ca", 365).unwrap();
    let cfg = Arc::new(
        AppConfig::from_vars([
            ("DATABASE_URL", app_url.as_str()),
            ("MIGRATOR_DATABASE_URL", migrator_url.as_str()),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
            ("JWT_SECRET", "wave14b-hardening-jwt-secret-32bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("AGENT_CA_CERT_PEM", ca.cert_pem.as_str()),
            ("AGENT_CA_KEY_PEM", ca.key_pem.as_str()),
            ("AGENT_REQUIRE_MTLS", "true"),
            ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
        ])
        .unwrap(),
    );
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("h-{}", Uuid::new_v4()),
                Some((uid, &format!("h-{}@ex.test", Uuid::new_v4()))),
            )
            .await?;
            let (_tx, rx) = tokio::sync::watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                rx,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let jwt = create_test_session_jwt(&migrator_pool, &state, uid, ws, false).await?;
            let ws_s = ws.to_string();
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let app = build_router(state.clone())
                .into_make_service_with_connect_info::<std::net::SocketAddr>();
            let stop = state.shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(l, app)
                    .with_graceful_shutdown(stop.cancelled_owned())
                    .await;
            });

            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let su_tok = format!("sup-{}", Uuid::new_v4());
            state
                .ephemeral_tokens
                .insert_async(
                    &su_tok,
                    EphemeralTokenPayload::step_up_with_binding(
                        uid,
                        ws,
                        Uuid::new_v4(),
                        Some(step_up_binding_sha256("host.enroll_token", &ws_s)),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let e_tok: Value = http
                .post(format!("http://{addr}/api/v1/hosts/enroll-tokens"))
                .header("authorization", format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_tok)
                .json(&json!({ "node_name": "node-crl" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let enroll_tok = e_tok["data"]["token"].as_str().unwrap();

            let key = P256SigningKey::generate().unwrap();
            let spiffe_enroll = format_enroll_spiffe_uri(ws, "node-crl").unwrap();
            let csr = generate_agent_csr(&key, "node-crl", &spiffe_enroll).unwrap();
            let r1: AgentEnrollResponse = serde_json::from_value(
                http.post(format!("http://{addr}/api/v1/agents/enroll"))
                    .header("authorization", format!("Bearer {enroll_tok}"))
                    .json(&AgentEnrollRequest {
                        hostname: "node-crl".into(),
                        csr_pem: csr.clone(),
                        agent_version: "0.2.0".into(),
                    })
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()["data"]
                    .clone(),
            )
            .unwrap();

            // Re-enroll same hostname -> prior active cert must be revoked in node_certificates
            let su2 = format!("sup-{}", Uuid::new_v4());
            state
                .ephemeral_tokens
                .insert_async(
                    &su2,
                    EphemeralTokenPayload::step_up_with_binding(
                        uid,
                        ws,
                        Uuid::new_v4(),
                        Some(step_up_binding_sha256("host.enroll_token", &ws_s)),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let e_tok2: Value = http
                .post(format!("http://{addr}/api/v1/hosts/enroll-tokens"))
                .header("authorization", format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su2)
                .json(&json!({ "node_name": "node-crl" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let r2: AgentEnrollResponse = serde_json::from_value(
                http.post(format!("http://{addr}/api/v1/agents/enroll"))
                    .header(
                        "authorization",
                        format!("Bearer {}", e_tok2["data"]["token"].as_str().unwrap()),
                    )
                    .json(&AgentEnrollRequest {
                        hostname: "node-crl".into(),
                        csr_pem: csr,
                        agent_version: "0.2.0".into(),
                    })
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()["data"]
                    .clone(),
            )
            .unwrap();

            let spiffe_node = format_node_spiffe_uri(ws, r2.node_id);
            let renew_csr = generate_agent_csr(&key, "node-crl", &spiffe_node).unwrap();
            // Old cert r1 must now be revoked on renew
            assert_eq!(
                http.post(format!("http://{addr}/api/v1/agents/renew"))
                    .header("x-client-cert-pem", pct_encode(&r1.cert_pem))
                    .json(&AgentRenewRequest {
                        csr_pem: renew_csr.clone(),
                    })
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            // Dual proxy headers & extra trailing bytes must fail closed 401
            assert_eq!(
                http.post(format!("http://{addr}/api/v1/agents/renew"))
                    .header("x-client-cert-pem", pct_encode(&r2.cert_pem))
                    .header("x-amzn-mtls-clientcert", B64.encode(r2.cert_pem.as_bytes()))
                    .json(&AgentRenewRequest {
                        csr_pem: renew_csr.clone(),
                    })
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                http.post(format!("http://{addr}/api/v1/agents/renew"))
                    .header(
                        "x-client-cert-pem",
                        pct_encode(&format!("{}EXTRA", r2.cert_pem)),
                    )
                    .json(&AgentRenewRequest { csr_pem: renew_csr })
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );

            // Live tunnel with valid r2 works cleanly
            let mut ws_req = format!("ws://{addr}/api/v1/agents/tunnel")
                .into_client_request()
                .unwrap();
            ws_req.headers_mut().insert(
                "x-client-cert-pem",
                pct_encode(&r2.cert_pem).parse().unwrap(),
            );
            let (mut tunnel_ws, _) = connect_async(ws_req).await.unwrap();
            let hb = TunnelFrame::encode_heartbeat(&TunnelHeartbeat {
                agent_version: "0.2.0".into(),
                os_arch: "x86_64".into(),
                host_shell_enabled: false,
                dropped_logs_total: 0,
                sent_at_ms: Some(1),
                docker_available: Some(false),
                swarm_active: Some(false),
            })
            .unwrap()
            .encode()
            .unwrap();
            tunnel_ws
                .send(Message::Binary(Bytes::from(hb)))
                .await
                .unwrap();
            let cnt = AtomicUsize::new(0);
            while !state.tunnel_hub.is_connected_in_workspace(ws, r2.node_id)
                && cnt.fetch_add(1, Ordering::Relaxed) < 40
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(state.tunnel_hub.is_connected_in_workspace(ws, r2.node_id));
            drop(tunnel_ws);
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
