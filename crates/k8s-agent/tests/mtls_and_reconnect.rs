#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, ApiEnvelope, EnvelopeMeta, NodeId,
    P256SigningKey, WorkspaceId, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
    sign_agent_leaf_cert, verify_agent_csr, verify_cert_matches_key,
};
use futures_util::{SinkExt, StreamExt};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{fast_reconnect_delay, next_backoff_duration};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::mtls::{
    bootstrap_mtls_identity, compute_renewal_wait, compute_renewal_wait_with_ratio,
    format_bundle_ready_manifest, renew_once, spawn_renewal_task,
};
use k8s_agent::tunnel_client::{AgentDispatcher, TunnelClientConfig, run_tunnel_client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fast_reconnect_delay_is_uniform_200ms_to_2000ms_and_ttl_math_hits_half() {
    assert_eq!(fast_reconnect_delay(0.0), Duration::from_millis(200));
    assert_eq!(fast_reconnect_delay(0.5), Duration::from_millis(1100));
    assert_eq!(fast_reconnect_delay(1.0), Duration::from_millis(2000));
    assert!(next_backoff_duration(3, 1.0) >= Duration::from_secs(4));

    let nb = Utc::now() - ChronoDuration::hours(1);
    let na = nb + ChronoDuration::hours(10); // 50% mark is at nb + 5h = now + 4h
    let wait = compute_renewal_wait(nb, na, nb + ChronoDuration::hours(1));
    assert!(wait >= Duration::from_secs(3 * 3600) && wait <= Duration::from_secs(4 * 3600 + 5));

    let past_half = compute_renewal_wait(nb, na, nb + ChronoDuration::hours(6));
    assert!(past_half <= Duration::from_secs(2));
}

#[tokio::test]
async fn enroll_and_renew_persist_0600_key_and_survive_restart_without_tokens() {
    let tmp = TempDirGuard::new("mtls_enroll");
    let cert_dir = tmp.0.join("certs");
    let ca = generate_ca_cert("test-cluster-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let enroll_tok = format!("k8se_{ws}_{}", "c".repeat(64));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ca_cert = ca.cert_pem.clone();
    let ca_key = ca.key_pem.clone();
    let expected_tok = enroll_tok.clone();
    let enroll_calls = Arc::new(AtomicUsize::new(0));
    let renew_calls = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&enroll_calls);
    let rc = Arc::clone(&renew_calls);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ca_cert = ca_cert.clone();
            let ca_key = ca_key.clone();
            let expected_tok = expected_tok.clone();
            let ec = Arc::clone(&ec);
            let rc = Arc::clone(&rc);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let first = head.lines().next().unwrap();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = &buf[hdr_end..hdr_end + content_len];

                let (status, resp_json) = if first.starts_with("POST /api/v1/agents/enroll") {
                    assert!(head.contains(&format!("Bearer {expected_tok}")));
                    ec.fetch_add(1, Ordering::SeqCst);
                    let req: AgentEnrollRequest = serde_json::from_slice(body).unwrap();
                    let verified = verify_agent_csr(&req.csr_pem).unwrap();
                    let (cert_pem, meta) =
                        sign_agent_leaf_cert(&ca_cert, &ca_key, &verified, ws, node_id, 30)
                            .unwrap();
                    let env = ApiEnvelope {
                        data: AgentEnrollResponse {
                            node_id,
                            workspace_id: ws,
                            serial: meta.serial,
                            spiffe_id: meta.spiffe_ids[0].clone(),
                            cert_pem,
                            ca_chain_pem: ca_cert.clone(),
                            not_before: meta.not_before,
                            not_after: meta.not_after,
                        },
                        meta: EnvelopeMeta::new("req-test"),
                    };
                    (200, serde_json::to_string(&env).unwrap())
                } else if first.starts_with("POST /api/v1/agents/renew") {
                    rc.fetch_add(1, Ordering::SeqCst);
                    let req: AgentRenewRequest = serde_json::from_slice(body).unwrap();
                    let verified = verify_agent_csr(&req.csr_pem).unwrap();
                    let (cert_pem, meta) =
                        sign_agent_leaf_cert(&ca_cert, &ca_key, &verified, ws, node_id, 60)
                            .unwrap();
                    let env = ApiEnvelope {
                        data: AgentEnrollResponse {
                            node_id,
                            workspace_id: ws,
                            serial: meta.serial,
                            spiffe_id: meta.spiffe_ids[0].clone(),
                            cert_pem,
                            ca_chain_pem: ca_cert.clone(),
                            not_before: meta.not_before,
                            not_after: meta.not_after,
                        },
                        meta: EnvelopeMeta::new("req-test"),
                    };
                    (200, serde_json::to_string(&env).unwrap())
                } else {
                    (404, "{}".to_owned())
                };

                let http_resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                    resp_json.len()
                );
                let _ = sock.write_all(http_resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();
    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-mtls-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();

    let identity = bootstrap_mtls_identity(&cfg)
        .await
        .unwrap()
        .expect("enrollment must produce MTLS identity");
    assert_eq!(identity.node_id, node_id);
    assert_eq!(identity.workspace_id, ws);
    assert_eq!(enroll_calls.load(Ordering::SeqCst), 1);
    assert!(cert_dir.join("client.crt").is_file());
    assert!(cert_dir.join("client.key").is_file());
    assert!(cert_dir.join("ca.crt").is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(cert_dir.join("client.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Restart without ANY token: AgentConfig must recover workspace_id from persisted client.crt + client.key!
    let restart_cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-mtls-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    assert_eq!(restart_cfg.workspace_id, ws);
    let loaded = bootstrap_mtls_identity(&restart_cfg)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.cert_pem, identity.cert_pem);

    // Trigger rotation via `renew_once` and confirm serial changed cleanly on disk and in state.
    let shared_state = Arc::new(RwLock::new(Some(loaded.clone())));
    renew_once(&restart_cfg, &shared_state).await.unwrap();
    assert_eq!(renew_calls.load(Ordering::SeqCst), 1);
    let updated = shared_state.read().await.clone().unwrap();
    assert_ne!(updated.cert_pem, loaded.cert_pem);

    // Mismatched keypair on disk (`client.key` != `client.crt` SPKI) must fail both config recovery & disk load.
    let rogue_key_pem = common::P256SigningKey::generate()
        .unwrap()
        .to_pkcs8_pem()
        .unwrap();
    fs::write(cert_dir.join("client.key"), rogue_key_pem.as_bytes()).unwrap();
    assert!(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
            ("AGENT_HOSTNAME", "edge-mtls-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .is_err(),
        "AgentConfig must reject mismatched client.key / client.crt SPKI"
    );
    assert!(
        bootstrap_mtls_identity(&restart_cfg).await.is_err(),
        "bootstrap_mtls_identity must reject mismatched client.key / client.crt SPKI"
    );
}

#[tokio::test]
async fn close_1001_going_away_triggers_fast_reconnect_with_jitter() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_clone = Arc::clone(&conn_count);

    tokio::spawn(async move {
        let mut t1: Option<Instant> = None;
        while let Ok((stream, _)) = listener.accept().await {
            let n = conn_clone.fetch_add(1, Ordering::SeqCst) + 1;
            let mut ws = accept_async(stream).await.unwrap();
            if n == 1 {
                t1 = Some(Instant::now());
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Away,
                        reason: "control-plane draining".into(),
                    })))
                    .await;
            } else {
                let elapsed = t1.unwrap().elapsed();
                assert!(
                    elapsed >= Duration::from_millis(150) && elapsed <= Duration::from_secs(3),
                    "expected 200ms..=2000ms fast reconnect after Close(1001), got {elapsed:?}"
                );
                let _ = ws.next().await;
                break;
            }
        }
    });

    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_testsecret");
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cfg = Arc::new(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_HOSTNAME", "edge-drain-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap(),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));
    let shutdown = CancellationToken::new();
    let shut_child = shutdown.child_token();

    let handle = tokio::spawn(run_tunnel_client(
        cfg,
        telemetry,
        dispatcher,
        TunnelClientConfig::default(),
        shut_child,
    ));

    tokio::time::timeout(Duration::from_secs(5), async {
        while conn_count.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("agent must fast-reconnect after Close(1001)");

    shutdown.cancel();
    let _ = handle.await;
}

fn write_restricted_test_file(path: &std::path::Path, bytes: &[u8], secret_0600: bool) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if secret_0600 { 0o600 } else { 0o644 }),
        )
        .unwrap();
    }
    #[cfg(not(unix))]
    let _ = secret_0600;
}

async fn spawn_mtls_test_server(
    ca_cert: String,
    ca_key: zeroize::Zeroizing<String>,
    ws: WorkspaceId,
    node_id: NodeId,
    expected_tok: String,
) -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    CancellationToken,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let enroll_calls = Arc::new(AtomicUsize::new(0));
    let renew_calls = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&enroll_calls);
    let rc = Arc::clone(&renew_calls);
    let stop = CancellationToken::new();
    let stop_srv = stop.child_token();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop_srv.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    let ca_cert = ca_cert.clone();
                    let ca_key = ca_key.clone();
                    let expected_tok = expected_tok.clone();
                    let ec = Arc::clone(&ec);
                    let rc = Arc::clone(&rc);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let hdr_end = loop {
                            let n = sock.read(&mut tmp).await.unwrap();
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                        let first = head.lines().next().unwrap();
                        let content_len: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        while buf.len() < hdr_end + content_len {
                            let n = sock.read(&mut tmp).await.unwrap();
                            assert!(n > 0);
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = &buf[hdr_end..hdr_end + content_len];

                        let (status, resp_json) = if first.starts_with("POST /api/v1/agents/enroll") {
                            assert!(head.contains(&format!("Bearer {expected_tok}")));
                            ec.fetch_add(1, Ordering::SeqCst);
                            let req: AgentEnrollRequest = serde_json::from_slice(body).unwrap();
                            let verified = verify_agent_csr(&req.csr_pem).unwrap();
                            let (cert_pem, meta) =
                                sign_agent_leaf_cert(&ca_cert, &ca_key, &verified, ws, node_id, 30)
                                    .unwrap();
                            let env = ApiEnvelope {
                                data: AgentEnrollResponse {
                                    node_id,
                                    workspace_id: ws,
                                    serial: meta.serial,
                                    spiffe_id: meta.spiffe_ids[0].clone(),
                                    cert_pem,
                                    ca_chain_pem: ca_cert.clone(),
                                    not_before: meta.not_before,
                                    not_after: meta.not_after,
                                },
                                meta: EnvelopeMeta::new("req-test"),
                            };
                            (200, serde_json::to_string(&env).unwrap())
                        } else if first.starts_with("POST /api/v1/agents/renew") {
                            rc.fetch_add(1, Ordering::SeqCst);
                            let req: AgentRenewRequest = serde_json::from_slice(body).unwrap();
                            let verified = verify_agent_csr(&req.csr_pem).unwrap();
                            let (cert_pem, meta) =
                                sign_agent_leaf_cert(&ca_cert, &ca_key, &verified, ws, node_id, 60)
                                    .unwrap();
                            let env = ApiEnvelope {
                                data: AgentEnrollResponse {
                                    node_id,
                                    workspace_id: ws,
                                    serial: meta.serial,
                                    spiffe_id: meta.spiffe_ids[0].clone(),
                                    cert_pem,
                                    ca_chain_pem: ca_cert.clone(),
                                    not_before: meta.not_before,
                                    not_after: meta.not_after,
                                },
                                meta: EnvelopeMeta::new("req-test"),
                            };
                            (200, serde_json::to_string(&env).unwrap())
                        } else {
                            (404, "{}".to_owned())
                        };

                        let http_resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                            resp_json.len()
                        );
                        let _ = sock.write_all(http_resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
    });

    (addr, enroll_calls, renew_calls, stop)
}

#[tokio::test]
async fn torn_pre_committing_mtls_rolls_back_to_backup_without_burning_enroll_token() {
    let tmp = TempDirGuard::new("mtls_rollback");
    let cert_dir = tmp.0.join("certs");
    let ca = generate_ca_cert("test-rollback-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let enroll_tok = format!("k8se_{ws}_{}", "d".repeat(64));

    let (addr, enroll_calls, _, stop) = spawn_mtls_test_server(
        ca.cert_pem.clone(),
        ca.key_pem.clone(),
        ws,
        node_id,
        enroll_tok.clone(),
    )
    .await;
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();

    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-rollback-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();

    let orig = bootstrap_mtls_identity(&cfg).await.unwrap().unwrap();
    assert_eq!(enroll_calls.load(Ordering::SeqCst), 1);

    // Prepare staged candidate B without `COMMITTING`, populate valid `backup/` for A,
    // and tear live `client.key` to simulate a pre-COMMITTING crash + stale temp files.
    let key_b = P256SigningKey::generate().unwrap();
    let key_b_pem = key_b.to_pkcs8_pem().unwrap();
    let csr_b = generate_agent_csr(
        &key_b,
        "edge-rollback-01",
        &format_node_spiffe_uri(ws, node_id),
    )
    .unwrap();
    let verified_b = verify_agent_csr(&csr_b).unwrap();
    let (cert_b_pem, _) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified_b, ws, node_id, 60).unwrap();

    let staging = cert_dir.join("staging");
    let backup = cert_dir.join("backup");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&backup).unwrap();

    write_restricted_test_file(&staging.join("client.key"), key_b_pem.as_bytes(), true);
    write_restricted_test_file(&staging.join("client.crt"), cert_b_pem.as_bytes(), false);
    write_restricted_test_file(&staging.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &staging.join("READY"),
        format_bundle_ready_manifest(
            key_b_pem.as_bytes(),
            cert_b_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );

    write_restricted_test_file(&backup.join("client.key"), orig.key_pem.as_bytes(), true);
    write_restricted_test_file(&backup.join("client.crt"), orig.cert_pem.as_bytes(), false);
    write_restricted_test_file(&backup.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &backup.join("READY"),
        format_bundle_ready_manifest(
            orig.key_pem.as_bytes(),
            orig.cert_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );

    // Torn live directory: new key B + old cert A (fails `verify_cert_matches_key`) + stale `*.tmp.*`.
    write_restricted_test_file(&cert_dir.join("client.key"), key_b_pem.as_bytes(), true);
    write_restricted_test_file(&cert_dir.join(".client.key.tmp.crash1"), b"stale", true);

    let recovered = bootstrap_mtls_identity(&cfg)
        .await
        .expect("pre-COMMITTING torn state must roll back cleanly")
        .expect("recovered identity must exist");

    assert_eq!(
        enroll_calls.load(Ordering::SeqCst),
        1,
        "load_identity_from_disk must run before k8se_ bootstrap"
    );
    assert_eq!(recovered.cert_pem, orig.cert_pem);
    assert_eq!(*recovered.key_pem, *orig.key_pem);
    let disk_key =
        P256SigningKey::from_pkcs8_pem(&fs::read_to_string(cert_dir.join("client.key")).unwrap())
            .unwrap();
    verify_cert_matches_key(
        &fs::read_to_string(cert_dir.join("client.crt")).unwrap(),
        &disk_key,
    )
    .unwrap();
    assert!(!staging.exists());
    assert!(!backup.exists());
    assert!(!cert_dir.join(".client.key.tmp.crash1").exists());

    stop.cancel();
}

#[tokio::test]
async fn torn_post_committing_mtls_rolls_forward_from_staging_with_matching_spki() {
    let tmp = TempDirGuard::new("mtls_rollforward");
    let cert_dir = tmp.0.join("certs");
    let ca = generate_ca_cert("test-rollforward-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let enroll_tok = format!("k8se_{ws}_{}", "e".repeat(64));

    let (addr, enroll_calls, _, stop) = spawn_mtls_test_server(
        ca.cert_pem.clone(),
        ca.key_pem.clone(),
        ws,
        node_id,
        enroll_tok.clone(),
    )
    .await;
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();

    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-rollfwd-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();

    let orig = bootstrap_mtls_identity(&cfg).await.unwrap().unwrap();
    assert_eq!(enroll_calls.load(Ordering::SeqCst), 1);

    let key_b = P256SigningKey::generate().unwrap();
    let key_b_pem = key_b.to_pkcs8_pem().unwrap();
    let csr_b = generate_agent_csr(
        &key_b,
        "edge-rollfwd-01",
        &format_node_spiffe_uri(ws, node_id),
    )
    .unwrap();
    let verified_b = verify_agent_csr(&csr_b).unwrap();
    let (cert_b_pem, _) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified_b, ws, node_id, 60).unwrap();

    let staging = cert_dir.join("staging");
    let backup = cert_dir.join("backup");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&backup).unwrap();

    write_restricted_test_file(&staging.join("client.key"), key_b_pem.as_bytes(), true);
    write_restricted_test_file(&staging.join("client.crt"), cert_b_pem.as_bytes(), false);
    write_restricted_test_file(&staging.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &staging.join("READY"),
        format_bundle_ready_manifest(
            key_b_pem.as_bytes(),
            cert_b_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );
    write_restricted_test_file(&staging.join("COMMITTING"), b"1", false);

    write_restricted_test_file(&backup.join("client.key"), orig.key_pem.as_bytes(), true);
    write_restricted_test_file(&backup.join("client.crt"), orig.cert_pem.as_bytes(), false);
    write_restricted_test_file(&backup.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &backup.join("READY"),
        format_bundle_ready_manifest(
            orig.key_pem.as_bytes(),
            orig.cert_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );

    // Torn post-COMMITTING state: new `client.key` + old `client.crt` + stale temp file.
    write_restricted_test_file(&cert_dir.join("client.key"), key_b_pem.as_bytes(), true);
    write_restricted_test_file(&cert_dir.join(".client.crt.tmp.crash2"), b"stale", false);

    let rolled = bootstrap_mtls_identity(&cfg)
        .await
        .expect("post-COMMITTING torn state must roll forward cleanly")
        .expect("rolled-forward identity must exist");

    assert_eq!(
        enroll_calls.load(Ordering::SeqCst),
        1,
        "load_identity_from_disk must run before k8se_ bootstrap"
    );
    assert_eq!(rolled.cert_pem, cert_b_pem);
    assert_eq!(*rolled.key_pem, *key_b_pem);

    let disk_key =
        P256SigningKey::from_pkcs8_pem(&fs::read_to_string(cert_dir.join("client.key")).unwrap())
            .unwrap();
    verify_cert_matches_key(
        &fs::read_to_string(cert_dir.join("client.crt")).unwrap(),
        &disk_key,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(cert_dir.join("client.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(!staging.exists());
    assert!(!backup.exists());
    assert!(!cert_dir.join(".client.crt.tmp.crash2").exists());

    // Tokenless restart also succeeds cleanly on the rolled-forward directory.
    let tokenless_cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-rollfwd-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    assert_eq!(tokenless_cfg.workspace_id, ws);

    stop.cancel();
}

#[tokio::test]
async fn corrupted_post_committing_staging_falls_back_to_backup() {
    let tmp = TempDirGuard::new("mtls_corrupt_stage_fallback");
    let cert_dir = tmp.0.join("certs");
    let ca = generate_ca_cert("test-corrupt-stage-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let enroll_tok = format!("k8se_{ws}_{}", "f".repeat(64));

    let (addr, enroll_calls, _, stop) = spawn_mtls_test_server(
        ca.cert_pem.clone(),
        ca.key_pem.clone(),
        ws,
        node_id,
        enroll_tok.clone(),
    )
    .await;
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();

    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-fallback-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();

    let orig = bootstrap_mtls_identity(&cfg).await.unwrap().unwrap();
    assert_eq!(enroll_calls.load(Ordering::SeqCst), 1);

    let key_b = P256SigningKey::generate().unwrap();
    let key_b_pem = key_b.to_pkcs8_pem().unwrap();
    let csr_b = generate_agent_csr(
        &key_b,
        "edge-fallback-01",
        &format_node_spiffe_uri(ws, node_id),
    )
    .unwrap();
    let verified_b = verify_agent_csr(&csr_b).unwrap();
    let (cert_b_pem, _) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified_b, ws, node_id, 60).unwrap();

    let staging = cert_dir.join("staging");
    let backup = cert_dir.join("backup");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&backup).unwrap();

    // `staging/COMMITTING` is present, `staging/READY` holds key_b's digest,
    // but `staging/client.key` itself is corrupted; `backup/` remains valid for `orig`.
    write_restricted_test_file(&staging.join("client.key"), b"corrupted-key-bytes", true);
    write_restricted_test_file(&staging.join("client.crt"), cert_b_pem.as_bytes(), false);
    write_restricted_test_file(&staging.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &staging.join("READY"),
        format_bundle_ready_manifest(
            key_b_pem.as_bytes(),
            cert_b_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );
    write_restricted_test_file(&staging.join("COMMITTING"), b"1", false);

    write_restricted_test_file(&backup.join("client.key"), orig.key_pem.as_bytes(), true);
    write_restricted_test_file(&backup.join("client.crt"), orig.cert_pem.as_bytes(), false);
    write_restricted_test_file(&backup.join("ca.crt"), ca.cert_pem.as_bytes(), false);
    write_restricted_test_file(
        &backup.join("READY"),
        format_bundle_ready_manifest(
            orig.key_pem.as_bytes(),
            orig.cert_pem.as_bytes(),
            Some(ca.cert_pem.as_bytes()),
        )
        .as_bytes(),
        false,
    );

    // Live bundle is also torn (`key_b` + `orig.crt`).
    write_restricted_test_file(&cert_dir.join("client.key"), key_b_pem.as_bytes(), true);

    let recovered = bootstrap_mtls_identity(&cfg)
        .await
        .expect("corrupted staging/COMMITTING with valid backup/ must roll back cleanly")
        .expect("rolled-back identity must exist");

    assert_eq!(
        enroll_calls.load(Ordering::SeqCst),
        1,
        "load_identity_from_disk fallback must run before k8se_ bootstrap"
    );
    assert_eq!(recovered.cert_pem, orig.cert_pem);
    assert_eq!(*recovered.key_pem, *orig.key_pem);

    let disk_key =
        P256SigningKey::from_pkcs8_pem(&fs::read_to_string(cert_dir.join("client.key")).unwrap())
            .unwrap();
    verify_cert_matches_key(
        &fs::read_to_string(cert_dir.join("client.crt")).unwrap(),
        &disk_key,
    )
    .unwrap();
    assert!(!staging.exists());
    assert!(!backup.exists());

    let tokenless_cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
        ("AGENT_HOSTNAME", "edge-fallback-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    assert_eq!(tokenless_cfg.workspace_id, ws);

    stop.cancel();
}

#[tokio::test]
async fn mtls_renew_ratio_pct_governs_renewal_delay_accurately() {
    let nb = Utc::now() - ChronoDuration::hours(1);
    let na = nb + ChronoDuration::hours(10);
    let now = nb + ChronoDuration::hours(1);

    let wait_20 = compute_renewal_wait_with_ratio(nb, na, now, 20);
    assert!(
        wait_20 >= Duration::from_secs(3595) && wait_20 <= Duration::from_secs(3605),
        "expected ~1h wait at 20% mark (nb+2h from nb+1h), got {wait_20:?}"
    );
    let wait_80 = compute_renewal_wait_with_ratio(nb, na, now, 80);
    assert!(
        wait_80 >= Duration::from_secs(7 * 3600 - 5)
            && wait_80 <= Duration::from_secs(7 * 3600 + 5),
        "expected ~7h wait at 80% mark (nb+8h from nb+1h), got {wait_80:?}"
    );

    // Live loop verification: 10s cert window (`nb = now - 3s`, `na = now + 7s`).
    // At 80% (`nb + 8s = now + 5s`), no renewal fires within 250ms; at 20% (`nb + 2s = now - 1s`),
    // `spawn_renewal_task` immediately renews once via loopback `/api/v1/agents/renew`.
    let tmp = TempDirGuard::new("mtls_ratio_loop");
    let cert_dir = tmp.0.join("certs");
    let ca = generate_ca_cert("test-ratio-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let enroll_tok = format!("k8se_{ws}_{}", "f".repeat(64));

    let (addr, _, renew_calls, stop) = spawn_mtls_test_server(
        ca.cert_pem.clone(),
        ca.key_pem.clone(),
        ws,
        node_id,
        enroll_tok.clone(),
    )
    .await;
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();

    let cfg_80 = Arc::new(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
            ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
            ("AGENT_MTLS_RENEW_RATIO_PCT", "80"),
            ("AGENT_HOSTNAME", "edge-ratio-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap(),
    );
    let initial = bootstrap_mtls_identity(&cfg_80).await.unwrap().unwrap();
    let mut short_lived = initial.clone();
    short_lived.not_before = Utc::now() - ChronoDuration::seconds(3);
    short_lived.not_after = short_lived.not_before + ChronoDuration::seconds(10);

    let state_80 = Arc::new(RwLock::new(Some(short_lived.clone())));
    let shut_80 = CancellationToken::new();
    let task_80 = spawn_renewal_task(cfg_80, Arc::clone(&state_80), shut_80.child_token());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        renew_calls.load(Ordering::SeqCst),
        0,
        "80% ratio must defer renewal on a 30%-elapsed cert"
    );
    shut_80.cancel();
    let _ = task_80.await;

    let cfg_20 = Arc::new(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_ENROLL_TOKEN", enroll_tok.as_str()),
            ("AGENT_MTLS_CERT_DIR", cert_dir_str.as_str()),
            ("AGENT_MTLS_RENEW_RATIO_PCT", "20"),
            ("AGENT_HOSTNAME", "edge-ratio-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap(),
    );
    let state_20 = Arc::new(RwLock::new(Some(short_lived)));
    let shut_20 = CancellationToken::new();
    let task_20 = spawn_renewal_task(cfg_20, Arc::clone(&state_20), shut_20.child_token());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rotated = state_20
                .read()
                .await
                .as_ref()
                .is_some_and(|id| id.cert_pem != initial.cert_pem);
            if renew_calls.load(Ordering::SeqCst) > 0 && rotated {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("20% ratio must renew immediately and update state_20 on a 30%-elapsed cert");
    shut_20.cancel();
    let _ = task_20.await;
    stop.cancel();
}
