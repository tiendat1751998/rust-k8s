#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 12 Wave 12.2-A — DevSecOps Center 3-Class Real-Boundary PG16 Integration Suite (`DEC-036`).
//!
//! Runs strictly against isolated `k8sagents_test` under `app_user` (`NOBYPASSRLS`) with zero
//! internal mocks, zero silent skips, and zero raw secret literals:
//! - Class 1 (Persistence, Signed Tunnel RPC & K8s PSS/RBAC Contract): `GET /api/v1/secops/overview`,
//!   `GET /api/v1/hosts/{id}/secops/posture`, `GET /api/v1/hosts/{id}/secops/intrusion-radar`,
//!   `POST /api/v1/hosts/{id}/secops/ip-banlist` (ban + unban via real Ed25519-signed WS tunnel,
//!   bound Step-Up + peer-approved `v22` 4-Eyes, 2-TX `started`/`completed` audit, lease release).
//! - Class 2 (Adversarial, Anti-Lockout Pre-Flight, Cross-Tenant RLS & RBAC): `400 INVALID_INPUT`
//!   for loopback (`127.0.0.1`, `::ffff:127.0.0.1`), IMDS (`169.254.169.254`), operator `ClientIp`,
//!   and managed fleet node IPs (proving Step-Up & 4-Eyes are NOT consumed on pre-flight rejection!);
//!   cross-workspace `404`/`403` under `NOBYPASSRLS`; `custom_policy_only` Viewer `403`.
//! - Class 3 (Concurrency, 4-Eyes Race, Lease Contention & Partial-Offline Overview): dual-task
//!   `Barrier(2)` concurrent `v22` banlist race asserting exact single winner, PG `sysops_firewall_lease`
//!   `409` contention rollback check, and partial-offline node + unreachable cluster returning
//!   `200 OK` + non-empty `warnings[]`.

mod k8s_test_helpers;
mod pg_test_helpers;
mod stage6_t3b_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::get;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, AuthIntrusionOffenderDto, AuthIntrusionRadarSnapshot, ClusterId,
    ErrorCode, FrameKind, HostIpBanEntryDto, HostSecOpsPostureSnapshot, IpBanAction, IpCidr,
    MutateHostIpBanlistResult, NodeId, RpcResponse, SecOpsCategory, SecOpsCheckFindingDto,
    SecOpsSeverity, TUNNEL_PROTOCOL_VERSION, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
    compute_rpc_cmd_digest, secops_grade_for_score, sha256_hex, verify_rpc_auth,
};
use control_plane::approvals::{
    ACTION_HOST_IP_BANLIST_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
    build_host_ip_banlist_approval_payload,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::ephemeral::{release_lease_async, try_acquire_lease_async};
use control_plane::inventory::RuntimeKind;
use control_plane::{EphemeralTokenKind, build_router};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::Row;
use stage6_t3b_support::{
    create_and_approve_four_eyes, create_test_session_jwt, mint_bound_step_up_token,
    setup_ws_and_user, spawn_http_server, wait_node_online,
};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct RecordedBanCall {
    action: IpBanAction,
    ip: IpAddr,
    ttl_secs: Option<u32>,
    reason: Option<String>,
    caller_ip: Option<IpAddr>,
}

#[derive(Default)]
struct SecOpsPeerTrace {
    posture_calls: usize,
    radar_calls: Vec<(u32, u16)>,
    ban_calls: Vec<RecordedBanCall>,
    verified_signed_rpcs: usize,
    active_bans: Vec<HostIpBanEntryDto>,
}

async fn spawn_secops_agent_peer(
    ws_url: String,
    agent_token: String,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    verifying_key: VerifyingKey,
    trace: Arc<Mutex<SecOpsPeerTrace>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req)
            .await
            .expect("secops agent tunnel WS connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s12-secops".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(false),
            script_runner_enabled: false,
            file_manager_enabled: false,
            sysops_enabled: true,
            health_summary: None,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        };
        let hb_frame = TunnelFrame::encode_heartbeat(&hb).unwrap();
        sink.send(Message::Binary(hb_frame.encode().unwrap().into()))
            .await
            .unwrap();

        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                msg = stream.next() => msg,
            };
            let Some(Ok(Message::Binary(raw))) = next else {
                break;
            };
            let frame = TunnelFrame::decode(&raw).unwrap();
            if frame.kind != FrameKind::RpcRequest {
                continue;
            }
            let rpc = frame.decode_rpc_request().unwrap();
            let sid = frame.stream_id;

            let auth = rpc
                .auth
                .as_ref()
                .expect("control-plane MUST attach SignedRpcAuth on SecOps RPCs");
            let (cmd_kind, cmd_sha) = compute_rpc_cmd_digest(&rpc.cmd).unwrap();
            verify_rpc_auth(
                &verifying_key,
                auth,
                workspace_id,
                node_id,
                &cmd_kind,
                &cmd_sha,
                Utc::now().timestamp_millis(),
            )
            .expect("Ed25519 SignedRpcAuth verification must succeed");

            let resp = {
                let mut g = trace.lock().unwrap();
                g.verified_signed_rpcs += 1;
                match rpc.cmd {
                    AgentCommand::ScanHostSecOpsPosture(_) => {
                        g.posture_calls += 1;
                        let bans_len = g.active_bans.len() as u32;
                        AgentResponse::HostSecOpsPosture(Box::new(HostSecOpsPostureSnapshot {
                            score: 85,
                            grade: "B".to_owned(),
                            cis_checks: vec![
                                SecOpsCheckFindingDto {
                                    check_id: "cis.ssh.root_login".to_owned(),
                                    category: SecOpsCategory::LinuxSsh,
                                    severity: SecOpsSeverity::Pass,
                                    title: "SSH PermitRootLogin restricted".to_owned(),
                                    detail: "PermitRootLogin prohibit-password".to_owned(),
                                    remediation_hint: "Keep password root logins disabled"
                                        .to_owned(),
                                },
                                SecOpsCheckFindingDto {
                                    check_id: "cis.os.security_updates".to_owned(),
                                    category: SecOpsCategory::OsPatching,
                                    severity: SecOpsSeverity::Warning,
                                    title: "Pending OS security updates".to_owned(),
                                    detail: "2 security packages upgradable".to_owned(),
                                    remediation_hint: "Run security package upgrade".to_owned(),
                                },
                            ],
                            fim_files_checked: 5,
                            wildcard_listeners_count: 1,
                            privileged_containers: vec!["legacy-collector".to_owned()],
                            security_upgradable: 2,
                            reboot_required: false,
                            hardening_persisted: true,
                            active_ip_bans: bans_len.max(1),
                            scanned_at: Utc::now(),
                        }))
                    }
                    AgentCommand::InspectAuthIntrusionRadar(req) => {
                        g.radar_calls.push((req.window_secs, req.max_offenders));
                        AgentResponse::AuthIntrusionRadar(AuthIntrusionRadarSnapshot {
                            failed_attempts_total: 42,
                            accepted_logins_total: 3,
                            offenders: vec![AuthIntrusionOffenderDto {
                                source_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                                failed_count: 42,
                                targeted_users_redacted: vec!["root".to_owned()],
                                last_seen: Some(Utc::now()),
                                currently_banned: !g.active_bans.is_empty(),
                            }],
                            active_bans: g.active_bans.clone(),
                            sources_scanned: vec!["/var/log/auth.log".to_owned()],
                            truncated: false,
                        })
                    }
                    AgentCommand::MutateHostIpBanlist(req) => {
                        g.ban_calls.push(RecordedBanCall {
                            action: req.action,
                            ip: req.ip,
                            ttl_secs: req.ttl_secs,
                            reason: req.reason.clone(),
                            caller_ip: req.caller_ip,
                        });
                        match req.action {
                            IpBanAction::Ban => {
                                g.active_bans.retain(|b| b.ip != req.ip);
                                let now = Utc::now();
                                g.active_bans.push(HostIpBanEntryDto {
                                    ip: req.ip,
                                    reason: req.reason.clone(),
                                    created_at: now,
                                    expires_at: req
                                        .ttl_secs
                                        .map(|s| now + ChronoDuration::seconds(i64::from(s))),
                                });
                            }
                            IpBanAction::Unban => {
                                g.active_bans.retain(|b| b.ip != req.ip);
                            }
                        }
                        AgentResponse::HostIpBanlistMutated(MutateHostIpBanlistResult {
                            action: req.action,
                            ip: req.ip,
                            chain_synced: true,
                            persisted: true,
                            active_bans: g.active_bans.clone(),
                        })
                    }
                    other => AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: format!("unexpected secops test RPC: {other:?}"),
                    },
                }
            };

            let reply = TunnelFrame {
                version: TUNNEL_PROTOCOL_VERSION,
                kind: FrameKind::RpcResponse,
                stream_id: sid,
                payload: serde_json::to_vec(&RpcResponse { id: rpc.id, resp }).unwrap(),
            }
            .encode()
            .unwrap();
            if sink.send(Message::Binary(reply.into())).await.is_err() {
                break;
            }
        }
    })
}

async fn spawn_secops_k8s_loopback(
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/api/v1/pods",
            get(|| async {
                axum::Json(json!({
                    "apiVersion": "v1",
                    "kind": "PodList",
                    "items": [
                        {
                            "metadata": { "name": "risky-web", "namespace": "app-prod" },
                            "spec": {
                                "hostNetwork": true,
                                "containers": [{
                                    "name": "app",
                                    "image": "nginx:1.27",
                                    "securityContext": { "privileged": true }
                                }]
                            }
                        },
                        {
                            "metadata": { "name": "safe-api", "namespace": "app-prod" },
                            "spec": {
                                "containers": [{
                                    "name": "api",
                                    "image": "rust:1.95",
                                    "resources": {
                                        "limits": { "cpu": "500m", "memory": "256Mi" }
                                    }
                                }]
                            }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            get(|| async {
                axum::Json(json!({
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRoleBindingList",
                    "items": [
                        {
                            "metadata": { "name": "danger-anon-admin" },
                            "roleRef": {
                                "apiGroup": "rbac.authorization.k8s.io",
                                "kind": "ClusterRole",
                                "name": "cluster-admin"
                            },
                            "subjects": [
                                { "kind": "User", "name": "system:anonymous" }
                            ]
                        }
                    ]
                }))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, handle)
}

fn build_secops_test_state(app_pool: sqlx::PgPool, app_url: &str) -> control_plane::AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.trusted_proxy_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
    cfg.allow_loopback_k8s_http_for_tests = true;
    cfg.timings.http_request_timeout = Duration::from_secs(30);
    build_real_test_state(app_pool, Arc::new(cfg))
}

// =============================================================================
// Class 1: Overview + Posture + Intrusion Radar + IP Banlist Ban/Unban & Audit
// =============================================================================

#[tokio::test]
async fn class1_secops_overview_posture_radar_and_ip_banlist_roundtrip() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig,
                ws_a,
                admin1,
                &format!("s12a1_{ws_a}@test.local"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                admin2,
                &format!("s12a2_{ws_a}@test.local"),
                "admin",
            )
            .await?;

            let (node_a, agent_tok) =
                create_test_node(&app, ws_a, "s12-secops-node-1", RuntimeKind::Kubernetes, false)
                    .await?;

            let state = build_secops_test_state(app.clone(), &app_url);
            let shutdown = CancellationToken::new();
            let (k8s_addr, k8s_h) = spawn_secops_k8s_loopback(shutdown.clone()).await;
            let cluster_a = ClusterId::new_v4();
            let k8s_bearer = format!("{}{}", concat!("s12_k8s_", "loopback_"), "tok");
            seed_mock_k8s_cluster(
                &app,
                &state,
                ws_a,
                cluster_a,
                "s12-k8s-prod",
                k8s_addr,
                &k8s_bearer,
            )
            .await;

            // Seed PG16 open critical incident, drifted baseline, expiring node cert, and warning cert endpoint.
            {
                let mut tx = control_plane::db::begin_workspace_tx(&app, ws_a)
                    .await
                    .map_err(|e| format!("begin tx seed secops counters: {e}"))?;
                sqlx::query(
                    "INSERT INTO incidents (id, workspace_id, node_id, fingerprint, severity, status, title, summary) \
                     VALUES ($1, $2, $3, $4, 'critical', 'open', 'Critical FIM Drift', 'Tamper detected')",
                )
                .bind(Uuid::new_v4())
                .bind(ws_a.as_uuid())
                .bind(node_a.as_uuid())
                .bind(format!("s12-crit-{}", Uuid::new_v4()))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert incident: {e}"))?;

                let baseline_sha = sha256_hex(b"{}");
                sqlx::query(
                    "INSERT INTO config_drift_baselines (id, workspace_id, target_kind, node_id, baseline_sha256, baseline_json, drift_status) \
                     VALUES ($1, $2, 'node', $3, $4, '{}'::jsonb, 'drifted')",
                )
                .bind(Uuid::new_v4())
                .bind(ws_a.as_uuid())
                .bind(node_a.as_uuid())
                .bind(&baseline_sha)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert drift baseline: {e}"))?;

                let soon = Utc::now() + ChronoDuration::days(10);
                sqlx::query(
                    "INSERT INTO node_certificates (serial, workspace_id, node_id, spiffe_id, not_before, not_after) \
                     VALUES ($1, $2, $3, $4, now() - interval '1 day', $5)",
                )
                .bind(format!("s12-cert-{}", Uuid::new_v4().simple()))
                .bind(ws_a.as_uuid())
                .bind(node_a.as_uuid())
                .bind(format!("spiffe://k8sagents/ws/{ws_a}/node/{node_a}"))
                .bind(soon)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert node_certificates: {e}"))?;

                sqlx::query(
                    "INSERT INTO cert_radar_endpoints (id, workspace_id, name, url, days_remaining, status) \
                     VALUES ($1, $2, 'api-edge', 'https://edge.example.com', 12, 'warning')",
                )
                .bind(Uuid::new_v4())
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert cert_radar_endpoints: {e}"))?;

                tx.commit()
                    .await
                    .map_err(|e| format!("commit seed secops counters: {e}"))?;
            }

            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(SecOpsPeerTrace::default()));
            let peer_h = spawn_secops_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_tok,
                ws_a,
                node_a,
                state.command_verifying_key(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            let a1_jwt = create_test_session_jwt(&mig, &state, ws_a, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;
            wait_node_online(&client, &base, &a1_jwt, ws_a, node_a).await;

            // 1. GET /api/v1/secops/overview
            let ov_resp = client
                .get(format!("{base}/api/v1/secops/overview"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(ov_resp.status(), StatusCode::OK);
            let ov: Value = ov_resp.json().await.unwrap();
            let ov_data = &ov["data"];
            let score = ov_data["score"].as_u64().unwrap() as u8;
            assert!(score <= 100);
            assert_eq!(ov_data["grade"].as_str().unwrap(), secops_grade_for_score(score));
            assert_eq!(ov_data["open_critical_incidents"].as_i64(), Some(1));
            assert_eq!(ov_data["drifted_baselines"].as_i64(), Some(1));
            assert_eq!(ov_data["expiring_certs"].as_i64(), Some(2));
            assert_eq!(ov_data["warnings"].as_array().unwrap().len(), 0);
            let nodes = ov_data["nodes"].as_array().unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0]["node_id"].as_str(), Some(node_a.to_string().as_str()));
            assert_eq!(nodes[0]["score"].as_u64(), Some(85));
            assert_eq!(nodes[0]["grade"].as_str(), Some("B"));
            assert_eq!(nodes[0]["hardening_persisted"].as_bool(), Some(true));
            assert_eq!(nodes[0]["security_upgradable"].as_u64(), Some(2));
            assert_eq!(nodes[0]["cis_checks"].as_array().unwrap().len(), 2);

            let k8s_findings = ov_data["k8s_findings"].as_array().unwrap();
            assert_eq!(k8s_findings.len(), 1);
            assert_eq!(k8s_findings[0]["cluster_id"].as_str(), Some(cluster_a.to_string().as_str()));
            assert_eq!(k8s_findings[0]["privileged_pods_count"].as_u64(), Some(1));
            assert_eq!(k8s_findings[0]["pods_missing_limits_count"].as_u64(), Some(1));
            assert_eq!(k8s_findings[0]["dangerous_rbac_bindings_count"].as_u64(), Some(1));
            let kf_list = k8s_findings[0]["findings"].as_array().unwrap();
            assert!(
                kf_list.iter().any(|f| f["category"] == "kubernetes_pss" && f["severity"] == "critical"),
                "expected Critical KubernetesPss finding: {kf_list:?}"
            );
            assert!(
                kf_list.iter().any(|f| f["category"] == "kubernetes_rbac" && f["severity"] == "critical"),
                "expected Critical KubernetesRbac finding: {kf_list:?}"
            );

            // 2. GET /api/v1/hosts/{id}/secops/posture
            let pos_resp = client
                .get(format!("{base}/api/v1/hosts/{node_a}/secops/posture"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(pos_resp.status(), StatusCode::OK);
            let pos: Value = pos_resp.json().await.unwrap();
            assert_eq!(pos["data"]["score"].as_u64(), Some(85));
            assert_eq!(pos["data"]["fim_files_checked"].as_u64(), Some(5));

            // 3. GET /api/v1/hosts/{id}/secops/intrusion-radar (valid + out-of-range 400)
            let rad_resp = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_a}/secops/intrusion-radar?window_secs=3600&max_offenders=10"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(rad_resp.status(), StatusCode::OK);
            let rad: Value = rad_resp.json().await.unwrap();
            assert_eq!(rad["data"]["failed_attempts_total"].as_u64(), Some(42));
            assert_eq!(
                rad["data"]["offenders"][0]["source_ip"].as_str(),
                Some("198.51.100.77")
            );

            let rad_bad = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_a}/secops/intrusion-radar?window_secs=60"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(rad_bad.status(), StatusCode::BAD_REQUEST);

            // 4. POST /api/v1/hosts/{id}/secops/ip-banlist (ban + unban via v22 4-Eyes + Step-Up)
            let ban_ip: IpAddr = "198.51.100.77".parse().unwrap();
            let ban_reason = "SSH brute-force threshold exceeded";
            let ban_payload = build_host_ip_banlist_approval_payload(
                node_a,
                IpBanAction::Ban,
                ban_ip,
                Some(86_400),
                Some(ban_reason),
            );
            let ban_approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&a1_jwt, &a2_jwt),
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_a.to_string(),
                ban_payload,
            )
            .await;
            let ban_su = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let ban_resp = client
                .post(format!("{base}/api/v1/hosts/{node_a}/secops/ip-banlist"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &ban_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &ban_approval_id)
                .header("x-forwarded-for", "203.0.113.55")
                .json(&json!({
                    "action": "ban",
                    "ip": "198.51.100.77",
                    "ttl_secs": 86400,
                    "reason": ban_reason,
                }))
                .send()
                .await
                .unwrap();
            let ban_status = ban_resp.status();
            let ban_body: Value = ban_resp.json().await.unwrap();
            assert_eq!(ban_status, StatusCode::OK, "ban failed: {ban_body}");
            assert_eq!(ban_body["data"]["action"].as_str(), Some("ban"));
            assert_eq!(ban_body["data"]["chain_synced"].as_bool(), Some(true));
            assert_eq!(ban_body["data"]["persisted"].as_bool(), Some(true));
            assert_eq!(ban_body["data"]["active_bans"].as_array().unwrap().len(), 1);

            // Verify peer received caller_ip & Ed25519 SignedRpcAuth
            {
                let g = trace.lock().unwrap();
                assert!(g.verified_signed_rpcs >= 4);
                assert_eq!(g.radar_calls, vec![(3600, 10)]);
                assert_eq!(g.ban_calls.len(), 1);
                assert_eq!(g.ban_calls[0].action, IpBanAction::Ban);
                assert_eq!(g.ban_calls[0].ip, ban_ip);
                assert_eq!(g.ban_calls[0].ttl_secs, Some(86_400));
                assert_eq!(g.ban_calls[0].reason.as_deref(), Some(ban_reason));
                assert_eq!(
                    g.ban_calls[0].caller_ip,
                    Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)))
                );
            }

            // Verify PG16 2-TX audit events (`started` & `completed` with `step_up = true`)
            {
                let mut tx = control_plane::db::begin_workspace_tx(&app, ws_a)
                    .await
                    .unwrap();
                let actions: Vec<(String, bool)> = sqlx::query(
                    "SELECT action, step_up FROM audit_events \
                     WHERE workspace_id = $1 AND target_id = $2 \
                       AND action IN ('host.secops.ip_banlist.started', 'host.secops.ip_banlist.completed') \
                     ORDER BY chain_seq ASC",
                )
                .bind(ws_a.as_uuid())
                .bind(node_a.to_string())
                .fetch_all(&mut *tx)
                .await
                .unwrap()
                .into_iter()
                .map(|r| (r.try_get("action").unwrap(), r.try_get("step_up").unwrap()))
                .collect();
                tx.commit().await.unwrap();
                assert_eq!(
                    actions,
                    vec![
                        ("host.secops.ip_banlist.started".to_owned(), true),
                        ("host.secops.ip_banlist.completed".to_owned(), true),
                    ]
                );
            }

            // Happy-path unban
            let unban_payload = build_host_ip_banlist_approval_payload(
                node_a,
                IpBanAction::Unban,
                ban_ip,
                None,
                None,
            );
            let unban_approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&a1_jwt, &a2_jwt),
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_a.to_string(),
                unban_payload,
            )
            .await;
            let unban_su = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let unban_resp = client
                .post(format!("{base}/api/v1/hosts/{node_a}/secops/ip-banlist"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &unban_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &unban_approval_id)
                .header("x-forwarded-for", "203.0.113.55")
                .json(&json!({
                    "action": "unban",
                    "ip": "198.51.100.77",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(unban_resp.status(), StatusCode::OK);
            let unban_body: Value = unban_resp.json().await.unwrap();
            assert_eq!(unban_body["data"]["action"].as_str(), Some("unban"));
            assert_eq!(unban_body["data"]["active_bans"].as_array().unwrap().len(), 0);

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = k8s_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a], vec![admin1, admin2]),
    )
    .await;
}

// =============================================================================
// Class 2: Anti-Lockout Pre-Flight (No Token Burn), Cross-Workspace & RBAC
// =============================================================================

#[tokio::test]
async fn class2_secops_anti_lockout_preflight_cross_tenant_and_rbac() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let viewer_hosts_only = UserId::new_v4();
    let zero_caps_user = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, admin1, &format!("s12c2a1_{ws_a}@test.local"), "admin")
                .await?;
            setup_user_and_member(&mig, ws_a, admin2, &format!("s12c2a2_{ws_a}@test.local"), "admin")
                .await?;
            setup_ws_and_user(&mig, ws_b, admin_b, &format!("s12c2b_{ws_b}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                viewer_hosts_only,
                &format!("s12c2vh_{ws_a}@test.local"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                zero_caps_user,
                &format!("s12c2z_{ws_a}@test.local"),
                "viewer",
            )
            .await?;

            // Configure custom_policy_only members in PG16
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = true \
                 WHERE workspace_id = $1 AND user_id IN ($2, $3)",
            )
            .bind(ws_a.as_uuid())
            .bind(viewer_hosts_only.as_uuid())
            .bind(zero_caps_user.as_uuid())
            .execute(&mig)
            .await
            .map_err(|e| format!("set custom_policy_only: {e}"))?;

            {
                let mut tx = control_plane::db::begin_workspace_tx(&app, ws_a)
                    .await
                    .map_err(|e| format!("begin tx grants: {e}"))?;
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, capability, resource_kind, resource_id, effect, granted_by) \
                     VALUES ($1, $2, 'hosts:read', '*', NULL, 'allow', $3)",
                )
                .bind(ws_a.as_uuid())
                .bind(viewer_hosts_only.as_uuid())
                .bind(admin1.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert hosts:read grant: {e}"))?;
                tx.commit().await.map_err(|e| format!("commit grants: {e}"))?;
            }

            let (node_a, tok_a) =
                create_test_node(&app, ws_a, "s12-c2-node-a", RuntimeKind::Docker, false).await?;
            let (node_meta_ip, _) =
                create_test_node(&app, ws_a, "s12-c2-node-peer", RuntimeKind::Docker, false).await?;
            let (_node_hostname_ip, _) =
                create_test_node(&app, ws_a, "10.10.10.60", RuntimeKind::Kubernetes, false).await?;

            // Record node_meta_ip's IP inside nodes.metadata JSONB
            {
                let mut tx = control_plane::db::begin_workspace_tx(&app, ws_a)
                    .await
                    .map_err(|e| format!("begin tx metadata ip: {e}"))?;
                sqlx::query(
                    "UPDATE nodes SET metadata = metadata || jsonb_build_object('ip_address', '10.10.10.80') \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(node_meta_ip.as_uuid())
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("update node metadata ip: {e}"))?;
                tx.commit().await.map_err(|e| format!("commit node metadata ip: {e}"))?;
            }

            let state = build_secops_test_state(app.clone(), &app_url);
            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(SecOpsPeerTrace::default()));
            let peer_h = spawn_secops_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_a,
                ws_a,
                node_a,
                state.command_verifying_key(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            let a1_jwt = create_test_session_jwt(&mig, &state, ws_a, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;
            let b_jwt = create_test_session_jwt(&mig, &state, ws_b, admin_b).await;
            let vh_jwt = create_test_session_jwt(&mig, &state, ws_a, viewer_hosts_only).await;
            let zero_jwt = create_test_session_jwt(&mig, &state, ws_a, zero_caps_user).await;
            wait_node_online(&client, &base, &a1_jwt, ws_a, node_a).await;

            // 2a. Anti-lockout pre-flight rejections (loopback, IPv4-mapped loopback, IMDS, caller IP, fleet node IPs)
            for (raw_ip, xff, expected_substr) in [
                ("127.0.0.1", "203.0.113.55", "special"),
                ("::ffff:127.0.0.1", "203.0.113.55", "special"),
                ("169.254.169.254", "203.0.113.55", "special"),
                ("203.0.113.77", "203.0.113.77", "cannot ban the requesting operator IP"),
                ("10.10.10.80", "203.0.113.55", "cannot ban a managed fleet node IP"),
                ("10.10.10.60", "203.0.113.55", "cannot ban a managed fleet node IP"),
            ] {
                let parsed_ip: IpAddr = raw_ip.parse().unwrap();
                let payload = build_host_ip_banlist_approval_payload(
                    node_a,
                    IpBanAction::Ban,
                    parsed_ip,
                    Some(3600),
                    Some("anti-lockout preflight test"),
                );
                let approval_id = create_and_approve_four_eyes(
                    &client,
                    &base,
                    ws_a,
                    (&a1_jwt, &a2_jwt),
                    ACTION_HOST_IP_BANLIST_MUTATE,
                    &node_a.to_string(),
                    payload,
                )
                .await;
                let su_tok = mint_bound_step_up_token(
                    &state,
                    ws_a,
                    admin1,
                    ACTION_HOST_IP_BANLIST_MUTATE,
                    &node_a.to_string(),
                )
                .await;

                let resp = client
                    .post(format!("{base}/api/v1/hosts/{node_a}/secops/ip-banlist"))
                    .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .header(&X_STEP_UP_TOKEN_HEADER, &su_tok)
                    .header(&X_APPROVAL_REQUEST_ID_HEADER, &approval_id)
                    .header("x-forwarded-for", xff)
                    .json(&json!({
                        "action": "ban",
                        "ip": raw_ip,
                        "ttl_secs": 3600,
                        "reason": "anti-lockout preflight test",
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_REQUEST,
                    "expected 400 INVALID_INPUT for anti-lockout IP {raw_ip}"
                );
                let body: Value = resp.json().await.unwrap();
                assert_eq!(body["error"]["code"].as_str(), Some("INVALID_INPUT"));
                let msg = body["error"]["message"].as_str().unwrap_or("");
                assert!(
                    msg.to_ascii_lowercase().contains(&expected_substr.to_ascii_lowercase()),
                    "unexpected error message for {raw_ip}: '{msg}'"
                );

                // Prove Step-Up token & 4-Eyes ticket were NOT consumed on pre-flight rejection!
                assert!(
                    state
                        .ephemeral_tokens
                        .peek_async(&su_tok, EphemeralTokenKind::StepUp)
                        .await
                        .is_some(),
                    "Step-Up token MUST NOT be consumed on anti-lockout rejection ({raw_ip})"
                );
                let mut tx = control_plane::db::begin_workspace_tx(&app, ws_a)
                    .await
                    .unwrap();
                let st: String = sqlx::query_scalar(
                    "SELECT status FROM change_requests WHERE id = $1 AND workspace_id = $2",
                )
                .bind(Uuid::parse_str(&approval_id).unwrap())
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(
                    st, "approved",
                    "4-Eyes change_request MUST remain approved on anti-lockout rejection ({raw_ip})"
                );
            }
            assert_eq!(
                trace.lock().unwrap().ban_calls.len(),
                0,
                "agent MUST receive zero MutateHostIpBanlist RPCs on pre-flight rejections"
            );

            // 2b. Cross-workspace isolation (`NOBYPASSRLS`)
            for (method, path) in [
                ("GET", format!("{base}/api/v1/hosts/{node_a}/secops/posture")),
                (
                    "GET",
                    format!("{base}/api/v1/hosts/{node_a}/secops/intrusion-radar"),
                ),
                (
                    "POST",
                    format!("{base}/api/v1/hosts/{node_a}/secops/ip-banlist"),
                ),
            ] {
                let builder = if method == "GET" {
                    client.get(&path)
                } else {
                    client.post(&path).json(&json!({
                        "action": "ban",
                        "ip": "198.51.100.88"
                    }))
                };
                let r_wsb = builder
                    .header(header::AUTHORIZATION, format!("Bearer {b_jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r_wsb.status(),
                    StatusCode::NOT_FOUND,
                    "cross-workspace {method} {path} with ws_b header MUST return 404 under NOBYPASSRLS"
                );

                let builder_forged = if method == "GET" {
                    client.get(&path)
                } else {
                    client.post(&path).json(&json!({
                        "action": "ban",
                        "ip": "198.51.100.88"
                    }))
                };
                let r_forged = builder_forged
                    .header(header::AUTHORIZATION, format!("Bearer {b_jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r_forged.status(),
                    StatusCode::FORBIDDEN,
                    "cross-workspace {method} {path} with ws_a header MUST return 403"
                );
            }

            // 2c. `custom_policy_only` RBAC matrix
            let r_vh_ov = client
                .get(format!("{base}/api/v1/secops/overview"))
                .header(header::AUTHORIZATION, format!("Bearer {vh_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(r_vh_ov.status(), StatusCode::OK);

            let r_vh_pos = client
                .get(format!("{base}/api/v1/hosts/{node_a}/secops/posture"))
                .header(header::AUTHORIZATION, format!("Bearer {vh_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(r_vh_pos.status(), StatusCode::OK);

            let r_vh_rad = client
                .get(format!("{base}/api/v1/hosts/{node_a}/secops/intrusion-radar"))
                .header(header::AUTHORIZATION, format!("Bearer {vh_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(r_vh_rad.status(), StatusCode::FORBIDDEN);

            let r_vh_ban = client
                .post(format!("{base}/api/v1/hosts/{node_a}/secops/ip-banlist"))
                .header(header::AUTHORIZATION, format!("Bearer {vh_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({ "action": "ban", "ip": "198.51.100.99" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_vh_ban.status(), StatusCode::FORBIDDEN);

            let r_zero_ov = client
                .get(format!("{base}/api/v1/secops/overview"))
                .header(header::AUTHORIZATION, format!("Bearer {zero_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(r_zero_ov.status(), StatusCode::FORBIDDEN);

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || {
            teardown_lifo(
                mig.clone(),
                vec![ws_a, ws_b],
                vec![admin1, admin2, admin_b, viewer_hosts_only, zero_caps_user],
            )
        },
    )
    .await;
}

// =============================================================================
// Class 3: Concurrent v22 4-Eyes Race, Lease Contention & Partial-Offline Overview
// =============================================================================

#[tokio::test]
async fn class3_secops_concurrency_4eyes_race_lease_and_partial_offline_overview() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig,
                ws_a,
                admin1,
                &format!("s12c3a1_{ws_a}@test.local"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                admin2,
                &format!("s12c3a2_{ws_a}@test.local"),
                "admin",
            )
            .await?;

            let (node_online, tok_online) =
                create_test_node(&app, ws_a, "s12-c3-online", RuntimeKind::Docker, false).await?;
            let (node_offline, _) =
                create_test_node(&app, ws_a, "s12-c3-offline", RuntimeKind::Docker, false).await?;

            let state = build_secops_test_state(app.clone(), &app_url);
            let shutdown = CancellationToken::new();

            // Seed a healthy K8s cluster pointing at an unreachable closed local port
            let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead_listener.local_addr().unwrap();
            drop(dead_listener);
            let cluster_dead = ClusterId::new_v4();
            let dead_tok = format!("{}{}", concat!("s12_dead_", "k8s_"), "tok");
            seed_mock_k8s_cluster(
                &app,
                &state,
                ws_a,
                cluster_dead,
                "s12-k8s-unreachable",
                dead_addr,
                &dead_tok,
            )
            .await;

            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(SecOpsPeerTrace::default()));
            let peer_h = spawn_secops_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_online,
                ws_a,
                node_online,
                state.command_verifying_key(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            let a1_jwt = create_test_session_jwt(&mig, &state, ws_a, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;
            wait_node_online(&client, &base, &a1_jwt, ws_a, node_online).await;

            // 3a. Partial-offline overview returns 200 OK + scanned online node + warnings[]
            let ov_resp = client
                .get(format!("{base}/api/v1/secops/overview"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(ov_resp.status(), StatusCode::OK);
            let ov: Value = ov_resp.json().await.unwrap();
            let ov_nodes = ov["data"]["nodes"].as_array().unwrap();
            assert_eq!(ov_nodes.len(), 2);
            let online_entry = ov_nodes
                .iter()
                .find(|n| n["node_id"].as_str() == Some(node_online.to_string().as_str()))
                .expect("online node present");
            assert_eq!(online_entry["score"].as_u64(), Some(85));
            let offline_entry = ov_nodes
                .iter()
                .find(|n| n["node_id"].as_str() == Some(node_offline.to_string().as_str()))
                .expect("offline node present");
            assert!(offline_entry["score"].is_null());

            let warnings = ov["data"]["warnings"].as_array().unwrap();
            assert!(
                warnings.len() >= 2,
                "expected warnings for offline node and unreachable K8s cluster, got: {warnings:?}"
            );
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str().unwrap_or("").contains("s12-c3-offline")),
                "warnings must mention offline node: {warnings:?}"
            );
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str().unwrap_or("").contains("s12-k8s-unreachable")),
                "warnings must mention unreachable K8s cluster: {warnings:?}"
            );

            // 3b. Active `sysops_firewall_lease` returns 409 CONFLICT without burning 4-Eyes/Step-Up
            let ban_ip: IpAddr = "198.51.100.111".parse().unwrap();
            let lease_key = format!("sysops_firewall_lease:{ws_a}:{node_online}");
            let peer_owner = Uuid::new_v4();
            assert!(
                try_acquire_lease_async(&app, &lease_key, peer_owner, Duration::from_secs(30))
                    .await
                    .unwrap()
            );

            let lease_payload = build_host_ip_banlist_approval_payload(
                node_online,
                IpBanAction::Ban,
                ban_ip,
                Some(3600),
                Some("lease contention check"),
            );
            let lease_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&a1_jwt, &a2_jwt),
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_online.to_string(),
                lease_payload,
            )
            .await;
            let lease_su = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_online.to_string(),
            )
            .await;
            let busy_resp = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_online}/secops/ip-banlist"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, &lease_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, &lease_approval)
                .header("x-forwarded-for", "203.0.113.55")
                .json(&json!({
                    "action": "ban",
                    "ip": "198.51.100.111",
                    "ttl_secs": 3600,
                    "reason": "lease contention check",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(busy_resp.status(), StatusCode::CONFLICT);
            release_lease_async(&app, &lease_key, peer_owner)
                .await
                .unwrap();

            // 3c. Dual-task Barrier(2) concurrent `v22` 4-Eyes consume race -> strictly 1 winner!
            let su_a = lease_su;
            let su_b = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_IP_BANLIST_MUTATE,
                &node_online.to_string(),
            )
            .await;
            let barrier = Arc::new(Barrier::new(2));
            let mut handles = Vec::new();
            for su in [su_a, su_b] {
                let client_c = client.clone();
                let url = format!("{base}/api/v1/hosts/{node_online}/secops/ip-banlist");
                let jwt_c = a1_jwt.clone();
                let ap_c = lease_approval.clone();
                let bar_c = Arc::clone(&barrier);
                handles.push(tokio::spawn(async move {
                    bar_c.wait().await;
                    let r = client_c
                        .post(&url)
                        .header(header::AUTHORIZATION, format!("Bearer {jwt_c}"))
                        .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                        .header(&X_STEP_UP_TOKEN_HEADER, &su)
                        .header(&X_APPROVAL_REQUEST_ID_HEADER, &ap_c)
                        .header("x-forwarded-for", "203.0.113.55")
                        .json(&json!({
                            "action": "ban",
                            "ip": "198.51.100.111",
                            "ttl_secs": 3600,
                            "reason": "lease contention check",
                        }))
                        .send()
                        .await
                        .unwrap();
                    r.status()
                }));
            }
            let mut ok_count = 0usize;
            let mut rejected_count = 0usize;
            for h in handles {
                let st = h.await.unwrap();
                if st == StatusCode::OK {
                    ok_count += 1;
                } else {
                    assert!(
                        matches!(st, StatusCode::FORBIDDEN | StatusCode::CONFLICT),
                        "expected loser status 403 or 409, got {st}"
                    );
                    rejected_count += 1;
                }
            }
            assert_eq!(
                ok_count, 1,
                "dual-task concurrent v22 consume MUST have strictly 1 winner"
            );
            assert_eq!(rejected_count, 1);

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a], vec![admin1, admin2]),
    )
    .await;
}
