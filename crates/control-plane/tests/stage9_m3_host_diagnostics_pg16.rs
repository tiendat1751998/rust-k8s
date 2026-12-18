#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 Milestone 9.3 — Wave 9.2A 3-Class Real-Boundary PG16 + Loopback WebSocket Tunnel Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals:
//! - Class 1: End-to-end HTTP -> PG16 (`app_user` `NOBYPASSRLS`) -> `TunnelHub` -> real WebSocket
//!   `TunnelFrame` loopback agent roundtrip for all 7 M9.3 endpoints (`net-probe`, `sockets`,
//!   `kernel-journal` + `grep`, `sysctl` GET + PUT with `v13` 4-Eyes & Step-Up, `ssh-posture`,
//!   `files/disk-usage`), verifying `audit_events` persistence and query-secret stripping.
//! - Class 2: Cross-workspace `404`/`403`, `custom_policy_only` User-C `403` without required
//!   capabilities, `allowed_cluster_ids` & explicit `Deny` `403`, Viewer `403` on `POST net-probe`
//!   & `PUT sysctl`, Operator `403` on `PUT sysctl`, tampered/mismatched `v13` 4-Eyes `403`,
//!   invalid wire input `400` and denylisted targets (`openssh.service`, `kernel.*`, `fs.suid_dumpable`)
//!   `403` rejected BEFORE tunneling (0 agent RPCs).
//! - Class 3: Concurrent dual-request `PUT /diagnostics/sysctl` synchronized via `Barrier(2)`
//!   reusing the same single-use `v13` approval request asserting exact 1 `200` + 1 `409` replay
//!   rejection and exact 1 `ApplySysctlDropIn` command executed on the agent.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ApplySysctlDropInResponse, AuthorizedKeySummary, ClusterId,
    DiskUsageNode, DiskUsageResponse, FrameKind, HostSshPostureReport, InspectSysctlResponse,
    LoginUserSummary, MANAGED_SYSCTL_FILENAME, NetProbeKind, NetProbeResult, RemotePeerCount,
    RpcResponse, SudoNopasswdSummary, SysctlEntry, SysctlKeyValue, TUNNEL_PROTOCOL_VERSION,
    TcpSocketState, TcpSocketSummary, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_HOST_SYSCTL_WRITE, X_APPROVAL_REQUEST_ID_HEADER,
    build_host_sysctl_apply_approval_payload,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, wait_node_online,
};
use tokio::sync::Barrier;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Default)]
struct DiagPeerTrace {
    commands: Vec<String>,
    last_disk_usage_path: Option<String>,
    last_disk_usage_depth: Option<u8>,
    last_disk_usage_top_n: Option<u16>,
    last_sysctl_prefix: Option<String>,
    sysctl_apply_count: usize,
    fail_next_net_probe: bool,
    fail_next_sysctl_apply: bool,
}

fn synthetic_secret_token() -> String {
    format!(
        "{}{}",
        concat!("gh", "p_"),
        "Stage9M3DiagSentinel0123456789abcdef"
    )
}

async fn spawn_diag_tunnel_peer(
    ws_url: String,
    agent_token: String,
    secret_sentinel: String,
    trace: Arc<Mutex<DiagPeerTrace>>,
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
            .expect("diagnostics agent WS tunnel connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s9m3".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(false),
            script_runner_enabled: true,
            file_manager_enabled: true,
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
            if frame.kind == FrameKind::RpcRequest {
                let rpc = frame.decode_rpc_request().unwrap();
                let resp = handle_diag_rpc(rpc.cmd, &secret_sentinel, &trace);
                let reply = TunnelFrame {
                    version: TUNNEL_PROTOCOL_VERSION,
                    kind: FrameKind::RpcResponse,
                    stream_id: frame.stream_id,
                    payload: serde_json::to_vec(&RpcResponse { id: rpc.id, resp }).unwrap(),
                }
                .encode()
                .unwrap();
                if sink.send(Message::Binary(reply.into())).await.is_err() {
                    break;
                }
            }
        }
    })
}

fn handle_diag_rpc(
    cmd: AgentCommand,
    secret_sentinel: &str,
    trace: &Arc<Mutex<DiagPeerTrace>>,
) -> AgentResponse {
    let mut t = trace.lock().unwrap();
    match cmd {
        AgentCommand::RunNodeNetProbe(req) => {
            t.commands.push("RunNodeNetProbe".to_owned());
            if t.fail_next_net_probe {
                t.fail_next_net_probe = false;
                return AgentResponse::Error {
                    code: common::ErrorCode::Forbidden,
                    message: format!("SSRF target blocked token={secret_sentinel}"),
                };
            }
            AgentResponse::NodeNetProbeResult(NetProbeResult {
                probe_kind: req.probe_kind,
                target: req.target,
                ok: true,
                latency_ms: 14,
                resolved_ips: vec!["93.184.216.34".to_owned()],
                http_status: (req.probe_kind == NetProbeKind::Http).then_some(200),
                tls_subject: None,
                tls_issuer: None,
                tls_not_after: None,
                tls_days_remaining: None,
                tls_protocol: None,
                body_snippet: Some(format!("ok status token={secret_sentinel}")),
                error: None,
            })
        }
        AgentCommand::InspectTcpSocketSummary => {
            t.commands.push("InspectTcpSocketSummary".to_owned());
            let mut states = BTreeMap::new();
            states.insert(TcpSocketState::Established, 42);
            states.insert(TcpSocketState::TimeWait, 7);
            states.insert(TcpSocketState::Listen, 5);
            AgentResponse::TcpSocketSummary(TcpSocketSummary {
                total_sockets: 54,
                states,
                top_remote_peers: vec![RemotePeerCount {
                    remote_ip: "198.51.100.25".to_owned(),
                    connection_count: 19,
                    established_count: 17,
                    time_wait_count: 2,
                }],
                truncated: false,
                collected_at: Utc::now(),
            })
        }
        AgentCommand::ReadKernelAndPriorityJournal(req) => {
            t.commands.push("ReadKernelAndPriorityJournal".to_owned());
            let oom_msg =
                format!("OOM killer: Out of memory: Killed process 9123 token={secret_sentinel}");
            let ok_msg = "nginx worker steady state".to_owned();
            let ssh_msg = "Accepted publickey for root".to_owned();
            let entries = vec![
                json!({
                    "timestamp": "2026-12-13T11:55:00+00:00",
                    "priority": 3,
                    "unit": "kernel",
                    "message": oom_msg,
                }),
                json!({
                    "timestamp": "2026-12-13T11:56:00+00:00",
                    "priority": 6,
                    "unit": "nginx.service",
                    "message": ok_msg,
                }),
                json!({
                    "timestamp": "2026-12-13T11:57:00+00:00",
                    "priority": 6,
                    "unit": "sshd.service",
                    "message": ssh_msg,
                }),
            ];
            AgentResponse::CommandOk {
                message: Some(format!(
                    "2026-12-13T11:55:00+00:00 [p3] kernel: {oom_msg}\n2026-12-13T11:56:00+00:00 [p6] nginx.service: {ok_msg}"
                )),
                detail: Some(json!({
                    "kernel_only": req.kernel_only,
                    "max_priority": req.max_priority,
                    "unit": req.unit.as_ref().map(|u| u.as_str()),
                    "lines": req.lines,
                    "since_secs": req.since_secs,
                    "entry_count": entries.len(),
                    "truncated": false,
                    "entries": entries,
                })),
            }
        }
        AgentCommand::InspectSysctl(req) => {
            t.commands.push("InspectSysctl".to_owned());
            t.last_sysctl_prefix = req.prefix.clone();
            AgentResponse::SysctlInspection(InspectSysctlResponse {
                entries: vec![
                    SysctlEntry {
                        key: "net.core.somaxconn".to_owned(),
                        value: "4096".to_owned(),
                        managed: true,
                        writable: true,
                    },
                    SysctlEntry {
                        key: "net.core.somaxconn_extra".to_owned(),
                        value: "2048".to_owned(),
                        managed: false,
                        writable: true,
                    },
                    SysctlEntry {
                        key: "net.core.rmem_max".to_owned(),
                        value: "16777216".to_owned(),
                        managed: false,
                        writable: true,
                    },
                ],
                managed_file: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
                truncated: false,
                collected_at: Utc::now(),
            })
        }
        AgentCommand::ApplySysctlDropIn(req) => {
            t.commands.push("ApplySysctlDropIn".to_owned());
            t.sysctl_apply_count += 1;
            if t.fail_next_sysctl_apply {
                t.fail_next_sysctl_apply = false;
                return AgentResponse::Error {
                    code: common::ErrorCode::InternalError,
                    message: format!("sysctl -p failed token={secret_sentinel}"),
                };
            }
            AgentResponse::SysctlDropInApplied(ApplySysctlDropInResponse {
                applied: req.entries,
                drop_in_path: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
                persisted: req.persist,
                applied_at: Utc::now(),
            })
        }
        AgentCommand::AuditHostSshAndUsers => {
            t.commands.push("AuditHostSshAndUsers".to_owned());
            AgentResponse::HostSshPosture(Box::new(HostSshPostureReport {
                sshd_installed: true,
                sshd_active: true,
                permit_root_login: Some("prohibit-password".to_owned()),
                password_authentication: Some(false),
                pubkey_authentication: Some(true),
                ssh_port: Some(22),
                login_users: vec![LoginUserSummary {
                    username: "deploy".to_owned(),
                    uid: 1000,
                    gid: 1000,
                    home_dir: "/home/deploy".to_owned(),
                    shell: "/bin/bash".to_owned(),
                    is_locked: false,
                    has_sudo_group: true,
                    authorized_keys_count: 1,
                }],
                authorized_keys: vec![AuthorizedKeySummary {
                    username: "deploy".to_owned(),
                    key_type: "ssh-ed25519".to_owned(),
                    fingerprint_sha256: "SHA256:syntheticFingerprintStage9M3Test".to_owned(),
                    comment: Some(format!("deploy@ops token={secret_sentinel}")),
                    has_options: false,
                }],
                sudo_nopasswd: vec![SudoNopasswdSummary {
                    source_file: "/etc/sudoers.d/90-deploy".to_owned(),
                    principal: "deploy".to_owned(),
                    rule_summary: format!(
                        "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl token={secret_sentinel}"
                    ),
                }],
                warnings: vec!["sudo NOPASSWD rule detected for deploy".to_owned()],
                collected_at: Utc::now(),
            }))
        }
        AgentCommand::AnalyzeDiskUsage(req) => {
            t.commands.push("AnalyzeDiskUsage".to_owned());
            t.last_disk_usage_path = Some(req.root_path.clone());
            t.last_disk_usage_depth = Some(req.max_depth);
            t.last_disk_usage_top_n = Some(req.top_n);
            AgentResponse::DiskUsageReport(DiskUsageResponse {
                root_path: req.root_path.clone(),
                total_bytes: 1_048_576,
                visited_entries: 18,
                truncated: false,
                truncated_reason: None,
                root: DiskUsageNode {
                    path: req.root_path.clone(),
                    size_bytes: 1_048_576,
                    file_count: 14,
                    dir_count: 4,
                    is_dir: true,
                    children: vec![DiskUsageNode {
                        path: format!("{}/nginx", req.root_path.trim_end_matches('/')),
                        size_bytes: 786_432,
                        file_count: 9,
                        dir_count: 1,
                        is_dir: true,
                        children: Vec::new(),
                    }],
                },
                elapsed_ms: 11,
                collected_at: Utc::now(),
            })
        }
        other => AgentResponse::Error {
            code: common::ErrorCode::InvalidInput,
            message: format!("unexpected command in diagnostics peer: {other:?}"),
        },
    }
}

async fn http_call(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    extra_headers: &[(&str, String)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    for (k, v) in extra_headers {
        b = b.header(*k, v);
    }
    if let Some(payload) = body {
        b = b.json(&payload);
    }
    let resp = b.send().await.expect("HTTP request must succeed");
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    let val = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "raw": txt }));
    (status, val)
}

async fn set_custom_policy_and_grants(
    migrator: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    custom_policy_only: bool,
    grants: &[(&str, &str, Option<&str>, &str)],
) -> Result<(), String> {
    let mut tx = begin_workspace_tx(migrator, ws)
        .await
        .map_err(|e| format!("begin_workspace_tx grants: {e}"))?;
    sqlx::query(
        "UPDATE workspace_members SET custom_policy_only = $3 WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws.as_uuid())
    .bind(uid.as_uuid())
    .bind(custom_policy_only)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("update custom_policy_only: {e}"))?;

    for &(cap, kind, rid, effect) in grants {
        sqlx::query(
            "INSERT INTO iam_resource_grants \
             (workspace_id, user_id, capability, resource_kind, resource_id, effect) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ws.as_uuid())
        .bind(uid.as_uuid())
        .bind(cap)
        .bind(kind)
        .bind(rid)
        .bind(effect)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert grant {cap}/{kind}: {e}"))?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("commit grants: {e}"))?;
    Ok(())
}

// =============================================================================
// Class 1: All 7 M9.3 Endpoints End-to-End (HTTP -> PG16 -> TunnelHub -> WS Agent)
// =============================================================================

#[tokio::test]
async fn stage9_m3_class1_all_seven_endpoints_real_pg16_and_tunnel_roundtrip() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin1_uid = UserId::new_v4();
    let admin2_uid = UserId::new_v4();
    let secret_sentinel = synthetic_secret_token();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                admin1_uid,
                &format!("m93-c1-a1-{ws}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws,
                admin2_uid,
                &format!("m93-c1-a2-{ws}@example.test"),
                "admin",
            )
            .await?;

            let state = build_s6b_test_state(app_pool.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, server_handle) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&migrator, &state, ws, admin1_uid).await;
            let jwt_a2 = create_test_session_jwt(&migrator, &state, ws, admin2_uid).await;

            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, "diag-node-c1", RuntimeKind::BareMetal, false)
                    .await?;

            let trace = Arc::new(Mutex::new(DiagPeerTrace::default()));
            let peer_handle = spawn_diag_tunnel_peer(
                ws_url,
                agent_token,
                secret_sentinel.clone(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            // 1. POST /api/v1/hosts/{id}/diagnostics/net-probe (with query secret stripped in audit)
            let probe_url_with_secret = format!(
                "https://example.com/healthz?{}={secret_sentinel}",
                concat!("access_", "token")
            );
            let (st1, body1) = http_call(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_id}/diagnostics/net-probe"),
                &jwt_a1,
                ws,
                &[],
                Some(json!({
                    "probe_kind": "http",
                    "target": probe_url_with_secret,
                    "http_method": "GET",
                    "timeout_ms": 2500,
                    "allow_private_targets": false
                })),
            )
            .await;
            assert_eq!(st1, StatusCode::OK, "net-probe failed: {body1}");
            assert_eq!(body1["data"]["ok"], true);
            assert_eq!(body1["data"]["http_status"], 200);
            assert!(
                !body1["data"]["body_snippet"]
                    .as_str()
                    .unwrap_or("")
                    .contains(&secret_sentinel),
                "net-probe body_snippet must redact secrets: {body1}"
            );

            // 2. GET /api/v1/hosts/{id}/diagnostics/sockets
            let (st2, body2) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_id}/diagnostics/sockets"),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st2, StatusCode::OK, "sockets failed: {body2}");
            assert_eq!(body2["data"]["total_sockets"], 54);
            assert_eq!(body2["data"]["states"]["established"], 42);
            assert_eq!(body2["data"]["top_remote_peers"][0]["remote_ip"], "198.51.100.25");

            // 3. GET /api/v1/hosts/{id}/diagnostics/kernel-journal (with case-insensitive grep + redaction + sshd drop)
            let (st3, body3) = http_call(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/hosts/{node_id}/diagnostics/kernel-journal?kernel_only=true&max_priority=4&lines=50&since_secs=3600&grep=OOM"
                ),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st3, StatusCode::OK, "kernel-journal failed: {body3}");
            assert_eq!(body3["data"]["kernel_only"], true);
            assert_eq!(body3["data"]["max_priority"], 4);
            assert_eq!(body3["data"]["entry_count"], 1);
            let entries3 = body3["data"]["entries"].as_array().unwrap();
            assert_eq!(entries3.len(), 1);
            assert_eq!(entries3[0]["unit"], "kernel");
            assert_eq!(entries3[0]["priority"], 3);
            let msg3 = entries3[0]["message"].as_str().unwrap();
            assert!(msg3.contains("Out of memory"), "expected OOM line: {msg3}");
            assert!(
                !msg3.contains(&secret_sentinel),
                "kernel-journal entry message must redact secret: {msg3}"
            );
            assert!(
                !body3["data"]["output"]
                    .as_str()
                    .unwrap_or("")
                    .contains(&secret_sentinel),
                "kernel-journal output must redact secret"
            );

            // 4. GET /api/v1/hosts/{id}/diagnostics/sysctl?prefix=net.core&search=somax&limit=1
            let (st4, body4) = http_call(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/hosts/{node_id}/diagnostics/sysctl?prefix=net.core&search=SOMAX&limit=1"
                ),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st4, StatusCode::OK, "sysctl GET failed: {body4}");
            assert_eq!(body4["data"]["entries"].as_array().unwrap().len(), 1);
            assert_eq!(body4["data"]["entries"][0]["key"], "net.core.somaxconn");
            assert_eq!(body4["data"]["truncated"], true);

            // 5. PUT /api/v1/hosts/{id}/diagnostics/sysctl (v13 4-Eyes order-independent + Step-Up)
            let approval_entries = vec![
                SysctlKeyValue {
                    key: "vm.swappiness".to_owned(),
                    value: "10".to_owned(),
                },
                SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "4096".to_owned(),
                },
            ];
            let v13_payload =
                build_host_sysctl_apply_approval_payload(node_id, &approval_entries, true);
            let approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_SYSCTL_WRITE,
                &node_id.to_string(),
                v13_payload,
            )
            .await;
            let step_up_tok = mint_bound_step_up_token(
                &state,
                ws,
                admin1_uid,
                ACTION_HOST_SYSCTL_WRITE,
                &node_id.to_string(),
            )
            .await;
            // Send entries in reversed order vs approval creation to prove canonical v13 sorting parity.
            let (st5, body5) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_id}/diagnostics/sysctl"),
                &jwt_a1,
                ws,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok),
                ],
                Some(json!({
                    "entries": [
                        { "key": "net.core.somaxconn", "value": "4096" },
                        { "key": "vm.swappiness", "value": "10" }
                    ],
                    "persist": true
                })),
            )
            .await;
            assert_eq!(st5, StatusCode::OK, "sysctl PUT failed: {body5}");
            assert_eq!(body5["data"]["persisted"], true);
            assert_eq!(body5["data"]["applied"].as_array().unwrap().len(), 2);

            // 6. GET /api/v1/hosts/{id}/diagnostics/ssh-posture
            let (st6, body6) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_id}/diagnostics/ssh-posture"),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st6, StatusCode::OK, "ssh-posture failed: {body6}");
            assert_eq!(body6["data"]["sshd_active"], true);
            assert_eq!(body6["data"]["password_authentication"], false);
            assert_eq!(body6["data"]["login_users"][0]["username"], "deploy");
            assert!(
                !body6["data"]["authorized_keys"][0]["comment"]
                    .as_str()
                    .unwrap_or("")
                    .contains(&secret_sentinel),
                "ssh-posture authorized_keys comment must redact secrets: {body6}"
            );
            assert!(
                !body6["data"]["sudo_nopasswd"][0]["rule_summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains(&secret_sentinel),
                "ssh-posture sudo_nopasswd rule_summary must redact secrets: {body6}"
            );

            // 7. GET /api/v1/hosts/{id}/files/disk-usage?path=/var/log&max_depth=3&top_n=10
            let (st7, body7) = http_call(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/hosts/{node_id}/files/disk-usage?path=/var/log&max_depth=3&top_n=10"
                ),
                &jwt_a1,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st7, StatusCode::OK, "disk-usage failed: {body7}");
            assert_eq!(body7["data"]["root_path"], "/var/log");
            assert_eq!(body7["data"]["total_bytes"], 1_048_576);
            assert_eq!(body7["data"]["root"]["children"][0]["path"], "/var/log/nginx");

            // Verify peer received all 7 exact RPCs with expected parameters
            {
                let g = trace.lock().unwrap();
                assert_eq!(g.commands.len(), 7, "expected 7 RPCs: {:?}", g.commands);
                assert_eq!(g.last_sysctl_prefix.as_deref(), Some("net.core"));
                assert_eq!(g.last_disk_usage_path.as_deref(), Some("/var/log"));
                assert_eq!(g.last_disk_usage_depth, Some(3));
                assert_eq!(g.last_disk_usage_top_n, Some(10));
            }

            // Verify PG16 audit_events persistence & zero query-secret leakage
            let mut tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("begin audit check tx: {e}"))?;
            let audit_rows = sqlx::query(
                "SELECT action, step_up, metadata FROM audit_events \
                 WHERE workspace_id = $1 AND action IN ('host.diagnostics.net_probe', 'host.diagnostics.sysctl_applied') \
                 ORDER BY occurred_at ASC",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| format!("fetch audit_events: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit audit tx: {e}"))?;

            assert_eq!(audit_rows.len(), 2, "expected 2 diagnostics audit events");
            let net_row = audit_rows
                .iter()
                .find(|r| r.try_get::<String, _>("action").unwrap() == "host.diagnostics.net_probe")
                .expect("missing host.diagnostics.net_probe audit event");
            let net_meta: Value = net_row.try_get("metadata").unwrap();
            let net_meta_str = net_meta.to_string();
            assert!(
                !net_meta_str.contains(&secret_sentinel) && !net_meta_str.contains('?'),
                "net_probe audit metadata must strip query string & secrets: {net_meta_str}"
            );
            assert_eq!(net_meta["target"], "https://example.com/healthz");

            let sysctl_row = audit_rows
                .iter()
                .find(|r| {
                    r.try_get::<String, _>("action").unwrap() == "host.diagnostics.sysctl_applied"
                })
                .expect("missing host.diagnostics.sysctl_applied audit event");
            let sysctl_step_up: bool = sysctl_row.try_get("step_up").unwrap();
            assert!(sysctl_step_up, "sysctl_applied audit must record step_up=true");
            let sysctl_meta: Value = sysctl_row.try_get("metadata").unwrap();
            assert_eq!(sysctl_meta["persist"], true);
            assert_eq!(sysctl_meta["applied_count"], 2);

            shutdown.cancel();
            let _ = peer_handle.await;
            let _ = server_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator.clone(), vec![ws], vec![admin1_uid, admin2_uid]),
    )
    .await;
}

// =============================================================================
// Class 2: IAM Isolation, Cross-Workspace, 4-Eyes Tamper & Pre-Tunnel Rejection
// =============================================================================

#[tokio::test]
async fn stage9_m3_class2_iam_cross_workspace_four_eyes_tamper_and_pre_tunnel_validation() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1_uid = UserId::new_v4();
    let admin2_uid = UserId::new_v4();
    let operator_uid = UserId::new_v4();
    let viewer_uid = UserId::new_v4();
    let user_c_uid = UserId::new_v4();
    let custom_files_reader_uid = UserId::new_v4();
    let denied_op_uid = UserId::new_v4();
    let cluster2_admin_uid = UserId::new_v4();
    let ws_b_admin_uid = UserId::new_v4();
    let secret_sentinel = synthetic_secret_token();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws_a,
                admin1_uid,
                &format!("m93-c2-a1-{ws_a}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                admin2_uid,
                &format!("m93-c2-a2-{ws_a}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                operator_uid,
                &format!("m93-c2-op-{ws_a}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                viewer_uid,
                &format!("m93-c2-vw-{ws_a}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                user_c_uid,
                &format!("m93-c2-uc-{ws_a}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                custom_files_reader_uid,
                &format!("m93-c2-fr-{ws_a}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                denied_op_uid,
                &format!("m93-c2-dn-{ws_a}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                cluster2_admin_uid,
                &format!("m93-c2-cl-{ws_a}@example.test"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &migrator,
                ws_b,
                ws_b_admin_uid,
                &format!("m93-c2-wsb-{ws_b}@example.test"),
                "admin",
            )
            .await?;

            // Create two clusters in WS-A and bind node_a to cluster_1
            let cluster_1 = ClusterId::new_v4();
            let cluster_2 = ClusterId::new_v4();
            {
                let mut tx = begin_workspace_tx(&migrator, ws_a)
                    .await
                    .map_err(|e| format!("begin cluster seed tx: {e}"))?;
                for (cid, name) in [(cluster_1, "c1"), (cluster_2, "c2")] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint) \
                         VALUES ($1, $2, $3, 'kubernetes', 'https://k8s.example.com:6443')",
                    )
                    .bind(cid.as_uuid())
                    .bind(ws_a.as_uuid())
                    .bind(format!("diag-{name}-{ws_a}"))
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("insert cluster {name}: {e}"))?;
                }
                tx.commit().await.map_err(|e| format!("commit clusters: {e}"))?;
            }

            let (node_a, agent_token) =
                create_test_node(&app_pool, ws_a, "diag-node-c2", RuntimeKind::Kubernetes, false)
                    .await?;
            {
                let mut tx = begin_workspace_tx(&migrator, ws_a)
                    .await
                    .map_err(|e| format!("begin node cluster bind: {e}"))?;
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2 AND workspace_id = $3")
                    .bind(cluster_1.as_uuid())
                    .bind(node_a.as_uuid())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("bind node_a to cluster_1: {e}"))?;
                sqlx::query(
                    "UPDATE workspace_members SET allowed_cluster_ids = $1 \
                     WHERE workspace_id = $2 AND user_id = $3",
                )
                .bind(vec![cluster_2.as_uuid()])
                .bind(ws_a.as_uuid())
                .bind(cluster2_admin_uid.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("restrict cluster2_admin: {e}"))?;
                tx.commit().await.map_err(|e| format!("commit node cluster bind: {e}"))?;
            }

            // custom_policy_only User-C has ONLY logs:read (no hosts:read, sysops:read, sysops:write, host_files:read)
            set_custom_policy_and_grants(
                &migrator,
                ws_a,
                user_c_uid,
                true,
                &[("logs:read", "*", None, "allow")],
            )
            .await?;

            // custom_policy_only member granted explicit host_files:read on node_a
            let node_a_str = node_a.to_string();
            set_custom_policy_and_grants(
                &migrator,
                ws_a,
                custom_files_reader_uid,
                true,
                &[("host_files:read", "node", Some(node_a_str.as_str()), "allow")],
            )
            .await?;

            // denied_op_uid has explicit Deny on node_a for hosts:read and sysops:read
            set_custom_policy_and_grants(
                &migrator,
                ws_a,
                denied_op_uid,
                false,
                &[
                    ("hosts:read", "node", Some(node_a_str.as_str()), "deny"),
                    ("sysops:read", "node", Some(node_a_str.as_str()), "deny"),
                ],
            )
            .await?;

            let state = build_s6b_test_state(app_pool.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, server_handle) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&migrator, &state, ws_a, admin1_uid).await;
            let jwt_a2 = create_test_session_jwt(&migrator, &state, ws_a, admin2_uid).await;
            let jwt_op = create_test_session_jwt(&migrator, &state, ws_a, operator_uid).await;
            let jwt_vw = create_test_session_jwt(&migrator, &state, ws_a, viewer_uid).await;
            let jwt_uc = create_test_session_jwt(&migrator, &state, ws_a, user_c_uid).await;
            let jwt_fr =
                create_test_session_jwt(&migrator, &state, ws_a, custom_files_reader_uid).await;
            let jwt_dn = create_test_session_jwt(&migrator, &state, ws_a, denied_op_uid).await;
            let jwt_cl2 =
                create_test_session_jwt(&migrator, &state, ws_a, cluster2_admin_uid).await;
            let jwt_wsb = create_test_session_jwt(&migrator, &state, ws_b, ws_b_admin_uid).await;

            let trace = Arc::new(Mutex::new(DiagPeerTrace::default()));
            let peer_handle = spawn_diag_tunnel_peer(
                ws_url,
                agent_token,
                secret_sentinel.clone(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &jwt_a1, ws_a, node_a).await;

            let valid_probe_body = json!({
                "probe_kind": "dns",
                "target": "example.com",
                "timeout_ms": 1500
            });
            let valid_sysctl_body = json!({
                "entries": [{ "key": "vm.swappiness", "value": "10" }],
                "persist": true
            });

            let all_seven: Vec<(Method, String, Option<Value>)> = vec![
                (
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                    Some(valid_probe_body.clone()),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sockets"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal?kernel_only=true"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                    None,
                ),
                (
                    Method::PUT,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                    Some(valid_sysctl_body.clone()),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/ssh-posture"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log"),
                    None,
                ),
            ];

            // 1. Cross-workspace WS-B Admin calling WS-A node -> 404 on all 7
            for (method, url, body) in &all_seven {
                let (st, resp) =
                    http_call(&client, method.clone(), url, &jwt_wsb, ws_b, &[], body.clone()).await;
                assert_eq!(
                    st,
                    StatusCode::NOT_FOUND,
                    "cross-workspace {method} {url} must return 404: {resp}"
                );
            }

            // 2. custom_policy_only User-C without required caps -> 403 on all 7
            for (method, url, body) in &all_seven {
                let (st, resp) =
                    http_call(&client, method.clone(), url, &jwt_uc, ws_a, &[], body.clone()).await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "User-C {method} {url} must return 403: {resp}"
                );
            }

            // 3. allowed_cluster_ids mismatch -> 403
            for (method, url, body) in &all_seven {
                let (st, resp) =
                    http_call(&client, method.clone(), url, &jwt_cl2, ws_a, &[], body.clone()).await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "cluster2_admin {method} {url} must return 403: {resp}"
                );
            }

            // 4. Explicit Deny grant on node_a -> 403
            for (method, url, body) in [
                (
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                    Some(valid_probe_body.clone()),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sockets"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal"),
                    None,
                ),
            ] {
                let (st, resp) =
                    http_call(&client, method.clone(), &url, &jwt_dn, ws_a, &[], body).await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "explicit Deny {method} {url} must return 403: {resp}"
                );
            }

            // 5. Viewer 403 on POST net-probe, PUT sysctl & GET files/disk-usage (Admin OS-root);
            //    Operator 403 on PUT sysctl & GET files/disk-usage.
            let (st_vw_probe, _) = http_call(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                &jwt_vw,
                ws_a,
                &[],
                Some(valid_probe_body.clone()),
            )
            .await;
            assert_eq!(st_vw_probe, StatusCode::FORBIDDEN);

            let (st_vw_du, _) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log"),
                &jwt_vw,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_vw_du, StatusCode::FORBIDDEN);

            let (st_op_du, _) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log"),
                &jwt_op,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_op_du, StatusCode::FORBIDDEN);

            let (st_vw_sysctl, _) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_vw,
                ws_a,
                &[],
                Some(valid_sysctl_body.clone()),
            )
            .await;
            assert_eq!(st_vw_sysctl, StatusCode::FORBIDDEN);

            let (st_op_sysctl, _) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_op,
                ws_a,
                &[],
                Some(valid_sysctl_body.clone()),
            )
            .await;
            assert_eq!(st_op_sysctl, StatusCode::FORBIDDEN);

            // 6. Tampered/mismatched v13 4-Eyes payload on PUT sysctl -> 403 BEFORE tunneling
            let v13_payload = build_host_sysctl_apply_approval_payload(
                node_a,
                &[SysctlKeyValue {
                    key: "vm.swappiness".to_owned(),
                    value: "10".to_owned(),
                }],
                true,
            );
            let approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_SYSCTL_WRITE,
                &node_a.to_string(),
                v13_payload,
            )
            .await;
            let step_up_tok = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1_uid,
                ACTION_HOST_SYSCTL_WRITE,
                &node_a.to_string(),
            )
            .await;

            // Tamper value 10 -> 20
            let (st_tamper_val, resp_tv) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_a1,
                ws_a,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id.clone()),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok.clone()),
                ],
                Some(json!({
                    "entries": [{ "key": "vm.swappiness", "value": "20" }],
                    "persist": true
                })),
            )
            .await;
            assert_eq!(
                st_tamper_val,
                StatusCode::FORBIDDEN,
                "tampered sysctl value must fail 403: {resp_tv}"
            );

            // Tamper persist true -> false
            let (st_tamper_persist, resp_tp) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_a1,
                ws_a,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id.clone()),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok.clone()),
                ],
                Some(json!({
                    "entries": [{ "key": "vm.swappiness", "value": "10" }],
                    "persist": false
                })),
            )
            .await;
            assert_eq!(
                st_tamper_persist,
                StatusCode::FORBIDDEN,
                "tampered sysctl persist flag must fail 403: {resp_tp}"
            );

            // Missing X-Step-Up-Token -> 403
            let (st_no_stepup, _) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_a1,
                ws_a,
                &[(X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id.clone())],
                Some(valid_sysctl_body.clone()),
            )
            .await;
            assert_eq!(st_no_stepup, StatusCode::FORBIDDEN);

            // Missing X-Approval-Request-Id -> 403
            let (st_no_approval, _) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_a1,
                ws_a,
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok.clone())],
                Some(valid_sysctl_body.clone()),
            )
            .await;
            assert_eq!(st_no_approval, StatusCode::FORBIDDEN);

            // 7. Invalid wire inputs (400) rejected BEFORE tunneling
            let invalid_400_cases: Vec<(Method, String, Option<Value>)> = vec![
                (
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                    Some(json!({ "probe_kind": "tcp", "target": "example.com" })),
                ),
                (
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                    Some(json!({ "probe_kind": "http", "target": "https://user@example.com/health" })),
                ),
                (
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                    Some(json!({ "probe_kind": "http", "target": "http://example.com:0/health" })),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal?lines=0"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal?max_priority=9"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal?since_secs=10"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl?prefix=INVALID_PREFIX"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl?limit=0"),
                    None,
                ),
                (
                    Method::PUT,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                    Some(json!({ "entries": [], "persist": true })),
                ),
                (
                    Method::PUT,
                    format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                    Some(json!({ "entries": [{ "key": "vm.swappiness", "value": "10;id" }], "persist": true })),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/../etc"),
                    None,
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log&max_depth=9"),
                    None,
                ),
            ];
            for (method, url, body) in invalid_400_cases {
                let (st, resp) =
                    http_call(&client, method.clone(), &url, &jwt_a1, ws_a, &[], body).await;
                assert_eq!(
                    st,
                    StatusCode::BAD_REQUEST,
                    "invalid wire input {method} {url} must return 400: {resp}"
                );
            }

            // 8. Denylisted targets rejected BEFORE tunneling (openssh.service, kernel.*, fs.suid_dumpable)
            for denied_unit in ["openssh.service", "sshd.service"] {
                let (st, resp) = http_call(
                    &client,
                    Method::GET,
                    &format!(
                        "{base}/api/v1/hosts/{node_a}/diagnostics/kernel-journal?unit={denied_unit}"
                    ),
                    &jwt_a1,
                    ws_a,
                    &[],
                    None,
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "denied journal unit {denied_unit} must return 403 before tunneling: {resp}"
                );
            }

            for denied_key in ["kernel.hostname", "fs.suid_dumpable"] {
                let (st, resp) = http_call(
                    &client,
                    Method::PUT,
                    &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                    &jwt_a1,
                    ws_a,
                    &[
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id.clone()),
                        (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok.clone()),
                    ],
                    Some(json!({
                        "entries": [{ "key": denied_key, "value": "1" }],
                        "persist": true
                    })),
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "denied sysctl key {denied_key} must return 403 before tunneling: {resp}"
                );
            }

            // CRITICAL: Assert ZERO RPC commands ever crossed the tunnel for all rejections above!
            assert_eq!(
                trace.lock().unwrap().commands.len(),
                0,
                "rejected IAM/tamper/invalid/denylisted requests must NEVER hit tunnel: {:?}",
                trace.lock().unwrap().commands
            );

            // Positive sanity: Viewer CAN read sockets; Admin & custom host_files:read CAN read disk-usage;
            // Operator CAN run POST net-probe.
            let (st_vw_sock, _) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sockets"),
                &jwt_vw,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_vw_sock, StatusCode::OK);

            let (st_adm_du, _) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log"),
                &jwt_a1,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_adm_du, StatusCode::OK);

            let (st_fr_du, _) = http_call(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_a}/files/disk-usage?path=/var/log"),
                &jwt_fr,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_fr_du, StatusCode::OK);

            let (st_op_probe, _) = http_call(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                &jwt_op,
                ws_a,
                &[],
                Some(valid_probe_body),
            )
            .await;
            assert_eq!(st_op_probe, StatusCode::OK);

            // 9. Agent-rejected net-probe (e.g. SSRF) records sanitized host.diagnostics.net_probe_failed audit
            trace.lock().unwrap().fail_next_net_probe = true;
            let ssrf_url = format!(
                "https://example.com/probe?{}={secret_sentinel}",
                concat!("access_", "token")
            );
            let (st_probe_fail, _) = http_call(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/net-probe"),
                &jwt_op,
                ws_a,
                &[],
                Some(json!({
                    "probe_kind": "http",
                    "target": ssrf_url,
                    "timeout_ms": 1500
                })),
            )
            .await;
            assert_eq!(st_probe_fail, StatusCode::FORBIDDEN);

            // 10. Agent-rejected PUT sysctl records host.diagnostics.sysctl_apply_failed audit
            trace.lock().unwrap().fail_next_sysctl_apply = true;
            let (st_sysctl_fail, _) = http_call(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_a}/diagnostics/sysctl"),
                &jwt_a1,
                ws_a,
                &[
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok),
                ],
                Some(valid_sysctl_body),
            )
            .await;
            assert_eq!(st_sysctl_fail, StatusCode::INTERNAL_SERVER_ERROR);

            let mut tx = begin_workspace_tx(&app_pool, ws_a)
                .await
                .map_err(|e| format!("begin c2 fail-audit tx: {e}"))?;
            let fail_audits = sqlx::query(
                "SELECT action, step_up, metadata FROM audit_events \
                 WHERE workspace_id = $1 \
                   AND action IN ('host.diagnostics.net_probe_failed', 'host.diagnostics.sysctl_apply_failed') \
                 ORDER BY occurred_at ASC",
            )
            .bind(ws_a.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| format!("query fail audits: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("commit c2 fail-audit tx: {e}"))?;

            assert_eq!(fail_audits.len(), 2, "expected both failure audit events");
            let np_fail = fail_audits
                .iter()
                .find(|r| {
                    r.try_get::<String, _>("action").unwrap()
                        == "host.diagnostics.net_probe_failed"
                })
                .expect("missing host.diagnostics.net_probe_failed audit");
            let np_fail_meta: Value = np_fail.try_get("metadata").unwrap();
            let np_fail_str = np_fail_meta.to_string();
            assert!(
                !np_fail_str.contains(&secret_sentinel) && !np_fail_str.contains('?'),
                "net_probe_failed audit must strip query & redact secrets: {np_fail_str}"
            );
            assert_eq!(np_fail_meta["target"], "https://example.com/probe");

            let sc_fail = fail_audits
                .iter()
                .find(|r| {
                    r.try_get::<String, _>("action").unwrap()
                        == "host.diagnostics.sysctl_apply_failed"
                })
                .expect("missing host.diagnostics.sysctl_apply_failed audit");
            assert!(
                sc_fail.try_get::<bool, _>("step_up").unwrap(),
                "sysctl_apply_failed audit must preserve step_up=true"
            );
            let sc_fail_meta: Value = sc_fail.try_get("metadata").unwrap();
            assert!(
                !sc_fail_meta.to_string().contains(&secret_sentinel),
                "sysctl_apply_failed audit must redact secrets: {sc_fail_meta}"
            );

            shutdown.cancel();
            let _ = peer_handle.await;
            let _ = server_handle.await;
            Ok(())
        },
        || {
            teardown_lifo(
                migrator.clone(),
                vec![ws_a, ws_b],
                vec![
                    admin1_uid,
                    admin2_uid,
                    operator_uid,
                    viewer_uid,
                    user_c_uid,
                    custom_files_reader_uid,
                    denied_op_uid,
                    cluster2_admin_uid,
                    ws_b_admin_uid,
                ],
            )
        },
    )
    .await;
}

// =============================================================================
// Class 3: Concurrent Dual-Request PUT /diagnostics/sysctl Single-Use 4-Eyes Race
// =============================================================================

#[tokio::test]
async fn stage9_m3_class3_concurrent_dual_sysctl_single_use_approval_race() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin1_uid = UserId::new_v4();
    let admin2_uid = UserId::new_v4();
    let secret_sentinel = synthetic_secret_token();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                admin1_uid,
                &format!("m93-c3-a1-{ws}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws,
                admin2_uid,
                &format!("m93-c3-a2-{ws}@example.test"),
                "admin",
            )
            .await?;

            let state = build_s6b_test_state(app_pool.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, server_handle) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&migrator, &state, ws, admin1_uid).await;
            let jwt_a2 = create_test_session_jwt(&migrator, &state, ws, admin2_uid).await;

            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, "diag-node-c3", RuntimeKind::BareMetal, false)
                    .await?;

            let trace = Arc::new(Mutex::new(DiagPeerTrace::default()));
            let peer_handle = spawn_diag_tunnel_peer(
                ws_url,
                agent_token,
                secret_sentinel,
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            let entries = vec![SysctlKeyValue {
                key: "net.core.somaxconn".to_owned(),
                value: "8192".to_owned(),
            }];
            let v13_payload = build_host_sysctl_apply_approval_payload(node_id, &entries, true);
            let approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_SYSCTL_WRITE,
                &node_id.to_string(),
                v13_payload,
            )
            .await;

            // Two valid bound Step-Up tokens so both racers reach the single-use 4-Eyes CAS barrier
            let step_up_1 = mint_bound_step_up_token(
                &state,
                ws,
                admin1_uid,
                ACTION_HOST_SYSCTL_WRITE,
                &node_id.to_string(),
            )
            .await;
            let step_up_2 = mint_bound_step_up_token(
                &state,
                ws,
                admin1_uid,
                ACTION_HOST_SYSCTL_WRITE,
                &node_id.to_string(),
            )
            .await;

            let barrier = Arc::new(Barrier::new(2));
            let url = format!("{base}/api/v1/hosts/{node_id}/diagnostics/sysctl");
            let body = json!({
                "entries": [{ "key": "net.core.somaxconn", "value": "8192" }],
                "persist": true
            });

            let mut tasks = Vec::new();
            for tok in [step_up_1, step_up_2] {
                let c = client.clone();
                let u = url.clone();
                let j = jwt_a1.clone();
                let aid = approval_id.clone();
                let b = body.clone();
                let bar = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    bar.wait().await;
                    http_call(
                        &c,
                        Method::PUT,
                        &u,
                        &j,
                        ws,
                        &[
                            (X_APPROVAL_REQUEST_ID_HEADER.as_str(), aid),
                            (X_STEP_UP_TOKEN_HEADER.as_str(), tok),
                        ],
                        Some(b),
                    )
                    .await
                }));
            }

            let mut statuses = Vec::new();
            for handle in tasks {
                let (st, _resp) = handle.await.unwrap();
                statuses.push(st);
            }
            statuses.sort_by_key(|s| s.as_u16());
            assert_eq!(
                statuses,
                vec![StatusCode::OK, StatusCode::CONFLICT],
                "concurrent single-use v13 approval race must yield exactly 1 OK + 1 409 Conflict"
            );

            // Exactly 1 ApplySysctlDropIn RPC executed on the agent
            assert_eq!(
                trace.lock().unwrap().sysctl_apply_count,
                1,
                "agent must receive ApplySysctlDropIn exactly once"
            );

            // Verify PG16 change_requests status is 'consumed' and exact 1 sysctl_applied audit row
            let mut tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("begin c3 verify tx: {e}"))?;
            let status_str: String = sqlx::query_scalar(
                "SELECT status FROM change_requests WHERE id = $1 AND workspace_id = $2",
            )
            .bind(Uuid::parse_str(&approval_id).unwrap())
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("query change_request status: {e}"))?;
            assert_eq!(status_str, "consumed");

            let applied_audits: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'host.diagnostics.sysctl_applied'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("count sysctl_applied audits: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("commit c3 verify tx: {e}"))?;
            assert_eq!(
                applied_audits, 1,
                "expected exactly 1 sysctl_applied audit row"
            );

            shutdown.cancel();
            let _ = peer_handle.await;
            let _ = server_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator.clone(), vec![ws], vec![admin1_uid, admin2_uid]),
    )
    .await;
}
