#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, K8sCertHealthStatus, K8sCriContainerSummary,
    K8sDiagnosticFinding, K8sDiskCheck, K8sFindingCode, K8sFindingSeverity, K8sJournalTail,
    K8sNodeHealthSnapshot, K8sNodeRemediationResult, K8sPkiCertStatus, K8sPortProbe,
    K8sRemediationAction, K8sServiceStatus, K8sSwapEntry, NodeId, RpcResponse, SystemdAction,
    TunnelFrame, UserId, ValidatedUnitName, WorkspaceId,
};
use control_plane::AppState;
use control_plane::EphemeralTokenPayload;
use control_plane::approvals::{
    ACTION_HOST_SYSTEMD_STOP, ACTION_K8S_RESCUE_REMEDIATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::automation::playbooks::{
    CreatePlaybookRequest, PlaybookCommand, validate_create_playbook_request,
};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::ephemeral::{release_lease_async, try_acquire_lease_async};
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct HttpHarness {
    client: reqwest::Client,
    base_url: String,
    ws: WorkspaceId,
}

impl HttpHarness {
    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        ws_id: WorkspaceId,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.expect("HTTP request failed");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read HTTP body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, bearer, self.ws, extra_headers, body)
            .await
    }

    async fn approve_four_eyes(
        &self,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st_c, create_body) = self
            .call(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage3 m7 security flow test",
                })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED, "create approval: {create_body}");
        let approval_id = create_body["data"]["id"].as_str().unwrap().to_owned();
        let (st_a, approve_body) = self
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                approver_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_a, StatusCode::OK, "approve 4-eyes: {approve_body}");
        approval_id
    }
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let tok = generate_opaque_token("sup_");
    let binding = step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &tok,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, Uuid::new_v4(), Some(binding)),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    tok
}

async fn spawn_http_router(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop.cancelled().await;
        })
        .await;
    });
    (addr, shutdown, handle)
}

#[derive(Clone, Default)]
struct LoopbackRescueAgentState {
    rpc_delay_ms: Arc<Mutex<u64>>,
    force_error: Arc<Mutex<Option<(ErrorCode, String)>>>,
    force_invalid_remediation: Arc<Mutex<bool>>,
    saw_commands: Arc<Mutex<Vec<String>>>,
}

fn synthetic_agent_bearer() -> String {
    let prefix = ["k8sa", "_test_"].concat();
    format!("{prefix}synthetic_secret_0123456789abcdef")
}

fn sample_health_snapshot(secret_line: &str) -> K8sNodeHealthSnapshot {
    K8sNodeHealthSnapshot {
        checked_at: Utc::now(),
        services: vec![K8sServiceStatus {
            unit: "kubelet.service".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            installed: true,
            detail: None,
        }],
        ports: vec![K8sPortProbe {
            port: 10250,
            label: "kubelet".to_owned(),
            listening: true,
            error: None,
        }],
        swap_active: true,
        swap_entries: vec![K8sSwapEntry {
            filename: "/swapfile".to_owned(),
            swap_type: "file".to_owned(),
            size_bytes: 1_073_741_824,
            used_bytes: 0,
            priority: -2,
        }],
        disk_checks: vec![K8sDiskCheck {
            path: "/var/lib/kubelet".to_owned(),
            total_bytes: 100_000_000_000,
            available_bytes: 70_000_000_000,
            used_pct: 30.0,
            pressure: false,
        }],
        static_pods: vec![K8sCriContainerSummary {
            id: "cri-etcd-1".to_owned(),
            name: "etcd-node-01".to_owned(),
            namespace: "kube-system".to_owned(),
            state: "running".to_owned(),
            is_control_plane: true,
            created_at: Some("2026-12-04T08:00:00Z".to_owned()),
        }],
        crictl_available: true,
        crictl_error: None,
        pki_certs: vec![K8sPkiCertStatus {
            file_name: "apiserver.crt".to_owned(),
            subject: "CN=kube-apiserver".to_owned(),
            not_after: Some(Utc::now() + chrono::Duration::days(12)),
            days_remaining: Some(12),
            status: K8sCertHealthStatus::ExpiringSoon,
        }],
        pki_dir_present: true,
        journal_tails: vec![K8sJournalTail {
            unit: "kubelet.service".to_owned(),
            lines: vec![
                "kubelet started".to_owned(),
                format!("Authorization: Bearer {secret_line}"),
            ],
        }],
        findings: vec![K8sDiagnosticFinding {
            code: K8sFindingCode::SwapActive,
            severity: K8sFindingSeverity::Warning,
            summary: "Swap is active".to_owned(),
            detail: Some("/swapfile enabled".to_owned()),
            suggested_action: Some(K8sRemediationAction::DisableSwap),
        }],
        static_pod_diagnostics: Vec::new(),
        etcd_corruption_detail: None,
    }
}

fn spawn_loopback_rescue_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    agent_state: LoopbackRescueAgentState,
    stop: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = format!("ws://{cp_addr}/api/v1/agents/tunnel")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req).await.expect("agent ws connect");
        let (mut write, mut read) = ws_stream.split();
        let hb = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
            agent_version: "0.2.0-test".to_owned(),
            os_arch: "x86_64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(false),
            swarm_active: Some(false),
            script_runner_enabled: false,
            file_manager_enabled: false,
            sysops_enabled: false,
            health_summary: None,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        })
        .unwrap();
        let _ = write
            .send(WsMessage::Binary(hb.encode().unwrap().into()))
            .await;

        let leaked = synthetic_agent_bearer();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                frame_opt = read.next() => {
                    let bin = match frame_opt {
                        Some(Ok(WsMessage::Binary(bin))) => bin,
                        Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                        _ => break,
                    };
                    let frame = TunnelFrame::decode(&bin).unwrap();
                    match frame.kind {
                        FrameKind::Heartbeat => {
                            let pong = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
                                agent_version: "0.2.0-test".to_owned(),
                                os_arch: "x86_64".to_owned(),
                                host_shell_enabled: false,
                                dropped_logs_total: 0,
                                sent_at_ms: Some(Utc::now().timestamp_millis()),
                                docker_available: Some(false),
                                swarm_active: Some(false),
                                script_runner_enabled: false,
                                file_manager_enabled: false,
                                sysops_enabled: false,
                                health_summary: None,
                                agent_x25519_pubkey_hex: None,
                                discovered_capabilities: None,
                            }).unwrap();
                            let _ = write.send(WsMessage::Binary(pong.encode().unwrap().into())).await;
                        }
                        FrameKind::RpcRequest => {
                            let rpc = frame.decode_rpc_request().unwrap();
                            let delay = *agent_state.rpc_delay_ms.lock().await;
                            if delay > 0 {
                                tokio::time::sleep(Duration::from_millis(delay)).await;
                            }
                            let forced_err = agent_state.force_error.lock().await.clone();
                            let resp = if let Some((code, message)) = forced_err {
                                AgentResponse::Error { code, message }
                            } else {
                                match rpc.cmd {
                                    AgentCommand::ReadJournal { unit, lines } => {
                                        agent_state.saw_commands.lock().await.push(format!("ReadJournal:{}:{lines}", unit.as_str()));
                                        AgentResponse::CommandOk {
                                            message: Some(format!(
                                                "journal line 1 for {}\nfailed auth Authorization: Bearer {leaked}",
                                                unit.as_str()
                                            )),
                                            detail: Some(json!({
                                                "unit": unit.as_str(),
                                                "lines": lines.clamp(1, 200),
                                            })),
                                        }
                                    }
                                    AgentCommand::SystemdOp { unit, action } => {
                                        agent_state.saw_commands.lock().await.push(format!("SystemdOp:{}:{action:?}", unit.as_str()));
                                        AgentResponse::CommandOk {
                                            message: Some(format!(
                                                "{} for {} token={leaked}",
                                                if action == SystemdAction::Stop { "inactive" } else { "active" },
                                                unit.as_str()
                                            )),
                                            detail: Some(json!({
                                                "unit": unit.as_str(),
                                                "action": action,
                                            })),
                                        }
                                    }
                                    AgentCommand::InspectK8sNodeHealth(req) => {
                                        agent_state.saw_commands.lock().await.push(format!("InspectK8sNodeHealth:{}", req.journal_lines));
                                        AgentResponse::K8sNodeHealth(sample_health_snapshot(&leaked))
                                    }
                                    AgentCommand::RemediateK8sNode(req) => {
                                        let dry_run = matches!(req.action, K8sRemediationAction::RenewKubeadmCerts { dry_run: true });
                                        agent_state.saw_commands.lock().await.push(format!("RemediateK8sNode:{}", req.action.as_allowlist_name()));
                                        let invalid = *agent_state.force_invalid_remediation.lock().await;
                                        AgentResponse::K8sNodeRemediation(K8sNodeRemediationResult {
                                            action: req.action,
                                            succeeded: !invalid,
                                            dry_run,
                                            summary: if invalid { String::new() } else { "remediation completed".to_owned() },
                                            output: format!("executed step token={leaked}"),
                                            duration_ms: 42,
                                            executed_at: Utc::now(),
                                        })
                                    }
                                    _ => AgentResponse::Error {
                                        code: ErrorCode::AgentUnreachable,
                                        message: "unsupported test command".to_owned(),
                                    },
                                }
                            };
                            let resp_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
                                id: rpc.id,
                                resp,
                            }).unwrap();
                            let _ = write.send(WsMessage::Binary(resp_frame.encode().unwrap().into())).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
}

async fn wait_for_node_online(pool: &sqlx::PgPool, ws: WorkspaceId, node_id: NodeId) {
    for _ in 0..40 {
        let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
            .bind(node_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if status == "online" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node {node_id} did not come online within 2s");
}

#[test]
fn class1_playbook_systemd_op_and_timings_config_reject_stop_denylist_and_bad_ttl() {
    let nid = NodeId::new_v4();
    let kubelet = ValidatedUnitName::parse("kubelet.service").unwrap();
    let sshd = ValidatedUnitName::parse("sshd.service").unwrap();
    let agent = ValidatedUnitName::parse("k8s-agent.service").unwrap();
    let journald = ValidatedUnitName::parse("systemd-journald").unwrap();

    let stop_req = CreatePlaybookRequest {
        name: "bad-stop".to_owned(),
        trigger_kind: "incident".to_owned(),
        trigger_filter: None,
        cron_expr: None,
        compiled_command: json!({
            "kind": "systemd_op",
            "node_id": nid,
            "unit": kubelet.as_str(),
            "action": "stop",
        }),
        pre_approved: Some(true),
        enabled: Some(true),
    };
    let stop_err = validate_create_playbook_request(&stop_req).unwrap_err();
    assert_eq!(stop_err.code(), ErrorCode::InvalidInput);

    for denied in [sshd, agent, journald] {
        let req = CreatePlaybookRequest {
            name: "bad-unit".to_owned(),
            trigger_kind: "incident".to_owned(),
            trigger_filter: None,
            cron_expr: None,
            compiled_command: json!({
                "kind": "systemd_op",
                "node_id": nid,
                "unit": denied.as_str(),
                "action": "restart",
            }),
            pre_approved: Some(true),
            enabled: Some(true),
        };
        let err = validate_create_playbook_request(&req).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Forbidden);
    }

    let ok_req = CreatePlaybookRequest {
        name: "ok-restart".to_owned(),
        trigger_kind: "incident".to_owned(),
        trigger_filter: None,
        cron_expr: None,
        compiled_command: json!({
            "kind": "systemd_op",
            "node_id": nid,
            "unit": kubelet.as_str(),
            "action": "restart",
        }),
        pre_approved: Some(true),
        enabled: Some(true),
    };
    let valid = validate_create_playbook_request(&ok_req).expect("valid Restart playbook");
    assert_eq!(valid.compiled_command.kind_name(), "systemd_op");
    assert_eq!(valid.compiled_command.target_node_id(), Some(nid));
    assert!(matches!(
        valid.compiled_command,
        PlaybookCommand::SystemdOp {
            action: SystemdAction::Restart,
            ..
        }
    ));

    let (_migrator_url, app_url) = (
        "postgres://127.0.0.1:5432/unused",
        "postgres://127.0.0.1:5432/unused",
    );
    let valid_cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .expect("default K8S_RESCUE_* timings parse");
    assert_eq!(
        valid_cfg.timings.k8s_rescue_inspect_timeout,
        Duration::from_secs(25)
    );
    assert_eq!(
        valid_cfg.timings.k8s_rescue_remediate_timeout,
        Duration::from_secs(135)
    );
    assert_eq!(
        valid_cfg.timings.k8s_rescue_lease_ttl,
        Duration::from_secs(150)
    );

    let bad_ttl = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("K8S_RESCUE_REMEDIATE_TIMEOUT_SECS", "120"),
        ("K8S_RESCUE_LEASE_TTL_SECS", "60"),
    ]);
    assert!(
        bad_ttl.is_err(),
        "lease_ttl < remediate_timeout must fail fast"
    );
}

#[tokio::test]
async fn pg16_k8s_rescue_journal_systemd_rbac_rls_step_up_four_eyes_and_lease_contention() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm1, adm2, op_a, view_a, adm_b) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let lease_keys_to_clean = Arc::new(Mutex::new(Vec::<String>::new()));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("k8sr-a-{suffix}"),
                Some((adm1, &format!("k8sr-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                adm2,
                &format!("k8sr-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("k8sr-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                view_a,
                &format!("k8sr-view-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("k8sr-b-{suffix}"),
                Some((adm_b, &format!("k8sr-admb-{suffix}@example.test"))),
            )
            .await?;

            // Disable workspace require_four_eyes initially so mandatory 4-Eyes is strictly proven.
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_adm1 = create_test_session_jwt(&migrator_pool, &state, adm1, ws_a, false).await?;
            let jwt_adm2 = create_test_session_jwt(&migrator_pool, &state, adm2, ws_a, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let jwt_view = create_test_session_jwt(&migrator_pool, &state, view_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;

            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (node_a, tok_a) =
                create_test_node(&app_pool, ws_a, "k8s-node-a", RuntimeKind::Kubernetes, false)
                    .await?;
            let (node_b, _) =
                create_test_node(&app_pool, ws_b, "k8s-node-b", RuntimeKind::Kubernetes, false)
                    .await?;

            let lease_key = format!("k8s_rescue_lease:{ws_a}:{node_a}");
            let manual_lease_key = format!("k8s_rescue_lease:manual:{suffix}");
            {
                let mut g = lease_keys_to_clean.lock().await;
                g.push(lease_key.clone());
                g.push(manual_lease_key.clone());
            }

            let agent_st = LoopbackRescueAgentState::default();
            let agent_stop = CancellationToken::new();
            let agent_h = spawn_loopback_rescue_agent(addr, tok_a, agent_st.clone(), agent_stop.clone());
            wait_for_node_online(&app_pool, ws_a, node_a).await;

            let leaked = synthetic_agent_bearer();

            // 1. Journal (Viewer+): allowed + scrubbed + denylist rejected 403 + cross-tenant 404
            let (st_j_ok, j_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_a}/journal?unit=kubelet.service&lines=20"),
                    &jwt_view,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_j_ok, StatusCode::OK, "journal viewer: {j_body}");
            let j_str = j_body.to_string();
            assert!(!j_str.contains(&leaked), "journal secret leaked: {j_str}");

            let (st_j_1, j_1_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_a}/journal?unit=kubelet.service&lines=1"),
                    &jwt_view,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_j_1, StatusCode::OK);
            assert_eq!(j_1_body["data"]["lines"].as_array().unwrap().len(), 1);

            for bad_unit in ["sshd.service", "openssh-daemon.service"] {
                let (st_j_deny, _) = tc
                    .call(
                        reqwest::Method::GET,
                        &format!("/api/v1/hosts/{node_a}/journal?unit={bad_unit}&lines=10"),
                        &jwt_view,
                        vec![],
                        None,
                    )
                    .await;
                assert_eq!(st_j_deny, StatusCode::FORBIDDEN);
            }

            let (st_j_xws, _) = tc
                .call_ws(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_a}/journal?unit=kubelet.service"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_j_xws, StatusCode::NOT_FOUND);

            // 2. Systemd status (Operator+), restart (Admin + Step-Up + lease + LES-012 peek), stop (Mandatory 4-Eyes)
            let (st_sys_view, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_view,
                    vec![],
                    Some(json!({ "unit": "kubelet.service", "action": "status" })),
                )
                .await;
            assert_eq!(st_sys_view, StatusCode::FORBIDDEN);

            let (st_sys_op_st, sys_op_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "unit": "kubelet.service", "action": "status" })),
                )
                .await;
            assert_eq!(st_sys_op_st, StatusCode::OK, "systemd status: {sys_op_body}");
            assert!(!sys_op_body.to_string().contains(&leaked));

            let (st_sys_op_rst, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_op_rst, StatusCode::FORBIDDEN);

            let (st_sys_no_su, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_adm1,
                    vec![],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_no_su, StatusCode::FORBIDDEN);

            let su_sys = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;
            for denied_unit in ["k8s-agent.service", "openssh-daemon.service"] {
                let (st_sys_deny, _) = tc
                    .call(
                        reqwest::Method::POST,
                        &format!("/api/v1/hosts/{node_a}/systemd"),
                        &jwt_adm1,
                        vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_sys.clone())],
                        Some(json!({ "unit": denied_unit, "action": "restart" })),
                    )
                    .await;
                assert_eq!(st_sys_deny, StatusCode::FORBIDDEN);
            }

            // Cross-workspace node with bound step-up for node_a returns 404 or 403; test node_b with step-up bound to node_b from ws_a
            let su_xb = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_b.to_string()).await;
            let (st_sys_xws, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_b}/systemd"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_xb)],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_xws, StatusCode::NOT_FOUND);

            // su_sys was preserved on denylist 403 -> reuse for real kubelet restart
            let (st_sys_rst_ok, sys_rst_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_sys)],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_rst_ok, StatusCode::OK, "systemd restart: {sys_rst_body}");
            assert!(!sys_rst_body.to_string().contains(&leaked));

            // Stop requires mandatory 4-Eyes even when require_four_eyes == false; LES-012 preserves su_stop on 403!
            let su_stop = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;
            let (st_stop_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_stop.clone())],
                    Some(json!({ "unit": "kubelet.service", "action": "stop" })),
                )
                .await;
            assert_eq!(st_stop_no_4e, StatusCode::FORBIDDEN);

            let stop_appr = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_HOST_SYSTEMD_STOP,
                    &node_a.to_string(),
                    json!({ "action": "stop", "node_id": node_a, "unit": "kubelet.service" }),
                )
                .await;
            let (st_stop_ok, stop_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/systemd"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_stop),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), stop_appr),
                    ],
                    Some(json!({ "unit": "kubelet.service", "action": "stop" })),
                )
                .await;
            assert_eq!(st_stop_ok, StatusCode::OK, "systemd stop: {stop_body}");

            // 3. Inspect (Viewer+): succeeds & scrubs journal tail secrets
            let (st_ins_ok, ins_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/inspect"),
                    &jwt_view,
                    vec![],
                    Some(json!({ "journal_lines": 25 })),
                )
                .await;
            assert_eq!(st_ins_ok, StatusCode::OK, "k8s-rescue inspect: {ins_body}");
            assert!(!ins_body.to_string().contains(&leaked));
            assert_eq!(ins_body["data"]["swap_active"], true);

            // 4. Remediate: RenewKubeadmCerts { dry_run: true } does NOT require mandatory 4-Eyes
            let (st_rem_op, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "action": { "kind": "restart_kubelet" } })),
                )
                .await;
            assert_eq!(st_rem_op, StatusCode::FORBIDDEN);

            let su_dry = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_dry_ok, dry_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_dry)],
                    Some(json!({ "action": { "kind": "renew_kubeadm_certs", "dry_run": true } })),
                )
                .await;
            assert_eq!(st_dry_ok, StatusCode::OK, "dry-run certs: {dry_body}");
            assert!(!dry_body.to_string().contains(&leaked));

            // Mandatory 4-Eyes on RestartEtcd / PruneDeadContainers / RenewKubeadmCerts{dry_run:false}
            let su_etcd = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_etcd_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_etcd.clone())],
                    Some(json!({ "action": { "kind": "restart_etcd" } })),
                )
                .await;
            assert_eq!(st_etcd_no_4e, StatusCode::FORBIDDEN);

            // Wrong action payload rejected even with valid approval
            let wrong_appr = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_K8S_RESCUE_REMEDIATE,
                    &node_a.to_string(),
                    json!({ "action": { "kind": "prune_dead_containers", "include_unused_images": false }, "node_id": node_a }),
                )
                .await;
            let (st_wrong_hash, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_etcd.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), wrong_appr.clone()),
                    ],
                    Some(json!({ "action": { "kind": "restart_etcd" } })),
                )
                .await;
            assert_eq!(st_wrong_hash, StatusCode::FORBIDDEN);

            let etcd_appr = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_K8S_RESCUE_REMEDIATE,
                    &node_a.to_string(),
                    json!({ "action": { "kind": "restart_etcd" }, "node_id": node_a }),
                )
                .await;
            let (st_etcd_ok, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_etcd),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), etcd_appr),
                    ],
                    Some(json!({ "action": { "kind": "restart_etcd" } })),
                )
                .await;
            assert_eq!(st_etcd_ok, StatusCode::OK);

            let su_prune_and_renew = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_prune_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_prune_and_renew.clone())],
                    Some(json!({ "action": { "kind": "prune_dead_containers", "include_unused_images": false } })),
                )
                .await;
            assert_eq!(st_prune_no_4e, StatusCode::FORBIDDEN);
            let (st_renew_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_prune_and_renew.clone())],
                    Some(json!({ "action": { "kind": "renew_kubeadm_certs", "dry_run": false } })),
                )
                .await;
            assert_eq!(st_renew_no_4e, StatusCode::FORBIDDEN);
            let (st_prune_ok, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_prune_and_renew),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), wrong_appr),
                    ],
                    Some(json!({ "action": { "kind": "prune_dead_containers", "include_unused_images": false } })),
                )
                .await;
            assert_eq!(st_prune_ok, StatusCode::OK);

            // Workspace policy `require_four_eyes = true` enforces 4-Eyes even on RestartKubelet
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;
            let su_ws4e = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_ws4e_deny, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_ws4e.clone())],
                    Some(json!({ "action": { "kind": "restart_kubelet" } })),
                )
                .await;
            assert_eq!(st_ws4e_deny, StatusCode::FORBIDDEN);

            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            // 5. Concurrent CAS lease contention (409 Conflict) + LES-012 Step-Up preservation
            *agent_st.rpc_delay_ms.lock().await = 300;
            let su_c1 = su_ws4e;
            let su_c2 = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let su_c3 = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;

            let tc_c1 = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };
            let tc_c2 = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };
            let tc_c3 = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let rem_path = format!("/api/v1/hosts/{node_a}/k8s-rescue/remediate");
            let sys_path = format!("/api/v1/hosts/{node_a}/systemd");
            let su_hdr_name = X_STEP_UP_TOKEN_HEADER;
            let su_hdr = su_hdr_name.as_str();
            let (r1, r2, r3) = tokio::join!(
                tc_c1.call(
                    reqwest::Method::POST,
                    &rem_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_c1.clone())],
                    Some(json!({ "action": { "kind": "restart_kubelet" } })),
                ),
                tc_c2.call(
                    reqwest::Method::POST,
                    &rem_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_c2.clone())],
                    Some(json!({ "action": { "kind": "restart_containerd" } })),
                ),
                tc_c3.call(
                    reqwest::Method::POST,
                    &sys_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_c3.clone())],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                ),
            );
            let statuses = [r1.0, r2.0, r3.0];
            assert_eq!(
                statuses.iter().filter(|s| **s == StatusCode::OK).count(),
                1,
                "expected exactly one winner among {statuses:?}"
            );
            assert_eq!(
                statuses.iter().filter(|s| **s == StatusCode::CONFLICT).count(),
                2,
                "expected two 409 Conflict losers among {statuses:?}"
            );

            // Preserved Step-Up from a 409 loser succeeds immediately after winner releases lease
            *agent_st.rpc_delay_ms.lock().await = 0;
            if r3.0 == StatusCode::CONFLICT {
                let (st_retry, _) = tc
                    .call(
                        reqwest::Method::POST,
                        &sys_path,
                        &jwt_adm1,
                        vec![(su_hdr, su_c3)],
                        Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                    )
                    .await;
                assert_eq!(st_retry, StatusCode::OK);
            } else {
                assert_eq!(r1.0, StatusCode::CONFLICT);
                let (st_retry, _) = tc
                    .call(
                        reqwest::Method::POST,
                        &rem_path,
                        &jwt_adm1,
                        vec![(su_hdr, su_c1)],
                        Some(json!({ "action": { "kind": "restart_kubelet" } })),
                    )
                    .await;
                assert_eq!(st_retry, StatusCode::OK);
            }

            // 6. Owner-fenced lease & expired CAS takeover verification directly against PG16 ephemeral_tokens
            let owner_a = Uuid::new_v4();
            let owner_b = Uuid::new_v4();
            let owner_c = Uuid::new_v4();
            assert!(try_acquire_lease_async(&app_pool, &manual_lease_key, owner_a, Duration::from_secs(30)).await.unwrap());
            assert!(!try_acquire_lease_async(&app_pool, &manual_lease_key, owner_b, Duration::from_secs(30)).await.unwrap());
            // Wrong owner cannot clear owner_a's lease
            release_lease_async(&app_pool, &manual_lease_key, owner_b).await.unwrap();
            assert!(!try_acquire_lease_async(&app_pool, &manual_lease_key, owner_b, Duration::from_secs(30)).await.unwrap());
            // Owner A releases cleanly -> owner B acquires with short TTL, expires, owner C takes over via CAS, stale owner B cannot clear owner C!
            release_lease_async(&app_pool, &manual_lease_key, owner_a).await.unwrap();
            assert!(try_acquire_lease_async(&app_pool, &manual_lease_key, owner_b, Duration::from_millis(50)).await.unwrap());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(try_acquire_lease_async(&app_pool, &manual_lease_key, owner_c, Duration::from_secs(30)).await.unwrap());
            release_lease_async(&app_pool, &manual_lease_key, owner_b).await.unwrap();
            assert!(!try_acquire_lease_async(&app_pool, &manual_lease_key, owner_b, Duration::from_secs(30)).await.unwrap());
            release_lease_async(&app_pool, &manual_lease_key, owner_c).await.unwrap();

            // 7. Error-injection & offline-agent failure paths release lease & write scrubbed .failed audit metadata
            *agent_st.force_error.lock().await = Some((
                ErrorCode::InvalidInput,
                format!("systemd rejected Authorization: Bearer {leaked}"),
            ));
            let su_sys_err = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;
            let (st_sys_fail, _) = tc
                .call(
                    reqwest::Method::POST,
                    &sys_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_sys_err)],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_fail, StatusCode::BAD_REQUEST);
            *agent_st.force_error.lock().await = None;

            // Lease was released immediately on failure -> retry succeeds (not 409)
            let su_sys_after = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;
            let (st_sys_after, _) = tc
                .call(
                    reqwest::Method::POST,
                    &sys_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_sys_after)],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert_eq!(st_sys_after, StatusCode::OK);

            // Remediate validation failure routes through .failed audit & releases lease
            *agent_st.force_invalid_remediation.lock().await = true;
            let su_rem_inv = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_rem_inv, _) = tc
                .call(
                    reqwest::Method::POST,
                    &rem_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_rem_inv)],
                    Some(json!({ "action": { "kind": "restart_kubelet" } })),
                )
                .await;
            assert_eq!(st_rem_inv, StatusCode::BAD_REQUEST);
            *agent_st.force_invalid_remediation.lock().await = false;

            let su_rem_after = mint_bound_step_up(&state, adm1, ws_a, ACTION_K8S_RESCUE_REMEDIATE, &node_a.to_string()).await;
            let (st_rem_after, _) = tc
                .call(
                    reqwest::Method::POST,
                    &rem_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_rem_after)],
                    Some(json!({ "action": { "kind": "restart_kubelet" } })),
                )
                .await;
            assert_eq!(st_rem_after, StatusCode::OK);

            // Disconnect agent -> offline RPC failure releases lease immediately
            agent_stop.cancel();
            let _ = agent_h.await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let su_offline = mint_bound_step_up(&state, adm1, ws_a, "host.systemd_op", &node_a.to_string()).await;
            let (st_offline, _) = tc
                .call(
                    reqwest::Method::POST,
                    &sys_path,
                    &jwt_adm1,
                    vec![(su_hdr, su_offline)],
                    Some(json!({ "unit": "kubelet.service", "action": "restart" })),
                )
                .await;
            assert!(
                matches!(st_offline, StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE),
                "expected offline agent 502/503, got {st_offline}"
            );
            let probe_owner = Uuid::new_v4();
            assert!(try_acquire_lease_async(&app_pool, &lease_key, probe_owner, Duration::from_secs(30)).await.unwrap());
            release_lease_async(&app_pool, &lease_key, probe_owner).await.unwrap();

            // Verify persisted audit_events rows under PG16 RLS & sanitized .failed metadata
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let rows: Vec<(String, Value)> = sqlx::query_as(
                    "SELECT action, metadata FROM audit_events WHERE workspace_id = $1 AND target_id = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(node_a.to_string())
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;

                let actions: Vec<&str> = rows.iter().map(|(a, _)| a.as_str()).collect();
                for expected in [
                    "host.journal.read",
                    "host.systemd_op.status",
                    "host.systemd_op.started",
                    "host.systemd_op.completed",
                    "host.systemd_op.failed",
                    "host.k8s_rescue.inspected",
                    "host.k8s_rescue.started",
                    "host.k8s_rescue.completed",
                    "host.k8s_rescue.failed",
                ] {
                    assert!(actions.contains(&expected), "missing audit action {expected} in {actions:?}");
                }
                for (act, meta) in &rows {
                    let meta_s = meta.to_string();
                    assert!(!meta_s.contains(&leaked), "audit {act} leaked secret: {meta_s}");
                    assert!(!meta_s.contains("ErrorLog"), "audit {act} serialized internal ErrorLog: {meta_s}");
                    if act.ends_with(".failed") {
                        assert!(meta.get("error_code").is_some(), "missing error_code in {act}: {meta}");
                        assert!(meta.get("error").and_then(Value::as_str).is_some(), "missing error string in {act}: {meta}");
                    }
                }
            }

            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || {
            let pool = migrator_pool.clone();
            let keys_ref = lease_keys_to_clean.clone();
            async move {
                use sha2::{Digest, Sha256};
                for k in keys_ref.lock().await.iter() {
                    let digest: [u8; 32] = Sha256::digest(k.as_bytes()).into();
                    let _ = sqlx::query("DELETE FROM ephemeral_tokens WHERE token_hash = $1")
                        .bind(digest.as_slice())
                        .execute(&pool)
                        .await;
                }
                teardown_lifo(pool, vec![ws_a, ws_b], vec![adm1, adm2, op_a, view_a, adm_b]).await;
            }
        },
    )
    .await;
}

#[tokio::test]
async fn pg16_playbook_systemd_op_dispatches_via_tunnel_and_rejects_stop_or_denylist() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let adm = UserId::new_v4();
    let lease_keys_to_clean = Arc::new(Mutex::new(Vec::<String>::new()));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("pb-sys-{suffix}"),
                Some((adm, &format!("pb-sys-{suffix}@example.test"))),
            )
            .await?;
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;
            let jwt = create_test_session_jwt(&migrator_pool, &state, adm, ws, false).await?;

            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };

            let (node_id, tok) =
                create_test_node(&app_pool, ws, "pb-k8s-01", RuntimeKind::Kubernetes, false)
                    .await?;
            lease_keys_to_clean
                .lock()
                .await
                .push(format!("k8s_rescue_lease:{ws}:{node_id}"));

            let agent_st = LoopbackRescueAgentState::default();
            let agent_stop = CancellationToken::new();
            let agent_h = spawn_loopback_rescue_agent(addr, tok, agent_st.clone(), agent_stop.clone());
            wait_for_node_online(&app_pool, ws, node_id).await;

            // Stop rejected 400
            let (st_stop, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/playbooks",
                    &jwt,
                    vec![],
                    Some(json!({
                        "name": "reject-stop",
                        "trigger_kind": "incident",
                        "compiled_command": { "kind": "systemd_op", "node_id": node_id, "unit": "kubelet.service", "action": "stop" },
                        "pre_approved": true,
                        "enabled": true
                    })),
                )
                .await;
            assert_eq!(st_stop, StatusCode::BAD_REQUEST);

            // Permanent denylist rejected 403 (incl. openssh-daemon.service)
            for bad_unit in ["sshd.service", "openssh-daemon.service"] {
                let (st_deny, _) = tc
                    .call(
                        reqwest::Method::POST,
                        "/api/v1/automation/playbooks",
                        &jwt,
                        vec![],
                        Some(json!({
                            "name": format!("reject-{bad_unit}"),
                            "trigger_kind": "incident",
                            "compiled_command": { "kind": "systemd_op", "node_id": node_id, "unit": bad_unit, "action": "restart" },
                            "pre_approved": true,
                            "enabled": true
                        })),
                    )
                    .await;
                assert_eq!(st_deny, StatusCode::FORBIDDEN);
            }

            // Unapproved playbook cannot execute
            let (st_unapp_c, unapp_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/playbooks",
                    &jwt,
                    vec![],
                    Some(json!({
                        "name": "unapproved-kubelet",
                        "trigger_kind": "incident",
                        "compiled_command": { "kind": "systemd_op", "node_id": node_id, "unit": "kubelet.service", "action": "restart" },
                        "pre_approved": false,
                        "enabled": true
                    })),
                )
                .await;
            assert_eq!(st_unapp_c, StatusCode::CREATED, "create unapproved: {unapp_body}");
            let unapp_id = unapp_body["data"]["id"].as_str().unwrap().to_owned();
            let (st_unapp_run, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{unapp_id}/trigger"),
                    &jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_unapp_run, StatusCode::FORBIDDEN);

            // Create Status + Restart SystemdOp playbooks
            let (st_status_c, status_pb_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/playbooks",
                    &jwt,
                    vec![],
                    Some(json!({
                        "name": "status-kubelet",
                        "trigger_kind": "incident",
                        "compiled_command": { "kind": "systemd_op", "node_id": node_id, "unit": "kubelet.service", "action": "status" },
                        "pre_approved": true,
                        "enabled": true
                    })),
                )
                .await;
            assert_eq!(st_status_c, StatusCode::CREATED, "create status pb: {status_pb_body}");
            let status_pb_id = status_pb_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_ok_c, ok_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/playbooks",
                    &jwt,
                    vec![],
                    Some(json!({
                        "name": "restart-kubelet",
                        "trigger_kind": "incident",
                        "compiled_command": { "kind": "systemd_op", "node_id": node_id, "unit": "kubelet.service", "action": "restart" },
                        "pre_approved": true,
                        "enabled": true
                    })),
                )
                .await;
            assert_eq!(st_ok_c, StatusCode::CREATED, "create approved: {ok_body}");
            let pb_id = ok_body["data"]["id"].as_str().unwrap().to_owned();

            // Lease contention: Restart returns 409 + writes automation.playbook.failed; Status bypasses lease -> 200 OK
            let pb_lease_key = format!("k8s_rescue_lease:{ws}:{node_id}");
            let holder = Uuid::new_v4();
            assert!(try_acquire_lease_async(&app_pool, &pb_lease_key, holder, Duration::from_secs(30)).await.unwrap());

            let (st_conflict, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
                    &jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_conflict, StatusCode::CONFLICT);

            let (st_status_ok, status_run_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{status_pb_id}/trigger"),
                    &jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_status_ok, StatusCode::OK, "status pb under lease: {status_run_body}");
            assert_eq!(status_run_body["data"]["status"], "succeeded");

            release_lease_async(&app_pool, &pb_lease_key, holder).await.unwrap();

            // Agent RPC failure during Restart playbook releases lease + writes automation.playbook.failed
            *agent_st.force_error.lock().await = Some((
                ErrorCode::InternalError,
                "simulated systemd failure".to_owned(),
            ));
            let (st_rpc_fail, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
                    &jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rpc_fail, StatusCode::BAD_GATEWAY);
            *agent_st.force_error.lock().await = None;

            // Lease released immediately -> subsequent pre-approved SystemdOp executes over TunnelHub -> 200 OK
            let (st_run, run_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
                    &jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_run, StatusCode::OK, "run playbook: {run_body}");
            assert_eq!(run_body["data"]["status"], "succeeded");
            assert!(
                agent_st
                    .saw_commands
                    .lock()
                    .await
                    .iter()
                    .any(|c| c == "SystemdOp:kubelet.service:Restart")
            );

            // Verify both automation.playbook.failed and automation.playbook.executed persisted under RLS
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.map_err(|e| format!("{e}"))?;
                let acts: Vec<String> = sqlx::query_scalar(
                    "SELECT action FROM audit_events WHERE workspace_id = $1 AND target_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(&pb_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
                assert_eq!(
                    acts.iter().filter(|a| a.as_str() == "automation.playbook.failed").count(),
                    2,
                    "expected 2 failed audit rows (409 lease conflict + RPC error), got {acts:?}"
                );
                assert_eq!(
                    acts.iter().filter(|a| a.as_str() == "automation.playbook.executed").count(),
                    1,
                    "expected 1 executed audit row, got {acts:?}"
                );
            }

            agent_stop.cancel();
            let _ = agent_h.await;
            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || {
            let pool = migrator_pool.clone();
            let keys_ref = lease_keys_to_clean.clone();
            async move {
                use sha2::{Digest, Sha256};
                for k in keys_ref.lock().await.iter() {
                    let digest: [u8; 32] = Sha256::digest(k.as_bytes()).into();
                    let _ = sqlx::query("DELETE FROM ephemeral_tokens WHERE token_hash = $1")
                        .bind(digest.as_slice())
                        .execute(&pool)
                        .await;
                }
                teardown_lifo(pool, vec![ws], vec![adm]).await;
            }
        },
    )
    .await;
}
