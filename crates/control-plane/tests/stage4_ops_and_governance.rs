#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, patch};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ClusterId, ContainerLiveStatsDto, FrameKind,
    HostDeepTelemetrySnapshot, HostDiskIoDto, HostListeningPortDto, HostMountTelemetryDto,
    HostNicTelemetryDto, HostProcessTelemetryDto, K8sCertHealthStatus, K8sClusterDiscoverySnapshot,
    K8sDiskCheck, K8sNodeHealthSnapshot, K8sPkiCertStatus, K8sPortProbe, K8sServiceStatus,
    ListeningProto, NodeId, RpcResponse, SystemdUnitSummaryDto, SystemdUnitsSnapshot,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_CLUSTER_MUTATE, ACTION_DOCKER_CONTAINER_REMOVE, ACTION_HOST_DRAIN, ACTION_HOST_PTY,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::WsScope;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::clusters::decrypt_kubeconfig_with_cipher;
use control_plane::workloads::k8s_client::KubeconfigCredentials;
use control_plane::{AppState, EphemeralTokenPayload};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::Row;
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
                    "reason": "stage4 real-boundary governance test",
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

async fn enable_workspace_four_eyes(pool: &sqlx::PgPool, ws: WorkspaceId) {
    sqlx::query(
        "UPDATE workspaces SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb) WHERE id = $1",
    )
    .bind(ws.as_uuid())
    .execute(pool)
    .await
    .unwrap();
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

fn synthetic_secret_value() -> String {
    let prefix = ["ghp_", "stage4TestSecret"].concat();
    format!("{prefix}0123456789abcdef123456")
}

#[derive(Clone, Default)]
struct Stage4AgentBehavior {
    host_shell_enabled: bool,
    docker_available: bool,
    poison_discovery_with_private_key: Arc<Mutex<bool>>,
    ca_cert_pem: String,
    k8s_health_override: Option<K8sNodeHealthSnapshot>,
    saw_commands: Arc<Mutex<Vec<String>>>,
}

fn sample_deep_telemetry(secret: &str) -> HostDeepTelemetrySnapshot {
    HostDeepTelemetrySnapshot {
        checked_at: Utc::now(),
        cpu_model: "AMD EPYC 9654".to_owned(),
        logical_cores: 4,
        per_core_pct: vec![12.5, 25.0, 5.0, 8.0],
        load_1m: 0.42,
        load_5m: 0.35,
        load_15m: 0.28,
        uptime_secs: 86_400,
        kernel_version: "6.8.0-test".to_owned(),
        os_pretty_name: "Ubuntu 24.04 LTS".to_owned(),
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        mem_used_bytes: 4 * 1024 * 1024 * 1024,
        mem_available_bytes: 12 * 1024 * 1024 * 1024,
        mem_buffers_bytes: 256 * 1024 * 1024,
        mem_cached_bytes: 1024 * 1024 * 1024,
        swap_total_bytes: 0,
        swap_used_bytes: 0,
        mounts: vec![HostMountTelemetryDto {
            device: "/dev/nvme0n1p1".to_owned(),
            mount_point: "/".to_owned(),
            fs_type: "ext4".to_owned(),
            read_only: false,
            total_bytes: 100 * 1024 * 1024 * 1024,
            used_bytes: 30 * 1024 * 1024 * 1024,
            available_bytes: 70 * 1024 * 1024 * 1024,
            inodes_total: 1_000_000,
            inodes_used: 120_000,
        }],
        disk_io: vec![HostDiskIoDto {
            device: "nvme0n1".to_owned(),
            reads_completed: 1024,
            writes_completed: 2048,
            read_bytes: 4_194_304,
            write_bytes: 8_388_608,
            io_ms: 42,
        }],
        network_interfaces: vec![HostNicTelemetryDto {
            name: "eth0".to_owned(),
            oper_state: "up".to_owned(),
            mtu: 1500,
            speed_mbps: Some(1000),
            rx_bytes: 1_000_000,
            tx_bytes: 2_000_000,
            rx_packets: 1000,
            tx_packets: 1500,
            rx_errs: 0,
            tx_errs: 0,
            rx_drop: 0,
            tx_drop: 0,
        }],
        listening_ports: vec![HostListeningPortDto {
            protocol: ListeningProto::Tcp,
            bind_addr: "0.0.0.0".to_owned(),
            port: 6443,
            inode: 42_001,
            pid: Some(1001),
            process_name: Some("kube-apiserver".to_owned()),
        }],
        top_processes: vec![HostProcessTelemetryDto {
            pid: 1001,
            uid: 0,
            name: "kube-apiserver".to_owned(),
            state: "S".to_owned(),
            threads: 12,
            cpu_pct: 4.5,
            rss_bytes: 256 * 1024 * 1024,
            cmdline: format!("kube-apiserver --token={secret}"),
            start_time_ticks: Some(1234),
        }],
        thermal_zones: Vec::new(),
        containers: vec![ContainerLiveStatsDto {
            container_id: "c123456789ab".to_owned(),
            name: "nginx-edge".to_owned(),
            image: "nginx:1.27".to_owned(),
            state: "running".to_owned(),
            cpu_pct: 1.2,
            mem_usage_bytes: 32 * 1024 * 1024,
            mem_limit_bytes: 512 * 1024 * 1024,
            net_rx_bytes: 4096,
            net_tx_bytes: 8192,
            block_read_bytes: 0,
            block_write_bytes: 0,
            pids: 4,
        }],
        docker_available: true,
    }
}

fn spawn_stage4_loopback_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    behavior: Stage4AgentBehavior,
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
            agent_version: "0.4.0-test".to_owned(),
            os_arch: "x86_64".to_owned(),
            host_shell_enabled: behavior.host_shell_enabled,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(behavior.docker_available),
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

        let secret = synthetic_secret_value();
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
                                agent_version: "0.4.0-test".to_owned(),
                                os_arch: "x86_64".to_owned(),
                                host_shell_enabled: behavior.host_shell_enabled,
                                dropped_logs_total: 0,
                                sent_at_ms: Some(Utc::now().timestamp_millis()),
                                docker_available: Some(behavior.docker_available),
                                swarm_active: Some(false),
                                script_runner_enabled: false,
                                file_manager_enabled: false,
                                sysops_enabled: false,
                                health_summary: None,
                                agent_x25519_pubkey_hex: None,
                                discovered_capabilities: None,
                            })
                            .unwrap();
                            let _ = write.send(WsMessage::Binary(pong.encode().unwrap().into())).await;
                        }
                        FrameKind::RpcRequest => {
                            let rpc = frame.decode_rpc_request().unwrap();
                            let mut close_stream_id: Option<u64> = None;
                            let resp = match rpc.cmd {
                                AgentCommand::OpenHostPty { .. } => {
                                    behavior.saw_commands.lock().await.push("OpenHostPty".to_owned());
                                    close_stream_id = Some(frame.stream_id);
                                    AgentResponse::StreamOpened { stream_id: frame.stream_id }
                                }
                                AgentCommand::InspectHostDeepTelemetry(_) => {
                                    behavior.saw_commands.lock().await.push("InspectHostDeepTelemetry".to_owned());
                                    AgentResponse::HostDeepTelemetry(Box::new(sample_deep_telemetry(&secret)))
                                }
                                AgentCommand::ListSystemdUnits(req) => {
                                    behavior.saw_commands.lock().await.push(format!("ListSystemdUnits:{}", req.limit));
                                    AgentResponse::SystemdUnitsList(SystemdUnitsSnapshot {
                                        checked_at: Utc::now(),
                                        total_matched: 2,
                                        truncated: false,
                                        units: vec![
                                            SystemdUnitSummaryDto {
                                                unit: "nginx.service".to_owned(),
                                                load_state: "loaded".to_owned(),
                                                active_state: "active".to_owned(),
                                                sub_state: "running".to_owned(),
                                                description: "NGINX HTTP server".to_owned(),
                                                denied: false,
                                                mutation_allowed: true,
                                            },
                                            SystemdUnitSummaryDto {
                                                unit: "sshd.service".to_owned(),
                                                load_state: "loaded".to_owned(),
                                                active_state: "active".to_owned(),
                                                sub_state: "running".to_owned(),
                                                description: "OpenSSH daemon".to_owned(),
                                                denied: true,
                                                mutation_allowed: false,
                                            },
                                        ],
                                    })
                                }
                                AgentCommand::InspectK8sClusterDiscovery(_) => {
                                    behavior.saw_commands.lock().await.push("InspectK8sClusterDiscovery".to_owned());
                                    let poison = *behavior.poison_discovery_with_private_key.lock().await;
                                    let ca_pem = if poison {
                                        let begin_key = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
                                        let end_key = ["-----END ", "PRIVATE KEY-----"].concat();
                                        Some(format!("{begin_key}\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n{end_key}"))
                                    } else {
                                        Some(behavior.ca_cert_pem.clone())
                                    };
                                    AgentResponse::K8sClusterDiscovery(K8sClusterDiscoverySnapshot {
                                        checked_at: Utc::now(),
                                        kubeconfig_found: true,
                                        source_path: Some("/etc/kubernetes/kubelet.conf".to_owned()),
                                        api_server_url: Some("https://10.10.10.50:6443".to_owned()),
                                        ca_cert_pem: ca_pem,
                                        apiserver_port_listening: true,
                                        detected_lan_ip: Some("10.10.10.50".to_owned()),
                                        suggested_cluster_name: "k8s-prod-01".to_owned(),
                                        notes: vec!["Discovered via kubelet.conf".to_owned()],
                                    })
                                }
                                AgentCommand::StartContainer { container_id } => {
                                    behavior.saw_commands.lock().await.push(format!("StartContainer:{container_id}"));
                                    AgentResponse::CommandOk {
                                        message: Some("started".to_owned()),
                                        detail: Some(json!({ "container_id": container_id })),
                                    }
                                }
                                AgentCommand::StopContainer { container_id, timeout_secs } => {
                                    behavior.saw_commands.lock().await.push(format!("StopContainer:{container_id}:{timeout_secs}"));
                                    AgentResponse::CommandOk {
                                        message: Some("stopped".to_owned()),
                                        detail: Some(json!({ "container_id": container_id, "timeout_secs": timeout_secs })),
                                    }
                                }
                                AgentCommand::RemoveContainer { container_id, force } => {
                                    behavior.saw_commands.lock().await.push(format!("RemoveContainer:{container_id}:{force}"));
                                    AgentResponse::CommandOk {
                                        message: Some("removed".to_owned()),
                                        detail: Some(json!({ "container_id": container_id, "force": force })),
                                    }
                                }
                                AgentCommand::ReadContainerLogs { container_id, tail_lines } => {
                                    behavior.saw_commands.lock().await.push(format!("ReadContainerLogs:{container_id}:{tail_lines}"));
                                    AgentResponse::ContainerLogs {
                                        container_id,
                                        lines: vec![
                                            "2026-12-08T01:00:00Z boot ok".to_owned(),
                                            format!("2026-12-08T01:00:01Z Authorization: Bearer {secret}"),
                                        ],
                                        truncated: false,
                                    }
                                }
                                AgentCommand::InspectK8sNodeHealth(_) => {
                                    behavior.saw_commands.lock().await.push("InspectK8sNodeHealth".to_owned());
                                    if let Some(ref snap) = behavior.k8s_health_override {
                                        AgentResponse::K8sNodeHealth(snap.clone())
                                    } else {
                                        AgentResponse::Error {
                                            code: common::ErrorCode::InvalidInput,
                                            message: "no snapshot configured".to_owned(),
                                        }
                                    }
                                }
                                _ => AgentResponse::CommandOk { message: Some("ok".to_owned()), detail: None },
                            };
                            let reply = TunnelFrame::encode_rpc_response(&RpcResponse {
                                id: rpc.id,
                                resp,
                            })
                            .unwrap();
                            let _ = write.send(WsMessage::Binary(reply.encode().unwrap().into())).await;
                            if let Some(sid) = close_stream_id {
                                let close = TunnelFrame {
                                    version: TUNNEL_PROTOCOL_VERSION,
                                    stream_id: sid,
                                    kind: FrameKind::StreamClose,
                                    payload: Vec::new(),
                                };
                                let _ = write.send(WsMessage::Binary(close.encode().unwrap().into())).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    })
}

async fn wait_agent_connected(state: &AppState, ws: WorkspaceId, node_id: NodeId) {
    for _ in 0..80 {
        if let Ok(Some(t)) = state
            .tunnel_hub
            .session_telemetry_in_workspace(ws, node_id)
            .await
            && t.connected
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("loopback agent {node_id} did not register in TunnelHub");
}

#[derive(Clone, Default)]
struct LoopbackK8sExplorerState {
    deleted_paths: Arc<Mutex<Vec<String>>>,
    patched_nodes: Arc<Mutex<Vec<(String, Value)>>>,
}

async fn spawn_loopback_k8s_explorer_server() -> (
    SocketAddr,
    LoopbackK8sExplorerState,
    CancellationToken,
    JoinHandle<()>,
) {
    let k8s_state = LoopbackK8sExplorerState::default();
    let secret = synthetic_secret_value();
    let secret_ev = secret.clone();

    let app = Router::new()
        .route(
            "/apis/apps/v1/deployments",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "web", "namespace": "default", "creationTimestamp": "2026-12-08T01:00:00Z" },
                        "spec": { "replicas": 2, "template": { "spec": { "containers": [{ "name": "nginx" }] } } },
                        "status": { "readyReplicas": 2, "availableReplicas": 2 }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/pods",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "web-0", "namespace": "default", "creationTimestamp": "2026-12-08T01:00:00Z" },
                        "spec": { "nodeName": "worker-01", "containers": [{ "name": "nginx" }] },
                        "status": { "phase": "Running", "containerStatuses": [{ "ready": true, "restartCount": 0 }] }
                    }]
                }))
            }),
        )
        .route(
            "/apis/apps/v1/statefulsets",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "pg", "namespace": "default" },
                        "spec": { "replicas": 1, "template": { "spec": { "containers": [{ "name": "postgres" }] } } },
                        "status": { "readyReplicas": 1 }
                    }]
                }))
            }),
        )
        .route(
            "/apis/apps/v1/daemonsets",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "node-exporter", "namespace": "kube-system" },
                        "spec": { "template": { "spec": { "containers": [{ "name": "exporter" }] } } },
                        "status": { "desiredNumberScheduled": 2, "numberReady": 2 }
                    }]
                }))
            }),
        )
        .route(
            "/apis/batch/v1/jobs",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "db-migrate", "namespace": "default" },
                        "spec": { "template": { "spec": { "containers": [{ "name": "migrator" }] } } },
                        "status": { "succeeded": 1, "active": 0, "failed": 0 }
                    }]
                }))
            }),
        )
        .route(
            "/apis/batch/v1/cronjobs",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "nightly-backup", "namespace": "default" },
                        "spec": { "schedule": "0 2 * * *", "suspend": false, "jobTemplate": { "spec": { "template": { "spec": { "containers": [{ "name": "backup" }] } } } } },
                        "status": { "active": [] }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/services",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "web-svc", "namespace": "default" },
                        "spec": { "type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": [{ "port": 80, "protocol": "TCP" }] }
                    }]
                }))
            }),
        )
        .route(
            "/apis/networking.k8s.io/v1/ingresses",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "web-ing", "namespace": "default" },
                        "spec": { "ingressClassName": "nginx", "rules": [{ "host": "app.example.com" }] }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/persistentvolumeclaims",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "pg-data", "namespace": "default" },
                        "spec": { "storageClassName": "gp3" },
                        "status": { "phase": "Bound", "capacity": { "storage": "20Gi" } }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/configmaps",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "app-cfg", "namespace": "default" },
                        "data": { "MODE": "prod" }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/namespaces",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "default" },
                        "status": { "phase": "Active" }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "worker-01" },
                        "spec": { "unschedulable": false },
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "nodeInfo": { "kubeletVersion": "v1.31.2" }
                        }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/events",
            get(move || {
                let s = secret_ev.clone();
                async move {
                    axum::Json(json!({
                        "items": [
                            {
                                "metadata": { "name": "ev-old", "namespace": "default" },
                                "type": "Normal",
                                "reason": "Scheduled",
                                "message": "older event",
                                "count": 1,
                                "lastTimestamp": "2026-12-08T01:00:00Z",
                                "involvedObject": { "kind": "Pod", "name": "web-0" }
                            },
                            {
                                "metadata": { "name": "ev-new", "namespace": "default" },
                                "type": "Warning",
                                "reason": "BackOff",
                                "message": format!("pull failed token={s}"),
                                "count": 4,
                                "lastTimestamp": "2026-12-08T05:00:00Z",
                                "involvedObject": { "kind": "Pod", "name": "web-0" }
                            }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps/{name}",
            delete(
                |AxumState(st): AxumState<LoopbackK8sExplorerState>,
                 AxumPath((ns, name)): AxumPath<(String, String)>| async move {
                    st.deleted_paths
                        .lock()
                        .await
                        .push(format!("configmap/{ns}/{name}"));
                    axum::Json(json!({ "status": "Success" }))
                },
            ),
        )
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}",
            delete(
                |AxumState(st): AxumState<LoopbackK8sExplorerState>,
                 AxumPath((ns, name)): AxumPath<(String, String)>| async move {
                    st.deleted_paths
                        .lock()
                        .await
                        .push(format!("pod/{ns}/{name}"));
                    axum::Json(json!({ "status": "Success" }))
                },
            ),
        )
        .route(
            "/api/v1/nodes/{name}",
            patch(
                |AxumState(st): AxumState<LoopbackK8sExplorerState>,
                 AxumPath(name): AxumPath<String>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let ct = headers
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    assert_eq!(ct, "application/strategic-merge-patch+json");
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    st.patched_nodes.lock().await.push((name.clone(), parsed));
                    axum::Json(json!({ "metadata": { "name": name } }))
                },
            ),
        )
        .with_state(k8s_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_clone = stop.clone();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                stop_clone.cancelled().await;
            })
            .await;
    });
    (addr, k8s_state, stop, handle)
}

/// Test 1 (4A): `GET /api/v1/approvals?action_kind=&target_id=` filtering + RLS isolation + non-self-approval `403`.
#[tokio::test]
async fn approvals_query_filters_rls_and_non_self_approval() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a1 = UserId::new_v4();
    let admin_a2 = UserId::new_v4();
    let admin_b = UserId::new_v4();

    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("s4-appr-a-{ws_a}"),
                Some((admin_a1, &format!("s4-a1-{ws_a}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                admin_a2,
                &format!("s4-a2-{ws_a}@example.test"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("s4-appr-b-{ws_b}"),
                Some((admin_b, &format!("s4-b-{ws_b}@example.test"))),
            )
            .await?;

            let jwt_a1 =
                create_test_session_jwt(&migrator_pool, &state, admin_a1, ws_a, false).await?;
            let jwt_a2 =
                create_test_session_jwt(&migrator_pool, &state, admin_a2, ws_a, false).await?;
            let jwt_b =
                create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;

            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (st1, c1) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_a1,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_HOST_PTY,
                        "target_id": "node-alpha",
                        "payload": { "node_id": "node-alpha" },
                    })),
                )
                .await;
            assert_eq!(st1, StatusCode::CREATED, "c1: {c1}");
            let appr1_id = c1["data"]["id"].as_str().unwrap().to_owned();

            let (st2, _) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_a1,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_HOST_DRAIN,
                        "target_id": "node-beta",
                        "payload": { "node_id": "node-beta" },
                    })),
                )
                .await;
            assert_eq!(st2, StatusCode::CREATED);

            // Seed identical action_kind/target_id in tenant B to prove RLS isolation.
            let (stb, _) = harness
                .call_ws(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_b,
                    ws_b,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_HOST_PTY,
                        "target_id": "node-alpha",
                        "payload": { "node_id": "node-alpha" },
                    })),
                )
                .await;
            assert_eq!(stb, StatusCode::CREATED);

            // Filtered query in ws_a returns ONLY ws_a's host.pty / node-alpha row.
            let (st_f, filtered) = harness
                .call(
                    reqwest::Method::GET,
                    "/api/v1/approvals?action_kind=host.pty&target_id=node-alpha",
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_f, StatusCode::OK, "filtered: {filtered}");
            let items = filtered["data"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["id"].as_str(), Some(appr1_id.as_str()));
            assert_eq!(
                items[0]["workspace_id"].as_str(),
                Some(ws_a.to_string().as_str())
            );

            // Invalid action_kind query parameter rejected with 400 INVALID_INPUT.
            let (st_bad, _) = harness
                .call(
                    reqwest::Method::GET,
                    "/api/v1/approvals?action_kind=bad%20kind!",
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_bad, StatusCode::BAD_REQUEST);

            // Non-self-approval strictly returns 403 FORBIDDEN.
            let (st_self, self_body) = harness
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr1_id}/approve"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_self, StatusCode::FORBIDDEN, "self-approval: {self_body}");

            // Cross-tenant admin B cannot approve ws_a's approval (RLS 404).
            let (st_x, _) = harness
                .call_ws(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr1_id}/approve"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_x, StatusCode::NOT_FOUND);

            // Peer admin_a2 approves cleanly.
            let (st_ok, ok_body) = harness
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr1_id}/approve"),
                    &jwt_a2,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ok, StatusCode::OK, "peer approve: {ok_body}");
            assert_eq!(ok_body["data"]["status"].as_str(), Some("approved"));
            Ok(())
        },
        || async {
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(
                cleanup_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a1, admin_a2, admin_b],
            )
            .await;
        },
    )
    .await;
}

/// Test 2 (4A + 4B): `PtyWsQuery` `?approval_request_id=` fallback, header-vs-query conflict `400`,
/// and `HostSummaryDto` (`agent_shell_enabled` vs `host_shell_approved` vs `host_shell_enabled`).
#[tokio::test]
async fn pty_ws_query_approval_fallback_conflict_and_host_shell_summary() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let agent_stop = CancellationToken::new();
    let agent_handle_slot: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();
    let agent_stop_cleanup = agent_stop.clone();
    let agent_slot_cleanup = Arc::clone(&agent_handle_slot);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s4-pty-{ws}"),
                Some((admin1, &format!("s4-pty1-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("s4-pty2-{ws}@example.test"),
                "admin",
            )
            .await?;
            enable_workspace_four_eyes(&migrator_pool, ws).await;

            let (node_id, agent_tok) =
                create_test_node(&app_pool, ws, "s4-pty-node", RuntimeKind::BareMetal, false)
                    .await?;
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let res = sqlx::query(
                    "UPDATE nodes SET host_shell_enabled = true, host_shell_approved = false WHERE id = $1 AND workspace_id = $2",
                )
                .bind(node_id.as_uuid())
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                assert_eq!(res.rows_affected(), 1);
                tx.commit().await.unwrap();
            }

            let h = spawn_stage4_loopback_agent(
                addr,
                agent_tok,
                Stage4AgentBehavior {
                    host_shell_enabled: true,
                    ..Default::default()
                },
                agent_stop.clone(),
            );
            *agent_handle_slot.lock().await = Some(h);
            wait_agent_connected(&state, ws, node_id).await;

            let jwt1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };

            // HostSummaryDto distinguishes raw agent opt-in vs admin approval.
            let (st_h1, h1) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}"),
                    &jwt1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_h1, StatusCode::OK, "h1: {h1}");
            assert_eq!(h1["data"]["agent_shell_enabled"].as_bool(), Some(true));
            assert_eq!(h1["data"]["host_shell_approved"].as_bool(), Some(false));
            assert_eq!(h1["data"]["host_shell_enabled"].as_bool(), Some(false));

            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let res = sqlx::query(
                    "UPDATE nodes SET host_shell_approved = true WHERE id = $1 AND workspace_id = $2",
                )
                .bind(node_id.as_uuid())
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                assert_eq!(res.rows_affected(), 1);
                tx.commit().await.unwrap();
            }

            let (st_h2, h2) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}"),
                    &jwt1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_h2, StatusCode::OK, "h2: {h2}");
            assert_eq!(h2["data"]["agent_shell_enabled"].as_bool(), Some(true));
            assert_eq!(h2["data"]["host_shell_approved"].as_bool(), Some(true));
            assert_eq!(h2["data"]["host_shell_enabled"].as_bool(), Some(true));

            // Peer-approve 4-Eyes for host.pty.
            let approval_id = harness
                .approve_four_eyes(
                    &jwt1,
                    &jwt2,
                    ACTION_HOST_PTY,
                    &node_id.to_string(),
                    json!({ "node_id": node_id }),
                )
                .await;

            // Conflicting X-Approval-Request-Id header vs ?approval_request_id= query -> 400 INVALID_INPUT.
            let node_str = node_id.to_string();
            let ticket_conflict = issue_ws_ticket(
                &state,
                admin1,
                false,
                ws,
                None,
                WsScope::Pty,
                true,
                Some(&node_str),
            )
            .await
            .unwrap();
            let other_uuid = Uuid::new_v4();
            let mut bad_req = format!(
                "ws://{addr}/api/v1/hosts/{node_id}/pty?workspace_id={ws}&approval_request_id={approval_id}"
            )
            .into_client_request()
            .unwrap();
            bad_req.headers_mut().insert(
                reqwest::header::SEC_WEBSOCKET_PROTOCOL,
                format!("k8sagents-v1, k8sagents-ticket.{ticket_conflict}")
                    .parse()
                    .unwrap(),
            );
            bad_req.headers_mut().insert(
                X_APPROVAL_REQUEST_ID_HEADER,
                other_uuid.to_string().parse().unwrap(),
            );
            let conflict_err = connect_async(bad_req).await.unwrap_err();
            let err_str = conflict_err.to_string();
            assert!(
                err_str.contains("400"),
                "expected HTTP 400 for conflicting header+query approval_request_id, got: {err_str}"
            );

            // Browser-native WS connect using ?approval_request_id= ONLY (no header) succeeds!
            let ticket_ok = issue_ws_ticket(
                &state,
                admin1,
                false,
                ws,
                None,
                WsScope::Pty,
                true,
                Some(&node_str),
            )
            .await
            .unwrap();
            let mut ok_req = format!(
                "ws://{addr}/api/v1/hosts/{node_id}/pty?workspace_id={ws}&approval_request_id={approval_id}"
            )
            .into_client_request()
            .unwrap();
            ok_req.headers_mut().insert(
                reqwest::header::SEC_WEBSOCKET_PROTOCOL,
                format!("k8sagents-v1, k8sagents-ticket.{ticket_ok}")
                    .parse()
                    .unwrap(),
            );
            let (mut ws_conn, resp) = connect_async(ok_req)
                .await
                .expect("WS upgrade with ?approval_request_id= fallback must succeed");
            assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
            let _ = ws_conn.close(None).await;

            // Verify approval is now consumed in PostgreSQL under workspace FORCE RLS.
            let status: String = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let st = sqlx::query_scalar(
                    "SELECT status FROM change_requests WHERE id = $1 AND workspace_id = $2",
                )
                .bind(Uuid::parse_str(&approval_id).unwrap())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                st
            };
            assert_eq!(status, "consumed");
            Ok(())
        },
        || async {
            agent_stop_cleanup.cancel();
            if let Some(h) = agent_slot_cleanup.lock().await.take() {
                let _ = h.await;
            }
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin1, admin2]).await;
        },
    )
    .await;
}

/// Test 3 (4B + 4C): Deep Telemetry, Systemd Units, K8s Discovery (incl. private-key rejection),
/// and Docker container start/stop/remove/logs.
#[tokio::test]
async fn host_deep_telemetry_systemd_discovery_and_docker_lifecycle_logs() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let viewer = UserId::new_v4();

    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let agent_stop = CancellationToken::new();
    let agent_handle_slot: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();
    let agent_stop_cleanup = agent_stop.clone();
    let agent_slot_cleanup = Arc::clone(&agent_handle_slot);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s4-ops-{ws}"),
                Some((admin1, &format!("s4-ops1-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("s4-ops2-{ws}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer,
                &format!("s4-opsv-{ws}@example.test"),
                "viewer",
            )
            .await?;
            enable_workspace_four_eyes(&migrator_pool, ws).await;

            let (node_id, agent_tok) =
                create_test_node(&app_pool, ws, "s4-ops-node", RuntimeKind::Docker, false).await?;
            let ca = common::generate_ca_cert("stage4-test-ca", 30).unwrap();
            let poison_flag = Arc::new(Mutex::new(false));
            let saw_cmds = Arc::new(Mutex::new(Vec::new()));

            let h = spawn_stage4_loopback_agent(
                addr,
                agent_tok,
                Stage4AgentBehavior {
                    host_shell_enabled: false,
                    docker_available: true,
                    poison_discovery_with_private_key: Arc::clone(&poison_flag),
                    ca_cert_pem: ca.cert_pem.clone(),
                    k8s_health_override: None,
                    saw_commands: Arc::clone(&saw_cmds),
                },
                agent_stop.clone(),
            );
            *agent_handle_slot.lock().await = Some(h);
            wait_agent_connected(&state, ws, node_id).await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_v = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };
            let secret = synthetic_secret_value();

            // 1. Deep host telemetry (Viewer+ allowed, secrets scrubbed).
            let (st_t, body_t) = harness
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/hosts/{node_id}/telemetry/deep?process_limit=10&include_containers=true"
                    ),
                    &jwt_v,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_t, StatusCode::OK, "deep telemetry: {body_t}");
            assert_eq!(body_t["data"]["logical_cores"].as_u64(), Some(4));
            assert_eq!(body_t["data"]["docker_available"].as_bool(), Some(true));
            let cmdline = body_t["data"]["top_processes"][0]["cmdline"]
                .as_str()
                .unwrap();
            assert!(!cmdline.contains(&secret), "secret leaked in cmdline: {cmdline}");

            // 2. Systemd units discovery (Viewer+ allowed).
            let (st_u, body_u) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/systemd/units?search=nginx&limit=50"),
                    &jwt_v,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_u, StatusCode::OK, "systemd units: {body_u}");
            assert_eq!(body_u["data"]["units"].as_array().unwrap().len(), 2);
            assert_eq!(body_u["data"]["units"][1]["denied"].as_bool(), Some(true));

            // 3. K8s cluster discovery (Viewer forbidden; Operator/Admin allowed; private key rejected).
            let (st_dv, _) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/k8s-discovery"),
                    &jwt_v,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_dv, StatusCode::FORBIDDEN);

            let (st_d, body_d) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/k8s-discovery"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_d, StatusCode::OK, "k8s-discovery: {body_d}");
            assert_eq!(body_d["data"]["kubeconfig_found"].as_bool(), Some(true));
            assert!(
                body_d["data"]["ca_cert_pem"]
                    .as_str()
                    .unwrap()
                    .contains("BEGIN CERTIFICATE")
            );

            // Adversarial private-key injection from compromised agent MUST fail validation!
            *poison_flag.lock().await = true;
            let (st_poison, body_poison) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/k8s-discovery"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert!(
                st_poison.is_client_error(),
                "poisoned discovery must be rejected, got {st_poison}: {body_poison}"
            );
            *poison_flag.lock().await = false;

            // 4. Docker container lifecycle (start, stop, logs, guarded remove).
            let cid = "c123456789ab";
            let (st_start, b_start) = harness
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/workloads/docker/containers/{cid}/start?node_id={node_id}"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_start, StatusCode::OK, "start: {b_start}");

            let (st_stop, b_stop) = harness
                .call(
                    reqwest::Method::POST,
                    &format!(
                        "/api/v1/workloads/docker/containers/{cid}/stop?node_id={node_id}&timeout_secs=15"
                    ),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_stop, StatusCode::OK, "stop: {b_stop}");

            let (st_logs, b_logs) = harness
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/workloads/docker/containers/{cid}/logs?node_id={node_id}&tail=50"
                    ),
                    &jwt_v,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_logs, StatusCode::OK, "logs: {b_logs}");
            let log_lines = b_logs["data"]["lines"].as_array().unwrap();
            assert_eq!(log_lines.len(), 2);
            assert!(
                !log_lines[1].as_str().unwrap().contains(&secret),
                "container logs must redact secrets"
            );

            // Remove without Step-Up fails; with Step-Up + peer-approved 4-Eyes succeeds!
            let (st_rm_no_su, _) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/docker/containers/{cid}?node_id={node_id}&force=true"
                    ),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rm_no_su, StatusCode::FORBIDDEN);

            let target_binding = format!("{node_id}:{cid}");
            let su_tok = mint_bound_step_up(
                &state,
                admin1,
                ws,
                "docker.container.remove",
                &target_binding,
            )
            .await;
            let appr_id = harness
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DOCKER_CONTAINER_REMOVE,
                    &target_binding,
                    json!({
                        "node_id": node_id,
                        "container_id": cid,
                        "force": true,
                    }),
                )
                .await;
            let (st_rm_ok, b_rm_ok) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/docker/containers/{cid}?node_id={node_id}&force=true"
                    ),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_tok),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_id),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_rm_ok, StatusCode::OK, "remove ok: {b_rm_ok}");
            Ok(())
        },
        || async {
            agent_stop_cleanup.cancel();
            if let Some(h) = agent_slot_cleanup.lock().await.take() {
                let _ = h.await;
            }
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin1, admin2, viewer]).await;
        },
    )
    .await;
}

/// Test 4 (4C): 13-Kind K8s Explorer, Events newest-first + redaction, Delete (`kube-system` 4-Eyes),
/// Node Cordon/Uncordon, Pod Logs `?container=` DNS label validation, and `POST /api/v1/clusters` preserving `ca_cert_pem` + `bearer_token`.
#[tokio::test]
async fn k8s_explorer_13_kinds_events_delete_cordon_and_ca_cert_bearer_token() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();

    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
        ("MIGRATOR_DATABASE_URL", migrator_url.as_str()),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
    ])
    .unwrap();
    cfg.allow_loopback_k8s_http_for_tests = true;
    let cfg = Arc::new(cfg);
    let state = build_real_test_state(app_pool.clone(), cfg);

    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let operator = UserId::new_v4();

    let (k8s_addr, k8s_state, k8s_stop, k8s_handle) = spawn_loopback_k8s_explorer_server().await;
    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();
    let k8s_stop_cleanup = k8s_stop.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s4-k8s-{ws}"),
                Some((admin1, &format!("s4-k8s1-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("s4-k8s2-{ws}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                operator,
                &format!("s4-k8sop-{ws}@example.test"),
                "operator",
            )
            .await?;
            enable_workspace_four_eyes(&migrator_pool, ws).await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_op =
                create_test_session_jwt(&migrator_pool, &state, operator, ws, false).await?;
            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };

            // Create cluster through REAL POST /api/v1/clusters with bearer_token + ephemeral ca_cert_pem!
            let endpoint = format!("http://{k8s_addr}");
            let ca = common::generate_ca_cert("stage4-kubeadm-ca", 30).unwrap();
            let synthetic_tok = ["k8s_", "stage4_bearer_tok_0123456789"].concat();
            let cluster_name = "s4-explorer-cluster";

            let su_cluster =
                mint_bound_step_up(&state, admin1, ws, ACTION_CLUSTER_MUTATE, cluster_name).await;
            let appr_cluster = harness
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_CLUSTER_MUTATE,
                    cluster_name,
                    json!({
                        "action": "create",
                        "name": cluster_name,
                        "kind": "kubernetes",
                        "auth_mode": "kubeconfig",
                        "connection_mode": "direct",
                        "relay_node_id": null,
                        "api_endpoint": endpoint,
                    }),
                )
                .await;
            let (st_cr, cr_body) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_cluster),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_cluster),
                    ],
                    Some(json!({
                        "name": cluster_name,
                        "kind": "kubernetes",
                        "auth_mode": "kubeconfig",
                        "connection_mode": "direct",
                        "api_endpoint": endpoint,
                        "bearer_token": synthetic_tok,
                        "ca_cert_pem": ca.cert_pem,
                    })),
                )
                .await;
            assert_eq!(st_cr, StatusCode::CREATED, "create cluster: {cr_body}");
            let cluster_id: ClusterId = cr_body["data"]["id"].as_str().unwrap().parse().unwrap();

            // Verify stored encrypted blob decrypts & parses BOTH bearer_token AND ca_pem!
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let row = sqlx::query(
                    "SELECT kubeconfig_enc FROM clusters WHERE id = $1 AND workspace_id = $2",
                )
                .bind(cluster_id.as_uuid())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                let ct: Vec<u8> = row.try_get("kubeconfig_enc").unwrap();
                let plain = decrypt_kubeconfig_with_cipher(&state.crypto, ws, cluster_id, &ct)
                    .await
                    .unwrap();
                let parsed = KubeconfigCredentials::parse_bytes(&plain).unwrap();
                assert_eq!(
                    parsed.ca_pem.as_deref(),
                    Some(ca.cert_pem.trim().as_bytes())
                );
                assert!(parsed.bearer_token.is_some());
            }

            let secret = synthetic_secret_value();

            // 1. All 13 K8s Explorer resource kinds normalize cleanly.
            let all_kinds = [
                "deployment",
                "pod",
                "stateful_set",
                "daemon_set",
                "job",
                "cron_job",
                "service",
                "ingress",
                "pvc",
                "config_map",
                "namespace",
                "node",
                "event",
            ];
            for kind in all_kinds {
                let (st, body) = harness
                    .call(
                        reqwest::Method::GET,
                        &format!(
                            "/api/v1/workloads/k8s/resources?cluster_id={cluster_id}&kind={kind}&limit=50"
                        ),
                        &jwt_op,
                        vec![],
                        None,
                    )
                    .await;
                assert_eq!(st, StatusCode::OK, "kind {kind}: {body}");
                assert!(
                    !body["data"]["items"].as_array().unwrap().is_empty(),
                    "kind {kind} should return items"
                );
            }

            // 2. Events sorted newest-first & secrets scrubbed.
            let (st_ev, body_ev) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/events?cluster_id={cluster_id}&limit=10"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ev, StatusCode::OK, "events: {body_ev}");
            let evs = body_ev["data"]["items"].as_array().unwrap();
            assert_eq!(evs.len(), 2);
            assert_eq!(evs[0]["name"].as_str(), Some("ev-new"));
            assert!(!evs[0]["message"].as_str().unwrap().contains(&secret));

            // 3. Event delete rejected with 400.
            let (st_del_ev, _) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/k8s/resources/event/default/ev-new?cluster_id={cluster_id}"
                    ),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del_ev, StatusCode::BAD_REQUEST);

            // 4. Non-kube-system delete allowed for Operator.
            let (st_del_cm, b_del_cm) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/k8s/resources/config_map/default/app-cfg?cluster_id={cluster_id}"
                    ),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del_cm, StatusCode::OK, "delete cm: {b_del_cm}");

            // 5. kube-system delete forbidden for Operator; requires Admin + Step-Up + 4-Eyes.
            let (st_ks_op, _) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/k8s/resources/pod/kube-system/coredns-0?cluster_id={cluster_id}"
                    ),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ks_op, StatusCode::FORBIDDEN);

            let ks_target = format!("{cluster_id}:pod:kube-system:coredns-0");
            let su_ks =
                mint_bound_step_up(&state, admin1, ws, "k8s.resource.delete", &ks_target).await;
            let appr_ks = harness
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_K8S_KUBE_SYSTEM_MUTATE,
                    &ks_target,
                    json!({
                        "action": "delete",
                        "cluster_id": cluster_id,
                        "kind": "pod",
                        "namespace": "kube-system",
                        "name": "coredns-0",
                    }),
                )
                .await;
            let (st_ks_ok, b_ks_ok) = harness
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/workloads/k8s/resources/pod/kube-system/coredns-0?cluster_id={cluster_id}"
                    ),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ks),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_ks),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_ks_ok, StatusCode::OK, "delete kube-system pod: {b_ks_ok}");

            // 6. Cordon & Uncordon require Admin + Step-Up host.drain + 4-Eyes host.drain.
            for (op, unsched) in [("cordon", true), ("uncordon", false)] {
                let su_c =
                    mint_bound_step_up(&state, admin1, ws, ACTION_HOST_DRAIN, "worker-01").await;
                let appr_c = harness
                    .approve_four_eyes(
                        &jwt_a1,
                        &jwt_a2,
                        ACTION_HOST_DRAIN,
                        "worker-01",
                        json!({
                            "action": op,
                            "cluster_id": cluster_id,
                            "node": "worker-01",
                        }),
                    )
                    .await;
                let (st_c, b_c) = harness
                    .call(
                        reqwest::Method::POST,
                        &format!("/api/v1/workloads/k8s/nodes/worker-01/{op}?cluster_id={cluster_id}"),
                        &jwt_a1,
                        vec![
                            (X_STEP_UP_TOKEN_HEADER.as_str(), su_c),
                            (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_c),
                        ],
                        None,
                    )
                    .await;
                assert_eq!(st_c, StatusCode::OK, "{op}: {b_c}");
                assert_eq!(b_c["data"]["unschedulable"].as_bool(), Some(unsched));
            }
            let patches = k8s_state.patched_nodes.lock().await;
            assert_eq!(patches.len(), 2);
            assert_eq!(patches[0].1["spec"]["unschedulable"].as_bool(), Some(true));
            assert_eq!(patches[1].1["spec"]["unschedulable"].as_bool(), Some(false));

            // 7. Pod Logs SSE enforces strict DNS-1123 container label validation.
            let (st_bad_c, _) = harness
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/workloads/k8s/pods/default/web-0/logs?cluster_id={cluster_id}&container=BAD_UPPER"
                    ),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_bad_c, StatusCode::BAD_REQUEST);
            Ok(())
        },
        || async {
            k8s_stop_cleanup.cancel();
            let _ = k8s_handle.await;
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(
                cleanup_pool.clone(),
                vec![ws],
                vec![admin1, admin2, operator],
            )
            .await;
        },
    )
    .await;
}

/// Test 5 (4D): `POST /api/v1/hosts/cluster-doctor` partial-failure multi-node correlation
/// (`1` offline node + `1` reachable node with `:6443` down -> `ControlPlaneApiUnreachable` + `NodeUnreachable` + ordered `GuidedRunbookDto`).
#[tokio::test]
async fn cluster_doctor_multi_node_partial_failure_correlation() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let ws = WorkspaceId::new_v4();
    let viewer = UserId::new_v4();

    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let agent_stop = CancellationToken::new();
    let agent_handle_slot: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();
    let agent_stop_cleanup = agent_stop.clone();
    let agent_slot_cleanup = Arc::clone(&agent_handle_slot);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s4-doc-{ws}"),
                Some((viewer, &format!("s4-docv-{ws}@example.test"))),
            )
            .await?;
            // Downgrade member to viewer to prove Viewer+ can run Cluster Doctor.
            sqlx::query(
                "UPDATE workspace_members SET role = 'viewer' WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws.as_uuid())
            .bind(viewer.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();

            let (_offline_node, _) = create_test_node(
                &app_pool,
                ws,
                "cp-01-offline",
                RuntimeKind::Kubernetes,
                false,
            )
            .await?;
            let (online_node, online_tok) = create_test_node(
                &app_pool,
                ws,
                "cp-02-apiserver-down",
                RuntimeKind::Kubernetes,
                false,
            )
            .await?;

            let degraded_snap = K8sNodeHealthSnapshot {
                checked_at: Utc::now(),
                services: vec![
                    K8sServiceStatus {
                        unit: "kubelet.service".to_owned(),
                        active_state: "failed".to_owned(),
                        sub_state: "dead".to_owned(),
                        installed: true,
                        detail: Some("kubelet crash loop".to_owned()),
                    },
                    K8sServiceStatus {
                        unit: "containerd.service".to_owned(),
                        active_state: "active".to_owned(),
                        sub_state: "running".to_owned(),
                        installed: true,
                        detail: None,
                    },
                ],
                ports: vec![K8sPortProbe {
                    port: 6443,
                    label: "apiserver".to_owned(),
                    listening: false,
                    error: Some("connection refused".to_owned()),
                }],
                swap_active: true,
                swap_entries: Vec::new(),
                disk_checks: vec![K8sDiskCheck {
                    path: "/var/lib/kubelet".to_owned(),
                    total_bytes: 100_000_000_000,
                    available_bytes: 60_000_000_000,
                    used_pct: 40.0,
                    pressure: false,
                }],
                static_pods: Vec::new(),
                crictl_available: true,
                crictl_error: None,
                pki_certs: vec![K8sPkiCertStatus {
                    file_name: "apiserver.crt".to_owned(),
                    subject: "CN=kube-apiserver".to_owned(),
                    not_after: None,
                    days_remaining: Some(120),
                    status: K8sCertHealthStatus::Ok,
                }],
                pki_dir_present: true,
                journal_tails: Vec::new(),
                findings: Vec::new(),
                static_pod_diagnostics: Vec::new(),
                etcd_corruption_detail: None,
            };

            let h = spawn_stage4_loopback_agent(
                addr,
                online_tok,
                Stage4AgentBehavior {
                    k8s_health_override: Some(degraded_snap),
                    ..Default::default()
                },
                agent_stop.clone(),
            );
            *agent_handle_slot.lock().await = Some(h);
            wait_agent_connected(&state, ws, online_node).await;

            let jwt_v = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };

            let (st, body) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/cluster-doctor",
                    &jwt_v,
                    vec![],
                    Some(json!({})),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "cluster-doctor: {body}");
            assert_eq!(body["data"]["total_nodes"].as_u64(), Some(2));
            assert_eq!(body["data"]["reachable_nodes"].as_u64(), Some(1));
            assert_eq!(body["data"]["unreachable_nodes"].as_u64(), Some(1));

            let finding_codes: Vec<&str> = body["data"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["code"].as_str())
                .collect();
            assert!(
                finding_codes.contains(&"node_unreachable"),
                "missing node_unreachable in {finding_codes:?}"
            );
            assert!(
                finding_codes.contains(&"control_plane_api_unreachable"),
                "missing control_plane_api_unreachable in {finding_codes:?}"
            );
            assert!(
                finding_codes.contains(&"swap_active"),
                "missing swap_active in {finding_codes:?}"
            );

            let steps = body["data"]["runbook"]["steps"].as_array().unwrap();
            assert!(
                steps.len() >= 4,
                "expected ordered runbook steps: {steps:?}"
            );
            assert_eq!(
                steps.first().unwrap()["step_kind"].as_str(),
                Some("pre_check")
            );
            assert_eq!(
                steps.last().unwrap()["step_kind"].as_str(),
                Some("post_check")
            );
            assert!(
                steps
                    .iter()
                    .any(|s| s["step_kind"].as_str() == Some("guarded_action"))
            );
            Ok(())
        },
        || async {
            agent_stop_cleanup.cancel();
            if let Some(h) = agent_slot_cleanup.lock().await.take() {
                let _ = h.await;
            }
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(cleanup_pool.clone(), vec![ws], vec![viewer]).await;
        },
    )
    .await;
}

/// Test 6 (P1 RBAC Hardening): Fail-closed `MemberRbacScope` enforcement for namespace-scoped & cluster-scoped
/// members across both `k8s_explorer` (`Node` 403 + namespace-less/cluster-scoped items omitted) and `cluster_doctor`
/// (unauthorized `cluster_id` 403 + namespace-filtered `:6443` enrichment).
#[tokio::test]
async fn rbac_scope_fail_closed_for_k8s_explorer_and_cluster_doctor() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (migrator_url, app_url) = live_db_urls();

    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
        ("MIGRATOR_DATABASE_URL", migrator_url.as_str()),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
    ])
    .unwrap();
    cfg.allow_loopback_k8s_http_for_tests = true;
    let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

    // Loopback K8s server returning mixed authorized, unauthorized, and namespace-less/cluster-scoped items.
    let k8s_app = Router::new()
        .route(
            "/api/v1/nodes",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "worker-not-ready" },
                        "status": { "conditions": [{ "type": "Ready", "status": "False" }] }
                    }]
                }))
            }),
        )
        .route(
            "/api/v1/pods",
            get(|| async {
                axum::Json(json!({
                    "items": [
                        {
                            "metadata": { "name": "app-crash", "namespace": "team-a" },
                            "status": { "phase": "Failed" }
                        },
                        {
                            "metadata": { "name": "coredns-bad", "namespace": "kube-system" },
                            "status": { "phase": "Pending" }
                        },
                        {
                            "metadata": { "name": "orphan-no-ns" },
                            "status": { "phase": "Failed" }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/api/v1/events",
            get(|| async {
                axum::Json(json!({
                    "items": [
                        {
                            "metadata": { "name": "ev-team-a", "namespace": "team-a" },
                            "type": "Warning",
                            "reason": "CrashLoop",
                            "message": "team-a container crashed",
                            "lastTimestamp": "2026-12-08T05:00:00Z",
                            "involvedObject": { "kind": "Pod", "name": "app-crash" }
                        },
                        {
                            "metadata": { "name": "ev-default", "namespace": "default" },
                            "type": "Warning",
                            "reason": "OtherNs",
                            "message": "default ns warning",
                            "lastTimestamp": "2026-12-08T06:00:00Z",
                            "involvedObject": { "kind": "Pod", "name": "other" }
                        },
                        {
                            "metadata": { "name": "ev-cluster-scoped" },
                            "type": "Warning",
                            "reason": "NodeNotReady",
                            "message": "cluster-scoped node warning",
                            "lastTimestamp": "2026-12-08T07:00:00Z",
                            "involvedObject": { "kind": "Node", "name": "worker-not-ready" }
                        }
                    ]
                }))
            }),
        );

    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    let k8s_stop = CancellationToken::new();
    let k8s_stop_srv = k8s_stop.clone();
    let k8s_handle = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app)
            .with_graceful_shutdown(async move { k8s_stop_srv.cancelled().await })
            .await;
    });

    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let scoped_viewer = UserId::new_v4();
    let cluster_a = ClusterId::new_v4();
    let cluster_b = ClusterId::new_v4();

    let (addr, shutdown, server_handle) = spawn_http_router(state.clone()).await;
    let cleanup_pool = migrator_pool.clone();
    let shutdown_cleanup = shutdown.clone();
    let k8s_stop_cleanup = k8s_stop.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s4-rbac-{ws}"),
                Some((admin, &format!("s4-rbaca-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                scoped_viewer,
                &format!("s4-rbacv-{ws}@example.test"),
                "viewer",
            )
            .await?;

            let endpoint = format!("http://{k8s_addr}");
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (cid, cname) in [(cluster_a, "cluster-a"), (cluster_b, "cluster-b")] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, status) \
                         VALUES ($1, $2, $3, 'kubernetes', $4, 'healthy')",
                    )
                    .bind(cid.as_uuid())
                    .bind(ws.as_uuid())
                    .bind(cname)
                    .bind(&endpoint)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }

            // Restrict scoped_viewer strictly to cluster_a and namespace 'team-a'.
            sqlx::query(
                "UPDATE workspace_members \
                 SET allowed_namespaces = ARRAY['team-a']::text[], allowed_cluster_ids = ARRAY[$1]::uuid[] \
                 WHERE workspace_id = $2 AND user_id = $3",
            )
            .bind(cluster_a.as_uuid())
            .bind(ws.as_uuid())
            .bind(scoped_viewer.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();

            let jwt_scoped =
                create_test_session_jwt(&migrator_pool, &state, scoped_viewer, ws, false).await?;
            let harness = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws,
            };

            // 1. Namespace-scoped member is strictly denied cluster-scoped Node listing (403).
            let (st_node, _) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/resources?cluster_id={cluster_a}&kind=node"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_node, StatusCode::FORBIDDEN);

            // 2. Unauthorized cluster_b is denied on K8s Explorer (403).
            let (st_cb, _) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/resources?cluster_id={cluster_b}&kind=pod"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_cb, StatusCode::FORBIDDEN);

            // 3. K8s Explorer Pods fail-closed: omits kube-system AND namespace-less orphan-no-ns.
            let (st_pods, b_pods) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/resources?cluster_id={cluster_a}&kind=pod"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_pods, StatusCode::OK, "pods: {b_pods}");
            let pod_names: Vec<&str> = b_pods["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|p| p["name"].as_str())
                .collect();
            assert_eq!(pod_names, vec!["app-crash"]);

            // 4. K8s Explorer Events fail-closed: omits default AND cluster-scoped (namespace=None) events.
            let (st_ev, b_ev) = harness
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/events?cluster_id={cluster_a}"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ev, StatusCode::OK, "events: {b_ev}");
            let ev_names: Vec<&str> = b_ev["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|e| e["name"].as_str())
                .collect();
            assert_eq!(ev_names, vec!["ev-team-a"]);

            // 5. Cluster Doctor rejects unauthorized explicit cluster_b (403).
            let (st_doc_b, _) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/cluster-doctor",
                    &jwt_scoped,
                    vec![],
                    Some(json!({ "cluster_id": cluster_b })),
                )
                .await;
            assert_eq!(st_doc_b, StatusCode::FORBIDDEN);

            // 6. Cluster Doctor on authorized cluster_a filters api_plane fail-closed by allowed_namespaces.
            let (st_doc_a, b_doc_a) = harness
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/cluster-doctor",
                    &jwt_scoped,
                    vec![],
                    Some(json!({ "cluster_id": cluster_a })),
                )
                .await;
            assert_eq!(st_doc_a, StatusCode::OK, "doctor a: {b_doc_a}");
            let api_plane = &b_doc_a["data"]["api_plane"];
            assert_eq!(api_plane["api_plane_reachable"].as_bool(), Some(true));
            assert!(api_plane["not_ready_nodes"].as_array().unwrap().is_empty());
            let pods: Vec<&str> = api_plane["unhealthy_pods"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(pods, vec!["team-a/app-crash (Failed)"]);
            let warnings: Vec<&str> = api_plane["warning_events"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("CrashLoop"));
            Ok(())
        },
        || async {
            k8s_stop_cleanup.cancel();
            let _ = k8s_handle.await;
            shutdown_cleanup.cancel();
            let _ = server_handle.await;
            teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin, scoped_viewer]).await;
        },
    )
    .await;
}
