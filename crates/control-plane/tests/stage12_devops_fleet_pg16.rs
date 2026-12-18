#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 12 Wave 12.2-B — Fleet Networking, Private Registry v2 Explorer & Multi-Host SysOps PG16 Suite.
//!
//! 3-Class Real-Boundary Verification (`k8sagents_test`, `app_user` `NOBYPASSRLS`, zero internal mocks,
//! zero silent skips, loopback HTTP wire server ONLY for 3rd-party external Registry v2 simulation):
//! - Class 1: `/networking/overview`, `/networking/mesh-probe` (with audit query/secret redaction),
//!   `/cicd/registries/{sources,catalog,tags,manifest}` (both `node_local` tunnel relay and
//!   `workspace_registry` Bearer token exchange), `/sysops/fleet/{systemd,packages}` (inspect,
//!   status, Step-Up + 4-Eyes mutations, active `SystemdMutate` lease propagation & audit trail).
//! - Class 2: Per-vhost `NginxVhost` IAM pushdown hiding unauthorized vhosts & totals (`LES-028`),
//!   cross-node `custom_policy_only` `403` pre-flight (0 RPCs & step-up unconsumed), permanent
//!   `openssh*` / `k8s-agent*` `403` denylist on fleet systemd & packages, OCI `../` traversal `400`,
//!   Registry v2 `302` redirect `403`, and cross-workspace `404`/`403` under `NOBYPASSRLS`.
//! - Class 3: Partial-offline fleet fan-out returning `200 OK` + `warnings[]` across networking,
//!   mesh-probe, fleet systemd & packages, plus `Barrier`-synchronized concurrent batch requests.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, DockerRegistryV2Result, FrameKind, HostNginxTrafficSnapshot,
    HostPackageUpdateDto, HostPackagesOpResult, HostPackagesSnapshot, NetProbeKind, NetProbeResult,
    NginxVhostLayout, NginxVhostTrafficDto, NodeDiscoveredCapabilities, NodeLeaseCapability,
    NodeLeaseMode, RegistryLayerSummaryDto, RegistryV2Op, RemotePeerCount, RpcResponse,
    SystemdAction, TUNNEL_PROTOCOL_VERSION, TcpSocketState, TcpSocketSummary, TunnelFrame,
    TunnelHeartbeat, UserId, WorkspaceId, recompute_nginx_traffic_summary,
};
use control_plane::approvals::{
    ACTION_HOST_CAPABILITY_LEASE_GRANT, ACTION_HOST_PACKAGES_MUTATE, ACTION_HOST_SYSTEMD_STOP,
    ACTION_REGISTRY_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
    build_node_capability_lease_grant_approval_payload,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::sysops::fleet::{
    ACTION_HOST_FLEET_SYSTEMD_STEP_UP, fleet_packages_target_binding, fleet_systemd_target_binding,
};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::PgPool;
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
struct FleetPeerTrace {
    commands: Vec<String>,
    saw_systemd_mutate_lease: bool,
    last_registry_endpoint: Option<String>,
}

fn synthetic_bearer_sentinel() -> String {
    format!(
        "{}{}",
        concat!("gh", "p_"),
        "Stage12FleetSentinel0123456789abcdef"
    )
}

fn synthetic_registry_secret() -> String {
    format!("{}{}", concat!("s12_reg_", "basic_cred_"), "9876543210")
}

async fn send_req(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("HTTP request failed");
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
    (status, parsed)
}

async fn spawn_fleet_tunnel_peer(
    ws_url: String,
    agent_token: String,
    discovered: NodeDiscoveredCapabilities,
    secret_sentinel: String,
    trace: Arc<Mutex<FleetPeerTrace>>,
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
            .expect("fleet agent WS tunnel connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s12b".to_owned(),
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
            discovered_capabilities: Some(discovered),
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
                let has_systemd_lease = rpc
                    .auth
                    .as_ref()
                    .and_then(|a| a.lease.as_ref())
                    .is_some_and(|l| l.has_capability(NodeLeaseCapability::SystemdMutate));
                let resp = handle_fleet_rpc(rpc.cmd, has_systemd_lease, &secret_sentinel, &trace);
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

fn sample_vhost(
    name: &str,
    rps: f64,
    reqs: u64,
    c5xx: u64,
    bytes: u64,
    cert_days: i64,
) -> NginxVhostTrafficDto {
    NginxVhostTrafficDto {
        vhost_name: name.to_owned(),
        layout: NginxVhostLayout::ConfD,
        enabled: true,
        server_names: vec![format!("{}.example.com", name.trim_end_matches(".conf"))],
        access_log_path: Some(format!("/var/log/nginx/{name}.access.log")),
        error_log_path: None,
        requests_total: reqs,
        rps,
        count_2xx: reqs.saturating_sub(c5xx),
        count_3xx: 0,
        count_4xx: 0,
        count_5xx: c5xx,
        error_rate_pct: if reqs > 0 {
            (c5xx as f64 / reqs as f64) * 100.0
        } else {
            0.0
        },
        server_error_rate_pct: if reqs > 0 {
            (c5xx as f64 / reqs as f64) * 100.0
        } else {
            0.0
        },
        bytes_sent_total: bytes,
        bandwidth_bytes_sec: bytes as f64 / 600.0,
        latency_p50_ms: Some(12.0),
        latency_p95_ms: Some(34.0),
        latency_p99_ms: Some(55.0),
        top_paths: Vec::new(),
        ssl_certs: Vec::new(),
        min_cert_days_remaining: Some(cert_days),
        upstreams: Vec::new(),
    }
}

fn handle_fleet_rpc(
    cmd: AgentCommand,
    has_systemd_lease: bool,
    secret_sentinel: &str,
    trace: &Arc<Mutex<FleetPeerTrace>>,
) -> AgentResponse {
    let mut t = trace.lock().unwrap();
    match cmd {
        AgentCommand::InspectHostNginxTraffic(req) => {
            t.commands.push("InspectHostNginxTraffic".to_owned());
            let vhosts = vec![
                sample_vhost("public.conf", 12.5, 1_000, 10, 500_000, 42),
                sample_vhost("secret-admin.conf", 80.0, 4_000, 200, 9_000_000, 5),
            ];
            let summary = recompute_nginx_traffic_summary(&vhosts, None, req.window_secs);
            AgentResponse::HostNginxTraffic(Box::new(HostNginxTrafficSnapshot {
                checked_at: Utc::now(),
                installed: true,
                active: true,
                window_secs: req.window_secs,
                summary,
                vhosts,
                default_unmatched: None,
                lines_parsed: 5_000,
                bytes_scanned: 128_000,
                truncated: false,
                upstreams_truncated: false,
            }))
        }
        AgentCommand::InspectTcpSocketSummary => {
            t.commands.push("InspectTcpSocketSummary".to_owned());
            let mut states = BTreeMap::new();
            states.insert(TcpSocketState::Established, 30);
            states.insert(TcpSocketState::Listen, 6);
            states.insert(TcpSocketState::TimeWait, 4);
            AgentResponse::TcpSocketSummary(TcpSocketSummary {
                total_sockets: 40,
                states,
                top_remote_peers: vec![RemotePeerCount {
                    remote_ip: "198.51.100.44".to_owned(),
                    connection_count: 15,
                    established_count: 14,
                    time_wait_count: 1,
                }],
                truncated: false,
                collected_at: Utc::now(),
            })
        }
        AgentCommand::RunNodeNetProbe(req) => {
            t.commands.push("RunNodeNetProbe".to_owned());
            AgentResponse::NodeNetProbeResult(NetProbeResult {
                probe_kind: req.probe_kind,
                target: req.target,
                ok: true,
                latency_ms: 9,
                resolved_ips: vec!["93.184.216.34".to_owned()],
                http_status: (req.probe_kind == NetProbeKind::Http).then_some(200),
                tls_subject: None,
                tls_issuer: None,
                tls_not_after: None,
                tls_days_remaining: None,
                tls_protocol: None,
                body_snippet: Some(format!("ok token={secret_sentinel}")),
                error: None,
            })
        }
        AgentCommand::InspectDockerRegistryV2(req) => {
            t.commands.push("InspectDockerRegistryV2".to_owned());
            t.last_registry_endpoint = Some(req.endpoint_url);
            let res = match req.op {
                RegistryV2Op::Catalog { .. } => DockerRegistryV2Result::Catalog {
                    repositories: vec!["platform/api".to_owned(), "platform/worker".to_owned()],
                    truncated: false,
                },
                RegistryV2Op::ListTags { repository, .. } => DockerRegistryV2Result::Tags {
                    repository,
                    tags: vec!["v1.0.0".to_owned(), "latest".to_owned()],
                    truncated: false,
                },
                RegistryV2Op::InspectManifest {
                    repository,
                    reference,
                } => DockerRegistryV2Result::Manifest {
                    repository,
                    reference,
                    digest: format!("sha256:{}", "a".repeat(64)),
                    media_type: "application/vnd.docker.distribution.manifest.v2+json".to_owned(),
                    schema_version: 2,
                    architecture: Some("amd64".to_owned()),
                    os: Some("linux".to_owned()),
                    total_size_bytes: 12_345,
                    layer_count: 1,
                    layers: vec![RegistryLayerSummaryDto {
                        digest: format!("sha256:{}", "b".repeat(64)),
                        media_type: "application/vnd.docker.image.rootfs.diff.tar.gzip".to_owned(),
                        size_bytes: 12_000,
                    }],
                },
            };
            AgentResponse::DockerRegistryV2 {
                result: Box::new(res),
            }
        }
        AgentCommand::SystemdOp { unit, action } => {
            t.commands
                .push(format!("SystemdOp:{}:{:?}", unit.as_str(), action));
            if has_systemd_lease {
                t.saw_systemd_mutate_lease = true;
            }
            AgentResponse::CommandOk {
                message: Some(format!("unit {} {:?} ok", unit.as_str(), action)),
                detail: Some(json!({ "active_state": "active", "unit": unit.as_str() })),
            }
        }
        AgentCommand::ListHostPackages(_) => {
            t.commands.push("ListHostPackages".to_owned());
            AgentResponse::HostPackagesSnapshot(sample_packages_snapshot(2, 1, true))
        }
        AgentCommand::RefreshAptIndex(_) => {
            t.commands.push("RefreshAptIndex".to_owned());
            AgentResponse::HostPackagesOpResult(HostPackagesOpResult {
                mode: None,
                upgraded_packages: Vec::new(),
                exit_code: 0,
                duration_ms: 120,
                output: "Hit:1 archive.ubuntu.com noble InRelease".to_owned(),
                output_truncated: false,
                reboot_required: false,
                snapshot: sample_packages_snapshot(2, 1, false),
            })
        }
        AgentCommand::UpgradeHostPackages(req) => {
            t.commands.push(format!("UpgradeHostPackages:{}", req.mode));
            let upgraded = if req.packages.is_empty() {
                vec!["openssl".to_owned()]
            } else {
                req.packages
            };
            AgentResponse::HostPackagesOpResult(HostPackagesOpResult {
                mode: Some(req.mode),
                upgraded_packages: upgraded,
                exit_code: 0,
                duration_ms: 350,
                output: "upgraded cleanly".to_owned(),
                output_truncated: false,
                reboot_required: false,
                snapshot: sample_packages_snapshot(0, 0, false),
            })
        }
        other => AgentResponse::Error {
            code: common::ErrorCode::InvalidInput,
            message: format!("unexpected test command: {other:?}"),
        },
    }
}

fn sample_packages_snapshot(
    total: u32,
    security: u32,
    reboot_required: bool,
) -> HostPackagesSnapshot {
    let upgradable = if total > 0 {
        vec![HostPackageUpdateDto {
            name: "openssl".to_owned(),
            current_version: "3.0.13-0ubuntu3.1".to_owned(),
            candidate_version: "3.0.13-0ubuntu3.4".to_owned(),
            arch: "amd64".to_owned(),
            suite: "noble-security".to_owned(),
            is_security: true,
        }]
    } else {
        Vec::new()
    };
    HostPackagesSnapshot {
        checked_at: Utc::now(),
        apt_available: true,
        upgradable,
        total_upgradable: total,
        security_upgradable: security,
        truncated: false,
        reboot_required,
        reboot_required_pkgs: if reboot_required {
            vec!["linux-image-generic".to_owned()]
        } else {
            Vec::new()
        },
    }
}

#[derive(Clone)]
struct LoopbackRegistryState {
    realm_url: String,
    expected_token: String,
    force_redirect_catalog: Arc<std::sync::atomic::AtomicBool>,
}

async fn reg_token_handler(AxumState(st): AxumState<LoopbackRegistryState>) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({ "token": st.expected_token })),
    )
        .into_response()
}

fn has_valid_bearer(headers: &HeaderMap, expected_token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h == format!("Bearer {expected_token}"))
}

fn bearer_challenge_resp(realm: &str, scope: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            format!("Bearer realm=\"{realm}\",service=\"loopback-reg\",scope=\"{scope}\""),
        )],
        "unauthorized",
    )
        .into_response()
}

async fn reg_catalog_handler(
    AxumState(st): AxumState<LoopbackRegistryState>,
    headers: HeaderMap,
) -> Response {
    if st
        .force_redirect_catalog
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return (
            StatusCode::FOUND,
            [(header::LOCATION, "https://example.com/evil")],
            "",
        )
            .into_response();
    }
    if !has_valid_bearer(&headers, &st.expected_token) {
        return bearer_challenge_resp(&st.realm_url, "registry:catalog:*");
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "repositories": ["corp/app", "corp/web"] })),
    )
        .into_response()
}

async fn reg_tags_handler(
    AxumState(st): AxumState<LoopbackRegistryState>,
    headers: HeaderMap,
) -> Response {
    if !has_valid_bearer(&headers, &st.expected_token) {
        return bearer_challenge_resp(&st.realm_url, "repository:corp/app:pull");
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "name": "corp/app", "tags": ["1.2.3", "latest"] })),
    )
        .into_response()
}

async fn reg_manifest_handler(
    AxumState(st): AxumState<LoopbackRegistryState>,
    headers: HeaderMap,
) -> Response {
    if !has_valid_bearer(&headers, &st.expected_token) {
        return bearer_challenge_resp(&st.realm_url, "repository:corp/app:pull");
    }
    let cfg_digest = format!("sha256:{}", "c".repeat(64));
    let layer_digest = format!("sha256:{}", "d".repeat(64));
    let manifest_digest = format!("sha256:{}", "e".repeat(64));
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.docker.distribution.manifest.v2+json",
            ),
            (
                header::HeaderName::from_static("docker-content-digest"),
                manifest_digest.as_str(),
            ),
        ],
        axum::Json(json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "config": {
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "size": 128,
                "digest": cfg_digest,
            },
            "layers": [
                {
                    "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": 4096,
                    "digest": layer_digest,
                }
            ]
        })),
    )
        .into_response()
}

async fn reg_blob_handler(
    AxumState(st): AxumState<LoopbackRegistryState>,
    headers: HeaderMap,
) -> Response {
    if !has_valid_bearer(&headers, &st.expected_token) {
        return bearer_challenge_resp(&st.realm_url, "repository:corp/app:pull");
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "architecture": "amd64", "os": "linux" })),
    )
        .into_response()
}

async fn spawn_loopback_registry_v2(
    shutdown: CancellationToken,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let force_redirect = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let st = LoopbackRegistryState {
        realm_url: format!("http://{addr}/token"),
        expected_token: format!("{}{}", concat!("tok_", "s12_reg_"), "bearer_ok"),
        force_redirect_catalog: Arc::clone(&force_redirect),
    };
    let app = Router::new()
        .route("/token", get(reg_token_handler))
        .route("/v2/_catalog", get(reg_catalog_handler))
        .route("/v2/corp/app/tags/list", get(reg_tags_handler))
        .route(
            "/v2/corp/app/manifests/{reference}",
            get(reg_manifest_handler),
        )
        .route("/v2/corp/app/blobs/{digest}", get(reg_blob_handler))
        .with_state(st);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, force_redirect, handle)
}

async fn set_workspace_team_mode(mig: &PgPool, ws: WorkspaceId) {
    sqlx::query(
        "UPDATE workspaces \
         SET governance_mode = 'team_four_eyes', \
             settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb, true), \
             updated_at = now() \
         WHERE id = $1",
    )
    .bind(ws.as_uuid())
    .execute(mig)
    .await
    .unwrap();
}

// =============================================================================
// Class 1: Happy-path Fleet Networking, Mesh Probe, Registry v2 (Both Modes) & Fleet SysOps
// =============================================================================
#[tokio::test]
async fn class1_fleet_networking_registry_v2_and_sysops_happy_paths() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let state = build_s6b_test_state(app_pool.clone(), &app_url, true);

    let ws_id = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig_pool,
                ws_id,
                admin1,
                &format!("s12b-c1-a1-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_id,
                admin2,
                &format!("s12b-c1-a2-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_id,
                viewer,
                &format!("s12b-c1-v-{}@example.com", Uuid::new_v4().simple()),
                "viewer",
            )
            .await
            .unwrap();
            set_workspace_team_mode(&mig_pool, ws_id).await;

            let (node1, tok1) =
                create_test_node(&app_pool, ws_id, "edge-net-01", RuntimeKind::Docker, false)
                    .await
                    .unwrap();
            let (node2, tok2) =
                create_test_node(&app_pool, ws_id, "edge-net-02", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, server_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let (reg_addr, _force_redirect, reg_h) =
                spawn_loopback_registry_v2(shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let admin1_jwt = create_test_session_jwt(&mig_pool, &state, ws_id, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig_pool, &state, ws_id, admin2).await;
            let viewer_jwt = create_test_session_jwt(&mig_pool, &state, ws_id, viewer).await;

            let trace1 = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let trace2 = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let sentinel = synthetic_bearer_sentinel();

            let cap1 = NodeDiscoveredCapabilities {
                docker_available: true,
                nginx_active: true,
                ufw_active: true,
                hardening_policy_persisted: true,
                local_registry_5000: true,
                postgres_listening: true,
                ..Default::default()
            };
            let cap2 = NodeDiscoveredCapabilities {
                docker_available: true,
                nginx_active: true,
                ufw_active: false,
                hardening_policy_persisted: false,
                local_registry_5000: false,
                redis_listening: true,
                ..Default::default()
            };

            let peer1 = spawn_fleet_tunnel_peer(
                ws_url.clone(),
                tok1,
                cap1,
                sentinel.clone(),
                Arc::clone(&trace1),
                shutdown.clone(),
            )
            .await;
            let peer2 = spawn_fleet_tunnel_peer(
                ws_url,
                tok2,
                cap2,
                sentinel.clone(),
                Arc::clone(&trace2),
                shutdown.clone(),
            )
            .await;

            wait_node_online(&client, &base, &admin1_jwt, ws_id, node1).await;
            wait_node_online(&client, &base, &admin1_jwt, ws_id, node2).await;

            // 1. GET /api/v1/networking/overview as Viewer
            let (st, body) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/networking/overview?window_secs=600"),
                &viewer_jwt,
                ws_id,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "networking overview failed: {body}");
            let data = &body["data"];
            assert_eq!(data["nodes"].as_array().unwrap().len(), 2);
            assert_eq!(data["total_vhosts"], 4);
            assert_eq!(data["total_established_sockets"], 60);
            assert_eq!(data["total_listening_sockets"], 12);
            assert!(data["warnings"].as_array().unwrap().is_empty());
            assert_eq!(data["nodes"][0]["hostname"], "edge-net-01");
            assert_eq!(data["nodes"][0]["ufw_active"], true);
            assert_eq!(data["nodes"][0]["hardening_policy_persisted"], true);
            assert_eq!(data["nodes"][0]["min_ssl_expiry_days"], 5);
            assert!(
                data["nodes"][0]["listening_tcp_ports"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p == 5000)
            );

            // 2. POST /api/v1/networking/mesh-probe with query/secret redaction in audit_events
            let probe_url = format!("https://example.com/health?token={sentinel}#frag");
            let (st, body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/networking/mesh-probe"),
                &admin1_jwt,
                ws_id,
                &[],
                Some(json!({
                    "probes": [
                        {
                            "source_node_id": node1,
                            "probe_kind": "http",
                            "target": probe_url,
                            "timeout_ms": 2000,
                            "allow_private_targets": false
                        },
                        {
                            "source_node_id": node2,
                            "probe_kind": "tcp",
                            "target": "example.com",
                            "port": 443,
                            "timeout_ms": 2000
                        }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "mesh probe failed: {body}");
            let results = body["data"]["results"].as_array().unwrap();
            assert_eq!(results.len(), 2);
            assert_eq!(results[0]["ok"], true);
            assert!(
                !results[0]["result"]["body_snippet"]
                    .as_str()
                    .unwrap()
                    .contains(&sentinel)
            );
            assert_eq!(results[1]["ok"], true);

            let mut audit_tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
            let audit_meta: Value = sqlx::query_scalar(
                "SELECT metadata FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'networking.mesh_probe.executed' \
                 ORDER BY chain_seq DESC LIMIT 1",
            )
            .bind(ws_id.as_uuid())
            .fetch_one(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            let audit_str = audit_meta.to_string();
            assert!(
                !audit_str.contains(&sentinel),
                "audit leaked secret: {audit_str}"
            );
            assert!(
                !audit_str.contains("#frag"),
                "audit leaked fragment: {audit_str}"
            );
            assert!(
                !audit_str.contains("?token="),
                "audit leaked query: {audit_str}"
            );

            // 3. Create workspace registry pointing at loopback Registry v2 server
            let reg_name = "loopback-reg-s12";
            let reg_addr_url = format!("http://{reg_addr}");
            let reg_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws_id,
                (&admin1_jwt, &admin2_jwt),
                ACTION_REGISTRY_MUTATE,
                reg_name,
                json!({
                    "name": reg_name,
                    "server_address": &reg_addr_url,
                    "username": "ci-bot",
                    "tls_verify": false,
                }),
            )
            .await;
            let reg_step_up = mint_bound_step_up_token(
                &state,
                ws_id,
                admin1,
                "registry.create_insecure",
                reg_name,
            )
            .await;
            let (st, reg_created) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/registries"),
                &admin1_jwt,
                ws_id,
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &reg_step_up),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &reg_approval),
                ],
                Some(json!({
                    "name": reg_name,
                    "server_address": reg_addr_url,
                    "username": "ci-bot",
                    "secret": synthetic_registry_secret(),
                    "tls_verify": false,
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::CREATED,
                "create registry failed: {reg_created}"
            );
            let reg_id: Uuid = reg_created["data"]["id"].as_str().unwrap().parse().unwrap();

            // 3a. GET /api/v1/cicd/registries/sources
            let (st, src_body) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/cicd/registries/sources"),
                &viewer_jwt,
                ws_id,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "registry sources failed: {src_body}");
            let ws_regs = src_body["data"]["workspace_registries"].as_array().unwrap();
            assert_eq!(ws_regs.len(), 1);
            assert_eq!(ws_regs[0]["name"], reg_name);
            assert_eq!(ws_regs[0]["auth_kind"], "basic");
            let node_srcs = src_body["data"]["node_local_sources"].as_array().unwrap();
            assert_eq!(node_srcs.len(), 2);
            let n1_src = node_srcs
                .iter()
                .find(|n| n["node_id"] == node1.to_string())
                .unwrap();
            assert_eq!(n1_src["local_registry_5000"], true);
            assert_eq!(n1_src["default_endpoint_url"], "http://127.0.0.1:5000");

            // 3b. Node-local Registry v2 catalog/tags/manifest (defaulting endpoint_url on node1)
            let (st, cat_local) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({ "source_kind": "node_local", "node_id": node1 })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "node_local catalog failed: {cat_local}");
            assert_eq!(cat_local["data"]["kind"], "catalog");
            assert_eq!(
                trace1.lock().unwrap().last_registry_endpoint.as_deref(),
                Some("http://127.0.0.1:5000")
            );

            let (st, tags_local) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/tags"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "source_kind": "node_local",
                    "node_id": node1,
                    "repository": "platform/api",
                    "limit": 20
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "node_local tags failed: {tags_local}");
            assert_eq!(tags_local["data"]["tags"][0], "v1.0.0");

            let (st, mf_local) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/manifest"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "source_kind": "node_local",
                    "node_id": node1,
                    "repository": "platform/api",
                    "reference": "v1.0.0"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "node_local manifest failed: {mf_local}");
            assert_eq!(mf_local["data"]["architecture"], "amd64");

            // 3c. Workspace Registry v2 catalog/tags/manifest via CP DNS-pinned client + Bearer realm
            let (st, cat_ws) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({ "source_kind": "workspace_registry", "registry_id": reg_id })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "workspace catalog failed: {cat_ws}");
            assert_eq!(cat_ws["data"]["repositories"][0], "corp/app");

            let (st, tags_ws) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/tags"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "source_kind": "workspace_registry",
                    "registry_id": reg_id,
                    "repository": "corp/app"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "workspace tags failed: {tags_ws}");
            assert_eq!(tags_ws["data"]["tags"][0], "1.2.3");

            let (st, mf_ws) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/manifest"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "source_kind": "workspace_registry",
                    "registry_id": reg_id,
                    "repository": "corp/app",
                    "reference": "1.2.3"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "workspace manifest failed: {mf_ws}");
            assert_eq!(mf_ws["data"]["os"], "linux");
            assert_eq!(mf_ws["data"]["architecture"], "amd64");
            assert_eq!(mf_ws["data"]["layer_count"], 1);

            // 4. Grant NodeLeaseCapability::SystemdMutate on node1 and verify Fleet Systemd status + stop
            let lease_payload = build_node_capability_lease_grant_approval_payload(
                node1,
                &[NodeLeaseCapability::SystemdMutate],
                NodeLeaseMode::Jit,
                600,
                "fleet systemd test",
            );
            let lease_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws_id,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node1.to_string(),
                lease_payload,
            )
            .await;
            let lease_su = mint_bound_step_up_token(
                &state,
                ws_id,
                admin1,
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node1.to_string(),
            )
            .await;
            let (st, lease_body) = send_req(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node1}/capability-leases"),
                &admin1_jwt,
                ws_id,
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &lease_su),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &lease_approval),
                ],
                Some(json!({
                    "capabilities": ["systemd_mutate"],
                    "lease_mode": "jit",
                    "ttl_secs": 600,
                    "reason": "fleet systemd test"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "grant lease failed: {lease_body}");

            // 4a. Fleet systemd status as Viewer
            let (st, sys_st) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "node_ids": [node1, node2],
                    "unit": "nginx.service",
                    "action": "status"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "fleet systemd status failed: {sys_st}");
            assert_eq!(sys_st["data"]["succeeded_count"], 2);

            // 4b. Fleet systemd stop as Admin with Step-Up + mandatory 4-Eyes
            let mut sorted_ids = vec![node1.to_string(), node2.to_string()];
            sorted_ids.sort();
            let sys_target =
                fleet_systemd_target_binding("nginx.service", SystemdAction::Stop, &[node1, node2]);
            let sys_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws_id,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_SYSTEMD_STOP,
                &sys_target,
                json!({
                    "op": "fleet_systemd",
                    "unit": "nginx.service",
                    "action": "stop",
                    "node_ids": sorted_ids,
                }),
            )
            .await;
            let sys_su = mint_bound_step_up_token(
                &state,
                ws_id,
                admin1,
                "host.fleet_systemd_op",
                &sys_target,
            )
            .await;
            let (st, sys_stop) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &admin1_jwt,
                ws_id,
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &sys_su),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &sys_approval),
                ],
                Some(json!({
                    "node_ids": [node1, node2],
                    "unit": "nginx.service",
                    "action": "stop"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "fleet systemd stop failed: {sys_stop}");
            assert_eq!(sys_stop["data"]["succeeded_count"], 2);
            assert!(
                trace1.lock().unwrap().saw_systemd_mutate_lease,
                "node1 must receive signed SystemdMutate capability lease on RPC"
            );

            // 5. Fleet packages inspect (Viewer) + upgrade_selected (Admin + Step-Up + 4-Eyes)
            let (st, pkg_insp) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &viewer_jwt,
                ws_id,
                &[],
                Some(json!({
                    "node_ids": [node1, node2],
                    "op": { "kind": "inspect" }
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "fleet packages inspect failed: {pkg_insp}"
            );
            assert_eq!(pkg_insp["data"]["succeeded_count"], 2);
            assert_eq!(pkg_insp["data"]["total_upgradable"], 4);

            let pkg_target = fleet_packages_target_binding("upgrade_selected", &[node1, node2]);
            let pkg_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws_id,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_PACKAGES_MUTATE,
                &pkg_target,
                json!({
                    "op": "upgrade_selected",
                    "node_ids": sorted_ids,
                    "packages": ["openssl"],
                }),
            )
            .await;
            let pkg_su = mint_bound_step_up_token(
                &state,
                ws_id,
                admin1,
                ACTION_HOST_PACKAGES_MUTATE,
                &pkg_target,
            )
            .await;
            let (st, pkg_upg) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &admin1_jwt,
                ws_id,
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &pkg_su),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &pkg_approval),
                ],
                Some(json!({
                    "node_ids": [node1, node2],
                    "op": { "kind": "upgrade_selected", "packages": ["openssl"] }
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "fleet packages upgrade failed: {pkg_upg}"
            );
            assert_eq!(pkg_upg["data"]["succeeded_count"], 2);

            // Verify started + completed audit trails for both fleet systemd & fleet packages
            let mut audit_tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
            let audit_actions: Vec<String> = sqlx::query_scalar(
                "SELECT action FROM audit_events \
                 WHERE workspace_id = $1 \
                   AND action IN ( \
                     'sysops.fleet_systemd.started', 'sysops.fleet_systemd.completed', \
                     'sysops.fleet_packages.started', 'sysops.fleet_packages.completed' \
                   )",
            )
            .bind(ws_id.as_uuid())
            .fetch_all(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            for expected in [
                "sysops.fleet_systemd.started",
                "sysops.fleet_systemd.completed",
                "sysops.fleet_packages.started",
                "sysops.fleet_packages.completed",
            ] {
                assert!(
                    audit_actions.iter().any(|a| a == expected),
                    "missing audit action {expected}; found {audit_actions:?}"
                );
            }

            shutdown.cancel();
            let _ = peer1.await;
            let _ = peer2.await;
            let _ = server_h.await;
            let _ = reg_h.await;
            Ok(())
        },
        || teardown_lifo(mig_pool.clone(), vec![ws_id], vec![admin1, admin2, viewer]),
    )
    .await;
}

// =============================================================================
// Class 2: Per-Vhost IAM Pushdown, Cross-Node 403, Anti-Brick Denylists, OCI Traversal, Redirect 403 & Cross-WS RLS
// =============================================================================
#[tokio::test]
async fn class2_adversarial_iam_vhost_pushdown_denylist_traversal_and_rls() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let state = build_s6b_test_state(app_pool.clone(), &app_url, true);

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_a2 = UserId::new_v4();
    let vhost_user = UserId::new_v4();
    let node1_user = UserId::new_v4();
    let admin_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig_pool,
                ws_a,
                admin_a,
                &format!("s12b-c2-aa-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_a,
                admin_a2,
                &format!("s12b-c2-aa2-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_a,
                vhost_user,
                &format!("s12b-c2-vh-{}@example.com", Uuid::new_v4().simple()),
                "viewer",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_a,
                node1_user,
                &format!("s12b-c2-n1-{}@example.com", Uuid::new_v4().simple()),
                "operator",
            )
            .await
            .unwrap();
            set_workspace_team_mode(&mig_pool, ws_a).await;
            setup_ws_and_user(
                &mig_pool,
                ws_b,
                admin_b,
                &format!("s12b-c2-ab-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();

            let (node1, tok1) =
                create_test_node(&app_pool, ws_a, "edge-iam-01", RuntimeKind::Docker, false)
                    .await
                    .unwrap();
            let (node2, tok2) =
                create_test_node(&app_pool, ws_a, "edge-iam-02", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            // Enable strict custom_policy_only for vhost_user (ONLY public.conf on node1)
            // and node1_user (HostsRead + SysopsRead + SysopsWrite + DockerRead ONLY on node1)
            for uid in [vhost_user, node1_user] {
                sqlx::query(
                    "UPDATE workspace_members SET custom_policy_only = true \
                     WHERE workspace_id = $1 AND user_id = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(uid.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();
            }
            let mut grant_tx = begin_workspace_tx(&mig_pool, ws_a).await.unwrap();
            sqlx::query(
                "INSERT INTO iam_resource_grants \
                 (workspace_id, user_id, capability, resource_kind, resource_id, effect, granted_by) \
                 VALUES ($1, $2, 'nginx:read', 'nginx_vhost', $3, 'allow', $4)",
            )
            .bind(ws_a.as_uuid())
            .bind(vhost_user.as_uuid())
            .bind(format!("{node1}:public.conf"))
            .bind(admin_a.as_uuid())
            .execute(&mut *grant_tx)
            .await
            .unwrap();

            for cap in ["hosts:read", "sysops:read", "sysops:write", "docker:read"] {
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, capability, resource_kind, resource_id, effect, granted_by) \
                     VALUES ($1, $2, $3, 'node', $4, 'allow', $5)",
                )
                .bind(ws_a.as_uuid())
                .bind(node1_user.as_uuid())
                .bind(cap)
                .bind(node1.to_string())
                .bind(admin_a.as_uuid())
                .execute(&mut *grant_tx)
                .await
                .unwrap();
            }
            grant_tx.commit().await.unwrap();

            let shutdown = CancellationToken::new();
            let (addr, server_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let (reg_addr, force_redirect, reg_h) =
                spawn_loopback_registry_v2(shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let admin_a_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a).await;
            let admin_a2_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a2).await;
            let vhost_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, vhost_user).await;
            let node1_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, node1_user).await;
            let admin_b_jwt = create_test_session_jwt(&mig_pool, &state, ws_b, admin_b).await;

            let trace1 = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let trace2 = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let sentinel = synthetic_bearer_sentinel();

            let cap = NodeDiscoveredCapabilities {
                docker_available: true,
                nginx_active: true,
                local_registry_5000: true,
                ..Default::default()
            };
            let peer1 = spawn_fleet_tunnel_peer(
                ws_url.clone(),
                tok1,
                cap.clone(),
                sentinel.clone(),
                Arc::clone(&trace1),
                shutdown.clone(),
            )
            .await;
            let peer2 = spawn_fleet_tunnel_peer(
                ws_url,
                tok2,
                cap,
                sentinel,
                Arc::clone(&trace2),
                shutdown.clone(),
            )
            .await;

            wait_node_online(&client, &base, &admin_a_jwt, ws_a, node1).await;
            wait_node_online(&client, &base, &admin_a_jwt, ws_a, node2).await;

            // 1. Per-vhost NginxVhost IAM pushdown hides secret-admin.conf & node2
            let (st, vh_body) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/networking/overview"),
                &vhost_jwt,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "vhost overview failed: {vh_body}");
            let nodes = vh_body["data"]["nodes"].as_array().unwrap();
            assert_eq!(nodes.len(), 1, "vhost_user must ONLY see node1");
            assert_eq!(nodes[0]["node_id"], node1.to_string());
            assert!(nodes[0]["socket_summary"].is_null(), "vhost_user has no HostsRead/SysopsRead");
            let vhosts = nodes[0]["vhosts"].as_array().unwrap();
            assert_eq!(vhosts.len(), 1, "secret-admin.conf must be stripped");
            assert_eq!(vhosts[0]["vhost_name"], "public.conf");
            assert_eq!(vh_body["data"]["total_vhosts"], 1);
            assert_eq!(nodes[0]["total_rps"], 12.5);
            assert_eq!(nodes[0]["total_bytes_sent"], 500_000);
            assert_eq!(nodes[0]["min_ssl_expiry_days"], 42);
            assert!(
                trace2.lock().unwrap().commands.is_empty(),
                "node2 must receive ZERO RPCs for node1-scoped vhost_user"
            );

            // Clear trace1 before testing 0-RPC rejections
            trace1.lock().unwrap().commands.clear();
            trace2.lock().unwrap().commands.clear();

            // 2. Cross-node custom_policy_only 403 pre-flight (0 RPCs)
            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/networking/mesh-probe"),
                &node1_jwt,
                ws_a,
                &[],
                Some(json!({
                    "probes": [
                        { "source_node_id": node1, "probe_kind": "dns", "target": "example.com" },
                        { "source_node_id": node2, "probe_kind": "dns", "target": "example.com" }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &node1_jwt,
                ws_a,
                &[],
                Some(json!({ "source_kind": "node_local", "node_id": node2 })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &node1_jwt,
                ws_a,
                &[],
                Some(json!({
                    "node_ids": [node1, node2],
                    "unit": "nginx.service",
                    "action": "status"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &node1_jwt,
                ws_a,
                &[],
                Some(json!({
                    "node_ids": [node1, node2],
                    "op": { "kind": "inspect" }
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // 2b. Mutating fleet systemd & packages pre-flight MUST fail 403 BEFORE consuming Step-Up tokens
            let sys_mut_target =
                fleet_systemd_target_binding("nginx.service", SystemdAction::Restart, &[node1, node2]);
            let sys_mut_su = mint_bound_step_up_token(
                &state,
                ws_a,
                node1_user,
                ACTION_HOST_FLEET_SYSTEMD_STEP_UP,
                &sys_mut_target,
            )
            .await;
            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &node1_jwt,
                ws_a,
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &sys_mut_su)],
                Some(json!({
                    "node_ids": [node1, node2],
                    "unit": "nginx.service",
                    "action": "restart"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert!(
                state
                    .ephemeral_tokens
                    .peek_async(&sys_mut_su, control_plane::EphemeralTokenKind::StepUp)
                    .await
                    .is_some(),
                "fleet systemd pre-flight 403 must NOT consume Step-Up token"
            );

            let pkg_mut_target = fleet_packages_target_binding("refresh_index", &[node1, node2]);
            let pkg_mut_su = mint_bound_step_up_token(
                &state,
                ws_a,
                node1_user,
                ACTION_HOST_PACKAGES_MUTATE,
                &pkg_mut_target,
            )
            .await;
            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &node1_jwt,
                ws_a,
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &pkg_mut_su)],
                Some(json!({
                    "node_ids": [node1, node2],
                    "op": { "kind": "refresh_index" }
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert!(
                state
                    .ephemeral_tokens
                    .peek_async(&pkg_mut_su, control_plane::EphemeralTokenKind::StepUp)
                    .await
                    .is_some(),
                "fleet packages pre-flight 403 must NOT consume Step-Up token"
            );

            // 3. Permanent anti-brick denylist 403 on fleet systemd & packages
            for denied_unit in ["openssh.service", "sshd.service", "ssh", "k8s-agent.service", "ufw.service", "systemd-journald.service"] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/sysops/fleet/systemd"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "node_ids": [node1],
                        "unit": denied_unit,
                        "action": "restart"
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {denied_unit}: {body}");
            }
            for denied_pkg in ["openssh-server", "openssh-client:amd64", "k8s-agent", "k8s-agent:amd64", "ssh"] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/sysops/fleet/packages"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "node_ids": [node1],
                        "op": { "kind": "upgrade_selected", "packages": [denied_pkg] }
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for pkg {denied_pkg}: {body}");
            }

            // 4. OCI path traversal & malformed reference 400
            for bad_repo in ["../etc/passwd", "app/../secret", "UPPERCASE", "repo?x=1"] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/cicd/registries/tags"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "source_kind": "node_local",
                        "node_id": node1,
                        "repository": bad_repo
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for repo {bad_repo}: {body}");
            }
            for bad_ref in ["../latest", "sha256:nothex", "tag/slash"] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/cicd/registries/manifest"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "source_kind": "node_local",
                        "node_id": node1,
                        "repository": "corp/app",
                        "reference": bad_ref
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for ref {bad_ref}: {body}");
            }

            // 5. Workspace registry 302 redirect rejected 403 (redirect Policy::none())
            let reg_name = "redirect-reg-s12";
            let reg_url = format!("http://{reg_addr}");
            let reg_ap = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&admin_a_jwt, &admin_a2_jwt),
                ACTION_REGISTRY_MUTATE,
                reg_name,
                json!({
                    "name": reg_name,
                    "server_address": &reg_url,
                    "username": Value::Null,
                    "tls_verify": false,
                }),
            )
            .await;
            let reg_su =
                mint_bound_step_up_token(&state, ws_a, admin_a, "registry.create_insecure", reg_name)
                    .await;
            let (st, reg_res) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/registries"),
                &admin_a_jwt,
                ws_a,
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &reg_su),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &reg_ap),
                ],
                Some(json!({
                    "name": reg_name,
                    "server_address": reg_url,
                    "tls_verify": false,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create redirect reg failed: {reg_res}");
            let reg_id: Uuid = reg_res["data"]["id"].as_str().unwrap().parse().unwrap();

            force_redirect.store(true, std::sync::atomic::Ordering::Relaxed);
            let (st, redir_body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_a_jwt,
                ws_a,
                &[],
                Some(json!({ "source_kind": "workspace_registry", "registry_id": reg_id })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 on 302 redirect: {redir_body}");

            // 6. Cross-workspace NOBYPASSRLS isolation (Admin of ws_b targeting ws_a node1/reg_id)
            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/networking/mesh-probe"),
                &admin_b_jwt,
                ws_b,
                &[],
                Some(json!({
                    "probes": [{ "source_node_id": node1, "probe_kind": "dns", "target": "example.com" }]
                })),
            )
            .await;
            assert!(matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN));

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_b_jwt,
                ws_b,
                &[],
                Some(json!({ "source_kind": "workspace_registry", "registry_id": reg_id })),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_b_jwt,
                ws_b,
                &[],
                Some(json!({ "source_kind": "node_local", "node_id": node1 })),
            )
            .await;
            assert!(matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN));

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &admin_b_jwt,
                ws_b,
                &[],
                Some(json!({
                    "node_ids": [node1],
                    "unit": "nginx.service",
                    "action": "status"
                })),
            )
            .await;
            assert!(matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN));

            let (st, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &admin_b_jwt,
                ws_b,
                &[],
                Some(json!({
                    "node_ids": [node1],
                    "op": { "kind": "inspect" }
                })),
            )
            .await;
            assert!(matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN));

            assert!(
                trace1.lock().unwrap().commands.is_empty(),
                "zero RPCs must reach ws_a node1 across all adversarial checks; got {:?}",
                trace1.lock().unwrap().commands
            );
            assert!(
                trace2.lock().unwrap().commands.is_empty(),
                "zero RPCs must reach ws_a node2 across all adversarial checks"
            );

            shutdown.cancel();
            let _ = peer1.await;
            let _ = peer2.await;
            let _ = server_h.await;
            let _ = reg_h.await;
            Ok(())
        },
        || {
            teardown_lifo(
                mig_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, admin_a2, vhost_user, node1_user, admin_b],
            )
        },
    )
    .await;
}

// =============================================================================
// Class 3: Partial-Offline Fleet Fan-Out (200 OK + warnings[]) & Concurrent Batch Requests
// =============================================================================
#[tokio::test]
async fn class3_partial_offline_fanout_warnings_and_concurrent_batches() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let state = build_s6b_test_state(app_pool.clone(), &app_url, true);

    let ws_id = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig_pool,
                ws_id,
                admin,
                &format!("s12b-c3-a-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();

            let (node_live, tok_live) =
                create_test_node(&app_pool, ws_id, "edge-live-01", RuntimeKind::Docker, false)
                    .await
                    .unwrap();
            let (node_dead, _tok_dead) =
                create_test_node(&app_pool, ws_id, "edge-dead-02", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            // Mark node_dead as 'online' in PG (inside workspace RLS TX) without connecting a
            // WebSocket tunnel to exercise partial-failure isolation on stale/partitioned nodes.
            let mut node_tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
            let updated = sqlx::query("UPDATE nodes SET status = 'online' WHERE id = $1")
                .bind(node_dead.as_uuid())
                .execute(&mut *node_tx)
                .await
                .unwrap();
            assert_eq!(updated.rows_affected(), 1);
            node_tx.commit().await.unwrap();

            let shutdown = CancellationToken::new();
            let (addr, server_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();
            let jwt = create_test_session_jwt(&mig_pool, &state, ws_id, admin).await;

            let trace = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let peer = spawn_fleet_tunnel_peer(
                ws_url,
                tok_live,
                NodeDiscoveredCapabilities {
                    docker_available: true,
                    nginx_active: true,
                    local_registry_5000: true,
                    ..Default::default()
                },
                synthetic_bearer_sentinel(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;

            wait_node_online(&client, &base, &jwt, ws_id, node_live).await;

            // 1. Partial-offline networking overview -> 200 OK + warnings[]
            let (st, ov) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/networking/overview"),
                &jwt,
                ws_id,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "partial overview failed: {ov}");
            assert_eq!(ov["data"]["nodes"].as_array().unwrap().len(), 2);
            assert!(
                !ov["data"]["warnings"].as_array().unwrap().is_empty(),
                "expected warnings for disconnected node: {ov}"
            );

            // 2. Partial-offline mesh-probe -> 200 OK + warnings[]
            let (st, mp) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/networking/mesh-probe"),
                &jwt,
                ws_id,
                &[],
                Some(json!({
                    "probes": [
                        { "source_node_id": node_live, "probe_kind": "dns", "target": "example.com" },
                        { "source_node_id": node_dead, "probe_kind": "dns", "target": "example.com" }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "partial mesh probe failed: {mp}");
            assert_eq!(mp["data"]["results"][0]["ok"], true);
            assert_eq!(mp["data"]["results"][1]["ok"], false);
            assert!(!mp["data"]["warnings"].as_array().unwrap().is_empty());

            // 3. Partial-offline fleet systemd status & fleet packages inspect -> 200 OK + warnings[]
            let (st, fs_res) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/systemd"),
                &jwt,
                ws_id,
                &[],
                Some(json!({
                    "node_ids": [node_live, node_dead],
                    "unit": "nginx.service",
                    "action": "status"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "partial fleet systemd failed: {fs_res}");
            assert_eq!(fs_res["data"]["succeeded_count"], 1);
            assert_eq!(fs_res["data"]["failed_count"], 1);
            assert!(!fs_res["data"]["warnings"].as_array().unwrap().is_empty());

            let (st, fp_res) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/sysops/fleet/packages"),
                &jwt,
                ws_id,
                &[],
                Some(json!({
                    "node_ids": [node_live, node_dead],
                    "op": { "kind": "inspect" }
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "partial fleet packages failed: {fp_res}");
            assert_eq!(fp_res["data"]["succeeded_count"], 1);
            assert_eq!(fp_res["data"]["failed_count"], 1);
            assert!(!fp_res["data"]["warnings"].as_array().unwrap().is_empty());

            // 4. Barrier-synchronized bounded concurrent batch requests across all 4 families
            let barrier = Arc::new(Barrier::new(4));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let b3 = Arc::clone(&barrier);
            let b4 = Arc::clone(&barrier);

            let (c1, c2, c3, c4) = (client.clone(), client.clone(), client.clone(), client.clone());
            let (u1, u2, u3, u4) = (base.clone(), base.clone(), base.clone(), base.clone());
            let (j1, j2, j3, j4) = (jwt.clone(), jwt.clone(), jwt.clone(), jwt.clone());

            let (r1, r2, r3, r4) = tokio::join!(
                async move {
                    b1.wait().await;
                    send_req(&c1, Method::GET, &format!("{u1}/api/v1/networking/overview"), &j1, ws_id, &[], None).await
                },
                async move {
                    b2.wait().await;
                    send_req(
                        &c2,
                        Method::POST,
                        &format!("{u2}/api/v1/networking/mesh-probe"),
                        &j2,
                        ws_id,
                        &[],
                        Some(json!({
                            "probes": [{ "source_node_id": node_live, "probe_kind": "dns", "target": "example.com" }]
                        })),
                    )
                    .await
                },
                async move {
                    b3.wait().await;
                    send_req(
                        &c3,
                        Method::POST,
                        &format!("{u3}/api/v1/cicd/registries/catalog"),
                        &j3,
                        ws_id,
                        &[],
                        Some(json!({ "source_kind": "node_local", "node_id": node_live })),
                    )
                    .await
                },
                async move {
                    b4.wait().await;
                    send_req(
                        &c4,
                        Method::POST,
                        &format!("{u4}/api/v1/sysops/fleet/systemd"),
                        &j4,
                        ws_id,
                        &[],
                        Some(json!({
                            "node_ids": [node_live],
                            "unit": "nginx.service",
                            "action": "status"
                        })),
                    )
                    .await
                }
            );
            assert_eq!(r1.0, StatusCode::OK, "concurrent overview failed: {}", r1.1);
            assert_eq!(r2.0, StatusCode::OK, "concurrent mesh probe failed: {}", r2.1);
            assert_eq!(r3.0, StatusCode::OK, "concurrent registry catalog failed: {}", r3.1);
            assert_eq!(r4.0, StatusCode::OK, "concurrent fleet systemd failed: {}", r4.1);

            shutdown.cancel();
            let _ = peer.await;
            let _ = server_h.await;
            Ok(())
        },
        || teardown_lifo(mig_pool.clone(), vec![ws_id], vec![admin]),
    )
    .await;
}

// =============================================================================
// Class 2B: Stage 12 Audit Regressions — node_local Origin-Binding/IAM/404,
// CP Sensitive Ports (:5432/:9100/:6443) & Bearer/TLS HTTPS Downgrade
// =============================================================================
#[tokio::test]
async fn class2_registry_v2_audit_security_regressions() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let state = build_s6b_test_state(app_pool.clone(), &app_url, true);

    let ws_a = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_a2 = UserId::new_v4();
    let node1_user = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig_pool,
                ws_a,
                admin_a,
                &format!("s12audit-a1-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_a,
                admin_a2,
                &format!("s12audit-a2-{}@example.com", Uuid::new_v4().simple()),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig_pool,
                ws_a,
                node1_user,
                &format!("s12audit-n1-{}@example.com", Uuid::new_v4().simple()),
                "viewer",
            )
            .await
            .unwrap();
            set_workspace_team_mode(&mig_pool, ws_a).await;

            let (node1, tok1) =
                create_test_node(&app_pool, ws_a, "edge-reg-audit-01", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            // Grant node1_user custom_policy_only with docker:read ONLY on node1 (NO workspace docker:read).
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = true \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(node1_user.as_uuid())
            .execute(&mig_pool)
            .await
            .unwrap();
            let mut grant_tx = begin_workspace_tx(&mig_pool, ws_a).await.unwrap();
            sqlx::query(
                "INSERT INTO iam_resource_grants \
                 (workspace_id, user_id, capability, resource_kind, resource_id, effect, granted_by) \
                 VALUES ($1, $2, 'docker:read', 'node', $3, 'allow', $4)",
            )
            .bind(ws_a.as_uuid())
            .bind(node1_user.as_uuid())
            .bind(node1.to_string())
            .bind(admin_a.as_uuid())
            .execute(&mut *grant_tx)
            .await
            .unwrap();
            grant_tx.commit().await.unwrap();

            let shutdown = CancellationToken::new();
            let (addr, server_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let (reg_addr, _force_redirect, reg_h) =
                spawn_loopback_registry_v2(shutdown.clone()).await;
            let base = format!("http://{addr}");
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let client = Client::new();

            let admin_a_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a).await;
            let admin_a2_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, admin_a2).await;
            let node1_jwt = create_test_session_jwt(&mig_pool, &state, ws_a, node1_user).await;

            let trace1 = Arc::new(Mutex::new(FleetPeerTrace::default()));
            let peer1 = spawn_fleet_tunnel_peer(
                ws_url,
                tok1,
                NodeDiscoveredCapabilities {
                    docker_available: true,
                    local_registry_5000: true,
                    ..Default::default()
                },
                synthetic_bearer_sentinel(),
                Arc::clone(&trace1),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin_a_jwt, ws_a, node1).await;

            // Helper to create workspace registries through the real API.
            let create_reg = |name: &str, server_address: &str, tls_verify: bool| {
                let client = client.clone();
                let base = base.clone();
                let a1 = admin_a_jwt.clone();
                let a2 = admin_a2_jwt.clone();
                let state = state.clone();
                let name = name.to_owned();
                let server_address = server_address.to_owned();
                async move {
                    let approval = create_and_approve_four_eyes(
                        &client,
                        &base,
                        ws_a,
                        (&a1, &a2),
                        ACTION_REGISTRY_MUTATE,
                        &name,
                        json!({
                            "name": &name,
                            "server_address": &server_address,
                            "username": "ci-bot",
                            "tls_verify": tls_verify,
                        }),
                    )
                    .await;
                    let step_action = if tls_verify {
                        ACTION_REGISTRY_MUTATE
                    } else {
                        "registry.create_insecure"
                    };
                    let su = mint_bound_step_up_token(&state, ws_a, admin_a, step_action, &name).await;
                    let (st, res) = send_req(
                        &client,
                        Method::POST,
                        &format!("{base}/api/v1/workloads/registries"),
                        &a1,
                        ws_a,
                        &[
                            (X_STEP_UP_TOKEN_HEADER.as_str(), &su),
                            (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &approval),
                        ],
                        Some(json!({
                            "name": name,
                            "server_address": server_address,
                            "username": "ci-bot",
                            "secret": synthetic_registry_secret(),
                            "tls_verify": tls_verify,
                        })),
                    )
                    .await;
                    assert_eq!(st, StatusCode::CREATED, "create registry {name} failed: {res}");
                    res["data"]["id"].as_str().unwrap().parse::<Uuid>().unwrap()
                }
            };

            let reg_local_url = format!("http://{reg_addr}");
            let reg_local_id = create_reg("audit-reg-local", &reg_local_url, false).await;
            let reg_tls_id = create_reg("audit-reg-tls-5000", "127.0.0.1:5000", true).await;
            let reg_pg_5432 = create_reg("audit-reg-pg-5432", "http://127.0.0.1:5432", false).await;
            let reg_agent_9100 = create_reg("audit-reg-agent-9100", "http://127.0.0.1:9100", false).await;
            let reg_k8s_6443 = create_reg("audit-reg-k8s-6443", "https://127.0.0.1:6443", true).await;

            // 1. node_local with registry_id requires workspace-scoped DockerRead (node1_user -> 403).
            let (st, body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &node1_jwt,
                ws_a,
                &[],
                Some(json!({
                    "source_kind": "node_local",
                    "node_id": node1,
                    "registry_id": reg_local_id,
                    "endpoint_url": reg_local_url,
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "node-scoped user must be denied workspace registry_id on node_local: {body}"
            );

            // 2. node_local with unknown registry_id MUST return 404 (never silently fall back to None).
            let (st, body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_a_jwt,
                ws_a,
                &[],
                Some(json!({
                    "source_kind": "node_local",
                    "node_id": node1,
                    "registry_id": Uuid::new_v4(),
                    "endpoint_url": "http://127.0.0.1:5000",
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::NOT_FOUND,
                "unknown registry_id on node_local must return 404: {body}"
            );

            // 3. node_local credential-origin mismatch (port mismatch & host mismatch) -> 403.
            for bad_ep in ["http://127.0.0.1:5000", "http://127.0.0.2:5000"] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/cicd/registries/catalog"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "source_kind": "node_local",
                        "node_id": node1,
                        "registry_id": reg_local_id,
                        "endpoint_url": bad_ep,
                    })),
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "origin mismatch endpoint '{bad_ep}' must return 403: {body}"
                );
            }

            // 4. node_local TLS downgrade (tls_verify=true bare host:port sent over http://) -> 403.
            let (st, body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_a_jwt,
                ws_a,
                &[],
                Some(json!({
                    "source_kind": "node_local",
                    "node_id": node1,
                    "registry_id": reg_tls_id,
                    "endpoint_url": "http://127.0.0.1:5000",
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "plaintext http:// downgrade for tls_verify=true registry must return 403: {body}"
            );

            // 5. CP workspace_registry sensitive ports (:5432, :9100, :6443) -> 403 Forbidden.
            for (label, rid) in [
                (":5432", reg_pg_5432),
                (":9100", reg_agent_9100),
                (":6443", reg_k8s_6443),
            ] {
                let (st, body) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/cicd/registries/catalog"),
                    &admin_a_jwt,
                    ws_a,
                    &[],
                    Some(json!({
                        "source_kind": "workspace_registry",
                        "registry_id": rid,
                    })),
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "CP registry sensitive port {label} must return 403: {body}"
                );
            }

            // 6. CP workspace_registry http:// downgrade when tls_verify=true -> 403 Forbidden.
            let reg_http_tls_id = Uuid::new_v4();
            let mut ins_tx = begin_workspace_tx(&mig_pool, ws_a).await.unwrap();
            sqlx::query(
                "INSERT INTO container_registries \
                 (id, workspace_id, name, server_address, username, credentials_enc, credentials_key_version, tls_verify) \
                 VALUES ($1, $2, 'audit-http-tls-true', $3, 'ci', NULL, 1, true)",
            )
            .bind(reg_http_tls_id)
            .bind(ws_a.as_uuid())
            .bind(&reg_local_url)
            .execute(&mut *ins_tx)
            .await
            .unwrap();
            ins_tx.commit().await.unwrap();

            let (st, body) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/cicd/registries/catalog"),
                &admin_a_jwt,
                ws_a,
                &[],
                Some(json!({
                    "source_kind": "workspace_registry",
                    "registry_id": reg_http_tls_id,
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "CP registry http:// with tls_verify=true must return 403: {body}"
            );

            assert!(
                trace1.lock().unwrap().commands.is_empty(),
                "zero tunnel RPCs may be dispatched for rejected node_local registry requests; got {:?}",
                trace1.lock().unwrap().commands
            );

            shutdown.cancel();
            let _ = peer1.await;
            let _ = server_h.await;
            let _ = reg_h.await;
            Ok(())
        },
        || teardown_lifo(mig_pool.clone(), vec![ws_a], vec![admin_a, admin_a2, node1_user]),
    )
    .await;
}
