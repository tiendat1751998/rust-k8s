#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 Milestone 4 Wave 4B — 3-Class Real-Boundary PG16 + Loopback K8s/Helm Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod k8s_test_helpers;
mod pg_test_helpers;

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{ClusterId, UserId, WorkspaceId, sha256_hex};
use control_plane::approvals::{
    ACTION_HELM_INSTALL, ACTION_HELM_REPO_DELETE, ACTION_HELM_REPO_MUTATE, ACTION_HOST_DRAIN,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_SECRET_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
    canonical_payload_sha256,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, generate_opaque_token};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::workloads::k8s_helm::encode_helm_release_payload;
use control_plane::workloads::k8s_helm_repos::{
    STEP_UP_HELM_REPO_DELETE, STEP_UP_HELM_REPO_MUTATE,
};
use control_plane::workloads::k8s_secrets::{STEP_UP_K8S_SECRET_MUTATE, STEP_UP_K8S_SECRET_REVEAL};
use control_plane::workloads::k8s_yaml_editor::STEP_UP_K8S_RESOURCE_APPLY;
use control_plane::{AppState, EphemeralTokenPayload, build_router_with};
use flate2::Compression;
use flate2::write::GzEncoder;
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use uuid::Uuid;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synth_secret(tag: &str) -> String {
    format!(
        "{}{tag}_{}",
        concat!("s5m4_", "sentinel_"),
        Uuid::new_v4().simple()
    )
}

fn build_m4_state(
    app_pool: PgPool,
    app_url: &str,
    allow_loopback_helm: bool,
    helm_bin: Option<PathBuf>,
) -> AppState {
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    cfg.allow_loopback_k8s_http_for_tests = true;
    cfg.allow_loopback_helm_repo_for_tests = allow_loopback_helm;
    cfg.helm_bin_path = helm_bin;
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    AppState::try_new(
        app_pool,
        Arc::new(cfg),
        readiness,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap()
}

fn layered_m4_app(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    interactive_session: bool,
) -> Router {
    let auth = AuthUser {
        user_id,
        is_superadmin: false,
        session_id: interactive_session.then(Uuid::new_v4),
        token_session_id: (!interactive_session).then(Uuid::new_v4),
    };
    let wctx = WorkspaceContext {
        workspace_id: ws,
        role,
    };
    let rest = control_plane::workloads::rest_router()
        .layer(Extension(wctx))
        .layer(Extension(auth.clone()));
    let long_ops = control_plane::workloads::long_ops_router()
        .layer(Extension(wctx))
        .layer(Extension(auth));
    build_router_with(state, rest, long_ops)
}

async fn send_req(
    app: Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(header::HeaderName, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    for (k, v) in headers {
        builder = builder.header(k.clone(), *v);
    }
    let req = builder
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, hdrs, val)
}

async fn call_as(
    state: &AppState,
    uid: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (st, _, v) = send_req(
        layered_m4_app(state.clone(), uid, ws, role, true),
        method,
        uri,
        body,
        &[],
    )
    .await;
    (st, v)
}

async fn create_ws_with_admin(mig_pool: &PgPool) -> (WorkspaceId, UserId) {
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();
    let slug = format!("s5m4-{}", &tag[..12]);
    let email = format!("admin-{}@example.test", &tag[..12]);
    setup_ws_and_user(mig_pool, ws, &slug, Some((admin, &email)))
        .await
        .unwrap();
    (ws, admin)
}

async fn add_ws_member(mig_pool: &PgPool, ws: WorkspaceId, role: WorkspaceRole) -> UserId {
    let uid = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();
    let email = format!("m-{}@example.test", &tag[..12]);
    let role_str = match role {
        WorkspaceRole::Admin => "admin",
        WorkspaceRole::Operator => "operator",
        WorkspaceRole::Viewer => "viewer",
    };
    setup_user_and_member(mig_pool, ws, uid, &email, role_str)
        .await
        .unwrap();
    uid
}

async fn mint_step_up_token(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let raw = generate_opaque_token("stp_");
    let binding = step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &raw,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, Uuid::new_v4(), Some(binding)),
            Duration::from_secs(300),
        )
        .await
        .unwrap();
    raw
}

async fn insert_approved_change_request(
    pool: &PgPool,
    ws: WorkspaceId,
    requester: UserId,
    approver: UserId,
    action_kind: &str,
    target_id: &str,
    payload: &Value,
) -> Uuid {
    let id = Uuid::new_v4();
    let sha = canonical_payload_sha256(payload);
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO change_requests \
         (id, workspace_id, requested_by, action_kind, target_id, payload_sha256, \
          reason, status, approved_by, decided_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'stage5 m4 test approval', 'approved', $7, NOW(), $8)",
    )
    .bind(id)
    .bind(ws.as_uuid())
    .bind(requester.as_uuid())
    .bind(action_kind)
    .bind(target_id)
    .bind(sha.as_slice())
    .bind(approver.as_uuid())
    .bind(Utc::now() + ChronoDuration::minutes(15))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn set_workspace_governance_mode(
    pool: &PgPool,
    ws: WorkspaceId,
    mode: &str,
    four_eyes: bool,
) {
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    sqlx::query(
        "UPDATE workspaces SET governance_mode = $2, \
         settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', to_jsonb($3::boolean), true) \
         WHERE id = $1",
    )
    .bind(ws.as_uuid())
    .bind(mode)
    .bind(four_eyes)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_member_allowed_namespaces(
    pool: &PgPool,
    ws: WorkspaceId,
    user_id: UserId,
    allowed: Option<&[&str]>,
) {
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    let arr: Option<Vec<String>> =
        allowed.map(|slice| slice.iter().map(|s| (*s).to_owned()).collect());
    sqlx::query(
        "UPDATE workspace_members SET allowed_namespaces = $3 WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws.as_uuid())
    .bind(user_id.as_uuid())
    .bind(arr)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

// =============================================================================
// Stateful Loopback K8s API Wire Server (real HTTP round-trip for K8sClient)
// =============================================================================

#[derive(Default)]
struct K8sStore {
    next_rv: u64,
    configmaps: HashMap<(String, String), Value>,
    secrets: HashMap<(String, String), Value>,
    nodes: HashMap<String, Value>,
    deployments: HashMap<(String, String), Value>,
    statefulsets: HashMap<(String, String), Value>,
    daemonsets: HashMap<(String, String), Value>,
    replicasets: Vec<Value>,
    controller_revisions: Vec<Value>,
    cronjobs: HashMap<(String, String), Value>,
    created_jobs: Vec<Value>,
    pods: Vec<Value>,
    pdb_429_remaining: HashMap<String, u32>,
    gone_pods: HashMap<String, bool>,
    evicted_pods: Vec<String>,
    drain_eviction_delay_ms: u64,
    scale_subresource_hits: usize,
    applied_misc: Vec<(String, Value)>,
}

impl K8sStore {
    fn bump_rv(&mut self) -> String {
        self.next_rv += 1;
        self.next_rv.to_string()
    }
}

fn seed_default_k8s_store(secret_utf8: &str) -> K8sStore {
    let mut s = K8sStore {
        next_rv: 100,
        ..K8sStore::default()
    };
    s.configmaps.insert(
        ("prod".to_owned(), "app-cfg".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "app-cfg",
                "namespace": "prod",
                "uid": "cm-uid-1",
                "resourceVersion": "10",
                "generation": 2,
                "creationTimestamp": "2026-12-09T00:00:00Z",
                "managedFields": [{ "manager": "kubectl" }],
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"old\":true}",
                    "owner": "platform"
                }
            },
            "data": {
                "init.sh": "#!/bin/sh\n# keep this shell comment\necho hello\n"
            },
            "status": { "transient": true }
        }),
    );
    s.configmaps.insert(
        ("kube-system".to_owned(), "sys-cfg".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "sys-cfg",
                "namespace": "kube-system",
                "uid": "cm-sys-1",
                "resourceVersion": "20",
                "managedFields": [{ "manager": "kubeadm" }]
            },
            "data": { "mode": "v1" }
        }),
    );
    s.nodes.insert(
        "worker-01".to_owned(),
        json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "worker-01",
                "uid": "node-uid-1",
                "resourceVersion": "30",
                "managedFields": [{ "manager": "kubelet" }],
                "labels": { "role": "worker" }
            },
            "spec": { "unschedulable": false },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
        }),
    );

    let bin_bytes: [u8; 5] = [0xff, 0xfe, 0x00, 0xab, 0xcd];
    s.secrets.insert(
        ("prod".to_owned(), "app-secret".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": "app-secret",
                "namespace": "prod",
                "resourceVersion": "40",
                "creationTimestamp": "2026-12-09T00:00:00Z"
            },
            "data": {
                "api_key": B64.encode(secret_utf8.as_bytes()),
                "raw_cert": B64.encode(bin_bytes)
            }
        }),
    );
    s.secrets.insert(
        ("prod".to_owned(), "imm-secret".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "immutable": true,
            "metadata": { "name": "imm-secret", "namespace": "prod", "resourceVersion": "41" },
            "data": { "k": B64.encode(b"locked") }
        }),
    );
    s.secrets.insert(
        ("prod".to_owned(), "sa-token-sec".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "kubernetes.io/service-account-token",
            "metadata": { "name": "sa-token-sec", "namespace": "prod", "resourceVersion": "43" },
            "data": { "token": B64.encode(b"sa-jwt-placeholder") }
        }),
    );
    let dummy_helm_enc = encode_helm_release_payload(&json!({
        "name": "existing",
        "namespace": "prod",
        "version": 1,
        "info": { "status": "deployed" },
        "chart": { "metadata": { "name": "existing", "version": "1.0.0" } },
        "config": {},
        "manifest": ""
    }))
    .unwrap();
    s.secrets.insert(
        ("prod".to_owned(), "sh.helm.release.v1.existing.v1".to_owned()),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "helm.sh/release.v1",
            "metadata": {
                "name": "sh.helm.release.v1.existing.v1",
                "namespace": "prod",
                "resourceVersion": "42",
                "labels": { "owner": "helm", "name": "existing", "status": "deployed", "version": "1" }
            },
            "data": { "release": dummy_helm_enc }
        }),
    );

    s.deployments.insert(
        ("prod".to_owned(), "web".to_owned()),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web",
                "namespace": "prod",
                "uid": "dep-uid-1",
                "annotations": { "deployment.kubernetes.io/revision": "2" }
            },
            "spec": {
                "replicas": 2,
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": { "containers": [{ "name": "web", "image": "nginx:1.27" }] }
                }
            }
        }),
    );
    s.replicasets = vec![
        json!({
            "metadata": {
                "name": "web-rs-1",
                "namespace": "prod",
                "creationTimestamp": "2026-12-08T00:00:00Z",
                "annotations": {
                    "deployment.kubernetes.io/revision": "1",
                    "kubernetes.io/change-cause": "initial deploy"
                },
                "ownerReferences": [{ "kind": "Deployment", "name": "web", "uid": "dep-uid-1" }]
            },
            "spec": {
                "replicas": 0,
                "template": {
                    "metadata": { "labels": { "app": "web", "pod-template-hash": "abc123" } },
                    "spec": { "containers": [{ "name": "web", "image": "nginx:1.26" }] }
                }
            }
        }),
        json!({
            "metadata": {
                "name": "web-rs-2",
                "namespace": "prod",
                "creationTimestamp": "2026-12-09T00:00:00Z",
                "annotations": { "deployment.kubernetes.io/revision": "2" },
                "ownerReferences": [{ "kind": "Deployment", "name": "web", "uid": "dep-uid-1" }]
            },
            "spec": {
                "replicas": 2,
                "template": {
                    "metadata": { "labels": { "app": "web", "pod-template-hash": "def456" } },
                    "spec": { "containers": [{ "name": "web", "image": "nginx:1.27" }] }
                }
            }
        }),
        json!({
            "metadata": {
                "name": "other-rs-9",
                "namespace": "prod",
                "annotations": { "deployment.kubernetes.io/revision": "9" },
                "ownerReferences": [{ "kind": "Deployment", "name": "other", "uid": "other-uid" }]
            },
            "spec": { "replicas": 1, "template": { "spec": { "containers": [{ "name": "x", "image": "busybox:1" }] } } }
        }),
    ];

    s.statefulsets.insert(
        ("prod".to_owned(), "db".to_owned()),
        json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "db", "namespace": "prod", "uid": "sts-uid-1" },
            "spec": {
                "replicas": 2,
                "template": { "spec": { "containers": [{ "name": "pg", "image": "postgres:16.2" }] } }
            },
            "status": { "currentRevision": "db-rev-2" }
        }),
    );
    s.daemonsets.insert(
        ("prod".to_owned(), "fluentd".to_owned()),
        json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": { "name": "fluentd", "namespace": "prod", "uid": "ds-uid-1" },
            "spec": {
                "template": { "spec": { "containers": [{ "name": "log", "image": "fluentd:1.17" }] } }
            }
        }),
    );
    s.controller_revisions = vec![
        json!({
            "metadata": {
                "name": "db-rev-1",
                "namespace": "prod",
                "creationTimestamp": "2026-12-08T00:00:00Z",
                "ownerReferences": [{ "kind": "StatefulSet", "name": "db", "uid": "sts-uid-1" }]
            },
            "revision": 1,
            "data": { "spec": { "template": { "spec": { "containers": [{ "name": "pg", "image": "postgres:16.1" }] } } } }
        }),
        json!({
            "metadata": {
                "name": "db-rev-2",
                "namespace": "prod",
                "creationTimestamp": "2026-12-09T00:00:00Z",
                "ownerReferences": [{ "kind": "StatefulSet", "name": "db", "uid": "sts-uid-1" }]
            },
            "revision": 2,
            "data": { "spec": { "template": { "spec": { "containers": [{ "name": "pg", "image": "postgres:16.2" }] } } } }
        }),
        json!({
            "metadata": {
                "name": "fluentd-rev-1",
                "namespace": "prod",
                "creationTimestamp": "2026-12-08T00:00:00Z",
                "ownerReferences": [{ "kind": "DaemonSet", "name": "fluentd", "uid": "ds-uid-1" }]
            },
            "revision": 1,
            "data": { "spec": { "template": { "spec": { "containers": [{ "name": "log", "image": "fluentd:1.16" }] } } } }
        }),
        json!({
            "metadata": {
                "name": "fluentd-rev-2",
                "namespace": "prod",
                "creationTimestamp": "2026-12-09T00:00:00Z",
                "ownerReferences": [{ "kind": "DaemonSet", "name": "fluentd", "uid": "ds-uid-1" }]
            },
            "revision": 2,
            "data": { "spec": { "template": { "spec": { "containers": [{ "name": "log", "image": "fluentd:1.17" }] } } } }
        }),
    ];

    s.cronjobs.insert(
        ("prod".to_owned(), "nightly-backup".to_owned()),
        json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": { "name": "nightly-backup", "namespace": "prod", "uid": "cj-uid-9" },
            "spec": {
                "schedule": "0 2 * * *",
                "jobTemplate": {
                    "metadata": { "labels": { "job-group": "backup" }, "annotations": { "keep": "yes" } },
                    "spec": { "template": { "spec": { "restartPolicy": "OnFailure", "containers": [{ "name": "bk", "image": "busybox:1.36" }] } } }
                }
            }
        }),
    );

    s.pods = vec![
        json!({
            "metadata": { "name": "ds-pod", "namespace": "kube-system", "ownerReferences": [{ "kind": "DaemonSet", "name": "cni" }] },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Running" }
        }),
        json!({
            "metadata": { "name": "mirror-pod", "namespace": "kube-system", "annotations": { "kubernetes.io/config.mirror": "hash1" } },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Running" }
        }),
        json!({
            "metadata": { "name": "done-pod", "namespace": "prod", "ownerReferences": [{ "kind": "Job", "name": "j1" }] },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Succeeded" }
        }),
        json!({
            "metadata": { "name": "emptydir-pod", "namespace": "prod", "ownerReferences": [{ "kind": "ReplicaSet", "name": "rs-e" }] },
            "spec": { "nodeName": "worker-01", "volumes": [{ "name": "cache", "emptyDir": {} }] },
            "status": { "phase": "Running" }
        }),
        json!({
            "metadata": { "name": "standalone-pod", "namespace": "prod" },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Running" }
        }),
        json!({
            "metadata": { "name": "pdb-pod", "namespace": "prod", "ownerReferences": [{ "kind": "ReplicaSet", "name": "rs-p" }] },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Running" }
        }),
        json!({
            "metadata": { "name": "gone-pod", "namespace": "prod", "ownerReferences": [{ "kind": "ReplicaSet", "name": "rs-g" }] },
            "spec": { "nodeName": "worker-01" },
            "status": { "phase": "Running" }
        }),
    ];
    s.pdb_429_remaining.insert("prod/pdb-pod".to_owned(), 2);
    s.gone_pods.insert("prod/gone-pod".to_owned(), true);
    s
}

fn merge_json_value(dst: &mut Value, src: &Value) {
    match (dst, src) {
        (Value::Object(dm), Value::Object(sm)) => {
            for (k, v) in sm {
                merge_json_value(dm.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (slot, val) => *slot = val.clone(),
    }
}

async fn spawn_stateful_k8s_server(store: Arc<Mutex<K8sStore>>) -> SocketAddr {
    let app = Router::new()
        .route(
            "/api/v1/namespaces/{ns}/configmaps/{name}",
            get(k8s_get_cm).patch(k8s_patch_cm),
        )
        .route(
            "/api/v1/nodes/{name}",
            get(k8s_get_node).patch(k8s_patch_node),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets",
            get(k8s_list_secrets).post(k8s_create_secret),
        )
        .route("/api/v1/secrets", get(k8s_list_all_secrets))
        .route(
            "/api/v1/namespaces/{ns}/secrets/{name}",
            get(k8s_get_secret)
                .put(k8s_put_secret)
                .patch(k8s_patch_misc)
                .delete(k8s_delete_secret),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/{kind}/{name}",
            get(k8s_get_workload).patch(k8s_patch_workload),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/{kind}/{name}/scale",
            patch(k8s_patch_scale),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/replicasets",
            get(k8s_list_rs),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/controllerrevisions",
            get(k8s_list_cr),
        )
        .route(
            "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}",
            get(k8s_get_cj),
        )
        .route("/apis/batch/v1/namespaces/{ns}/jobs", post(k8s_create_job))
        .route("/api/v1/pods", get(k8s_list_pods))
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}/eviction",
            post(k8s_evict_pod),
        )
        .route(
            "/api/v1/namespaces/{ns}/services/{name}",
            patch(k8s_patch_misc),
        )
        .with_state(store);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn k8s_get_cm(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
) -> Response {
    match s.lock().unwrap().configmaps.get(&(ns, name)).cloned() {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "not found" })),
        )
            .into_response(),
    }
}

async fn k8s_patch_cm(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let incoming: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let dry_run = q.get("dryRun").is_some_and(|v| v == "All");
    if !dry_run && name == "fail-apply-cm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": "injected apply failure" })),
        )
            .into_response();
    }
    let mut guard = s.lock().unwrap();
    let existing = guard.configmaps.get(&(ns.clone(), name.clone())).cloned();
    if let (Some(live), Some(req_rv)) = (
        existing.as_ref(),
        incoming
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str),
    ) {
        let live_rv = live
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !req_rv.is_empty() && req_rv != live_rv {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "message": "resourceVersion conflict" })),
            )
                .into_response();
        }
    }
    let mut merged = existing.unwrap_or_else(|| {
        json!({ "apiVersion": "v1", "kind": "ConfigMap", "metadata": { "name": name, "namespace": ns } })
    });
    merge_json_value(&mut merged, &incoming);
    if !dry_run {
        let new_rv = guard.bump_rv();
        if let Some(m) = merged.get_mut("metadata").and_then(Value::as_object_mut) {
            m.insert("resourceVersion".to_owned(), json!(new_rv));
        }
        guard.configmaps.insert((ns, name), merged.clone());
    }
    (StatusCode::OK, Json(merged)).into_response()
}

async fn k8s_get_node(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match s.lock().unwrap().nodes.get(&name).cloned() {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "node not found" })),
        )
            .into_response(),
    }
}

async fn k8s_patch_node(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(name): AxumPath<String>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let incoming: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let dry_run = q.get("dryRun").is_some_and(|v| v == "All");
    let mut guard = s.lock().unwrap();
    let Some(mut node) = guard.nodes.get(&name).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "node not found" })),
        )
            .into_response();
    };
    merge_json_value(&mut node, &incoming);
    if !dry_run {
        let new_rv = guard.bump_rv();
        if let Some(m) = node.get_mut("metadata").and_then(Value::as_object_mut) {
            m.insert("resourceVersion".to_owned(), json!(new_rv));
        }
        guard.nodes.insert(name, node.clone());
    }
    (StatusCode::OK, Json(node)).into_response()
}

fn filter_secrets_by_selector(items: Vec<Value>, sel: Option<&str>) -> Vec<Value> {
    let Some(selector) = sel else { return items };
    let pairs: Vec<(&str, &str)> = selector
        .split(',')
        .filter_map(|p| p.split_once('='))
        .collect();
    items
        .into_iter()
        .filter(|sec| {
            pairs.iter().all(|(k, v)| {
                sec.pointer(&format!("/metadata/labels/{k}"))
                    .and_then(Value::as_str)
                    == Some(*v)
            })
        })
        .collect()
}

async fn k8s_list_secrets(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(ns): AxumPath<String>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
) -> Response {
    let items: Vec<Value> = s
        .lock()
        .unwrap()
        .secrets
        .iter()
        .filter(|((n, _), _)| n == &ns)
        .map(|(_, v)| v.clone())
        .collect();
    let filtered = filter_secrets_by_selector(items, q.get("labelSelector").map(String::as_str));
    (StatusCode::OK, Json(json!({ "items": filtered }))).into_response()
}

async fn k8s_list_all_secrets(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
) -> Response {
    let items: Vec<Value> = s.lock().unwrap().secrets.values().cloned().collect();
    let filtered = filter_secrets_by_selector(items, q.get("labelSelector").map(String::as_str));
    (StatusCode::OK, Json(json!({ "items": filtered }))).into_response()
}

async fn k8s_get_secret(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
) -> Response {
    match s.lock().unwrap().secrets.get(&(ns, name)).cloned() {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "secret not found" })),
        )
            .into_response(),
    }
}

async fn k8s_create_secret(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(ns): AxumPath<String>,
    body: Bytes,
) -> Response {
    let mut sec: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let name = sec
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_owned();
    let mut guard = s.lock().unwrap();
    let rv = guard.bump_rv();
    if let Some(m) = sec.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert("resourceVersion".to_owned(), json!(rv));
    }
    guard.secrets.insert((ns, name), sec.clone());
    (StatusCode::CREATED, Json(sec)).into_response()
}

async fn k8s_put_secret(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let mut sec: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let mut guard = s.lock().unwrap();
    if let Some(live) = guard.secrets.get(&(ns.clone(), name.clone())) {
        let live_rv = live
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(req_rv) = sec
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            && !req_rv.is_empty()
            && req_rv != live_rv
        {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "message": "secret resourceVersion conflict" })),
            )
                .into_response();
        }
    }
    let rv = guard.bump_rv();
    if let Some(m) = sec.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert("resourceVersion".to_owned(), json!(rv));
    }
    guard.secrets.insert((ns, name), sec.clone());
    (StatusCode::OK, Json(sec)).into_response()
}

async fn k8s_delete_secret(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
) -> Response {
    match s.lock().unwrap().secrets.remove(&(ns, name)) {
        Some(_) => (StatusCode::OK, Json(json!({ "status": "Success" }))).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "secret not found" })),
        )
            .into_response(),
    }
}

async fn k8s_get_workload(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, kind, name)): AxumPath<(String, String, String)>,
) -> Response {
    let guard = s.lock().unwrap();
    let map = match kind.as_str() {
        "deployments" => &guard.deployments,
        "statefulsets" => &guard.statefulsets,
        "daemonsets" => &guard.daemonsets,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "bad kind" })),
            )
                .into_response();
        }
    };
    match map.get(&(ns, name)).cloned() {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "not found" })),
        )
            .into_response(),
    }
}

async fn k8s_patch_workload(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, kind, name)): AxumPath<(String, String, String)>,
    body: Bytes,
) -> Response {
    let patch: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let mut guard = s.lock().unwrap();
    let map = match kind.as_str() {
        "deployments" => &mut guard.deployments,
        "statefulsets" => &mut guard.statefulsets,
        "daemonsets" => &mut guard.daemonsets,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "bad kind" })),
            )
                .into_response();
        }
    };
    let entry = map
        .entry((ns.clone(), name.clone()))
        .or_insert_with(|| json!({ "metadata": { "name": name, "namespace": ns } }));
    merge_json_value(entry, &patch);
    (StatusCode::OK, Json(entry.clone())).into_response()
}

async fn k8s_patch_scale(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, kind, name)): AxumPath<(String, String, String)>,
    body: Bytes,
) -> Response {
    let patch: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let mut guard = s.lock().unwrap();
    guard.scale_subresource_hits += 1;
    let map = match kind.as_str() {
        "deployments" => &mut guard.deployments,
        "statefulsets" => &mut guard.statefulsets,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "no scale" })),
            )
                .into_response();
        }
    };
    let Some(obj) = map.get_mut(&(ns, name)) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "not found" })),
        )
            .into_response();
    };
    merge_json_value(obj, &patch);
    (StatusCode::OK, Json(obj.clone())).into_response()
}

async fn k8s_list_rs(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(ns): AxumPath<String>,
) -> Response {
    let items: Vec<Value> = s
        .lock()
        .unwrap()
        .replicasets
        .iter()
        .filter(|r| r.pointer("/metadata/namespace").and_then(Value::as_str) == Some(ns.as_str()))
        .cloned()
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

async fn k8s_list_cr(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(ns): AxumPath<String>,
) -> Response {
    let items: Vec<Value> = s
        .lock()
        .unwrap()
        .controller_revisions
        .iter()
        .filter(|r| r.pointer("/metadata/namespace").and_then(Value::as_str) == Some(ns.as_str()))
        .cloned()
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

async fn k8s_get_cj(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
) -> Response {
    match s.lock().unwrap().cronjobs.get(&(ns, name)).cloned() {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "cronjob not found" })),
        )
            .into_response(),
    }
}

async fn k8s_create_job(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath(_ns): AxumPath<String>,
    body: Bytes,
) -> Response {
    let mut job: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    if let Some(m) = job.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "uid".to_owned(),
            json!(format!("job-uid-{}", Uuid::new_v4().simple())),
        );
    }
    s.lock().unwrap().created_jobs.push(job.clone());
    (StatusCode::CREATED, Json(job)).into_response()
}

async fn k8s_list_pods(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
) -> Response {
    let node_filter = q
        .get("fieldSelector")
        .and_then(|f| f.strip_prefix("spec.nodeName="));
    let items: Vec<Value> = s
        .lock()
        .unwrap()
        .pods
        .iter()
        .filter(|p| {
            node_filter
                .is_none_or(|n| p.pointer("/spec/nodeName").and_then(Value::as_str) == Some(n))
        })
        .cloned()
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

async fn k8s_evict_pod(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
) -> Response {
    let key = format!("{ns}/{name}");
    let delay_ms = s.lock().unwrap().drain_eviction_delay_ms;
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    let mut guard = s.lock().unwrap();
    if guard.gone_pods.get(&key).copied().unwrap_or(false) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "pod gone" })),
        )
            .into_response();
    }
    if let Some(rem) = guard.pdb_429_remaining.get_mut(&key)
        && *rem > 0
    {
        *rem -= 1;
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "message": "Cannot evict pod as it would violate the pod's disruption budget." })),
        )
            .into_response();
    }
    guard.evicted_pods.push(key);
    (StatusCode::CREATED, Json(json!({ "status": "Success" }))).into_response()
}

async fn k8s_patch_misc(
    AxumState(s): AxumState<Arc<Mutex<K8sStore>>>,
    AxumPath((ns, name)): AxumPath<(String, String)>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    if !q.get("dryRun").is_some_and(|v| v == "All") {
        s.lock()
            .unwrap()
            .applied_misc
            .push((format!("{ns}/{name}"), val.clone()));
    }
    (StatusCode::OK, Json(val)).into_response()
}

// =============================================================================
// Real Loopback Helm Repository Server + Compiled Fake `helm` Binary Shim
// =============================================================================

fn build_chart_tgz(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (path, content) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, content.as_bytes()).unwrap();
        }
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

fn build_tarslip_tgz() -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        let payload = b"escape";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o644);
        // Write raw `../escape.txt` directly into GNU header name bytes so `tar` builder doesn't reject it.
        let name_bytes = b"../escape.txt";
        hdr.as_gnu_mut().unwrap().name[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr.set_cksum();
        tar.append(&hdr, &payload[..]).unwrap();
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

#[derive(Clone)]
struct HelmRepoServerState {
    expected_auth: Option<String>,
    chart_v1_tgz: Vec<u8>,
    chart_v2_tgz: Vec<u8>,
    tarslip_tgz: Vec<u8>,
    index_yaml: String,
    cdn_loc: HeaderValue,
}

async fn spawn_loopback_helm_repo(
    expected_basic_user: &str,
    expected_basic_pass: &str,
) -> SocketAddr {
    let make_demo = |ver: &str, app_ver: &str, rep: u8, title: &str| {
        let c =
            format!("apiVersion: v2\nname: demo-web\nversion: {ver}\nappVersion: \"{app_ver}\"\n");
        let v = format!("replicaCount: {rep}\nimage:\n  tag: \"{app_ver}\"\n");
        let r = format!("# Demo Web Chart {title}\n");
        build_chart_tgz(&[
            ("demo-web/Chart.yaml", &c),
            ("demo-web/values.yaml", &v),
            ("demo-web/README.md", &r),
        ])
    };
    let (v1_tgz, v2_tgz, tarslip_tgz) = (
        make_demo("1.0.0", "1.27", 1, "v1"),
        make_demo("2.0.0", "1.28", 2, "v2"),
        build_tarslip_tgz(),
    );
    let (v1_sha, v2_sha, slip_sha) = (
        sha256_hex(&v1_tgz),
        sha256_hex(&v2_tgz),
        sha256_hex(&tarslip_tgz),
    );

    let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap();
    let cdn_body = v2_tgz.clone();
    let cdn_app = Router::new().route(
        "/cdn/demo-web-2.0.0.tgz",
        get(move |h: HeaderMap| async move {
            if h.contains_key(header::AUTHORIZATION) {
                StatusCode::FORBIDDEN.into_response()
            } else {
                (StatusCode::OK, cdn_body.clone()).into_response()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(cdn_listener, cdn_app).await;
    });

    let index_yaml = format!(
        "apiVersion: v1\nentries:\n  demo-web:\n  - name: demo-web\n    version: \"2.0.0\"\n    appVersion: \"1.28\"\n    description: Demo web app\n      chart\n    digest: \"{v2_sha}\"\n    urls:\n    - charts/demo-web-2.0.0.tgz\n  - name: demo-web\n    version: \"1.0.0\"\n    appVersion: \"1.27\"\n    description: Demo web app chart\n    digest: \"{v1_sha}\"\n    urls:\n    - charts/demo-web-1.0.0.tgz\n  evil-ssrf:\n  - name: evil-ssrf\n    version: \"1.0.0\"\n    description: Poisoned IMDS chart URL\n    urls:\n    - http://169.254.169.254/latest/meta-data.tgz\n  evil-redirect:\n  - name: evil-redirect\n    version: \"1.0.0\"\n    description: Redirecting IMDS chart URL\n    urls:\n    - redirect.tgz\n  - name: evil-redirect\n    version: \"1.0.1\"\n    description: Redirecting non-HTTPS chart URL\n    urls:\n    - redirect-http.tgz\n  - name: evil-redirect\n    version: \"1.0.2\"\n    description: Redirect loop >3 hops\n    urls:\n    - redirect-loop.tgz\n  - name: evil-redirect\n    version: \"1.0.3\"\n    description: Valid cross-origin CDN redirect\n    digest: \"{v2_sha}\"\n    urls:\n    - redirect-cdn.tgz\n  evil-tarslip:\n  - name: evil-tarslip\n    version: \"1.0.0\"\n    description: Tar slip archive\n    digest: \"{slip_sha}\"\n    urls:\n    - charts/tarslip.tgz\n"
    );
    let expected_auth = Some(format!(
        "Basic {}",
        B64.encode(format!("{expected_basic_user}:{expected_basic_pass}"))
    ));
    let cdn_loc =
        HeaderValue::from_str(&format!("http://{cdn_addr}/cdn/demo-web-2.0.0.tgz")).unwrap();
    let st = Arc::new(HelmRepoServerState {
        expected_auth,
        chart_v1_tgz: v1_tgz,
        chart_v2_tgz: v2_tgz,
        tarslip_tgz,
        index_yaml,
        cdn_loc,
    });

    let app = Router::new()
        .route("/index.yaml", get(helm_serve_index))
        .route("/charts/{name}", get(helm_serve_chart))
        .route("/oversize/index.yaml", get(helm_serve_oversize))
        .route("/{redir}", get(helm_serve_redirect))
        .with_state(st);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn check_helm_auth(hdrs: &HeaderMap, st: &HelmRepoServerState) -> bool {
    st.expected_auth.as_deref().is_none_or(|exp| {
        hdrs.get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some(exp)
    })
}

async fn helm_serve_index(
    AxumState(st): AxumState<Arc<HelmRepoServerState>>,
    hdrs: HeaderMap,
) -> Response {
    if !check_helm_auth(&hdrs, &st) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        StatusCode::OK,
        [(header::ETAG, HeaderValue::from_static("\"etag-v2\""))],
        st.index_yaml.clone(),
    )
        .into_response()
}

async fn helm_serve_chart(
    AxumState(st): AxumState<Arc<HelmRepoServerState>>,
    AxumPath(name): AxumPath<String>,
    hdrs: HeaderMap,
) -> Response {
    if !check_helm_auth(&hdrs, &st) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match name.as_str() {
        "demo-web-1.0.0.tgz" => (StatusCode::OK, st.chart_v1_tgz.clone()).into_response(),
        "demo-web-2.0.0.tgz" => (StatusCode::OK, st.chart_v2_tgz.clone()).into_response(),
        "tarslip.tgz" => (StatusCode::OK, st.tarslip_tgz.clone()).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn helm_serve_redirect(
    AxumState(st): AxumState<Arc<HelmRepoServerState>>,
    AxumPath(redir): AxumPath<String>,
    hdrs: HeaderMap,
) -> Response {
    let loc = match redir.as_str() {
        "redirect.tgz" => HeaderValue::from_static("http://169.254.169.254/latest"),
        "redirect-http.tgz" => HeaderValue::from_static("http://charts.example.com/a.tgz"),
        "redirect-loop.tgz" => HeaderValue::from_static("/redirect-loop.tgz"),
        "redirect-cdn.tgz" => {
            if !check_helm_auth(&hdrs, &st) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            st.cdn_loc.clone()
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response()
}

async fn helm_serve_oversize() -> Response {
    let mut big = String::with_capacity(4 * 1024 * 1024 + 2048);
    big.push_str("apiVersion: v1\nentries:\n  big:\n  - version: \"1.0.0\"\n    description: \"");
    big.extend(std::iter::repeat_n('x', 4 * 1024 * 1024 + 512));
    big.push_str("\"\n");
    (StatusCode::OK, big).into_response()
}

fn compile_fake_helm_shim(dir: &Path) -> PathBuf {
    let rs_path = dir.join("fake_helm.rs");
    let bin_path = dir.join(if cfg!(windows) {
        "fake_helm.exe"
    } else {
        "fake_helm"
    });
    let src = r##"
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("template") || args.len() < 5 {
        eprintln!("unexpected args: {args:?}");
        std::process::exit(2);
    }
    // Verify env_clear(): sensitive control-plane vars MUST NOT leak into helm template!
    if env::var("DATABASE_URL").is_ok() || env::var("JWT_SECRET").is_ok() {
        eprintln!("env_clear failed: parent secret env leaked");
        std::process::exit(3);
    }
    // Verify flags precede `-- <release> <chart_tgz>` (prevents option-injection via release/path args).
    let Some(sep) = args.iter().position(|a| a == "--") else {
        eprintln!("missing `--` separator in args: {args:?}");
        std::process::exit(5);
    };
    let flags = &args[1..sep];
    let pos = &args[sep + 1..];
    if pos.len() != 2 {
        eprintln!("expected <release> <chart_tgz> after `--`, got: {pos:?}");
        std::process::exit(6);
    }
    let (release, chart_tgz) = (&pos[0], &pos[1]);
    if !Path::new(chart_tgz).exists() {
        eprintln!("chart archive missing: {chart_tgz}");
        std::process::exit(4);
    }
    let ns = flags.windows(2).find(|w| w[0] == "--namespace").map(|w| w[1].as_str()).unwrap_or("default");
    let has_values = flags.windows(2).find(|w| w[0] == "--values").is_some_and(|w| fs::read_to_string(&w[1]).is_ok());
    println!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {release}-cfg\n  namespace: {ns}\ndata:\n  rendered_by: helm_bin_shim\n  has_values: \"{has_values}\"\n");
}
"##;
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .args(["--edition=2021", "-O"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile fake_helm shim");
    assert!(
        out.status.success(),
        "rustc fake_helm failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

// =============================================================================
// Test 1 (Class 1): Pillars 1 (YAML Editor), 2 (Secrets), 3 (Lifecycle + CronJob)
// =============================================================================

#[tokio::test]
async fn class1_yaml_editor_secrets_lifecycle_and_cronjob_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let secret_sentinel = synth_secret("utf8_secret");
    let updated_sentinel = synth_secret("updated_secret");
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;
    let op = add_ws_member(&mig_pool, ws, WorkspaceRole::Operator).await;
    let viewer = add_ws_member(&mig_pool, ws, WorkspaceRole::Viewer).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store(&secret_sentinel)));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid, "prod-eks", k8s_addr, "tok-1").await;

            // 1. Live YAML GET strips managedFields/status/uid AND preserves `#` block scalar!
            let (st, body) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "get yaml: {body}");
            let yaml = body["data"]["yaml"].as_str().unwrap();
            assert!(!yaml.contains("managedFields") && !yaml.contains("last-applied-configuration") && !yaml.contains("transient"));
            assert!(yaml.contains("# keep this shell comment"), "yaml={yaml}");
            assert_eq!(body["data"]["resource_version"], "10");
            assert_eq!(body["data"]["masked"], false);

            // Cluster-scoped Node YAML GET with ns="_"
            let (st, node_yaml) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/node/_/worker-01/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "node yaml: {node_yaml}");
            assert_eq!(node_yaml["data"]["resource_version"], "30");

            // Secret YAML GET returns masked values ONLY!
            let (st, sec_yaml) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/app-secret/yaml?cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "secret yaml: {sec_yaml}");
            assert_eq!(sec_yaml["data"]["masked"], true);
            let sy = sec_yaml["data"]["yaml"].as_str().unwrap();
            assert!(!sy.contains(&secret_sentinel) && !sy.contains(&B64.encode(secret_sentinel.as_bytes())));

            // 2. SSA Dry-Run Unified Diff + CAS Apply
            let edited_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: prod\ndata:\n  init.sh: |\n    #!/bin/sh\n    # updated comment\n    echo v2\n";
            let (st, diff_resp) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/dry-run-diff",
                Some(json!({ "yaml": edited_yaml, "expected_resource_version": "10", "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "dry-run-diff: {diff_resp}");
            assert_eq!(diff_resp["data"]["changed"], true);
            assert_eq!(diff_resp["data"]["stale"], false);
            assert!(diff_resp["data"]["unified_diff"].as_str().unwrap().contains("+    # updated comment"));

            let (st, apply_resp) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/apply",
                Some(json!({ "yaml": edited_yaml, "expected_resource_version": "10", "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "apply: {apply_resp}");
            assert_eq!(apply_resp["data"]["applied"], true);
            assert_ne!(apply_resp["data"]["resource_version"], "10");

            // 3. Pillar 2: Explorer Secret metadata-only + /secrets list + audited /reveal + CAS PUT
            let (st, exp_sec) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/resources?kind=secret&namespace=prod&cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "explorer secret: {exp_sec}");
            assert!(!exp_sec.to_string().contains(&secret_sentinel) && !exp_sec.to_string().contains(&B64.encode(secret_sentinel.as_bytes())));

            let (st, list_sec) = call_as(
                &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/k8s/secrets?namespace=prod&cluster_id={cid}"), None,
            ).await;
            assert_eq!(st, StatusCode::OK, "list secrets: {list_sec}");
            assert!(!list_sec.to_string().contains(&secret_sentinel));

            // Operator MUST be denied Secret reveal (`Admin` only); Admin succeeds with `Cache-Control: no-store`.
            let reveal_target = format!("{cid}:prod:app-secret");
            let stp_op_rev = mint_step_up_token(&state, op, ws, STEP_UP_K8S_SECRET_REVEAL, &reveal_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(state.clone(), op, ws, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_op_rev)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator must be denied Secret reveal");

            let stp_reveal = mint_step_up_token(&state, admin, ws, STEP_UP_K8S_SECRET_REVEAL, &reveal_target).await;
            let (st, hdrs, rev_resp) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_reveal)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "reveal secret: {rev_resp}");
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            let entries = rev_resp["data"]["entries"].as_array().unwrap();
            let api_entry = entries.iter().find(|e| e["key"] == "api_key").unwrap();
            assert_eq!(api_entry["encoding"], "utf8");
            assert_eq!(api_entry["value"], secret_sentinel);
            let bin_entry = entries.iter().find(|e| e["key"] == "raw_cert").unwrap();
            assert_eq!(bin_entry["encoding"], "base64_binary");

            // CAS PUT update (merge mode) using solo_devops interactive Admin
            let stp_mut =
                mint_step_up_token(&state, admin, ws, STEP_UP_K8S_SECRET_MUTATE, &reveal_target).await;
            let (st, _, upd_resp) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "40",
                    "mode": "merge",
                    "entries": [{ "key": "api_key", "encoding": "utf8", "value": updated_sentinel }],
                    "remove_keys": []
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_mut)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "update secret: {upd_resp}");
            assert_eq!(upd_resp["data"]["updated"], true);

            // Verify ZERO secret plaintext anywhere in audit_events!
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_rows: Vec<(String, Value)> = sqlx::query(
                "SELECT action, metadata FROM audit_events WHERE workspace_id = $1 AND action IN ('k8s.secret.revealed', 'k8s.secret.updated')",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get("action"), r.get("metadata")))
            .collect();
            tx.commit().await.unwrap();
            assert_eq!(audit_rows.len(), 2);
            for (_, meta) in &audit_rows {
                let s = meta.to_string();
                assert!(!s.contains(&secret_sentinel), "leaked secret_sentinel in audit!");
                assert!(!s.contains(&updated_sentinel), "leaked updated_sentinel in audit!");
            }

            // 4. Pillar 3: Scale (Deployment + StatefulSet), Restart + Revisions + Rollback (all 3), CronJob Trigger
            for (kind, name) in [("deployment", "web"), ("statefulset", "db")] {
                let (st, sc) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/scale"),
                    Some(json!({ "replicas": 4, "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "scale {kind}: {sc}");
            }
            assert!(store.lock().unwrap().scale_subresource_hits >= 2);

            let (st, leg_sc) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/statefulset:prod:db/scale",
                Some(json!({ "replicas": 3, "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::OK, "legacy sts scale: {leg_sc}");

            for (kind, name) in [("deployment", "web"), ("statefulset", "db"), ("daemonset", "fluentd")] {
                let (st, rst) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/restart"),
                    Some(json!({ "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "restart {kind}: {rst}");

                let (st, revs) = call_as(
                    &state, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/revisions?cluster_id={cid}"), None,
                ).await;
                assert_eq!(st, StatusCode::OK, "revisions {kind}: {revs}");
                let rev_arr = revs["data"]["revisions"].as_array().unwrap();
                assert_eq!(rev_arr.len(), 2, "must filter by ownerReferences uid: {revs}");
                assert_eq!((&rev_arr[0]["revision"], &rev_arr[1]["revision"]), (&json!(2), &json!(1)));

                let (st, rb) = call_as(
                    &state, op, ws, WorkspaceRole::Operator, Method::POST,
                    &format!("/api/v1/workloads/k8s/workloads/{kind}/prod/{name}/rollback"),
                    Some(json!({ "cluster_id": cid })),
                ).await;
                assert_eq!(st, StatusCode::OK, "rollback {kind}: {rb}");
                assert_eq!(rb["data"]["revision"], 1);
            }
            let dep_after = store.lock().unwrap().deployments.get(&("prod".to_owned(), "web".to_owned())).unwrap().clone();
            assert!(dep_after.pointer("/spec/template/metadata/labels/pod-template-hash").is_none());

            // Manual CronJob Trigger
            let (st, cj) = call_as(
                &state, op, ws, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/cronjobs/prod/nightly-backup/trigger",
                Some(json!({ "cluster_id": cid })),
            ).await;
            assert_eq!(st, StatusCode::CREATED, "cronjob trigger: {cj}");
            let created_job = store.lock().unwrap().created_jobs.first().unwrap().clone();
            assert_eq!(
                created_job.pointer("/metadata/annotations/cronjob.kubernetes.io~1instantiate"),
                Some(&json!("manual"))
            );
            assert_eq!(
                created_job.pointer("/metadata/ownerReferences/0/uid"),
                Some(&json!("cj-uid-9"))
            );
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin, op, viewer]).await;
        },
    )
    .await;
}

// =============================================================================
// Test 2 (Class 1 + Class 3): Pillar 4 Node Drain, PDB 429 Retry, Concurrent PG Lease
// =============================================================================

#[tokio::test]
async fn class1_and_class3_node_drain_pdb_backoff_and_concurrent_pg_lease() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store("unused")));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid, "drain-eks", k8s_addr, "tok-d").await;

            // 1. Dry-run requires NO Step-Up / 4-Eyes and classifies every pod disposition accurately!
            let (st, _, dry) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({ "cluster_id": cid, "dry_run": true })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "drain dry-run: {dry}");
            assert_eq!(dry["data"]["dry_run"], true);
            assert_eq!(dry["data"]["cordoned"], false);
            let pods = dry["data"]["pods"].as_array().unwrap();
            let disp = |name: &str| {
                pods.iter().find(|p| p["name"] == name).unwrap()["disposition"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            assert_eq!(disp("ds-pod"), "skip_daemonset");
            assert_eq!(disp("mirror-pod"), "skip_mirror");
            assert_eq!(disp("done-pod"), "skip_completed");
            assert_eq!(disp("emptydir-pod"), "blocked_empty_dir");
            assert_eq!(disp("standalone-pod"), "blocked_standalone");
            assert_eq!(disp("pdb-pod"), "evict");

            // 2. Real drain with emptyDir/standalone blockers returns 422 BEFORE cordoning!
            let (st, _, blk) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({ "cluster_id": cid, "dry_run": false })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "blocked drain: {blk}");
            assert_eq!(
                store.lock().unwrap().nodes["worker-01"]["spec"]["unschedulable"],
                json!(false)
            );

            // 3. Real drain with flags enabled: PDB 429 retries twice -> evicted, 404 pod tolerated, DaemonSet/mirror/completed skipped!
            let (st, _, drained) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(json!({
                    "cluster_id": cid,
                    "dry_run": false,
                    "ignore_empty_dir": true,
                    "force_delete_standalone": true,
                    "timeout_secs": 30
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "real drain: {drained}");
            assert_eq!(drained["data"]["cordoned"], true);
            assert_eq!(drained["data"]["evicted_count"], 4); // emptydir, standalone, pdb, gone(404)
            assert_eq!(drained["data"]["skipped_count"], 3); // ds, mirror, completed
            assert_eq!(drained["data"]["pdb_blocked_count"], 0);
            let pdb_pod = drained["data"]["pods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "pdb-pod")
                .unwrap();
            assert_eq!(pdb_pod["disposition"], "evicted");
            assert_eq!(pdb_pod["attempts"], 3);

            // 4. Class 3 Concurrency: 2 parallel drains on same node -> 1 wins (200), 1 gets 409 CONFLICT via PG lease!
            store.lock().unwrap().drain_eviction_delay_ms = 250;
            let app1 = layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true);
            let app2 = layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true);
            let drain_payload = json!({
                "cluster_id": cid,
                "dry_run": false,
                "ignore_empty_dir": true,
                "force_delete_standalone": true,
                "timeout_secs": 30
            });
            let (r1, r2) = tokio::join!(
                send_req(
                    app1,
                    Method::POST,
                    "/api/v1/workloads/k8s/nodes/worker-01/drain",
                    Some(drain_payload.clone()),
                    &[]
                ),
                send_req(
                    app2,
                    Method::POST,
                    "/api/v1/workloads/k8s/nodes/worker-01/drain",
                    Some(drain_payload.clone()),
                    &[]
                )
            );
            let mut statuses = [r1.0, r2.0];
            statuses.sort();
            assert_eq!(
                statuses,
                [StatusCode::OK, StatusCode::CONFLICT],
                "r1={r1:?} r2={r2:?}"
            );

            // Lease is cleanly released after completion so a follow-up drain succeeds!
            store.lock().unwrap().drain_eviction_delay_ms = 0;
            let (st, _, after) = send_req(
                layered_m4_app(state.clone(), admin, ws, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain",
                Some(drain_payload),
                &[],
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "follow-up drain after lease release: {after}"
            );
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin]).await;
        },
    )
    .await;
}

// =============================================================================
// Test 3 (Class 1): Pillar 5 Helm Repos, Archive Inspect, Dual Render Install & Upgrade
// =============================================================================

#[tokio::test]
async fn class1_helm_repos_inspect_and_dual_render_install_upgrade_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let repo_pass = synth_secret("helm_repo_pw");
    let vals_secret = synth_secret("helm_values_secret");
    let shim_dir = TempDirGuard::new("s5m4_helm_shim");
    let helm_bin = compile_fake_helm_shim(shim_dir.path());
    let (ws, admin) = create_ws_with_admin(&mig_pool).await;
    let op = add_ws_member(&mig_pool, ws, WorkspaceRole::Operator).await;
    let viewer = add_ws_member(&mig_pool, ws, WorkspaceRole::Viewer).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws, "solo_devops", false).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store("unused")));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let helm_addr = spawn_loopback_helm_repo("helmuser", &repo_pass).await;

            // State WITHOUT HELM_BIN_PATH first to verify fail-closed 422
            let state_no_bin = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state_no_bin, ws, cid, "helm-eks", k8s_addr, "tok-h").await;

            // 1. Create Helm Repo (EnvelopeCipher v2)
            let (st, created) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({
                    "name": "internal-charts", "url": format!("http://{helm_addr}"),
                    "auth_kind": "basic", "username": "helmuser", "secret": repo_pass
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create repo: {created}");
            let repo_id: Uuid = created["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(created["data"]["has_auth"], true);
            assert!(!created.to_string().contains(&repo_pass));

            // 2. Sync Repo + Search + Inspect `.tgz`
            let (st, synced) = call_as(
                &state_no_bin, op, ws, WorkspaceRole::Operator, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "sync repo: {synced}");
            assert_eq!(synced["data"]["charts_count"], 4);
            assert_eq!(synced["data"]["repo"]["last_sync_status"], "ok");
            assert_eq!(synced["data"]["repo"]["index_etag"], "\"etag-v2\"");

            let (st, charts) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts?q=demo"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "search charts: {charts}");
            assert_eq!(charts["data"]["total"], 1);
            assert_eq!(charts["data"]["charts"][0]["latest_version"], "2.0.0");

            let (st, inspected) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/demo-web/1.0.0"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect chart: {inspected}");
            assert!(inspected["data"]["chart_yaml"].as_str().unwrap().contains("version: 1.0.0"));
            assert!(inspected["data"]["values_yaml"].as_str().unwrap().contains("replicaCount: 1"));
            assert!(inspected["data"]["readme_md"].as_str().unwrap().contains("Demo Web Chart v1"));

            // 3. Fail-closed 422 when neither HELM_BIN_PATH nor rendered_manifest is present
            let (st, no_bin_err) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "repo_id": repo_id, "chart": "demo-web", "version": "1.0.0"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "no renderer: {no_bin_err}");
            assert!(no_bin_err["error"]["message"].as_str().unwrap().contains("HELM_RENDERER_UNAVAILABLE"));

            // 4. Install v1 via `rendered_manifest` (dry_run first, then real install, then duplicate 409)
            let manifest_v1 = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo-app-cfg\n  namespace: prod\ndata:\n  ver: \"1.0.0\"\n";
            let (st, dry_inst) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "chart": "demo-web", "version": "1.0.0", "rendered_manifest": manifest_v1, "dry_run": true
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "helm install dry_run: {dry_inst}");
            assert_eq!(dry_inst["data"]["next_revision"], 1);

            let (st, inst_v1) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({
                    "name": "demo-app", "namespace": "prod", "cluster_id": cid,
                    "chart": "demo-web", "version": "1.0.0",
                    "values_yaml": format!("apiPassword: \"{vals_secret}\"\n"),
                    "rendered_manifest": manifest_v1
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "helm install v1: {inst_v1}");
            assert_eq!(inst_v1["data"]["revision"], 1);
            assert_eq!(inst_v1["data"]["renderer"], "rendered_manifest");

            // Duplicate install returns 409 CONFLICT
            let (st, dup_inst) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "demo-app", "namespace": "prod", "cluster_id": cid, "rendered_manifest": manifest_v1 })),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "duplicate install: {dup_inst}");

            // 5. Upgrade v1 -> v2 via REAL compiled `HELM_BIN_PATH` fake-helm shim (`env_clear()` verified!)
            let state_with_bin = build_m4_state(app_pool.clone(), &app_url, true, Some(helm_bin));
            let (st, upg_v2) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/prod/demo-app/upgrade",
                Some(json!({
                    "cluster_id": cid, "repo_id": repo_id, "chart": "demo-web", "version": "2.0.0",
                    "values_yaml": format!("dbPassword: \"{vals_secret}\"\n")
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "helm upgrade v2: {upg_v2}");
            assert_eq!(upg_v2["data"]["revision"], 2);
            assert_eq!(upg_v2["data"]["renderer"], "helm_bin_template");

            // Verify existing `k8s_helm.rs` inspects v2 as deployed & v1 as superseded (and redacts values)!
            let (st, rel_info) = call_as(
                &state_with_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/releases/prod/demo-app?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect release: {rel_info}");
            assert_eq!(rel_info["data"]["release"]["revision"], 2);
            assert_eq!(rel_info["data"]["release"]["status"], "deployed");
            let hist = rel_info["data"]["history"].as_array().unwrap();
            assert_eq!(hist.len(), 2);
            assert_eq!(hist[0]["revision"], 2);
            assert_eq!(hist[0]["status"], "deployed");
            assert_eq!(hist[1]["revision"], 1);
            assert_eq!(hist[1]["status"], "superseded");
            assert!(!rel_info.to_string().contains(&vals_secret));

            // 5b. Partial-apply failure persists revision 1 with `status="failed"` + rejects helm.sh/release.v1 Secret in manifest!
            let helm_sec_manifest = "apiVersion: v1\nkind: Secret\ntype: helm.sh/release.v1\nmetadata:\n  name: forge-rel\n  namespace: prod\n";
            let (st, _) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "forge-app", "namespace": "prod", "cluster_id": cid, "rendered_manifest": helm_sec_manifest })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "chart-rendered helm.sh/release.v1 Secret must 400");

            let fail_manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ok-cm\n  namespace: prod\ndata:\n  a: \"1\"\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: fail-apply-cm\n  namespace: prod\ndata:\n  b: \"2\"\n";
            let (st, _) = call_as(
                &state_no_bin, admin, ws, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/releases/install",
                Some(json!({ "name": "fail-rel", "namespace": "prod", "cluster_id": cid, "rendered_manifest": fail_manifest })),
            )
            .await;
            assert!(st.is_server_error(), "partial apply must return error status, got {st}");
            let (st, fail_info) = call_as(
                &state_no_bin, viewer, ws, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/releases/prod/fail-rel?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect failed release: {fail_info}");
            assert_eq!(fail_info["data"]["release"]["status"], "failed");

            // 6. Update & Delete Helm Repo (solo_devops interactive Admin)
            let (st, upd_repo) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::PUT,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"),
                Some(json!({ "name": "internal-charts-v2" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "update repo: {upd_repo}");
            assert_eq!(upd_repo["data"]["name"], "internal-charts-v2");

            let (st, del_repo) = call_as(
                &state_with_bin, admin, ws, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "delete repo: {del_repo}");
            Ok(())
        },
        || async {
            teardown_lifo(mig_pool.clone(), vec![ws], vec![admin, op, viewer]).await;
        },
    )
    .await;
}

// =============================================================================
// Test 4 (Class 2 + Class 3): RLS, SSRF, RBAC, Governance, Pre-Gate CAS, Tar-Slip
// =============================================================================

#[tokio::test]
async fn class2_and_class3_adversarial_rls_ssrf_rbac_governance_cas_and_tarslip() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let repo_pass = synth_secret("adv_repo_pw");
    let secret_val = synth_secret("adv_secret");
    let (ws_a, admin_a) = create_ws_with_admin(&mig_pool).await;
    let admin_a2 = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Admin).await;
    let op_a = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Operator).await;
    let viewer_a = add_ws_member(&mig_pool, ws_a, WorkspaceRole::Viewer).await;
    let (ws_b, admin_b) = create_ws_with_admin(&mig_pool).await;

    run_with_lifo_cleanup(
        || async {
            set_workspace_governance_mode(&app_pool, ws_a, "team_four_eyes", true).await;
            set_member_allowed_namespaces(&app_pool, ws_a, op_a, Some(&["prod"])).await;

            let store = Arc::new(Mutex::new(seed_default_k8s_store(&secret_val)));
            let k8s_addr = spawn_stateful_k8s_server(store.clone()).await;
            let helm_addr = spawn_loopback_helm_repo("helmuser", &repo_pass).await;

            let strict_state = build_m4_state(app_pool.clone(), &app_url, false, None);
            let test_state = build_m4_state(app_pool.clone(), &app_url, true, None);
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &test_state, ws_a, cid, "adv-eks", k8s_addr, "tok-a").await;

            // 1. SSRF blocks on repo creation (strict_state rejects IMDS, 127.0.0.1, http://)
            for bad_url in [
                "https://169.254.169.254/charts",
                "https://127.0.0.1/charts",
                "http://charts.example.com/repo",
            ] {
                let (st, _) = call_as(
                    &strict_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                    "/api/v1/workloads/helm/repos", Some(json!({ "name": "bad-ssrf", "url": bad_url })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "SSRF must reject {bad_url}");
            }

            // Create valid loopback repo in ws_a; duplicate name -> 409 CONFLICT
            let (st, created_a) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({
                    "name": "primary-repo", "url": format!("http://{helm_addr}"),
                    "auth_kind": "basic", "username": "helmuser", "secret": repo_pass
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let repo_id: Uuid = created_a["data"]["id"].as_str().unwrap().parse().unwrap();

            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({ "name": "primary-repo", "url": format!("http://{helm_addr}") })),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "duplicate repo name must return 409");

            // 2. Cross-Workspace RLS isolation on helm_repositories
            let (st, list_b) = call_as(
                &test_state, admin_b, ws_b, WorkspaceRole::Admin, Method::GET,
                "/api/v1/workloads/helm/repos", None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(list_b["data"].as_array().unwrap().len(), 0);

            let (st, _) = call_as(
                &test_state, admin_b, ws_b, WorkspaceRole::Admin, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "cross-workspace sync must 404");

            // 3. Poisoned index.yaml SSRF (.tgz -> 169.254.169.254), SSRF/non-HTTPS/>3-hop redirects, tar-slip, valid cross-origin redirect stripping Authorization, and >4 MiB index.yaml
            for (chart, ver, label) in [
                ("evil-ssrf", "1.0.0", "poisoned IMDS tgz"),
                ("evil-redirect", "1.0.0", "302 IMDS redirect tgz"),
                ("evil-redirect", "1.0.1", "302 non-HTTPS redirect tgz"),
                ("evil-redirect", "1.0.2", "302 >3-hop redirect loop"),
                ("evil-tarslip", "1.0.0", "tar-slip ../"),
            ] {
                let (st, err_b) = call_as(
                    &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::GET,
                    &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/{chart}/{ver}"), None,
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{label} must return 400: {err_b}");
            }
            let (st, cdn_ok) = call_as(
                &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::GET,
                &format!("/api/v1/workloads/helm/repos/{repo_id}/charts/evil-redirect/1.0.3"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "valid cross-origin redirect must succeed with auth stripped: {cdn_ok}");

            // > 4 MiB index.yaml rejection
            let (st, big_repo) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                "/api/v1/workloads/helm/repos",
                Some(json!({ "name": "oversize-repo", "url": format!("http://{helm_addr}/oversize") })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let big_id = big_repo["data"]["id"].as_str().unwrap();
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::POST,
                &format!("/api/v1/workloads/helm/repos/{big_id}/sync"), None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, ">4 MiB index.yaml must fail 400");

            // 4. Viewer 403 + Namespace-scoped Operator 403 cross-ns & Node Drain
            let (st, _) = call_as(
                &test_state, viewer_a, ws_a, WorkspaceRole::Viewer, Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal", Some(json!({ "cluster_id": cid })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/workloads/deployment/staging/web/restart", Some(json!({ "cluster_id": cid })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "cross-ns operator must 403");

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::POST,
                "/api/v1/workloads/k8s/nodes/worker-01/drain", Some(json!({ "cluster_id": cid, "dry_run": true })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "operator cannot drain");

            // 5. helm.sh/release.v1 & immutable Secret rejection + YAML confused-deputy & PSS Restricted rejection
            let helm_sec_target = format!("{cid}:prod:sh.helm.release.v1.existing.v1");
            let stp_h = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_REVEAL, &helm_sec_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/sh.helm.release.v1.existing.v1/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_h)],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "helm release secret reveal must 400");

            let imm_target = format!("{cid}:prod:imm-secret");
            let stp_imm = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &imm_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/imm-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "41",
                    "mode": "merge",
                    "entries": [{ "key": "k", "encoding": "utf8", "value": "v2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_imm)],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "immutable secret update must 400");

            // Confused-deputy path/manifest mismatch + PSS privileged rejection
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/prod/app-cfg/dry-run-diff",
                Some(json!({
                    "cluster_id": cid,
                    "yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: DIFFERENT\n  namespace: prod\n"
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "confused deputy must 400");

            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/pod/prod/evil/dry-run-diff",
                Some(json!({
                    "cluster_id": cid,
                    "yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: evil\n  namespace: prod\nspec:\n  containers:\n  - name: c\n    image: alpine:3\n    securityContext:\n      privileged: true\n"
                })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "PSS privileged pod must 400");

            // 5b. Explorer DELETE /resources/secret/... & SA-token Admin + 4-Eyes enforcement
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/sh.helm.release.v1.existing.v1?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "Explorer delete helm release secret must 400");

            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/app-secret?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Explorer delete secret without Step-Up/4-Eyes must 403");

            let sa_target = format!("{cid}:prod:sa-token-sec");
            let (st, _) = call_as(
                &test_state, op_a, ws_a, WorkspaceRole::Operator, Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec",
                Some(json!({ "cluster_id": cid, "expected_resource_version": "43", "mode": "merge", "entries": [{ "key": "k", "encoding": "utf8", "value": "v" }] })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator cannot mutate SA token secret");

            let stp_sa_rev = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_REVEAL, &sa_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec/reveal",
                Some(json!({ "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sa_rev)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "SA token reveal in team_four_eyes requires 4-Eyes");

            let stp_sa_mut = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &sa_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/sa-token-sec",
                Some(json!({ "cluster_id": cid, "expected_resource_version": "43", "mode": "merge", "entries": [{ "key": "k", "encoding": "utf8", "value": "v" }] })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sa_mut)],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "SA token update in team_four_eyes requires 4-Eyes");

            // 6. Governance: solo_devops NEVER bypasses for API-key Admin (`interactive_session=false`),
            //    while interactive Admin CAN delete a non-Helm Secret cleanly via Explorer!
            set_workspace_governance_mode(&app_pool, ws_a, "solo_devops", false).await;
            let (st, _) = call_as(
                &test_state, admin_a, ws_a, WorkspaceRole::Admin, Method::DELETE,
                &format!("/api/v1/workloads/k8s/resources/secret/prod/imm-secret?cluster_id={cid}"), None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "Explorer delete secret works for interactive Admin in solo_devops");
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, false),
                Method::DELETE,
                &format!("/api/v1/workloads/helm/repos/{repo_id}"),
                None,
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "API-key Admin must NOT bypass Step-Up in solo_devops");

            // 7. Class 3 Pre-Gate CAS (`LES-012`): stale RV returns 409 WITHOUT burning Step-Up token!
            set_workspace_governance_mode(&app_pool, ws_a, "team_four_eyes", true).await;
            let ks_target = format!("{cid}:config_map:kube-system:sys-cfg");
            let ks_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sys-cfg\n  namespace: kube-system\ndata:\n  mode: v2\n";
            let stp_ks = mint_step_up_token(&test_state, admin_a, ws_a, STEP_UP_K8S_RESOURCE_APPLY, &ks_target).await;
            let appr_ks = insert_approved_change_request(
                &app_pool,
                ws_a,
                admin_a,
                admin_a2,
                ACTION_K8S_KUBE_SYSTEM_MUTATE,
                &ks_target,
                &json!({
                    "action": "apply_yaml",
                    "cluster_id": cid,
                    "kind": "config_map",
                    "namespace": "kube-system",
                    "name": "sys-cfg",
                    "expected_resource_version": "20",
                    "yaml_sha256": sha256_hex(ks_yaml.as_bytes()),
                }),
            )
            .await;

            // First try with stale RV "999" -> 409 CONFLICT, Step-Up token MUST stay unconsumed!
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/kube-system/sys-cfg/apply",
                Some(json!({ "yaml": ks_yaml, "expected_resource_version": "999", "cluster_id": cid })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_ks)],
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "stale RV must 409");

            // Retry with live RV "20" using the EXACT SAME Step-Up token + approved 4-Eyes -> 200 OK!
            let (st, _, ok_ks) = send_req(
                layered_m4_app(test_state.clone(), admin_a, ws_a, WorkspaceRole::Admin, true),
                Method::POST,
                "/api/v1/workloads/k8s/resources/configmap/kube-system/sys-cfg/apply",
                Some(json!({ "yaml": ks_yaml, "expected_resource_version": "20", "cluster_id": cid })),
                &[
                    (X_STEP_UP_TOKEN_HEADER, &stp_ks),
                    (X_APPROVAL_REQUEST_ID_HEADER, &appr_ks.to_string()),
                ],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "same Step-Up token must still work after stale 409: {ok_ks}");

            // Same Pre-Gate CAS proof for Secret PUT (as Operator in solo_devops: Operator NEVER bypasses Step-Up!).
            set_workspace_governance_mode(&app_pool, ws_a, "solo_devops", false).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::POST,
                "/api/v1/workloads/k8s/secrets/prod/app-secret/reveal",
                Some(json!({ "cluster_id": cid })),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "Operator must NEVER bypass Step-Up in solo_devops");

            let sec_target = format!("{cid}:prod:app-secret");
            let stp_sec = mint_step_up_token(&test_state, op_a, ws_a, STEP_UP_K8S_SECRET_MUTATE, &sec_target).await;
            let (st, _, _) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "999",
                    "mode": "merge",
                    "entries": [{ "key": "k2", "encoding": "utf8", "value": "val2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sec)],
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "stale Secret RV must 409");

            let (st, _, ok_sec) = send_req(
                layered_m4_app(test_state.clone(), op_a, ws_a, WorkspaceRole::Operator, true),
                Method::PUT,
                "/api/v1/workloads/k8s/secrets/prod/app-secret",
                Some(json!({
                    "cluster_id": cid,
                    "expected_resource_version": "40",
                    "mode": "merge",
                    "entries": [{ "key": "k2", "encoding": "utf8", "value": "val2" }]
                })),
                &[(X_STEP_UP_TOKEN_HEADER, &stp_sec)],
            )
            .await;
            assert_eq!(st, StatusCode::OK, "Operator Step-Up token must survive stale 409: {ok_sec}");

            // Silence unused constant imports sanity check (verify exact wire action names)
            assert_eq!(ACTION_K8S_SECRET_MUTATE, "k8s.secret.mutate");
            assert_eq!(ACTION_HELM_REPO_MUTATE, "helm.repo.mutate");
            assert_eq!(ACTION_HELM_REPO_DELETE, "helm.repo.delete");
            assert_eq!(ACTION_HELM_INSTALL, "helm.install");
            assert_eq!(ACTION_HOST_DRAIN, "host.drain");
            assert_eq!(STEP_UP_HELM_REPO_MUTATE, "helm.repo.mutate");
            assert_eq!(STEP_UP_HELM_REPO_DELETE, "helm.repo.delete");
            Ok(())
        },
        || async {
            teardown_lifo(
                mig_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, admin_a2, op_a, viewer_a, admin_b],
            )
            .await;
        },
    )
    .await;
}
