#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 Milestone 4 Wave 4B — 3-Class Real-Boundary PG16 + Loopback K8s/Helm Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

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
use common::{UserId, WorkspaceId, sha256_hex};
use control_plane::approvals::canonical_payload_sha256;
use control_plane::auth::rbac::generate_opaque_token;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::workloads::k8s_helm::encode_helm_release_payload;
use control_plane::{AppState, EphemeralTokenPayload, build_router_with};
use flate2::Compression;
use flate2::write::GzEncoder;

use super::pg_test_helpers::{setup_user_and_member, setup_ws_and_user};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use uuid::Uuid;

pub struct TempDirGuard(PathBuf);
impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn synth_secret(tag: &str) -> String {
    format!(
        "{}{tag}_{}",
        concat!("s5m4_", "sentinel_"),
        Uuid::new_v4().simple()
    )
}

pub fn build_m4_state(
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

fn deterministic_m4_session_id(user_id: UserId, ws: WorkspaceId) -> Uuid {
    let mut b = *user_id.as_uuid().as_bytes();
    for (x, y) in b.iter_mut().zip(ws.as_uuid().as_bytes()) {
        *x ^= *y;
    }
    Uuid::from_bytes(b)
}

pub fn layered_m4_app(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    interactive_session: bool,
) -> Router {
    let auth = AuthUser {
        user_id,
        is_superadmin: false,
        session_id: interactive_session.then(|| deterministic_m4_session_id(user_id, ws)),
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

pub async fn send_req(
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

pub async fn call_as(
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

pub async fn create_ws_with_admin(mig_pool: &PgPool) -> (WorkspaceId, UserId) {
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

pub async fn add_ws_member(mig_pool: &PgPool, ws: WorkspaceId, role: WorkspaceRole) -> UserId {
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

pub async fn mint_step_up_token(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let raw = generate_opaque_token("stp_");
    let binding = step_up_binding_sha256(action, target_id);
    let sid = deterministic_m4_session_id(user_id, ws);
    state
        .ephemeral_tokens
        .insert_async(
            &raw,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, sid, Some(binding)),
            Duration::from_secs(300),
        )
        .await
        .unwrap();
    raw
}

pub async fn insert_approved_change_request(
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

pub async fn set_workspace_governance_mode(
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

pub async fn set_member_allowed_namespaces(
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
pub struct K8sStore {
    pub next_rv: u64,
    pub configmaps: HashMap<(String, String), Value>,
    pub secrets: HashMap<(String, String), Value>,
    pub nodes: HashMap<String, Value>,
    pub deployments: HashMap<(String, String), Value>,
    pub statefulsets: HashMap<(String, String), Value>,
    pub daemonsets: HashMap<(String, String), Value>,
    pub replicasets: Vec<Value>,
    pub controller_revisions: Vec<Value>,
    pub cronjobs: HashMap<(String, String), Value>,
    pub created_jobs: Vec<Value>,
    pub pods: Vec<Value>,
    pub pdb_429_remaining: HashMap<String, u32>,
    pub gone_pods: HashMap<String, bool>,
    pub evicted_pods: Vec<String>,
    pub drain_eviction_delay_ms: u64,
    pub scale_subresource_hits: usize,
    pub applied_misc: Vec<(String, Value)>,
}

impl K8sStore {
    fn bump_rv(&mut self) -> String {
        self.next_rv += 1;
        self.next_rv.to_string()
    }
}

pub fn seed_default_k8s_store(secret_utf8: &str) -> K8sStore {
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

pub async fn spawn_stateful_k8s_server(store: Arc<Mutex<K8sStore>>) -> SocketAddr {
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

pub async fn spawn_loopback_helm_repo(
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

pub fn compile_fake_helm_shim(dir: &Path) -> PathBuf {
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
