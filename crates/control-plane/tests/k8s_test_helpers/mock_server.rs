#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct MockK8sState {
    pub expected_bearer: Option<String>,
    pub scale_replicas: Arc<Mutex<Vec<(String, i64)>>>,
    pub applied_objects: Arc<Mutex<Vec<Value>>>,
    pub cordoned_nodes: Arc<Mutex<Vec<String>>>,
    pub evicted_pods: Arc<Mutex<Vec<String>>>,
    pub rollback_templates: Arc<Mutex<Vec<Value>>>,
    pub restarted_annotations: Arc<Mutex<Vec<String>>>,
    pub log_stream_dropped: Arc<AtomicBool>,
    pub exec_closed: Arc<AtomicBool>,
    pub exec_resizes: Arc<Mutex<Vec<String>>>,
    pub version_hits: Arc<AtomicUsize>,
}

impl MockK8sState {
    pub fn new(expected_bearer: Option<&str>) -> Self {
        Self {
            expected_bearer: expected_bearer.map(str::to_owned),
            scale_replicas: Arc::default(),
            applied_objects: Arc::default(),
            cordoned_nodes: Arc::default(),
            evicted_pods: Arc::default(),
            rollback_templates: Arc::default(),
            restarted_annotations: Arc::default(),
            log_stream_dropped: Arc::new(AtomicBool::new(false)),
            exec_closed: Arc::new(AtomicBool::new(false)),
            exec_resizes: Arc::default(),
            version_hits: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn check_auth(headers: &HeaderMap, state: &MockK8sState) -> Result<(), StatusCode> {
    let Some(expected) = state.expected_bearer.as_deref() else {
        return Ok(());
    };
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if got == format!("Bearer {expected}") {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

pub async fn spawn_mock_k8s_server(
    k8s_state: MockK8sState,
    shutdown: CancellationToken,
) -> SocketAddr {
    let app = Router::new()
        .route("/version", get(mock_version))
        .route("/apis/apps/v1/deployments", get(mock_list_deployments))
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments",
            get(mock_list_deployments),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
            get(mock_get_deployment).patch(mock_patch_deployment),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/replicasets",
            get(mock_list_replicasets),
        )
        .route("/api/v1/pods", get(mock_list_pods))
        .route("/api/v1/namespaces/{ns}/pods", get(mock_list_pods))
        .route("/api/v1/namespaces/{ns}/pods/{name}", get(mock_get_pod))
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}/eviction",
            post(mock_evict_pod),
        )
        .route("/api/v1/namespaces/{ns}/pods/{name}/log", get(mock_pod_log))
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}/exec",
            get(mock_pod_exec),
        )
        .route("/api/v1/services", get(mock_list_services))
        .route(
            "/api/v1/namespaces/{ns}/services/{name}",
            get(mock_get_service).patch(mock_patch_apply),
        )
        .route("/api/v1/configmaps", get(mock_list_configmaps))
        .route(
            "/api/v1/namespaces/{ns}/configmaps/{name}",
            get(mock_get_configmap).patch(mock_patch_apply),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets/{name}",
            get(mock_get_secret),
        )
        .route("/api/v1/namespaces/{ns}/events", get(mock_list_events))
        .route("/api/v1/nodes/{name}", patch(mock_patch_node))
        .with_state(k8s_state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

async fn mock_version(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    st.version_hits.fetch_add(1, Ordering::SeqCst);
    Ok(axum::Json(
        json!({ "major": "1", "minor": "31", "gitVersion": "v1.31.2" }),
    ))
}

async fn mock_list_deployments(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "apps/v1", "kind": "DeploymentList", "items": [sample_deployment()]
    })))
}

async fn mock_get_deployment(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((_ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    if name != "web-api" {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(axum::Json(sample_deployment()))
}

fn sample_deployment() -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "web-api",
            "namespace": "default",
            "uid": "dep-uid-1",
            "annotations": {
                "deployment.kubernetes.io/revision": "2",
                "kubectl.kubernetes.io/last-applied-configuration": "{\"secret\":\"dont-leak\"}"
            }
        },
        "spec": {
            "replicas": 2,
            "template": {
                "spec": {
                    "containers": [{
                        "name": "api",
                        "image": "ghcr.io/acme/api:v2",
                        "env": [
                            { "name": "LOG_LEVEL", "value": "info" },
                            { "name": "DB_PASSWORD", "value": "raw-db-secret-99" },
                            { "name": "API_TOKEN", "value": "tok-raw-value" },
                            { "name": "SIGNING_KEY", "value": "pem-key-material" }
                        ]
                    }]
                }
            }
        },
        "status": { "replicas": 2, "readyReplicas": 2 }
    })
}

async fn mock_patch_deployment(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((_ns, name)): Path<(String, String)>,
    body: Bytes,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    let patch_val: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if let Some(rep) = patch_val.pointer("/spec/replicas").and_then(Value::as_i64) {
        st.scale_replicas.lock().unwrap().push((name, rep));
    }
    if let Some(ts) = patch_val
        .pointer("/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt")
        .and_then(Value::as_str)
    {
        st.restarted_annotations.lock().unwrap().push(ts.to_owned());
    }
    if let Some(tpl) = patch_val.pointer("/spec/template")
        && tpl.get("spec").is_some()
    {
        st.rollback_templates.lock().unwrap().push(tpl.clone());
    }
    if patch_val.get("kind").is_some() {
        st.applied_objects.lock().unwrap().push(patch_val);
    }
    Ok(axum::Json(sample_deployment()))
}

async fn mock_list_replicasets(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "apps/v1",
        "kind": "ReplicaSetList",
        "items": [
            {
                "metadata": {
                    "name": "web-api-rev1", "namespace": "default",
                    "annotations": { "deployment.kubernetes.io/revision": "1" },
                    "ownerReferences": [{ "kind": "Deployment", "name": "web-api", "uid": "dep-uid-1" }]
                },
                "spec": { "template": { "spec": { "containers": [{ "name": "api", "image": "ghcr.io/acme/api:v1" }] } } }
            },
            {
                "metadata": {
                    "name": "web-api-rev2", "namespace": "default",
                    "annotations": { "deployment.kubernetes.io/revision": "2" },
                    "ownerReferences": [{ "kind": "Deployment", "name": "web-api", "uid": "dep-uid-1" }]
                },
                "spec": { "template": { "spec": { "containers": [{ "name": "api", "image": "ghcr.io/acme/api:v2" }] } } }
            }
        ]
    })))
}

async fn mock_list_pods(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "items": [
            {
                "metadata": { "name": "web-pod-1", "namespace": "default" },
                "spec": { "nodeName": "k8s-worker-01", "containers": [{ "name": "api", "image": "ghcr.io/acme/api:v2" }] },
                "status": { "phase": "Running" }
            },
            {
                "metadata": {
                    "name": "node-exporter-ds", "namespace": "kube-system",
                    "ownerReferences": [{ "kind": "DaemonSet", "name": "node-exporter" }]
                },
                "spec": { "nodeName": "k8s-worker-01", "containers": [{ "name": "ne", "image": "prom:v1" }] },
                "status": { "phase": "Running" }
            },
            {
                "metadata": {
                    "name": "kube-proxy-mirror", "namespace": "kube-system",
                    "annotations": { "kubernetes.io/config.mirror": "abc123" }
                },
                "spec": { "nodeName": "k8s-worker-01", "containers": [{ "name": "kp", "image": "kp:v1" }] },
                "status": { "phase": "Running" }
            }
        ]
    })))
}

async fn mock_get_pod(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((_ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": { "name": name, "namespace": "default" },
        "spec": {
            "containers": [{
                "name": "api", "image": "ghcr.io/acme/api:v2",
                "env": [
                    { "name": "SECRET_KEY", "value": "topsecret" },
                    { "name": "APP_ENV", "value": "prod" }
                ]
            }]
        },
        "status": { "phase": "Running" }
    })))
}

async fn mock_evict_pod(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    st.evicted_pods.lock().unwrap().push(format!("{ns}/{name}"));
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "kind": "Status", "status": "Success" })),
    ))
}

async fn mock_pod_log(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(16);
    let dropped_flag = st.log_stream_dropped.clone();
    tokio::spawn(async move {
        let _guard = DropFlag(dropped_flag);
        let _ = tx
            .send(Ok(Bytes::from_static(
                b"2026-11-23T08:00:00Z INFO Authorization: Bearer pod_leak_secret_123\n",
            )))
            .await;
        for i in 1..200_u32 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let line = format!(
                "2026-11-23T08:00:{i:02}Z INFO postgres://app:dbpass@10.0.0.4/db tick={i}\n"
            );
            if tx.send(Ok(Bytes::from(line))).await.is_err() {
                break;
            }
        }
    });
    Ok(Body::from_stream(ReceiverStream::new(rx)))
}

async fn mock_pod_exec(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    let closed_flag = st.exec_closed.clone();
    let resizes = st.exec_resizes.clone();
    Ok(ws
        .protocols(["v4.channel.k8s.io"])
        .on_upgrade(move |mut socket| async move {
            while let Some(Ok(msg)) = socket.next().await {
                match msg {
                    AxumWsMsg::Binary(bytes) if !bytes.is_empty() => {
                        let ch = bytes[0];
                        let body = &bytes[1..];
                        if ch == 0 {
                            let mut out = vec![1_u8];
                            out.extend_from_slice(body);
                            let _ = socket.send(AxumWsMsg::Binary(out.into())).await;
                        } else if ch == 4 {
                            resizes
                                .lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(body).into_owned());
                        }
                    }
                    AxumWsMsg::Close(_) => break,
                    _ => {}
                }
            }
            closed_flag.store(true, Ordering::SeqCst);
        }))
}

async fn mock_list_services(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(
        json!({ "apiVersion": "v1", "kind": "ServiceList", "items": [] }),
    ))
}

async fn mock_get_service(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": { "name": name, "namespace": ns },
        "spec": { "type": "ClusterIP", "ports": [{ "port": 80 }] }
    })))
}

async fn mock_list_configmaps(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(
        json!({ "apiVersion": "v1", "kind": "ConfigMapList", "items": [] }),
    ))
}

async fn mock_get_configmap(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": { "name": name, "namespace": ns },
        "data": { "APP_MODE": "prod", "WEBHOOK_SECRET": "cm-secret" }
    })))
}

async fn mock_get_secret(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {
            "name": name, "namespace": ns,
            "annotations": { "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"password\":\"c2VjcmV0\"}}" }
        },
        "type": "Opaque",
        "data": { "password": "c3VwZXItc2VjcmV0LXB3", "tls.key": "cGVtLWtleQ==" },
        "stringData": { "api_token": "raw-token-in-stringdata" }
    })))
}

async fn mock_list_events(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Query(_q): Query<Value>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "EventList",
        "items": [{ "reason": "Scheduled", "message": "Successfully assigned pod", "type": "Normal" }]
    })))
}

async fn mock_patch_apply(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    let val: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    st.applied_objects.lock().unwrap().push(val.clone());
    Ok(axum::Json(val))
}

async fn mock_patch_node(
    State(st): State<MockK8sState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &st)?;
    st.cordoned_nodes.lock().unwrap().push(name.clone());
    Ok(axum::Json(json!({
        "apiVersion": "v1", "kind": "Node",
        "metadata": { "name": name },
        "spec": { "unschedulable": true }
    })))
}
