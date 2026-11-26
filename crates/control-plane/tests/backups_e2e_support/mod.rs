use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State as AxumState};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::put;
use common::{NodeId, WorkspaceId};
use control_plane::TunnelHub;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct TempDirGuard(pub PathBuf);
impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
pub struct SplitS3Mock {
    pub objects: Mutex<BTreeMap<String, Vec<u8>>>,
    pub uploads: Mutex<BTreeMap<String, BTreeMap<u32, Vec<u8>>>>,
    pub presigned_gets: AtomicUsize,
}

pub async fn spawn_split_s3_mock() -> (SocketAddr, Arc<SplitS3Mock>, CancellationToken) {
    let store = Arc::new(SplitS3Mock::default());
    let app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(split_put)
                .post(split_post)
                .head(split_head)
                .get(split_get),
        )
        .with_state(Arc::clone(&store));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    (addr, store, cancel)
}

async fn split_put(
    AxumState(store): AxumState<Arc<SplitS3Mock>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.contains("AKIAWRITEONLYAGENT01/") {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let (Some(uid), Some(part_str)) = (q.get("uploadId"), q.get("partNumber")) {
        let part: u32 = part_str.parse().unwrap();
        store
            .uploads
            .lock()
            .unwrap()
            .entry(uid.clone())
            .or_default()
            .insert(part, body.to_vec());
        return (StatusCode::OK, [("etag", format!("\"p-{part}\""))], "").into_response();
    }
    store
        .objects
        .lock()
        .unwrap()
        .insert(format!("{bucket}/{key}"), body.to_vec());
    (StatusCode::OK, [("etag", "\"one\"".to_owned())], "").into_response()
}

async fn split_post(
    AxumState(store): AxumState<Arc<SplitS3Mock>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.contains("AKIAWRITEONLYAGENT01/") {
        return StatusCode::FORBIDDEN.into_response();
    }
    if q.contains_key("uploads") {
        let uid = Uuid::new_v4().to_string();
        store
            .uploads
            .lock()
            .unwrap()
            .insert(uid.clone(), BTreeMap::new());
        return (
            StatusCode::OK,
            format!("<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"),
        )
            .into_response();
    }
    if let Some(uid) = q.get("uploadId") {
        let parts = store.uploads.lock().unwrap().remove(uid).unwrap();
        let mut merged = Vec::new();
        for (_n, b) in parts {
            merged.extend_from_slice(&b);
        }
        store
            .objects
            .lock()
            .unwrap()
            .insert(format!("{bucket}/{key}"), merged);
        return (
            StatusCode::OK,
            "<CompleteMultipartUploadResult><ETag>\"mp\"</ETag></CompleteMultipartUploadResult>",
        )
            .into_response();
    }
    StatusCode::BAD_REQUEST.into_response()
}

async fn split_head(
    AxumState(store): AxumState<Arc<SplitS3Mock>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.contains("AKIAREADONLYAUDITOR1/") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let objs = store.objects.lock().unwrap();
    if let Some(data) = objs.get(&format!("{bucket}/{key}")) {
        (
            StatusCode::OK,
            [
                ("content-length", data.len().to_string()),
                ("x-amz-object-lock-mode", "COMPLIANCE".to_owned()),
            ],
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn split_get(
    AxumState(store): AxumState<Arc<SplitS3Mock>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let header_ro = auth.contains("AKIAREADONLYAUDITOR1/");
    let presigned_ro = q
        .get("X-Amz-Algorithm")
        .is_some_and(|v| v == "AWS4-HMAC-SHA256")
        && q.get("X-Amz-Credential")
            .is_some_and(|c| c.starts_with("AKIAREADONLYAUDITOR1/"))
        && q.get("X-Amz-Signature").is_some_and(|s| !s.is_empty());
    if !(header_ro || presigned_ro) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if presigned_ro {
        store.presigned_gets.fetch_add(1, Ordering::Relaxed);
    }
    let objs = store.objects.lock().unwrap();
    let Some(data) = objs.get(&format!("{bucket}/{key}")) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if headers.get(header::RANGE).is_some() {
        let end = data.len().min(256);
        return (
            StatusCode::PARTIAL_CONTENT,
            Bytes::copy_from_slice(&data[..end]),
        )
            .into_response();
    }
    (StatusCode::OK, Bytes::copy_from_slice(data)).into_response()
}

pub fn spawn_current_thread_agent(
    ws_url: String,
    token: String,
    hostname: String,
    s3_endpoint: String,
    shutdown: CancellationToken,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let tmp_root = std::env::temp_dir().to_string_lossy().into_owned();
            let mut cfg = AgentConfig::from_vars([
                ("CONTROL_PLANE_URL", ws_url.as_str()),
                ("AGENT_AUTH_TOKEN", token.as_str()),
                ("AGENT_HOSTNAME", hostname.as_str()),
                ("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"),
                ("AWS_SECRET_ACCESS_KEY", "write-only-secret-key"),
                ("AWS_REGION", "us-east-1"),
                ("AWS_ENDPOINT_URL", s3_endpoint.as_str()),
                ("AGENT_ALLOWED_VOLUME_ROOTS", tmp_root.as_str()),
                ("AGENT_ALLOWED_LOCAL_NFS_ROOTS", tmp_root.as_str()),
            ])
            .unwrap();
            if let Some(ref mut w) = cfg.s3_writer {
                w.allow_insecure_http_for_tests = true;
                w.part_size_bytes = 64 * 1024;
            }
            let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));
            let telemetry = Arc::new(AgentTelemetryState::new());
            run_tunnel_client(
                Arc::new(cfg),
                telemetry,
                dispatcher,
                TunnelClientConfig::default(),
                shutdown,
            )
            .await;
        });
    })
}

pub async fn wait_connected(hub: &TunnelHub, ws: WorkspaceId, node_id: NodeId) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !hub
            .connected_agents_for_workspace(ws)
            .iter()
            .any(|a| a.node_id == node_id)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for current_thread agent tunnel");
}
