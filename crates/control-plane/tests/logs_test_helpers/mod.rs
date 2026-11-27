#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::Extension;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::{UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::build_router_with;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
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

pub fn append_line(path: &Path, line: &str) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    f.flush().unwrap();
}

pub async fn spawn_server(app: Router, shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

pub fn authed_logs_app(state: &AppState, user_id: UserId, ws: WorkspaceId) -> Router {
    let auth = AuthUser {
        user_id,
        is_superadmin: false,
        session_id: None,
        token_session_id: None,
    };
    let ctx = WorkspaceContext {
        workspace_id: ws,
        role: WorkspaceRole::Viewer,
    };
    build_router_with(
        state.clone(),
        control_plane::logs::rest_router()
            .layer(Extension(ctx))
            .layer(Extension(auth)),
        control_plane::logs::stream_router(),
    )
}

pub async fn get_json(app: &Router, uri: String) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let raw = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (st, serde_json::from_slice(&raw).unwrap_or(Value::Null))
}

pub async fn assert_ws_rejected(url: String, expected: u16) {
    match connect_async(url).await.unwrap_err() {
        WsError::Http(resp) => assert_eq!(resp.status().as_u16(), expected),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}

pub async fn assert_ws_rejected_with_ticket(url: String, ticket: &str, expected: u16) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
            .parse()
            .unwrap(),
    );
    match connect_async(req).await.unwrap_err() {
        WsError::Http(resp) => assert_eq!(resp.status().as_u16(), expected),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}
