#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, ErrorCode, NodeId,
    UserId, WorkspaceId,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::backups::scheduler::should_ignore_s3_retention_status;
use control_plane::backups::{
    CreateBackupPolicyRequest, next_cron_after, validate_create_policy_request,
};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::HeartbeatTiming;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{
    AppState, EphemeralTokenPayload, EphemeralTokenStore, TunnelHub, build_router_with,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

fn gen_x25519_pair_hex() -> (Zeroizing<String>, String) {
    let mut raw_priv = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_priv.as_mut());
    let static_sec = StaticSecret::from(*raw_priv);
    let pub_key = PublicKey::from(&static_sec);
    (
        Zeroizing::new(hex::encode(*raw_priv)),
        hex::encode(pub_key.as_bytes()),
    )
}

fn make_lazy_state() -> AppState {
    let cfg = Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap(),
    );
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(16);
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: Arc::new(TunnelHub::with_timing(HeartbeatTiming::default())),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
        replica_id: uuid::Uuid::new_v4(),
        draining: Arc::new(AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    }
}

fn authed_backup_router(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
) -> Router {
    let routes = control_plane::backups::router()
        .merge(control_plane::backups::long_ops_router())
        .layer(Extension(WorkspaceContext {
            workspace_id: ws,
            role,
        }))
        .layer(Extension(AuthUser {
            user_id,
            is_superadmin: false,
            session_id: Some(Uuid::new_v4()),
            token_session_id: None,
        }));
    build_router_with(state, routes, Router::new())
}

#[tokio::test]
async fn policy_validation_cron_and_restore_rbac_step_up_enforce_boundaries() {
    let (_priv_hex, pub_hex) = gen_x25519_pair_hex();

    let valid_req = CreateBackupPolicyRequest {
        node_id: NodeId::new_v4(),
        name: "nightly-db".into(),
        driver: BackupDriver::Postgres,
        target_path_or_db: "prod_db".into(),
        secret_ref: "env:PG_BACKUP_DSN".into(),
        x25519_public_key: pub_hex,
        dest_kind: BackupDestKind::S3Worm,
        dest_uri: "s3://prod-backups/pg".into(),
        cron_expr: "0 2 * * *".into(),
        retention_count: Some(14),
        enabled: Some(true),
    };
    assert!(validate_create_policy_request(&valid_req).is_ok());
    assert!(next_cron_after("*/15 * * * *", Utc::now()).is_ok());
    assert!(next_cron_after("invalid cron", Utc::now()).is_err());
    assert!(should_ignore_s3_retention_status(403));
    assert!(!should_ignore_s3_retention_status(500));

    let mut raw_dsn = valid_req.clone();
    raw_dsn.secret_ref = "postgres://user:pass@127.0.0.1:5432/prod".into();
    assert_eq!(
        validate_create_policy_request(&raw_dsn).unwrap_err().code(),
        ErrorCode::InvalidInput
    );

    let mut priv_pem = valid_req.clone();
    priv_pem.x25519_public_key =
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIA==\n-----END PRIVATE KEY-----".into();
    assert_eq!(
        validate_create_policy_request(&priv_pem)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    let mut bad_ret = valid_req;
    bad_ret.retention_count = Some(0);
    assert_eq!(
        validate_create_policy_request(&bad_ret).unwrap_err().code(),
        ErrorCode::InvalidInput
    );

    let state = make_lazy_state();
    let ws = WorkspaceId::new_v4();
    let run_id = BackupRunId::new_v4();
    let (priv_hex, _) = gen_x25519_pair_hex();
    let body = json!({
        "dry_run": true,
        "secret_ref": null,
        "x25519_private_key": priv_hex.as_str(),
    });

    let op_app = authed_backup_router(state.clone(), UserId::new_v4(), ws, WorkspaceRole::Operator);
    let op_resp = op_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/backups/runs/{run_id}/restore"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(op_resp.status(), StatusCode::FORBIDDEN);
    let op_json: Value =
        serde_json::from_slice(&to_bytes(op_resp.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(op_json["error"]["code"], "FORBIDDEN");

    let admin_app = authed_backup_router(state.clone(), UserId::new_v4(), ws, WorkspaceRole::Admin);
    let admin_resp = admin_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/backups/runs/{run_id}/restore"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_resp.status(), StatusCode::FORBIDDEN);
    let admin_json: Value =
        serde_json::from_slice(&to_bytes(admin_resp.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(admin_json["error"]["code"], "STEP_UP_REQUIRED");

    let real_admin = UserId::new_v4();
    state
        .ephemeral_tokens
        .insert(
            "sup-other-user",
            EphemeralTokenPayload::step_up(UserId::new_v4(), ws, Uuid::new_v4()),
            Duration::from_secs(30),
        )
        .unwrap();
    let admin_bad_step = authed_backup_router(state, real_admin, ws, WorkspaceRole::Admin);
    let bad_step_resp = admin_bad_step
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/backups/runs/{run_id}/restore"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-step-up-token", "sup-other-user")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_step_resp.status(), StatusCode::FORBIDDEN);
    let _ = (
        AgentCommand::InspectHost {},
        AgentResponse::StreamOpened { stream_id: 1 },
    );
}
