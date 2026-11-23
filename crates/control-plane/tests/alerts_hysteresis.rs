#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{NodeId, RuleId, UserId, WorkspaceId};
use control_plane::alerts::rules::validate_rule_input;
use control_plane::alerts::{
    AlertOperator, IncidentStatus, MetricKind, compute_incident_fingerprint, compute_slo_summary,
    evaluate_metric_hysteresis, evaluate_node_offline_hysteresis,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::NodeWindowSample;
use control_plane::{AppState, build_router_with};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn test_config() -> Arc<AppConfig> {
    Arc::new(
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
    )
}

fn lazy_authed_alerts_router(role: WorkspaceRole) -> Router {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let state = AppState::new(
        pool,
        test_config(),
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    );
    let rest = control_plane::alerts::router()
        .layer(Extension(WorkspaceContext {
            workspace_id: WorkspaceId::default_workspace(),
            role,
        }))
        .layer(Extension(AuthUser {
            user_id: UserId::new_v4(),
            is_superadmin: false,
            session_id: None,
        }));
    build_router_with(state, rest, Router::new())
}

async fn send_json(app: &Router, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn sample_at(ts: DateTime<Utc>, cpu_pct: f32) -> NodeWindowSample {
    NodeWindowSample {
        ts,
        cpu_pct,
        mem_pct: Some(55.0),
        disk_pct: Some(40.0),
        load_1m: Some(1.5),
    }
}

#[test]
fn continuous_hysteresis_rejects_dip_single_spike_and_short_span() {
    let now = Utc::now();

    let dipped = vec![
        sample_at(now - ChronoDuration::seconds(45), 95.0),
        sample_at(now - ChronoDuration::seconds(20), 40.0),
        sample_at(now, 96.0),
    ];
    assert!(!evaluate_metric_hysteresis(
        &dipped,
        MetricKind::CpuPct,
        AlertOperator::Gt,
        90.0,
        60,
        now,
    ));

    let single = vec![sample_at(now, 99.0)];
    assert!(!evaluate_metric_hysteresis(
        &single,
        MetricKind::CpuPct,
        AlertOperator::Gt,
        90.0,
        60,
        now,
    ));

    let short_span = vec![
        sample_at(now - ChronoDuration::seconds(10), 95.0),
        sample_at(now, 96.0),
    ];
    assert!(!evaluate_metric_hysteresis(
        &short_span,
        MetricKind::CpuPct,
        AlertOperator::Gt,
        90.0,
        60,
        now,
    ));

    let sustained = vec![
        sample_at(now - ChronoDuration::seconds(45), 95.0),
        sample_at(now - ChronoDuration::seconds(20), 96.0),
        sample_at(now, 94.0),
    ];
    assert!(evaluate_metric_hysteresis(
        &sustained,
        MetricKind::CpuPct,
        AlertOperator::Gt,
        90.0,
        60,
        now,
    ));

    assert!(!evaluate_node_offline_hysteresis(
        "online",
        Some(now - ChronoDuration::seconds(120)),
        None,
        now - ChronoDuration::days(1),
        60,
        now,
    ));
    assert!(!evaluate_node_offline_hysteresis(
        "offline",
        Some(now - ChronoDuration::seconds(30)),
        None,
        now - ChronoDuration::days(1),
        60,
        now,
    ));
    assert!(evaluate_node_offline_hysteresis(
        "offline",
        Some(now - ChronoDuration::seconds(60)),
        None,
        now - ChronoDuration::days(1),
        60,
        now,
    ));
}

#[tokio::test]
async fn alert_rule_boundary_validation_rejects_invalid_inputs_and_viewer_mutations() {
    let viewer_app = lazy_authed_alerts_router(WorkspaceRole::Viewer);
    let (st_rbac, body_rbac) = send_json(
        &viewer_app,
        Method::POST,
        "/api/v1/alerts/rules",
        json!({
            "name": "high-cpu",
            "metric_name": "cpu_pct",
            "operator": "gt",
            "threshold": 90.0,
            "window_secs": 60,
            "severity": "critical"
        }),
    )
    .await;
    assert_eq!(
        (st_rbac, body_rbac["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
    );

    let op_app = lazy_authed_alerts_router(WorkspaceRole::Operator);
    let invalid_cases = [
        json!({ "name": "short", "metric_name": "cpu_pct", "operator": "gt", "threshold": 90.0, "window_secs": 14, "severity": "warning" }),
        json!({ "name": "long", "metric_name": "cpu_pct", "operator": "gt", "threshold": 90.0, "window_secs": 86401, "severity": "warning" }),
        json!({ "name": "bad-op", "metric_name": "cpu_pct", "operator": "neq", "threshold": 90.0, "window_secs": 60, "severity": "warning" }),
        json!({ "name": "bad-metric", "metric_name": "gpu_temp", "operator": "gt", "threshold": 90.0, "window_secs": 60, "severity": "warning" }),
        json!({ "name": "bad-sev", "metric_name": "cpu_pct", "operator": "gt", "threshold": 90.0, "window_secs": 60, "severity": "urgent" }),
        json!({ "name": "   ", "metric_name": "cpu_pct", "operator": "gt", "threshold": 90.0, "window_secs": 60, "severity": "warning" }),
    ];

    for payload in invalid_cases {
        let (st, err) = send_json(&op_app, Method::POST, "/api/v1/alerts/rules", payload).await;
        assert_eq!(
            (st, err["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );
    }

    for bad_threshold in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(
            validate_rule_input(
                "bad-float",
                "cpu_pct",
                "gt",
                bad_threshold,
                60,
                "warning",
                json!({}),
                json!([]),
                None,
                true,
            )
            .is_err()
        );
    }

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/incidents?limit=101")
        .body(Body::empty())
        .unwrap();
    let resp = op_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let r1 = RuleId::new_v4();
    let n1 = NodeId::new_v4();
    assert_eq!(
        compute_incident_fingerprint(r1, Some(n1), MetricKind::CpuPct),
        compute_incident_fingerprint(r1, Some(n1), MetricKind::CpuPct)
    );
    assert_eq!(IncidentStatus::Open.as_str(), "open");
}

#[test]
fn empty_slo_returns_null_actual_and_merges_overlapping_critical_incidents() {
    let now = Utc::now();
    let start = now - ChronoDuration::days(30);

    let empty = compute_slo_summary("workspace", 99.9, 0, 0, &[], start, now);
    assert_eq!(empty.measured_samples, 0);
    assert_eq!(empty.actual_pct, None);
    assert_eq!(empty.error_budget_remaining_pct, None);

    let incidents = vec![
        (
            now - ChronoDuration::minutes(120),
            now - ChronoDuration::minutes(60),
        ),
        (
            now - ChronoDuration::minutes(90),
            now - ChronoDuration::minutes(30),
        ),
    ];
    let populated = compute_slo_summary("workspace", 99.9, 1000, 1000, &incidents, start, now);
    assert_eq!(populated.measured_samples, 1000);
    assert!((populated.actual_pct.unwrap() - 91.0).abs() < 1e-6);
    assert_eq!(populated.error_budget_remaining_pct, Some(0.0));

    let half = compute_slo_summary(
        "cluster:prod",
        99.9,
        10_000,
        10_000,
        &[(now - ChronoDuration::minutes(5), now)],
        start,
        now,
    );
    assert!((half.actual_pct.unwrap() - 99.95).abs() < 1e-6);
    assert!((half.error_budget_remaining_pct.unwrap() - 50.0).abs() < 1e-3);
}
