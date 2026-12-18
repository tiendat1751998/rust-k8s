#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 — Wave 9.1B (`M9.1`): Closed-Loop SRE Alerting, Maintenance Windows,
//! PagerDuty Events v2, Rich Slack/Discord Cards & Deep Synthetic Uptime Probes PG16 Suite.
//!
//! 3-Class Real-Boundary PG16 (`app_user` `NOBYPASSRLS`) + real loopback HTTP/TLS listeners:
//! - Class 1: Consecutive-cycle auto-resolve (`resolve_consecutive_cycles = 2`), `[RESOLVED]`
//!   webhook & escalation fan-out, PagerDuty Events v2 `trigger`/`acknowledge`/`resolve`
//!   (`dedup_key == fingerprint`) with EnvelopeCipher-v2 encrypted `routing_key`, rich scrubbed
//!   Slack/Discord cards, scheduled cron maintenance advancement, and deep uptime probes
//!   (`expected_body_contains`, `64 KiB` cap, encrypted headers, TLS X.509 expiry, 30-sample cap).
//! - Class 2: Cross-tenant `FORCE`-RLS isolation on `alert_maintenance_windows`, active window
//!   suppression & `recovery_streak` freeze, missing telemetry NOT auto-resolving, `auto_deploy`/
//!   `auto_drain` HTTP rejection, forbidden smuggling header rejection, and `custom_policy_only`
//!   scoped IAM `403` enforcement.
//! - Class 3: Concurrent dual-evaluator `FOR UPDATE OF i SKIP LOCKED` auto-resolve race asserting
//!   exact single `[RESOLVED]` & PagerDuty emission, plus `begin_auto_maintenance_window` /
//!   `end_auto_maintenance_window` / `cancel_active_auto_windows_for_target` lifecycle.

mod pg_test_helpers;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{IncidentId, NodeId, RuleId, UserId, WorkspaceId};
use control_plane::alerts::maintenance_windows::{
    MaintenanceScopeKind, MaintenanceSourceKind, begin_auto_maintenance_window,
    cancel_active_auto_windows_for_target, end_auto_maintenance_window,
};
use control_plane::alerts::notifiers::{
    IncidentNotificationKind, IncidentRichMeta, NotifierClient, PendingNotification,
    build_discord_rich_payload, build_incident_resolved_notifications, build_slack_rich_payload,
};
use control_plane::alerts::uptime_probes::{
    HttpProbeMethod, MAX_UPTIME_BODY_SCAN_BYTES, UptimeFailureKind, UptimeProbeOptions,
    compute_tls_expiry_days_from_der, execute_http_probe_deep_allowing_loopback_for_test,
    poll_workspace_due_probes_allowing_loopback_for_test,
};
use control_plane::alerts::{
    MetricKind, compute_incident_fingerprint, evaluate_workspace_alerts_at,
};
use control_plane::auth::rbac::X_WORKSPACE_ID_HEADER;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::{AlertSeverity, AppState, build_router};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use reqwest::{Client, Method};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct CapturedHttpEvent {
    path: String,
    body: Value,
    headers: BTreeMap<String, String>,
}

#[derive(Default)]
struct CaptureSink {
    events: Mutex<Vec<CapturedHttpEvent>>,
}

impl CaptureSink {
    fn snapshot(&self) -> Vec<CapturedHttpEvent> {
        self.events.lock().unwrap().clone()
    }

    fn by_path(&self, path: &str) -> Vec<CapturedHttpEvent> {
        self.snapshot()
            .into_iter()
            .filter(|e| e.path == path)
            .collect()
    }
}

async fn handle_capture(
    path: &'static str,
    sink: Arc<CaptureSink>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let mut hmap = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            hmap.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    sink.events.lock().unwrap().push(CapturedHttpEvent {
        path: path.to_owned(),
        body: parsed,
        headers: hmap,
    });
    StatusCode::ACCEPTED
}

async fn spawn_capture_server(
    shutdown: CancellationToken,
) -> (SocketAddr, Arc<CaptureSink>, tokio::task::JoinHandle<()>) {
    let sink = Arc::new(CaptureSink::default());
    let app = Router::new()
        .route(
            "/pagerduty",
            post(|AxumState(s): AxumState<Arc<CaptureSink>>, h, b| {
                handle_capture("/pagerduty", s, h, b)
            }),
        )
        .route(
            "/webhook",
            post(|AxumState(s): AxumState<Arc<CaptureSink>>, h, b| {
                handle_capture("/webhook", s, h, b)
            }),
        )
        .route(
            "/esc-webhook",
            post(|AxumState(s): AxumState<Arc<CaptureSink>>, h, b| {
                handle_capture("/esc-webhook", s, h, b)
            }),
        )
        .route(
            "/slack",
            post(|AxumState(s): AxumState<Arc<CaptureSink>>, h, b| {
                handle_capture("/slack", s, h, b)
            }),
        )
        .route(
            "/discord",
            post(|AxumState(s): AxumState<Arc<CaptureSink>>, h, b| {
                handle_capture("/discord", s, h, b)
            }),
        )
        .with_state(sink.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind capture listener");
    let addr = listener.local_addr().expect("capture local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await;
    });
    (addr, sink, handle)
}

async fn spawn_api_server(
    state: AppState,
    shutdown: CancellationToken,
) -> (String, tokio::task::JoinHandle<()>) {
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control-plane test listener");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await;
    });
    (format!("http://{addr}"), handle)
}

async fn req_json(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("send HTTP test request");
    let status = resp.status();
    let parsed = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, parsed)
}

async fn insert_cpu_samples(
    app_pool: &PgPool,
    ws: WorkspaceId,
    node_id: NodeId,
    samples: &[(DateTime<Utc>, f64)],
) {
    let mut tx = begin_workspace_tx(app_pool, ws)
        .await
        .expect("begin tx for cpu samples");
    for &(ts, cpu_pct) in samples {
        sqlx::query(
            "INSERT INTO node_metrics_raw \
             (recorded_at, checked_at, workspace_id, node_id, cpu_pct, mem_used_bytes, mem_total_bytes, \
              disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m, dropped_logs_total) \
             VALUES ($1, $1, $2, $3, $4, 300000000, 1000000000, 400000000, 1000000000, 0, 0, 0.5, 0)",
        )
        .bind(ts)
        .bind(ws.as_uuid())
        .bind(node_id.as_uuid())
        .bind(cpu_pct as f32)
        .execute(&mut *tx)
        .await
        .expect("insert node_metrics_raw sample");
    }
    tx.commit().await.expect("commit cpu samples");
}

async fn cleanup_stage9_workspaces(
    migrator: PgPool,
    ws_ids: Vec<WorkspaceId>,
    user_ids: Vec<UserId>,
) {
    for ws in &ws_ids {
        if let Ok(mut tx) = begin_workspace_tx(&migrator, *ws).await {
            let _ = sqlx::query("DELETE FROM alert_maintenance_windows WHERE workspace_id = $1")
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await;
            let _ = tx.commit().await;
        }
    }
    teardown_lifo(migrator, ws_ids, user_ids).await;
}

fn synthetic_pd_routing_key(tag: &str) -> String {
    format!("{}{tag}", concat!("pd_rk_", "0123456789abcdef0123456789ab"))
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    let b64: String = pem.lines().filter(|ln| !ln.starts_with("-----")).collect();
    B64.decode(b64).expect("decode cert PEM to DER")
}

/// Builds an ephemeral CA + localhost/127.0.0.1 leaf cert expiring in `leaf_days` days via workspace `rcgen`.
fn build_ephemeral_https_leaf_fixture(leaf_days: i64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::Datelike;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, SanType, SerialNumber, date_time_ymd,
    };

    let now_utc = Utc::now();
    let nb_ca = now_utc - ChronoDuration::days(1);
    let na_ca = now_utc + ChronoDuration::days(90);
    let ca_kp = common::P256SigningKey::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = date_time_ymd(nb_ca.year(), nb_ca.month() as u8, nb_ca.day() as u8);
    ca_params.not_after = date_time_ymd(na_ca.year(), na_ca.month() as u8, na_ca.day() as u8);
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.key_identifier_method = KeyIdMethod::PreSpecified(ca_kp.subject_key_id());
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "S9 Test Root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_der = ca_cert.der().as_ref().to_vec();
    let issuer = Issuer::new(ca_params, ca_kp);

    let nb_leaf = now_utc - ChronoDuration::days(1);
    let na_leaf = now_utc + ChronoDuration::days(leaf_days);
    let srv_kp = common::P256SigningKey::generate().unwrap();
    let mut srv_params = CertificateParams::default();
    srv_params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().unwrap()),
    ];
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv_params.not_before =
        date_time_ymd(nb_leaf.year(), nb_leaf.month() as u8, nb_leaf.day() as u8);
    srv_params.not_after =
        date_time_ymd(na_leaf.year(), na_leaf.month() as u8, na_leaf.day() as u8);
    srv_params.serial_number = Some(SerialNumber::from(2u64));
    srv_params.key_identifier_method = KeyIdMethod::PreSpecified(srv_kp.subject_key_id());
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "localhost");
    srv_params.distinguished_name = srv_dn;
    let srv_cert = srv_params.signed_by(&srv_kp, &issuer).unwrap();
    let leaf_der = srv_cert.der().as_ref().to_vec();
    let srv_key_pem = (*srv_kp.to_pkcs8_pem().unwrap()).clone();
    let leaf_key_pkcs8_der = pem_to_der(&srv_key_pem);
    (ca_der, leaf_der, leaf_key_pkcs8_der)
}

#[tokio::test]
async fn stage9_c1_auto_resolve_pagerduty_rich_cards_and_scheduled_maintenance_pg16() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let suffix = Uuid::new_v4().simple().to_string();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                &format!("s9-c1-{suffix}"),
                Some((admin_uid, &format!("s9-c1-{suffix}@example.com"))),
            )
            .await?;

            let shutdown = CancellationToken::new();
            let (cap_addr, sink, cap_task) = spawn_capture_server(shutdown.child_token()).await;
            let pd_url = format!("http://{cap_addr}/pagerduty");

            let mut cfg = (*base_test_config(&app_url, Some(&migrator_url))).clone();
            cfg.pagerduty_events_api_url = pd_url.clone();
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
            let (base, api_task) = spawn_api_server(state.clone(), shutdown.child_token()).await;
            let jwt = create_test_session_jwt(&migrator, &state, admin_uid, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();

            let (node_id, _tok) =
                create_test_node(&app_pool, ws, "s9-c1-node-01", RuntimeKind::BareMetal, false)
                    .await?;
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query("UPDATE nodes SET status = 'online', last_heartbeat_at = now() WHERE id = $1 AND workspace_id = $2")
                    .bind(node_id.as_uuid())
                    .bind(ws.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            // 1. Create rule with resolve_consecutive_cycles = 2, notify_on_resolve = true,
            //    primary webhook + PagerDuty, and escalation webhook + same PagerDuty routing_key.
            let pd_key = synthetic_pd_routing_key("c1");
            let (st_rule, rule_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt,
                ws,
                Some(json!({
                    "name": "Stage9 CPU AutoResolve",
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 80.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "resolve_consecutive_cycles": 2,
                    "notify_on_resolve": true,
                    "notify_channels": [
                        { "kind": "webhook", "url": format!("http://{cap_addr}/webhook") },
                        { "kind": "pagerduty", "routing_key": pd_key }
                    ],
                    "escalation_after_mins": 5,
                    "escalation_channels": [
                        { "kind": "webhook", "url": format!("http://{cap_addr}/esc-webhook") },
                        { "kind": "pagerduty", "routing_key": pd_key }
                    ]
                })),
            )
            .await;
            assert_eq!(st_rule, StatusCode::CREATED, "create rule: {rule_resp}");
            let rule_id_str = rule_resp["data"]["id"].as_str().unwrap().to_owned();
            let rule_id: RuleId = rule_id_str.parse().unwrap();
            assert_eq!(rule_resp["data"]["resolve_consecutive_cycles"].as_i64(), Some(2));
            assert_eq!(rule_resp["data"]["notify_on_resolve"].as_bool(), Some(true));
            assert_eq!(
                rule_resp["data"]["notify_channels"][1]["routing_key"].as_str(),
                Some("[CONFIGURED]")
            );
            assert!(
                !rule_resp.to_string().contains(&pd_key),
                "PagerDuty routing_key must never appear plaintext in API response"
            );

            // Verify raw PG row encrypts routing_key at rest (`enc:`)
            let raw_channels: sqlx::types::Json<Value> = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let v = sqlx::query_scalar(
                    "SELECT notify_channels FROM alert_rules WHERE id = $1 AND workspace_id = $2",
                )
                .bind(rule_id.as_uuid())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                v
            };
            assert!(
                !raw_channels.0.to_string().contains(&pd_key),
                "raw PG notify_channels must encrypt routing_key at rest"
            );
            assert!(
                raw_channels.0[1]["routing_key"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("enc:")
            );

            // PUT resubmitting [CONFIGURED] preserves encrypted routing_key
            let (st_put, put_resp) = req_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/alerts/rules/{rule_id}"),
                &jwt,
                ws,
                Some(json!({
                    "notify_channels": rule_resp["data"]["notify_channels"].clone()
                })),
            )
            .await;
            assert_eq!(st_put, StatusCode::OK, "PUT rule: {put_resp}");
            assert_eq!(
                put_resp["data"]["notify_channels"][1]["routing_key"].as_str(),
                Some("[CONFIGURED]")
            );

            // 2. Fire incident with breaching CPU samples -> PagerDuty `trigger` + webhook
            let t0 = Utc::now() - ChronoDuration::minutes(20);
            insert_cpu_samples(
                &app_pool,
                ws,
                node_id,
                &[
                    (t0 - ChronoDuration::seconds(50), 92.0),
                    (t0 - ChronoDuration::seconds(25), 95.0),
                    (t0, 96.5),
                ],
            )
            .await;

            let notifier = NotifierClient::new_for_test().with_pagerduty_events_api_url(pd_url.clone());
            let ev_fire = evaluate_workspace_alerts_at(&state, &notifier, ws, t0)
                .await
                .expect("eval fire");
            assert_eq!(ev_fire.incidents_opened, 1);
            assert_eq!(ev_fire.incidents_resolved, 0);

            let expected_fp = compute_incident_fingerprint(rule_id, Some(node_id), MetricKind::CpuPct);
            let pd_after_fire = sink.by_path("/pagerduty");
            assert_eq!(pd_after_fire.len(), 1);
            assert_eq!(pd_after_fire[0].body["event_action"].as_str(), Some("trigger"));
            assert_eq!(
                pd_after_fire[0].body["dedup_key"].as_str(),
                Some(expected_fp.as_str())
            );
            assert_eq!(
                pd_after_fire[0]
                    .headers
                    .get("content-type")
                    .map(String::as_str),
                Some("application/json")
            );
            assert_eq!(
                pd_after_fire[0].body["routing_key"].as_str(),
                Some(pd_key.as_str())
            );

            // Fetch incident via HTTP
            let (st_list, list_resp) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_list, StatusCode::OK);
            let inc_id = list_resp["data"][0]["id"].as_str().unwrap().to_owned();
            assert_eq!(list_resp["data"][0]["recovery_streak"].as_i64(), Some(0));
            assert_eq!(list_resp["data"][0]["auto_resolved"].as_bool(), Some(false));

            // 3. Escalate incident at t0 + 10m (while still breaching so escalation runs)
            let t_esc = t0 + ChronoDuration::minutes(10);
            insert_cpu_samples(
                &app_pool,
                ws,
                node_id,
                &[
                    (t_esc - ChronoDuration::seconds(45), 91.0),
                    (t_esc, 93.0),
                ],
            )
            .await;
            let ev_esc = evaluate_workspace_alerts_at(&state, &notifier, ws, t_esc)
                .await
                .expect("eval escalate");
            assert_eq!(ev_esc.incidents_escalated, 1);
            assert_eq!(sink.by_path("/esc-webhook").len(), 1);

            // 4. Healthy Cycle 1 -> streak = 1, still `open`
            let t_heal1 = t_esc + ChronoDuration::minutes(2);
            insert_cpu_samples(&app_pool, ws, node_id, &[(t_heal1, 28.0)]).await;
            let ev_h1 = evaluate_workspace_alerts_at(&state, &notifier, ws, t_heal1)
                .await
                .expect("eval heal 1");
            assert_eq!(ev_h1.incidents_resolved, 0);
            let (_, inc_h1) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents/{inc_id}"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(inc_h1["data"]["status"].as_str(), Some("open"));
            assert_eq!(inc_h1["data"]["recovery_streak"].as_i64(), Some(1));
            assert_eq!(inc_h1["data"]["auto_resolved"].as_bool(), Some(false));
            assert!(inc_h1["data"]["resolved_at"].is_null());

            // 5. Healthy Cycle 2 -> auto-resolved with duration_secs >= 0, resolved_value = 22.5,
            //    [RESOLVED] dispatched to primary + escalation webhooks & single deduped PagerDuty `resolve`!
            let t_heal2 = t_heal1 + ChronoDuration::seconds(20);
            insert_cpu_samples(&app_pool, ws, node_id, &[(t_heal2, 22.5)]).await;
            let pd_before_resolve = sink.by_path("/pagerduty").len();
            let ev_h2 = evaluate_workspace_alerts_at(&state, &notifier, ws, t_heal2)
                .await
                .expect("eval heal 2");
            assert_eq!(ev_h2.incidents_resolved, 1);

            let (_, inc_h2) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents/{inc_id}"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(inc_h2["data"]["status"].as_str(), Some("resolved"));
            assert_eq!(inc_h2["data"]["recovery_streak"].as_i64(), Some(2));
            assert_eq!(inc_h2["data"]["auto_resolved"].as_bool(), Some(true));
            assert_eq!(inc_h2["data"]["resolved_value"].as_f64(), Some(22.5));
            assert!(inc_h2["data"]["duration_secs"].as_i64().unwrap_or(-1) >= 700);
            assert!(!inc_h2["data"]["resolved_at"].is_null());

            let primary_wh = sink.by_path("/webhook");
            assert!(
                primary_wh
                    .iter()
                    .any(|e| e.body["event"].as_str() == Some("incident.resolved")
                        && e.body["auto_resolved"].as_bool() == Some(true)
                        && e.body["resolved_value"].as_f64() == Some(22.5)),
                "primary webhook must receive incident.resolved payload: {primary_wh:?}"
            );
            let esc_wh = sink.by_path("/esc-webhook");
            assert!(
                esc_wh
                    .iter()
                    .any(|e| e.body["event"].as_str() == Some("incident.resolved")),
                "escalation webhook must receive incident.resolved when escalated_at is set"
            );
            let pd_all = sink.by_path("/pagerduty");
            assert_eq!(
                pd_all.len(),
                pd_before_resolve + 1,
                "PagerDuty resolve must be deduplicated across primary + escalation channels sharing routing_key"
            );
            assert_eq!(pd_all.last().unwrap().body["event_action"].as_str(), Some("resolve"));
            assert_eq!(
                pd_all.last().unwrap().body["dedup_key"].as_str(),
                Some(expected_fp.as_str())
            );

            // 6. Manual Ack & Resolve emit PagerDuty `acknowledge` & `resolve` with dedup_key = fingerprint
            let t_manual = t_heal2 + ChronoDuration::minutes(3);
            insert_cpu_samples(
                &app_pool,
                ws,
                node_id,
                &[
                    (t_manual - ChronoDuration::seconds(45), 94.0),
                    (t_manual, 95.0),
                ],
            )
            .await;
            let ev_m = evaluate_workspace_alerts_at(&state, &notifier, ws, t_manual)
                .await
                .expect("eval manual open");
            assert_eq!(ev_m.incidents_opened, 1);

            let (_, open_list) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents?status=open"),
                &jwt,
                ws,
                None,
            )
            .await;
            let inc2_id = open_list["data"][0]["id"].as_str().unwrap().to_owned();

            let (st_ack, ack_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/incidents/{inc2_id}/ack"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_ack, StatusCode::OK, "ack incident: {ack_resp}");
            let pd_ack = sink.by_path("/pagerduty");
            assert_eq!(pd_ack.last().unwrap().body["event_action"].as_str(), Some("acknowledge"));
            assert_eq!(
                pd_ack.last().unwrap().body["dedup_key"].as_str(),
                Some(expected_fp.as_str())
            );

            let (st_res, res_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/incidents/{inc2_id}/resolve"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_res, StatusCode::OK, "resolve incident: {res_resp}");
            assert_eq!(res_resp["data"]["auto_resolved"].as_bool(), Some(false));
            assert!(res_resp["data"]["duration_secs"].as_i64().unwrap_or(-1) >= 0);
            let pd_res = sink.by_path("/pagerduty");
            assert_eq!(pd_res.last().unwrap().body["event_action"].as_str(), Some("resolve"));
            assert_eq!(
                pd_res.last().unwrap().body["dedup_key"].as_str(),
                Some(expected_fp.as_str())
            );

            // 6b. Auto-resolve with notify_on_resolve = false suppresses general webhook [RESOLVED]
            //     but STILL emits PagerDuty `resolve` so pages never remain stranded.
            let (st_upd_quiet, upd_quiet) = req_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/alerts/rules/{rule_id}"),
                &jwt,
                ws,
                Some(json!({
                    "resolve_consecutive_cycles": 1,
                    "notify_on_resolve": false
                })),
            )
            .await;
            assert_eq!(st_upd_quiet, StatusCode::OK, "toggle notify_on_resolve: {upd_quiet}");
            let t_quiet_open = t_manual + ChronoDuration::minutes(3);
            insert_cpu_samples(
                &app_pool,
                ws,
                node_id,
                &[
                    (t_quiet_open - ChronoDuration::seconds(45), 95.0),
                    (t_quiet_open, 96.0),
                ],
            )
            .await;
            let ev_qo = evaluate_workspace_alerts_at(&state, &notifier, ws, t_quiet_open)
                .await
                .expect("eval quiet open");
            assert_eq!(ev_qo.incidents_opened, 1);

            let wh_resolved_before = sink
                .by_path("/webhook")
                .into_iter()
                .filter(|e| e.body["event"].as_str() == Some("incident.resolved"))
                .count();
            let pd_before_quiet_res = sink.by_path("/pagerduty").len();
            let t_quiet_heal = t_quiet_open + ChronoDuration::minutes(2);
            insert_cpu_samples(&app_pool, ws, node_id, &[(t_quiet_heal, 15.0)]).await;
            let ev_qh = evaluate_workspace_alerts_at(&state, &notifier, ws, t_quiet_heal)
                .await
                .expect("eval quiet auto-resolve");
            assert_eq!(ev_qh.incidents_resolved, 1);
            let wh_resolved_after = sink
                .by_path("/webhook")
                .into_iter()
                .filter(|e| e.body["event"].as_str() == Some("incident.resolved"))
                .count();
            assert_eq!(
                wh_resolved_after, wh_resolved_before,
                "notify_on_resolve=false must suppress general webhook [RESOLVED]"
            );
            let pd_after_quiet = sink.by_path("/pagerduty");
            assert_eq!(
                pd_after_quiet.len(),
                pd_before_quiet_res + 1,
                "notify_on_resolve=false must STILL emit PagerDuty resolve"
            );
            assert_eq!(
                pd_after_quiet.last().unwrap().body["event_action"].as_str(),
                Some("resolve")
            );
            assert_eq!(
                pd_after_quiet.last().unwrap().body["dedup_key"].as_str(),
                Some(expected_fp.as_str())
            );

            // 7. Rich Slack & Discord live loopback cards + InStreamRedactor secret scrubbing
            let synth_leak = format!(
                "{}{}",
                concat!("ghp_", "Stage9TestSecretToken"),
                "0123456789abcdef"
            );
            let ws_settings_cards = json!({
                "slack_webhook_url": format!("http://{cap_addr}/slack"),
                "discord_webhook_url": format!("http://{cap_addr}/discord"),
            });
            let inc_card_id = IncidentId::new_v4();
            let fired_summary = format!("Observed leak candidate {synth_leak} during spike");
            let card_notifs = vec![
                PendingNotification::Slack {
                    webhook_url: SecretString::from(format!("http://{cap_addr}/slack")),
                    payload: build_slack_rich_payload(
                        AlertSeverity::Critical,
                        IncidentNotificationKind::Fired,
                        "CPU High on s9-c1-node-01",
                        &fired_summary,
                        Some("s9-c1-node-01"),
                        Some("cpu_pct"),
                        Some(96.5),
                        inc_card_id,
                    ),
                },
                PendingNotification::Discord {
                    webhook_url: SecretString::from(format!("http://{cap_addr}/discord")),
                    payload: build_discord_rich_payload(
                        AlertSeverity::Critical,
                        IncidentNotificationKind::Fired,
                        "CPU High on s9-c1-node-01",
                        &fired_summary,
                        Some("s9-c1-node-01"),
                        Some("cpu_pct"),
                        Some(96.5),
                        t_manual,
                    ),
                },
            ];
            let card_resolved = build_incident_resolved_notifications(
                ws,
                IncidentId::new_v4(),
                Some(rule_id),
                Some(node_id),
                &expected_fp,
                AlertSeverity::Critical,
                "CPU High on s9-c1-node-01",
                &format!("Recovered safely without {synth_leak}"),
                &json!(["slack", "discord"]),
                None,
                &ws_settings_cards,
                t0,
                t_heal2,
                true,
                Some(22.5),
                Some(740),
                IncidentRichMeta {
                    target: Some("s9-c1-node-01"),
                    metric: Some("cpu_pct"),
                    observed_value: Some(22.5),
                },
            );
            let card_report = notifier
                .dispatch_pending(card_notifs.into_iter().chain(card_resolved).collect())
                .await;
            assert_eq!(card_report.sent, 4);
            assert_eq!(card_report.failed, 0);

            let slack_evts = sink.by_path("/slack");
            assert_eq!(slack_evts.len(), 2);
            assert_eq!(slack_evts[0].body["attachments"][0]["color"].as_str(), Some("#dc2626"));
            assert_eq!(slack_evts[1].body["attachments"][0]["color"].as_str(), Some("#16a34a"));
            assert!(
                slack_evts[1].body["attachments"][0]["blocks"].is_array()
                    && !slack_evts[0].body.to_string().contains(&synth_leak)
                    && !slack_evts[1].body.to_string().contains(&synth_leak),
                "Slack rich blocks must scrub secret patterns"
            );

            let discord_evts = sink.by_path("/discord");
            assert_eq!(discord_evts.len(), 2);
            assert_eq!(discord_evts[0].body["embeds"][0]["color"].as_u64(), Some(0x00dc_2626));
            assert_eq!(discord_evts[1].body["embeds"][0]["color"].as_u64(), Some(0x0016_a34a));
            assert!(
                discord_evts[1].body["embeds"][0]["fields"].is_array()
                    && !discord_evts[0].body.to_string().contains(&synth_leak)
                    && !discord_evts[1].body.to_string().contains(&synth_leak),
                "Discord rich embeds must scrub secret patterns"
            );

            // 8. Scheduled cron maintenance window creation & FOR UPDATE SKIP LOCKED advancement
            let (st_mw, mw_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt,
                ws,
                Some(json!({
                    "name": "Nightly Cron Window",
                    "scope_kind": "workspace",
                    "reason": "OS patching",
                    "source_kind": "scheduled",
                    "cron_expr": "*/5 * * * *",
                    "duration_secs": 600
                })),
            )
            .await;
            assert_eq!(st_mw, StatusCode::CREATED, "create scheduled window: {mw_resp}");
            let mw_id = Uuid::parse_str(mw_resp["data"]["id"].as_str().unwrap()).unwrap();
            assert!(!mw_resp["data"]["next_run_at"].is_null());

            let fire_due = Utc::now() - ChronoDuration::minutes(2);
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE alert_maintenance_windows \
                     SET starts_at = $3 - INTERVAL '2 hours', \
                         ends_at = $3 - INTERVAL '1 hour', \
                         next_run_at = $3 \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(mw_id)
                .bind(ws.as_uuid())
                .bind(fire_due)
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let now_advance = Utc::now();
            let _ = evaluate_workspace_alerts_at(&state, &notifier, ws, now_advance)
                .await
                .expect("advance scheduled maintenance window");

            let (adv_start, adv_end, adv_next): (DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>) = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let row = sqlx::query_as(
                    "SELECT starts_at, ends_at, next_run_at FROM alert_maintenance_windows \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(mw_id)
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                row
            };
            assert!(adv_start <= now_advance && adv_end > now_advance);
            assert!(adv_next.is_some_and(|n| n > now_advance));

            shutdown.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), api_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), cap_task).await;
            Ok(())
        },
        || cleanup_stage9_workspaces(migrator.clone(), vec![ws], vec![admin_uid]),
    )
    .await;
}

#[tokio::test]
async fn stage9_c1_deep_uptime_probes_headers_body_tls_and_sample_cap_pg16() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let suffix = Uuid::new_v4().simple().to_string();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                &format!("s9-up-{suffix}"),
                Some((admin_uid, &format!("s9-up-{suffix}@example.com"))),
            )
            .await?;

            let shutdown = CancellationToken::new();
            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (base, api_task) = spawn_api_server(state.clone(), shutdown.child_token()).await;
            let jwt = create_test_session_jwt(&migrator, &state, admin_uid, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();

            // 1. Create probe via HTTP with encrypted custom headers, expected_body_contains & tls_warn_days
            let secret_hdr_val = format!("{}{suffix}", concat!("Bearer_up_", "secret_"));
            let (st_create, created) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/uptime-probes"),
                &jwt,
                ws,
                Some(json!({
                    "name": "Deep Health Probe",
                    "url": "https://probe.example.com/healthz",
                    "method": "GET",
                    "expected_status": 200,
                    "interval_secs": 30,
                    "timeout_ms": 5000,
                    "expected_body_contains": "SERVICE_OK_READY",
                    "request_headers": {
                        "X-Probe-Auth": secret_hdr_val
                    },
                    "tls_warn_days": 14
                })),
            )
            .await;
            assert_eq!(st_create, StatusCode::CREATED, "create probe: {created}");
            let probe_id = Uuid::parse_str(created["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(
                created["data"]["expected_body_contains"].as_str(),
                Some("SERVICE_OK_READY")
            );
            assert_eq!(created["data"]["tls_warn_days"].as_i64(), Some(14));
            assert_eq!(
                created["data"]["request_header_names"],
                json!(["X-Probe-Auth"])
            );
            assert!(
                !created.to_string().contains(&secret_hdr_val),
                "POST uptime probe response must NEVER return secret header values"
            );

            // Verify ciphertext & key_version in PG16
            let (ct_opt, kv_opt): (Option<Vec<u8>>, Option<i16>) = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let row = sqlx::query_as(
                    "SELECT request_headers_ciphertext, request_headers_key_version \
                     FROM http_uptime_probes WHERE id = $1 AND workspace_id = $2",
                )
                .bind(probe_id)
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                row
            };
            let ct = ct_opt.expect("request_headers_ciphertext must be populated");
            assert!(kv_opt.unwrap_or(0) >= 1);
            assert!(
                !String::from_utf8_lossy(&ct).contains(&secret_hdr_val),
                "request_headers_ciphertext must not store plaintext"
            );

            // GET list never exposes secret header value
            let (st_get, list_resp) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/uptime-probes"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_get, StatusCode::OK);
            assert!(!list_resp.to_string().contains(&secret_hdr_val));

            // 2. Spin up real loopback HTTP target to verify decrypted header delivery,
            //    body assertion, 64 KiB cap, and 30-sample JSONB cap through real PG poller!
            let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen_for_route = seen_auth.clone();
            let target_app = Router::new()
                .route(
                    "/ok",
                    get(move |headers: HeaderMap| {
                        let seen = seen_for_route.clone();
                        async move {
                            if let Some(v) = headers.get("x-probe-auth").and_then(|v| v.to_str().ok()) {
                                seen.lock().unwrap().push(v.to_owned());
                            }
                            (StatusCode::OK, "status: SERVICE_OK_READY")
                        }
                    }),
                )
                .route("/miss", get(|| async { (StatusCode::OK, "status: DEGRADED") }))
                .route(
                    "/oversized",
                    get(|| async {
                        let mut body = vec![b'A'; MAX_UPTIME_BODY_SCAN_BYTES + 256];
                        body.extend_from_slice(b"NEEDLE_PAST_64K");
                        (StatusCode::OK, body)
                    }),
                );
            let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target_listener.local_addr().unwrap();
            let target_shutdown = shutdown.child_token();
            let target_task = tokio::spawn(async move {
                let _ = axum::serve(target_listener, target_app)
                    .with_graceful_shutdown(async move { target_shutdown.cancelled().await })
                    .await;
            });

            // Point probe at loopback /ok in PG and execute 35 real poll cycles
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE http_uptime_probes SET url = $3 WHERE id = $1 AND workspace_id = $2",
                )
                .bind(probe_id)
                .bind(ws.as_uuid())
                .bind(format!("http://{target_addr}/ok"))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            for _ in 0..35 {
                {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    sqlx::query(
                        "UPDATE http_uptime_probes SET last_checked_at = NULL WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(probe_id)
                    .bind(ws.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                }
                let polled = poll_workspace_due_probes_allowing_loopback_for_test(&state, ws)
                    .await
                    .expect("poll loopback probe");
                assert_eq!(polled, 1);
            }

            let captured_headers = seen_auth.lock().unwrap().clone();
            assert_eq!(captured_headers.len(), 35);
            assert!(
                captured_headers.iter().all(|v| v == &secret_hdr_val),
                "decrypted custom header must be sent on every poll"
            );

            let (_, after_polls) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/uptime-probes"),
                &jwt,
                ws,
                None,
            )
            .await;
            let dto = &after_polls["data"][0];
            assert_eq!(dto["last_ok"].as_bool(), Some(true));
            assert_eq!(dto["last_status_code"].as_i64(), Some(200));
            let samples = dto["recent_samples"].as_array().unwrap();
            assert_eq!(
                samples.len(),
                30,
                "recent_samples_json must be strictly capped at 30 entries after 35 polls"
            );
            assert_eq!(samples[29]["ok"].as_bool(), Some(true));
            assert_eq!(samples[29]["status_code"].as_i64(), Some(200));

            // 3. Body mismatch & 64 KiB body scan cap via real loopback target
            let miss_out = execute_http_probe_deep_allowing_loopback_for_test(
                &format!("http://{target_addr}/miss"),
                HttpProbeMethod::Get,
                200,
                3_000,
                &[],
                &UptimeProbeOptions {
                    expected_body_contains: Some("SERVICE_OK_READY".to_owned()),
                    ..Default::default()
                },
            )
            .await;
            assert!(!miss_out.ok);
            assert_eq!(miss_out.failure_kind, Some(UptimeFailureKind::BodyMismatch));

            let cap_out = execute_http_probe_deep_allowing_loopback_for_test(
                &format!("http://{target_addr}/oversized"),
                HttpProbeMethod::Get,
                200,
                3_000,
                &[],
                &UptimeProbeOptions {
                    expected_body_contains: Some("NEEDLE_PAST_64K".to_owned()),
                    ..Default::default()
                },
            )
            .await;
            assert!(!cap_out.ok);
            assert_eq!(cap_out.failure_kind, Some(UptimeFailureKind::BodyMismatch));

            // 4. Real ephemeral X.509 cert expiry parsing (`rcgen` -> `x509-parser`)
            let short_cert = common::pki::generate_ca_cert("short.example.com", 5).unwrap();
            let long_cert = common::pki::generate_ca_cert("long.example.com", 60).unwrap();
            let short_days =
                compute_tls_expiry_days_from_der(&pem_to_der(&short_cert.cert_pem), Utc::now())
                    .unwrap();
            let long_days =
                compute_tls_expiry_days_from_der(&pem_to_der(&long_cert.cert_pem), Utc::now())
                    .unwrap();
            assert!((4..=5).contains(&short_days), "short_days={short_days}");
            assert!((58..=60).contains(&long_days), "long_days={long_days}");

            // Build ephemeral CA + 6-day leaf cert unconditionally so `rcgen` signing compiles & runs everywhere
            let (ca_der, leaf_der_bytes, leaf_key_der_bytes) =
                build_ephemeral_https_leaf_fixture(6);
            assert!(!ca_der.is_empty() && !leaf_key_der_bytes.is_empty());
            let leaf_days = compute_tls_expiry_days_from_der(&leaf_der_bytes, Utc::now()).unwrap();
            assert!((4..=6).contains(&leaf_days), "leaf_days={leaf_days}");

            // On non-windows-gnu targets (rustls enabled), also exercise a real loopback HTTPS TLS server!
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            {
                use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                let leaf_der = CertificateDer::from(leaf_der_bytes);
                let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der_bytes));
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![leaf_der], leaf_key)
                    .unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
                let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let tls_addr = tls_listener.local_addr().unwrap();
                let tls_shutdown = shutdown.child_token();
                let tls_shutdown_task = tls_shutdown.clone();
                let tls_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            () = tls_shutdown_task.cancelled() => break,
                            Ok((stream, _)) = tls_listener.accept() => {
                                let acc = acceptor.clone();
                                tokio::spawn(async move {
                                    if let Ok(mut s) = acc.accept(stream).await {
                                        let mut buf = [0u8; 1024];
                                        let _ = s.read(&mut buf).await;
                                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nTLS_GOOD").await;
                                        let _ = s.shutdown().await;
                                    }
                                });
                            }
                        }
                    }
                });

                let tls_warn_out = execute_http_probe_deep_allowing_loopback_for_test(
                    &format!("https://127.0.0.1:{}/health", tls_addr.port()),
                    HttpProbeMethod::Get,
                    200,
                    5_000,
                    &[],
                    &UptimeProbeOptions {
                        expected_body_contains: Some("TLS_GOOD".to_owned()),
                        tls_warn_days: 14,
                        custom_test_root_der: Some(ca_der),
                        ..Default::default()
                    },
                )
                .await;
                assert!(!tls_warn_out.ok, "6-day cert must fail tls_warn_days=14");
                assert_eq!(tls_warn_out.failure_kind, Some(UptimeFailureKind::TlsExpiry));
                assert!(
                    tls_warn_out
                        .tls_expiry_days
                        .is_some_and(|d| (4..=6).contains(&d)),
                    "tls_expiry_days={:?}",
                    tls_warn_out.tls_expiry_days
                );
                tls_shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), tls_task).await;
            }

            shutdown.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), target_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), api_task).await;
            Ok(())
        },
        || cleanup_stage9_workspaces(migrator.clone(), vec![ws], vec![admin_uid]),
    )
    .await;
}

#[tokio::test]
async fn stage9_c2_rls_maintenance_suppression_missing_telemetry_smuggling_and_iam_pg16() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let limited_uid = UserId::new_v4();
    let cluster_scoped_uid = UserId::new_v4();
    let ns_scoped_uid = UserId::new_v4();
    let deny_scoped_uid = UserId::new_v4();
    let suffix = Uuid::new_v4().simple().to_string();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws_a,
                &format!("s9-c2a-{suffix}"),
                Some((admin_a, &format!("s9-c2a-{suffix}@example.com"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator,
                ws_b,
                &format!("s9-c2b-{suffix}"),
                Some((admin_b, &format!("s9-c2b-{suffix}@example.com"))),
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                limited_uid,
                &format!("s9-c2lim-{suffix}@example.com"),
                "viewer",
            )
            .await?;

            // Enable custom_policy_only = TRUE on limited_uid (zero capabilities initially)
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = TRUE \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(limited_uid.as_uuid())
            .execute(&migrator)
            .await
            .unwrap();

            let shutdown = CancellationToken::new();
            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (base, api_task) = spawn_api_server(state.clone(), shutdown.child_token()).await;
            let jwt_a = create_test_session_jwt(&migrator, &state, admin_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator, &state, admin_b, ws_b, false).await?;
            let jwt_lim =
                create_test_session_jwt(&migrator, &state, limited_uid, ws_a, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();

            let (node1, _) = create_test_node(
                &app_pool,
                ws_a,
                "s9-c2-node-1",
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (node2, _) = create_test_node(
                &app_pool,
                ws_a,
                "s9-c2-node-2",
                RuntimeKind::BareMetal,
                false,
            )
            .await?;

            // 1. Adversarial HTTP rejections: auto_deploy / auto_drain rejected via HTTP (400)
            for auto_src in ["auto_deploy", "auto_drain"] {
                let (st_auto, body) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/maintenance-windows"),
                    &jwt_a,
                    ws_a,
                    Some(json!({
                        "name": "Forged Auto Window",
                        "scope_kind": "workspace",
                        "source_kind": auto_src,
                        "duration_secs": 300
                    })),
                )
                .await;
                assert_eq!(
                    st_auto,
                    StatusCode::BAD_REQUEST,
                    "auto source {auto_src}: {body}"
                );
            }

            // 2. Forbidden smuggling headers rejected on uptime probe create (400)
            for forbidden in [
                "Host",
                "Transfer-Encoding",
                "Content-Length",
                "Connection",
                "Proxy-Authorization",
            ] {
                let (st_hdr, body) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/uptime-probes"),
                    &jwt_a,
                    ws_a,
                    Some(json!({
                        "name": "Smuggle Probe",
                        "url": "https://probe.example.com/ok",
                        "request_headers": { forbidden: "evil-val" }
                    })),
                )
                .await;
                assert_eq!(
                    st_hdr,
                    StatusCode::BAD_REQUEST,
                    "header {forbidden}: {body}"
                );
            }

            // 3. custom_policy_only user without AlertsWrite -> 403 on maintenance window create
            let (st_403, _) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_lim,
                ws_a,
                Some(json!({
                    "name": "Denied Window",
                    "scope_kind": "node",
                    "scope_target_id": node1.as_uuid(),
                    "duration_secs": 600
                })),
            )
            .await;
            assert_eq!(st_403, StatusCode::FORBIDDEN);

            // Grant scoped AlertsWrite strictly on node1 -> allows node1 (201), denies node2 (403)
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, effect, resource_kind, resource_id, capability) \
                     VALUES ($1, $2, 'allow', 'node', $3, 'alerts:write')",
                )
                .bind(ws_a.as_uuid())
                .bind(limited_uid.as_uuid())
                .bind(node1.to_string())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let (st_n2_403, _) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_lim,
                ws_a,
                Some(json!({
                    "name": "Wrong Node Window",
                    "scope_kind": "node",
                    "scope_target_id": node2.as_uuid(),
                    "duration_secs": 600
                })),
            )
            .await;
            assert_eq!(st_n2_403, StatusCode::FORBIDDEN);

            let t0 = Utc::now() - ChronoDuration::minutes(10);
            let (st_n1_201, mw_n1) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_lim,
                ws_a,
                Some(json!({
                    "name": "Node 1 Maintenance",
                    "scope_kind": "node",
                    "scope_target_id": node1.as_uuid(),
                    "starts_at": t0 - ChronoDuration::minutes(5),
                    "ends_at": Utc::now() + ChronoDuration::hours(1)
                })),
            )
            .await;
            assert_eq!(
                st_n1_201,
                StatusCode::CREATED,
                "scoped node1 create: {mw_n1}"
            );
            let mw_n1_id = mw_n1["data"]["id"].as_str().unwrap().to_owned();

            // 4. Cross-tenant FORCE-RLS isolation on alert_maintenance_windows
            let (st_b_list, b_list) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_b,
                ws_b,
                None,
            )
            .await;
            assert_eq!(st_b_list, StatusCode::OK);
            assert_eq!(b_list["data"].as_array().unwrap().len(), 0);
            let (st_b_del, _) = req_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/alerts/maintenance-windows/{mw_n1_id}"),
                &jwt_b,
                ws_b,
                None,
            )
            .await;
            assert_eq!(st_b_del, StatusCode::NOT_FOUND);

            let direct_b_count: i64 = {
                let mut tx = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
                let c = sqlx::query_scalar("SELECT COUNT(*) FROM alert_maintenance_windows")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                c
            };
            assert_eq!(
                direct_b_count, 0,
                "app_user FORCE-RLS must hide Workspace A windows"
            );

            // 5. Active window suppresses alert open on node1 while node2 fires normally
            let (st_r, r_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "name": "C2 CPU Rule",
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 80.0,
                    "window_secs": 60,
                    "severity": "warning",
                    "resolve_consecutive_cycles": 2,
                    "notify_on_resolve": false
                })),
            )
            .await;
            assert_eq!(st_r, StatusCode::CREATED, "create rule: {r_resp}");

            insert_cpu_samples(
                &app_pool,
                ws_a,
                node1,
                &[(t0 - ChronoDuration::seconds(45), 95.0), (t0, 96.0)],
            )
            .await;
            insert_cpu_samples(
                &app_pool,
                ws_a,
                node2,
                &[(t0 - ChronoDuration::seconds(45), 95.0), (t0, 96.0)],
            )
            .await;

            let notifier = NotifierClient::new_for_test();
            let ev1 = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t0)
                .await
                .expect("eval suppressed node1");
            assert_eq!(
                ev1.incidents_opened, 1,
                "only node2 should open while node1 is in maintenance"
            );

            // Cancel node1 window -> node1 now opens incident
            let (st_cancel, _) = req_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/alerts/maintenance-windows/{mw_n1_id}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(st_cancel, StatusCode::OK);
            let ev2 = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t0)
                .await
                .expect("eval after cancel");
            assert_eq!(ev2.incidents_opened, 1);

            // Give node1 1 healthy cycle -> recovery_streak = 1 (still open)
            let t1 = t0 + ChronoDuration::minutes(2);
            insert_cpu_samples(&app_pool, ws_a, node1, &[(t1, 20.0)]).await;
            let _ = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t1)
                .await
                .expect("eval node1 streak 1");

            // Re-enable maintenance on node1 and evaluate with healthy + breaching samples -> streak MUST freeze at 1!
            let (st_mw2, _) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "name": "Freeze Streak Window",
                    "scope_kind": "node",
                    "scope_target_id": node1.as_uuid(),
                    "starts_at": t1 - ChronoDuration::seconds(10),
                    "ends_at": t1 + ChronoDuration::minutes(30)
                })),
            )
            .await;
            assert_eq!(st_mw2, StatusCode::CREATED);

            let t2 = t1 + ChronoDuration::seconds(20);
            insert_cpu_samples(&app_pool, ws_a, node1, &[(t2, 15.0)]).await;
            let ev_frozen_healthy = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t2)
                .await
                .expect("eval frozen healthy");
            assert_eq!(ev_frozen_healthy.incidents_resolved, 0);

            let t3 = t2 + ChronoDuration::minutes(2);
            insert_cpu_samples(
                &app_pool,
                ws_a,
                node1,
                &[(t3 - ChronoDuration::seconds(45), 99.0), (t3, 99.0)],
            )
            .await;
            let _ = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t3)
                .await
                .expect("eval frozen breaching");

            let (_, n1_inc) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents?node_id={node1}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(n1_inc["data"][0]["status"].as_str(), Some("open"));
            assert_eq!(
                n1_inc["data"][0]["recovery_streak"].as_i64(),
                Some(1),
                "active maintenance window must freeze recovery_streak at 1"
            );

            // 6. Missing telemetry on node2 MUST NOT auto-resolve open incident!
            //    (node2 has ZERO samples in [t3 - 60s, t3] or [t4 - 60s, t4])
            let t4 = t3 + ChronoDuration::minutes(2);
            let ev_missing = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t4)
                .await
                .expect("eval missing telemetry");
            assert_eq!(ev_missing.incidents_resolved, 0);

            let (_, n2_inc) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents?node_id={node2}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(n2_inc["data"][0]["status"].as_str(), Some("open"));
            assert_eq!(
                n2_inc["data"][0]["recovery_streak"].as_i64(),
                Some(0),
                "missing telemetry must never increment recovery_streak or auto-resolve"
            );

            // 7. PATCH uptime probe rejects `[CONFIGURED]` sentinel value in request_headers (400)
            let (st_up_ok, up_ok) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/uptime-probes"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "name": "Sentinel Guard Probe",
                    "url": "https://probe.example.com/sentinel",
                    "request_headers": { "X-Probe-Auth": "real-token-v1" }
                })),
            )
            .await;
            assert_eq!(st_up_ok, StatusCode::CREATED, "create probe: {up_ok}");
            let sentinel_probe_id = up_ok["data"]["id"].as_str().unwrap();
            let (st_sentinel, _) = req_json(
                &client,
                Method::PATCH,
                &format!("{base}/api/v1/alerts/uptime-probes/{sentinel_probe_id}"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "request_headers": { "X-Probe-Auth": "[CONFIGURED]" }
                })),
            )
            .await;
            assert_eq!(
                st_sentinel,
                StatusCode::BAD_REQUEST,
                "PATCH must reject '[CONFIGURED]' sentinel as request_headers value"
            );

            // 8. Scoped IAM anti-laundering on maintenance windows (allowed_cluster_ids,
            //    allowed_namespaces, explicit scoped Deny) for both POST and GET list
            let cluster_a = Uuid::new_v4();
            let cluster_b = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                for (cid, cname) in [(cluster_a, "s9-cluster-a"), (cluster_b, "s9-cluster-b")] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind, status) \
                         VALUES ($1, $2, $3, 'docker_swarm', 'healthy')",
                    )
                    .bind(cid)
                    .bind(ws_a.as_uuid())
                    .bind(cname)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2 AND workspace_id = $3")
                    .bind(cluster_a)
                    .bind(node1.as_uuid())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2 AND workspace_id = $3")
                    .bind(cluster_b)
                    .bind(node2.as_uuid())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            setup_user_and_member(
                &migrator,
                ws_a,
                cluster_scoped_uid,
                &format!("s9-c2cl-{suffix}@example.com"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                ns_scoped_uid,
                &format!("s9-c2ns-{suffix}@example.com"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator,
                ws_a,
                deny_scoped_uid,
                &format!("s9-c2dn-{suffix}@example.com"),
                "operator",
            )
            .await?;

            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $3 \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(cluster_scoped_uid.as_uuid())
            .bind(vec![cluster_a])
            .execute(&migrator)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE workspace_members SET allowed_namespaces = $3 \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(ns_scoped_uid.as_uuid())
            .bind(vec!["team-a".to_owned()])
            .execute(&migrator)
            .await
            .unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                for cap in ["alerts:read", "alerts:write"] {
                    sqlx::query(
                        "INSERT INTO iam_resource_grants \
                         (workspace_id, user_id, effect, resource_kind, resource_id, capability) \
                         VALUES ($1, $2, 'deny', 'node', $3, $4)",
                    )
                    .bind(ws_a.as_uuid())
                    .bind(deny_scoped_uid.as_uuid())
                    .bind(node1.to_string())
                    .bind(cap)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }

            let jwt_cl =
                create_test_session_jwt(&migrator, &state, cluster_scoped_uid, ws_a, false)
                    .await?;
            let jwt_ns =
                create_test_session_jwt(&migrator, &state, ns_scoped_uid, ws_a, false).await?;
            let jwt_dn =
                create_test_session_jwt(&migrator, &state, deny_scoped_uid, ws_a, false).await?;

            let fut_start = Utc::now() + ChronoDuration::hours(6);
            let fut_end = fut_start + ChronoDuration::hours(1);
            let create_future_mw = |name: &str, scope_kind: &str, target: Option<Uuid>| {
                let mut payload = json!({
                    "name": name,
                    "scope_kind": scope_kind,
                    "starts_at": fut_start,
                    "ends_at": fut_end
                });
                if let Some(tid) = target {
                    payload["scope_target_id"] = json!(tid);
                }
                payload
            };
            let (_, r_ws) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("IAM WS", "workspace", None)),
            )
            .await;
            let (_, r_ca) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("IAM CA", "cluster", Some(cluster_a))),
            )
            .await;
            let (_, r_cb) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("IAM CB", "cluster", Some(cluster_b))),
            )
            .await;
            let (_, r_n1) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("IAM N1", "node", Some(node1.as_uuid()))),
            )
            .await;
            let (_, r_n2) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("IAM N2", "node", Some(node2.as_uuid()))),
            )
            .await;
            let id_ws = r_ws["data"]["id"].as_str().unwrap().to_owned();
            let id_ca = r_ca["data"]["id"].as_str().unwrap().to_owned();
            let id_cb = r_cb["data"]["id"].as_str().unwrap().to_owned();
            let id_n1 = r_n1["data"]["id"].as_str().unwrap().to_owned();
            let id_n2 = r_n2["data"]["id"].as_str().unwrap().to_owned();

            // Cluster-scoped operator (`allowed_cluster_ids = [cluster_a]`):
            for (lbl, body) in [
                ("workspace", create_future_mw("CL WS", "workspace", None)),
                ("cluster_b", create_future_mw("CL CB", "cluster", Some(cluster_b))),
                ("node2", create_future_mw("CL N2", "node", Some(node2.as_uuid()))),
            ] {
                let (st, _) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/maintenance-windows"),
                    &jwt_cl,
                    ws_a,
                    Some(body),
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "cluster-scoped POST {lbl} must be 403");
            }
            let (st_cl_ok, _) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_cl,
                ws_a,
                Some(create_future_mw("CL CA OK", "cluster", Some(cluster_a))),
            )
            .await;
            assert_eq!(st_cl_ok, StatusCode::CREATED);
            let (_, cl_list) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_cl,
                ws_a,
                None,
            )
            .await;
            let cl_ids: Vec<&str> = cl_list["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v["id"].as_str())
                .collect();
            assert!(cl_ids.contains(&id_ca.as_str()) && cl_ids.contains(&id_n1.as_str()));
            assert!(
                !cl_ids.contains(&id_ws.as_str())
                    && !cl_ids.contains(&id_cb.as_str())
                    && !cl_ids.contains(&id_n2.as_str()),
                "cluster-scoped GET must hide workspace/cluster_b/node2 windows: {cl_ids:?}"
            );

            // Namespace-scoped operator (`allowed_namespaces = ['team-a']`):
            for (lbl, body) in [
                ("workspace", create_future_mw("NS WS", "workspace", None)),
                ("cluster_a", create_future_mw("NS CA", "cluster", Some(cluster_a))),
            ] {
                let (st, _) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/maintenance-windows"),
                    &jwt_ns,
                    ws_a,
                    Some(body),
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "ns-scoped POST {lbl} must be 403");
            }
            let (_, ns_list) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_ns,
                ws_a,
                None,
            )
            .await;
            let ns_ids: Vec<&str> = ns_list["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v["id"].as_str())
                .collect();
            assert!(
                !ns_ids.contains(&id_ws.as_str())
                    && !ns_ids.contains(&id_ca.as_str())
                    && !ns_ids.contains(&id_cb.as_str()),
                "ns-scoped GET must hide workspace & cluster windows: {ns_ids:?}"
            );

            // Explicit Deny on node1 blocks Workspace, Cluster, and node1 while permitting node2:
            for (lbl, body) in [
                ("workspace", create_future_mw("DN WS", "workspace", None)),
                ("cluster_a", create_future_mw("DN CA", "cluster", Some(cluster_a))),
                ("node1", create_future_mw("DN N1", "node", Some(node1.as_uuid()))),
            ] {
                let (st, _) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/maintenance-windows"),
                    &jwt_dn,
                    ws_a,
                    Some(body),
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "node-deny POST {lbl} must be 403");
            }
            let (st_dn_n2, _) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_dn,
                ws_a,
                Some(create_future_mw("DN N2 OK", "node", Some(node2.as_uuid()))),
            )
            .await;
            assert_eq!(st_dn_n2, StatusCode::CREATED);
            let (_, dn_list) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_dn,
                ws_a,
                None,
            )
            .await;
            let dn_ids: Vec<&str> = dn_list["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v["id"].as_str())
                .collect();
            assert!(dn_ids.contains(&id_n2.as_str()));
            assert!(
                !dn_ids.contains(&id_ws.as_str())
                    && !dn_ids.contains(&id_ca.as_str())
                    && !dn_ids.contains(&id_n1.as_str()),
                "node-deny GET must hide workspace/cluster/denied-node windows: {dn_ids:?}"
            );

            // 9. Orphaned maintenance window (target node deleted) remains deletable by Admin
            //    while cluster-restricted members fail closed with 403.
            let (orphan_node, _) = create_test_node(
                &app_pool,
                ws_a,
                "s9-c2-orphan-node",
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (st_or_cr, or_cr) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(create_future_mw("Orphan Node MW", "node", Some(orphan_node.as_uuid()))),
            )
            .await;
            assert_eq!(st_or_cr, StatusCode::CREATED);
            let orphan_mw_id = or_cr["data"]["id"].as_str().unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query("DELETE FROM nodes WHERE id = $1 AND workspace_id = $2")
                    .bind(orphan_node.as_uuid())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }
            let (st_or_cl_del, _) = req_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/alerts/maintenance-windows/{orphan_mw_id}"),
                &jwt_cl,
                ws_a,
                None,
            )
            .await;
            assert_eq!(
                st_or_cl_del,
                StatusCode::FORBIDDEN,
                "cluster-scoped member must fail closed deleting orphaned node window"
            );
            let (st_or_adm_del, or_adm_del) = req_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/alerts/maintenance-windows/{orphan_mw_id}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(
                st_or_adm_del,
                StatusCode::OK,
                "admin must be able to cancel orphaned node window: {or_adm_del}"
            );
            assert!(!or_adm_del["data"]["cancelled_at"].is_null());

            // 10. Stage-2 escalation is suppressed during an active maintenance window and fires once cancelled
            let (st_esc_rule, esc_rule_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "name": "C2 Stage-2 Escalation Suppression Rule",
                    "metric_name": "mem_pct",
                    "operator": "gt",
                    "threshold": 95.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "escalation_after_mins": 5,
                    "escalation_channels": ["webhook"]
                })),
            )
            .await;
            assert_eq!(st_esc_rule, StatusCode::CREATED, "create esc rule: {esc_rule_resp}");
            let esc_rule_id: RuleId = esc_rule_resp["data"]["id"].as_str().unwrap().parse().unwrap();
            let t5 = t4 + ChronoDuration::minutes(2);
            let esc_inc_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, $3, $4, $5, 'critical', 'open', 'Stage2 Esc Test', 'waiting', $6)",
                )
                .bind(esc_inc_id)
                .bind(ws_a.as_uuid())
                .bind(esc_rule_id.as_uuid())
                .bind(node2.as_uuid())
                .bind(compute_incident_fingerprint(esc_rule_id, Some(node2), MetricKind::MemPct))
                .bind(t5 - ChronoDuration::minutes(10))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let (st_esc_mw, esc_mw) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/maintenance-windows"),
                &jwt_a,
                ws_a,
                Some(json!({
                    "name": "Suppress Stage-2 Escalation",
                    "scope_kind": "node",
                    "scope_target_id": node2.as_uuid(),
                    "starts_at": t5 - ChronoDuration::minutes(1),
                    "ends_at": t5 + ChronoDuration::minutes(30)
                })),
            )
            .await;
            assert_eq!(st_esc_mw, StatusCode::CREATED);
            let esc_mw_id = esc_mw["data"]["id"].as_str().unwrap();

            let ev_esc_suppressed = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t5)
                .await
                .expect("eval stage-2 suppressed");
            assert_eq!(
                ev_esc_suppressed.incidents_escalated, 0,
                "active maintenance window must suppress Stage-2 escalation"
            );
            let esc_at_while_maint: Option<DateTime<Utc>> = {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let v = sqlx::query_scalar(
                    "SELECT escalated_at FROM incidents WHERE id = $1 AND workspace_id = $2",
                )
                .bind(esc_inc_id)
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                v
            };
            assert!(esc_at_while_maint.is_none());

            let (st_esc_cancel, _) = req_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/alerts/maintenance-windows/{esc_mw_id}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(st_esc_cancel, StatusCode::OK);
            let ev_esc_after = evaluate_workspace_alerts_at(&state, &notifier, ws_a, t5)
                .await
                .expect("eval stage-2 after window cancelled");
            assert_eq!(
                ev_esc_after.incidents_escalated, 1,
                "cancelling maintenance window must allow Stage-2 escalation to fire"
            );

            shutdown.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), api_task).await;
            Ok(())
        },
        || {
            cleanup_stage9_workspaces(
                migrator.clone(),
                vec![ws_a, ws_b],
                vec![
                    admin_a,
                    admin_b,
                    limited_uid,
                    cluster_scoped_uid,
                    ns_scoped_uid,
                    deny_scoped_uid,
                ],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn stage9_c3_concurrent_auto_resolve_skip_locked_and_auto_maintenance_lifecycle_pg16() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let suffix = Uuid::new_v4().simple().to_string();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                &format!("s9-c3-{suffix}"),
                Some((admin_uid, &format!("s9-c3-{suffix}@example.com"))),
            )
            .await?;

            let shutdown = CancellationToken::new();
            let (cap_addr, sink, cap_task) = spawn_capture_server(shutdown.child_token()).await;
            let pd_url = format!("http://{cap_addr}/pagerduty");

            let mut cfg = (*base_test_config(&app_url, Some(&migrator_url))).clone();
            cfg.pagerduty_events_api_url = pd_url.clone();
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
            let (base, api_task) = spawn_api_server(state.clone(), shutdown.child_token()).await;
            let jwt = create_test_session_jwt(&migrator, &state, admin_uid, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();

            let (node_id, _) =
                create_test_node(&app_pool, ws, "s9-c3-node-1", RuntimeKind::BareMetal, false)
                    .await?;
            let (node_auto, _) =
                create_test_node(&app_pool, ws, "s9-c3-node-auto", RuntimeKind::BareMetal, false)
                    .await?;

            let pd_key = synthetic_pd_routing_key("c3");
            let (st_r, r_resp) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt,
                ws,
                Some(json!({
                    "name": "C3 Concurrent Resolve Rule",
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 80.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "resolve_consecutive_cycles": 2,
                    "notify_on_resolve": true,
                    "notify_channels": [
                        { "kind": "webhook", "url": format!("http://{cap_addr}/webhook") },
                        { "kind": "pagerduty", "routing_key": pd_key }
                    ]
                })),
            )
            .await;
            assert_eq!(st_r, StatusCode::CREATED, "create C3 rule: {r_resp}");
            let rule_id: RuleId = r_resp["data"]["id"].as_str().unwrap().parse().unwrap();
            let fp = compute_incident_fingerprint(rule_id, Some(node_id), MetricKind::CpuPct);

            // Seed open incident already at recovery_streak = 1 + healthy telemetry in window
            let now = Utc::now();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO incidents \
                     (workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at, recovery_streak) \
                     VALUES ($1, $2, $3, $4, 'critical', 'open', 'C3 Race Incident', 'CPU was high', $5, 1)",
                )
                .bind(ws.as_uuid())
                .bind(rule_id.as_uuid())
                .bind(node_id.as_uuid())
                .bind(&fp)
                .bind(now - ChronoDuration::minutes(5))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            insert_cpu_samples(&app_pool, ws, node_id, &[(now, 18.0)]).await;

            // Launch 2 concurrent evaluators synchronized via Barrier(2)
            let barrier = Arc::new(Barrier::new(2));
            let notifier_a = NotifierClient::new_for_test().with_pagerduty_events_api_url(pd_url.clone());
            let notifier_b = NotifierClient::new_for_test().with_pagerduty_events_api_url(pd_url.clone());
            let st_a = state.clone();
            let st_b = state.clone();
            let b_a = barrier.clone();
            let b_b = barrier.clone();

            let (res_a, res_b) = tokio::join!(
                async move {
                    b_a.wait().await;
                    evaluate_workspace_alerts_at(&st_a, &notifier_a, ws, now).await
                },
                async move {
                    b_b.wait().await;
                    evaluate_workspace_alerts_at(&st_b, &notifier_b, ws, now).await
                }
            );
            let sum_a = res_a.expect("eval A");
            let sum_b = res_b.expect("eval B");
            assert_eq!(
                sum_a.incidents_resolved + sum_b.incidents_resolved,
                1,
                "FOR UPDATE OF i SKIP LOCKED must allow exactly 1 concurrent auto-resolve (a={}, b={})",
                sum_a.incidents_resolved,
                sum_b.incidents_resolved
            );

            let wh_resolved: Vec<_> = sink
                .by_path("/webhook")
                .into_iter()
                .filter(|e| e.body["event"].as_str() == Some("incident.resolved"))
                .collect();
            assert_eq!(wh_resolved.len(), 1, "exact 1 webhook [RESOLVED] emission");
            let pd_resolved: Vec<_> = sink
                .by_path("/pagerduty")
                .into_iter()
                .filter(|e| e.body["event_action"].as_str() == Some("resolve"))
                .collect();
            assert_eq!(pd_resolved.len(), 1, "exact 1 PagerDuty resolve emission");
            assert_eq!(pd_resolved[0].body["dedup_key"].as_str(), Some(fp.as_str()));

            // 2. begin_auto_maintenance_window / end_auto_maintenance_window / cancel_active_auto_windows_for_target lifecycle
            let win_id = begin_auto_maintenance_window(
                &app_pool,
                ws,
                MaintenanceScopeKind::Node,
                Some(node_auto.as_uuid()),
                MaintenanceSourceKind::AutoDrain,
                "k8s-node-drain",
                "automated node drain",
                300,
                Some(admin_uid),
            )
            .await
            .expect("begin auto maintenance window");

            let t_drain = Utc::now();
            insert_cpu_samples(
                &app_pool,
                ws,
                node_auto,
                &[
                    (t_drain - ChronoDuration::seconds(45), 97.0),
                    (t_drain, 98.0),
                ],
            )
            .await;

            let notifier_c = NotifierClient::new_for_test().with_pagerduty_events_api_url(pd_url);
            let ev_during = evaluate_workspace_alerts_at(&state, &notifier_c, ws, t_drain)
                .await
                .expect("eval during auto drain");
            assert_eq!(
                ev_during.incidents_opened, 0,
                "active auto_drain window must suppress incident opening on node_auto"
            );

            let ended = end_auto_maintenance_window(&app_pool, ws, win_id)
                .await
                .expect("end auto maintenance window");
            assert!(ended);

            let ev_after = evaluate_workspace_alerts_at(&state, &notifier_c, ws, t_drain)
                .await
                .expect("eval after auto drain ends");
            assert_eq!(
                ev_after.incidents_opened, 1,
                "once auto_drain window ends, breaching node_auto opens incident"
            );

            // Bulk cancel active auto_deploy windows for a deploy_app target
            let fake_app_id = Uuid::new_v4();
            let _ = begin_auto_maintenance_window(
                &app_pool,
                ws,
                MaintenanceScopeKind::DeployApp,
                Some(fake_app_id),
                MaintenanceSourceKind::AutoDeploy,
                "deploy-1",
                "rollout 1",
                300,
                Some(admin_uid),
            )
            .await
            .unwrap();
            let _ = begin_auto_maintenance_window(
                &app_pool,
                ws,
                MaintenanceScopeKind::DeployApp,
                Some(fake_app_id),
                MaintenanceSourceKind::AutoDeploy,
                "deploy-2",
                "rollout 2",
                300,
                Some(admin_uid),
            )
            .await
            .unwrap();
            let cancelled = cancel_active_auto_windows_for_target(
                &app_pool,
                ws,
                MaintenanceScopeKind::DeployApp,
                Some(fake_app_id),
                MaintenanceSourceKind::AutoDeploy,
            )
            .await
            .expect("cancel active auto windows");
            assert_eq!(cancelled, 2);

            shutdown.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), api_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), cap_task).await;
            Ok(())
        },
        || cleanup_stage9_workspaces(migrator.clone(), vec![ws], vec![admin_uid]),
    )
    .await;
}
