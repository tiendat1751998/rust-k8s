#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use common::IncidentId;
use control_plane::alerts::{NotifierClient, NotifierError, PendingNotification};
use control_plane::config::{AppConfig, IpCidr};
use hmac::{Hmac, Mac};
use secrecy::SecretString;
use serde_json::json;
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

type HmacSha256 = Hmac<Sha256>;

#[test]
fn ssrf_validator_blocks_loopback_metadata_mapped_v6_private_and_userinfo() {
    let prod = NotifierClient::new(Vec::new());

    for bad_url in [
        "http://hooks.example.com/alert",
        "https://user:pass@hooks.example.com/alert",
        "https://good.com@127.0.0.1/alert",
        "https://127.0.0.1/alert",
        "https://[::1]/alert",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:127.0.0.1]/alert",
        "https://10.0.0.1/internal",
        "https://172.16.5.4/internal",
        "https://192.168.1.10/internal",
        "https://100.64.0.5/cgnat",
        "https://0.1.2.3/this-net",
        "https://[fe80::1]/link-local",
        "https://[fc00::1]/ula",
        "https://224.0.0.1/mcast",
        "https://localhost/alert",
        "https://localhost./alert",
        "https://localhost.localdomain/alert",
        "https://ip6-localhost/alert",
        "https://kubernetes.default.svc/alert",
        "https://api.prod.svc/alert",
        "https://api.prod.svc.cluster.local/alert",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        let res = prod.validate_url_syntax(bad_url).and_then(|u| {
            if let Some(host) = u.host_str()
                && let Ok(ip) = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
            {
                prod.validate_ip(ip)?;
            }
            Ok(())
        });
        assert!(res.is_err(), "expected SSRF rejection for {bad_url}");
    }

    let cidr = IpCidr::parse("10.0.0.0/8").unwrap();
    let allow_10 = NotifierClient::new(vec![cidr]);
    assert!(allow_10.validate_ip("10.20.30.40".parse().unwrap()).is_ok());
    assert!(
        allow_10
            .validate_ip("169.254.169.254".parse().unwrap())
            .is_err()
    );
    assert!(allow_10.validate_ip("127.0.0.1".parse().unwrap()).is_err());

    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
        ),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("ALLOW_PRIVATE_WEBHOOK_CIDRS", "10.0.0.0/8, 192.168.10.0/24"),
    ])
    .unwrap();
    let from_cfg = NotifierClient::from_config(&cfg);
    assert!(from_cfg.validate_ip("10.1.2.3".parse().unwrap()).is_ok());
    assert!(
        from_cfg
            .validate_ip("192.168.10.55".parse().unwrap())
            .is_ok()
    );
    assert!(
        from_cfg
            .validate_ip("192.168.11.55".parse().unwrap())
            .is_err()
    );
}

#[derive(Clone)]
struct WebhookCapture {
    hits: Arc<AtomicUsize>,
    meta_hits: Arc<AtomicUsize>,
    last_sig: Arc<Mutex<Option<String>>>,
    last_incident: Arc<Mutex<Option<String>>>,
    last_body: Arc<Mutex<Vec<u8>>>,
    redirect_target: String,
}

async fn ok_webhook_handler(
    AxumState(cap): AxumState<WebhookCapture>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    cap.hits.fetch_add(1, Ordering::SeqCst);
    *cap.last_sig.lock().unwrap() = headers
        .get("x-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *cap.last_incident.lock().unwrap() = headers
        .get("x-incident-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *cap.last_body.lock().unwrap() = body.to_vec();
    StatusCode::OK
}

async fn redirect_webhook_handler(AxumState(cap): AxumState<WebhookCapture>) -> impl IntoResponse {
    (
        StatusCode::FOUND,
        [(header::LOCATION, cap.redirect_target.clone())],
        "redirect",
    )
}

async fn metadata_sink_handler(AxumState(cap): AxumState<WebhookCapture>) -> StatusCode {
    cap.meta_hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

async fn oversize_webhook_handler() -> impl IntoResponse {
    (StatusCode::OK, "x".repeat(20_000))
}

#[tokio::test]
async fn live_notifier_signs_hmac_blocks_302_redirect_and_caps_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cap = WebhookCapture {
        hits: Arc::new(AtomicUsize::new(0)),
        meta_hits: Arc::new(AtomicUsize::new(0)),
        last_sig: Arc::new(Mutex::new(None)),
        last_incident: Arc::new(Mutex::new(None)),
        last_body: Arc::new(Mutex::new(Vec::new())),
        redirect_target: "http://169.254.169.254/latest/meta-data".to_owned(),
    };
    let app = Router::new()
        .route("/hook", post(ok_webhook_handler))
        .route("/redirect", post(redirect_webhook_handler))
        .route("/latest/meta-data", get(metadata_sink_handler))
        .route("/big", post(oversize_webhook_handler))
        .with_state(cap.clone());

    let shutdown = CancellationToken::new();
    let srv_stop = shutdown.child_token();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(srv_stop.cancelled_owned())
            .await;
    });

    let notifier = NotifierClient::new_for_test();
    let secret = SecretString::from("whsec_super_secret_hmac_key_32_bytes".to_owned());
    let inc_id = IncidentId::new_v4();
    let payload = json!({
        "incident_id": inc_id,
        "severity": "critical",
        "title": "CPU sustained high"
    });

    notifier
        .send_webhook_json(
            &format!("http://{addr}/hook"),
            Some(&secret),
            Some(inc_id),
            &payload,
        )
        .await
        .unwrap();

    assert_eq!(cap.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        cap.last_incident.lock().unwrap().as_deref(),
        Some(inc_id.to_string().as_str())
    );
    let sent_body = cap.last_body.lock().unwrap().clone();
    let mut mac = HmacSha256::new_from_slice(b"whsec_super_secret_hmac_key_32_bytes").unwrap();
    mac.update(&sent_body);
    let expected_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(
        cap.last_sig.lock().unwrap().as_deref(),
        Some(expected_sig.as_str())
    );

    let redirect_err = notifier
        .send_webhook_json(
            &format!("http://{addr}/redirect"),
            Some(&secret),
            Some(inc_id),
            &payload,
        )
        .await
        .unwrap_err();
    assert!(matches!(redirect_err, NotifierError::RedirectBlocked(302)));
    assert_eq!(cap.meta_hits.load(Ordering::SeqCst), 0);

    let secret_bot = SecretString::from("123456:ABC-DEF-SECRET-BOT-TOKEN".to_owned());
    let tg_err = notifier
        .clone()
        .with_telegram_api_base(format!("http://{addr}/redirect"))
        .send_telegram_message(&secret_bot, "-10012345", "alert fired")
        .await
        .unwrap_err();
    assert!(!tg_err.to_string().contains("ABC-DEF-SECRET-BOT-TOKEN"));

    let size_err = notifier
        .send_webhook_json(
            &format!("http://{addr}/big"),
            None,
            None,
            &json!({ "ok": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(size_err, NotifierError::ResponseTooLarge);

    shutdown.cancel();
}

#[test]
fn pending_notification_debug_redacts_webhook_path_and_query_and_telegram_token() {
    let webhook = PendingNotification::Webhook {
        url: "https://hooks.slack.com:8443/services/T000/B000/SECRET_BEARER?token=abc123"
            .to_owned(),
        secret: Some(SecretString::from("my-hmac-secret".to_owned())),
        incident_id: IncidentId::new_v4(),
        payload: json!({ "event": "incident.fired" }),
    };
    let debug_webhook = format!("{webhook:?}");
    assert!(
        debug_webhook.contains("https://hooks.slack.com:8443/[REDACTED]"),
        "expected scheme://host:port/[REDACTED], got {debug_webhook}"
    );
    assert!(!debug_webhook.contains("SECRET_BEARER"));
    assert!(!debug_webhook.contains("abc123"));
    assert!(!debug_webhook.contains("/services/"));
    assert!(!debug_webhook.contains("my-hmac-secret"));

    let webhook_default_port = PendingNotification::Webhook {
        url: "https://discord.com/api/webhooks/123456/secret-webhook-token".to_owned(),
        secret: None,
        incident_id: IncidentId::new_v4(),
        payload: json!({ "event": "incident.fired" }),
    };
    let debug_default = format!("{webhook_default_port:?}");
    assert!(
        debug_default.contains("https://discord.com/[REDACTED]"),
        "expected https://discord.com/[REDACTED], got {debug_default}"
    );
    assert!(!debug_default.contains("secret-webhook-token"));

    let telegram = PendingNotification::Telegram {
        bot_token: SecretString::from("123456:ABC-DEF-SECRET-BOT-TOKEN".to_owned()),
        chat_id: "-10012345".to_owned(),
        message: "node offline".to_owned(),
    };
    let debug_tg = format!("{telegram:?}");
    assert!(!debug_tg.contains("ABC-DEF-SECRET-BOT-TOKEN"));
    assert!(debug_tg.contains("[REDACTED]"));
}
