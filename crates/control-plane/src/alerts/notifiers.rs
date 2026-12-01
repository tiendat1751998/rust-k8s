//! SSRF-hardened Webhook (`HMAC-SHA256`) and Telegram outbound notifier shared by `T010` & `T012`.

use core::fmt;
use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use common::{IncidentId, NodeId, RuleId, WorkspaceId};
use futures_util::stream::{self, StreamExt};
use hmac::{Hmac, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Url, redirect};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;

use crate::AlertSeverity;
use crate::config::AppConfig;
#[cfg(any(test, feature = "test-support"))]
use crate::config::{DEFAULT_TELEGRAM_API_BASE_URL, IpCidr};

pub use super::channels::{
    DEFAULT_NOTIFIER_TIMEOUT, MAX_NOTIFIER_RESPONSE_BYTES, NotifierConfig, NotifierError,
    is_disallowed_ip,
};
use super::channels::{strip_ipv6_brackets, validate_url_syntax};

type HmacSha256 = Hmac<Sha256>;

const MAX_CONCURRENT_DELIVERIES: usize = 4;
static HEADER_X_SIGNATURE_256: HeaderName = HeaderName::from_static("x-signature-256");
static HEADER_X_INCIDENT_ID: HeaderName = HeaderName::from_static("x-incident-id");

/// Outbound notification queued inside a short DB transaction and executed strictly after commit.
#[derive(Clone)]
pub enum PendingNotification {
    Webhook {
        url: String,
        secret: Option<SecretString>,
        incident_id: IncidentId,
        payload: serde_json::Value,
    },
    Telegram {
        bot_token: SecretString,
        chat_id: String,
        message: String,
    },
}

fn redact_webhook_url_for_debug(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return "[REDACTED_INVALID_URL]".to_owned();
    };
    let Some(host) = parsed.host_str() else {
        return "[REDACTED_INVALID_URL]".to_owned();
    };
    let scheme = parsed.scheme();
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}/[REDACTED]"),
        None => format!("{scheme}://{host}/[REDACTED]"),
    }
}

impl fmt::Debug for PendingNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Webhook {
                url,
                secret,
                incident_id,
                ..
            } => f
                .debug_struct("Webhook")
                .field("url", &redact_webhook_url_for_debug(url))
                .field("has_secret", &secret.is_some())
                .field("incident_id", incident_id)
                .finish(),
            Self::Telegram { chat_id, .. } => f
                .debug_struct("Telegram")
                .field("bot_token", &"[REDACTED]")
                .field("chat_id", chat_id)
                .finish(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DispatchReport {
    pub sent: usize,
    pub failed: usize,
}

/// SSRF-hardened HTTP notifier enforcing `Policy::none()`, `5s` timeout, and DNS IP-pinning.
#[derive(Debug, Clone)]
pub struct NotifierClient {
    config: NotifierConfig,
}

impl NotifierClient {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(allow_private_cidrs: Vec<IpCidr>) -> Self {
        Self {
            config: NotifierConfig::production(
                allow_private_cidrs,
                DEFAULT_TELEGRAM_API_BASE_URL.to_owned(),
            ),
        }
    }

    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            config: NotifierConfig::production(
                config.allow_private_webhook_cidrs.clone(),
                config.telegram_api_base_url.clone(),
            ),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test() -> Self {
        Self {
            config: NotifierConfig::for_test(Vec::new()),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test_with_private_cidrs(allow_private_cidrs: Vec<IpCidr>) -> Self {
        Self {
            config: NotifierConfig::for_test(allow_private_cidrs),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_telegram_api_base(mut self, base: impl Into<String>) -> Self {
        self.config.telegram_api_base = base.into();
        self
    }

    pub fn validate_url_syntax(&self, raw_url: &str) -> Result<Url, NotifierError> {
        validate_url_syntax(raw_url, &self.config)
    }

    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), NotifierError> {
        if is_disallowed_ip(
            ip,
            self.config.allow_loopback,
            &self.config.allow_private_cidrs,
        ) {
            return Err(NotifierError::SsrfBlocked(format!(
                "IP address {ip} falls in a blocked network range"
            )));
        }
        Ok(())
    }

    pub async fn resolve_and_pin_url(
        &self,
        raw_url: &str,
    ) -> Result<(Url, String, Vec<SocketAddr>), NotifierError> {
        let url = self.validate_url_syntax(raw_url)?;
        let host_raw = url
            .host_str()
            .ok_or_else(|| NotifierError::InvalidUrl("missing host".to_owned()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| NotifierError::InvalidUrl("missing port".to_owned()))?;
        let host = strip_ipv6_brackets(host_raw).to_owned();

        if let Ok(ip) = host.parse::<IpAddr>() {
            self.validate_ip(ip)?;
            return Ok((url, host, vec![SocketAddr::new(ip, port)]));
        }

        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.config.request_timeout,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| NotifierError::DnsFailed("DNS resolution timed out".to_owned()))?
        .map_err(|err| NotifierError::DnsFailed(err.to_string()))?
        .collect();

        if addrs.is_empty() {
            return Err(NotifierError::DnsFailed(
                "DNS returned zero addresses".to_owned(),
            ));
        }

        for addr in &addrs {
            self.validate_ip(addr.ip())?;
        }
        Ok((url, host, addrs))
    }

    pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> Result<String, NotifierError> {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|err| NotifierError::InvalidPayload(format!("invalid HMAC key: {err}")))?;
        mac.update(body);
        Ok(format!(
            "sha256={}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }

    fn build_pinned_client(
        &self,
        host: &str,
        addrs: &[SocketAddr],
    ) -> Result<Client, NotifierError> {
        let mut builder = Client::builder()
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(self.config.request_timeout)
            .timeout(self.config.request_timeout);
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        builder
            .build()
            .map_err(|err| NotifierError::Transport(err.without_url().to_string()))
    }

    pub async fn send_webhook_json(
        &self,
        raw_url: &str,
        secret: Option<&SecretString>,
        incident_id: Option<IncidentId>,
        payload: &serde_json::Value,
    ) -> Result<(), NotifierError> {
        let body = serde_json::to_vec(payload)
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(inc_id) = incident_id
            && let Ok(val) = HeaderValue::from_str(&inc_id.to_string())
        {
            headers.insert(HEADER_X_INCIDENT_ID.clone(), val);
        }
        if let Some(sec) = secret {
            let trimmed = sec.expose_secret().trim();
            if !trimmed.is_empty() {
                let sig = Self::sign_webhook_payload(trimmed, &body)?;
                let val = HeaderValue::from_str(&sig).map_err(|err| {
                    NotifierError::InvalidPayload(format!("invalid signature header: {err}"))
                })?;
                headers.insert(HEADER_X_SIGNATURE_256.clone(), val);
            }
        }

        let (url, host, addrs) = self.resolve_and_pin_url(raw_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        self.post_and_validate(&client, url, headers, body, None)
            .await
    }

    pub async fn send_telegram_message(
        &self,
        bot_token: &SecretString,
        chat_id: &str,
        text: &str,
    ) -> Result<(), NotifierError> {
        let token = bot_token.expose_secret().trim();
        let chat = chat_id.trim();
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
        {
            return Err(NotifierError::InvalidPayload(
                "telegram bot_token is empty or contains invalid characters".to_owned(),
            ));
        }
        if chat.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "telegram chat_id must not be empty".to_owned(),
            ));
        }

        let base = self.config.telegram_api_base.trim_end_matches('/');
        let target_url = format!("{base}/bot{token}/sendMessage");
        let (url, host, addrs) = self.resolve_and_pin_url(&target_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;

        let body = serde_json::to_vec(&serde_json::json!({
            "chat_id": chat,
            "text": text,
        }))
        .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.post_and_validate(&client, url, headers, body, Some(token))
            .await
    }

    async fn post_and_validate(
        &self,
        client: &Client,
        url: Url,
        headers: HeaderMap,
        body: Vec<u8>,
        redact_secret: Option<&str>,
    ) -> Result<(), NotifierError> {
        let send_fut = client.post(url).headers(headers).body(body).send();
        let mut resp = tokio::time::timeout(self.config.request_timeout, send_fut)
            .await
            .map_err(|_| NotifierError::Transport("request timed out after 5s".to_owned()))?
            .map_err(|err| NotifierError::Transport(sanitize_reqwest_error(err, redact_secret)))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(NotifierError::RedirectBlocked(status.as_u16()));
        }

        let mut total = 0_usize;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| NotifierError::Transport(sanitize_reqwest_error(err, redact_secret)))?
        {
            total = total.saturating_add(chunk.len());
            if total > self.config.max_response_bytes {
                return Err(NotifierError::ResponseTooLarge);
            }
        }

        if !status.is_success() {
            return Err(NotifierError::HttpStatus {
                status: status.as_u16(),
            });
        }
        Ok(())
    }

    /// Dispatches collected notifications concurrently (bounded to 4) strictly outside any DB transaction.
    pub async fn dispatch_pending(&self, pending: Vec<PendingNotification>) -> DispatchReport {
        if pending.is_empty() {
            return DispatchReport::default();
        }
        let results: Vec<Result<(), NotifierError>> = stream::iter(pending)
            .map(|item| async move {
                let res = match &item {
                    PendingNotification::Webhook {
                        url,
                        secret,
                        incident_id,
                        payload,
                    } => {
                        self.send_webhook_json(url, secret.as_ref(), Some(*incident_id), payload)
                            .await
                    }
                    PendingNotification::Telegram {
                        bot_token,
                        chat_id,
                        message,
                    } => self.send_telegram_message(bot_token, chat_id, message).await,
                };
                if let Err(ref err) = res {
                    tracing::warn!(target = ?item, error = %err, "alert notification delivery failed");
                }
                res
            })
            .buffer_unordered(MAX_CONCURRENT_DELIVERIES)
            .collect()
            .await;

        let mut report = DispatchReport::default();
        for res in results {
            if res.is_ok() {
                report.sent += 1;
            } else {
                report.failed += 1;
            }
        }
        report
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_incident_notifications(
    ws_id: WorkspaceId,
    incident_id: IncidentId,
    rule_id: Option<RuleId>,
    node_id: Option<NodeId>,
    fingerprint: &str,
    severity: AlertSeverity,
    title: &str,
    summary: &str,
    notify_channels: &serde_json::Value,
    ws_settings: &serde_json::Value,
    opened_at: DateTime<Utc>,
) -> Vec<PendingNotification> {
    let Some(channels) = notify_channels.as_array() else {
        return Vec::new();
    };
    let payload = serde_json::json!({
        "event": "incident.fired",
        "workspace_id": ws_id,
        "incident_id": incident_id,
        "rule_id": rule_id,
        "node_id": node_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "title": title,
        "summary": summary,
        "opened_at": opened_at,
    });

    let non_empty = |v: Option<&serde_json::Value>| -> Option<String> {
        v.and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let mut out = Vec::new();
    for ch in channels {
        match ch {
            serde_json::Value::String(kind) if kind == "webhook" => {
                if let Some(url) = non_empty(ws_settings.get("webhook_url")) {
                    out.push(PendingNotification::Webhook {
                        url,
                        secret: non_empty(ws_settings.get("webhook_secret"))
                            .map(SecretString::from),
                        incident_id,
                        payload: payload.clone(),
                    });
                }
            }
            serde_json::Value::String(kind) if kind == "telegram" => {
                if let (Some(tok), Some(chat)) = (
                    non_empty(ws_settings.get("telegram_bot_token")),
                    non_empty(ws_settings.get("telegram_chat_id")),
                ) {
                    out.push(PendingNotification::Telegram {
                        bot_token: SecretString::from(tok),
                        chat_id: chat,
                        message: format!("[{severity}] {title}: {summary}"),
                    });
                }
            }
            serde_json::Value::Object(obj) => {
                let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                if kind == "webhook"
                    && let Some(url) = non_empty(obj.get("url"))
                {
                    out.push(PendingNotification::Webhook {
                        url,
                        secret: non_empty(obj.get("secret")).map(SecretString::from),
                        incident_id,
                        payload: payload.clone(),
                    });
                } else if kind == "telegram"
                    && let (Some(tok), Some(chat)) = (
                        non_empty(obj.get("bot_token")),
                        non_empty(obj.get("chat_id")),
                    )
                {
                    out.push(PendingNotification::Telegram {
                        bot_token: SecretString::from(tok),
                        chat_id: chat,
                        message: format!("[{severity}] {title}: {summary}"),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn sanitize_reqwest_error(err: reqwest::Error, redact_secret: Option<&str>) -> String {
    let raw = err.without_url().to_string();
    match redact_secret {
        Some(secret) if !secret.is_empty() => raw.replace(secret, "[REDACTED]"),
        _ => raw,
    }
}
