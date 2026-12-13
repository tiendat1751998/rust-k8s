//! SSRF-hardened Webhook (`HMAC-SHA256`) and Telegram outbound notifier shared by `T010` & `T012`.

use core::fmt;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{InStreamRedactor, IncidentId, WorkspaceId};
use futures_util::stream::{self, StreamExt};
use hmac::{Hmac, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Url, redirect};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::config::AppConfig;
#[cfg(any(test, feature = "test-support"))]
use crate::config::{DEFAULT_PAGERDUTY_EVENTS_API_URL, DEFAULT_TELEGRAM_API_BASE_URL, IpCidr};

pub use super::channels::{
    DEFAULT_NOTIFIER_TIMEOUT, MAX_NOTIFIER_RESPONSE_BYTES, NotifierConfig, NotifierError,
    is_disallowed_ip,
};
use super::channels::{strip_ipv6_brackets, validate_url_syntax};
pub use super::notification_cards::{
    IncidentNotificationKind, IncidentRichMeta, build_discord_rich_payload,
    build_incident_escalation_notifications, build_incident_resolved_notifications,
    build_pagerduty_lifecycle_notifications, build_slack_rich_payload,
};
pub(crate) use super::notification_cards::{
    build_incident_notifications, build_incident_notifications_with_meta,
};
use super::smtp::{SmtpConfig, SmtpDeliveryPolicy, send_smtp_email};

type HmacSha256 = Hmac<Sha256>;

const MAX_CONCURRENT_DELIVERIES: usize = 4;
static HEADER_X_SIGNATURE_256: HeaderName = HeaderName::from_static("x-signature-256");
static HEADER_X_INCIDENT_ID: HeaderName = HeaderName::from_static("x-incident-id");

/// PagerDuty Events API v2 `event_action` discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PagerDutyEventAction {
    Trigger,
    Acknowledge,
    Resolve,
}

impl PagerDutyEventAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trigger => "trigger",
            Self::Acknowledge => "acknowledge",
            Self::Resolve => "resolve",
        }
    }
}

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
    Slack {
        webhook_url: SecretString,
        payload: serde_json::Value,
    },
    Discord {
        webhook_url: SecretString,
        payload: serde_json::Value,
    },
    Email {
        config: SmtpConfig,
        subject: String,
        body: String,
    },
    PagerDuty {
        routing_key: SecretString,
        action: PagerDutyEventAction,
        dedup_key: String,
        payload: Option<serde_json::Value>,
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
            Self::Slack { webhook_url, .. } => f
                .debug_struct("Slack")
                .field(
                    "webhook_url",
                    &redact_webhook_url_for_debug(webhook_url.expose_secret()),
                )
                .finish(),
            Self::Discord { webhook_url, .. } => f
                .debug_struct("Discord")
                .field(
                    "webhook_url",
                    &redact_webhook_url_for_debug(webhook_url.expose_secret()),
                )
                .finish(),
            Self::Email { config, .. } => f.debug_struct("Email").field("config", config).finish(),
            Self::PagerDuty {
                action, dedup_key, ..
            } => f
                .debug_struct("PagerDuty")
                .field("routing_key", &"[REDACTED]")
                .field("action", action)
                .field("dedup_key", dedup_key)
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
                DEFAULT_PAGERDUTY_EVENTS_API_URL.to_owned(),
            ),
        }
    }

    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            config: NotifierConfig::production(
                config.allow_private_webhook_cidrs.clone(),
                config.telegram_api_base_url.clone(),
                config.pagerduty_events_api_url.clone(),
            ),
        }
    }

    /// Builds a notifier for trusted `AppConfig.pagerduty_events_api_url` calls.
    /// Production builds enforce strict HTTPS + non-loopback SSRF rules identical to `from_config`.
    /// Under `test-support`, explicit loopback overrides (`http://127.0.0.1` / `localhost` / `[::1]`) are allowed.
    pub fn from_config_for_trusted_pagerduty(config: &AppConfig) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut client = Self::from_config(config);
            if config.pagerduty_events_api_url != DEFAULT_PAGERDUTY_EVENTS_API_URL
                && let Ok(parsed) = Url::parse(config.pagerduty_events_api_url.trim())
                && parsed.scheme() == "http"
                && let Some(host) = parsed.host_str().map(strip_ipv6_brackets)
                && (host.eq_ignore_ascii_case("localhost")
                    || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
            {
                client.config.allow_http = true;
                client.config.allow_loopback = true;
            }
            client
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            Self::from_config(config)
        }
    }

    /// Builds a notifier for trusted `AppConfig.telegram_api_base_url` calls.
    /// In production builds this enforces strict HTTPS + non-loopback SSRF rules identical to `from_config`.
    /// Under `test-support`, explicit loopback overrides (`http://127.0.0.1` / `localhost` / `[::1]`) are allowed.
    pub fn from_config_for_trusted_telegram(config: &AppConfig) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut client = Self::from_config(config);
            if config.telegram_api_base_url != DEFAULT_TELEGRAM_API_BASE_URL
                && let Ok(parsed) = Url::parse(config.telegram_api_base_url.trim())
                && parsed.scheme() == "http"
                && let Some(host) = parsed.host_str().map(strip_ipv6_brackets)
                && (host.eq_ignore_ascii_case("localhost")
                    || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
            {
                client.config.allow_http = true;
                client.config.allow_loopback = true;
            }
            client
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            Self::from_config(config)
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

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_pagerduty_events_api_url(mut self, url: impl Into<String>) -> Self {
        self.config.pagerduty_events_api_url = url.into();
        self
    }

    pub fn validate_url_syntax(&self, raw_url: &str) -> Result<Url, NotifierError> {
        validate_url_syntax(raw_url, &self.config)
    }

    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), NotifierError> {
        if is_disallowed_ip(
            ip,
            self.config.allows_loopback(),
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

    fn validate_telegram_token(bot_token: &SecretString) -> Result<&str, NotifierError> {
        let token = bot_token.expose_secret().trim();
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
        {
            return Err(NotifierError::InvalidPayload(
                "telegram bot_token is empty or contains invalid characters".to_owned(),
            ));
        }
        Ok(token)
    }

    async fn post_telegram_json(
        &self,
        bot_token: &SecretString,
        method: &str,
        payload: serde_json::Value,
    ) -> Result<(), NotifierError> {
        let token = Self::validate_telegram_token(bot_token)?;
        let base = self.config.telegram_api_base.trim_end_matches('/');
        let target_url = format!("{base}/bot{token}/{method}");
        let (url, host, addrs) = self.resolve_and_pin_url(&target_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        let body = serde_json::to_vec(&payload)
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.post_and_validate(&client, url, headers, body, Some(token))
            .await
    }

    pub async fn send_telegram_message(
        &self,
        bot_token: &SecretString,
        chat_id: &str,
        text: &str,
    ) -> Result<(), NotifierError> {
        let chat = chat_id.trim();
        if chat.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "telegram chat_id must not be empty".to_owned(),
            ));
        }
        self.post_telegram_json(
            bot_token,
            "sendMessage",
            serde_json::json!({
                "chat_id": chat,
                "text": text,
            }),
        )
        .await
    }

    pub async fn send_slack_message(
        &self,
        webhook_url: &SecretString,
        text: &str,
    ) -> Result<(), NotifierError> {
        let scrubbed = InStreamRedactor::redact_str(text);
        self.send_slack_payload(webhook_url, &serde_json::json!({ "text": scrubbed }))
            .await
    }

    pub async fn send_slack_payload(
        &self,
        webhook_url: &SecretString,
        payload: &serde_json::Value,
    ) -> Result<(), NotifierError> {
        let raw_url = webhook_url.expose_secret().trim();
        if !self.config.allows_loopback() {
            super::channels::validate_slack_webhook_url_str(raw_url)
                .map_err(|e| NotifierError::InvalidUrl(e.message().to_owned()))?;
        }
        let body = serde_json::to_vec(payload)
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let (url, host, addrs) = self.resolve_and_pin_url(raw_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        self.post_and_validate(&client, url, headers, body, Some(raw_url))
            .await
    }

    pub async fn send_discord_message(
        &self,
        webhook_url: &SecretString,
        content: &str,
    ) -> Result<(), NotifierError> {
        let scrubbed = InStreamRedactor::redact_str(content);
        let capped: String = scrubbed.chars().take(1900).collect();
        self.send_discord_payload(webhook_url, &serde_json::json!({ "content": capped }))
            .await
    }

    pub async fn send_discord_payload(
        &self,
        webhook_url: &SecretString,
        payload: &serde_json::Value,
    ) -> Result<(), NotifierError> {
        let raw_url = webhook_url.expose_secret().trim();
        if !self.config.allows_loopback() {
            super::channels::validate_discord_webhook_url_str(raw_url)
                .map_err(|e| NotifierError::InvalidUrl(e.message().to_owned()))?;
        }
        let body = serde_json::to_vec(payload)
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let (url, host, addrs) = self.resolve_and_pin_url(raw_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        self.post_and_validate(&client, url, headers, body, Some(raw_url))
            .await
    }

    /// Dispatches a PagerDuty Events API v2 event (`trigger` / `acknowledge` / `resolve`)
    /// to `config.pagerduty_events_api_url` with `dedup_key` and SSRF DNS-pinning.
    pub async fn send_pagerduty_event(
        &self,
        routing_key: &SecretString,
        action: PagerDutyEventAction,
        dedup_key: &str,
        payload: Option<&serde_json::Value>,
    ) -> Result<(), NotifierError> {
        let key = routing_key.expose_secret().trim();
        if key.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "pagerduty routing_key must not be empty".to_owned(),
            ));
        }
        let dedup = dedup_key.trim();
        if dedup.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "pagerduty dedup_key must not be empty".to_owned(),
            ));
        }
        let mut body_map = serde_json::Map::new();
        body_map.insert(
            "routing_key".to_owned(),
            serde_json::Value::String(key.to_owned()),
        );
        body_map.insert(
            "event_action".to_owned(),
            serde_json::Value::String(action.as_str().to_owned()),
        );
        body_map.insert(
            "dedup_key".to_owned(),
            serde_json::Value::String(dedup.to_owned()),
        );
        if let Some(p) = payload {
            body_map.insert("payload".to_owned(), p.clone());
        }
        let body = serde_json::to_vec(&serde_json::Value::Object(body_map))
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let (url, host, addrs) = self
            .resolve_and_pin_url(&self.config.pagerduty_events_api_url)
            .await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        self.post_and_validate(&client, url, headers, body, Some(key))
            .await
    }

    pub async fn send_email(
        &self,
        cfg: &SmtpConfig,
        subject: &str,
        body: &str,
    ) -> Result<(), NotifierError> {
        #[cfg(any(test, feature = "test-support"))]
        let policy = {
            let mut p = SmtpDeliveryPolicy::production(self.config.allow_private_cidrs.clone());
            p.allow_loopback = self.config.allow_loopback;
            p
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let policy = SmtpDeliveryPolicy::production(self.config.allow_private_cidrs.clone());
        send_smtp_email(cfg, subject, body, &policy).await
    }

    /// Sends an interactive Telegram 4-Eyes prompt with inline `Approve` / `Reject` buttons (`a|r:<b64url>:<b64url>`, `<= 64` bytes).
    pub async fn send_telegram_approval_prompt(
        &self,
        bot_token: &SecretString,
        chat_id: &str,
        text: &str,
        workspace_id: WorkspaceId,
        approval_id: uuid::Uuid,
    ) -> Result<(), NotifierError> {
        let chat = chat_id.trim();
        if chat.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "telegram chat_id must not be empty".to_owned(),
            ));
        }
        let approve_data = encode_telegram_callback_data(true, workspace_id, approval_id);
        let reject_data = encode_telegram_callback_data(false, workspace_id, approval_id);
        self.post_telegram_json(
            bot_token,
            "sendMessage",
            serde_json::json!({
                "chat_id": chat,
                "text": text,
                "reply_markup": {
                    "inline_keyboard": [[
                        { "text": "Approve", "callback_data": approve_data },
                        { "text": "Reject", "callback_data": reject_data },
                    ]]
                }
            }),
        )
        .await
    }

    /// Acknowledges a Telegram inline-keyboard callback query (`answerCallbackQuery`).
    pub async fn answer_telegram_callback_query(
        &self,
        bot_token: &SecretString,
        callback_query_id: &str,
        text: &str,
    ) -> Result<(), NotifierError> {
        let cb_id = callback_query_id.trim();
        if cb_id.is_empty() {
            return Err(NotifierError::InvalidPayload(
                "telegram callback_query_id must not be empty".to_owned(),
            ));
        }
        self.post_telegram_json(
            bot_token,
            "answerCallbackQuery",
            serde_json::json!({
                "callback_query_id": cb_id,
                "text": text,
            }),
        )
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
                    PendingNotification::Slack {
                        webhook_url,
                        payload,
                    } => self.send_slack_payload(webhook_url, payload).await,
                    PendingNotification::Discord {
                        webhook_url,
                        payload,
                    } => self.send_discord_payload(webhook_url, payload).await,
                    PendingNotification::Email {
                        config,
                        subject,
                        body,
                    } => self.send_email(config, subject, body).await,
                    PendingNotification::PagerDuty {
                        routing_key,
                        action,
                        dedup_key,
                        payload,
                    } => {
                        self.send_pagerduty_event(routing_key, *action, dedup_key, payload.as_ref())
                            .await
                    }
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

/// Loads decrypted per-workspace Telegram `(bot_token, chat_id)` strictly from a short read TX.
pub(crate) async fn load_workspace_telegram_credentials(
    state: &crate::AppState,
    workspace_id: WorkspaceId,
) -> Option<(SecretString, String)> {
    let mut tx = match crate::db::begin_workspace_tx(&state.pool, workspace_id).await {
        Ok(tx) => tx,
        Err(err) => {
            tracing::warn!(workspace_id = %workspace_id, error = %err, "failed to open workspace tx for telegram credentials");
            return None;
        }
    };
    let settings_opt: Option<sqlx::types::Json<serde_json::Value>> = match sqlx::query_scalar(
        "SELECT settings FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(workspace_id = %workspace_id, error = %err, "failed to read workspace settings for telegram credentials");
            return None;
        }
    };
    if let Err(err) = tx.commit().await {
        tracing::warn!(workspace_id = %workspace_id, error = %err, "failed to commit workspace tx for telegram credentials");
        return None;
    }

    let raw = settings_opt.map_or_else(|| serde_json::json!({}), |j| j.0);
    let decrypted = match crate::crypto::decrypt_settings_secrets(&state.crypto, workspace_id, &raw)
        .await
    {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(workspace_id = %workspace_id, error = ?err, "failed to decrypt workspace telegram settings");
            return None;
        }
    };

    let non_empty = |key: &str| -> Option<String> {
        decrypted
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let token = non_empty("telegram_bot_token")?;
    let chat_id = non_empty("telegram_chat_id")?;
    Some((SecretString::from(token), chat_id))
}

/// Best-effort post-commit helper to send an interactive Telegram 4-Eyes approval prompt if configured.
pub(crate) async fn dispatch_telegram_approval_prompt(
    state: &crate::AppState,
    workspace_id: WorkspaceId,
    approval_id: uuid::Uuid,
    action_kind: &str,
    target_id: &str,
    reason: Option<&str>,
) {
    let Some((bot_token, chat_id)) = load_workspace_telegram_credentials(state, workspace_id).await
    else {
        return;
    };
    let reason_line = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| {
            let scrubbed = common::InStreamRedactor::redact_str(r);
            format!("\nReason: {scrubbed}")
        })
        .unwrap_or_default();
    let scrubbed_target = common::InStreamRedactor::redact_str(target_id);
    let msg = format!(
        "4-Eyes Approval Required\nWorkspace: {workspace_id}\nAction: {action_kind}\nTarget: {scrubbed_target}\nRequest ID: {approval_id}{reason_line}"
    );
    let notifier = NotifierClient::from_config_for_trusted_telegram(&state.config);
    if let Err(err) = notifier
        .send_telegram_approval_prompt(&bot_token, &chat_id, &msg, workspace_id, approval_id)
        .await
    {
        tracing::warn!(
            workspace_id = %workspace_id,
            approval_id = %approval_id,
            error = %err,
            "best-effort telegram 4-eyes prompt delivery failed"
        );
    }
}

/// Encodes Telegram inline-keyboard callback data in 47 bytes (`a|r:<22B-ws>:<22B-id>`, strictly `<= 64` bytes).
pub fn encode_telegram_callback_data(
    approve: bool,
    workspace_id: WorkspaceId,
    approval_id: uuid::Uuid,
) -> String {
    let op = if approve { "a" } else { "r" };
    let ws_b64 = URL_SAFE_NO_PAD.encode(workspace_id.as_uuid().as_bytes());
    let id_b64 = URL_SAFE_NO_PAD.encode(approval_id.as_bytes());
    format!("{op}:{ws_b64}:{id_b64}")
}

fn sanitize_reqwest_error(err: reqwest::Error, redact_secret: Option<&str>) -> String {
    let raw = err.without_url().to_string();
    match redact_secret {
        Some(secret) if !secret.is_empty() => raw.replace(secret, "[REDACTED]"),
        _ => raw,
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::AlertSeverity;

    #[test]
    fn telegram_callback_data_fits_within_64_byte_bot_api_limit() {
        let ws = WorkspaceId::new_v4();
        let req = uuid::Uuid::new_v4();
        let approve = encode_telegram_callback_data(true, ws, req);
        let reject = encode_telegram_callback_data(false, ws, req);
        assert!(approve.starts_with("a:"));
        assert!(reject.starts_with("r:"));
        assert_eq!(approve.len(), 47);
        assert_eq!(reject.len(), 47);
        assert!(approve.len() <= 64);
        assert!(reject.len() <= 64);
    }

    #[test]
    fn pagerduty_and_rich_slack_discord_payloads_scrub_secrets_and_set_dedup_key() {
        let synth_bearer = format!("{} {}", concat!("Bear", "er"), "tok_super_secret_99999999");
        let synth_pd = format!("{}{}", concat!("pd_key_", "unit_"), "0123456789abcdef");
        let inc_id = IncidentId::new_v4();
        let now = Utc::now();

        let slack = build_slack_rich_payload(
            AlertSeverity::Critical,
            IncidentNotificationKind::Resolved {
                auto_resolved: true,
                duration_secs: Some(125),
                resolved_value: Some(22.5),
            },
            "High CPU",
            &format!("Recovered after token {synth_bearer}"),
            Some("node-01"),
            Some("cpu_pct"),
            Some(22.5),
            inc_id,
        );
        let slack_str = slack.to_string();
        assert!(!slack_str.contains("tok_super_secret_99999999"));
        assert!(slack["attachments"][0]["color"].is_string());
        assert!(slack["attachments"][0]["blocks"].is_array());
        assert!(slack_str.contains("2m 5s") || slack_str.contains("125"));

        let discord = build_discord_rich_payload(
            AlertSeverity::Warning,
            IncidentNotificationKind::Fired,
            "Disk High",
            &format!("Leak guard {synth_bearer}"),
            Some("node-02"),
            Some("disk_pct"),
            Some(91.2),
            now,
        );
        let discord_str = discord.to_string();
        assert!(!discord_str.contains("tok_super_secret_99999999"));
        assert!(discord["embeds"][0]["color"].is_u64());
        assert!(discord["embeds"][0]["fields"].is_array());

        let pd_notif = PendingNotification::PagerDuty {
            routing_key: SecretString::from(synth_pd.clone()),
            action: PagerDutyEventAction::Trigger,
            dedup_key: "fp-dedup-123".to_owned(),
            payload: Some(serde_json::json!({ "summary": "High CPU" })),
        };
        let dbg = format!("{pd_notif:?}");
        assert!(!dbg.contains(&synth_pd));
        assert!(dbg.contains("[REDACTED]"));
        assert_eq!(PagerDutyEventAction::Trigger.as_str(), "trigger");
        assert_eq!(PagerDutyEventAction::Acknowledge.as_str(), "acknowledge");
        assert_eq!(PagerDutyEventAction::Resolve.as_str(), "resolve");
    }
}
