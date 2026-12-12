//! SSRF-hardened Webhook (`HMAC-SHA256`) and Telegram outbound notifier shared by `T010` & `T012`.

use core::fmt;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
use super::smtp::{SmtpConfig, SmtpDeliveryPolicy, SmtpTlsMode, send_smtp_email};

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
    Slack {
        webhook_url: SecretString,
        text: String,
    },
    Discord {
        webhook_url: SecretString,
        content: String,
    },
    Email {
        config: SmtpConfig,
        subject: String,
        body: String,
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
        let raw_url = webhook_url.expose_secret().trim();
        if !self.config.allows_loopback() {
            super::channels::validate_slack_webhook_url_str(raw_url)
                .map_err(|e| NotifierError::InvalidUrl(e.message().to_owned()))?;
        }
        let body = serde_json::to_vec(&serde_json::json!({ "text": text }))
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
        let raw_url = webhook_url.expose_secret().trim();
        if !self.config.allows_loopback() {
            super::channels::validate_discord_webhook_url_str(raw_url)
                .map_err(|e| NotifierError::InvalidUrl(e.message().to_owned()))?;
        }
        let capped: String = content.chars().take(1900).collect();
        let body = serde_json::to_vec(&serde_json::json!({ "content": capped }))
            .map_err(|err| NotifierError::InvalidPayload(err.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let (url, host, addrs) = self.resolve_and_pin_url(raw_url).await?;
        let client = self.build_pinned_client(&host, &addrs)?;
        self.post_and_validate(&client, url, headers, body, Some(raw_url))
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
                    PendingNotification::Slack { webhook_url, text } => {
                        self.send_slack_message(webhook_url, text).await
                    }
                    PendingNotification::Discord {
                        webhook_url,
                        content,
                    } => self.send_discord_message(webhook_url, content).await,
                    PendingNotification::Email {
                        config,
                        subject,
                        body,
                    } => self.send_email(config, subject, body).await,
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
    let formatted_msg = format!("[{severity}] {title}: {summary}");
    let sanitized_title: String = title
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let email_subject = format!("[{severity}] {}", sanitized_title.trim());
    let email_body = format!(
        "Alert: {title}\nSeverity: {severity}\nSummary: {summary}\nOpened At: {opened_at}\nIncident ID: {incident_id}\n"
    );
    expand_channels_to_notifications(
        channels,
        ws_settings,
        incident_id,
        payload,
        &formatted_msg,
        &email_subject,
        &email_body,
    )
}

/// Expands Stage-2 escalation channels into outbound notifications (`event = "incident.escalated"`,
/// `escalation_stage = 2`, `[ESCALATED +{mins}m] [{severity}]`).
#[allow(clippy::too_many_arguments)]
pub fn build_incident_escalation_notifications(
    ws_id: WorkspaceId,
    incident_id: IncidentId,
    rule_id: Option<RuleId>,
    node_id: Option<NodeId>,
    fingerprint: &str,
    severity: AlertSeverity,
    title: &str,
    summary: &str,
    escalation_channels: &serde_json::Value,
    ws_settings: &serde_json::Value,
    opened_at: DateTime<Utc>,
    escalated_at: DateTime<Utc>,
    escalation_after_mins: i32,
) -> Vec<PendingNotification> {
    let Some(channels) = escalation_channels.as_array() else {
        return Vec::new();
    };
    let payload = serde_json::json!({
        "event": "incident.escalated",
        "escalation_stage": 2,
        "escalation_after_mins": escalation_after_mins,
        "workspace_id": ws_id,
        "incident_id": incident_id,
        "rule_id": rule_id,
        "node_id": node_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "title": title,
        "summary": summary,
        "opened_at": opened_at,
        "escalated_at": escalated_at,
    });
    let formatted_msg =
        format!("[ESCALATED +{escalation_after_mins}m] [{severity}] {title}: {summary}");
    let sanitized_title: String = title
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let email_subject = format!(
        "[ESCALATED +{escalation_after_mins}m] [{severity}] {}",
        sanitized_title.trim()
    );
    let email_body = format!(
        "Alert Escalated (Stage 2, +{escalation_after_mins}m): {title}\nSeverity: {severity}\nSummary: {summary}\nOpened At: {opened_at}\nEscalated At: {escalated_at}\nIncident ID: {incident_id}\n"
    );
    expand_channels_to_notifications(
        channels,
        ws_settings,
        incident_id,
        payload,
        &formatted_msg,
        &email_subject,
        &email_body,
    )
}

fn expand_channels_to_notifications(
    channels: &[serde_json::Value],
    ws_settings: &serde_json::Value,
    incident_id: IncidentId,
    payload: serde_json::Value,
    formatted_msg: &str,
    email_subject: &str,
    email_body: &str,
) -> Vec<PendingNotification> {
    let non_empty = |v: Option<&serde_json::Value>| -> Option<String> {
        v.and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let parse_smtp_from_obj = |obj: &serde_json::Map<String, serde_json::Value>,
                               from_key: &str,
                               to_key: &str|
     -> Option<SmtpConfig> {
        let host = non_empty(obj.get("smtp_host"))?;
        let port = obj
            .get("smtp_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())?;
        let tls_mode = obj
            .get("smtp_tls_mode")
            .and_then(|v| v.as_str())
            .and_then(|s| SmtpTlsMode::parse(s).ok())
            .unwrap_or(SmtpTlsMode::Starttls);
        let from_email = non_empty(obj.get(from_key))?;
        let to_emails: Vec<String> = obj
            .get(to_key)
            .and_then(|v| v.as_array())?
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_owned)
            .collect();
        if to_emails.is_empty() {
            return None;
        }
        Some(SmtpConfig {
            host,
            port,
            tls_mode,
            username: non_empty(obj.get("smtp_username")),
            password: non_empty(obj.get("smtp_password")).map(SecretString::from),
            from_email,
            to_emails,
        })
    };

    let mut out = Vec::new();
    for ch in channels {
        match ch {
            serde_json::Value::String(raw_kind) => match raw_kind.trim() {
                "webhook" => {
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
                "telegram" => {
                    if let (Some(tok), Some(chat)) = (
                        non_empty(ws_settings.get("telegram_bot_token")),
                        non_empty(ws_settings.get("telegram_chat_id")),
                    ) {
                        out.push(PendingNotification::Telegram {
                            bot_token: SecretString::from(tok),
                            chat_id: chat,
                            message: formatted_msg.to_owned(),
                        });
                    }
                }
                "slack" => {
                    if let Some(url) = non_empty(ws_settings.get("slack_webhook_url")) {
                        out.push(PendingNotification::Slack {
                            webhook_url: SecretString::from(url),
                            text: formatted_msg.to_owned(),
                        });
                    }
                }
                "discord" => {
                    if let Some(url) = non_empty(ws_settings.get("discord_webhook_url")) {
                        out.push(PendingNotification::Discord {
                            webhook_url: SecretString::from(url),
                            content: formatted_msg.to_owned(),
                        });
                    }
                }
                "email" => {
                    if let Some(ws_obj) = ws_settings.as_object()
                        && let Some(cfg) =
                            parse_smtp_from_obj(ws_obj, "smtp_from_email", "smtp_to_emails")
                    {
                        out.push(PendingNotification::Email {
                            config: cfg,
                            subject: email_subject.to_owned(),
                            body: email_body.to_owned(),
                        });
                    }
                }
                _ => {}
            },
            serde_json::Value::Object(obj) => {
                let ch_kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                match ch_kind {
                    "webhook" => {
                        if let Some(url) = non_empty(obj.get("url")) {
                            out.push(PendingNotification::Webhook {
                                url,
                                secret: non_empty(obj.get("secret")).map(SecretString::from),
                                incident_id,
                                payload: payload.clone(),
                            });
                        }
                    }
                    "telegram" => {
                        if let (Some(tok), Some(chat)) = (
                            non_empty(obj.get("bot_token")),
                            non_empty(obj.get("chat_id")),
                        ) {
                            out.push(PendingNotification::Telegram {
                                bot_token: SecretString::from(tok),
                                chat_id: chat,
                                message: formatted_msg.to_owned(),
                            });
                        }
                    }
                    "slack" => {
                        if let Some(url) =
                            non_empty(obj.get("webhook_url").or_else(|| obj.get("url")))
                        {
                            out.push(PendingNotification::Slack {
                                webhook_url: SecretString::from(url),
                                text: formatted_msg.to_owned(),
                            });
                        }
                    }
                    "discord" => {
                        if let Some(url) =
                            non_empty(obj.get("webhook_url").or_else(|| obj.get("url")))
                        {
                            out.push(PendingNotification::Discord {
                                webhook_url: SecretString::from(url),
                                content: formatted_msg.to_owned(),
                            });
                        }
                    }
                    "email" => {
                        if let Some(cfg) = parse_smtp_from_obj(obj, "from_email", "to_emails") {
                            out.push(PendingNotification::Email {
                                config: cfg,
                                subject: email_subject.to_owned(),
                                body: email_body.to_owned(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    out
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
    use super::*;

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
}
