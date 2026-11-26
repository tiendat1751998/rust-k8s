//! SSRF-hardened notification channel test handler (`POST /api/v1/settings/channels/test`) & masked-secret resolver.

use core::fmt;
use std::time::Instant;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse;
use common::{ErrorCode, WorkspaceId};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::alerts::NotifierClient;
use crate::alerts::channel_validation::{
    is_masked_secret_placeholder, mask_channel_secret, validate_telegram_bot_token_str,
    validate_telegram_chat_id_str, validate_webhook_secret_str, validate_webhook_url_str,
};
use crate::alerts::notifiers::NotifierError;
use crate::alerts::rule_validation::map_json_rejection;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Webhook,
    Telegram,
}

impl ChannelKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Telegram => "telegram",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChannelTestOutcome {
    pub channel: ChannelKind,
    pub ok: bool,
    pub latency_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestChannelRequest {
    #[serde(alias = "kind")]
    pub channel: ChannelKind,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default, alias = "webhook_secret_masked")]
    pub webhook_secret: Option<SecretString>,
    #[serde(default, alias = "telegram_bot_token_masked")]
    pub telegram_bot_token: Option<SecretString>,
    #[serde(default)]
    pub telegram_chat_id: Option<String>,
}

impl fmt::Debug for TestChannelRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestChannelRequest")
            .field("channel", &self.channel)
            .field(
                "has_webhook_url",
                &self
                    .webhook_url
                    .as_ref()
                    .is_some_and(|s| !s.trim().is_empty()),
            )
            .field("has_webhook_secret", &self.webhook_secret.is_some())
            .field("has_telegram_bot_token", &self.telegram_bot_token.is_some())
            .field("telegram_chat_id", &self.telegram_chat_id)
            .finish()
    }
}

pub(crate) fn non_empty_str(val: Option<&serde_json::Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Resolves an optional/masked secret against stored configuration when the target endpoint is unchanged.
pub(crate) fn resolve_masked_secret(
    prev_secret: Option<&str>,
    incoming: Option<Option<&SecretString>>,
    target_present: bool,
    target_changed: bool,
    field_name: &str,
    validate_raw: fn(&str) -> Result<String, AppError>,
) -> Result<Option<String>, AppError> {
    match incoming {
        None => {
            if !target_present || target_changed {
                Ok(None)
            } else {
                Ok(prev_secret.map(str::to_owned))
            }
        }
        Some(None) => Ok(None),
        Some(Some(raw)) => {
            let trimmed = raw.expose_secret().trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if is_masked_secret_placeholder(trimmed) {
                if !target_present || target_changed {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "masked {field_name} placeholder cannot be used without an unchanged stored channel"
                        ),
                    ));
                }
                let Some(stored) = prev_secret.filter(|s| !s.is_empty()) else {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("masked {field_name} placeholder has no matching stored secret"),
                    ));
                };
                if trimmed == "[CONFIGURED]"
                    || trimmed == "[REDACTED]"
                    || trimmed == mask_channel_secret(stored)
                {
                    return Ok(Some(stored.to_owned()));
                }
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("masked {field_name} placeholder does not match stored secret"),
                ));
            }
            Ok(Some(validate_raw(trimmed)?))
        }
    }
}

/// `POST /api/v1/settings/channels/test` (`admin`) — Executes SSRF-hardened delivery strictly outside DB TX.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn test_channel(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    payload: Result<Json<TestChannelRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let stored_opt: Option<sqlx::types::Json<serde_json::Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;

    let stored_raw = stored_opt
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace not found"))?
        .0;
    let stored =
        crate::crypto::decrypt_settings_secrets(&state.crypto, ws.workspace_id, &stored_raw)
            .await?;
    let notifier = NotifierClient::from_config(&state.config);
    let outcome = execute_channel_test(&notifier, ws.workspace_id, &stored, &req).await;

    let ok_flag = outcome.is_ok();
    let latency_ms = outcome.as_ref().map_or(0, |o| o.latency_ms);
    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "settings.channel_tested",
            target_type: "workspace",
            target_id: &ws.workspace_id.to_string(),
            metadata: serde_json::json!({
                "channel": req.channel.as_str(),
                "ok": ok_flag,
                "latency_ms": latency_ms,
            }),
            ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    Ok(ok_json(&req_id, outcome?))
}

/// Runs one synthetic Webhook or Telegram delivery using `NotifierClient` outside any DB TX.
pub async fn execute_channel_test(
    notifier: &NotifierClient,
    workspace_id: WorkspaceId,
    stored_settings: &serde_json::Value,
    req: &TestChannelRequest,
) -> Result<ChannelTestOutcome, AppError> {
    let started = Instant::now();
    let res = match req.channel {
        ChannelKind::Webhook => {
            let prev_url = non_empty_str(stored_settings.get("webhook_url"));
            let prev_secret = non_empty_str(stored_settings.get("webhook_secret"));
            let target_url = match req
                .webhook_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => validate_webhook_url_str(raw)?,
                None => prev_url.clone().ok_or_else(|| {
                    AppError::new(ErrorCode::InvalidInput, "webhook_url is not configured")
                })?,
            };
            let secret = resolve_masked_secret(
                prev_secret.as_deref(),
                req.webhook_secret.as_ref().map(Some),
                true,
                Some(target_url.as_str()) != prev_url.as_deref(),
                "webhook_secret",
                validate_webhook_secret_str,
            )?
            .map(SecretString::from);

            let body = serde_json::json!({
                "event": "settings.channel_test",
                "workspace_id": workspace_id,
                "message": "k8sagents-rust synthetic notification test",
                "timestamp": chrono::Utc::now(),
            });
            notifier
                .send_webhook_json(&target_url, secret.as_ref(), None, &body)
                .await
        }
        ChannelKind::Telegram => {
            let prev_chat = non_empty_str(stored_settings.get("telegram_chat_id"));
            let prev_tok = non_empty_str(stored_settings.get("telegram_bot_token"));
            let chat_id = match req
                .telegram_chat_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => validate_telegram_chat_id_str(raw)?,
                None => prev_chat.clone().ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "telegram_chat_id is not configured",
                    )
                })?,
            };
            let bot_token = resolve_masked_secret(
                prev_tok.as_deref(),
                req.telegram_bot_token.as_ref().map(Some),
                true,
                Some(chat_id.as_str()) != prev_chat.as_deref(),
                "telegram_bot_token",
                validate_telegram_bot_token_str,
            )?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "telegram_bot_token is not configured",
                )
            })?;

            notifier
                .send_telegram_message(
                    &SecretString::from(bot_token),
                    &chat_id,
                    "k8sagents-rust synthetic notification test",
                )
                .await
        }
    };

    res.map_err(map_notifier_error)?;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ChannelTestOutcome {
        channel: req.channel,
        ok: true,
        latency_ms,
    })
}

fn map_notifier_error(err: NotifierError) -> AppError {
    match err {
        NotifierError::InvalidUrl(_)
        | NotifierError::InvalidPayload(_)
        | NotifierError::SsrfBlocked(_)
        | NotifierError::RedirectBlocked(_) => {
            AppError::new(ErrorCode::InvalidInput, err.to_string())
        }
        NotifierError::Transport(ref msg) if msg.contains("timed out") => {
            AppError::new(ErrorCode::UpstreamTimeout, err.to_string())
        }
        NotifierError::DnsFailed(_)
        | NotifierError::HttpStatus { .. }
        | NotifierError::Transport(_)
        | NotifierError::ResponseTooLarge => {
            AppError::new(ErrorCode::AgentUnreachable, err.to_string())
        }
    }
}
