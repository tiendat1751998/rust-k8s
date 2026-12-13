//! Outside-transaction `PlaybookCommand` RPC / backup dispatcher and notification channel test helpers.

use core::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse;
use common::{
    AgentResponse, Capability, ErrorCode, InStreamRedactor, NodeId, PlaybookId, SystemdAction,
    UserId, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::NotifierClient;
use crate::alerts::channels::{
    is_masked_secret_placeholder, mask_channel_secret, validate_discord_webhook_url_str,
    validate_pagerduty_routing_key_str, validate_slack_webhook_url_str, validate_smtp_password_str,
    validate_smtp_username_str, validate_telegram_bot_token_str, validate_telegram_chat_id_str,
    validate_to_emails_list, validate_webhook_secret_str, validate_webhook_url_str,
};
use crate::alerts::notifiers::{NotifierError, PagerDutyEventAction};
use crate::alerts::rules::map_json_rejection;
use crate::alerts::smtp::{
    SmtpConfig, SmtpTlsMode, validate_email_addr, validate_smtp_host, validate_smtp_port,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::playbooks::{PlaybookCommand, PlaybookDto, PlaybookTriggerKind};
use crate::backups::BackupTriggerKind;
use crate::backups::runs::dispatch_backup_policy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::k8s_rescue::{node_rescue_lease_key, release_lease_with_warn};
use crate::workloads::docker::map_agent_err;

pub const PLAYBOOK_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STORED_OUTPUT_CHARS: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookExecutionDto {
    pub playbook_id: PlaybookId,
    pub playbook_name: String,
    pub trigger_source: String,
    pub command_kind: String,
    pub status: String,
    pub duration_ms: u64,
    pub output: Option<String>,
    pub detail: Option<serde_json::Value>,
}

/// Validates and executes a compiled `PlaybookCommand` outside open DB TXs, scrubbing output and writing `audit_events`.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(state, command), fields(workspace_id = %workspace_id, playbook_id = %playbook_id, trigger_source))]
pub async fn execute_playbook_command(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: Option<UserId>,
    request_id: Option<&RequestId>,
    ip_addr: Option<IpAddr>,
    playbook_id: PlaybookId,
    playbook_name: &str,
    trigger_source: &str,
    backup_trigger: BackupTriggerKind,
    command: &PlaybookCommand,
) -> Result<PlaybookExecutionDto, AppError> {
    command.validate()?;
    let started = Instant::now();
    let target_node = command.target_node_id();

    let exec_res: Result<(Option<String>, Option<serde_json::Value>), AppError> = match command {
        PlaybookCommand::RunBackup { policy_id } => dispatch_backup_policy(
            state,
            workspace_id,
            actor_user_id,
            request_id,
            ip_addr,
            *policy_id,
            backup_trigger,
        )
        .await
        .map(|run| {
            let detail = serde_json::to_value(run).ok();
            (Some("backup run dispatched".to_owned()), detail)
        }),
        PlaybookCommand::SystemdOp {
            node_id, action, ..
        } => match command.to_agent_command() {
            None => Err(AppError::new(
                ErrorCode::InternalError,
                "playbook command missing agent dispatch target",
            )),
            Some((target_id, agent_cmd)) if *action == SystemdAction::Status => {
                dispatch_agent_playbook_rpc(state, workspace_id, target_id, agent_cmd).await
            }
            Some((target_id, agent_cmd)) => {
                let lease_key = node_rescue_lease_key(workspace_id, *node_id);
                let lease_owner = Uuid::new_v4();
                match try_acquire_lease_async(
                    &state.pool,
                    &lease_key,
                    lease_owner,
                    state.config.timings.k8s_rescue_lease_ttl,
                )
                .await
                {
                    Ok(true) => {
                        let spawn_state = state.clone();
                        let spawn_key = lease_key;
                        match tokio::spawn(async move {
                            let rpc_res = dispatch_agent_playbook_rpc(
                                &spawn_state,
                                workspace_id,
                                target_id,
                                agent_cmd,
                            )
                            .await;
                            release_lease_with_warn(&spawn_state.pool, &spawn_key, lease_owner)
                                .await;
                            rpc_res
                        })
                        .await
                        {
                            Ok(res) => res,
                            Err(err) => Err(AppError::new(
                                ErrorCode::InternalError,
                                format!("playbook systemd_op task interrupted: {err}"),
                            )),
                        }
                    }
                    Ok(false) => Err(AppError::new(
                        ErrorCode::Conflict,
                        "another node rescue or systemd mutation is currently in progress for this host",
                    )),
                    Err(err) => Err(err),
                }
            }
        },
        PlaybookCommand::RestartContainer { .. }
        | PlaybookCommand::ScaleSwarmService { .. }
        | PlaybookCommand::InspectHost { .. }
        | PlaybookCommand::ReadJournal { .. } => {
            let (node_id, agent_cmd) = command.to_agent_command().ok_or_else(|| {
                AppError::new(
                    ErrorCode::InternalError,
                    "playbook command missing agent dispatch target",
                )
            })?;
            dispatch_agent_playbook_rpc(state, workspace_id, node_id, agent_cmd).await
        }
    };

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match exec_res {
        Ok((output, detail)) => {
            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            record_audit_event(
                &mut tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id,
                    actor_user_id,
                    request_id: request_id.and_then(RequestId::as_uuid),
                    step_up: false,
                    action: "automation.playbook.executed",
                    target_type: "automation_playbook",
                    target_id: &playbook_id.to_string(),
                    metadata: json!({
                        "playbook_id": playbook_id,
                        "playbook_name": playbook_name,
                        "trigger_source": trigger_source,
                        "command_kind": command.kind_name(),
                        "compiled_command": command,
                        "node_id": target_node,
                        "duration_ms": duration_ms,
                        "status": "succeeded",
                        "output": output,
                        "detail": detail,
                    }),
                    ip_addr,
                },
            )
            .await?;
            tx.commit().await?;

            Ok(PlaybookExecutionDto {
                playbook_id,
                playbook_name: playbook_name.to_owned(),
                trigger_source: trigger_source.to_owned(),
                command_kind: command.kind_name().to_owned(),
                status: "succeeded".to_owned(),
                duration_ms,
                output,
                detail,
            })
        }
        Err(err) => {
            let scrubbed_err = scrub_text(err.message());
            if let Ok(mut tx) = begin_workspace_tx(&state.pool, workspace_id).await {
                let audit_res = record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id,
                        actor_user_id,
                        request_id: request_id.and_then(RequestId::as_uuid),
                        step_up: false,
                        action: "automation.playbook.failed",
                        target_type: "automation_playbook",
                        target_id: &playbook_id.to_string(),
                        metadata: json!({
                            "playbook_id": playbook_id,
                            "playbook_name": playbook_name,
                            "trigger_source": trigger_source,
                            "command_kind": command.kind_name(),
                            "compiled_command": command,
                            "node_id": target_node,
                            "duration_ms": duration_ms,
                            "status": "failed",
                            "error_code": err.code(),
                            "error": scrubbed_err,
                        }),
                        ip_addr,
                    },
                )
                .await;
                finish_best_effort_audit(tx, audit_res, playbook_id, "playbook failure").await;
            }
            Err(err)
        }
    }
}

pub(crate) async fn record_skipped_unapproved(
    state: &AppState,
    pb: &PlaybookDto,
    trigger_source: &str,
    dedup_key: &str,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, pb.workspace_id).await?;
    let lock_key = format!("skip_unapproved:{dedup_key}");
    if !crate::ha::try_claim_event_xact_lock(&mut tx, pb.workspace_id, &lock_key).await? {
        tx.commit().await?;
        return Ok(());
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: pb.workspace_id,
            actor_user_id: None,
            request_id: None,
            step_up: false,
            action: "automation.skipped_unapproved",
            target_type: "automation_playbook",
            target_id: &pb.id.to_string(),
            metadata: json!({
                "playbook_id": pb.id,
                "playbook_name": pb.name,
                "trigger_kind": pb.trigger_kind,
                "trigger_source": trigger_source,
                "command_kind": pb.compiled_command.kind_name(),
                "reason": "playbook requires pre_approved=true for unattended execution",
            }),
            ip_addr: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn record_invalid_command_audit(
    state: &AppState,
    workspace_id: WorkspaceId,
    pb_id: PlaybookId,
    trigger_kind: PlaybookTriggerKind,
    err_msg: &str,
) {
    if let Ok(mut tx) = begin_workspace_tx(&state.pool, workspace_id).await {
        let audit_res = record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id,
                actor_user_id: None,
                request_id: None,
                step_up: false,
                action: "automation.playbook.failed",
                target_type: "automation_playbook",
                target_id: &pb_id.to_string(),
                metadata: json!({
                    "playbook_id": pb_id,
                    "trigger_source": trigger_kind.as_str(),
                    "status": "failed",
                    "error": err_msg,
                }),
                ip_addr: None,
            },
        )
        .await;
        finish_best_effort_audit(tx, audit_res, pb_id, "invalid playbook").await;
    }
}

async fn finish_best_effort_audit(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    res: Result<(), sqlx::Error>,
    playbook_id: PlaybookId,
    label: &str,
) {
    match res {
        Ok(()) => {
            if let Err(err) = tx.commit().await {
                tracing::warn!(%playbook_id, error = %err, "failed to commit {label} audit event");
            }
        }
        Err(err) => {
            tracing::warn!(%playbook_id, error = ?err, "failed to write {label} audit event");
        }
    }
}

async fn dispatch_agent_playbook_rpc(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    cmd: common::AgentCommand,
) -> Result<(Option<String>, Option<serde_json::Value>), AppError> {
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(workspace_id, node_id, cmd, PLAYBOOK_RPC_TIMEOUT)
        .await?;
    match resp {
        AgentResponse::CommandOk { message, detail } => {
            let scrubbed_msg = message.as_deref().map(scrub_text);
            let scrubbed_detail = detail.map(scrub_json_value);
            Ok((scrubbed_msg, scrubbed_detail))
        }
        AgentResponse::HostInspect(info) => {
            let detail = serde_json::to_value(info).ok().map(scrub_json_value);
            Ok((Some("host inspected".to_owned()), detail))
        }
        AgentResponse::Error { code, message } => {
            let scrubbed = scrub_text(&message);
            Err(map_agent_err(code, &scrubbed))
        }
        other => {
            tracing::warn!(?other, "unexpected agent response for automation playbook");
            Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "unexpected response returned by edge agent",
            ))
        }
    }
}

fn scrub_text(raw: &str) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    redacted.chars().take(MAX_STORED_OUTPUT_CHARS).collect()
}

fn scrub_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(scrub_text(&s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(scrub_json_value).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Webhook,
    Telegram,
    Slack,
    Discord,
    Email,
    Pagerduty,
}

impl ChannelKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Telegram => "telegram",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Email => "email",
            Self::Pagerduty => "pagerduty",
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
    #[serde(default, alias = "slack_webhook_url_masked")]
    pub slack_webhook_url: Option<SecretString>,
    #[serde(default, alias = "discord_webhook_url_masked")]
    pub discord_webhook_url: Option<SecretString>,
    #[serde(default)]
    pub smtp_host: Option<String>,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_tls_mode: Option<String>,
    #[serde(default)]
    pub smtp_username: Option<String>,
    #[serde(default, alias = "smtp_password_masked")]
    pub smtp_password: Option<SecretString>,
    #[serde(default, alias = "from_email")]
    pub smtp_from_email: Option<String>,
    #[serde(default, alias = "to_emails")]
    pub smtp_to_emails: Option<Vec<String>>,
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
            .field("has_slack_webhook_url", &self.slack_webhook_url.is_some())
            .field(
                "has_discord_webhook_url",
                &self.discord_webhook_url.is_some(),
            )
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("has_smtp_password", &self.smtp_password.is_some())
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

/// HTTP payload accepted by `POST /api/v1/settings/channels/test` (superset of [`TestChannelRequest`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestChannelHttpPayload {
    #[serde(alias = "kind")]
    channel: ChannelKind,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default, alias = "webhook_secret_masked")]
    webhook_secret: Option<SecretString>,
    #[serde(default, alias = "telegram_bot_token_masked")]
    telegram_bot_token: Option<SecretString>,
    #[serde(default)]
    telegram_chat_id: Option<String>,
    #[serde(default, alias = "slack_webhook_url_masked")]
    slack_webhook_url: Option<SecretString>,
    #[serde(default, alias = "discord_webhook_url_masked")]
    discord_webhook_url: Option<SecretString>,
    #[serde(default)]
    smtp_host: Option<String>,
    #[serde(default)]
    smtp_port: Option<u16>,
    #[serde(default)]
    smtp_tls_mode: Option<String>,
    #[serde(default)]
    smtp_username: Option<String>,
    #[serde(default, alias = "smtp_password_masked")]
    smtp_password: Option<SecretString>,
    #[serde(default, alias = "from_email")]
    smtp_from_email: Option<String>,
    #[serde(default, alias = "to_emails")]
    smtp_to_emails: Option<Vec<String>>,
    #[serde(default, alias = "pagerduty_routing_key_masked")]
    pagerduty_routing_key: Option<SecretString>,
}

impl TestChannelHttpPayload {
    fn into_parts(self) -> (TestChannelRequest, Option<SecretString>) {
        (
            TestChannelRequest {
                channel: self.channel,
                webhook_url: self.webhook_url,
                webhook_secret: self.webhook_secret,
                telegram_bot_token: self.telegram_bot_token,
                telegram_chat_id: self.telegram_chat_id,
                slack_webhook_url: self.slack_webhook_url,
                discord_webhook_url: self.discord_webhook_url,
                smtp_host: self.smtp_host,
                smtp_port: self.smtp_port,
                smtp_tls_mode: self.smtp_tls_mode,
                smtp_username: self.smtp_username,
                smtp_password: self.smtp_password,
                smtp_from_email: self.smtp_from_email,
                smtp_to_emails: self.smtp_to_emails,
            },
            self.pagerduty_routing_key,
        )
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
    policy: PolicyEngine,
    payload: Result<Json<TestChannelHttpPayload>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    let (req, pagerduty_routing_key) = map_json_rejection(payload)?.into_parts();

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
    let notifier = if req.channel == ChannelKind::Pagerduty {
        NotifierClient::from_config_for_trusted_pagerduty(&state.config)
    } else {
        NotifierClient::from_config(&state.config)
    };
    let outcome = execute_channel_test_inner(
        &notifier,
        ws.workspace_id,
        &stored,
        &req,
        pagerduty_routing_key.as_ref(),
    )
    .await;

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

/// Runs one synthetic notification channel delivery using `NotifierClient` outside any DB TX.
pub async fn execute_channel_test(
    notifier: &NotifierClient,
    workspace_id: WorkspaceId,
    stored_settings: &serde_json::Value,
    req: &TestChannelRequest,
) -> Result<ChannelTestOutcome, AppError> {
    execute_channel_test_inner(notifier, workspace_id, stored_settings, req, None).await
}

async fn execute_channel_test_inner(
    notifier: &NotifierClient,
    workspace_id: WorkspaceId,
    stored_settings: &serde_json::Value,
    req: &TestChannelRequest,
    pagerduty_routing_key: Option<&SecretString>,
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
        ChannelKind::Slack => {
            let prev = non_empty_str(stored_settings.get("slack_webhook_url"));
            let slack_url = resolve_masked_secret(
                prev.as_deref(),
                req.slack_webhook_url.as_ref().map(Some),
                prev.is_some(),
                false,
                "slack_webhook_url",
                validate_slack_webhook_url_str,
            )?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "slack_webhook_url is not configured",
                )
            })?;
            notifier
                .send_slack_message(
                    &SecretString::from(slack_url),
                    "k8sagents-rust synthetic notification test",
                )
                .await
        }
        ChannelKind::Discord => {
            let prev = non_empty_str(stored_settings.get("discord_webhook_url"));
            let discord_url = resolve_masked_secret(
                prev.as_deref(),
                req.discord_webhook_url.as_ref().map(Some),
                prev.is_some(),
                false,
                "discord_webhook_url",
                validate_discord_webhook_url_str,
            )?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "discord_webhook_url is not configured",
                )
            })?;
            notifier
                .send_discord_message(
                    &SecretString::from(discord_url),
                    "k8sagents-rust synthetic notification test",
                )
                .await
        }
        ChannelKind::Email => {
            let prev_host = non_empty_str(stored_settings.get("smtp_host"));
            let host = match req
                .smtp_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => validate_smtp_host(raw)?,
                None => prev_host.clone().ok_or_else(|| {
                    AppError::new(ErrorCode::InvalidInput, "smtp_host is not configured")
                })?,
            };
            let port = match req.smtp_port {
                Some(p) => validate_smtp_port(p)?,
                None => stored_settings
                    .get("smtp_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u16::try_from(v).ok())
                    .map(validate_smtp_port)
                    .transpose()?
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::InvalidInput, "smtp_port is not configured")
                    })?,
            };
            let tls_mode = match req
                .smtp_tls_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => SmtpTlsMode::parse(raw)?,
                None => non_empty_str(stored_settings.get("smtp_tls_mode"))
                    .as_deref()
                    .map(SmtpTlsMode::parse)
                    .transpose()?
                    .unwrap_or(SmtpTlsMode::Starttls),
            };
            let username = match req
                .smtp_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(validate_smtp_username_str(raw)?),
                None => non_empty_str(stored_settings.get("smtp_username")),
            };
            let prev_pass = non_empty_str(stored_settings.get("smtp_password"));
            let password = resolve_masked_secret(
                prev_pass.as_deref(),
                req.smtp_password.as_ref().map(Some),
                true,
                Some(host.as_str()) != prev_host.as_deref(),
                "smtp_password",
                validate_smtp_password_str,
            )?
            .map(SecretString::from);
            let from_email = match req
                .smtp_from_email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => validate_email_addr(raw, "smtp_from_email")?,
                None => non_empty_str(stored_settings.get("smtp_from_email"))
                    .as_deref()
                    .map(|s| validate_email_addr(s, "smtp_from_email"))
                    .transpose()?
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::InvalidInput, "smtp_from_email is not configured")
                    })?,
            };
            let to_emails = match req.smtp_to_emails.as_deref() {
                Some(list) => validate_to_emails_list(list)?,
                None => {
                    let stored_list: Vec<String> = stored_settings
                        .get("smtp_to_emails")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    validate_to_emails_list(&stored_list)?
                }
            };
            let smtp_cfg = SmtpConfig {
                host,
                port,
                tls_mode,
                username,
                password,
                from_email,
                to_emails,
            };
            notifier
                .send_email(
                    &smtp_cfg,
                    "k8sagents-rust synthetic notification test",
                    "This is a synthetic alert channel verification message from k8sagents-rust.",
                )
                .await
        }
        ChannelKind::Pagerduty => {
            let prev = non_empty_str(stored_settings.get("pagerduty_routing_key"));
            let routing_key = resolve_masked_secret(
                prev.as_deref(),
                pagerduty_routing_key.map(Some),
                prev.is_some(),
                false,
                "pagerduty_routing_key",
                validate_pagerduty_routing_key_str,
            )?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "pagerduty_routing_key is not configured",
                )
            })?;
            let dedup_key = format!("k8sagents-test-{workspace_id}");
            let payload = serde_json::json!({
                "summary": "k8sagents-rust synthetic notification test",
                "source": "k8sagents-control-plane",
                "severity": "info",
                "custom_details": {
                    "event": "settings.channel_test",
                    "workspace_id": workspace_id,
                },
            });
            notifier
                .send_pagerduty_event(
                    &SecretString::from(routing_key),
                    PagerDutyEventAction::Trigger,
                    &dedup_key,
                    Some(&payload),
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
