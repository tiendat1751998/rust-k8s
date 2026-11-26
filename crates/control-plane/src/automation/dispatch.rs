//! Outside-transaction `PlaybookCommand` RPC / backup dispatcher with output scrubbing & audit logging.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use common::{AgentResponse, ErrorCode, InStreamRedactor, NodeId, PlaybookId, UserId, WorkspaceId};
use serde::Serialize;
use serde_json::json;

use crate::AppState;
use crate::automation::playbook_validation::{PlaybookCommand, PlaybookDto, PlaybookTriggerKind};
use crate::backups::BackupTriggerKind;
use crate::backups::dispatch::dispatch_backup_policy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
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
        _ => {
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
