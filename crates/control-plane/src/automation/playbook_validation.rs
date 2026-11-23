//! Closed `PlaybookCommand` allowlist, `PlaybookTriggerKind`, and trigger/cooldown boundary validation.

use core::fmt;
use core::str::FromStr;

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, ErrorCode, NodeId, PlaybookId, PolicyId, RuleId, ValidatedUnitName, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::AlertSeverity;
use crate::backups::{next_cron_after, validate_cron_expr};
use crate::error::AppError;

pub const DEFAULT_COOLDOWN_SECS: i32 = 300;
pub const MIN_COOLDOWN_SECS: i32 = 60;
pub const MAX_COOLDOWN_SECS: i32 = 86_400;
const MAX_PLAYBOOK_NAME_LEN: usize = 120;

pub(crate) const PLAYBOOK_COLUMNS: &str = "id, workspace_id, name, trigger_kind, trigger_filter, \
    compiled_command, pre_approved, enabled, next_run_at, locked_until, last_triggered_at, created_at";

/// Trigger classes enforced by `automation_playbooks.trigger_kind` SQL constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookTriggerKind {
    Incident,
    NodeOffline,
    Cron,
}

impl PlaybookTriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::NodeOffline => "node_offline",
            Self::Cron => "cron",
        }
    }
}

impl fmt::Display for PlaybookTriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlaybookTriggerKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "incident" => Ok(Self::Incident),
            "node_offline" => Ok(Self::NodeOffline),
            "cron" => Ok(Self::Cron),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid trigger_kind '{other}'; expected incident, node_offline, or cron"),
            )),
        }
    }
}

/// Strictly closed automation command allowlist (`OpenHostPty`, `RunRestore`, `DrainNode`, raw shell impossible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaybookCommand {
    RestartContainer {
        node_id: NodeId,
        container_id: String,
    },
    ScaleSwarmService {
        node_id: NodeId,
        service_id: String,
        replicas: u16,
    },
    RunBackup {
        policy_id: PolicyId,
    },
    InspectHost {
        node_id: NodeId,
    },
    ReadJournal {
        node_id: NodeId,
        unit: ValidatedUnitName,
        lines: u16,
    },
}

impl PlaybookCommand {
    /// Parses untrusted JSON and validates parameters by delegating to `common::AgentCommand::validate`.
    pub fn parse_and_validate(raw: &serde_json::Value) -> Result<Self, AppError> {
        let cmd: Self = serde_json::from_value(raw.clone()).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid compiled_command: {err}"),
            )
        })?;
        cmd.validate()?;
        Ok(cmd)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        match self {
            Self::RestartContainer { container_id, .. } => AgentCommand::RestartContainer {
                container_id: container_id.clone(),
            }
            .validate()?,
            Self::ScaleSwarmService {
                service_id,
                replicas,
                ..
            } => {
                if *replicas > 500 {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "scale_swarm_service replicas must be <= 500",
                    ));
                }
                AgentCommand::ScaleSwarmService {
                    service_id: service_id.clone(),
                    replicas: *replicas,
                }
                .validate()?;
            }
            Self::RunBackup { .. } => {}
            Self::InspectHost { .. } => AgentCommand::InspectHost {}.validate()?,
            Self::ReadJournal { unit, lines, .. } => {
                if !(1..=200).contains(lines) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "read_journal lines must be between 1 and 200",
                    ));
                }
                AgentCommand::ReadJournal {
                    unit: unit.clone(),
                    lines: *lines,
                }
                .validate()?;
            }
        }
        Ok(())
    }

    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::RestartContainer { .. } => "restart_container",
            Self::ScaleSwarmService { .. } => "scale_swarm_service",
            Self::RunBackup { .. } => "run_backup",
            Self::InspectHost { .. } => "inspect_host",
            Self::ReadJournal { .. } => "read_journal",
        }
    }

    pub fn target_node_id(&self) -> Option<NodeId> {
        match self {
            Self::RestartContainer { node_id, .. }
            | Self::ScaleSwarmService { node_id, .. }
            | Self::InspectHost { node_id }
            | Self::ReadJournal { node_id, .. } => Some(*node_id),
            Self::RunBackup { .. } => None,
        }
    }

    pub fn to_agent_command(&self) -> Option<(NodeId, AgentCommand)> {
        match self {
            Self::RestartContainer {
                node_id,
                container_id,
            } => Some((
                *node_id,
                AgentCommand::RestartContainer {
                    container_id: container_id.clone(),
                },
            )),
            Self::ScaleSwarmService {
                node_id,
                service_id,
                replicas,
            } => Some((
                *node_id,
                AgentCommand::ScaleSwarmService {
                    service_id: service_id.clone(),
                    replicas: *replicas,
                },
            )),
            Self::InspectHost { node_id } => Some((*node_id, AgentCommand::InspectHost {})),
            Self::ReadJournal {
                node_id,
                unit,
                lines,
            } => Some((
                *node_id,
                AgentCommand::ReadJournal {
                    unit: unit.clone(),
                    lines: *lines,
                },
            )),
            Self::RunBackup { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePlaybookRequest {
    pub name: String,
    pub trigger_kind: String,
    #[serde(default)]
    pub trigger_filter: Option<serde_json::Value>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    pub compiled_command: serde_json::Value,
    #[serde(default)]
    pub pre_approved: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePlaybookRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub trigger_kind: Option<String>,
    #[serde(default)]
    pub trigger_filter: Option<serde_json::Value>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub compiled_command: Option<serde_json::Value>,
    #[serde(default)]
    pub pre_approved: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListPlaybooksQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub trigger_kind: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookDto {
    pub id: PlaybookId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub trigger_kind: PlaybookTriggerKind,
    pub trigger_filter: serde_json::Value,
    pub compiled_command: PlaybookCommand,
    pub pre_approved: bool,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_triggered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ValidatedPlaybookInput {
    pub name: String,
    pub trigger_kind: PlaybookTriggerKind,
    pub trigger_filter: serde_json::Value,
    pub compiled_command: PlaybookCommand,
    pub pre_approved: bool,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
}

pub fn validate_create_playbook_request(
    req: &CreatePlaybookRequest,
) -> Result<ValidatedPlaybookInput, AppError> {
    let name = validate_playbook_name(&req.name)?;
    let trigger_kind: PlaybookTriggerKind = req.trigger_kind.parse()?;
    let compiled_command = PlaybookCommand::parse_and_validate(&req.compiled_command)?;
    let raw_filter = req
        .trigger_filter
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let (trigger_filter, next_run_at) =
        validate_trigger_filter(trigger_kind, raw_filter, req.cron_expr.as_deref())?;

    Ok(ValidatedPlaybookInput {
        name,
        trigger_kind,
        trigger_filter,
        compiled_command,
        pre_approved: req.pre_approved.unwrap_or(false),
        enabled: req.enabled.unwrap_or(true),
        next_run_at,
    })
}

pub(crate) fn validate_playbook_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PLAYBOOK_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "playbook name must be 1..=120 non-control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn extract_cooldown_secs(filter: &serde_json::Value) -> Result<i32, AppError> {
    let Some(obj) = filter.as_object() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter must be a JSON object",
        ));
    };
    let Some(val) = obj.get("cooldown_secs") else {
        return Ok(DEFAULT_COOLDOWN_SECS);
    };
    if val.is_null() {
        return Ok(DEFAULT_COOLDOWN_SECS);
    }
    let Some(n) = val.as_i64() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter.cooldown_secs must be an integer between 60 and 86400",
        ));
    };
    if !(i64::from(MIN_COOLDOWN_SECS)..=i64::from(MAX_COOLDOWN_SECS)).contains(&n) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "trigger_filter.cooldown_secs must be between {MIN_COOLDOWN_SECS} and {MAX_COOLDOWN_SECS}"
            ),
        ));
    }
    i32::try_from(n).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "trigger_filter.cooldown_secs must be between {MIN_COOLDOWN_SECS} and {MAX_COOLDOWN_SECS}"
            ),
        )
    })
}

pub(crate) fn validate_trigger_filter(
    trigger_kind: PlaybookTriggerKind,
    raw_filter: serde_json::Value,
    top_level_cron: Option<&str>,
) -> Result<(serde_json::Value, Option<DateTime<Utc>>), AppError> {
    let serde_json::Value::Object(mut map) = raw_filter else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter must be a JSON object",
        ));
    };
    let cooldown = extract_cooldown_secs(&serde_json::Value::Object(map.clone()))?;
    map.insert("cooldown_secs".to_owned(), serde_json::json!(cooldown));

    if let Some(sev_val) = map.get("severity")
        && !sev_val.is_null()
    {
        let raw_sev = sev_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.severity must be a string",
            )
        })?;
        let _: AlertSeverity = raw_sev.parse()?;
    }
    if let Some(node_val) = map.get("node_id")
        && !node_val.is_null()
    {
        let raw_node = node_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.node_id must be a UUID string",
            )
        })?;
        let _: NodeId = raw_node.parse()?;
    }
    if let Some(rule_val) = map.get("rule_id")
        && !rule_val.is_null()
    {
        let raw_rule = rule_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.rule_id must be a UUID string",
            )
        })?;
        let _: RuleId = raw_rule.parse()?;
    }

    let next_run_at = match trigger_kind {
        PlaybookTriggerKind::Cron => {
            let filter_cron = match map.get("cron_expr") {
                Some(v) if !v.is_null() => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            AppError::new(
                                ErrorCode::InvalidInput,
                                "trigger_filter.cron_expr must be a string",
                            )
                        })?
                        .trim()
                        .to_owned(),
                ),
                _ => None,
            };
            let top_cron = top_level_cron.map(str::trim).filter(|s| !s.is_empty());
            let expr = match (filter_cron.as_deref(), top_cron) {
                (Some(f), Some(t)) if f != t => {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "conflicting cron_expr between top-level field and trigger_filter",
                    ));
                }
                (Some(f), _) => f.to_owned(),
                (None, Some(t)) => t.to_owned(),
                (None, None) => {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "cron playbooks require a 5-field cron_expr in trigger_filter",
                    ));
                }
            };
            validate_cron_expr(&expr)?;
            let next = next_cron_after(&expr, Utc::now())?;
            map.insert("cron_expr".to_owned(), serde_json::Value::String(expr));
            Some(next)
        }
        PlaybookTriggerKind::Incident | PlaybookTriggerKind::NodeOffline => {
            if top_level_cron.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron_expr is only allowed when trigger_kind is 'cron'",
                ));
            }
            None
        }
    };

    Ok((serde_json::Value::Object(map), next_run_at))
}

pub(crate) fn row_to_playbook_dto(row: &sqlx::postgres::PgRow) -> Result<PlaybookDto, AppError> {
    let filter: sqlx::types::Json<serde_json::Value> = row.try_get("trigger_filter")?;
    let cmd_json: sqlx::types::Json<serde_json::Value> = row.try_get("compiled_command")?;
    let compiled_command = PlaybookCommand::parse_and_validate(&cmd_json.0)?;
    Ok(PlaybookDto {
        id: PlaybookId::from_uuid(row.try_get("id")?),
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        trigger_kind: row.try_get::<String, _>("trigger_kind")?.parse()?,
        trigger_filter: filter.0,
        compiled_command,
        pre_approved: row.try_get("pre_approved")?,
        enabled: row.try_get("enabled")?,
        next_run_at: row.try_get("next_run_at")?,
        locked_until: row.try_get("locked_until")?,
        last_triggered_at: row.try_get("last_triggered_at")?,
        created_at: row.try_get("created_at")?,
    })
}
