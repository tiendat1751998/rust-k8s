//! Stage 8 M8.4 & Stage 9 M9.5 Centralized Fleet Schedule Matrix (`GET /api/v1/automation/schedules/matrix`).
//!
//! Queries ONLY caller-authorized schedule categories (`backup_policy`, `cron_playbook`,
//! `uptime_probe`, `host_cron`, `scheduled_script`) inside 1 workspace RLS transaction
//! (`LIMIT 100`/source, zero N+1, zero edge-agent fan-out).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use axum::extract::State;
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor, NodeId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::next_cron_after;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

/// Bounded per-source cap for `GET /api/v1/automation/schedules/matrix`.
pub const MAX_SCHEDULE_ITEMS_PER_SOURCE: usize = 100;
const SOURCE_FETCH_LIMIT: i64 = (MAX_SCHEDULE_ITEMS_PER_SOURCE as i64) + 1;

/// Closed domain enum identifying the origin of each centralized fleet schedule row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleSourceKind {
    BackupPolicy,
    #[serde(alias = "playbook")]
    CronPlaybook,
    UptimeProbe,
    HostCron,
    ScheduledScript,
}

impl ScheduleSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BackupPolicy => "backup_policy",
            Self::CronPlaybook => "cron_playbook",
            Self::UptimeProbe => "uptime_probe",
            Self::HostCron => "host_cron",
            Self::ScheduledScript => "scheduled_script",
        }
    }

    pub fn parse_path_str(raw: &str) -> Result<Self, AppError> {
        match raw.trim() {
            "backup_policy" => Ok(Self::BackupPolicy),
            "cron_playbook" | "playbook" => Ok(Self::CronPlaybook),
            "uptime_probe" => Ok(Self::UptimeProbe),
            "host_cron" => Ok(Self::HostCron),
            "scheduled_script" => Ok(Self::ScheduledScript),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid schedule source_kind '{other}'"),
            )),
        }
    }
}

/// Normalized schedule entry returned by `GET /api/v1/automation/schedules/matrix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetScheduleItemDto {
    pub id: String,
    pub source_kind: ScheduleSourceKind,
    pub name: String,
    pub schedule_expr: String,
    pub enabled: bool,
    pub node_id: Option<NodeId>,
    pub hostname: Option<String>,
    pub detail: Option<String>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
}

/// Per-category schedule totals computed strictly over authorized items returned to the caller.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetScheduleCountsDto {
    pub total: usize,
    pub backup_policy: usize,
    pub cron_playbook: usize,
    pub uptime_probe: usize,
    pub host_cron: usize,
    #[serde(default)]
    pub scheduled_script: usize,
}

/// Aggregated response for `GET /api/v1/automation/schedules/matrix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetScheduleMatrixResponse {
    pub items: Vec<FleetScheduleItemDto>,
    pub counts: FleetScheduleCountsDto,
    pub visible_kinds: Vec<ScheduleSourceKind>,
    pub truncated: bool,
}

/// `GET /api/v1/automation/schedules/matrix` — Single-TX RLS-scoped multi-source schedule matrix.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_schedule_matrix(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_of_scopes(&[
        (Capability::AutomationRead, WorkspaceRole::Viewer),
        (Capability::BackupsRead, WorkspaceRole::Viewer),
        (Capability::AlertsRead, WorkspaceRole::Viewer),
        (Capability::SysopsRead, WorkspaceRole::Viewer),
        (Capability::ScriptsRun, WorkspaceRole::Operator),
    ])?;

    let can_backups = policy.allows_any_scope(Capability::BackupsRead, WorkspaceRole::Viewer);
    let can_playbooks = policy.allows_any_scope(Capability::AutomationRead, WorkspaceRole::Viewer);
    let can_uptime = policy.allows_any_scope(Capability::AlertsRead, WorkspaceRole::Viewer);
    let can_host_cron = policy.allows_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer);
    let can_scripts = policy.allows_any_scope(Capability::ScriptsRun, WorkspaceRole::Operator);

    // Resolve authorized node sets BEFORE opening the main matrix TX so SQL pushes down
    // node-level IAM filtering strictly before `LIMIT 101` (preventing unauthorized row starvation
    // and `truncated` oracle leaks) without holding two pool connections concurrently.
    let allowed_backup_uuids: Option<Vec<Uuid>> = if can_backups {
        policy
            .resolve_allowed_nodes(&state, Capability::BackupsRead, WorkspaceRole::Viewer, None)
            .await?
            .map(|set| set.iter().map(NodeId::as_uuid).collect())
    } else {
        None
    };
    let allowed_playbook_id_strs: Option<Vec<String>> = if can_playbooks {
        policy
            .resolve_allowed_nodes(
                &state,
                Capability::AutomationRead,
                WorkspaceRole::Viewer,
                None,
            )
            .await?
            .map(|set| set.into_iter().map(|n| n.to_string()).collect())
    } else {
        None
    };
    let allow_workspace_playbooks = policy.allows(
        Capability::AutomationRead,
        PolicyResource::Workspace,
        WorkspaceRole::Viewer,
    );
    let allowed_sysops_uuids: Option<Vec<Uuid>> = if can_host_cron {
        policy
            .resolve_allowed_nodes(&state, Capability::SysopsRead, WorkspaceRole::Viewer, None)
            .await?
            .map(|set| set.iter().map(NodeId::as_uuid).collect())
    } else {
        None
    };
    let allowed_script_uuids: Option<Vec<Uuid>> = if can_scripts {
        policy
            .resolve_allowed_nodes(
                &state,
                Capability::ScriptsRun,
                WorkspaceRole::Operator,
                None,
            )
            .await?
            .map(|set| set.iter().map(NodeId::as_uuid).collect())
    } else {
        None
    };
    let allow_workspace_scripts = policy.allows(
        Capability::ScriptsRun,
        PolicyResource::Workspace,
        WorkspaceRole::Operator,
    );

    let mut visible_kinds = Vec::with_capacity(5);
    let mut items = Vec::new();
    let mut counts = FleetScheduleCountsDto::default();
    let mut truncated = false;
    let now = Utc::now();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;

    if can_backups {
        visible_kinds.push(ScheduleSourceKind::BackupPolicy);
        let rows = if allowed_backup_uuids.as_ref().is_some_and(Vec::is_empty) {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT \
                     bp.id, bp.node_id, bp.name, bp.driver, bp.target_path_or_db, bp.cron_expr, \
                     bp.enabled, bp.next_run_at, \
                     n.cluster_id, n.hostname, \
                     lr.status AS last_status, lr.started_at AS last_run_at \
                 FROM backup_policies bp \
                 LEFT JOIN nodes n \
                     ON n.workspace_id = bp.workspace_id AND n.id = bp.node_id \
                 LEFT JOIN LATERAL ( \
                     SELECT status, started_at \
                     FROM backup_runs br \
                     WHERE br.workspace_id = bp.workspace_id AND br.policy_id = bp.id \
                     ORDER BY br.started_at DESC \
                     LIMIT 1 \
                 ) lr ON true \
                 WHERE bp.workspace_id = $1 \
                   AND ($3::uuid[] IS NULL OR bp.node_id = ANY($3::uuid[])) \
                 ORDER BY bp.next_run_at ASC, bp.name ASC \
                 LIMIT $2",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(SOURCE_FETCH_LIMIT)
            .bind(allowed_backup_uuids.as_deref())
            .fetch_all(&mut *tx)
            .await?
        };

        if rows.len() > MAX_SCHEDULE_ITEMS_PER_SOURCE {
            truncated = true;
        }
        for row in rows.into_iter().take(MAX_SCHEDULE_ITEMS_PER_SOURCE) {
            let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("node_id")?);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            if !policy.allows(
                Capability::BackupsRead,
                PolicyResource::Node {
                    node_id,
                    cluster_id,
                },
                WorkspaceRole::Viewer,
            ) {
                continue;
            }
            let enabled: bool = row.try_get("enabled")?;
            let next_run_raw: DateTime<Utc> = row.try_get("next_run_at")?;
            let driver: String = row.try_get("driver")?;
            let target_path: String = row.try_get("target_path_or_db")?;
            items.push(FleetScheduleItemDto {
                id: row.try_get::<Uuid, _>("id")?.to_string(),
                source_kind: ScheduleSourceKind::BackupPolicy,
                name: row.try_get("name")?,
                schedule_expr: row.try_get("cron_expr")?,
                enabled,
                node_id: Some(node_id),
                hostname: row.try_get("hostname")?,
                detail: Some(format!("{driver}: {target_path}")),
                next_run_at: enabled.then_some(next_run_raw),
                last_run_at: row.try_get("last_run_at")?,
                last_status: row.try_get("last_status")?,
            });
            counts.backup_policy += 1;
        }
    }

    if can_playbooks {
        visible_kinds.push(ScheduleSourceKind::CronPlaybook);
        let no_playbook_targets = !allow_workspace_playbooks
            && allowed_playbook_id_strs.as_ref().is_some_and(Vec::is_empty);
        let rows = if no_playbook_targets {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT \
                     p.id, p.name, p.trigger_filter, p.compiled_command, p.enabled, \
                     p.next_run_at, p.last_triggered_at, \
                     bp.node_id AS backup_node_id, \
                     n.id AS target_node_id, n.cluster_id, n.hostname \
                 FROM automation_playbooks p \
                 LEFT JOIN backup_policies bp \
                     ON bp.workspace_id = p.workspace_id \
                    AND (p.compiled_command->>'kind') = 'run_backup' \
                    AND bp.id::text = (p.compiled_command->>'policy_id') \
                 LEFT JOIN nodes n \
                     ON n.workspace_id = p.workspace_id \
                    AND n.id::text = COALESCE(p.compiled_command->>'node_id', bp.node_id::text) \
                 WHERE p.workspace_id = $1 \
                   AND p.trigger_kind = 'cron' \
                   AND ( \
                       ( \
                           (p.compiled_command->>'kind') != 'run_backup' \
                           AND (p.compiled_command->>'node_id') IS NULL \
                           AND $4::bool \
                       ) \
                       OR ( \
                           COALESCE(p.compiled_command->>'node_id', bp.node_id::text) IS NOT NULL \
                           AND ( \
                               $3::text[] IS NULL \
                               OR COALESCE(p.compiled_command->>'node_id', bp.node_id::text) = ANY($3::text[]) \
                           ) \
                       ) \
                   ) \
                 ORDER BY p.next_run_at ASC NULLS LAST, p.name ASC \
                 LIMIT $2",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(SOURCE_FETCH_LIMIT)
            .bind(allowed_playbook_id_strs.as_deref())
            .bind(allow_workspace_playbooks)
            .fetch_all(&mut *tx)
            .await?
        };

        if rows.len() > MAX_SCHEDULE_ITEMS_PER_SOURCE {
            truncated = true;
        }
        for row in rows.into_iter().take(MAX_SCHEDULE_ITEMS_PER_SOURCE) {
            let cmd: sqlx::types::Json<Value> = row.try_get("compiled_command")?;
            let joined_node_id = row
                .try_get::<Option<Uuid>, _>("target_node_id")?
                .map(NodeId::from_uuid);
            let bp_node_id = row
                .try_get::<Option<Uuid>, _>("backup_node_id")?
                .map(NodeId::from_uuid);
            // Fall back to parsing compiled_command.node_id or backup_policies.node_id so explicit
            // `Deny(AutomationRead, Node, <id>)` still applies fail-closed.
            let cmd_node_id = cmd
                .0
                .get("node_id")
                .and_then(Value::as_str)
                .and_then(|raw| raw.parse::<NodeId>().ok());
            let target_node_id = joined_node_id.or(cmd_node_id).or(bp_node_id);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            let is_run_backup = cmd.0.get("kind").and_then(Value::as_str) == Some("run_backup");
            let allowed = match target_node_id {
                Some(nid) => policy.allows(
                    Capability::AutomationRead,
                    PolicyResource::Node {
                        node_id: nid,
                        cluster_id,
                    },
                    WorkspaceRole::Viewer,
                ),
                // Fail closed for RunBackup if the backing policy is missing (never fall back to Workspace).
                None => !is_run_backup && allow_workspace_playbooks,
            };
            if !allowed {
                continue;
            }
            let filter: sqlx::types::Json<Value> = row.try_get("trigger_filter")?;
            let schedule_expr = filter
                .0
                .get("cron_expr")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let cmd_kind = cmd.0.get("kind").and_then(Value::as_str).map(str::to_owned);
            let enabled: bool = row.try_get("enabled")?;
            let next_run_raw: Option<DateTime<Utc>> = row.try_get("next_run_at")?;
            let last_triggered_at: Option<DateTime<Utc>> = row.try_get("last_triggered_at")?;
            items.push(FleetScheduleItemDto {
                id: row.try_get::<Uuid, _>("id")?.to_string(),
                source_kind: ScheduleSourceKind::CronPlaybook,
                name: row.try_get("name")?,
                schedule_expr,
                enabled,
                node_id: target_node_id,
                hostname: row.try_get("hostname")?,
                detail: cmd_kind,
                next_run_at: if enabled { next_run_raw } else { None },
                last_run_at: last_triggered_at,
                last_status: last_triggered_at.map(|_| "triggered".to_owned()),
            });
            counts.cron_playbook += 1;
        }
    }

    if can_uptime
        && policy.allows(
            Capability::AlertsRead,
            PolicyResource::Workspace,
            WorkspaceRole::Viewer,
        )
    {
        visible_kinds.push(ScheduleSourceKind::UptimeProbe);
        let rows = sqlx::query(
            "SELECT \
                 id, name, url, interval_secs, enabled, last_ok, last_checked_at \
             FROM http_uptime_probes \
             WHERE workspace_id = $1 \
             ORDER BY last_checked_at ASC NULLS FIRST, name ASC \
             LIMIT $2",
        )
        .bind(ws.workspace_id.as_uuid())
        .bind(SOURCE_FETCH_LIMIT)
        .fetch_all(&mut *tx)
        .await?;

        if rows.len() > MAX_SCHEDULE_ITEMS_PER_SOURCE {
            truncated = true;
        }
        for row in rows.into_iter().take(MAX_SCHEDULE_ITEMS_PER_SOURCE) {
            let interval_secs: i32 = row.try_get("interval_secs")?;
            let enabled: bool = row.try_get("enabled")?;
            let last_checked_at: Option<DateTime<Utc>> = row.try_get("last_checked_at")?;
            let last_ok: Option<bool> = row.try_get("last_ok")?;
            let raw_url: String = row.try_get("url")?;
            let next_run_at = enabled.then(|| {
                last_checked_at
                    .map(|ts| ts + ChronoDuration::seconds(i64::from(interval_secs.max(1))))
                    .unwrap_or(now)
            });
            let last_status = last_ok.map(|ok| if ok { "ok" } else { "failed" }.to_owned());
            items.push(FleetScheduleItemDto {
                id: row.try_get::<Uuid, _>("id")?.to_string(),
                source_kind: ScheduleSourceKind::UptimeProbe,
                name: row.try_get("name")?,
                schedule_expr: format!("every {interval_secs}s"),
                enabled,
                node_id: None,
                hostname: None,
                detail: Some(InStreamRedactor::redact_str(&raw_url)),
                next_run_at,
                last_run_at: last_checked_at,
                last_status,
            });
            counts.uptime_probe += 1;
        }
    }

    if can_host_cron {
        visible_kinds.push(ScheduleSourceKind::HostCron);
        let rows = if allowed_sysops_uuids.as_ref().is_some_and(Vec::is_empty) {
            Vec::new()
        } else {
            sqlx::query(
                "WITH latest_cron AS ( \
                     SELECT DISTINCT ON (ae.target_id, ae.metadata->>'slug') \
                         ae.target_id, \
                         ae.action, \
                         ae.metadata, \
                         ae.occurred_at \
                     FROM audit_events ae \
                     WHERE ae.workspace_id = $1 \
                       AND ae.target_type = 'node' \
                       AND ae.action IN ('host.cron.upserted', 'host.cron.deleted') \
                       AND COALESCE(ae.metadata->>'slug', '') <> '' \
                     ORDER BY ae.target_id, ae.metadata->>'slug', ae.chain_seq DESC \
                 ) \
                 SELECT \
                     n.id AS node_id, \
                     n.cluster_id, \
                     n.hostname, \
                     lc.metadata, \
                     lc.occurred_at \
                 FROM latest_cron lc \
                 INNER JOIN nodes n \
                     ON n.workspace_id = $1 \
                    AND n.id::text = lc.target_id \
                 WHERE lc.action = 'host.cron.upserted' \
                   AND ($3::uuid[] IS NULL OR n.id = ANY($3::uuid[])) \
                 ORDER BY n.hostname ASC, lc.metadata->>'slug' ASC \
                 LIMIT $2",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(SOURCE_FETCH_LIMIT)
            .bind(allowed_sysops_uuids.as_deref())
            .fetch_all(&mut *tx)
            .await?
        };

        if rows.len() > MAX_SCHEDULE_ITEMS_PER_SOURCE {
            truncated = true;
        }
        for row in rows.into_iter().take(MAX_SCHEDULE_ITEMS_PER_SOURCE) {
            let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("node_id")?);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            if !policy.allows(
                Capability::SysopsRead,
                PolicyResource::Node {
                    node_id,
                    cluster_id,
                },
                WorkspaceRole::Viewer,
            ) {
                continue;
            }
            let hostname: String = row.try_get("hostname")?;
            let meta: sqlx::types::Json<Value> = row.try_get("metadata")?;
            let occurred_at: DateTime<Utc> = row.try_get("occurred_at")?;
            let slug = meta
                .0
                .get("slug")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if slug.is_empty() {
                continue;
            }
            let schedule_expr = meta
                .0
                .get("schedule")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let enabled = meta
                .0
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let file_path = meta
                .0
                .get("file_path")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let next_run_at = if enabled && !schedule_expr.is_empty() {
                next_cron_after(&schedule_expr, now).ok()
            } else {
                None
            };
            items.push(FleetScheduleItemDto {
                id: format!("{node_id}:{slug}"),
                source_kind: ScheduleSourceKind::HostCron,
                name: slug,
                schedule_expr,
                enabled,
                node_id: Some(node_id),
                hostname: Some(hostname),
                detail: file_path,
                next_run_at,
                last_run_at: Some(occurred_at),
                last_status: Some(if enabled { "active" } else { "disabled" }.to_owned()),
            });
            counts.host_cron += 1;
        }
    }

    if can_scripts {
        visible_kinds.push(ScheduleSourceKind::ScheduledScript);
        let no_script_targets =
            !allow_workspace_scripts && allowed_script_uuids.as_ref().is_some_and(Vec::is_empty);
        let rows = if no_script_targets {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT \
                     st.id, st.name, st.shell, st.cron_expr, st.cron_enabled, \
                     st.cron_target_node_ids, st.last_scheduled_run_at, st.next_run_at, \
                     lr.status AS last_status, lr.started_at AS last_run_started_at \
                 FROM script_templates st \
                 LEFT JOIN LATERAL ( \
                     SELECT status, started_at \
                     FROM script_runs sr \
                     WHERE sr.workspace_id = st.workspace_id AND sr.template_id = st.id \
                     ORDER BY sr.started_at DESC \
                     LIMIT 1 \
                 ) lr ON true \
                 WHERE st.workspace_id = $1 \
                   AND (st.cron_enabled = TRUE OR st.cron_expr IS NOT NULL) \
                   AND ( \
                       $3::uuid[] IS NULL \
                       OR (cardinality(st.cron_target_node_ids) > 0 AND st.cron_target_node_ids <@ $3::uuid[]) \
                       OR (cardinality(st.cron_target_node_ids) = 0 AND $4::bool) \
                   ) \
                 ORDER BY st.next_run_at ASC NULLS LAST, st.name ASC \
                 LIMIT $2",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(SOURCE_FETCH_LIMIT)
            .bind(allowed_script_uuids.as_deref())
            .bind(allow_workspace_scripts)
            .fetch_all(&mut *tx)
            .await?
        };

        if rows.len() > MAX_SCHEDULE_ITEMS_PER_SOURCE {
            truncated = true;
        }
        let capped_rows: Vec<_> = rows
            .into_iter()
            .take(MAX_SCHEDULE_ITEMS_PER_SOURCE)
            .collect();
        let mut all_target_uuids: HashSet<Uuid> = HashSet::new();
        for row in &capped_rows {
            let nids: Vec<Uuid> = row.try_get("cron_target_node_ids")?;
            all_target_uuids.extend(nids);
        }
        let mut node_meta: HashMap<Uuid, (String, Option<ClusterId>)> = HashMap::new();
        if !all_target_uuids.is_empty() {
            let lookup_ids: Vec<Uuid> = all_target_uuids.into_iter().collect();
            let node_rows = sqlx::query(
                "SELECT id, hostname, cluster_id FROM nodes \
                 WHERE workspace_id = $1 AND id = ANY($2::uuid[])",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(&lookup_ids)
            .fetch_all(&mut *tx)
            .await?;
            for nrow in node_rows {
                let nid: Uuid = nrow.try_get("id")?;
                let hname: String = nrow.try_get("hostname")?;
                let cid = nrow
                    .try_get::<Option<Uuid>, _>("cluster_id")?
                    .map(ClusterId::from_uuid);
                node_meta.insert(nid, (hname, cid));
            }
        }

        for row in capped_rows {
            let raw_targets: Vec<Uuid> = row.try_get("cron_target_node_ids")?;
            let allowed = if raw_targets.is_empty() {
                allow_workspace_scripts
            } else {
                raw_targets.iter().all(|uid| {
                    let cid = node_meta.get(uid).and_then(|(_, c)| *c);
                    policy.allows(
                        Capability::ScriptsRun,
                        PolicyResource::Node {
                            node_id: NodeId::from_uuid(*uid),
                            cluster_id: cid,
                        },
                        WorkspaceRole::Operator,
                    )
                })
            };
            if !allowed {
                continue;
            }
            let enabled: bool = row.try_get("cron_enabled")?;
            let next_run_raw: Option<DateTime<Utc>> = row.try_get("next_run_at")?;
            let last_sched_at: Option<DateTime<Utc>> = row.try_get("last_scheduled_run_at")?;
            let last_run_started: Option<DateTime<Utc>> = row.try_get("last_run_started_at")?;
            let shell: String = row.try_get("shell")?;
            let single_node_id =
                (raw_targets.len() == 1).then(|| NodeId::from_uuid(raw_targets[0]));
            let hostname = match raw_targets.len() {
                0 => None,
                1 => node_meta.get(&raw_targets[0]).map(|(h, _)| h.clone()),
                n => Some(format!("{n} hosts")),
            };
            items.push(FleetScheduleItemDto {
                id: row.try_get::<Uuid, _>("id")?.to_string(),
                source_kind: ScheduleSourceKind::ScheduledScript,
                name: row.try_get("name")?,
                schedule_expr: row
                    .try_get::<Option<String>, _>("cron_expr")?
                    .unwrap_or_default(),
                enabled,
                node_id: single_node_id,
                hostname,
                detail: Some(format!("{shell} ({} targets)", raw_targets.len())),
                next_run_at: if enabled { next_run_raw } else { None },
                last_run_at: last_sched_at.or(last_run_started),
                last_status: row.try_get("last_status")?,
            });
            counts.scheduled_script += 1;
        }
    }

    tx.commit().await?;

    items.sort_by(|a, b| {
        match (a.next_run_at, b.next_run_at) {
            (Some(ta), Some(tb)) => ta.cmp(&tb),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
        .then_with(|| a.source_kind.as_str().cmp(b.source_kind.as_str()))
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.id.cmp(&b.id))
    });
    counts.total = items.len();

    Ok(ok_json(
        &req_id,
        FleetScheduleMatrixResponse {
            items,
            counts,
            visible_kinds,
            truncated,
        },
    ))
}
