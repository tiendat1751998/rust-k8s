//! Scoped manual, scheduled (cron), and auto-generated (`auto_deploy`/`auto_drain`) alert maintenance windows.
//!
//! Backed by migration `0024_stage9_devops_suite.sql` & `0025_stage9_devops_suite_hardening.sql`
//! (`alert_maintenance_windows`, `ENABLE + FORCE ROW LEVEL SECURITY`).

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    Capability, ClusterId, DomainError, ErrorCode, GrantEffect, NodeId, ResourceKind, UserId,
    WorkspaceId,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::cron_schedule::CronSchedule;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_WINDOW_NAME_LEN: usize = 128;
const MAX_WINDOW_REASON_LEN: usize = 512;
const MAX_CRON_EXPR_LEN: usize = 128;
pub const MIN_MAINT_DURATION_SECS: i32 = 60;
pub const MAX_MAINT_DURATION_SECS: i32 = 86_400;
const MAX_MANUAL_WINDOW_SPAN_SECS: i64 = 30 * 86_400;
const MAX_LIST_WINDOWS: i64 = 200;
const SCHEDULED_CLAIM_LIMIT: i64 = 100;

/// Target scope hierarchy for alert maintenance suppression (`alert_maintenance_windows.scope_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceScopeKind {
    Workspace,
    Cluster,
    Node,
    DeployApp,
}

impl MaintenanceScopeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Cluster => "cluster",
            Self::Node => "node",
            Self::DeployApp => "deploy_app",
        }
    }
}

impl fmt::Display for MaintenanceScopeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MaintenanceScopeKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "workspace" => Ok(Self::Workspace),
            "cluster" => Ok(Self::Cluster),
            "node" => Ok(Self::Node),
            "deploy_app" => Ok(Self::DeployApp),
            other => Err(DomainError::InvalidInput(format!(
                "invalid scope_kind '{other}'; expected workspace, cluster, node, or deploy_app"
            ))),
        }
    }
}

/// Origin kind for maintenance windows (`alert_maintenance_windows.source_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceSourceKind {
    Manual,
    Scheduled,
    AutoDeploy,
    AutoDrain,
}

impl MaintenanceSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Scheduled => "scheduled",
            Self::AutoDeploy => "auto_deploy",
            Self::AutoDrain => "auto_drain",
        }
    }

    pub const fn is_user_creatable(self) -> bool {
        matches!(self, Self::Manual | Self::Scheduled)
    }

    pub const fn is_auto(self) -> bool {
        matches!(self, Self::AutoDeploy | Self::AutoDrain)
    }
}

impl fmt::Display for MaintenanceSourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MaintenanceSourceKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "manual" => Ok(Self::Manual),
            "scheduled" => Ok(Self::Scheduled),
            "auto_deploy" => Ok(Self::AutoDeploy),
            "auto_drain" => Ok(Self::AutoDrain),
            other => Err(DomainError::InvalidInput(format!(
                "invalid source_kind '{other}'; expected manual, scheduled, auto_deploy, or auto_drain"
            ))),
        }
    }
}

/// Active maintenance window snapshot used during alert evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveMaintenanceWindow {
    pub id: Uuid,
    pub scope_kind: MaintenanceScopeKind,
    pub scope_target_id: Option<Uuid>,
    pub source_kind: MaintenanceSourceKind,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
}

/// Full maintenance window projection returned by `/api/v1/alerts/maintenance-windows`.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceWindowDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub scope_kind: MaintenanceScopeKind,
    pub scope_target_id: Option<Uuid>,
    pub reason: String,
    pub source_kind: MaintenanceSourceKind,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub cron_expr: Option<String>,
    pub duration_secs: Option<i32>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_by: Option<UserId>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub active: bool,
}

#[derive(Debug, Deserialize)]
pub struct ListMaintenanceWindowsQuery {
    #[serde(default)]
    pub active_only: Option<bool>,
}

const fn default_manual_source() -> MaintenanceSourceKind {
    MaintenanceSourceKind::Manual
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMaintenanceWindowRequest {
    pub name: String,
    pub scope_kind: MaintenanceScopeKind,
    #[serde(default)]
    pub scope_target_id: Option<Uuid>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_manual_source")]
    pub source_kind: MaintenanceSourceKind,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub duration_secs: Option<i32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMaintenanceWindowRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub scope_kind: Option<MaintenanceScopeKind>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub scope_target_id: Option<Option<Uuid>>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub source_kind: Option<MaintenanceSourceKind>,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub cron_expr: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub duration_secs: Option<Option<i32>>,
}

const MAINT_COLUMNS: &str = "id, workspace_id, name, scope_kind, scope_target_id, reason, \
    source_kind, starts_at, ends_at, cron_expr, duration_secs, next_run_at, created_by, \
    cancelled_at, created_at";

const MAINT_COLUMNS_MW: &str = "mw.id, mw.workspace_id, mw.name, mw.scope_kind, \
    mw.scope_target_id, mw.reason, mw.source_kind, mw.starts_at, mw.ends_at, mw.cron_expr, \
    mw.duration_secs, mw.next_run_at, mw.created_by, mw.cancelled_at, mw.created_at";

fn map_window_row(
    row: &sqlx::postgres::PgRow,
    now: DateTime<Utc>,
) -> Result<MaintenanceWindowDto, AppError> {
    let starts_at: DateTime<Utc> = row.try_get("starts_at")?;
    let ends_at: DateTime<Utc> = row.try_get("ends_at")?;
    let cancelled_at: Option<DateTime<Utc>> = row.try_get("cancelled_at")?;
    let active = cancelled_at.is_none() && starts_at <= now && now < ends_at;
    Ok(MaintenanceWindowDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        scope_kind: row.try_get::<String, _>("scope_kind")?.parse()?,
        scope_target_id: row.try_get("scope_target_id")?,
        reason: row.try_get("reason")?,
        source_kind: row.try_get::<String, _>("source_kind")?.parse()?,
        starts_at,
        ends_at,
        cron_expr: row.try_get("cron_expr")?,
        duration_secs: row.try_get("duration_secs")?,
        next_run_at: row.try_get("next_run_at")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        cancelled_at,
        created_at: row.try_get("created_at")?,
        active,
    })
}

/// Returns `true` when any active maintenance window suppresses the given alert target.
///
/// Hierarchy:
/// - `Workspace` suppresses all targets in the workspace.
/// - `Cluster(cid)` suppresses cluster `cid` and all nodes/targets in `cid`.
/// - `Node(nid)` suppresses node `nid` and targets on `nid`.
/// - `DeployApp(aid)` suppresses deploy app `aid`.
pub fn is_suppressed_by_maintenance(
    windows: &[ActiveMaintenanceWindow],
    cluster_id: Option<ClusterId>,
    node_id: Option<NodeId>,
    deploy_app_id: Option<Uuid>,
) -> bool {
    let cid_uuid = cluster_id.map(|c| c.as_uuid());
    let nid_uuid = node_id.map(|n| n.as_uuid());
    windows.iter().any(|w| match w.scope_kind {
        MaintenanceScopeKind::Workspace => true,
        MaintenanceScopeKind::Cluster => {
            w.scope_target_id.is_some() && w.scope_target_id == cid_uuid
        }
        MaintenanceScopeKind::Node => w.scope_target_id.is_some() && w.scope_target_id == nid_uuid,
        MaintenanceScopeKind::DeployApp => {
            w.scope_target_id.is_some() && w.scope_target_id == deploy_app_id
        }
    })
}

/// Validates that `scope_target_id` is `None` iff `scope_kind == Workspace`.
pub fn validate_scope_target_pair(
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
) -> Result<(), AppError> {
    match (scope_kind, scope_target_id) {
        (MaintenanceScopeKind::Workspace, None) => Ok(()),
        (MaintenanceScopeKind::Workspace, Some(_)) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "scope_target_id must be omitted when scope_kind is 'workspace'",
        )),
        (_, None) => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("scope_target_id is required when scope_kind is '{scope_kind}'"),
        )),
        (_, Some(_)) => Ok(()),
    }
}

struct ValidatedWindowInput {
    name: String,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    reason: String,
    source_kind: MaintenanceSourceKind,
    starts_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
    cron_expr: Option<String>,
    duration_secs: Option<i32>,
    next_run_at: Option<DateTime<Utc>>,
}

fn validate_duration_secs(d: i32) -> Result<i32, AppError> {
    if (MIN_MAINT_DURATION_SECS..=MAX_MAINT_DURATION_SECS).contains(&d) {
        Ok(d)
    } else {
        Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "duration_secs must be between {MIN_MAINT_DURATION_SECS} and {MAX_MAINT_DURATION_SECS}"
            ),
        ))
    }
}

fn validate_text_field(
    raw: &str,
    field: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<String, AppError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("maintenance window {field} must not contain control characters"),
        ));
    }
    let trimmed = raw.trim();
    if (!allow_empty && trimmed.is_empty()) || trimmed.chars().count() > max_len {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("maintenance window {field} length must be <= {max_len} characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn validate_user_window_input(
    raw_name: &str,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    raw_reason: &str,
    source_kind: MaintenanceSourceKind,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    cron_expr: Option<&str>,
    duration_secs: Option<i32>,
    now: DateTime<Utc>,
) -> Result<ValidatedWindowInput, AppError> {
    if !source_kind.is_user_creatable() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "source_kind '{source_kind}' is reserved for internal automation; expected 'manual' or 'scheduled'"
            ),
        ));
    }
    let name = validate_text_field(raw_name, "name", MAX_WINDOW_NAME_LEN, false)?;
    let reason = validate_text_field(raw_reason, "reason", MAX_WINDOW_REASON_LEN, true)?;
    validate_scope_target_pair(scope_kind, scope_target_id)?;

    match source_kind {
        MaintenanceSourceKind::Manual => {
            if cron_expr.is_some_and(|s| !s.trim().is_empty()) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron_expr is only valid when source_kind is 'scheduled'",
                ));
            }
            let start = starts_at.unwrap_or(now);
            let (end, stored_dur) = match (ends_at, duration_secs) {
                (Some(e), Some(d)) => (e, Some(validate_duration_secs(d)?)),
                (Some(e), None) => (e, None),
                (None, Some(d)) => {
                    let valid_d = validate_duration_secs(d)?;
                    (
                        start + ChronoDuration::seconds(i64::from(valid_d)),
                        Some(valid_d),
                    )
                }
                (None, None) => {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "manual maintenance windows require ends_at or duration_secs",
                    ));
                }
            };
            if end <= start {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "ends_at must be strictly after starts_at",
                ));
            }
            if (end - start).num_seconds() > MAX_MANUAL_WINDOW_SPAN_SECS {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "manual maintenance window duration cannot exceed 30 days",
                ));
            }
            Ok(ValidatedWindowInput {
                name,
                scope_kind,
                scope_target_id,
                reason,
                source_kind,
                starts_at: start,
                ends_at: end,
                cron_expr: None,
                duration_secs: stored_dur,
                next_run_at: None,
            })
        }
        MaintenanceSourceKind::Scheduled => {
            let raw_cron = cron_expr
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "cron_expr is required when source_kind is 'scheduled'",
                    )
                })?;
            if raw_cron.len() > MAX_CRON_EXPR_LEN {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron_expr must be <= 128 characters",
                ));
            }
            let schedule = CronSchedule::parse(raw_cron)?;
            let dur_secs = validate_duration_secs(duration_secs.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "duration_secs (60..=86400) is required when source_kind is 'scheduled'",
                )
            })?)?;
            let first_fire = schedule.next_after(now)?;
            let start = starts_at.unwrap_or(first_fire);
            let end = start + ChronoDuration::seconds(i64::from(dur_secs));
            let next_run = if start > now { start } else { first_fire };
            Ok(ValidatedWindowInput {
                name,
                scope_kind,
                scope_target_id,
                reason,
                source_kind,
                starts_at: start,
                ends_at: end,
                cron_expr: Some(raw_cron.to_owned()),
                duration_secs: Some(dur_secs),
                next_run_at: Some(next_run),
            })
        }
        MaintenanceSourceKind::AutoDeploy | MaintenanceSourceKind::AutoDrain => Err(AppError::new(
            ErrorCode::InvalidInput,
            "auto maintenance windows cannot be created directly via HTTP",
        )),
    }
}

#[derive(Default)]
struct HydratedTargetScope {
    node_cluster_id: Option<ClusterId>,
    app_node_id: Option<NodeId>,
    app_cluster_id: Option<ClusterId>,
    app_namespace: Option<String>,
}

/// Evaluates fail-closed IAM scope rules for maintenance windows, blocking `allowed_cluster_ids`,
/// `allowed_namespaces`, and scoped `Deny` laundering across `Workspace` and `Cluster` scopes.
fn authorize_scope_policy(
    policy: &PolicyEngine,
    cap: Capability,
    min_role: WorkspaceRole,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    hydrated: &HydratedTargetScope,
) -> Result<(), AppError> {
    let perms = policy.effective_permissions_dto();
    match scope_kind {
        MaintenanceScopeKind::Workspace => {
            policy.require_workspace(cap, min_role)?;
            if !perms.is_superadmin {
                if perms.allowed_cluster_ids.is_some() || perms.allowed_namespaces.is_some() {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "workspace-wide maintenance windows require unrestricted cluster and namespace scope",
                    ));
                }
                let has_scoped_deny = perms.grants.iter().any(|g| {
                    g.effect == GrantEffect::Deny
                        && g.capability == cap
                        && matches!(
                            g.resource_kind,
                            ResourceKind::Wildcard
                                | ResourceKind::Cluster
                                | ResourceKind::Node
                                | ResourceKind::DeployApp
                        )
                });
                if has_scoped_deny {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "workspace-wide maintenance windows are denied when scoped IAM deny grants apply",
                    ));
                }
            }
            Ok(())
        }
        MaintenanceScopeKind::Cluster => {
            let tid = scope_target_id.ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
            })?;
            let cid = ClusterId::from_uuid(tid);
            policy.require_cluster(cap, Some(cid), None, min_role)?;
            if !perms.is_superadmin {
                if perms.allowed_namespaces.is_some() {
                    let cid_str = cid.to_string();
                    let has_explicit_cluster_allow = perms.custom_policy_only
                        && perms.grants.iter().any(|g| {
                            g.effect == GrantEffect::Allow
                                && g.capability == cap
                                && g.resource_kind == ResourceKind::Cluster
                                && g.resource_id.as_deref() == Some(cid_str.as_str())
                        });
                    if !has_explicit_cluster_allow {
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            "namespace-scoped members cannot manage cluster-wide maintenance windows",
                        ));
                    }
                }
                let has_child_deny = perms.grants.iter().any(|g| {
                    g.effect == GrantEffect::Deny
                        && g.capability == cap
                        && matches!(
                            g.resource_kind,
                            ResourceKind::Node | ResourceKind::DeployApp
                        )
                });
                if has_child_deny {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "cluster-scoped maintenance windows are denied when node or deploy-app IAM deny grants apply",
                    ));
                }
            }
            Ok(())
        }
        MaintenanceScopeKind::Node => {
            let tid = scope_target_id.ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
            })?;
            policy.require_node(
                cap,
                NodeId::from_uuid(tid),
                hydrated.node_cluster_id,
                min_role,
            )
        }
        MaintenanceScopeKind::DeployApp => {
            let tid = scope_target_id.ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
            })?;
            policy.require_deploy_app(
                cap,
                tid,
                hydrated.app_node_id,
                hydrated.app_cluster_id,
                hydrated.app_namespace.as_deref(),
                min_role,
            )?;
            if !perms.is_superadmin && !perms.custom_policy_only {
                if let Some(ref allowed) = perms.allowed_cluster_ids
                    && !hydrated
                        .app_cluster_id
                        .is_some_and(|cid| allowed.contains(&cid.as_uuid()))
                {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "deploy app is outside member allowed_cluster_ids scope",
                    ));
                }
                if let Some(ref allowed_ns) = perms.allowed_namespaces
                    && !hydrated
                        .app_namespace
                        .as_deref()
                        .is_some_and(|ns| allowed_ns.iter().any(|a| a == ns))
                {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "deploy app is outside member allowed_namespaces scope",
                    ));
                }
            }
            Ok(())
        }
    }
}

struct ScopeTargetCheck {
    cap: Capability,
    min_role: WorkspaceRole,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    require_target_exists: bool,
}

/// Fail-closed scoped `PolicyEngine` check + optional workspace target existence verification.
async fn authorize_and_verify_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &PolicyEngine,
    check: ScopeTargetCheck,
) -> Result<(), AppError> {
    let ScopeTargetCheck {
        cap,
        min_role,
        scope_kind,
        scope_target_id,
        require_target_exists,
    } = check;
    match scope_kind {
        MaintenanceScopeKind::Workspace => authorize_scope_policy(
            policy,
            cap,
            min_role,
            scope_kind,
            scope_target_id,
            &HydratedTargetScope::default(),
        ),
        MaintenanceScopeKind::Cluster => {
            authorize_scope_policy(
                policy,
                cap,
                min_role,
                scope_kind,
                scope_target_id,
                &HydratedTargetScope::default(),
            )?;
            if require_target_exists {
                let tid = scope_target_id.ok_or_else(|| {
                    AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
                })?;
                let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2)",
                )
                .bind(tid)
                .bind(workspace_id.as_uuid())
                .fetch_one(&mut *tx)
                .await?;
                tx.commit().await?;
                if !exists {
                    return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
                }
            }
            Ok(())
        }
        MaintenanceScopeKind::Node => {
            let tid = scope_target_id.ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
            })?;
            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            let row =
                sqlx::query("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
                    .bind(tid)
                    .bind(workspace_id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await?;
            tx.commit().await?;
            let hydrated = HydratedTargetScope {
                node_cluster_id: row
                    .as_ref()
                    .and_then(|r| r.try_get::<Option<Uuid>, _>("cluster_id").ok().flatten())
                    .map(ClusterId::from_uuid),
                ..Default::default()
            };
            authorize_scope_policy(
                policy,
                cap,
                min_role,
                scope_kind,
                scope_target_id,
                &hydrated,
            )?;
            if require_target_exists && row.is_none() {
                return Err(AppError::new(ErrorCode::NotFound, "node not found"));
            }
            Ok(())
        }
        MaintenanceScopeKind::DeployApp => {
            let tid = scope_target_id.ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "scope_target_id is required")
            })?;
            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            let row = sqlx::query(
                "SELECT a.node_id, COALESCE(a.cluster_id, n.cluster_id) AS eff_cluster_id, a.k8s_namespace \
                 FROM deploy_apps a \
                 LEFT JOIN nodes n ON n.id = a.node_id AND n.workspace_id = a.workspace_id \
                 WHERE a.id = $1 AND a.workspace_id = $2",
            )
            .bind(tid)
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            let hydrated = match &row {
                Some(r) => HydratedTargetScope {
                    app_node_id: r
                        .try_get::<Option<Uuid>, _>("node_id")?
                        .map(NodeId::from_uuid),
                    app_cluster_id: r
                        .try_get::<Option<Uuid>, _>("eff_cluster_id")?
                        .map(ClusterId::from_uuid),
                    app_namespace: r.try_get::<Option<String>, _>("k8s_namespace")?,
                    ..Default::default()
                },
                None => HydratedTargetScope::default(),
            };
            authorize_scope_policy(
                policy,
                cap,
                min_role,
                scope_kind,
                scope_target_id,
                &hydrated,
            )?;
            if require_target_exists && row.is_none() {
                return Err(AppError::new(ErrorCode::NotFound, "deploy app not found"));
            }
            Ok(())
        }
    }
}

async fn record_window_audit(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    action: &'static str,
    dto: &MaintenanceWindowDto,
) -> Result<(), AppError> {
    record_audit_event(
        tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action,
            target_type: "alert_maintenance_window",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "name": dto.name,
                "scope_kind": dto.scope_kind.as_str(),
                "scope_target_id": dto.scope_target_id,
                "source_kind": dto.source_kind.as_str(),
                "starts_at": dto.starts_at,
                "ends_at": dto.ends_at,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    Ok(())
}

async fn load_existing_window_for_write(
    state: &AppState,
    ws_id: WorkspaceId,
    policy: &PolicyEngine,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<MaintenanceWindowDto, AppError> {
    let mut tx_read = begin_workspace_tx(&state.pool, ws_id).await?;
    let existing = sqlx::query(&format!(
        "SELECT {MAINT_COLUMNS} FROM alert_maintenance_windows WHERE id = $1 AND workspace_id = $2"
    ))
    .bind(id)
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx_read)
    .await?;
    tx_read.commit().await?;
    let Some(existing_row) = existing else {
        policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "maintenance window not found",
        ));
    };
    let cur = map_window_row(&existing_row, now)?;
    authorize_and_verify_scope(
        state,
        ws_id,
        policy,
        ScopeTargetCheck {
            cap: Capability::AlertsWrite,
            min_role: WorkspaceRole::Operator,
            scope_kind: cur.scope_kind,
            scope_target_id: cur.scope_target_id,
            require_target_exists: false,
        },
    )
    .await?;
    Ok(cur)
}

/// `GET /api/v1/alerts/maintenance-windows` (`alerts:read` / `viewer+`, per-row hydrated IAM filtering).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_maintenance_windows(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListMaintenanceWindowsQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::AlertsRead, WorkspaceRole::Viewer)?;

    let now = Utc::now();
    let active_only = query.active_only.unwrap_or(false);
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {MAINT_COLUMNS_MW}, n.cluster_id AS node_cluster_id, a.node_id AS app_node_id, \
                COALESCE(a.cluster_id, an.cluster_id) AS app_cluster_id, a.k8s_namespace AS app_k8s_namespace \
         FROM alert_maintenance_windows mw \
         LEFT JOIN nodes n \
             ON mw.scope_kind = 'node' AND n.id = mw.scope_target_id AND n.workspace_id = mw.workspace_id \
         LEFT JOIN deploy_apps a \
             ON mw.scope_kind = 'deploy_app' AND a.id = mw.scope_target_id AND a.workspace_id = mw.workspace_id \
         LEFT JOIN nodes an \
             ON a.node_id IS NOT NULL AND an.id = a.node_id AND an.workspace_id = mw.workspace_id \
         WHERE mw.workspace_id = $1 \
           AND ($2 = FALSE OR (mw.cancelled_at IS NULL AND mw.starts_at <= $3 AND mw.ends_at > $3)) \
         ORDER BY mw.starts_at DESC, mw.id DESC LIMIT $4"
    ))
    .bind(ws.workspace_id.as_uuid())
    .bind(active_only)
    .bind(now)
    .bind(MAX_LIST_WINDOWS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let dto = map_window_row(row, now)?;
        let hydrated = HydratedTargetScope {
            node_cluster_id: row
                .try_get::<Option<Uuid>, _>("node_cluster_id")?
                .map(ClusterId::from_uuid),
            app_node_id: row
                .try_get::<Option<Uuid>, _>("app_node_id")?
                .map(NodeId::from_uuid),
            app_cluster_id: row
                .try_get::<Option<Uuid>, _>("app_cluster_id")?
                .map(ClusterId::from_uuid),
            app_namespace: row.try_get::<Option<String>, _>("app_k8s_namespace")?,
        };
        if authorize_scope_policy(
            &policy,
            Capability::AlertsRead,
            WorkspaceRole::Viewer,
            dto.scope_kind,
            dto.scope_target_id,
            &hydrated,
        )
        .is_ok()
        {
            items.push(dto);
        }
    }
    Ok(ok_json(&req_id, items))
}

/// `POST /api/v1/alerts/maintenance-windows` (`alerts:write` + scoped `PolicyResource`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_maintenance_window(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateMaintenanceWindowRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let now = Utc::now();
    let v = validate_user_window_input(
        &req.name,
        req.scope_kind,
        req.scope_target_id,
        req.reason.as_deref().unwrap_or(""),
        req.source_kind,
        req.starts_at,
        req.ends_at,
        req.cron_expr.as_deref(),
        req.duration_secs,
        now,
    )?;

    authorize_and_verify_scope(
        &state,
        ctx.ws.workspace_id,
        &ctx.policy,
        ScopeTargetCheck {
            cap: Capability::AlertsWrite,
            min_role: WorkspaceRole::Operator,
            scope_kind: v.scope_kind,
            scope_target_id: v.scope_target_id,
            require_target_exists: true,
        },
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(&format!(
        "INSERT INTO alert_maintenance_windows \
         (workspace_id, name, scope_kind, scope_target_id, reason, source_kind, \
          starts_at, ends_at, cron_expr, duration_secs, next_run_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         RETURNING {MAINT_COLUMNS}"
    ))
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&v.name)
    .bind(v.scope_kind.as_str())
    .bind(v.scope_target_id)
    .bind(&v.reason)
    .bind(v.source_kind.as_str())
    .bind(v.starts_at)
    .bind(v.ends_at)
    .bind(v.cron_expr.as_deref())
    .bind(v.duration_secs)
    .bind(v.next_run_at)
    .bind(ctx.auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_window_row(&row, now)?;
    record_window_audit(
        &mut tx,
        &state,
        &ctx,
        "alert_maintenance_window.created",
        &dto,
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/alerts/maintenance-windows/{id}` (`alerts:write` + scoped `PolicyResource`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, window_id = %id))]
pub async fn update_maintenance_window(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateMaintenanceWindowRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let now = Utc::now();
    let cur =
        load_existing_window_for_write(&state, ctx.ws.workspace_id, &ctx.policy, id, now).await?;

    if cur.cancelled_at.is_some() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cancelled maintenance window cannot be modified",
        ));
    }
    if !cur.source_kind.is_user_creatable() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "auto-generated maintenance windows cannot be edited; cancel instead",
        ));
    }

    let next_scope_kind = req.scope_kind.unwrap_or(cur.scope_kind);
    let next_target_id = req.scope_target_id.unwrap_or(cur.scope_target_id);
    let next_source_kind = req.source_kind.unwrap_or(cur.source_kind);
    let next_cron = req.cron_expr.unwrap_or(cur.cron_expr);
    let next_dur = req.duration_secs.unwrap_or(cur.duration_secs);
    let v = validate_user_window_input(
        req.name.as_deref().unwrap_or(&cur.name),
        next_scope_kind,
        next_target_id,
        req.reason.as_deref().unwrap_or(&cur.reason),
        next_source_kind,
        Some(req.starts_at.unwrap_or(cur.starts_at)),
        req.ends_at.or(Some(cur.ends_at)),
        next_cron.as_deref(),
        next_dur,
        now,
    )?;

    if (v.scope_kind, v.scope_target_id) != (cur.scope_kind, cur.scope_target_id) {
        authorize_and_verify_scope(
            &state,
            ctx.ws.workspace_id,
            &ctx.policy,
            ScopeTargetCheck {
                cap: Capability::AlertsWrite,
                min_role: WorkspaceRole::Operator,
                scope_kind: v.scope_kind,
                scope_target_id: v.scope_target_id,
                require_target_exists: true,
            },
        )
        .await?;
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let Some(updated) = sqlx::query(&format!(
        "UPDATE alert_maintenance_windows \
         SET name = $3, scope_kind = $4, scope_target_id = $5, reason = $6, \
             source_kind = $7, starts_at = $8, ends_at = $9, cron_expr = $10, \
             duration_secs = $11, next_run_at = $12 \
         WHERE id = $1 AND workspace_id = $2 AND cancelled_at IS NULL \
           AND scope_kind = $13 AND scope_target_id IS NOT DISTINCT FROM $14 \
         RETURNING {MAINT_COLUMNS}"
    ))
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&v.name)
    .bind(v.scope_kind.as_str())
    .bind(v.scope_target_id)
    .bind(&v.reason)
    .bind(v.source_kind.as_str())
    .bind(v.starts_at)
    .bind(v.ends_at)
    .bind(v.cron_expr.as_deref())
    .bind(v.duration_secs)
    .bind(v.next_run_at)
    .bind(cur.scope_kind.as_str())
    .bind(cur.scope_target_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "maintenance window was modified or cancelled concurrently",
        ));
    };

    let dto = map_window_row(&updated, now)?;
    record_window_audit(
        &mut tx,
        &state,
        &ctx,
        "alert_maintenance_window.updated",
        &dto,
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/alerts/maintenance-windows/{id}` — Soft-cancels (`cancelled_at = NOW()`) with scoped IAM & audit.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, window_id = %id))]
pub async fn delete_maintenance_window(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let now = Utc::now();
    let cur =
        load_existing_window_for_write(&state, ctx.ws.workspace_id, &ctx.policy, id, now).await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let Some(updated) = sqlx::query(&format!(
        "UPDATE alert_maintenance_windows \
         SET cancelled_at = COALESCE(cancelled_at, now()) \
         WHERE id = $1 AND workspace_id = $2 \
           AND scope_kind = $3 AND scope_target_id IS NOT DISTINCT FROM $4 \
         RETURNING {MAINT_COLUMNS}"
    ))
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(cur.scope_kind.as_str())
    .bind(cur.scope_target_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "maintenance window was modified concurrently",
        ));
    };

    let dto = map_window_row(&updated, now)?;
    record_window_audit(
        &mut tx,
        &state,
        &ctx,
        "alert_maintenance_window.cancelled",
        &dto,
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// Opens a bounded auto-maintenance window (`auto_deploy` / `auto_drain`) with hard TTL `ends_at`
/// inside an existing workspace-scoped PostgreSQL transaction.
#[allow(clippy::too_many_arguments)]
pub async fn begin_auto_maintenance_window_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    source_kind: MaintenanceSourceKind,
    name: &str,
    reason: &str,
    duration_secs: i32,
    actor_id: Option<UserId>,
) -> Result<Uuid, AppError> {
    if !source_kind.is_auto() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "begin_auto_maintenance_window requires source_kind auto_deploy or auto_drain",
        ));
    }
    validate_scope_target_pair(scope_kind, scope_target_id)?;
    let clamped_dur = duration_secs.clamp(MIN_MAINT_DURATION_SECS, MAX_MAINT_DURATION_SECS);
    let clean_name: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_WINDOW_NAME_LEN)
        .collect();
    let final_name = if clean_name.is_empty() {
        format!("auto-{source_kind}")
    } else {
        clean_name
    };
    let clean_reason: String = reason
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_WINDOW_REASON_LEN)
        .collect();

    let now = Utc::now();
    let ends_at = now + ChronoDuration::seconds(i64::from(clamped_dur));
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO alert_maintenance_windows \
         (workspace_id, name, scope_kind, scope_target_id, reason, source_kind, \
          starts_at, ends_at, duration_secs, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         RETURNING id",
    )
    .bind(workspace_id.as_uuid())
    .bind(&final_name)
    .bind(scope_kind.as_str())
    .bind(scope_target_id)
    .bind(&clean_reason)
    .bind(source_kind.as_str())
    .bind(now)
    .bind(ends_at)
    .bind(clamped_dur)
    .bind(actor_id.map(|u| u.as_uuid()))
    .fetch_one(&mut **tx)
    .await?;
    Ok(id)
}

/// Opens a bounded auto-maintenance window (`auto_deploy` / `auto_drain`) with hard TTL `ends_at`.
#[allow(clippy::too_many_arguments)]
pub async fn begin_auto_maintenance_window(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    source_kind: MaintenanceSourceKind,
    name: &str,
    reason: &str,
    duration_secs: i32,
    actor_id: Option<UserId>,
) -> Result<Uuid, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let id = begin_auto_maintenance_window_in_tx(
        &mut tx,
        workspace_id,
        scope_kind,
        scope_target_id,
        source_kind,
        name,
        reason,
        duration_secs,
        actor_id,
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Cancels a single active auto-maintenance window by ID once the deploy/drain completes.
pub async fn end_auto_maintenance_window(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    window_id: Uuid,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let res = sqlx::query(
        "UPDATE alert_maintenance_windows \
         SET cancelled_at = now() \
         WHERE id = $1 \
           AND workspace_id = $2 \
           AND cancelled_at IS NULL \
           AND source_kind IN ('auto_deploy', 'auto_drain')",
    )
    .bind(window_id)
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// Cancels all active auto-maintenance windows matching `(scope_kind, scope_target_id, source_kind)`.
pub async fn cancel_active_auto_windows_for_target(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    scope_kind: MaintenanceScopeKind,
    scope_target_id: Option<Uuid>,
    source_kind: MaintenanceSourceKind,
) -> Result<u64, AppError> {
    if !source_kind.is_auto() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cancel_active_auto_windows_for_target requires auto_deploy or auto_drain",
        ));
    }
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let res = sqlx::query(
        "UPDATE alert_maintenance_windows \
         SET cancelled_at = now() \
         WHERE workspace_id = $1 \
           AND scope_kind = $2 \
           AND scope_target_id IS NOT DISTINCT FROM $3 \
           AND source_kind = $4 \
           AND cancelled_at IS NULL \
           AND ends_at > now()",
    )
    .bind(workspace_id.as_uuid())
    .bind(scope_kind.as_str())
    .bind(scope_target_id)
    .bind(source_kind.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected())
}

/// Claims due recurring `source_kind = 'scheduled'` windows via `FOR UPDATE SKIP LOCKED`
/// and advances `starts_at`, `ends_at`, and `next_run_at` atomically inside caller's TX.
pub(crate) async fn advance_due_scheduled_windows_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<usize, AppError> {
    let rows = sqlx::query(
        "SELECT id, cron_expr, duration_secs, next_run_at \
         FROM alert_maintenance_windows \
         WHERE workspace_id = $1 \
           AND source_kind = 'scheduled' \
           AND cancelled_at IS NULL \
           AND next_run_at IS NOT NULL \
           AND next_run_at <= $2 \
         ORDER BY next_run_at ASC, id ASC \
         LIMIT $3 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .bind(SCHEDULED_CLAIM_LIMIT)
    .fetch_all(&mut **tx)
    .await?;

    let mut advanced = 0_usize;
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let Some(cron_expr): Option<String> = row.try_get("cron_expr")? else {
            continue;
        };
        let Some(duration_secs): Option<i32> = row.try_get("duration_secs")? else {
            continue;
        };
        let Some(fire_at): Option<DateTime<Utc>> = row.try_get("next_run_at")? else {
            continue;
        };
        let Ok(schedule) = CronSchedule::parse(&cron_expr) else {
            tracing::warn!(workspace_id = %workspace_id, window_id = %id, "skipping scheduled maintenance window with invalid cron_expr");
            continue;
        };
        let dur = ChronoDuration::seconds(i64::from(duration_secs));
        let (new_starts, new_ends) = if fire_at + dur > now {
            (fire_at, fire_at + dur)
        } else {
            let lookback_start = now - dur;
            match schedule.next_after(lookback_start) {
                Ok(recent) if recent <= now => (recent, recent + dur),
                _ => (fire_at, fire_at + dur),
            }
        };
        let next_run = schedule.next_after(now.max(new_starts))?;

        sqlx::query(
            "UPDATE alert_maintenance_windows \
             SET starts_at = $3, ends_at = $4, next_run_at = $5 \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(workspace_id.as_uuid())
        .bind(new_starts)
        .bind(new_ends)
        .bind(next_run)
        .execute(&mut **tx)
        .await?;
        advanced += 1;
    }
    Ok(advanced)
}

/// Loads all currently active, uncancelled maintenance windows for `workspace_id` at `now`.
pub(crate) async fn load_active_windows_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<Vec<ActiveMaintenanceWindow>, AppError> {
    let rows = sqlx::query(
        "SELECT id, scope_kind, scope_target_id, source_kind, starts_at, ends_at \
         FROM alert_maintenance_windows \
         WHERE workspace_id = $1 \
           AND cancelled_at IS NULL \
           AND starts_at <= $2 \
           AND ends_at > $2 \
         ORDER BY starts_at ASC, id ASC",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ActiveMaintenanceWindow {
            id: row.try_get("id")?,
            scope_kind: row.try_get::<String, _>("scope_kind")?.parse()?,
            scope_target_id: row.try_get("scope_target_id")?,
            source_kind: row.try_get::<String, _>("source_kind")?.parse()?,
            starts_at: row.try_get("starts_at")?,
            ends_at: row.try_get("ends_at")?,
        });
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn mk_win(
        scope_kind: MaintenanceScopeKind,
        scope_target_id: Option<Uuid>,
    ) -> ActiveMaintenanceWindow {
        let now = Utc::now();
        ActiveMaintenanceWindow {
            id: Uuid::new_v4(),
            scope_kind,
            scope_target_id,
            source_kind: MaintenanceSourceKind::Manual,
            starts_at: now - ChronoDuration::minutes(5),
            ends_at: now + ChronoDuration::minutes(25),
        }
    }

    #[test]
    fn maintenance_scope_matching_respects_workspace_cluster_node_and_deploy_app() {
        let cid_a = ClusterId::new_v4();
        let cid_b = ClusterId::new_v4();
        let nid_a = NodeId::new_v4();
        let nid_b = NodeId::new_v4();
        let app_a = Uuid::new_v4();
        let app_b = Uuid::new_v4();

        assert!(!is_suppressed_by_maintenance(
            &[],
            Some(cid_a),
            Some(nid_a),
            Some(app_a)
        ));

        let ws_w = [mk_win(MaintenanceScopeKind::Workspace, None)];
        assert!(is_suppressed_by_maintenance(&ws_w, None, None, None));
        assert!(is_suppressed_by_maintenance(
            &ws_w,
            Some(cid_b),
            Some(nid_b),
            Some(app_b)
        ));

        let cl_w = [mk_win(MaintenanceScopeKind::Cluster, Some(cid_a.as_uuid()))];
        assert!(is_suppressed_by_maintenance(
            &cl_w,
            Some(cid_a),
            Some(nid_a),
            None
        ));
        assert!(!is_suppressed_by_maintenance(
            &cl_w,
            Some(cid_b),
            Some(nid_b),
            None
        ));
        assert!(!is_suppressed_by_maintenance(
            &cl_w,
            None,
            Some(nid_a),
            None
        ));

        let node_w = [mk_win(MaintenanceScopeKind::Node, Some(nid_a.as_uuid()))];
        assert!(is_suppressed_by_maintenance(
            &node_w,
            Some(cid_a),
            Some(nid_a),
            None
        ));
        assert!(!is_suppressed_by_maintenance(
            &node_w,
            Some(cid_a),
            Some(nid_b),
            None
        ));

        let app_w = [mk_win(MaintenanceScopeKind::DeployApp, Some(app_a))];
        assert!(is_suppressed_by_maintenance(
            &app_w,
            None,
            None,
            Some(app_a)
        ));
        assert!(!is_suppressed_by_maintenance(
            &app_w,
            None,
            None,
            Some(app_b)
        ));

        assert!(validate_scope_target_pair(MaintenanceScopeKind::Workspace, None).is_ok());
        assert!(
            validate_scope_target_pair(MaintenanceScopeKind::Workspace, Some(Uuid::new_v4()))
                .is_err()
        );
        assert!(validate_scope_target_pair(MaintenanceScopeKind::Node, None).is_err());
        assert!(
            validate_scope_target_pair(MaintenanceScopeKind::Node, Some(nid_a.as_uuid())).is_ok()
        );

        let now = Utc::now();
        assert!(
            validate_user_window_input(
                "blocked-auto",
                MaintenanceScopeKind::Workspace,
                None,
                "",
                MaintenanceSourceKind::AutoDeploy,
                Some(now),
                Some(now + ChronoDuration::minutes(10)),
                None,
                None,
                now,
            )
            .is_err()
        );
        let sched = validate_user_window_input(
            "nightly",
            MaintenanceScopeKind::Workspace,
            None,
            "patch window",
            MaintenanceSourceKind::Scheduled,
            None,
            None,
            Some("0 3 * * *"),
            Some(1800),
            now,
        )
        .unwrap();
        assert!(sched.next_run_at.is_some());
        assert_eq!(
            sched.ends_at - sched.starts_at,
            ChronoDuration::seconds(1800)
        );
    }
}
