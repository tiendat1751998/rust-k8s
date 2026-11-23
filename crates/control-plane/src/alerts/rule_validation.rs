//! Alert rule DTOs and boundary validation (`window_secs`, finite `threshold`, `target_scope`, `notify_channels`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use chrono::{DateTime, Utc};
use common::{ClusterId, ErrorCode, NodeId, RuleId, WorkspaceId};
use serde::{Deserialize, Deserializer, Serialize};

use crate::AlertSeverity;
use crate::alerts::{AlertOperator, MetricKind};
use crate::error::AppError;

pub const MIN_WINDOW_SECS: i32 = 15;
pub const MAX_WINDOW_SECS: i32 = 86_400;
const MAX_RULE_NAME_LEN: usize = 128;
const MAX_SCOPE_NODE_IDS: usize = 200;
const MAX_NOTIFY_CHANNELS: usize = 16;

const fn default_window_secs() -> i32 {
    60
}

const fn default_enabled() -> bool {
    true
}

fn deserialize_double_option<'de, D>(
    deserializer: D,
) -> Result<Option<Option<DateTime<Utc>>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<DateTime<Utc>>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAlertRuleRequest {
    pub name: String,
    pub metric_name: String,
    pub operator: String,
    pub threshold: f64,
    #[serde(default = "default_window_secs")]
    pub window_secs: i32,
    pub severity: String,
    #[serde(default)]
    pub target_scope: Option<serde_json::Value>,
    #[serde(default)]
    pub notify_channels: Option<serde_json::Value>,
    #[serde(default)]
    pub silenced_until: Option<DateTime<Utc>>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAlertRuleRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub metric_name: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub window_secs: Option<i32>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub target_scope: Option<serde_json::Value>,
    #[serde(default)]
    pub notify_channels: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub silenced_until: Option<Option<DateTime<Utc>>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListRulesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRuleDto {
    pub id: RuleId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub metric_name: MetricKind,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub window_secs: i32,
    pub severity: AlertSeverity,
    pub target_scope: serde_json::Value,
    pub notify_channels: serde_json::Value,
    pub silenced_until: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct ValidatedRuleInput {
    pub name: String,
    pub metric_name: MetricKind,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub window_secs: i32,
    pub severity: AlertSeverity,
    pub target_scope: serde_json::Value,
    pub notify_channels: serde_json::Value,
    pub silenced_until: Option<DateTime<Utc>>,
    pub enabled: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn validate_rule_input(
    raw_name: &str,
    raw_metric: &str,
    raw_op: &str,
    threshold: f64,
    window_secs: i32,
    raw_severity: &str,
    target_scope: serde_json::Value,
    notify_channels: serde_json::Value,
    silenced_until: Option<DateTime<Utc>>,
    enabled: bool,
) -> Result<ValidatedRuleInput, AppError> {
    let name = raw_name.trim();
    if name.is_empty() || name.len() > MAX_RULE_NAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rule name must be between 1 and 128 characters",
        ));
    }
    let metric_name: MetricKind = raw_metric.parse()?;
    let operator: AlertOperator = raw_op.parse()?;
    if !threshold.is_finite() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "threshold must be a finite number",
        ));
    }
    if !(MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&window_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("window_secs must be between {MIN_WINDOW_SECS} and {MAX_WINDOW_SECS}"),
        ));
    }
    let severity: AlertSeverity = raw_severity.parse()?;
    validate_target_scope(&target_scope)?;
    validate_notify_channels(&notify_channels)?;

    Ok(ValidatedRuleInput {
        name: name.to_owned(),
        metric_name,
        operator,
        threshold,
        window_secs,
        severity,
        target_scope,
        notify_channels,
        silenced_until,
        enabled,
    })
}

fn validate_target_scope(scope: &serde_json::Value) -> Result<(), AppError> {
    let Some(obj) = scope.as_object() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_scope must be a JSON object",
        ));
    };
    if let Some(node_val) = obj.get("node_id")
        && !node_val.is_null()
    {
        let raw = node_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_id must be a UUID string",
            )
        })?;
        let _: NodeId = raw.parse()?;
    }
    if let Some(cluster_val) = obj.get("cluster_id")
        && !cluster_val.is_null()
    {
        let raw = cluster_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.cluster_id must be a UUID string",
            )
        })?;
        let _: ClusterId = raw.parse()?;
    }
    if let Some(nodes_val) = obj.get("node_ids")
        && !nodes_val.is_null()
    {
        let arr = nodes_val.as_array().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_ids must be an array",
            )
        })?;
        if arr.len() > MAX_SCOPE_NODE_IDS {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_ids exceeds 200 entries",
            ));
        }
        for item in arr {
            let raw = item.as_str().ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "target_scope.node_ids items must be UUIDs",
                )
            })?;
            let _: NodeId = raw.parse()?;
        }
    }
    Ok(())
}

fn validate_notify_channels(channels: &serde_json::Value) -> Result<(), AppError> {
    let Some(arr) = channels.as_array() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "notify_channels must be a JSON array",
        ));
    };
    if arr.len() > MAX_NOTIFY_CHANNELS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "notify_channels exceeds maximum of 16 channels",
        ));
    }
    for entry in arr {
        match entry {
            serde_json::Value::String(kind) => {
                if !matches!(kind.trim(), "webhook" | "telegram") {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("unsupported notify channel '{kind}'"),
                    ));
                }
            }
            serde_json::Value::Object(map) => {
                let kind = map.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "webhook" => {
                        if let Some(raw_url) = map.get("url").and_then(|v| v.as_str()) {
                            let parsed = reqwest::Url::parse(raw_url.trim()).map_err(|_| {
                                AppError::new(ErrorCode::InvalidInput, "invalid webhook URL syntax")
                            })?;
                            if !matches!(parsed.scheme(), "https" | "http")
                                || !parsed.username().is_empty()
                                || parsed.password().is_some()
                            {
                                return Err(AppError::new(
                                    ErrorCode::InvalidInput,
                                    "webhook URL must use http/https without userinfo",
                                ));
                            }
                        }
                    }
                    "telegram" => {}
                    _ => {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            "channel object kind must be 'webhook' or 'telegram'",
                        ));
                    }
                }
            }
            _ => {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "notify_channels entries must be channel names or objects",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn map_json_rejection<T>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(val)) => Ok(val),
        Err(rej) => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid request payload: {}", rej.body_text()),
        )),
    }
}
