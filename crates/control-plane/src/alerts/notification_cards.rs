//! Rich scrubbed notification payload builders for Webhook, Telegram, Slack (attachments/blocks),
//! Discord (embeds), Email, and PagerDuty Events API v2 (`trigger` / `acknowledge` / `resolve`).

#![forbid(unsafe_code)]

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use common::{InStreamRedactor, IncidentId, NodeId, RuleId, WorkspaceId};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::AlertSeverity;

use super::notifiers::{PagerDutyEventAction, PendingNotification};
use super::smtp::{SmtpConfig, SmtpTlsMode};

const SLACK_COLOR_CRITICAL: &str = "#dc2626";
const SLACK_COLOR_WARNING: &str = "#d97706";
const SLACK_COLOR_INFO: &str = "#2563eb";
const SLACK_COLOR_RESOLVED: &str = "#16a34a";
const DISCORD_COLOR_CRITICAL: u32 = 0x00dc_2626;
const DISCORD_COLOR_WARNING: u32 = 0x00d9_7706;
const DISCORD_COLOR_INFO: u32 = 0x0025_63eb;
const DISCORD_COLOR_RESOLVED: u32 = 0x0016_a34a;

/// Lifecycle phase used for rich Slack/Discord/PagerDuty notification formatting.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IncidentNotificationKind {
    Fired,
    Escalated {
        escalation_after_mins: i32,
    },
    Resolved {
        auto_resolved: bool,
        duration_secs: Option<i64>,
        resolved_value: Option<f64>,
    },
}

/// Optional rich target/metric metadata attached to incident notifications.
#[derive(Debug, Clone, Copy, Default)]
pub struct IncidentRichMeta<'a> {
    pub target: Option<&'a str>,
    pub metric: Option<&'a str>,
    pub observed_value: Option<f64>,
}

fn scrub(raw: &str) -> String {
    InStreamRedactor::redact_str(raw)
}

fn pd_key_dedup_hash(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

fn format_duration_human(secs: i64) -> String {
    let s = secs.max(0);
    let h = s / 3_600;
    let m = (s % 3_600) / 60;
    let rem = s % 60;
    if h > 0 {
        format!("{h}h {m}m {rem}s")
    } else if m > 0 {
        format!("{m}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

fn format_value_opt(v: Option<f64>) -> String {
    match v {
        Some(n) if n.is_finite() => format!("{n:.2}"),
        _ => "n/a".to_owned(),
    }
}

fn slack_color(severity: AlertSeverity, kind: IncidentNotificationKind) -> &'static str {
    if matches!(kind, IncidentNotificationKind::Resolved { .. }) {
        return SLACK_COLOR_RESOLVED;
    }
    match severity {
        AlertSeverity::Critical => SLACK_COLOR_CRITICAL,
        AlertSeverity::Warning => SLACK_COLOR_WARNING,
        AlertSeverity::Info => SLACK_COLOR_INFO,
    }
}

fn discord_color(severity: AlertSeverity, kind: IncidentNotificationKind) -> u32 {
    if matches!(kind, IncidentNotificationKind::Resolved { .. }) {
        return DISCORD_COLOR_RESOLVED;
    }
    match severity {
        AlertSeverity::Critical => DISCORD_COLOR_CRITICAL,
        AlertSeverity::Warning => DISCORD_COLOR_WARNING,
        AlertSeverity::Info => DISCORD_COLOR_INFO,
    }
}

fn lifecycle_status_label(kind: IncidentNotificationKind) -> String {
    match kind {
        IncidentNotificationKind::Fired => "Firing".to_owned(),
        IncidentNotificationKind::Escalated {
            escalation_after_mins,
        } => format!("Escalated (+{escalation_after_mins}m)"),
        IncidentNotificationKind::Resolved {
            auto_resolved: true,
            ..
        } => "Auto-Resolved".to_owned(),
        IncidentNotificationKind::Resolved {
            auto_resolved: false,
            ..
        } => "Resolved".to_owned(),
    }
}

/// Builds a rich Slack Incoming Webhook payload with color bar and Block Kit fields, scrubbed via `InStreamRedactor`.
#[allow(clippy::too_many_arguments)]
pub fn build_slack_rich_payload(
    severity: AlertSeverity,
    kind: IncidentNotificationKind,
    title: &str,
    summary: &str,
    target: Option<&str>,
    metric: Option<&str>,
    observed_value: Option<f64>,
    incident_id: IncidentId,
) -> Value {
    let clean_title = scrub(title);
    let clean_summary = scrub(summary);
    let status_lbl = lifecycle_status_label(kind);
    let prefix = match kind {
        IncidentNotificationKind::Fired => format!("[{severity}]"),
        IncidentNotificationKind::Escalated {
            escalation_after_mins,
        } => format!("[ESCALATED +{escalation_after_mins}m] [{severity}]"),
        IncidentNotificationKind::Resolved { .. } => format!("[RESOLVED] [{severity}]"),
    };
    let header_text: String = format!("{prefix} {clean_title}")
        .chars()
        .take(150)
        .collect();
    let fallback_text = format!("{prefix} {clean_title}: {clean_summary}");
    let target_val = target.map(scrub).unwrap_or_else(|| "workspace".to_owned());
    let metric_val = metric.map(scrub).unwrap_or_else(|| "alert".to_owned());
    let val_str = match kind {
        IncidentNotificationKind::Resolved { resolved_value, .. } => {
            format_value_opt(resolved_value.or(observed_value))
        }
        _ => format_value_opt(observed_value),
    };
    let mut fields = vec![
        json!({ "type": "mrkdwn", "text": format!("*Severity*\n`{severity}`") }),
        json!({ "type": "mrkdwn", "text": format!("*Status*\n{status_lbl}") }),
        json!({ "type": "mrkdwn", "text": format!("*Target*\n{target_val}") }),
        json!({ "type": "mrkdwn", "text": format!("*Metric / Value*\n`{metric_val}` = `{val_str}`") }),
    ];
    if let IncidentNotificationKind::Resolved {
        duration_secs: Some(dur),
        ..
    } = kind
    {
        fields.push(json!({
            "type": "mrkdwn",
            "text": format!("*Duration*\n{}", format_duration_human(dur))
        }));
    }
    fields.push(json!({
        "type": "mrkdwn",
        "text": format!("*Incident*\n`{incident_id}`")
    }));

    json!({
        "text": fallback_text,
        "attachments": [{
            "color": slack_color(severity, kind),
            "blocks": [
                {
                    "type": "header",
                    "text": { "type": "plain_text", "text": header_text }
                },
                {
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": clean_summary }
                },
                {
                    "type": "section",
                    "fields": fields
                }
            ]
        }]
    })
}

/// Builds a rich Discord Webhook payload with structured embed color and fields, scrubbed via `InStreamRedactor`.
#[allow(clippy::too_many_arguments)]
pub fn build_discord_rich_payload(
    severity: AlertSeverity,
    kind: IncidentNotificationKind,
    title: &str,
    summary: &str,
    target: Option<&str>,
    metric: Option<&str>,
    observed_value: Option<f64>,
    timestamp: DateTime<Utc>,
) -> Value {
    let clean_title = scrub(title);
    let clean_summary = scrub(summary);
    let status_lbl = lifecycle_status_label(kind);
    let prefix = match kind {
        IncidentNotificationKind::Fired => format!("[{severity}]"),
        IncidentNotificationKind::Escalated {
            escalation_after_mins,
        } => format!("[ESCALATED +{escalation_after_mins}m] [{severity}]"),
        IncidentNotificationKind::Resolved { .. } => format!("[RESOLVED] [{severity}]"),
    };
    let embed_title: String = format!("{prefix} {clean_title}")
        .chars()
        .take(256)
        .collect();
    let embed_desc: String = clean_summary.chars().take(2000).collect();
    let content: String = format!("{prefix} {clean_title}: {clean_summary}")
        .chars()
        .take(1900)
        .collect();
    let target_val = target.map(scrub).unwrap_or_else(|| "workspace".to_owned());
    let metric_val = metric.map(scrub).unwrap_or_else(|| "alert".to_owned());
    let val_str = match kind {
        IncidentNotificationKind::Resolved { resolved_value, .. } => {
            format_value_opt(resolved_value.or(observed_value))
        }
        _ => format_value_opt(observed_value),
    };
    let mut fields = vec![
        json!({ "name": "Severity", "value": severity.as_str(), "inline": true }),
        json!({ "name": "Status", "value": status_lbl, "inline": true }),
        json!({ "name": "Target", "value": target_val, "inline": true }),
        json!({ "name": "Metric", "value": metric_val, "inline": true }),
        json!({ "name": "Observed Value", "value": val_str, "inline": true }),
    ];
    if let IncidentNotificationKind::Resolved {
        duration_secs: Some(dur),
        ..
    } = kind
    {
        fields.push(json!({
            "name": "Duration",
            "value": format_duration_human(dur),
            "inline": true
        }));
    }

    json!({
        "content": content,
        "embeds": [{
            "title": embed_title,
            "description": embed_desc,
            "color": discord_color(severity, kind),
            "fields": fields,
            "timestamp": timestamp.to_rfc3339(),
        }]
    })
}

fn build_pagerduty_trigger_payload(
    severity: AlertSeverity,
    title: &str,
    summary: &str,
    source: &str,
    timestamp: DateTime<Utc>,
    custom_details: Value,
) -> Value {
    let pd_summary: String = format!("{}: {}", scrub(title), scrub(summary))
        .chars()
        .take(1024)
        .collect();
    let pd_source = scrub(source);
    let safe_source = if pd_source.trim().is_empty() {
        "k8sagents-control-plane".to_owned()
    } else {
        pd_source
    };
    json!({
        "summary": pd_summary,
        "source": safe_source,
        "severity": severity.as_str(),
        "timestamp": timestamp.to_rfc3339(),
        "custom_details": custom_details,
    })
}

fn sanitize_header_line(raw: &str) -> String {
    scrub(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

struct ExpandedDeliveryBundle {
    incident_id: IncidentId,
    fingerprint: String,
    webhook_payload: Value,
    telegram_msg: String,
    slack_payload: Value,
    discord_payload: Value,
    email_subject: String,
    email_body: String,
    pd_action: PagerDutyEventAction,
    pd_payload: Option<Value>,
}

/// Expands alert rule channels for a newly opened incident (signature preserved for existing callers).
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
    notify_channels: &Value,
    ws_settings: &Value,
    opened_at: DateTime<Utc>,
) -> Vec<PendingNotification> {
    build_incident_notifications_with_meta(
        ws_id,
        incident_id,
        rule_id,
        node_id,
        fingerprint,
        severity,
        title,
        summary,
        notify_channels,
        ws_settings,
        opened_at,
        IncidentRichMeta::default(),
    )
}

/// Expands alert rule channels for a newly opened incident with rich target/metric/value context.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_incident_notifications_with_meta(
    ws_id: WorkspaceId,
    incident_id: IncidentId,
    rule_id: Option<RuleId>,
    node_id: Option<NodeId>,
    fingerprint: &str,
    severity: AlertSeverity,
    title: &str,
    summary: &str,
    notify_channels: &Value,
    ws_settings: &Value,
    opened_at: DateTime<Utc>,
    meta: IncidentRichMeta<'_>,
) -> Vec<PendingNotification> {
    let Some(channels) = notify_channels.as_array() else {
        return Vec::new();
    };
    let clean_title = scrub(title);
    let clean_summary = scrub(summary);
    let webhook_payload = json!({
        "event": "incident.fired",
        "workspace_id": ws_id,
        "incident_id": incident_id,
        "rule_id": rule_id,
        "node_id": node_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "title": clean_title,
        "summary": clean_summary,
        "target": meta.target.map(scrub),
        "metric": meta.metric.map(scrub),
        "observed_value": meta.observed_value,
        "opened_at": opened_at,
    });
    let telegram_msg = format!("[{severity}] {clean_title}: {clean_summary}");
    let email_subject = format!("[{severity}] {}", sanitize_header_line(title));
    let email_body = format!(
        "Alert: {clean_title}\nSeverity: {severity}\nSummary: {clean_summary}\nOpened At: {opened_at}\nIncident ID: {incident_id}\n"
    );
    let slack_payload = build_slack_rich_payload(
        severity,
        IncidentNotificationKind::Fired,
        title,
        summary,
        meta.target,
        meta.metric,
        meta.observed_value,
        incident_id,
    );
    let discord_payload = build_discord_rich_payload(
        severity,
        IncidentNotificationKind::Fired,
        title,
        summary,
        meta.target,
        meta.metric,
        meta.observed_value,
        opened_at,
    );
    let pd_source = meta.target.unwrap_or("k8sagents-control-plane");
    let pd_payload = build_pagerduty_trigger_payload(
        severity,
        title,
        summary,
        pd_source,
        opened_at,
        json!({
            "workspace_id": ws_id,
            "incident_id": incident_id,
            "rule_id": rule_id,
            "node_id": node_id,
            "metric": meta.metric.map(scrub),
            "observed_value": meta.observed_value,
        }),
    );
    expand_channels_to_notifications(
        channels,
        ws_settings,
        &ExpandedDeliveryBundle {
            incident_id,
            fingerprint: fingerprint.to_owned(),
            webhook_payload,
            telegram_msg,
            slack_payload,
            discord_payload,
            email_subject,
            email_body,
            pd_action: PagerDutyEventAction::Trigger,
            pd_payload: Some(pd_payload),
        },
        &mut HashSet::new(),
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
    escalation_channels: &Value,
    ws_settings: &Value,
    opened_at: DateTime<Utc>,
    escalated_at: DateTime<Utc>,
    escalation_after_mins: i32,
) -> Vec<PendingNotification> {
    let Some(channels) = escalation_channels.as_array() else {
        return Vec::new();
    };
    let clean_title = scrub(title);
    let clean_summary = scrub(summary);
    let kind = IncidentNotificationKind::Escalated {
        escalation_after_mins,
    };
    let webhook_payload = json!({
        "event": "incident.escalated",
        "escalation_stage": 2,
        "escalation_after_mins": escalation_after_mins,
        "workspace_id": ws_id,
        "incident_id": incident_id,
        "rule_id": rule_id,
        "node_id": node_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "title": clean_title,
        "summary": clean_summary,
        "opened_at": opened_at,
        "escalated_at": escalated_at,
    });
    let telegram_msg = format!(
        "[ESCALATED +{escalation_after_mins}m] [{severity}] {clean_title}: {clean_summary}"
    );
    let email_subject = format!(
        "[ESCALATED +{escalation_after_mins}m] [{severity}] {}",
        sanitize_header_line(title)
    );
    let email_body = format!(
        "Alert Escalated (Stage 2, +{escalation_after_mins}m): {clean_title}\nSeverity: {severity}\nSummary: {clean_summary}\nOpened At: {opened_at}\nEscalated At: {escalated_at}\nIncident ID: {incident_id}\n"
    );
    let slack_payload = build_slack_rich_payload(
        severity,
        kind,
        title,
        summary,
        None,
        None,
        None,
        incident_id,
    );
    let discord_payload = build_discord_rich_payload(
        severity,
        kind,
        title,
        summary,
        None,
        None,
        None,
        escalated_at,
    );
    let pd_payload = build_pagerduty_trigger_payload(
        severity,
        &format!("[ESCALATED +{escalation_after_mins}m] {title}"),
        summary,
        "k8sagents-control-plane",
        escalated_at,
        json!({
            "workspace_id": ws_id,
            "incident_id": incident_id,
            "rule_id": rule_id,
            "node_id": node_id,
            "escalation_stage": 2,
            "escalation_after_mins": escalation_after_mins,
        }),
    );
    expand_channels_to_notifications(
        channels,
        ws_settings,
        &ExpandedDeliveryBundle {
            incident_id,
            fingerprint: fingerprint.to_owned(),
            webhook_payload,
            telegram_msg,
            slack_payload,
            discord_payload,
            email_subject,
            email_body,
            pd_action: PagerDutyEventAction::Trigger,
            pd_payload: Some(pd_payload),
        },
        &mut HashSet::new(),
    )
}

/// Expands primary + optional escalation channels into `[RESOLVED]` notifications (including
/// duration, observed value, rich Slack/Discord cards, and PagerDuty `resolve` deduplicated by routing key).
#[allow(clippy::too_many_arguments)]
pub fn build_incident_resolved_notifications(
    ws_id: WorkspaceId,
    incident_id: IncidentId,
    rule_id: Option<RuleId>,
    node_id: Option<NodeId>,
    fingerprint: &str,
    severity: AlertSeverity,
    title: &str,
    summary: &str,
    primary_channels: &Value,
    escalation_channels: Option<&Value>,
    ws_settings: &Value,
    opened_at: DateTime<Utc>,
    resolved_at: DateTime<Utc>,
    auto_resolved: bool,
    resolved_value: Option<f64>,
    duration_secs: Option<i64>,
    meta: IncidentRichMeta<'_>,
) -> Vec<PendingNotification> {
    let clean_title = scrub(title);
    let clean_summary = scrub(summary);
    let dur_str = duration_secs
        .map(format_duration_human)
        .unwrap_or_else(|| "0s".to_owned());
    let val_str = format_value_opt(resolved_value);
    let kind = IncidentNotificationKind::Resolved {
        auto_resolved,
        duration_secs,
        resolved_value,
    };
    let webhook_payload = json!({
        "event": "incident.resolved",
        "workspace_id": ws_id,
        "incident_id": incident_id,
        "rule_id": rule_id,
        "node_id": node_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "title": clean_title,
        "summary": clean_summary,
        "auto_resolved": auto_resolved,
        "resolved_value": resolved_value,
        "duration_secs": duration_secs,
        "opened_at": opened_at,
        "resolved_at": resolved_at,
    });
    let telegram_msg = format!(
        "[RESOLVED] [{severity}] {clean_title} (duration: {dur_str}, value: {val_str}): {clean_summary}"
    );
    let email_subject = format!("[RESOLVED] [{severity}] {}", sanitize_header_line(title));
    let email_body = format!(
        "Alert Resolved ({}): {clean_title}\nSeverity: {severity}\nDuration: {dur_str}\nObserved Value: {val_str}\nSummary: {clean_summary}\nOpened At: {opened_at}\nResolved At: {resolved_at}\nIncident ID: {incident_id}\n",
        if auto_resolved { "auto" } else { "manual" }
    );
    let slack_payload = build_slack_rich_payload(
        severity,
        kind,
        title,
        summary,
        meta.target,
        meta.metric,
        resolved_value.or(meta.observed_value),
        incident_id,
    );
    let discord_payload = build_discord_rich_payload(
        severity,
        kind,
        title,
        summary,
        meta.target,
        meta.metric,
        resolved_value.or(meta.observed_value),
        resolved_at,
    );
    let bundle = ExpandedDeliveryBundle {
        incident_id,
        fingerprint: fingerprint.to_owned(),
        webhook_payload,
        telegram_msg,
        slack_payload,
        discord_payload,
        email_subject,
        email_body,
        pd_action: PagerDutyEventAction::Resolve,
        pd_payload: None,
    };

    let mut seen_pd_keys: HashSet<[u8; 32]> = HashSet::new();
    let mut out = Vec::new();
    if let Some(arr) = primary_channels.as_array() {
        out.extend(expand_channels_to_notifications(
            arr,
            ws_settings,
            &bundle,
            &mut seen_pd_keys,
        ));
    }
    if let Some(esc) = escalation_channels
        && let Some(arr) = esc.as_array()
    {
        out.extend(expand_channels_to_notifications(
            arr,
            ws_settings,
            &bundle,
            &mut seen_pd_keys,
        ));
    }
    out
}

/// Builds deduplicated PagerDuty-only lifecycle events (`acknowledge` or `resolve`) for manual transitions.
pub fn build_pagerduty_lifecycle_notifications(
    action: PagerDutyEventAction,
    fingerprint: &str,
    primary_channels: &Value,
    escalation_channels: Option<&Value>,
    ws_settings: &Value,
) -> Vec<PendingNotification> {
    let non_empty = |v: Option<&Value>| -> Option<String> {
        v.and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let mut seen_keys: HashSet<[u8; 32]> = HashSet::new();
    let mut out = Vec::new();
    let mut collect = |channels: &Value| {
        let Some(arr) = channels.as_array() else {
            return;
        };
        for ch in arr {
            let key_opt = match ch {
                Value::String(s) if s.trim() == "pagerduty" => {
                    non_empty(ws_settings.get("pagerduty_routing_key"))
                }
                Value::Object(obj)
                    if obj.get("kind").and_then(|v| v.as_str()) == Some("pagerduty") =>
                {
                    non_empty(obj.get("routing_key"))
                }
                _ => None,
            };
            if let Some(key) = key_opt
                && seen_keys.insert(pd_key_dedup_hash(&key))
            {
                out.push(PendingNotification::PagerDuty {
                    routing_key: SecretString::from(key),
                    action,
                    dedup_key: fingerprint.to_owned(),
                    payload: None,
                });
            }
        }
    };
    collect(primary_channels);
    if let Some(esc) = escalation_channels {
        collect(esc);
    }
    out
}

fn expand_channels_to_notifications(
    channels: &[Value],
    ws_settings: &Value,
    bundle: &ExpandedDeliveryBundle,
    seen_pd_keys: &mut HashSet<[u8; 32]>,
) -> Vec<PendingNotification> {
    let non_empty = |v: Option<&Value>| -> Option<String> {
        v.and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let parse_smtp_from_obj = |obj: &serde_json::Map<String, Value>,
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
            Value::String(raw_kind) => match raw_kind.trim() {
                "webhook" => {
                    if let Some(url) = non_empty(ws_settings.get("webhook_url")) {
                        out.push(PendingNotification::Webhook {
                            url,
                            secret: non_empty(ws_settings.get("webhook_secret"))
                                .map(SecretString::from),
                            incident_id: bundle.incident_id,
                            payload: bundle.webhook_payload.clone(),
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
                            message: bundle.telegram_msg.clone(),
                        });
                    }
                }
                "slack" => {
                    if let Some(url) = non_empty(ws_settings.get("slack_webhook_url")) {
                        out.push(PendingNotification::Slack {
                            webhook_url: SecretString::from(url),
                            payload: bundle.slack_payload.clone(),
                        });
                    }
                }
                "discord" => {
                    if let Some(url) = non_empty(ws_settings.get("discord_webhook_url")) {
                        out.push(PendingNotification::Discord {
                            webhook_url: SecretString::from(url),
                            payload: bundle.discord_payload.clone(),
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
                            subject: bundle.email_subject.clone(),
                            body: bundle.email_body.clone(),
                        });
                    }
                }
                "pagerduty" => {
                    if let Some(key) = non_empty(ws_settings.get("pagerduty_routing_key"))
                        && seen_pd_keys.insert(pd_key_dedup_hash(&key))
                    {
                        out.push(PendingNotification::PagerDuty {
                            routing_key: SecretString::from(key),
                            action: bundle.pd_action,
                            dedup_key: bundle.fingerprint.clone(),
                            payload: bundle.pd_payload.clone(),
                        });
                    }
                }
                _ => {}
            },
            Value::Object(obj) => {
                let ch_kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                match ch_kind {
                    "webhook" => {
                        if let Some(url) = non_empty(obj.get("url")) {
                            out.push(PendingNotification::Webhook {
                                url,
                                secret: non_empty(obj.get("secret")).map(SecretString::from),
                                incident_id: bundle.incident_id,
                                payload: bundle.webhook_payload.clone(),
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
                                message: bundle.telegram_msg.clone(),
                            });
                        }
                    }
                    "slack" => {
                        if let Some(url) =
                            non_empty(obj.get("webhook_url").or_else(|| obj.get("url")))
                        {
                            out.push(PendingNotification::Slack {
                                webhook_url: SecretString::from(url),
                                payload: bundle.slack_payload.clone(),
                            });
                        }
                    }
                    "discord" => {
                        if let Some(url) =
                            non_empty(obj.get("webhook_url").or_else(|| obj.get("url")))
                        {
                            out.push(PendingNotification::Discord {
                                webhook_url: SecretString::from(url),
                                payload: bundle.discord_payload.clone(),
                            });
                        }
                    }
                    "email" => {
                        if let Some(cfg) = parse_smtp_from_obj(obj, "from_email", "to_emails") {
                            out.push(PendingNotification::Email {
                                config: cfg,
                                subject: bundle.email_subject.clone(),
                                body: bundle.email_body.clone(),
                            });
                        }
                    }
                    "pagerduty" => {
                        if let Some(key) = non_empty(obj.get("routing_key"))
                            && seen_pd_keys.insert(pd_key_dedup_hash(&key))
                        {
                            out.push(PendingNotification::PagerDuty {
                                routing_key: SecretString::from(key),
                                action: bundle.pd_action,
                                dedup_key: bundle.fingerprint.clone(),
                                payload: bundle.pd_payload.clone(),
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
