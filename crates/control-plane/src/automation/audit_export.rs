//! Bounded Audit Ledger CSV / JSONL export (`GET /api/v1/settings/audit/export` & `/api/v1/audit/export`).
//!
//! Enforces `WorkspaceRole::Admin`, workspace `FORCE`-RLS isolation, `<= 10,000` row ceiling,
//! and strict OWASP CSV formula-injection neutralization (prefixing `'` on leading `=`, `+`, `-`, `@`, `\t`, `\r`).

#![forbid(unsafe_code)]

use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use common::{Capability, ErrorCode};
use serde::Deserialize;
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::audit::{
    AuditEventDto, ListAuditQuery, map_audit_row, parse_audit_filters, push_audit_filter_clauses,
};
use crate::db::begin_workspace_tx;
use crate::error::AppError;

pub const MAX_AUDIT_EXPORT_ROWS: i64 = 10_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditExportFormat {
    #[default]
    Csv,
    Jsonl,
}

#[derive(Debug, Deserialize)]
pub struct ExportAuditQuery {
    #[serde(default)]
    pub format: AuditExportFormat,
    #[serde(default)]
    pub step_up: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Neutralizes spreadsheet formula injection (OWASP CSV Injection) by prefixing `'` whenever a cell
/// begins with `=`, `+`, `-`, `@`, `\t`, `\r`, or `\n` (including after leading whitespace, BOM, or control chars).
pub fn neutralize_csv_formula(raw: &str) -> String {
    let first_after_leading = raw
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}' || c.is_control())
        .chars()
        .next();
    let needs_prefix = matches!(
        raw.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
    ) || matches!(
        first_after_leading,
        Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
    );
    if needs_prefix {
        format!("'{raw}")
    } else {
        raw.to_owned()
    }
}

/// Formats one CSV cell with OWASP formula neutralization and RFC 4180 quoting.
pub fn format_csv_cell(raw: &str) -> String {
    let safe = neutralize_csv_formula(raw);
    let must_quote = safe.contains([',', '"', '\n', '\r']);
    if must_quote {
        let escaped = safe.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        safe
    }
}

/// Serializes audit events into RFC 4180 CSV with OWASP formula-injection neutralization.
pub fn render_audit_csv(events: &[AuditEventDto]) -> String {
    let mut out = String::with_capacity(events.len().saturating_mul(160) + 128);
    out.push_str(
        "occurred_at,id,actor_user_id,actor_email,actor_display_name,step_up,action,target_type,target_id,ip_addr,request_id,metadata\r\n",
    );
    for ev in events {
        let actor_uid = ev.actor_user_id.map(|u| u.to_string()).unwrap_or_default();
        let req_id = ev.request_id.map(|u| u.to_string()).unwrap_or_default();
        let meta_str = serde_json::to_string(&ev.metadata).unwrap_or_else(|_| "{}".to_owned());
        let cols = [
            ev.occurred_at.to_rfc3339(),
            ev.id.to_string(),
            actor_uid,
            ev.actor_email.clone().unwrap_or_default(),
            ev.actor_display_name.clone().unwrap_or_default(),
            ev.step_up.to_string(),
            ev.action.clone(),
            ev.target_type.clone(),
            ev.target_id.clone(),
            ev.ip_addr.clone().unwrap_or_default(),
            req_id,
            meta_str,
        ];
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format_csv_cell(col));
        }
        out.push_str("\r\n");
    }
    out
}

/// Serializes audit events into newline-delimited JSONL.
pub fn render_audit_jsonl(events: &[AuditEventDto]) -> Result<String, AppError> {
    let mut out = String::with_capacity(events.len().saturating_mul(200));
    for ev in events {
        let line = serde_json::to_string(ev).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed serializing audit export row: {err}"),
            )
        })?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// `GET /api/v1/settings/audit/export?format=csv|jsonl&...` and `GET /api/v1/audit/export?...` (`admin`, `<= 10,000` rows).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn export_audit_events(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<ExportAuditQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    policy.require_workspace(Capability::AuditRead, WorkspaceRole::Admin)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid audit export query: {}", rej.body_text()),
        )
    })?;

    let row_cap = query
        .limit
        .unwrap_or(MAX_AUDIT_EXPORT_ROWS)
        .clamp(1, MAX_AUDIT_EXPORT_ROWS);
    let list_query = ListAuditQuery {
        cursor: None,
        limit: None,
        step_up: query.step_up,
        action: query.action,
        actor_user_id: query.actor_user_id,
        actor: query.actor,
        target_type: query.target_type,
        target: query.target,
        from: query.from,
        to: query.to,
        q: query.q,
    };
    let filters = parse_audit_filters(&list_query)?;

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT a.id, a.workspace_id, a.actor_user_id, u.email AS actor_email, \
                u.display_name AS actor_display_name, a.request_id, a.step_up, \
                a.action, a.target_type, a.target_id, a.metadata, \
                host(a.ip_addr) AS ip_addr, a.occurred_at \
         FROM audit_events a \
         LEFT JOIN users u ON u.id = a.actor_user_id \
         WHERE a.workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());
    push_audit_filter_clauses(&mut qb, &filters);
    qb.push(" ORDER BY a.occurred_at DESC, a.id DESC LIMIT ");
    qb.push_bind(row_cap);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        items.push(map_audit_row(row)?);
    }

    let (body_str, content_type, filename) = match query.format {
        AuditExportFormat::Csv => (
            render_audit_csv(&items),
            "text/csv; charset=utf-8",
            "audit-export.csv",
        ),
        AuditExportFormat::Jsonl => (
            render_audit_jsonl(&items)?,
            "application/x-ndjson; charset=utf-8",
            "audit-export.jsonl",
        ),
    };

    let disposition = format!("attachment; filename=\"{filename}\"");
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, private"),
        )
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        builder = builder.header(header::CONTENT_DISPOSITION, val);
    }
    builder.body(Body::from(body_str)).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed building audit export response: {err}"),
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::WorkspaceId;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn csv_formula_injection_is_neutralized_for_all_spreadsheet_triggers() {
        assert_eq!(
            neutralize_csv_formula("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(neutralize_csv_formula("+1+1"), "'+1+1");
        assert_eq!(neutralize_csv_formula("-2+3"), "'-2+3");
        assert_eq!(neutralize_csv_formula("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(neutralize_csv_formula("\t=HYPERLINK()"), "'\t=HYPERLINK()");
        assert_eq!(neutralize_csv_formula("\r=1+1"), "'\r=1+1");
        assert_eq!(neutralize_csv_formula("  =2+2"), "'  =2+2");
        assert_eq!(
            neutralize_csv_formula("\n=CMD|' /C calc'!A0"),
            "'\n=CMD|' /C calc'!A0"
        );
        assert_eq!(neutralize_csv_formula("\u{FEFF}=1+1"), "'\u{FEFF}=1+1");
        assert_eq!(neutralize_csv_formula("\u{000B}+1"), "'\u{000B}+1");
        assert_eq!(neutralize_csv_formula("host.file.moved"), "host.file.moved");
    }

    #[test]
    fn csv_and_jsonl_render_preserve_escaping_and_formula_safety() {
        let ev = AuditEventDto {
            id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new_v4(),
            actor_user_id: None,
            actor_email: Some("admin@example.com".to_owned()),
            actor_display_name: Some("=Admin, \"Ops\"".to_owned()),
            request_id: None,
            step_up: true,
            action: "host.file.moved".to_owned(),
            target_type: "host".to_owned(),
            target_id: "=CMD|' /C calc'!A0".to_owned(),
            metadata: json!({ "note": "ok" }),
            ip_addr: None,
            occurred_at: Utc::now(),
        };
        let csv = render_audit_csv(std::slice::from_ref(&ev));
        assert!(csv.contains("\"'=Admin, \"\"Ops\"\"\""));
        assert!(csv.contains("'=CMD|' /C calc'!A0"));

        let jsonl = render_audit_jsonl(&[ev]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(jsonl.trim()).unwrap();
        assert_eq!(parsed["action"], "host.file.moved");
        assert_eq!(parsed["target_id"], "=CMD|' /C calc'!A0");
    }
}
