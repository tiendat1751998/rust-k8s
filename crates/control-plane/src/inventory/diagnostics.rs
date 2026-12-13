//! Stage 9 M9.3 Zero-SSH Host Diagnostics REST endpoints (`/api/v1/hosts/{id}/diagnostics/*` & `/files/disk-usage`).
//!
//! Stateless handlers routing bounded diagnostic RPCs through `TunnelHub` (`HA_MODE=cluster` mesh-aware):
//! - `POST /api/v1/hosts/{id}/diagnostics/net-probe` (`hosts:read`, `operator+`) + `host.diagnostics.net_probe` audit
//! - `GET  /api/v1/hosts/{id}/diagnostics/sockets` (`hosts:read`, `viewer+`)
//! - `GET  /api/v1/hosts/{id}/diagnostics/kernel-journal` (`sysops:read`, `viewer+`)
//! - `GET  /api/v1/hosts/{id}/diagnostics/sysctl` (`sysops:read`, `viewer+`)
//! - `PUT  /api/v1/hosts/{id}/diagnostics/sysctl` (`sysops:write`, `admin` + Step-Up + `v13` 4-Eyes) + `host.diagnostics.sysctl_applied` audit
//! - `GET  /api/v1/hosts/{id}/diagnostics/ssh-posture` (`sysops:read`, `viewer+`)
//! - `GET  /api/v1/hosts/{id}/files/disk-usage` (`host_files:read`, `admin`)

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, ApplySysctlDropInRequest, Capability, DEFAULT_DU_DEPTH,
    DEFAULT_DU_TOP_N, DEFAULT_KERNEL_JOURNAL_LINES, DiskUsageRequest, ErrorCode, InStreamRedactor,
    InspectSysctlRequest, KernelPriorityJournalRequest, MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES,
    MAX_SYSCTL_ENTRIES, MAX_SYSCTL_KEY_LEN, NetProbeKind, NetProbeRequest, NodeId,
    ValidatedUnitName, is_permanently_denied_systemd_unit,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_HOST_SYSCTL_WRITE, build_host_sysctl_apply_approval_payload};
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::sysops::{
    AuditContextOwned, authorize_sysops_mutation, load_authorized_sysops_node, map_query_rejection,
    map_sysops_agent_err, record_sysops_audit,
};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_JOURNAL_GREP_LEN: usize = 256;
const MAX_JOURNAL_OUTPUT_BYTES: usize = MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES - 8 * 1024;
const WRITABLE_SYSCTL_PREFIXES: [&str; 3] = ["net.", "vm.", "fs."];

/// Security-sensitive sysctl keys permanently denied from remote mutation (mirrors `k8s-agent`).
const DENYLISTED_WRITABLE_SYSCTL_KEYS: &[&str] = &[
    "fs.suid_dumpable",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "fs.protected_fifos",
    "fs.protected_regular",
    "vm.mmap_min_addr",
    "vm.unprivileged_userfaultfd",
    "net.core.bpf_jit_harden",
    "net.core.bpf_jit_enable",
    "net.core.bpf_jit_kallsyms",
];

/// Query parameters for `GET /api/v1/hosts/{id}/diagnostics/kernel-journal`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelPriorityJournalQuery {
    #[serde(default)]
    pub kernel_only: bool,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub max_priority: Option<u8>,
    #[serde(default)]
    pub lines: Option<u16>,
    #[serde(default)]
    pub since_secs: Option<u32>,
    #[serde(default)]
    pub grep: Option<String>,
}

/// Single structured journal record matching `k8s-agent::diagnostics::journal_ext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelJournalEntryDto {
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub priority: Option<u8>,
    #[serde(default)]
    pub unit: Option<String>,
    pub message: String,
}

/// Structured response returned by `GET /api/v1/hosts/{id}/diagnostics/kernel-journal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelPriorityJournalResponse {
    pub kernel_only: bool,
    pub max_priority: Option<u8>,
    pub unit: Option<String>,
    pub lines: u16,
    pub since_secs: Option<u32>,
    pub grep: Option<String>,
    pub entry_count: usize,
    pub truncated: bool,
    pub entries: Vec<KernelJournalEntryDto>,
    pub output: String,
}

#[derive(Debug, Deserialize)]
struct AgentKernelJournalDetail {
    #[serde(default)]
    kernel_only: bool,
    #[serde(default)]
    max_priority: Option<u8>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    lines: u16,
    #[serde(default)]
    since_secs: Option<u32>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    entries: Vec<KernelJournalEntryDto>,
}

/// Query parameters for `GET /api/v1/hosts/{id}/diagnostics/sysctl`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectSysctlQuery {
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

/// Query parameters for `GET /api/v1/hosts/{id}/files/disk-usage`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskUsageQuery {
    pub path: String,
    #[serde(default)]
    pub max_depth: Option<u8>,
    #[serde(default)]
    pub top_n: Option<u16>,
    #[serde(default)]
    pub one_file_system: Option<bool>,
}

/// Returns `true` iff `key` is permitted for remote mutation (`net.`/`vm.`/`fs.` minus security denylist).
pub(crate) fn is_writable_sysctl_key(key: &str) -> bool {
    WRITABLE_SYSCTL_PREFIXES.iter().any(|p| key.starts_with(p))
        && !DENYLISTED_WRITABLE_SYSCTL_KEYS.contains(&key)
}

fn validate_writable_sysctl_keys(req: &ApplySysctlDropInRequest) -> Result<(), AppError> {
    for kv in &req.entries {
        if !is_writable_sysctl_key(&kv.key) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "sysctl key '{}' is forbidden (only non-denylisted net.*/vm.*/fs.* keys are writable)",
                    kv.key
                ),
            ));
        }
    }
    Ok(())
}

/// Rejects explicit URL port `0` (e.g. `http://example.com:0/health`) before touching DB/tunnel.
fn validate_net_probe_http_url_port(req: &NetProbeRequest) -> Result<(), AppError> {
    if req.probe_kind == NetProbeKind::Http
        && let Ok(parsed) = Url::parse(&req.target)
        && parsed.port() == Some(0)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "http net probe URL port must be between 1 and 65535",
        ));
    }
    Ok(())
}

/// Strips userinfo, query strings, and fragments from HTTP probe targets before writing `audit_events`.
pub(crate) fn sanitize_net_probe_target_for_audit(kind: NetProbeKind, target: &str) -> String {
    if kind == NetProbeKind::Http
        && let Ok(parsed) = Url::parse(target)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme();
        let path = parsed.path();
        let rebuilt = match parsed.port() {
            Some(port) => format!("{scheme}://{host}:{port}{path}"),
            None => format!("{scheme}://{host}{path}"),
        };
        return InStreamRedactor::redact_str(&rebuilt);
    }
    InStreamRedactor::redact_str(target)
}

fn normalize_optional_filter(
    raw: Option<String>,
    field: &str,
    max_len: usize,
) -> Result<Option<String>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.contains('\0') || val.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must not contain NUL or control characters"),
        ));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > max_len {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} length exceeds maximum {max_len} bytes"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn is_denied_journal_unit_label(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(unit) = ValidatedUnitName::parse(trimmed)
        && is_permanently_denied_systemd_unit(&unit)
    {
        return true;
    }
    let head = trimmed
        .split(['[', ':', ' '])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let stem = head.rsplit('/').next().unwrap_or(head).trim();
    if !stem.is_empty()
        && let Ok(unit) = ValidatedUnitName::parse(stem)
        && is_permanently_denied_systemd_unit(&unit)
    {
        return true;
    }
    false
}

fn format_journal_entry_line(entry: &KernelJournalEntryDto) -> String {
    match (&entry.timestamp, entry.priority, &entry.unit) {
        (Some(t), Some(p), Some(u)) => format!("{t} [p{p}] {u}: {}", entry.message),
        (Some(t), Some(p), None) => format!("{t} [p{p}] {}", entry.message),
        (Some(t), None, Some(u)) => format!("{t} {u}: {}", entry.message),
        (Some(t), None, None) => format!("{t} {}", entry.message),
        (None, _, Some(u)) => format!("{u}: {}", entry.message),
        (None, _, None) => entry.message.clone(),
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn decode_kernel_journal_response(
    req: &KernelPriorityJournalRequest,
    grep: Option<String>,
    detail: Option<serde_json::Value>,
) -> Result<KernelPriorityJournalResponse, AppError> {
    let Some(detail_val) = detail else {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "agent returned empty kernel journal detail payload",
        ));
    };
    let parsed: AgentKernelJournalDetail = serde_json::from_value(detail_val).map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("agent returned malformed kernel journal payload: {err}"),
        )
    })?;

    let grep_lower = grep.as_deref().map(str::to_ascii_lowercase);
    let max_lines = usize::from(req.lines);
    let mut truncated = parsed.truncated;
    let mut entries = Vec::with_capacity(parsed.entries.len().min(max_lines));
    let mut formatted_lines = Vec::with_capacity(parsed.entries.len().min(max_lines));

    for mut entry in parsed.entries {
        if entry
            .unit
            .as_deref()
            .is_some_and(is_denied_journal_unit_label)
        {
            continue;
        }
        entry.message = InStreamRedactor::redact_str(&entry.message).replace('\0', "");
        if let Some(ref needle) = grep_lower
            && !entry.message.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if entries.len() >= max_lines {
            truncated = true;
            break;
        }
        formatted_lines.push(format_journal_entry_line(&entry));
        entries.push(entry);
    }

    let joined_output = formatted_lines.join("\n");
    if joined_output.len() > MAX_JOURNAL_OUTPUT_BYTES {
        truncated = true;
    }
    let output = truncate_utf8_bytes(&joined_output, MAX_JOURNAL_OUTPUT_BYTES);

    Ok(KernelPriorityJournalResponse {
        kernel_only: parsed.kernel_only || req.kernel_only,
        max_priority: parsed.max_priority.or(req.max_priority),
        unit: parsed
            .unit
            .or_else(|| req.unit.as_ref().map(|u| u.as_str().to_owned())),
        lines: if parsed.lines > 0 {
            parsed.lines
        } else {
            req.lines
        },
        since_secs: parsed.since_secs.or(req.since_secs),
        grep,
        entry_count: entries.len(),
        truncated,
        entries,
        output,
    })
}

/// `POST /api/v1/hosts/{id}/diagnostics/net-probe` (`hosts:read`, `operator+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn run_host_net_probe(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<NetProbeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostsRead, WorkspaceRole::Operator)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    validate_net_probe_http_url_port(&req)?;
    let cmd = AgentCommand::RunNodeNetProbe(req.clone());

    let (hostname, _) = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::HostsRead,
        WorkspaceRole::Operator,
    )
    .await?;

    let safe_target = sanitize_net_probe_target_for_audit(req.probe_kind, &req.target);
    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await;

    let mapped = match rpc_res {
        Ok(AgentResponse::NodeNetProbeResult(res)) => {
            res.validate().map(|()| res).map_err(AppError::from)
        }
        Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
        Ok(other) => Err(unexpected_resp_err(other)),
        Err(err) => Err(err),
    };

    let mut result = match mapped {
        Ok(res) => res,
        Err(err) => {
            if let Err(audit_err) = record_sysops_audit(
                &state,
                AuditContextOwned::from(&ctx),
                node_id,
                false,
                "host.diagnostics.net_probe_failed",
                json!({
                    "hostname": hostname,
                    "probe_kind": req.probe_kind,
                    "target": safe_target,
                    "port": req.port,
                    "http_method": req.http_method,
                    "timeout_ms": req.timeout_ms,
                    "allow_private_targets": req.allow_private_targets,
                    "error_code": err.code(),
                    "error": InStreamRedactor::redact_str(err.message()),
                }),
            )
            .await
            {
                tracing::warn!(
                    error = ?audit_err,
                    %node_id,
                    "failed recording host.diagnostics.net_probe_failed audit"
                );
            }
            return Err(err);
        }
    };
    if let Some(ref mut snippet) = result.body_snippet {
        *snippet = InStreamRedactor::redact_str(snippet);
    }
    if let Some(ref mut err_msg) = result.error {
        *err_msg = InStreamRedactor::redact_str(err_msg);
    }

    record_sysops_audit(
        &state,
        AuditContextOwned::from(&ctx),
        node_id,
        false,
        "host.diagnostics.net_probe",
        json!({
            "hostname": hostname,
            "probe_kind": req.probe_kind,
            "target": safe_target,
            "port": req.port,
            "http_method": req.http_method,
            "timeout_ms": req.timeout_ms,
            "allow_private_targets": req.allow_private_targets,
            "ok": result.ok,
            "latency_ms": result.latency_ms,
            "http_status": result.http_status,
            "resolved_ips_count": result.resolved_ips.len(),
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, result))
}

/// `GET /api/v1/hosts/{id}/diagnostics/sockets` (`hosts:read`, `viewer+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_sockets(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::HostsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::InspectTcpSocketSummary,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::TcpSocketSummary(summary) => {
            summary.validate()?;
            Ok(ok_json(&ctx.req_id, summary))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/hosts/{id}/diagnostics/kernel-journal` (`sysops:read`, `viewer+`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn read_host_kernel_journal(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<KernelPriorityJournalQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let q = map_query_rejection(query)?;

    let parsed_unit = match q.unit {
        Some(raw) if !raw.trim().is_empty() => {
            let unit = ValidatedUnitName::parse(raw.trim())?;
            if is_permanently_denied_systemd_unit(&unit) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "systemd unit is permanently denied on the security denylist",
                ));
            }
            Some(unit)
        }
        _ => None,
    };
    let grep = normalize_optional_filter(q.grep, "grep", MAX_JOURNAL_GREP_LEN)?;

    let req = KernelPriorityJournalRequest {
        kernel_only: q.kernel_only,
        max_priority: q.max_priority,
        unit: parsed_unit,
        lines: q.lines.unwrap_or(DEFAULT_KERNEL_JOURNAL_LINES),
        since_secs: q.since_secs,
    };
    req.validate()?;
    let cmd = AgentCommand::ReadKernelAndPriorityJournal(req.clone());

    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::CommandOk { detail, .. } => {
            let decoded = decode_kernel_journal_response(&req, grep, detail)?;
            Ok(ok_json(&ctx.req_id, decoded))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/hosts/{id}/diagnostics/sysctl` (`sysops:read`, `viewer+`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_sysctl(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<InspectSysctlQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let q = map_query_rejection(query)?;

    let prefix = q.prefix.filter(|p| !p.is_empty());
    let search = normalize_optional_filter(q.search, "search", MAX_SYSCTL_KEY_LEN)?
        .map(|s| s.to_ascii_lowercase());
    if let Some(lim) = q.limit
        && (lim == 0 || usize::from(lim) > MAX_SYSCTL_ENTRIES)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("limit must be between 1 and {MAX_SYSCTL_ENTRIES}"),
        ));
    }

    let req = InspectSysctlRequest {
        prefix,
        keys: Vec::new(),
    };
    req.validate()?;
    let cmd = AgentCommand::InspectSysctl(req);

    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::SysctlInspection(mut snap) => {
            snap.validate()?;
            if let Some(ref needle) = search {
                snap.entries.retain(|entry| {
                    entry.key.to_ascii_lowercase().contains(needle)
                        || entry.value.to_ascii_lowercase().contains(needle)
                });
            }
            if let Some(lim) = q.limit {
                let cap = usize::from(lim);
                if snap.entries.len() > cap {
                    snap.entries.truncate(cap);
                    snap.truncated = true;
                }
            }
            Ok(ok_json(&ctx.req_id, snap))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `PUT /api/v1/hosts/{id}/diagnostics/sysctl` (`sysops:write`, `admin` + Step-Up + `v13` 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn apply_host_sysctl(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<ApplySysctlDropInRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    validate_writable_sysctl_keys(&req)?;
    let cmd = AgentCommand::ApplySysctlDropIn(req.clone());

    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;

    let approval_payload =
        build_host_sysctl_apply_approval_payload(node_id, &req.entries, req.persist);
    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_SYSCTL_WRITE,
        &approval_payload,
    )
    .await?;

    let requested_keys: Vec<String> = req.entries.iter().map(|kv| kv.key.clone()).collect();
    let persist = req.persist;
    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.host_ops_rpc_timeout(),
            )
            .await;

        let mapped = match rpc_res {
            Ok(AgentResponse::SysctlDropInApplied(applied)) => {
                applied.validate().map(|()| applied).map_err(AppError::from)
            }
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(applied) => {
                let applied_keys: Vec<&str> =
                    applied.applied.iter().map(|kv| kv.key.as_str()).collect();
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.diagnostics.sysctl_applied",
                    json!({
                        "hostname": authz.hostname,
                        "drop_in_path": &applied.drop_in_path,
                        "persist": applied.persisted,
                        "applied_count": applied.applied.len(),
                        "applied_keys": applied_keys,
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, applied))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.diagnostics.sysctl_apply_failed",
                    json!({
                        "hostname": authz.hostname,
                        "persist": persist,
                        "requested_keys": requested_keys,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(
                        error = ?audit_err,
                        %node_id,
                        "failed recording host.diagnostics.sysctl_apply_failed audit"
                    );
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("sysctl apply task interrupted: {err}"),
        )
    })?
}

/// `GET /api/v1/hosts/{id}/diagnostics/ssh-posture` (`sysops:read`, `viewer+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn audit_host_ssh_posture(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::AuditHostSshAndUsers,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::HostSshPosture(mut report) => {
            for rule in &mut report.sudo_nopasswd {
                rule.rule_summary = InStreamRedactor::redact_str(&rule.rule_summary);
            }
            for key in &mut report.authorized_keys {
                if let Some(ref mut comment) = key.comment {
                    *comment = InStreamRedactor::redact_str(comment);
                }
            }
            report.validate()?;
            Ok(ok_json(&ctx.req_id, *report))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/hosts/{id}/files/disk-usage` (`host_files:read`, `admin`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn analyze_host_disk_usage(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<DiskUsageQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::HostFilesRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let q = map_query_rejection(query)?;

    let req = DiskUsageRequest {
        root_path: q.path,
        max_depth: q.max_depth.unwrap_or(DEFAULT_DU_DEPTH),
        top_n: q.top_n.unwrap_or(DEFAULT_DU_TOP_N),
        one_file_system: q.one_file_system.unwrap_or(true),
    };
    req.validate()?;
    let cmd = AgentCommand::AnalyzeDiskUsage(req);

    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::HostFilesRead,
        WorkspaceRole::Admin,
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::DiskUsageReport(report) => {
            report.validate()?;
            Ok(ok_json(&ctx.req_id, report))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn writable_sysctl_key_guard_blocks_kernel_and_security_denylist() {
        assert!(is_writable_sysctl_key("net.core.somaxconn"));
        assert!(is_writable_sysctl_key("vm.swappiness"));
        assert!(is_writable_sysctl_key("fs.file-max"));

        for blocked in [
            "kernel.hostname",
            "kernel.core_pattern",
            "fs.suid_dumpable",
            "fs.protected_hardlinks",
            "vm.mmap_min_addr",
            "net.core.bpf_jit_harden",
        ] {
            assert!(
                !is_writable_sysctl_key(blocked),
                "expected {blocked} to be rejected"
            );
        }
    }

    #[test]
    fn net_probe_audit_target_strips_query_fragment_and_redacts_secrets() {
        let synthetic = format!(
            "{}{}",
            concat!("gh", "p_"),
            "AuditUnitSentinel0123456789abc"
        );
        let url_with_query = format!(
            "https://api.example.com:8443/v1/health?{}={synthetic}#frag",
            concat!("access_", "token")
        );
        let sanitized = sanitize_net_probe_target_for_audit(NetProbeKind::Http, &url_with_query);
        assert_eq!(sanitized, "https://api.example.com:8443/v1/health");
        assert!(!sanitized.contains(&synthetic));
        assert!(!sanitized.contains('?'));

        let dns = sanitize_net_probe_target_for_audit(NetProbeKind::Dns, "db.internal.example.com");
        assert_eq!(dns, "db.internal.example.com");
    }

    #[test]
    fn kernel_journal_decoder_filters_grep_drops_sshd_and_redacts_secrets() {
        let synthetic = format!(
            "{}{}",
            concat!("gh", "p_"),
            "JournalDecode0123456789abcdef01"
        );
        let req = KernelPriorityJournalRequest {
            kernel_only: true,
            max_priority: Some(4),
            unit: None,
            lines: 20,
            since_secs: Some(3600),
        };
        let detail = json!({
            "kernel_only": true,
            "max_priority": 4,
            "unit": null,
            "lines": 20,
            "since_secs": 3600,
            "entry_count": 3,
            "truncated": false,
            "entries": [
                {
                    "timestamp": "2026-12-13T12:00:00Z",
                    "priority": 3,
                    "unit": "kernel",
                    "message": format!("OOM killed pid=42 token={synthetic}")
                },
                {
                    "timestamp": "2026-12-13T12:00:01Z",
                    "priority": 3,
                    "unit": "sshd.service",
                    "message": "OOM inside sshd must never surface"
                },
                {
                    "timestamp": "2026-12-13T12:00:02Z",
                    "priority": 6,
                    "unit": "nginx.service",
                    "message": "steady ok"
                }
            ]
        });

        let decoded =
            decode_kernel_journal_response(&req, Some("oom".to_owned()), Some(detail)).unwrap();
        assert_eq!(decoded.entry_count, 1);
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].unit.as_deref(), Some("kernel"));
        assert!(!decoded.entries[0].message.contains(&synthetic));
        assert!(!decoded.output.contains(&synthetic));
        assert!(!decoded.output.contains("sshd"));

        let sshd_only = json!({
            "kernel_only": false,
            "lines": 20,
            "entry_count": 1,
            "truncated": false,
            "entries": [
                {
                    "timestamp": "2026-12-13T12:00:01Z",
                    "priority": 6,
                    "unit": "sshd.service",
                    "message": "Accepted publickey for root"
                }
            ]
        });
        let filtered_empty = decode_kernel_journal_response(&req, None, Some(sshd_only)).unwrap();
        assert_eq!(filtered_empty.entry_count, 0);
        assert!(filtered_empty.entries.is_empty());
        assert!(filtered_empty.output.is_empty());
    }

    #[test]
    fn journal_unit_denylist_blocks_tty_paths_and_socket_units() {
        for denied in [
            "sshd: root@pts/0",
            "/usr/sbin/sshd: deploy@pts/1",
            "ssh@1-10.0.0.1:22-10.0.0.2:54321.service",
            "sshd[42]",
            "/usr/sbin/sshd",
        ] {
            assert!(
                is_denied_journal_unit_label(denied),
                "expected `{denied}` to be denied"
            );
        }
        assert!(!is_denied_journal_unit_label("nginx.service"));
        assert!(!is_denied_journal_unit_label("kernel"));
    }

    #[test]
    fn kernel_journal_output_clamp_flips_truncated_and_http_port_zero_rejected() {
        let req = KernelPriorityJournalRequest {
            kernel_only: true,
            max_priority: None,
            unit: None,
            lines: 200,
            since_secs: None,
        };
        let big_msg = "x".repeat(4_000);
        let big_entries: Vec<serde_json::Value> = (0..120)
            .map(|_| {
                json!({
                    "timestamp": "2026-12-13T12:00:00Z",
                    "priority": 4,
                    "unit": "kernel",
                    "message": big_msg,
                })
            })
            .collect();
        let detail = json!({
            "kernel_only": true,
            "lines": 200,
            "entry_count": big_entries.len(),
            "truncated": false,
            "entries": big_entries,
        });
        let decoded = decode_kernel_journal_response(&req, None, Some(detail)).unwrap();
        assert!(
            decoded.truncated,
            "output byte clamp must flip truncated=true"
        );
        assert!(decoded.output.len() <= MAX_JOURNAL_OUTPUT_BYTES);

        let port_zero_req = NetProbeRequest {
            probe_kind: NetProbeKind::Http,
            target: "http://example.com:0/health".to_owned(),
            port: None,
            http_method: None,
            timeout_ms: 1_000,
            allow_private_targets: false,
        };
        assert_eq!(
            validate_net_probe_http_url_port(&port_zero_req)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput
        );
    }
}
