//! Stage 8 M8.4 Nginx Domain Traffic Center edge collector: jailed tail reading, per-vhost metrics,
//! pure-Rust X.509 cert days, bounded local/private-only TCP upstream probing, and redacted log queries.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentResponse, ErrorCode, HostNginxLogsResult, HostNginxTrafficSnapshot,
    HostNginxTrafficSummaryDto, InStreamRedactor, InspectHostNginxTrafficRequest,
    MAX_NGINX_LOG_LINE_BYTES, MAX_NGINX_TOP_PATHS, MAX_NGINX_TRAFFIC_LOG_FILES,
    MAX_NGINX_TRAFFIC_SCAN_BYTES, MAX_NGINX_TRAFFIC_SCAN_LINES, MAX_NGINX_UPSTREAM_PROBES,
    MAX_NGINX_VHOSTS, NginxCertStatusDto, NginxLogEntryDto, NginxLogKind, NginxTopPathDto,
    NginxUpstreamProbeDto, NginxVhostLayout, NginxVhostTrafficDto, QueryHostNginxLogsRequest,
    recompute_nginx_traffic_summary, validate_nginx_vhost_name, validate_proxy_host_and_port,
    validate_proxy_ip_and_port,
};
use futures_util::stream::{self, StreamExt};
use tokio::net::TcpStream;
use url::Host;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::{
    NGINX_DNS_LOOKUP_TIMEOUT, NGINX_UPSTREAM_PROBE_BATCH_DEADLINE,
    NGINX_UPSTREAM_PROBE_CONCURRENCY, NGINX_UPSTREAM_PROBE_CONNECT_TIMEOUT,
};
use crate::host_files::jail::HostFileJail;

use super::nginx::{nginx_program, systemctl_program};
use super::nginx_dns::extract_nginx_upstream_targets;
use super::nginx_fs::read_regular_vhost_bytes;
use super::nginx_log_parser::{
    LatencyReservoir, host_matches_server_names, normalize_host_header, normalize_top_path,
    parse_access_log_line, parse_error_log_line, round2,
};
use super::nginx_parse::{inspect_ssl_cert_pem_path, parse_nginx_vhost_directives};
use super::{SysOpsCmdError, run_sysops_command, sanitize_single_line, truncate_utf8_bytes};

#[cfg(any(test, feature = "test-support"))]
use super::nginx_parse::inspect_ssl_cert_pem_path_in_roots;

const MAX_TOP_PATH_KEYS_PER_VHOST: usize = 512;

#[derive(Debug, Clone)]
struct ScannedTrafficVhost {
    vhost_name: String,
    layout: NginxVhostLayout,
    enabled: bool,
    server_names: Vec<String>,
    access_log_path: Option<String>,
    error_log_path: Option<String>,
    ssl_certs: Vec<NginxCertStatusDto>,
    min_cert_days_remaining: Option<i64>,
    upstream_targets: Vec<(String, u16)>,
}

#[derive(Default)]
struct VhostTrafficAccumulator {
    requests_total: u64,
    count_2xx: u64,
    count_3xx: u64,
    count_4xx: u64,
    count_5xx: u64,
    bytes_sent_total: u64,
    latency: LatencyReservoir,
    paths: HashMap<String, (u64, u64)>,
}

impl VhostTrafficAccumulator {
    fn record(
        &mut self,
        status: Option<u16>,
        bytes_sent: u64,
        latency_ms: Option<f64>,
        path: Option<&str>,
    ) {
        self.requests_total = self.requests_total.saturating_add(1);
        let is_err = match status {
            Some(200..=299) => {
                self.count_2xx = self.count_2xx.saturating_add(1);
                false
            }
            Some(300..=399) => {
                self.count_3xx = self.count_3xx.saturating_add(1);
                false
            }
            Some(400..=499) => {
                self.count_4xx = self.count_4xx.saturating_add(1);
                true
            }
            Some(500..=599) => {
                self.count_5xx = self.count_5xx.saturating_add(1);
                true
            }
            _ => false,
        };
        self.bytes_sent_total = self.bytes_sent_total.saturating_add(bytes_sent);
        if let Some(ms) = latency_ms {
            self.latency.push(ms);
        }
        if let Some(raw_path) = path {
            let norm = normalize_top_path(raw_path);
            if let Some(entry) = self.paths.get_mut(&norm) {
                entry.0 = entry.0.saturating_add(1);
                if is_err {
                    entry.1 = entry.1.saturating_add(1);
                }
            } else if self.paths.len() < MAX_TOP_PATH_KEYS_PER_VHOST {
                self.paths.insert(norm, (1, u64::from(is_err)));
            }
        }
    }

    fn into_dto(
        self,
        meta: &ScannedTrafficVhost,
        window_secs: u32,
        probe_results: &HashMap<String, NginxUpstreamProbeDto>,
    ) -> NginxVhostTrafficDto {
        let win = f64::from(window_secs.max(1));
        let (p50, p95, p99) = self.latency.percentiles();
        let err_count = self.count_4xx.saturating_add(self.count_5xx);
        let (error_rate_pct, server_error_rate_pct) = if self.requests_total > 0 {
            let total = self.requests_total as f64;
            (
                round2((err_count as f64 / total) * 100.0),
                round2((self.count_5xx as f64 / total) * 100.0),
            )
        } else {
            (0.0, 0.0)
        };
        let mut top_paths: Vec<NginxTopPathDto> = self
            .paths
            .into_iter()
            .map(|(path, (requests, error_count))| NginxTopPathDto {
                path,
                requests,
                error_count,
            })
            .collect();
        top_paths.sort_by(|a, b| {
            b.requests
                .cmp(&a.requests)
                .then_with(|| a.path.cmp(&b.path))
        });
        top_paths.truncate(MAX_NGINX_TOP_PATHS);

        let mut seen_targets = HashSet::new();
        let mut upstreams = Vec::new();
        for (host, port) in &meta.upstream_targets {
            let label = format_upstream_target(host, *port);
            if seen_targets.insert(label.clone())
                && let Some(probe) = probe_results.get(&label)
            {
                upstreams.push(probe.clone());
            }
        }

        NginxVhostTrafficDto {
            vhost_name: meta.vhost_name.clone(),
            layout: meta.layout,
            enabled: meta.enabled,
            server_names: meta.server_names.clone(),
            access_log_path: meta.access_log_path.clone(),
            error_log_path: meta.error_log_path.clone(),
            requests_total: self.requests_total,
            rps: round2(self.requests_total as f64 / win),
            count_2xx: self.count_2xx,
            count_3xx: self.count_3xx,
            count_4xx: self.count_4xx,
            count_5xx: self.count_5xx,
            error_rate_pct,
            server_error_rate_pct,
            bytes_sent_total: self.bytes_sent_total,
            bandwidth_bytes_sec: round2(self.bytes_sent_total as f64 / win),
            latency_p50_ms: p50,
            latency_p95_ms: p95,
            latency_p99_ms: p99,
            top_paths,
            ssl_certs: meta.ssl_certs.clone(),
            min_cert_days_remaining: meta.min_cert_days_remaining,
            upstreams,
        }
    }
}

/// Inspects live Nginx domain traffic, latency percentiles, SSL cert days, and bounded local/private TCP upstreams.
pub async fn inspect_host_nginx_traffic(
    cfg: &SysOpsAgentConfig,
    req: InspectHostNginxTrafficRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let (installed, active) = detect_nginx_service_state(cfg).await;
    let now = Utc::now();
    let cfg_clone = cfg.clone();
    let window_secs = req.window_secs;
    let allowed_vhosts = req.allowed_vhosts.clone();
    let denied_vhosts = req.denied_vhosts.clone();

    let scan_res = tokio::task::spawn_blocking(move || {
        scan_traffic_blocking(
            &cfg_clone,
            window_secs,
            allowed_vhosts.as_deref(),
            denied_vhosts.as_deref(),
            now,
        )
    })
    .await;

    let (vhosts_meta, accs, default_acc_opt, lines_parsed, bytes_scanned, truncated) =
        match scan_res {
            Ok(res) => res,
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("nginx traffic scan join failed: {err}"),
                };
            }
        };

    let (probe_results, upstreams_truncated) = if req.probe_upstreams {
        probe_unique_upstreams(&vhosts_meta).await
    } else {
        (HashMap::new(), false)
    };

    let mut vhosts = Vec::with_capacity(vhosts_meta.len());
    for (meta, acc) in vhosts_meta.iter().zip(accs) {
        vhosts.push(acc.into_dto(meta, window_secs, &probe_results));
    }

    let default_unmatched =
        default_acc_opt
            .filter(|acc| acc.requests_total > 0)
            .map(|default_acc| {
                let synthetic_meta = ScannedTrafficVhost {
                    vhost_name: "default".to_owned(),
                    layout: NginxVhostLayout::ConfD,
                    enabled: true,
                    server_names: Vec::new(),
                    access_log_path: Some(
                        cfg.nginx_log_dir
                            .join("access.log")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    error_log_path: Some(
                        cfg.nginx_log_dir
                            .join("error.log")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    ssl_certs: Vec::new(),
                    min_cert_days_remaining: None,
                    upstream_targets: Vec::new(),
                };
                default_acc.into_dto(&synthetic_meta, window_secs, &probe_results)
            });

    let mut snap = HostNginxTrafficSnapshot {
        checked_at: now,
        installed,
        active,
        window_secs,
        summary: HostNginxTrafficSummaryDto::default(),
        vhosts,
        default_unmatched,
        lines_parsed,
        bytes_scanned,
        truncated,
        upstreams_truncated,
    };
    snap.summary = recompute_nginx_traffic_summary(
        &snap.vhosts,
        snap.default_unmatched.as_ref(),
        snap.window_secs,
    );
    AgentResponse::HostNginxTraffic(Box::new(snap))
}

/// Queries bounded, secret-redacted Nginx access or error log tail entries jailed strictly inside `cfg.nginx_log_dir`.
pub async fn query_host_nginx_logs(
    cfg: &SysOpsAgentConfig,
    req: QueryHostNginxLogsRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    let now = Utc::now();
    let cfg_clone = cfg.clone();
    let res = tokio::task::spawn_blocking(move || query_logs_blocking(&cfg_clone, &req, now)).await;
    match res {
        Ok(result) => AgentResponse::HostNginxLogs(Box::new(result)),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("nginx log query join failed: {err}"),
        },
    }
}

async fn detect_nginx_service_state(cfg: &SysOpsAgentConfig) -> (bool, bool) {
    let nginx = nginx_program(cfg);
    let installed =
        match run_sysops_command(cfg, nginx, &["-v".to_owned()], &[], cfg.fast_timeout).await {
            Ok(_) => true,
            Err(SysOpsCmdError::NotFound(_)) => false,
            Err(_) => false,
        };
    if !installed {
        return (false, false);
    }
    let systemctl = systemctl_program(cfg);
    let active = match run_sysops_command(
        cfg,
        systemctl,
        &["is-active".to_owned(), "nginx".to_owned()],
        &[],
        cfg.fast_timeout,
    )
    .await
    {
        Ok(res) => res.success && res.stdout.trim().eq_ignore_ascii_case("active"),
        Err(_) => false,
    };
    (installed, active)
}

struct VhostScopeFilter<'a> {
    allowed: Option<HashSet<&'a str>>,
    denied: Option<HashSet<&'a str>>,
    single_vhost: Option<&'a str>,
}

impl<'a> VhostScopeFilter<'a> {
    fn new(
        allowed_vhosts: Option<&'a [String]>,
        denied_vhosts: Option<&'a [String]>,
        single_vhost: Option<&'a str>,
    ) -> Self {
        Self {
            allowed: allowed_vhosts.map(|list| list.iter().map(String::as_str).collect()),
            denied: denied_vhosts.map(|list| list.iter().map(String::as_str).collect()),
            single_vhost,
        }
    }

    fn is_vhost_authorized(&self, name: &str) -> bool {
        if let Some(ref denied) = self.denied
            && denied.contains(name)
        {
            return false;
        }
        if let Some(ref allowed) = self.allowed
            && !allowed.contains(name)
        {
            return false;
        }
        if let Some(single) = self.single_vhost
            && name != single
        {
            return false;
        }
        true
    }

    fn allows_unmatched(&self) -> bool {
        self.allowed.is_none()
            && self.denied.as_ref().is_none_or(HashSet::is_empty)
            && self.single_vhost.is_none()
    }
}

fn scan_traffic_blocking(
    cfg: &SysOpsAgentConfig,
    window_secs: u32,
    allowed_vhosts: Option<&[String]>,
    denied_vhosts: Option<&[String]>,
    now: DateTime<Utc>,
) -> (
    Vec<ScannedTrafficVhost>,
    Vec<VhostTrafficAccumulator>,
    Option<VhostTrafficAccumulator>,
    u64,
    u64,
    bool,
) {
    let (all_vhosts, vhosts_truncated) = scan_vhosts_with_logs(cfg, now);
    let mut truncated = vhosts_truncated;
    let scope = VhostScopeFilter::new(allowed_vhosts, denied_vhosts, None);
    let mut all_accs: Vec<VhostTrafficAccumulator> = (0..all_vhosts.len())
        .map(|_| VhostTrafficAccumulator::default())
        .collect();
    let mut default_acc = VhostTrafficAccumulator::default();
    let jail = HostFileJail::from_fixed_readonly_root(cfg.nginx_log_dir.clone());
    let default_access_path = cfg.nginx_log_dir.join("access.log");

    let (file_plan, plan_truncated) = build_log_file_plan(
        &all_vhosts,
        &cfg.nginx_log_dir,
        NginxLogKind::Access,
        &scope,
    );
    truncated |= plan_truncated;

    let cutoff = now - ChronoDuration::seconds(i64::from(window_secs));
    let mut total_bytes = 0usize;
    let mut scanned_lines_budget = 0usize;
    let mut authorized_lines_parsed = 0u64;

    for (path, owners) in file_plan {
        let remaining_bytes = MAX_NGINX_TRAFFIC_SCAN_BYTES.saturating_sub(total_bytes);
        if remaining_bytes == 0 || scanned_lines_budget >= MAX_NGINX_TRAFFIC_SCAN_LINES {
            truncated = true;
            break;
        }
        let Ok((tail_bytes, file_truncated)) =
            read_jailed_tail_bytes(&jail, &path, remaining_bytes)
        else {
            continue;
        };
        truncated |= file_truncated;
        total_bytes = total_bytes.saturating_add(tail_bytes.len());
        let is_default_file = paths_lexically_same(&path, &default_access_path);
        let text = String::from_utf8_lossy(&tail_bytes);

        for raw_line in text.lines() {
            if scanned_lines_budget >= MAX_NGINX_TRAFFIC_SCAN_LINES {
                truncated = true;
                break;
            }
            let Some(parsed) = parse_access_log_line(raw_line) else {
                continue;
            };
            scanned_lines_budget = scanned_lines_budget.saturating_add(1);
            if let Some(ts) = parsed.ts
                && ts < cutoff
            {
                continue;
            }
            let target_idx = attribute_line_to_vhost(
                parsed.vhost_host.as_deref(),
                &owners,
                &all_vhosts,
                is_default_file,
                vhosts_truncated,
            );
            match target_idx {
                Some(idx) if scope.is_vhost_authorized(&all_vhosts[idx].vhost_name) => {
                    authorized_lines_parsed = authorized_lines_parsed.saturating_add(1);
                    all_accs[idx].record(
                        parsed.status,
                        parsed.bytes_sent,
                        parsed.latency_ms,
                        parsed.path.as_deref(),
                    );
                }
                None if scope.allows_unmatched() => {
                    authorized_lines_parsed = authorized_lines_parsed.saturating_add(1);
                    default_acc.record(
                        parsed.status,
                        parsed.bytes_sent,
                        parsed.latency_ms,
                        parsed.path.as_deref(),
                    );
                }
                _ => {}
            }
        }
    }

    let mut filtered_vhosts = Vec::new();
    let mut filtered_accs = Vec::new();
    for (vh, acc) in all_vhosts.into_iter().zip(all_accs) {
        if scope.is_vhost_authorized(&vh.vhost_name) {
            filtered_vhosts.push(vh);
            filtered_accs.push(acc);
        }
    }
    let default_acc_opt = scope.allows_unmatched().then_some(default_acc);

    (
        filtered_vhosts,
        filtered_accs,
        default_acc_opt,
        authorized_lines_parsed,
        total_bytes as u64,
        truncated,
    )
}

fn query_logs_blocking(
    cfg: &SysOpsAgentConfig,
    req: &QueryHostNginxLogsRequest,
    now: DateTime<Utc>,
) -> HostNginxLogsResult {
    let (vhosts, vhosts_truncated) = scan_vhosts_with_logs(cfg, now);
    let scope = VhostScopeFilter::new(
        req.allowed_vhosts.as_deref(),
        req.denied_vhosts.as_deref(),
        req.vhost.as_deref(),
    );
    let default_log_path = cfg.nginx_log_dir.join(match req.log_kind {
        NginxLogKind::Access => "access.log",
        NginxLogKind::Error => "error.log",
    });

    let (file_plan, mut truncated) =
        build_log_file_plan(&vhosts, &cfg.nginx_log_dir, req.log_kind, &scope);

    let jail = HostFileJail::from_fixed_readonly_root(cfg.nginx_log_dir.clone());
    let search_needle = req.search.as_deref().map(|s| s.to_ascii_lowercase());
    let domain_filter = req.domain.as_deref().and_then(normalize_host_header);
    let limit = usize::from(req.limit);

    let mut total_bytes = 0usize;
    let mut total_lines = 0usize;
    let mut entries: Vec<NginxLogEntryDto> = Vec::with_capacity(limit);

    for (path, owners) in file_plan {
        let remaining_bytes = MAX_NGINX_TRAFFIC_SCAN_BYTES.saturating_sub(total_bytes);
        if remaining_bytes == 0 || total_lines >= MAX_NGINX_TRAFFIC_SCAN_LINES {
            truncated = true;
            break;
        }
        let Ok((tail_bytes, file_truncated)) =
            read_jailed_tail_bytes(&jail, &path, remaining_bytes)
        else {
            continue;
        };
        truncated |= file_truncated;
        total_bytes = total_bytes.saturating_add(tail_bytes.len());
        let is_default_file = paths_lexically_same(&path, &default_log_path);
        let text = String::from_utf8_lossy(&tail_bytes);
        let mut file_entries: Vec<NginxLogEntryDto> = Vec::with_capacity(limit);

        for raw_line in text.lines().rev() {
            if total_lines >= MAX_NGINX_TRAFFIC_SCAN_LINES {
                truncated = true;
                break;
            }
            if raw_line.trim().is_empty() {
                continue;
            }
            total_lines = total_lines.saturating_add(1);
            let entry = match req.log_kind {
                NginxLogKind::Access => {
                    let Some(p) = parse_access_log_line(raw_line) else {
                        continue;
                    };
                    if !req.status_class.matches_status(p.status) {
                        continue;
                    }
                    let vhost_idx = attribute_line_to_vhost(
                        p.vhost_host.as_deref(),
                        &owners,
                        &vhosts,
                        is_default_file,
                        vhosts_truncated,
                    );
                    let vhost_name = vhost_idx.map(|i| vhosts[i].vhost_name.clone());
                    let domain = p.vhost_host.or_else(|| {
                        vhost_idx.and_then(|i| vhosts[i].server_names.first().cloned())
                    });
                    NginxLogEntryDto {
                        ts: p.ts,
                        vhost_name,
                        domain,
                        log_kind: NginxLogKind::Access,
                        status: p.status,
                        method: p.method,
                        path: p.path,
                        bytes_sent: Some(p.bytes_sent),
                        latency_ms: p.latency_ms.map(round2),
                        remote_addr: p.remote_addr,
                        raw_line: redact_and_cap_log_line(raw_line),
                    }
                }
                NginxLogKind::Error => {
                    if !req.status_class.matches_status(None) {
                        continue;
                    }
                    let Some(p) = parse_error_log_line(raw_line) else {
                        continue;
                    };
                    let vhost_idx = attribute_line_to_vhost(
                        p.vhost_host.as_deref(),
                        &owners,
                        &vhosts,
                        is_default_file,
                        vhosts_truncated,
                    );
                    let vhost_name = vhost_idx.map(|i| vhosts[i].vhost_name.clone());
                    let domain = p.vhost_host.or_else(|| {
                        vhost_idx.and_then(|i| vhosts[i].server_names.first().cloned())
                    });
                    NginxLogEntryDto {
                        ts: p.ts,
                        vhost_name,
                        domain,
                        log_kind: NginxLogKind::Error,
                        status: None,
                        method: p.method,
                        path: p.path,
                        bytes_sent: None,
                        latency_ms: None,
                        remote_addr: p.remote_addr,
                        raw_line: redact_and_cap_log_line(raw_line),
                    }
                }
            };

            let authorized = match entry.vhost_name.as_deref() {
                Some(vn) => scope.is_vhost_authorized(vn),
                None => scope.allows_unmatched(),
            };
            if !authorized {
                continue;
            }
            if let Some(ref wanted_domain) = domain_filter {
                let direct_match = entry
                    .domain
                    .as_deref()
                    .and_then(normalize_host_header)
                    .is_some_and(|d| d == *wanted_domain);
                let vhost_match = entry.vhost_name.as_deref().is_some_and(|vn| {
                    vhosts
                        .iter()
                        .find(|v| v.vhost_name == vn)
                        .is_some_and(|v| host_matches_server_names(wanted_domain, &v.server_names))
                });
                if !direct_match && !vhost_match {
                    continue;
                }
            }
            if let Some(ref needle) = search_needle
                && !entry.raw_line.to_ascii_lowercase().contains(needle)
            {
                continue;
            }
            if file_entries.len() >= limit {
                truncated = true;
                break;
            }
            file_entries.push(entry);
        }

        if !file_entries.is_empty() {
            entries.extend(file_entries);
            entries.sort_by_key(|a| std::cmp::Reverse(a.ts));
            if entries.len() > limit {
                entries.truncate(limit);
                truncated = true;
            }
        }
    }

    HostNginxLogsResult {
        checked_at: now,
        log_kind: req.log_kind,
        entries,
        bytes_scanned: total_bytes as u64,
        truncated,
    }
}

fn redact_and_cap_log_line(raw: &str) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    let clean: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_bytes(clean.trim(), MAX_NGINX_LOG_LINE_BYTES)
}

fn scan_vhosts_with_logs(
    cfg: &SysOpsAgentConfig,
    now: DateTime<Utc>,
) -> (Vec<ScannedTrafficVhost>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let default_access = cfg.nginx_log_dir.join("access.log");
    let default_error = cfg.nginx_log_dir.join("error.log");

    for (dir, layout, enabled_dir) in [
        (
            cfg.nginx_dir.join("sites-available"),
            NginxVhostLayout::SitesAvailable,
            Some(cfg.nginx_dir.join("sites-enabled")),
        ),
        (cfg.nginx_dir.join("conf.d"), NginxVhostLayout::ConfD, None),
    ] {
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<String> = Vec::new();
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || validate_nginx_vhost_name(&name).is_err() {
                continue;
            }
            if layout == NginxVhostLayout::ConfD && !name.ends_with(".conf") {
                continue;
            }
            names.push(name);
        }
        names.sort();

        for name in names {
            if out.len() >= MAX_NGINX_VHOSTS {
                truncated = true;
                break;
            }
            let file_path = dir.join(&name);
            let Ok(read) = read_regular_vhost_bytes(&file_path) else {
                continue;
            };
            let text = String::from_utf8_lossy(&read.bytes);
            let directives = parse_nginx_vhost_directives(&text);
            let enabled = match &enabled_dir {
                Some(ed) => fs::symlink_metadata(ed.join(&name)).is_ok(),
                None => true,
            };
            let ssl_certs: Vec<NginxCertStatusDto> = directives
                .ssl_cert_paths
                .iter()
                .map(|p| inspect_cert_for_cfg(cfg, p, now))
                .collect();
            let min_cert_days_remaining = ssl_certs.iter().filter_map(|c| c.days_remaining).min();
            let access_log_path = directives
                .access_log_paths
                .first()
                .map(|p| resolve_log_directive_path(&cfg.nginx_log_dir, p))
                .unwrap_or_else(|| default_access.to_string_lossy().into_owned());
            let error_log_path = directives
                .error_log_paths
                .first()
                .map(|p| resolve_log_directive_path(&cfg.nginx_log_dir, p))
                .unwrap_or_else(|| default_error.to_string_lossy().into_owned());
            let upstream_targets = extract_nginx_upstream_targets(&text).unwrap_or_default();

            out.push(ScannedTrafficVhost {
                vhost_name: name,
                layout,
                enabled,
                server_names: directives.server_names,
                access_log_path: Some(access_log_path),
                error_log_path: Some(error_log_path),
                ssl_certs,
                min_cert_days_remaining,
                upstream_targets,
            });
        }
    }

    (out, truncated)
}

fn inspect_cert_for_cfg(
    cfg: &SysOpsAgentConfig,
    cert_path: &str,
    now: DateTime<Utc>,
) -> NginxCertStatusDto {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref live_dir) = cfg.certbot_live_dir_override {
        let roots = [live_dir.as_path(), cfg.nginx_dir.as_path()];
        let dto = inspect_ssl_cert_pem_path_in_roots(cert_path, now, &roots, &roots);
        if dto.days_remaining.is_some() {
            return dto;
        }
    }
    let _ = cfg;
    inspect_ssl_cert_pem_path(cert_path, now)
}

fn resolve_log_directive_path(nginx_log_dir: &Path, raw: &str) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        raw.to_owned()
    } else {
        nginx_log_dir.join(p).to_string_lossy().into_owned()
    }
}

fn build_log_file_plan(
    vhosts: &[ScannedTrafficVhost],
    nginx_log_dir: &Path,
    log_kind: NginxLogKind,
    scope: &VhostScopeFilter<'_>,
) -> (Vec<(PathBuf, Vec<usize>)>, bool) {
    // Pass 1: Compute global log-file ownership across ALL discovered vhosts so a shared
    // custom log file (e.g. siteA + siteB -> apps.access.log) retains `owners.len() >= 2`
    // even when the caller is restricted to `siteA` only.
    let mut all_by_path: BTreeMap<String, (PathBuf, Vec<usize>)> = BTreeMap::new();
    let mut wanted_keys: HashSet<String> = HashSet::new();

    for (idx, vh) in vhosts.iter().enumerate() {
        let chosen = match log_kind {
            NginxLogKind::Access => vh.access_log_path.as_deref(),
            NginxLogKind::Error => vh.error_log_path.as_deref(),
        };
        if let Some(raw_path) = chosen {
            let pb = PathBuf::from(raw_path);
            let key = normalize_path_key(&pb);
            all_by_path
                .entry(key.clone())
                .or_insert_with(|| (pb, Vec::new()))
                .1
                .push(idx);
            if scope.is_vhost_authorized(&vh.vhost_name) {
                wanted_keys.insert(key);
            }
        }
    }

    let default_path = nginx_log_dir.join(match log_kind {
        NginxLogKind::Access => "access.log",
        NginxLogKind::Error => "error.log",
    });
    let default_key = normalize_path_key(&default_path);
    all_by_path
        .entry(default_key.clone())
        .or_insert_with(|| (default_path, Vec::new()));
    if scope.allows_unmatched() {
        wanted_keys.insert(default_key);
    }

    // Pass 2: Open ONLY caller-authorized files while preserving unfiltered global `owners`.
    let authorized_files: Vec<(PathBuf, Vec<usize>)> = all_by_path
        .into_iter()
        .filter(|(k, _)| wanted_keys.contains(k))
        .map(|(_, v)| v)
        .collect();
    let truncated = authorized_files.len() > MAX_NGINX_TRAFFIC_LOG_FILES;
    let plan = authorized_files
        .into_iter()
        .take(MAX_NGINX_TRAFFIC_LOG_FILES)
        .collect();
    (plan, truncated)
}

fn attribute_line_to_vhost(
    host: Option<&str>,
    owners: &[usize],
    vhosts: &[ScannedTrafficVhost],
    is_default_file: bool,
    vhosts_truncated: bool,
) -> Option<usize> {
    if let Some(h) = host {
        if let Some(&idx) = owners
            .iter()
            .find(|&&i| host_matches_server_names(h, &vhosts[i].server_names))
        {
            return Some(idx);
        }
        if let Some(idx) = vhosts
            .iter()
            .position(|v| host_matches_server_names(h, &v.server_names))
        {
            return Some(idx);
        }
        return None;
    }
    if !vhosts_truncated && owners.len() == 1 && !is_default_file {
        return Some(owners[0]);
    }
    None
}

fn read_jailed_tail_bytes(
    jail: &HostFileJail,
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ()> {
    let raw = path.to_str().ok_or(())?;
    let (_, mut file, _) = jail.open_regular_file_read(raw).map_err(|_| ())?;
    let file_len = file.metadata().map_err(|_| ())?.len();
    let max_u64 = max_bytes as u64;
    let truncated = file_len > max_u64;
    if truncated {
        file.seek(SeekFrom::Start(file_len - max_u64))
            .map_err(|_| ())?;
    }
    let cap = usize::try_from(file_len.min(max_u64)).unwrap_or(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    (&mut file)
        .take(max_u64)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    if truncated && let Some(nl) = buf.iter().position(|&b| b == b'\n') {
        buf.drain(..=nl);
    }
    Ok((buf, truncated))
}

/// Collapses `.` (`Component::CurDir`) and redundant `//` without collapsing `..`
/// (preserving fail-closed traversal detection in [`HostFileJail`]).
fn normalize_path_key(p: &Path) -> String {
    use std::path::Component;
    let mut cleaned = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            other => cleaned.push(other.as_os_str()),
        }
    }
    let raw = cleaned.to_string_lossy().replace('\\', "/");
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    #[cfg(windows)]
    {
        collapsed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        collapsed
    }
}

fn paths_lexically_same(a: &Path, b: &Path) -> bool {
    normalize_path_key(a) == normalize_path_key(b)
}

fn format_upstream_target(host: &str, port: u16) -> String {
    let unbracketed = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if unbracketed.contains(':') {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

/// Strictly allows loopback (`127.0.0.0/8`, `::1`), RFC1918 private IPv4, and IPv6 ULA (`fc00::/7`) ONLY.
/// Blocks ALL public IPs, link-local/IMDS, CGNAT, multicast, and unspecified addresses without dialing.
pub(crate) fn is_local_or_private_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_private();
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

async fn probe_unique_upstreams(
    vhosts: &[ScannedTrafficVhost],
) -> (HashMap<String, NginxUpstreamProbeDto>, bool) {
    let mut unique: BTreeSet<(String, u16)> = BTreeSet::new();
    for vh in vhosts {
        for (host, port) in &vh.upstream_targets {
            unique.insert((host.to_ascii_lowercase(), *port));
        }
    }
    let upstreams_truncated = unique.len() > MAX_NGINX_UPSTREAM_PROBES;
    let selected: Vec<(String, u16)> = unique.into_iter().take(MAX_NGINX_UPSTREAM_PROBES).collect();
    if selected.is_empty() {
        return (HashMap::new(), false);
    }

    let mut results: HashMap<String, NginxUpstreamProbeDto> =
        HashMap::with_capacity(selected.len());
    let batch_fut = async {
        let mut s = stream::iter(selected.iter().cloned())
            .map(|(host, port)| async move { probe_single_upstream(host, port).await })
            .buffer_unordered(NGINX_UPSTREAM_PROBE_CONCURRENCY);
        let mut out = Vec::with_capacity(selected.len());
        while let Some(item) = s.next().await {
            out.push(item);
        }
        out
    };

    if let Ok(done) = tokio::time::timeout(NGINX_UPSTREAM_PROBE_BATCH_DEADLINE, batch_fut).await {
        for item in done {
            results.insert(item.target.clone(), item);
        }
    }

    for (host, port) in selected {
        let label = format_upstream_target(&host, port);
        results
            .entry(label.clone())
            .or_insert(NginxUpstreamProbeDto {
                target: label,
                reachable: false,
                latency_ms: None,
                error: Some("upstream probe batch deadline exceeded".to_owned()),
            });
    }

    (results, upstreams_truncated)
}

pub(crate) async fn probe_single_upstream(host: String, port: u16) -> NginxUpstreamProbeDto {
    let target = format_upstream_target(&host, port);
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');

    let parsed_host = match host_unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Host::Ipv4(v4),
        Ok(IpAddr::V6(v6)) => Host::Ipv6(v6),
        Err(_) => Host::Domain(host_unbracketed),
    };
    if let Err(err) = validate_proxy_host_and_port(parsed_host, port) {
        return blocked_probe(target, err.to_string());
    }

    let resolved_ips: Vec<IpAddr> = match host_unbracketed.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            match tokio::time::timeout(
                NGINX_DNS_LOOKUP_TIMEOUT,
                tokio::net::lookup_host((host_unbracketed, port)),
            )
            .await
            {
                Ok(Ok(iter)) => iter.map(|sa| sa.ip()).collect(),
                Ok(Err(err)) => {
                    return blocked_probe(target, format!("DNS resolution failed: {err}"));
                }
                Err(_) => return blocked_probe(target, "DNS resolution timed out".to_owned()),
            }
        }
    };

    if resolved_ips.is_empty() {
        return blocked_probe(target, "upstream resolved to zero IP addresses".to_owned());
    }
    for &ip in &resolved_ips {
        if let Err(err) = validate_proxy_ip_and_port(ip, port) {
            return blocked_probe(target, err.to_string());
        }
        if !is_local_or_private_upstream_ip(ip) {
            return blocked_probe(
                target,
                "upstream probe blocked: only loopback, RFC1918, and IPv6 ULA addresses may be dialed"
                    .to_owned(),
            );
        }
    }

    let connect_addr = SocketAddr::new(resolved_ips[0], port);
    let started = Instant::now();
    match tokio::time::timeout(
        NGINX_UPSTREAM_PROBE_CONNECT_TIMEOUT,
        TcpStream::connect(connect_addr),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            NginxUpstreamProbeDto {
                target,
                reachable: true,
                latency_ms: Some(round2(started.elapsed().as_secs_f64() * 1000.0)),
                error: None,
            }
        }
        Ok(Err(err)) => blocked_probe(target, format!("TCP connect failed: {err}")),
        Err(_) => blocked_probe(target, "TCP connect timed out".to_owned()),
    }
}

fn blocked_probe(target: String, reason: String) -> NginxUpstreamProbeDto {
    NginxUpstreamProbeDto {
        target,
        reachable: false,
        latency_ms: None,
        error: Some(sanitize_single_line(&reason, 200)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn upstream_probe_blocks_imds_sensitive_ports_and_public_ips_without_dialing() {
        // IMDS 169.254.169.254:80
        let imds = probe_single_upstream(Ipv4Addr::new(169, 254, 169, 254).to_string(), 80).await;
        assert!(!imds.reachable);
        assert!(imds.error.as_deref().unwrap_or("").contains("IMDS"));

        // Sensitive local port 9100 on loopback
        let local_9100 = probe_single_upstream(Ipv4Addr::LOCALHOST.to_string(), 9100).await;
        assert!(!local_9100.reachable);
        assert!(
            local_9100
                .error
                .as_deref()
                .unwrap_or("")
                .contains("sensitive local port")
        );

        // Public IPv4 (198.51.100.10:443) must be blocked without dialing
        let pub_v4 = probe_single_upstream(Ipv4Addr::new(198, 51, 100, 10).to_string(), 443).await;
        assert!(!pub_v4.reachable);
        assert!(
            pub_v4
                .error
                .as_deref()
                .unwrap_or("")
                .contains("loopback, RFC1918, and IPv6 ULA")
        );

        // Public IPv6 blocked, ULA accepted by scope predicate
        assert!(!is_local_or_private_upstream_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888
        ))));
        assert!(is_local_or_private_upstream_ip(IpAddr::V6(Ipv6Addr::new(
            0xfd12, 0x3456, 0x789a, 0, 0, 0, 0, 1
        ))));

        // Live loopback listener on non-sensitive ephemeral port succeeds
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ok = probe_single_upstream(Ipv4Addr::LOCALHOST.to_string(), port).await;
        assert!(ok.reachable, "expected local upstream reachable: {ok:?}");
        assert!(ok.latency_ms.is_some());
    }

    #[test]
    fn jail_blocks_escape_paths_and_log_line_redacts_synthetic_bearer() {
        let tmp = std::env::temp_dir().join(format!("k8sa-nginx-traffic-{}", uuid::Uuid::new_v4()));
        let log_dir = tmp.join("logs");
        let outside = tmp.join("outside.log");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(&outside, "secret line\n").unwrap();

        let jail = HostFileJail::from_fixed_readonly_root(log_dir.clone());
        assert!(read_jailed_tail_bytes(&jail, &outside, 1024).is_err());

        #[cfg(unix)]
        {
            let link = log_dir.join("escape.log");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(read_jailed_tail_bytes(&jail, &link, 1024).is_err());
        }

        let synthetic_tok = format!("{}{}", concat!("tok_", "test_"), "9988776655443322");
        let raw = format!(
            "GET /api?{}={synthetic_tok} Authorization: {} {synthetic_tok}",
            concat!("access_", "token"),
            concat!("Bear", "er")
        );
        let scrubbed = redact_and_cap_log_line(&raw);
        assert!(!scrubbed.contains(&synthetic_tok));
        assert!(scrubbed.contains("[REDACTED]"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lexical_path_normalization_shared_log_isolation_and_multifile_merge_regressions() {
        use crate::config::AgentConfig;
        let tmp = std::env::temp_dir().join(format!("k8sa-nginx-reg-{}", uuid::Uuid::new_v4()));
        let nginx_dir = tmp.join("nginx");
        let conf_d = nginx_dir.join("conf.d");
        let log_dir = tmp.join("logs");
        fs::create_dir_all(&conf_d).unwrap();
        fs::create_dir_all(&log_dir).unwrap();

        // 1. Lexical `.` and `//` normalization detects default access.log
        let default_acc = log_dir.join("access.log");
        assert!(paths_lexically_same(
            &log_dir.join("./access.log"),
            &default_acc
        ));
        assert!(paths_lexically_same(
            Path::new(&format!("{}//./access.log", log_dir.to_string_lossy())),
            &default_acc
        ));

        // 2. Mixed-case upstream lookup key normalization
        assert_eq!(
            format_upstream_target("API.Internal", 8080),
            format_upstream_target("api.internal", 8080)
        );

        // 3. Shared custom log (`site_a.conf` + `site_b.conf` -> `apps.access.log`) + `./access.log`
        let now = Utc::now();
        let ts_old = (now - ChronoDuration::seconds(60))
            .format("%d/%b/%Y:%H:%M:%S +0000")
            .to_string();
        let ts_new = (now - ChronoDuration::seconds(5))
            .format("%d/%b/%Y:%H:%M:%S +0000")
            .to_string();

        let shared_apps = log_dir.join("apps.access.log");
        let fresh_file = log_dir.join("z_fresh.access.log");
        let older_file = log_dir.join("a_older.access.log");
        let dot_default = format!(
            "{}//./access.log",
            log_dir.to_string_lossy().replace('\\', "/")
        );

        fs::write(
            conf_d.join("site_a.conf"),
            format!(
                "server {{ listen 80; server_name a.example.com; access_log {}; }}\n",
                shared_apps.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        fs::write(
            conf_d.join("site_b.conf"),
            format!(
                "server {{ listen 80; server_name b.example.com; access_log {}; }}\n",
                shared_apps.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        fs::write(
            conf_d.join("dot_default.conf"),
            format!(
                "server {{ listen 80; server_name dot.example.com; access_log {dot_default}; }}\n"
            ),
        )
        .unwrap();
        fs::write(
            conf_d.join("a_older.conf"),
            format!(
                "server {{ listen 80; server_name old.example.com; access_log {}; }}\n",
                older_file.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        fs::write(
            conf_d.join("z_fresh.conf"),
            format!(
                "server {{ listen 80; server_name fresh.example.com; access_log {}; }}\n",
                fresh_file.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();

        // Shared custom log has unattributed combined line (no Host) + b.example.com line + a.example.com line
        fs::write(
            &shared_apps,
            format!(
                "10.0.0.1 - - [{ts_old}] \"GET /unattributed-secret HTTP/1.1\" 200 100 \"-\" \"x\"\n\
                 b.example.com 10.0.0.2 - - [{ts_old}] \"GET /b-only HTTP/1.1\" 200 100 \"-\" \"x\"\n\
                 a.example.com 10.0.0.3 - - [{ts_new}] \"GET /a-only HTTP/1.1\" 200 100 \"-\" \"x\"\n"
            ),
        )
        .unwrap();
        // Default access.log has an unattributed line: dot_default.conf MUST NOT claim it!
        fs::write(
            &default_acc,
            format!("10.0.0.9 - - [{ts_old}] \"GET /default-unattributed HTTP/1.1\" 200 50 \"-\" \"x\"\n"),
        )
        .unwrap();
        // File 1 (`a_older.access.log`) has 5 older lines (> limit=2); File 2 (`z_fresh.access.log`) has 2 fresher lines
        let older_lines = (0..5)
            .map(|i| {
                format!(
                    "old.example.com 10.0.1.{i} - - [{ts_old}] \"GET /old/{i} HTTP/1.1\" 200 10 \"-\" \"x\"\n"
                )
            })
            .collect::<String>();
        fs::write(&older_file, older_lines).unwrap();
        fs::write(
            &fresh_file,
            format!(
                "fresh.example.com 10.0.2.1 - - [{ts_new}] \"GET /fresh/1 HTTP/1.1\" 200 10 \"-\" \"x\"\n\
                 fresh.example.com 10.0.2.2 - - [{ts_new}] \"GET /fresh/2 HTTP/1.1\" 200 10 \"-\" \"x\"\n"
            ),
        )
        .unwrap();

        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "ws://127.0.0.1:8080/api/v1/agents/tunnel".to_owned(),
            ),
            (
                "AGENT_AUTH_TOKEN",
                format!(
                    "{}{}_{}",
                    concat!("k8s", "a_"),
                    uuid::Uuid::new_v4(),
                    "a".repeat(64)
                ),
            ),
            ("AGENT_HOSTNAME", "reg-host".to_owned()),
            ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
            (
                "AGENT_SYSOPS_NGINX_DIR",
                nginx_dir.to_string_lossy().into_owned(),
            ),
            (
                "AGENT_SYSOPS_NGINX_LOG_DIR",
                log_dir.to_string_lossy().into_owned(),
            ),
        ])
        .unwrap()
        .sysops;

        // A. Caller allowed ONLY `site_a.conf`: unattributed & site_b lines in shared log MUST NOT leak
        let res_a = query_logs_blocking(
            &cfg,
            &QueryHostNginxLogsRequest {
                allowed_vhosts: Some(vec!["site_a.conf".to_owned()]),
                limit: 20,
                ..Default::default()
            },
            now,
        );
        assert_eq!(
            res_a.entries.len(),
            1,
            "only a.example.com should match: {:?}",
            res_a.entries
        );
        assert_eq!(res_a.entries[0].path.as_deref(), Some("/a-only"));
        assert_eq!(res_a.entries[0].vhost_name.as_deref(), Some("site_a.conf"));

        // B. Caller allowed ONLY `dot_default.conf`: `./access.log` normalized -> default unattributed MUST NOT leak
        let res_dot = query_logs_blocking(
            &cfg,
            &QueryHostNginxLogsRequest {
                allowed_vhosts: Some(vec!["dot_default.conf".to_owned()]),
                limit: 20,
                ..Default::default()
            },
            now,
        );
        assert!(
            res_dot.entries.is_empty(),
            "dot_default must not claim default access.log: {:?}",
            res_dot.entries
        );

        // C. Multi-file query with limit=2: File 1 has 5 older lines, File 2 has 2 newer lines -> File 2 wins!
        let res_multi = query_logs_blocking(
            &cfg,
            &QueryHostNginxLogsRequest {
                allowed_vhosts: Some(vec!["a_older.conf".to_owned(), "z_fresh.conf".to_owned()]),
                limit: 2,
                ..Default::default()
            },
            now,
        );
        assert_eq!(res_multi.entries.len(), 2);
        assert!(res_multi.truncated);
        assert!(
            res_multi
                .entries
                .iter()
                .all(|e| e.vhost_name.as_deref() == Some("z_fresh.conf")),
            "fresher File 2 entries must outrank older File 1 entries: {:?}",
            res_multi.entries
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
