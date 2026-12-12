//! Stage 8 M8.4 Nginx Domain Traffic Center wire DTOs, bounded limits, summary recomputation, and validators.

use core::fmt;
use std::collections::BTreeMap;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;

use super::nginx::{
    NginxCertStatusDto, NginxVhostLayout, validate_nginx_vhost_for_layout,
    validate_nginx_vhost_name,
};
use super::{MAX_NGINX_VHOSTS, check_sysops_json_frame_bound, validate_single_line_field};

/// Default traffic aggregation window in seconds (`5m`).
pub const DEFAULT_NGINX_TRAFFIC_WINDOW_SECS: u32 = 300;
/// Minimum allowed traffic aggregation window in seconds.
pub const MIN_NGINX_TRAFFIC_WINDOW_SECS: u32 = 10;
/// Maximum allowed traffic aggregation window in seconds (`24h`).
pub const MAX_NGINX_TRAFFIC_WINDOW_SECS: u32 = 86_400;
/// Default log query row limit.
pub const DEFAULT_NGINX_LOGS_LIMIT: u16 = 100;
/// Hard ceiling on log entries returned by `QueryHostNginxLogs`.
pub const MAX_NGINX_LOGS_LIMIT: u16 = 200;
/// Maximum UTF-8 byte length of any returned `raw_line`.
pub const MAX_NGINX_LOG_LINE_BYTES: usize = 1_024;
/// Maximum top-path entries tracked per vhost.
pub const MAX_NGINX_TOP_PATHS: usize = 10;
/// Maximum unique upstream TCP targets probed per host traffic snapshot.
pub const MAX_NGINX_UPSTREAM_PROBES: usize = 16;
/// Maximum search filter query byte length.
pub const MAX_NGINX_TRAFFIC_SEARCH_LEN: usize = 128;
/// Maximum deduplicated Nginx log files opened per inspection.
pub const MAX_NGINX_TRAFFIC_LOG_FILES: usize = 32;
/// Hard byte budget scanned from the tail of Nginx log files (`4 MiB`).
pub const MAX_NGINX_TRAFFIC_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Hard line budget parsed across all scanned Nginx log files.
pub const MAX_NGINX_TRAFFIC_SCAN_LINES: usize = 20_000;
/// Bounded latency reservoir sample cap per vhost.
pub const MAX_NGINX_LATENCY_SAMPLES_PER_VHOST: usize = 4_096;

const fn default_traffic_window_secs() -> u32 {
    DEFAULT_NGINX_TRAFFIC_WINDOW_SECS
}

const fn default_true() -> bool {
    true
}

const fn default_nginx_logs_limit() -> u16 {
    DEFAULT_NGINX_LOGS_LIMIT
}

/// Kind of Nginx log file queried by `QueryHostNginxLogs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NginxLogKind {
    #[default]
    Access,
    Error,
}

impl NginxLogKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for NginxLogKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NginxLogKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "access" => Ok(Self::Access),
            "error" => Ok(Self::Error),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx log_kind '{other}'; expected access or error"
            ))),
        }
    }
}

/// HTTP status-code class filter for Nginx access log queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NginxStatusClass {
    #[default]
    #[serde(rename = "all")]
    All,
    #[serde(rename = "2xx")]
    S2xx,
    #[serde(rename = "3xx")]
    S3xx,
    #[serde(rename = "4xx")]
    S4xx,
    #[serde(rename = "5xx")]
    S5xx,
}

impl NginxStatusClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::S2xx => "2xx",
            Self::S3xx => "3xx",
            Self::S4xx => "4xx",
            Self::S5xx => "5xx",
        }
    }

    pub const fn matches_status(self, status: Option<u16>) -> bool {
        match self {
            Self::All => true,
            Self::S2xx => matches!(status, Some(200..=299)),
            Self::S3xx => matches!(status, Some(300..=399)),
            Self::S4xx => matches!(status, Some(400..=499)),
            Self::S5xx => matches!(status, Some(500..=599)),
        }
    }
}

impl fmt::Display for NginxStatusClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NginxStatusClass {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Ok(Self::All),
            "2xx" => Ok(Self::S2xx),
            "3xx" => Ok(Self::S3xx),
            "4xx" => Ok(Self::S4xx),
            "5xx" => Ok(Self::S5xx),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx status_class '{other}'; expected all, 2xx, 3xx, 4xx, or 5xx"
            ))),
        }
    }
}

/// Request to inspect live per-vhost Nginx traffic, latency percentiles, SSL cert days, and bounded upstream probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectHostNginxTrafficRequest {
    #[serde(default = "default_traffic_window_secs")]
    pub window_secs: u32,
    #[serde(default = "default_true")]
    pub probe_upstreams: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_vhosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_vhosts: Option<Vec<String>>,
}

impl Default for InspectHostNginxTrafficRequest {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_NGINX_TRAFFIC_WINDOW_SECS,
            probe_upstreams: true,
            allowed_vhosts: None,
            denied_vhosts: None,
        }
    }
}

fn validate_vhost_name_list(field: &str, list: &[String]) -> Result<(), DomainError> {
    if list.len() > MAX_NGINX_VHOSTS {
        return Err(DomainError::InvalidInput(format!(
            "{field} length {} exceeds maximum {MAX_NGINX_VHOSTS}",
            list.len()
        )));
    }
    for name in list {
        validate_nginx_vhost_name(name)?;
    }
    Ok(())
}

impl InspectHostNginxTrafficRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(MIN_NGINX_TRAFFIC_WINDOW_SECS..=MAX_NGINX_TRAFFIC_WINDOW_SECS)
            .contains(&self.window_secs)
        {
            return Err(DomainError::InvalidInput(format!(
                "window_secs must be between {MIN_NGINX_TRAFFIC_WINDOW_SECS} and {MAX_NGINX_TRAFFIC_WINDOW_SECS}"
            )));
        }
        if let Some(ref allowed) = self.allowed_vhosts {
            validate_vhost_name_list("allowed_vhosts", allowed)?;
        }
        if let Some(ref denied) = self.denied_vhosts {
            validate_vhost_name_list("denied_vhosts", denied)?;
        }
        Ok(())
    }
}

/// Request to query redacted tail entries from host Nginx access or error logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryHostNginxLogsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhost: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub log_kind: NginxLogKind,
    #[serde(default)]
    pub status_class: NginxStatusClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    #[serde(default = "default_nginx_logs_limit")]
    pub limit: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_vhosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_vhosts: Option<Vec<String>>,
}

impl Default for QueryHostNginxLogsRequest {
    fn default() -> Self {
        Self {
            vhost: None,
            domain: None,
            log_kind: NginxLogKind::Access,
            status_class: NginxStatusClass::All,
            search: None,
            limit: DEFAULT_NGINX_LOGS_LIMIT,
            allowed_vhosts: None,
            denied_vhosts: None,
        }
    }
}

impl QueryHostNginxLogsRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=MAX_NGINX_LOGS_LIMIT).contains(&self.limit) {
            return Err(DomainError::InvalidInput(format!(
                "limit must be between 1 and {MAX_NGINX_LOGS_LIMIT}"
            )));
        }
        if let Some(ref vhost) = self.vhost {
            validate_nginx_vhost_name(vhost)?;
        }
        if let Some(ref domain) = self.domain {
            validate_single_line_field("domain", domain, 1, 255)?;
        }
        if let Some(ref search) = self.search {
            validate_single_line_field("search", search, 1, MAX_NGINX_TRAFFIC_SEARCH_LEN)?;
        }
        if let Some(ref allowed) = self.allowed_vhosts {
            validate_vhost_name_list("allowed_vhosts", allowed)?;
        }
        if let Some(ref denied) = self.denied_vhosts {
            validate_vhost_name_list("denied_vhosts", denied)?;
        }
        Ok(())
    }
}

/// Host-wide Nginx traffic rollup summary across all authorized vhosts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxTrafficSummaryDto {
    pub total_requests: u64,
    pub total_rps: f64,
    pub error_rate_pct: f64,
    pub server_error_rate_pct: f64,
    pub total_bandwidth_bytes_sec: f64,
    pub upstreams_total: u32,
    pub upstreams_healthy: u32,
    pub vhosts_total: u32,
}

impl HostNginxTrafficSummaryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        for (name, val) in [
            ("total_rps", self.total_rps),
            ("error_rate_pct", self.error_rate_pct),
            ("server_error_rate_pct", self.server_error_rate_pct),
            ("total_bandwidth_bytes_sec", self.total_bandwidth_bytes_sec),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(DomainError::InvalidInput(format!(
                    "nginx traffic summary.{name} must be finite and non-negative"
                )));
            }
        }
        Ok(())
    }
}

/// Top requested URI path summary for one Nginx virtual host (query string stripped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxTopPathDto {
    pub path: String,
    pub requests: u64,
    pub error_count: u64,
}

impl NginxTopPathDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("path", &self.path, 1, 256)
    }
}

/// Local/private TCP upstream health probe result for an Nginx backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxUpstreamProbeDto {
    pub target: String,
    pub reachable: bool,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub error: Option<String>,
}

impl NginxUpstreamProbeDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("target", &self.target, 1, 256)?;
        if let Some(lat) = self.latency_ms
            && (!lat.is_finite() || lat < 0.0)
        {
            return Err(DomainError::InvalidInput(
                "upstream latency_ms must be finite and non-negative".to_owned(),
            ));
        }
        if let Some(ref err) = self.error {
            validate_single_line_field("error", err, 1, 512)?;
        }
        Ok(())
    }
}

/// Per-vhost Nginx traffic, latency percentile, SSL cert health, and upstream probe telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxVhostTrafficDto {
    pub vhost_name: String,
    pub layout: NginxVhostLayout,
    pub enabled: bool,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub access_log_path: Option<String>,
    #[serde(default)]
    pub error_log_path: Option<String>,
    pub requests_total: u64,
    pub rps: f64,
    pub count_2xx: u64,
    pub count_3xx: u64,
    pub count_4xx: u64,
    pub count_5xx: u64,
    pub error_rate_pct: f64,
    pub server_error_rate_pct: f64,
    pub bytes_sent_total: u64,
    pub bandwidth_bytes_sec: f64,
    #[serde(default)]
    pub latency_p50_ms: Option<f64>,
    #[serde(default)]
    pub latency_p95_ms: Option<f64>,
    #[serde(default)]
    pub latency_p99_ms: Option<f64>,
    #[serde(default)]
    pub top_paths: Vec<NginxTopPathDto>,
    #[serde(default)]
    pub ssl_certs: Vec<NginxCertStatusDto>,
    #[serde(default)]
    pub min_cert_days_remaining: Option<i64>,
    #[serde(default)]
    pub upstreams: Vec<NginxUpstreamProbeDto>,
}

impl NginxVhostTrafficDto {
    fn validate_inner(&self, enforce_layout_ext: bool) -> Result<(), DomainError> {
        if enforce_layout_ext {
            validate_nginx_vhost_for_layout(&self.vhost_name, Some(self.layout))?;
        } else {
            validate_nginx_vhost_name(&self.vhost_name)?;
        }
        if let Some(ref p) = self.access_log_path {
            validate_single_line_field("access_log_path", p, 1, 512)?;
        }
        if let Some(ref p) = self.error_log_path {
            validate_single_line_field("error_log_path", p, 1, 512)?;
        }
        for (name, val) in [
            ("rps", self.rps),
            ("error_rate_pct", self.error_rate_pct),
            ("server_error_rate_pct", self.server_error_rate_pct),
            ("bandwidth_bytes_sec", self.bandwidth_bytes_sec),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(DomainError::InvalidInput(format!(
                    "vhost.{name} must be finite and non-negative"
                )));
            }
        }
        for (name, opt) in [
            ("latency_p50_ms", self.latency_p50_ms),
            ("latency_p95_ms", self.latency_p95_ms),
            ("latency_p99_ms", self.latency_p99_ms),
        ] {
            if let Some(val) = opt
                && (!val.is_finite() || val < 0.0)
            {
                return Err(DomainError::InvalidInput(format!(
                    "vhost.{name} must be finite and non-negative"
                )));
            }
        }
        if self.top_paths.len() > MAX_NGINX_TOP_PATHS {
            return Err(DomainError::InvalidInput(format!(
                "vhost top_paths count {} exceeds maximum {MAX_NGINX_TOP_PATHS}",
                self.top_paths.len()
            )));
        }
        for p in &self.top_paths {
            p.validate()?;
        }
        for c in &self.ssl_certs {
            c.validate()?;
        }
        if self.upstreams.len() > MAX_NGINX_UPSTREAM_PROBES {
            return Err(DomainError::InvalidInput(format!(
                "vhost upstreams count {} exceeds maximum {MAX_NGINX_UPSTREAM_PROBES}",
                self.upstreams.len()
            )));
        }
        for u in &self.upstreams {
            u.validate()?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        self.validate_inner(true)
    }
}

/// Live Nginx domain traffic snapshot returned by `InspectHostNginxTraffic`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxTrafficSnapshot {
    pub checked_at: DateTime<Utc>,
    pub installed: bool,
    pub active: bool,
    pub window_secs: u32,
    pub summary: HostNginxTrafficSummaryDto,
    #[serde(default)]
    pub vhosts: Vec<NginxVhostTrafficDto>,
    #[serde(default)]
    pub default_unmatched: Option<NginxVhostTrafficDto>,
    pub lines_parsed: u64,
    pub bytes_scanned: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub upstreams_truncated: bool,
}

impl HostNginxTrafficSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(MIN_NGINX_TRAFFIC_WINDOW_SECS..=MAX_NGINX_TRAFFIC_WINDOW_SECS)
            .contains(&self.window_secs)
        {
            return Err(DomainError::InvalidInput(format!(
                "window_secs {} out of bounds",
                self.window_secs
            )));
        }
        self.summary.validate()?;
        if self.vhosts.len() > MAX_NGINX_VHOSTS {
            return Err(DomainError::InvalidInput(format!(
                "nginx traffic vhost count {} exceeds maximum {MAX_NGINX_VHOSTS}",
                self.vhosts.len()
            )));
        }
        for v in &self.vhosts {
            v.validate_inner(true)?;
        }
        if let Some(ref unmatched) = self.default_unmatched {
            unmatched.validate_inner(false)?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Single redacted Nginx access or error log entry returned by `QueryHostNginxLogs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxLogEntryDto {
    #[serde(default)]
    pub ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub vhost_name: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    pub log_kind: NginxLogKind,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub bytes_sent: Option<u64>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub remote_addr: Option<String>,
    pub raw_line: String,
}

impl NginxLogEntryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref vh) = self.vhost_name {
            validate_nginx_vhost_name(vh)?;
        }
        if let Some(ref dom) = self.domain {
            validate_single_line_field("domain", dom, 1, 255)?;
        }
        if let Some(ref m) = self.method {
            validate_single_line_field("method", m, 1, 32)?;
        }
        if let Some(ref p) = self.path {
            validate_single_line_field("path", p, 1, 512)?;
        }
        if let Some(lat) = self.latency_ms
            && (!lat.is_finite() || lat < 0.0)
        {
            return Err(DomainError::InvalidInput(
                "log entry latency_ms must be finite and non-negative".to_owned(),
            ));
        }
        if let Some(ref addr) = self.remote_addr {
            validate_single_line_field("remote_addr", addr, 1, 128)?;
        }
        if self.raw_line.len() > MAX_NGINX_LOG_LINE_BYTES || self.raw_line.contains('\0') {
            return Err(DomainError::InvalidInput(format!(
                "raw_line exceeds {MAX_NGINX_LOG_LINE_BYTES} bytes or contains NUL"
            )));
        }
        Ok(())
    }
}

/// Redacted tail log query result returned by `QueryHostNginxLogs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxLogsResult {
    pub checked_at: DateTime<Utc>,
    pub log_kind: NginxLogKind,
    #[serde(default)]
    pub entries: Vec<NginxLogEntryDto>,
    pub bytes_scanned: u64,
    #[serde(default)]
    pub truncated: bool,
}

impl HostNginxLogsResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.entries.len() > usize::from(MAX_NGINX_LOGS_LIMIT) {
            return Err(DomainError::InvalidInput(format!(
                "nginx log entries count {} exceeds maximum {MAX_NGINX_LOGS_LIMIT}",
                self.entries.len()
            )));
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Rounds a finite non-negative float to 2 decimal places for stable JSON telemetry display.
pub fn round_2dp(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        (value * 100.0).round() / 100.0
    }
}

/// Recomputes [`HostNginxTrafficSummaryDto`] strictly over the provided (authorized) vhosts
/// and optional `default_unmatched` bucket.
pub fn recompute_nginx_traffic_summary(
    vhosts: &[NginxVhostTrafficDto],
    default_unmatched: Option<&NginxVhostTrafficDto>,
    window_secs: u32,
) -> HostNginxTrafficSummaryDto {
    let mut total_requests = 0_u64;
    let mut total_4xx = 0_u64;
    let mut total_5xx = 0_u64;
    let mut total_bytes = 0_u64;
    let mut unique_upstreams: BTreeMap<&str, bool> = BTreeMap::new();

    for v in vhosts.iter().chain(default_unmatched) {
        total_requests = total_requests.saturating_add(v.requests_total);
        total_4xx = total_4xx.saturating_add(v.count_4xx);
        total_5xx = total_5xx.saturating_add(v.count_5xx);
        total_bytes = total_bytes.saturating_add(v.bytes_sent_total);
        for u in &v.upstreams {
            unique_upstreams
                .entry(u.target.as_str())
                .and_modify(|ok| *ok = *ok || u.reachable)
                .or_insert(u.reachable);
        }
    }

    let denom = f64::from(window_secs.max(1));
    let total_rps = round_2dp(total_requests as f64 / denom);
    let total_bandwidth_bytes_sec = round_2dp(total_bytes as f64 / denom);
    let error_rate_pct = if total_requests == 0 {
        0.0
    } else {
        round_2dp(((total_4xx.saturating_add(total_5xx)) as f64 / total_requests as f64) * 100.0)
    };
    let server_error_rate_pct = if total_requests == 0 {
        0.0
    } else {
        round_2dp((total_5xx as f64 / total_requests as f64) * 100.0)
    };
    let upstreams_total = u32::try_from(unique_upstreams.len()).unwrap_or(u32::MAX);
    let upstreams_healthy =
        u32::try_from(unique_upstreams.values().filter(|&&ok| ok).count()).unwrap_or(u32::MAX);
    let vhosts_total = u32::try_from(vhosts.len()).unwrap_or(u32::MAX);

    HostNginxTrafficSummaryDto {
        total_requests,
        total_rps,
        error_rate_pct,
        server_error_rate_pct,
        total_bandwidth_bytes_sec,
        upstreams_total,
        upstreams_healthy,
        vhosts_total,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn nginx_traffic_enums_and_requests_validate_strictly() {
        assert_eq!(
            "access".parse::<NginxLogKind>().unwrap(),
            NginxLogKind::Access
        );
        assert_eq!(
            "error".parse::<NginxLogKind>().unwrap(),
            NginxLogKind::Error
        );
        assert!("syslog".parse::<NginxLogKind>().is_err());

        for (raw, expected) in [
            ("all", NginxStatusClass::All),
            ("2xx", NginxStatusClass::S2xx),
            ("3xx", NginxStatusClass::S3xx),
            ("4xx", NginxStatusClass::S4xx),
            ("5xx", NginxStatusClass::S5xx),
        ] {
            let parsed: NginxStatusClass = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            let encoded = serde_json::to_string(&parsed).unwrap();
            assert_eq!(encoded, format!("\"{raw}\""));
        }
        assert!("1xx".parse::<NginxStatusClass>().is_err());
        assert!(NginxStatusClass::S5xx.matches_status(Some(502)));
        assert!(!NginxStatusClass::S5xx.matches_status(Some(404)));
        assert!(NginxStatusClass::All.matches_status(None));

        assert!(InspectHostNginxTrafficRequest::default().validate().is_ok());
        assert!(
            InspectHostNginxTrafficRequest {
                window_secs: 0,
                probe_upstreams: true,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectHostNginxTrafficRequest {
                window_secs: MAX_NGINX_TRAFFIC_WINDOW_SECS + 1,
                probe_upstreams: false,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectHostNginxTrafficRequest {
                allowed_vhosts: Some(vec!["../escape".into()]),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectHostNginxTrafficRequest {
                denied_vhosts: Some(vec!["../escape".into()]),
                ..Default::default()
            }
            .validate()
            .is_err()
        );

        assert!(QueryHostNginxLogsRequest::default().validate().is_ok());
        assert!(
            QueryHostNginxLogsRequest {
                limit: MAX_NGINX_LOGS_LIMIT + 1,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            QueryHostNginxLogsRequest {
                vhost: Some("../escape".into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn recompute_summary_deduplicates_upstreams_and_excludes_dropped_vhosts() {
        let mk_vhost = |name: &str, reqs: u64, c4: u64, c5: u64, bytes: u64, up: &str, ok: bool| {
            NginxVhostTrafficDto {
                vhost_name: name.to_owned(),
                layout: NginxVhostLayout::SitesAvailable,
                enabled: true,
                server_names: vec![format!("{name}.example.com")],
                access_log_path: Some("/var/log/nginx/access.log".into()),
                error_log_path: Some("/var/log/nginx/error.log".into()),
                requests_total: reqs,
                rps: round_2dp(reqs as f64 / 300.0),
                count_2xx: reqs.saturating_sub(c4 + c5),
                count_3xx: 0,
                count_4xx: c4,
                count_5xx: c5,
                error_rate_pct: 0.0,
                server_error_rate_pct: 0.0,
                bytes_sent_total: bytes,
                bandwidth_bytes_sec: round_2dp(bytes as f64 / 300.0),
                latency_p50_ms: Some(12.5),
                latency_p95_ms: Some(45.0),
                latency_p99_ms: Some(80.0),
                top_paths: Vec::new(),
                ssl_certs: Vec::new(),
                min_cert_days_remaining: None,
                upstreams: vec![NginxUpstreamProbeDto {
                    target: up.to_owned(),
                    reachable: ok,
                    latency_ms: ok.then_some(1.2),
                    error: (!ok).then(|| "connection refused".to_owned()),
                }],
            }
        };

        let v1 = mk_vhost("api", 300, 15, 15, 30_000, "127.0.0.1:4100", true);
        let v2 = mk_vhost("admin", 600, 0, 300, 60_000, "127.0.0.1:4100", true);
        let summary_both = recompute_nginx_traffic_summary(&[v1.clone(), v2], None, 300);
        assert_eq!(summary_both.total_requests, 900);
        assert_eq!(summary_both.total_rps, 3.0);
        assert_eq!(summary_both.upstreams_total, 1);
        assert_eq!(summary_both.upstreams_healthy, 1);
        assert_eq!(summary_both.vhosts_total, 2);

        let summary_filtered = recompute_nginx_traffic_summary(&[v1], None, 300);
        assert_eq!(summary_filtered.total_requests, 300);
        assert_eq!(summary_filtered.total_rps, 1.0);
        assert_eq!(summary_filtered.error_rate_pct, 10.0);
        assert_eq!(summary_filtered.server_error_rate_pct, 5.0);
        assert_eq!(summary_filtered.vhosts_total, 1);
    }
}
