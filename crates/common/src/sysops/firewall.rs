//! Host firewall inspection and mutation contracts (UFW primary, nftables/iptables read-only fallback).

use core::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::host_files::validate_sha256_hex;

use super::{
    MAX_FIREWALL_RULES, MAX_SYSOPS_OUTPUT_BYTES, PROTECTED_FIREWALL_TCP_PORTS,
    check_sysops_json_frame_bound, validate_output_block, validate_single_line_field,
};

/// Detected host firewall backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBackend {
    Ufw,
    Nftables,
    Iptables,
    None,
}

impl FirewallBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ufw => "ufw",
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
            Self::None => "none",
        }
    }
}

impl fmt::Display for FirewallBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FirewallBackend {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ufw" => Ok(Self::Ufw),
            "nftables" => Ok(Self::Nftables),
            "iptables" => Ok(Self::Iptables),
            "none" => Ok(Self::None),
            other => Err(DomainError::InvalidInput(format!(
                "invalid firewall backend '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for FirewallBackend {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Action taken by a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRuleAction {
    Allow,
    Deny,
    Reject,
    Limit,
}

impl FirewallRuleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Reject => "reject",
            Self::Limit => "limit",
        }
    }
}

impl fmt::Display for FirewallRuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FirewallRuleAction {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "reject" => Ok(Self::Reject),
            "limit" => Ok(Self::Limit),
            other => Err(DomainError::InvalidInput(format!(
                "invalid firewall action '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for FirewallRuleAction {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Traffic direction governed by a firewall rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDirection {
    #[default]
    In,
    Out,
}

impl FirewallDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

impl fmt::Display for FirewallDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FirewallDirection {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "in" => Ok(Self::In),
            "out" => Ok(Self::Out),
            other => Err(DomainError::InvalidInput(format!(
                "invalid firewall direction '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for FirewallDirection {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Transport protocol matched by a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
    Any,
}

impl FirewallProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Any => "any",
        }
    }
}

impl fmt::Display for FirewallProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FirewallProtocol {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "any" => Ok(Self::Any),
            other => Err(DomainError::InvalidInput(format!(
                "invalid firewall protocol '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for FirewallProtocol {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Validates a single port (`"80"`) or inclusive port range (`"8000:8100"`), each within `1..=65535`.
pub fn validate_firewall_port_spec(raw: &str) -> Result<(u16, u16), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 11 || trimmed.starts_with('-') {
        return Err(DomainError::InvalidInput(
            "port_spec must be a single port (1..=65535) or range (start:end)".to_owned(),
        ));
    }
    if let Some((a, b)) = trimmed.split_once(':') {
        if b.contains(':') || !is_ascii_digits(a) || !is_ascii_digits(b) {
            return Err(DomainError::InvalidInput(
                "invalid firewall port range syntax".to_owned(),
            ));
        }
        let start = a
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidInput("invalid start port".to_owned()))?;
        let end = b
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidInput("invalid end port".to_owned()))?;
        if start == 0 || end == 0 || start > end {
            return Err(DomainError::InvalidInput(
                "port range must satisfy 1 <= start <= end <= 65535".to_owned(),
            ));
        }
        Ok((start, end))
    } else {
        if !is_ascii_digits(trimmed) {
            return Err(DomainError::InvalidInput(
                "port_spec must contain ASCII digits".to_owned(),
            ));
        }
        let port = trimmed
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidInput("invalid port number".to_owned()))?;
        if port == 0 {
            return Err(DomainError::InvalidInput(
                "port must be between 1 and 65535".to_owned(),
            ));
        }
        Ok((port, port))
    }
}

/// Validates an optional source IP/CIDR or `"any"` literal for firewall rules.
pub fn validate_firewall_source_cidr(raw: &str) -> Result<(), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(DomainError::InvalidInput(
            "from_cidr must be 'any', a valid IP address, or CIDR".to_owned(),
        ));
    }
    if trimmed.eq_ignore_ascii_case("any") {
        return Ok(());
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        if prefix_str.contains('/') || !is_ascii_digits(prefix_str) {
            return Err(DomainError::InvalidInput(
                "invalid CIDR prefix length".to_owned(),
            ));
        }
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| DomainError::InvalidInput("invalid IP address in from_cidr".to_owned()))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| DomainError::InvalidInput("invalid CIDR prefix".to_owned()))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(DomainError::InvalidInput(format!(
                "CIDR prefix /{prefix} exceeds maximum /{max_prefix}"
            )));
        }
        Ok(())
    } else {
        trimmed
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|_| DomainError::InvalidInput("invalid IP address in from_cidr".to_owned()))
    }
}

/// Validates an optional UFW rule comment (`1..=128` safe printable ASCII chars, no shell/quote metachars).
pub fn validate_firewall_comment(raw: &str) -> Result<(), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DomainError::InvalidInput(
            "firewall comment must be 1..=128 characters".to_owned(),
        ));
    }
    let safe = trimmed.bytes().all(|b| {
        (0x20..=0x7E).contains(&b)
            && !matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&' | b'\\')
    });
    if !safe {
        return Err(DomainError::InvalidInput(
            "firewall comment contains disallowed characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a 64-hex-character firewall rule SHA-256 fingerprint.
pub fn validate_firewall_rule_fingerprint(raw: &str) -> Result<(), DomainError> {
    validate_sha256_hex(raw)
}

/// Returns the first protected TCP port overlapped by `(start..=end, proto)`, if any.
pub fn port_range_overlaps_protected(
    start: u16,
    end: u16,
    proto: FirewallProtocol,
    protected_tcp_ports: &[u16],
) -> Option<u16> {
    if !matches!(proto, FirewallProtocol::Tcp | FirewallProtocol::Any) {
        return None;
    }
    protected_tcp_ports
        .iter()
        .copied()
        .find(|&p| p >= start && p <= end)
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Single parsed firewall rule with deterministic SHA-256 `rule_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u32>,
    pub action: FirewallRuleAction,
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    pub port_spec: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default)]
    pub v6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub raw: String,
    pub rule_fingerprint: String,
    #[serde(default)]
    pub protected: bool,
}

impl FirewallRuleDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("port_spec", &self.port_spec, 1, 64)?;
        validate_single_line_field("from", &self.from, 1, 128)?;
        if let Some(ref to) = self.to {
            validate_single_line_field("to", to, 1, 128)?;
        }
        if let Some(ref iface) = self.interface {
            validate_single_line_field("interface", iface, 1, 64)?;
        }
        if let Some(ref comment) = self.comment {
            validate_single_line_field("comment", comment, 1, 256)?;
        }
        validate_single_line_field("raw", &self.raw, 1, 512)?;
        validate_firewall_rule_fingerprint(&self.rule_fingerprint)
    }
}

/// Request to inspect active host firewall rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectHostFirewallRequest {}

impl InspectHostFirewallRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Point-in-time snapshot of host firewall state and rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFirewallSnapshot {
    pub checked_at: DateTime<Utc>,
    pub backend: FirewallBackend,
    pub active: bool,
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_incoming: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_outgoing: Option<String>,
    #[serde(default)]
    pub protected_tcp_ports: Vec<u16>,
    #[serde(default)]
    pub rules: Vec<FirewallRuleDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_ruleset: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

impl HostFirewallSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.rules.len() > MAX_FIREWALL_RULES {
            return Err(DomainError::InvalidInput(format!(
                "firewall rule count {} exceeds maximum {MAX_FIREWALL_RULES}",
                self.rules.len()
            )));
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        if let Some(ref raw) = self.raw_ruleset
            && (raw.len() > MAX_SYSOPS_OUTPUT_BYTES || raw.contains('\0'))
        {
            return Err(DomainError::InvalidInput(
                "raw_ruleset exceeds output cap or contains NUL".to_owned(),
            ));
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Request to add a UFW firewall rule (subject to unconditional anti-lockout guards).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddFirewallRuleRequest {
    pub action: FirewallRuleAction,
    #[serde(default)]
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    pub port_spec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl AddFirewallRuleRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let (start, end) = validate_firewall_port_spec(&self.port_spec)?;
        if start != end && self.protocol == FirewallProtocol::Any {
            return Err(DomainError::InvalidInput(
                "firewall port ranges require explicit tcp or udp protocol".to_owned(),
            ));
        }
        if let Some(ref cidr) = self.from_cidr {
            validate_firewall_source_cidr(cidr)?;
        }
        if let Some(ref comment) = self.comment {
            validate_firewall_comment(comment)?;
        }
        if matches!(
            self.action,
            FirewallRuleAction::Deny | FirewallRuleAction::Reject
        ) && let Some(port) =
            port_range_overlaps_protected(start, end, self.protocol, PROTECTED_FIREWALL_TCP_PORTS)
        {
            return Err(DomainError::Forbidden(format!(
                "anti-lockout guard: refusing to {} protected TCP port {port}",
                self.action
            )));
        }
        Ok(())
    }
}

/// Request to delete a numbered UFW rule with mandatory SHA-256 fingerprint CAS verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteFirewallRuleRequest {
    pub rule_number: u32,
    pub expected_rule_fingerprint: String,
}

impl DeleteFirewallRuleRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.rule_number == 0 {
            return Err(DomainError::InvalidInput(
                "rule_number must be >= 1".to_owned(),
            ));
        }
        validate_firewall_rule_fingerprint(&self.expected_rule_fingerprint)
    }
}

/// Mutation outcome returned by `AddFirewallRule` and `DeleteFirewallRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleMutated {
    pub backend: FirewallBackend,
    pub summary: String,
    pub output: String,
    pub snapshot: HostFirewallSnapshot,
}

impl FirewallRuleMutated {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("summary", &self.summary, 1, 256)?;
        validate_output_block("output", &self.output)?;
        self.snapshot.validate()?;
        check_sysops_json_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn firewall_validators_and_anti_lockout_enforce_bounds() {
        assert_eq!(validate_firewall_port_spec("80").unwrap(), (80, 80));
        assert_eq!(
            validate_firewall_port_spec("8000:8100").unwrap(),
            (8000, 8100)
        );
        for bad in ["", "0", "65536", "9000:8000", "22/tcp", "-22", "80:90:100"] {
            assert!(validate_firewall_port_spec(bad).is_err(), "port={bad}");
        }

        for ok_cidr in ["any", "10.0.0.0/8", "192.168.1.5", "2001:db8::/32"] {
            assert!(
                validate_firewall_source_cidr(ok_cidr).is_ok(),
                "cidr={ok_cidr}"
            );
        }
        for bad_cidr in ["", "10.0.0.0/33", "2001:db8::/129", "1.2.3.4;rm", "-any"] {
            assert!(
                validate_firewall_source_cidr(bad_cidr).is_err(),
                "cidr={bad_cidr}"
            );
        }

        // Anti-lockout rejects Deny/Reject overlapping baseline protected TCP ports.
        let deny_ssh = AddFirewallRuleRequest {
            action: FirewallRuleAction::Deny,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Tcp,
            port_spec: "22".into(),
            from_cidr: None,
            comment: None,
        };
        assert_eq!(
            deny_ssh.validate().unwrap_err().error_code(),
            ErrorCode::Forbidden
        );

        let reject_range = AddFirewallRuleRequest {
            action: FirewallRuleAction::Reject,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Tcp,
            port_spec: "400:500".into(),
            from_cidr: None,
            comment: None,
        };
        assert_eq!(
            reject_range.validate().unwrap_err().error_code(),
            ErrorCode::Forbidden
        );

        // UDP 443 deny is permitted (protected list is TCP management/control ports).
        let deny_udp = AddFirewallRuleRequest {
            action: FirewallRuleAction::Deny,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Udp,
            port_spec: "443".into(),
            from_cidr: None,
            comment: Some("block QUIC".into()),
        };
        assert!(deny_udp.validate().is_ok());
    }
}
