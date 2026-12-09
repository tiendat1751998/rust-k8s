//! Host firewall inspection & UFW rule mutation with unconditional anti-lockout guard and SHA-256 fingerprint CAS.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::Utc;
use common::{
    AddFirewallRuleRequest, AgentResponse, DeleteFirewallRuleRequest, ErrorCode, FirewallBackend,
    FirewallDirection, FirewallProtocol, FirewallRuleAction, FirewallRuleDto, FirewallRuleMutated,
    HostFirewallSnapshot, MAX_FIREWALL_RULES, MAX_SYSOPS_OUTPUT_BYTES,
    MAX_SYSOPS_RESPONSE_FRAME_BYTES, port_range_overlaps_protected, sha256_hex,
    validate_firewall_port_spec,
};
use tokio::sync::Semaphore;

use crate::config::SysOpsAgentConfig;

use super::{
    SysOpsCmdError, busy_err, combine_bounded_output, run_sysops_command, sanitize_single_line,
    truncate_utf8_bytes,
};

fn ufw_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.ufw_bin {
        return b.as_str();
    }
    let _ = cfg;
    "ufw"
}

fn nft_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.nft_bin {
        return b.as_str();
    }
    let _ = cfg;
    "nft"
}

fn iptables_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.iptables_bin {
        return b.as_str();
    }
    let _ = cfg;
    "iptables"
}

/// Inspects active host firewall backend (`ufw` preferred; `nftables` / `iptables` read-only fallback).
pub async fn inspect_host_firewall(cfg: &SysOpsAgentConfig) -> AgentResponse {
    match collect_firewall_snapshot(cfg).await {
        Ok(snap) => AgentResponse::HostFirewallSnapshot(snap),
        Err((code, message)) => AgentResponse::Error { code, message },
    }
}

/// Adds a UFW firewall rule after enforcing dynamic anti-lockout guards under `ufw_sem(1)`.
pub async fn add_firewall_rule(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    req: AddFirewallRuleRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok((start, end)) = validate_firewall_port_spec(&req.port_spec) else {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid firewall port_spec".to_owned(),
        };
    };
    let protected_vec: Vec<u16> = cfg.protected_firewall_tcp_ports.iter().copied().collect();
    if matches!(
        req.action,
        FirewallRuleAction::Deny | FirewallRuleAction::Reject
    ) && let Some(port) = port_range_overlaps_protected(start, end, req.protocol, &protected_vec)
    {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "anti-lockout guard: refusing to {} protected TCP port {port}",
                req.action
            ),
        };
    }

    let Ok(_permit) = ufw_sem.try_acquire() else {
        return busy_err("firewall");
    };

    let args = build_ufw_add_args(&req);
    let ufw = ufw_program(cfg);
    let cmd_res = match run_sysops_command(cfg, ufw, &args, &[], cfg.fast_timeout).await {
        Ok(res) => res,
        Err(err) => return err.into_response(ufw),
    };
    let (output, _) = combine_bounded_output(&cmd_res.stdout, &cmd_res.stderr);
    if !cmd_res.success {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!(
                "ufw rule add failed (exit {}): {}",
                cmd_res.exit_code,
                sanitize_single_line(&output, 512)
            ),
        };
    }

    let snapshot = match collect_ufw_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };
    let mut mutated = FirewallRuleMutated {
        backend: FirewallBackend::Ufw,
        summary: format!(
            "added UFW {} {} {}/{}",
            req.action, req.direction, req.port_spec, req.protocol
        ),
        output,
        snapshot,
    };
    bound_mutated_response(&mut mutated);
    AgentResponse::FirewallRuleMutated(mutated)
}

/// Deletes a numbered UFW rule under `ufw_sem(1)` after verifying `expected_rule_fingerprint` CAS and anti-lockout guards.
pub async fn delete_firewall_rule(
    cfg: &SysOpsAgentConfig,
    ufw_sem: &Arc<Semaphore>,
    req: DeleteFirewallRuleRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = ufw_sem.try_acquire() else {
        return busy_err("firewall");
    };

    let current = match collect_ufw_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };
    let Some(target_rule) = current
        .rules
        .iter()
        .find(|r| r.number == Some(req.rule_number))
    else {
        return AgentResponse::Error {
            code: ErrorCode::NotFound,
            message: format!("UFW rule #{} not found", req.rule_number),
        };
    };

    if !target_rule
        .rule_fingerprint
        .eq_ignore_ascii_case(&req.expected_rule_fingerprint)
    {
        return AgentResponse::Error {
            code: ErrorCode::Conflict,
            message: format!(
                "UFW rule #{} changed concurrently (expected fingerprint {}, found {})",
                req.rule_number, req.expected_rule_fingerprint, target_rule.rule_fingerprint
            ),
        };
    }

    if target_rule.protected
        && matches!(
            target_rule.action,
            FirewallRuleAction::Allow | FirewallRuleAction::Limit
        )
    {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "anti-lockout guard: refusing to delete protected {} rule #{} (`{}`)",
                target_rule.action, req.rule_number, target_rule.raw
            ),
        };
    }

    let ufw = ufw_program(cfg);
    let args = vec![
        "--force".to_owned(),
        "delete".to_owned(),
        req.rule_number.to_string(),
    ];
    let cmd_res = match run_sysops_command(cfg, ufw, &args, &[], cfg.fast_timeout).await {
        Ok(res) => res,
        Err(err) => return err.into_response(ufw),
    };
    let (output, _) = combine_bounded_output(&cmd_res.stdout, &cmd_res.stderr);
    if !cmd_res.success {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!(
                "ufw delete #{} failed (exit {}): {}",
                req.rule_number,
                cmd_res.exit_code,
                sanitize_single_line(&output, 512)
            ),
        };
    }

    let snapshot = match collect_ufw_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };
    let mut mutated = FirewallRuleMutated {
        backend: FirewallBackend::Ufw,
        summary: format!("deleted UFW rule #{}", req.rule_number),
        output,
        snapshot,
    };
    bound_mutated_response(&mut mutated);
    AgentResponse::FirewallRuleMutated(mutated)
}

async fn collect_firewall_snapshot(
    cfg: &SysOpsAgentConfig,
) -> Result<HostFirewallSnapshot, (ErrorCode, String)> {
    match collect_ufw_snapshot_opt(cfg).await? {
        Some(snap) => Ok(snap),
        None => collect_readonly_fallback_snapshot(cfg).await,
    }
}

async fn collect_ufw_snapshot(
    cfg: &SysOpsAgentConfig,
) -> Result<HostFirewallSnapshot, (ErrorCode, String)> {
    match collect_ufw_snapshot_opt(cfg).await? {
        Some(snap) => Ok(snap),
        None => Err((
            ErrorCode::AgentUnreachable,
            "RUNTIME_UNAVAILABLE: ufw is not installed on this host".to_owned(),
        )),
    }
}

async fn collect_ufw_snapshot_opt(
    cfg: &SysOpsAgentConfig,
) -> Result<Option<HostFirewallSnapshot>, (ErrorCode, String)> {
    let ufw = ufw_program(cfg);
    let numbered_args = vec!["status".to_owned(), "numbered".to_owned()];
    let numbered = match run_sysops_command(cfg, ufw, &numbered_args, &[], cfg.fast_timeout).await {
        Ok(res) => res,
        Err(SysOpsCmdError::NotFound(_)) => return Ok(None),
        Err(err) => return Err(err.into_err(ufw)),
    };
    if !numbered.success {
        let (detail, _) = combine_bounded_output(&numbered.stdout, &numbered.stderr);
        return Err((
            ErrorCode::InternalError,
            format!(
                "ufw status numbered failed (exit {}): {}",
                numbered.exit_code,
                sanitize_single_line(&detail, 512)
            ),
        ));
    }

    let verbose_args = vec!["status".to_owned(), "verbose".to_owned()];
    let (default_incoming, default_outgoing) =
        match run_sysops_command(cfg, ufw, &verbose_args, &[], cfg.fast_timeout).await {
            Ok(res) if res.success => parse_ufw_defaults(&res.stdout),
            _ => (None, None),
        };

    let (active, rules, truncated) =
        parse_ufw_status_numbered(&numbered.stdout, &cfg.protected_firewall_tcp_ports);
    let mut snap = HostFirewallSnapshot {
        checked_at: Utc::now(),
        backend: FirewallBackend::Ufw,
        active,
        writable: cfg.allow_firewall,
        default_incoming,
        default_outgoing,
        protected_tcp_ports: cfg.protected_firewall_tcp_ports.iter().copied().collect(),
        rules,
        raw_ruleset: None,
        truncated,
    };
    bound_firewall_snapshot(&mut snap);
    Ok(Some(snap))
}

async fn collect_readonly_fallback_snapshot(
    cfg: &SysOpsAgentConfig,
) -> Result<HostFirewallSnapshot, (ErrorCode, String)> {
    let protected_ports: Vec<u16> = cfg.protected_firewall_tcp_ports.iter().copied().collect();

    let nft = nft_program(cfg);
    let nft_args = vec!["list".to_owned(), "ruleset".to_owned()];
    match run_sysops_command(cfg, nft, &nft_args, &[], cfg.fast_timeout).await {
        Ok(res) if res.success => {
            let mut rules = parse_nft_ruleset(&res.stdout, &cfg.protected_firewall_tcp_ports);
            let truncated = rules.len() > MAX_FIREWALL_RULES || res.truncated;
            rules.truncate(MAX_FIREWALL_RULES);
            let mut snap = HostFirewallSnapshot {
                checked_at: Utc::now(),
                backend: FirewallBackend::Nftables,
                active: !res.stdout.trim().is_empty(),
                writable: false,
                default_incoming: None,
                default_outgoing: None,
                protected_tcp_ports: protected_ports,
                rules,
                raw_ruleset: Some(truncate_utf8_bytes(&res.stdout, MAX_SYSOPS_OUTPUT_BYTES)),
                truncated,
            };
            bound_firewall_snapshot(&mut snap);
            return Ok(snap);
        }
        Err(SysOpsCmdError::Timeout(d)) => {
            return Err(SysOpsCmdError::Timeout(d).into_err(nft));
        }
        _ => {}
    }

    let ipt = iptables_program(cfg);
    let ipt_args = vec!["-S".to_owned()];
    match run_sysops_command(cfg, ipt, &ipt_args, &[], cfg.fast_timeout).await {
        Ok(res) if res.success => {
            let mut rules = parse_iptables_rules(&res.stdout, &cfg.protected_firewall_tcp_ports);
            let truncated = rules.len() > MAX_FIREWALL_RULES || res.truncated;
            rules.truncate(MAX_FIREWALL_RULES);
            let mut snap = HostFirewallSnapshot {
                checked_at: Utc::now(),
                backend: FirewallBackend::Iptables,
                active: !rules.is_empty(),
                writable: false,
                default_incoming: None,
                default_outgoing: None,
                protected_tcp_ports: protected_ports,
                rules,
                raw_ruleset: Some(truncate_utf8_bytes(&res.stdout, MAX_SYSOPS_OUTPUT_BYTES)),
                truncated,
            };
            bound_firewall_snapshot(&mut snap);
            return Ok(snap);
        }
        Err(SysOpsCmdError::Timeout(d)) => {
            return Err(SysOpsCmdError::Timeout(d).into_err(ipt));
        }
        _ => {}
    }

    Ok(HostFirewallSnapshot {
        checked_at: Utc::now(),
        backend: FirewallBackend::None,
        active: false,
        writable: false,
        default_incoming: None,
        default_outgoing: None,
        protected_tcp_ports: protected_ports,
        rules: Vec::new(),
        raw_ruleset: None,
        truncated: false,
    })
}

/// Builds shell-free `ufw` argument list from a validated [`AddFirewallRuleRequest`].
pub fn build_ufw_add_args(req: &AddFirewallRuleRequest) -> Vec<String> {
    let mut args = Vec::with_capacity(12);
    args.push(req.action.as_str().to_owned());
    args.push(req.direction.as_str().to_owned());

    let explicit_from = req
        .from_cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"));

    if let Some(cidr) = explicit_from {
        if req.protocol != FirewallProtocol::Any {
            args.push("proto".to_owned());
            args.push(req.protocol.as_str().to_owned());
        }
        args.push("from".to_owned());
        args.push(cidr.to_owned());
        args.push("to".to_owned());
        args.push("any".to_owned());
        args.push("port".to_owned());
        args.push(req.port_spec.trim().to_owned());
    } else if req.protocol == FirewallProtocol::Any {
        args.push(req.port_spec.trim().to_owned());
    } else {
        args.push(format!(
            "{}/{}",
            req.port_spec.trim(),
            req.protocol.as_str()
        ));
    }

    if let Some(ref comment) = req.comment {
        let trimmed = comment.trim();
        if !trimmed.is_empty() {
            args.push("comment".to_owned());
            args.push(trimmed.to_owned());
        }
    }
    args
}

/// Parses `Default: deny (incoming), allow (outgoing)` from `ufw status verbose`.
pub fn parse_ufw_defaults(raw: &str) -> (Option<String>, Option<String>) {
    let mut incoming = None;
    let mut outgoing = None;
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("Default:") {
            for part in rest.split(',') {
                let p = part.trim();
                let lower = p.to_ascii_lowercase();
                if lower.contains("(incoming)")
                    && let Some(policy) = p.split_whitespace().next()
                {
                    incoming = Some(policy.to_ascii_lowercase());
                } else if lower.contains("(outgoing)")
                    && let Some(policy) = p.split_whitespace().next()
                {
                    outgoing = Some(policy.to_ascii_lowercase());
                }
            }
        }
    }
    (incoming, outgoing)
}

/// Parses `ufw status numbered` output into `(active, rules, truncated)` with deterministic SHA-256 fingerprints.
pub fn parse_ufw_status_numbered(
    raw: &str,
    protected_tcp_ports: &BTreeSet<u16>,
) -> (bool, Vec<FirewallRuleDto>, bool) {
    let mut active = false;
    let mut rules = Vec::new();
    let mut truncated = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            active = rest.trim().eq_ignore_ascii_case("active");
            continue;
        }
        let Some(after_open) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((num_part, body)) = after_open.split_once(']') else {
            continue;
        };
        let Ok(number) = num_part.trim().parse::<u32>() else {
            continue;
        };
        if rules.len() >= MAX_FIREWALL_RULES {
            truncated = true;
            continue;
        }
        if let Some(dto) = parse_ufw_rule_body(number, body.trim(), protected_tcp_ports) {
            rules.push(dto);
        }
    }

    (active, rules, truncated)
}

fn parse_ufw_rule_body(
    number: u32,
    body: &str,
    protected_tcp_ports: &BTreeSet<u16>,
) -> Option<FirewallRuleDto> {
    if body.is_empty() {
        return None;
    }
    let (main_part, comment) = match body.split_once('#') {
        Some((left, right)) => {
            let c = sanitize_single_line(right, 256);
            (left.trim(), (!c.is_empty()).then_some(c))
        }
        None => (body.trim(), None),
    };

    let (to_raw, action, direction, from_raw) = split_ufw_action_columns(main_part)?;
    let v6 = to_raw.contains("(v6)") || from_raw.contains("(v6)");
    let (to_no_iface, iface_to) = strip_interface_clause(to_raw);
    let (from_no_iface, iface_from) = strip_interface_clause(from_raw);
    let interface = iface_to.or(iface_from);

    let to_clean = to_no_iface.replace("(v6)", "").trim().to_owned();
    let from_clean = from_no_iface.replace("(v6)", "").trim().to_owned();
    let (port_spec, protocol) = parse_to_port_and_proto(&to_clean);
    let protected = rule_covers_protected_port(&port_spec, protocol, protected_tcp_ports);

    let canonical = format!(
        "ufw|v1|{}",
        body.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    let rule_fingerprint = sha256_hex(canonical.as_bytes());

    let raw_sanitized = sanitize_single_line(body, 512);
    if raw_sanitized.is_empty() {
        return None;
    }
    let from_sanitized = sanitize_single_line(&from_clean, 128);
    let to_sanitized = sanitize_single_line(&to_clean, 128);

    Some(FirewallRuleDto {
        number: Some(number),
        action,
        direction,
        protocol,
        port_spec,
        from: if from_sanitized.is_empty() {
            "Anywhere".to_owned()
        } else {
            from_sanitized
        },
        to: (!to_sanitized.is_empty()).then_some(to_sanitized),
        interface,
        v6,
        comment,
        raw: raw_sanitized,
        rule_fingerprint,
        protected,
    })
}

fn split_ufw_action_columns(
    main_part: &str,
) -> Option<(&str, FirewallRuleAction, FirewallDirection, &str)> {
    const PATTERNS: &[(&str, FirewallRuleAction, FirewallDirection)] = &[
        ("ALLOW IN", FirewallRuleAction::Allow, FirewallDirection::In),
        ("DENY IN", FirewallRuleAction::Deny, FirewallDirection::In),
        (
            "REJECT IN",
            FirewallRuleAction::Reject,
            FirewallDirection::In,
        ),
        ("LIMIT IN", FirewallRuleAction::Limit, FirewallDirection::In),
        (
            "ALLOW OUT",
            FirewallRuleAction::Allow,
            FirewallDirection::Out,
        ),
        ("DENY OUT", FirewallRuleAction::Deny, FirewallDirection::Out),
        (
            "REJECT OUT",
            FirewallRuleAction::Reject,
            FirewallDirection::Out,
        ),
        (
            "LIMIT OUT",
            FirewallRuleAction::Limit,
            FirewallDirection::Out,
        ),
        (
            "ALLOW FWD",
            FirewallRuleAction::Allow,
            FirewallDirection::In,
        ),
        ("DENY FWD", FirewallRuleAction::Deny, FirewallDirection::In),
        (
            "REJECT FWD",
            FirewallRuleAction::Reject,
            FirewallDirection::In,
        ),
    ];

    for &(pat, act, dir) in PATTERNS {
        if let Some(idx) = find_word_sequence(main_part, pat) {
            let left = main_part[..idx].trim();
            let right = main_part[idx + pat.len()..].trim();
            return Some((left, act, dir, right));
        }
    }

    for &(pat, act) in &[
        ("ALLOW", FirewallRuleAction::Allow),
        ("DENY", FirewallRuleAction::Deny),
        ("REJECT", FirewallRuleAction::Reject),
        ("LIMIT", FirewallRuleAction::Limit),
    ] {
        if let Some(idx) = find_word_sequence(main_part, pat) {
            let left = main_part[..idx].trim();
            let right = main_part[idx + pat.len()..].trim();
            return Some((left, act, FirewallDirection::In, right));
        }
    }
    None
}

fn find_word_sequence(haystack: &str, needle: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0
            || haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        let after = abs + needle.len();
        let after_ok = after == haystack.len()
            || haystack[after..]
                .chars()
                .next()
                .is_some_and(char::is_whitespace);
        if before_ok && after_ok {
            return Some(abs);
        }
        start = abs + 1;
    }
    None
}

fn strip_interface_clause(segment: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    if let Some(idx) = tokens.iter().position(|&t| t == "on")
        && let Some(iface) = tokens.get(idx + 1)
    {
        let mut kept = Vec::with_capacity(tokens.len());
        kept.extend_from_slice(&tokens[..idx]);
        if idx + 2 < tokens.len() {
            kept.extend_from_slice(&tokens[idx + 2..]);
        }
        let clean_iface = sanitize_single_line(iface, 64);
        return (
            kept.join(" "),
            (!clean_iface.is_empty()).then_some(clean_iface),
        );
    }
    (segment.to_owned(), None)
}

fn is_ip_or_cidr(tok: &str) -> bool {
    if tok.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = tok.split_once('/')
        && !prefix_part.contains('/')
        && let Ok(ip) = ip_part.parse::<IpAddr>()
        && let Ok(prefix) = prefix_part.parse::<u8>()
    {
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        return prefix <= max_prefix;
    }
    false
}

fn parse_to_port_and_proto(to_clean: &str) -> (String, FirewallProtocol) {
    let tokens: Vec<&str> = to_clean.split_whitespace().collect();
    if tokens.is_empty() {
        return ("any".to_owned(), FirewallProtocol::Any);
    }

    let remaining = if is_ip_or_cidr(tokens[0]) {
        &tokens[1..]
    } else {
        &tokens[..]
    };
    let Some(&first) = remaining.first() else {
        // Destination IP/CIDR without a port restriction covers ALL ports — fail-safe as "any".
        return ("any".to_owned(), FirewallProtocol::Any);
    };
    if first.eq_ignore_ascii_case("anywhere") || first.eq_ignore_ascii_case("any") {
        return ("any".to_owned(), FirewallProtocol::Any);
    }
    if remaining.len() == 1
        || first.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || first.contains('/')
    {
        if let Some((port_part, proto_part)) = first.rsplit_once('/') {
            let proto = match proto_part.to_ascii_lowercase().as_str() {
                "tcp" => FirewallProtocol::Tcp,
                "udp" => FirewallProtocol::Udp,
                _ => FirewallProtocol::Any,
            };
            let clean_port = sanitize_single_line(port_part, 64);
            let spec = if clean_port.is_empty() {
                "any".to_owned()
            } else {
                clean_port
            };
            return (spec, proto);
        }
        let clean = sanitize_single_line(first, 64);
        let spec = if clean.is_empty() {
            "any".to_owned()
        } else {
            clean
        };
        return (spec, FirewallProtocol::Any);
    }

    // Preserve multi-word UFW application profiles such as "Nginx Full", "Apache Secure", "WWW Full".
    let joined = sanitize_single_line(&remaining.join(" "), 64);
    let spec = if joined.is_empty() {
        "any".to_owned()
    } else {
        joined
    };
    (spec, FirewallProtocol::Any)
}

fn rule_covers_protected_port(
    port_spec: &str,
    proto: FirewallProtocol,
    protected_tcp_ports: &BTreeSet<u16>,
) -> bool {
    if !matches!(proto, FirewallProtocol::Tcp | FirewallProtocol::Any) {
        return false;
    }
    let normalized = port_spec
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized == "any" || normalized == "anywhere" {
        return !protected_tcp_ports.is_empty();
    }
    if normalized == "ssh" || normalized == "openssh" {
        return protected_tcp_ports.contains(&22);
    }
    if matches!(
        normalized.as_str(),
        "https"
            | "nginx full"
            | "nginx https"
            | "apache full"
            | "apache secure"
            | "www full"
            | "www secure"
    ) {
        return protected_tcp_ports.contains(&443);
    }
    let protected_slice: Vec<u16> = protected_tcp_ports.iter().copied().collect();
    for part in normalized.split(',') {
        let p = part.trim();
        if let Ok((start, end)) = validate_firewall_port_spec(p)
            && port_range_overlaps_protected(start, end, proto, &protected_slice).is_some()
        {
            return true;
        }
    }
    false
}

/// Read-only parser extracting rule lines from `nft list ruleset`.
pub fn parse_nft_ruleset(raw: &str, protected_tcp_ports: &BTreeSet<u16>) -> Vec<FirewallRuleDto> {
    let mut out = Vec::new();
    let mut current_dir = FirewallDirection::In;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("chain ") {
            if lower.contains("output") {
                current_dir = FirewallDirection::Out;
            } else {
                current_dir = FirewallDirection::In;
            }
            continue;
        }
        if trimmed.ends_with('{') || trimmed == "}" || lower.starts_with("type ") {
            continue;
        }
        let action = if lower.contains("accept") {
            FirewallRuleAction::Allow
        } else if lower.contains("drop") {
            FirewallRuleAction::Deny
        } else if lower.contains("reject") {
            FirewallRuleAction::Reject
        } else {
            continue;
        };
        let protocol = if lower.contains("tcp ") {
            FirewallProtocol::Tcp
        } else if lower.contains("udp ") {
            FirewallProtocol::Udp
        } else {
            FirewallProtocol::Any
        };
        let port_spec = extract_nft_dport(&lower)
            .map(|p| sanitize_single_line(&p, 64))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "any".to_owned());
        let raw_sanitized = sanitize_single_line(trimmed, 512);
        if raw_sanitized.is_empty() {
            continue;
        }
        let protected = rule_covers_protected_port(&port_spec, protocol, protected_tcp_ports);
        let fp = sha256_hex(format!("nft|v1|{trimmed}").as_bytes());
        out.push(FirewallRuleDto {
            number: None,
            action,
            direction: current_dir,
            protocol,
            port_spec,
            from: "any".to_owned(),
            to: None,
            interface: None,
            v6: lower.contains("ip6 "),
            comment: None,
            raw: raw_sanitized,
            rule_fingerprint: fp,
            protected,
        });
        if out.len() >= MAX_FIREWALL_RULES {
            break;
        }
    }
    out
}

fn extract_nft_dport(lower_line: &str) -> Option<String> {
    let tokens: Vec<&str> = lower_line.split_whitespace().collect();
    let idx = tokens.iter().position(|&t| t == "dport")?;
    let next = tokens.get(idx + 1)?;
    let cleaned = next.trim_matches(|c| matches!(c, '{' | '}' | ',' | ';'));
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.replace('-', ":"))
    }
}

/// Read-only parser extracting `-A <CHAIN> ...` lines from `iptables -S`.
pub fn parse_iptables_rules(
    raw: &str,
    protected_tcp_ports: &BTreeSet<u16>,
) -> Vec<FirewallRuleDto> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("-A ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(&chain) = tokens.first() else {
            continue;
        };
        let direction = if chain.eq_ignore_ascii_case("OUTPUT") {
            FirewallDirection::Out
        } else {
            FirewallDirection::In
        };
        let mut protocol = FirewallProtocol::Any;
        let mut port_spec = "any".to_owned();
        let mut from = "any".to_owned();
        let mut action = FirewallRuleAction::Allow;

        let mut i = 1;
        while i < tokens.len() {
            match tokens[i] {
                "-p" if i + 1 < tokens.len() => {
                    protocol = match tokens[i + 1].to_ascii_lowercase().as_str() {
                        "tcp" => FirewallProtocol::Tcp,
                        "udp" => FirewallProtocol::Udp,
                        _ => FirewallProtocol::Any,
                    };
                    i += 2;
                }
                "--dport" | "--dports" if i + 1 < tokens.len() => {
                    let clean = sanitize_single_line(tokens[i + 1], 64);
                    if !clean.is_empty() {
                        port_spec = clean;
                    }
                    i += 2;
                }
                "-s" if i + 1 < tokens.len() => {
                    let clean = sanitize_single_line(tokens[i + 1], 128);
                    if !clean.is_empty() {
                        from = clean;
                    }
                    i += 2;
                }
                "-j" if i + 1 < tokens.len() => {
                    action = match tokens[i + 1].to_ascii_uppercase().as_str() {
                        "DROP" => FirewallRuleAction::Deny,
                        "REJECT" => FirewallRuleAction::Reject,
                        _ => FirewallRuleAction::Allow,
                    };
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let raw_sanitized = sanitize_single_line(trimmed, 512);
        if raw_sanitized.is_empty() {
            continue;
        }
        let to_sanitized = sanitize_single_line(chain, 64);
        let protected = rule_covers_protected_port(&port_spec, protocol, protected_tcp_ports);
        let fp = sha256_hex(format!("ipt|v1|{trimmed}").as_bytes());
        out.push(FirewallRuleDto {
            number: None,
            action,
            direction,
            protocol,
            port_spec,
            from,
            to: (!to_sanitized.is_empty()).then_some(to_sanitized),
            interface: None,
            v6: false,
            comment: None,
            raw: raw_sanitized,
            rule_fingerprint: fp,
            protected,
        });
        if out.len() >= MAX_FIREWALL_RULES {
            break;
        }
    }
    out
}

fn bound_firewall_snapshot(snap: &mut HostFirewallSnapshot) {
    while serde_json::to_vec(snap).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if let Some(ref mut raw) = snap.raw_ruleset
            && !raw.is_empty()
        {
            let next_len = raw.len() / 2;
            *raw = truncate_utf8_bytes(raw, next_len);
            snap.truncated = true;
            continue;
        }
        if snap.rules.len() > 1 {
            let next_len = snap.rules.len() / 2;
            snap.rules.truncate(next_len);
            snap.truncated = true;
        } else {
            break;
        }
    }
}

fn bound_mutated_response(res: &mut FirewallRuleMutated) {
    while serde_json::to_vec(res).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if res.output.len() > 1024 {
            let next_len = res.output.len() / 2;
            res.output = truncate_utf8_bytes(&res.output, next_len);
            continue;
        }
        if res.snapshot.rules.len() > 1 {
            let next_len = res.snapshot.rules.len() / 2;
            res.snapshot.rules.truncate(next_len);
            res.snapshot.truncated = true;
        } else {
            break;
        }
    }
}
