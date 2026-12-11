//! DNS-resolution SSRF guard for Nginx `proxy_pass` and `upstream { server ...; }` targets (P1-6).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::IpAddr;

use common::{ErrorCode, validate_proxy_ip_and_port};
use url::Url;

use crate::config::sysops::NGINX_DNS_LOOKUP_TIMEOUT;

/// Extracts all `(host, port)` upstream targets from `proxy_pass` and `upstream { server ...; }`
/// directives in `content`, skipping declared local `upstream <name>` block aliases.
/// Fails closed (`Err(InvalidInput)`) on ANY unparseable `proxy_pass` or `upstream server` target!
pub fn extract_nginx_upstream_targets(
    content: &str,
) -> Result<Vec<(String, u16)>, (ErrorCode, String)> {
    let tokens = tokenize_nginx_light(content);
    let declared_upstreams = collect_declared_upstreams(&tokens);
    let mut targets = Vec::new();

    let mut i = 0usize;
    let mut in_upstream_depth: Option<usize> = None;
    let mut brace_depth = 0usize;
    let mut stmt: Vec<&str> = Vec::new();

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        match tok {
            "{" => {
                if stmt
                    .first()
                    .is_some_and(|d| d.eq_ignore_ascii_case("upstream"))
                    && in_upstream_depth.is_none()
                {
                    in_upstream_depth = Some(brace_depth + 1);
                }
                brace_depth += 1;
                stmt.clear();
            }
            "}" => {
                if in_upstream_depth == Some(brace_depth) {
                    in_upstream_depth = None;
                }
                brace_depth = brace_depth.saturating_sub(1);
                stmt.clear();
            }
            ";" => {
                if let Some(&directive) = stmt.first() {
                    if directive.eq_ignore_ascii_case("proxy_pass") {
                        let Some(&raw_url) = stmt.get(1) else {
                            return Err((
                                ErrorCode::InvalidInput,
                                "nginx 'proxy_pass' directive is missing target URL".to_owned(),
                            ));
                        };
                        if stmt.len() > 2 {
                            return Err((
                                ErrorCode::InvalidInput,
                                "nginx 'proxy_pass' directive must take exactly one URL argument"
                                    .to_owned(),
                            ));
                        }
                        let (host, port, has_explicit_port) = parse_proxy_pass_target(raw_url)?;
                        let is_declared_alias = !has_explicit_port
                            && declared_upstreams.contains(&host.to_ascii_lowercase());
                        if !is_declared_alias {
                            targets.push((host, port));
                        }
                    } else if in_upstream_depth.is_some()
                        && directive.eq_ignore_ascii_case("server")
                    {
                        let Some(&raw_server) = stmt.get(1) else {
                            return Err((
                                ErrorCode::InvalidInput,
                                "nginx upstream 'server' directive is missing backend address"
                                    .to_owned(),
                            ));
                        };
                        let (host, port) = parse_upstream_server_target(raw_server)?;
                        targets.push((host, port));
                    }
                }
                stmt.clear();
            }
            _ => stmt.push(tok),
        }
        i += 1;
    }

    Ok(targets)
}

/// Validates every resolved IP address for `(host, port)` against `common::validate_proxy_ip_and_port`.
pub fn validate_resolved_upstream_addrs(
    host: &str,
    port: u16,
    addrs: &[IpAddr],
) -> Result<(), (ErrorCode, String)> {
    if addrs.is_empty() {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx upstream hostname '{host}' resolved to zero IP addresses"),
        ));
    }
    for &ip in addrs {
        validate_proxy_ip_and_port(ip, port).map_err(|err| {
            (
                err.error_code(),
                format!("nginx upstream '{host}:{port}' resolved to forbidden IP {ip}: {err}"),
            )
        })?;
    }
    Ok(())
}

/// Extracts all upstream targets from an Nginx vhost, resolves non-IP hostnames under a bounded `3s`
/// DNS lookup timeout, and validates EVERY resolved IP + port against SSRF/IMDS/sensitive-port rules.
pub async fn validate_nginx_vhost_upstreams_dns(content: &str) -> Result<(), (ErrorCode, String)> {
    let targets = extract_nginx_upstream_targets(content)?;
    let mut seen: HashSet<(String, u16)> = HashSet::with_capacity(targets.len());

    for (host, port) in targets {
        let key = (host.to_ascii_lowercase(), port);
        if !seen.insert(key) {
            continue;
        }
        let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
            validate_resolved_upstream_addrs(&host, port, &[ip])?;
            continue;
        }
        let lookup_res = tokio::time::timeout(
            NGINX_DNS_LOOKUP_TIMEOUT,
            tokio::net::lookup_host((host_unbracketed, port)),
        )
        .await;
        let addrs: Vec<IpAddr> = match lookup_res {
            Ok(Ok(iter)) => iter.map(|sa| sa.ip()).collect(),
            Ok(Err(err)) => {
                return Err((
                    ErrorCode::InvalidInput,
                    format!("nginx upstream hostname '{host}:{port}' failed DNS resolution: {err}"),
                ));
            }
            Err(_) => {
                return Err((
                    ErrorCode::UpstreamTimeout,
                    format!(
                        "nginx upstream hostname '{host}:{port}' DNS lookup timed out after {}s",
                        NGINX_DNS_LOOKUP_TIMEOUT.as_secs()
                    ),
                ));
            }
        };
        validate_resolved_upstream_addrs(&host, port, &addrs)?;
    }

    Ok(())
}

fn collect_declared_upstreams(tokens: &[String]) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut stmt: Vec<&str> = Vec::new();
    for tok in tokens {
        match tok.as_str() {
            "{" => {
                if stmt.len() >= 2
                    && stmt[0].eq_ignore_ascii_case("upstream")
                    && !stmt[1].is_empty()
                {
                    names.insert(stmt[1].to_ascii_lowercase());
                }
                stmt.clear();
            }
            "}" | ";" => stmt.clear(),
            other => stmt.push(other),
        }
    }
    names
}

fn parse_proxy_pass_target(raw: &str) -> Result<(String, u16, bool), (ErrorCode, String)> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return Err((
            ErrorCode::InvalidInput,
            "nginx 'proxy_pass' target URL must not be empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        (
            ErrorCode::InvalidInput,
            format!("nginx 'proxy_pass' has invalid URL '{trimmed}': {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "nginx 'proxy_pass' scheme '{}' is forbidden (only http/https allowed)",
                parsed.scheme()
            ),
        ));
    }
    let Some(raw_host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx 'proxy_pass' URL '{trimmed}' is missing host"),
        ));
    };
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let Some(port) = parsed.port_or_known_default().filter(|&p| p > 0) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx 'proxy_pass' URL '{trimmed}' has invalid port"),
        ));
    };
    let has_explicit_port = parsed.port().is_some()
        || trimmed
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
            .map(|auth| auth.rsplit('@').next().unwrap_or(auth))
            .is_some_and(|host_port| {
                host_port
                    .rsplit_once(']')
                    .map_or(host_port, |(_, after_v6)| after_v6)
                    .contains(':')
            });
    Ok((host, port, has_explicit_port))
}

fn parse_upstream_server_target(raw: &str) -> Result<(String, u16), (ErrorCode, String)> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return Err((
            ErrorCode::InvalidInput,
            "nginx upstream 'server' target must not be empty".to_owned(),
        ));
    }
    if trimmed.to_ascii_lowercase().starts_with("unix:") {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx upstream 'server' unix socket target '{trimmed}' is forbidden"),
        ));
    }
    let Some((host, port, _)) = parse_host_port_with_default(trimmed, 80) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx upstream 'server' target '{trimmed}' is unparseable"),
        ));
    };
    if port == 0 {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx upstream 'server' target '{trimmed}' has invalid port 0"),
        ));
    }
    Ok((host, port))
}

fn parse_host_port_with_default(raw: &str, default_port: u16) -> Option<(String, u16, bool)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            return None;
        }
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Some((host.to_owned(), default_port, false));
        }
        let port_s = tail.strip_prefix(':')?;
        let port = port_s.parse::<u16>().ok()?;
        return Some((host.to_owned(), port, true));
    }
    if let Some((host, port_s)) = s.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_s.parse::<u16>().ok()?;
        return Some((host.to_owned(), port, true));
    }
    Some((s.to_owned(), default_port, false))
}

fn tokenize_nginx_light(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = content.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                cur.push(next);
                continue;
            }
            if c == q {
                quote = None;
                continue;
            }
            cur.push(c);
            continue;
        }
        match c {
            '#' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
            }
            '"' | '\'' => {
                quote = Some(c);
            }
            '{' | '}' | ';' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                out.push(c.to_string());
            }
            w if w.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn extracts_proxy_pass_and_upstream_servers_while_skipping_declared_upstream_aliases() {
        let conf = r#"
upstream app_pool {
    server 127.0.0.1:41234;
    server backend.example.com:8443;
}
server {
    listen 80;
    server_name app.example.com;
    location / {
        proxy_pass http://app_pool;
    }
    location /api {
        proxy_pass https://api.example.com/v1;
    }
}
"#;
        let targets = extract_nginx_upstream_targets(conf).unwrap();
        assert_eq!(
            targets,
            vec![
                ("127.0.0.1".to_owned(), 41234),
                ("backend.example.com".to_owned(), 8443),
                ("api.example.com".to_owned(), 443),
            ]
        );
    }

    #[test]
    fn mixed_case_proxy_pass_schemes_are_extracted_and_malformed_targets_fail_closed() {
        let mixed = r#"
server {
    listen 80;
    server_name mixed.example.com;
    location /a {
        proxy_pass HTTP://169.254.169.254.nip.io/latest/meta-data/;
    }
    location /b {
        proxy_pass Http://127.0.0.1.nip.io:9100/metrics;
    }
}
"#;
        let targets = extract_nginx_upstream_targets(mixed).unwrap();
        assert_eq!(
            targets,
            vec![
                ("169.254.169.254.nip.io".to_owned(), 80),
                ("127.0.0.1.nip.io".to_owned(), 9100),
            ]
        );
        // Verified against SSRF validator:
        assert!(
            validate_resolved_upstream_addrs(
                &targets[0].0,
                targets[0].1,
                &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]
            )
            .is_err()
        );
        assert!(
            validate_resolved_upstream_addrs(
                &targets[1].0,
                targets[1].1,
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
            )
            .is_err()
        );

        // Malformed proxy_pass or upstream server targets MUST fail closed (never silently skipped):
        for bad_conf in [
            "server { location / { proxy_pass ftp://evil.example.com/; } }",
            "server { location / { proxy_pass not_a_valid_url; } }",
            "server { location / { proxy_pass ; } }",
            "server { location / { proxy_pass http://127.0.0.1:41000 extra; } }",
            "upstream u { server UNIX:/var/run/docker.sock; }",
            "upstream u { server [::1:bad; }",
            "upstream u { server 127.0.0.1:notaport; }",
            "upstream u { server 127.0.0.1:0; }",
            "upstream u { server ; }",
        ] {
            let err = extract_nginx_upstream_targets(bad_conf).unwrap_err();
            assert_eq!(
                err.0,
                ErrorCode::InvalidInput,
                "expected InvalidInput for: {bad_conf}"
            );
        }
    }

    #[test]
    fn explicit_default_ports_80_and_443_bypass_declared_upstream_alias_skip() {
        let conf = r#"
upstream imds.example.com {
    server 127.0.0.1:41234;
}
upstream app_pool {
    server 127.0.0.1:41235;
}
server {
    listen 80;
    server_name alias-test.example.com;
    location /http80 {
        proxy_pass http://imds.example.com:80/;
    }
    location /https443 {
        proxy_pass https://imds.example.com:443/;
    }
    location /pool {
        proxy_pass http://app_pool;
    }
}
"#;
        let targets = extract_nginx_upstream_targets(conf).unwrap();
        assert_eq!(
            targets,
            vec![
                ("127.0.0.1".to_owned(), 41234),
                ("127.0.0.1".to_owned(), 41235),
                ("imds.example.com".to_owned(), 80),
                ("imds.example.com".to_owned(), 443),
            ]
        );
    }

    #[test]
    fn validate_resolved_upstream_addrs_blocks_imds_link_local_and_sensitive_loopback_ports() {
        // Safe loopback app port allowed:
        assert!(
            validate_resolved_upstream_addrs(
                "app.local",
                41234,
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
            )
            .is_ok()
        );
        // IMDS IPv4 and IPv4-mapped IPv6 rejected:
        assert!(
            validate_resolved_upstream_addrs(
                "rebind.example.com",
                80,
                &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]
            )
            .is_err()
        );
        assert!(
            validate_resolved_upstream_addrs(
                "rebind6.example.com",
                80,
                &[IpAddr::V6(
                    Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()
                )]
            )
            .is_err()
        );
        // Link-local IPv6 rejected:
        assert!(
            validate_resolved_upstream_addrs(
                "ll.example.com",
                80,
                &[IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))]
            )
            .is_err()
        );
        // Sensitive agent/control-plane/k8s loopback ports rejected:
        for port in [2375u16, 2376, 2379, 6443, 8080, 8081, 8443, 9100] {
            assert!(
                validate_resolved_upstream_addrs(
                    "local-alias.example.com",
                    port,
                    &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
                )
                .is_err(),
                "loopback sensitive port {port} must be blocked"
            );
        }
    }
}
