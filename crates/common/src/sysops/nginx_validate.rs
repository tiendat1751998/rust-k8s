//! Fail-closed Nginx vhost configuration tokenizer, AST validator, and shared TLS/log root constants.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::error::DomainError;

/// Maximum block nesting depth accepted in a managed Nginx vhost configuration.
pub const MAX_NGINX_AST_DEPTH: usize = 8;

/// Maximum top-level `limit_req_zone` shared-memory zones allowed per managed Nginx vhost.
pub const MAX_NGINX_LIMIT_REQ_ZONES: usize = 4;

/// Allowed lexical root prefixes for `ssl_certificate` directives and certificate inspection.
pub const ALLOWED_NGINX_CERT_INSPECT_ROOTS: &[&str] = &[
    "/etc/letsencrypt/live/",
    "/etc/ssl/certs/",
    "/etc/nginx/ssl/",
    "/etc/k8sagents/tls/",
];

/// Allowed canonical root prefixes after symlink resolution during certificate inspection.
/// Includes `/etc/letsencrypt/archive/` so Certbot `live -> ../../archive` symlinks resolve cleanly.
pub const ALLOWED_NGINX_CERT_CANONICAL_ROOTS: &[&str] = &[
    "/etc/letsencrypt/live/",
    "/etc/letsencrypt/archive/",
    "/etc/ssl/certs/",
    "/etc/nginx/ssl/",
    "/etc/k8sagents/tls/",
];

/// Allowed lexical root prefixes for `ssl_certificate_key` directives.
pub const ALLOWED_NGINX_KEY_ROOTS: &[&str] = &[
    "/etc/letsencrypt/live/",
    "/etc/ssl/private/",
    "/etc/nginx/ssl/",
    "/etc/k8sagents/tls/",
];

/// Allowed canonical root prefixes after symlink resolution for `ssl_certificate_key` verification.
/// Includes `/etc/letsencrypt/archive/` so Certbot `live -> ../../archive` symlinks resolve cleanly.
pub const ALLOWED_NGINX_KEY_CANONICAL_ROOTS: &[&str] = &[
    "/etc/letsencrypt/live/",
    "/etc/letsencrypt/archive/",
    "/etc/ssl/private/",
    "/etc/nginx/ssl/",
    "/etc/k8sagents/tls/",
];

/// Allowed log root prefix for `access_log` and `error_log` directives.
pub const ALLOWED_NGINX_LOG_ROOT: &str = "/var/log/nginx/";

/// Sensitive control-plane / agent / runtime loopback ports blocked in `proxy_pass` and `upstream server`.
const SENSITIVE_LOCAL_PROXY_PORTS: &[u16] = &[2375, 2376, 2379, 6443, 8080, 8081, 8443, 9100];

/// AWS IPv6 IMDS endpoint (`fd00:ec2::254`).
const AWS_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Allowed `error_log` severity levels.
const ALLOWED_ERROR_LOG_LEVELS: &[&str] = &[
    "debug", "info", "notice", "warn", "error", "crit", "alert", "emerg",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word { value: String, quoted: bool },
    LBrace,
    RBrace,
    Semicolon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockCtx {
    TopLevel,
    Server,
    Location,
    Upstream,
}

fn bad_nginx(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

/// Validates that `path` is a normalized absolute POSIX file path strictly under one of `roots`,
/// restricting every byte to `[A-Za-z0-9._/-]` (rejecting whitespace, `;`, `{`, `}`, `#`, quotes, `\`, `$`,
/// NUL/control chars, `.`/`..` segments, `//`, and trailing slashes).
pub fn is_confined_nginx_posix_path(path: &str, roots: &[&str]) -> bool {
    if path.is_empty()
        || !path.starts_with('/')
        || path.ends_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    for seg in path.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    roots
        .iter()
        .any(|root| path.starts_with(root) && path.len() > root.len())
}

/// Parses and validates an Nginx vhost config fail-closed against a strict block & directive allowlist.
pub fn validate_nginx_vhost_content(content: &str) -> Result<(), DomainError> {
    let tokens = tokenize_nginx_config(content)?;
    let mut pos = 0;
    let stmts = parse_block(&tokens, &mut pos, BlockCtx::TopLevel, 0)?;
    if pos != tokens.len() {
        return Err(bad_nginx("unexpected trailing tokens in nginx config"));
    }
    if stmts == 0 {
        return Err(bad_nginx(
            "nginx vhost config must define at least one server or upstream block",
        ));
    }
    Ok(())
}

fn tokenize_nginx_config(content: &str) -> Result<Vec<Token>, DomainError> {
    let mut tokens = Vec::new();
    let mut chars = content.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            return Err(bad_nginx(
                "nginx config contains forbidden control character",
            ));
        }
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
                if c.is_control() && !matches!(c, '\r' | '\t') {
                    return Err(bad_nginx(
                        "nginx config comment contains forbidden control character",
                    ));
                }
            }
            continue;
        }
        match ch {
            '{' => {
                chars.next();
                tokens.push(Token::LBrace);
            }
            '}' => {
                chars.next();
                tokens.push(Token::RBrace);
            }
            ';' => {
                chars.next();
                tokens.push(Token::Semicolon);
            }
            '"' | '\'' => {
                let quote = ch;
                chars.next();
                let mut val = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c.is_control() {
                        return Err(bad_nginx(
                            "nginx quoted string contains forbidden control character",
                        ));
                    }
                    if c == '\\' {
                        let Some(escaped) = chars.next() else {
                            return Err(bad_nginx(
                                "unterminated escape sequence in nginx quoted string",
                            ));
                        };
                        if escaped.is_control() || matches!(escaped, 'r' | 'n' | 't') {
                            return Err(bad_nginx(
                                "nginx quoted string contains forbidden escaped control character",
                            ));
                        }
                        val.push(escaped);
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        val.push(c);
                    }
                }
                if !closed {
                    return Err(bad_nginx("unterminated quoted string in nginx config"));
                }
                if let Some(&next) = chars.peek()
                    && !next.is_ascii_whitespace()
                    && !matches!(next, '{' | '}' | ';')
                {
                    return Err(bad_nginx(
                        "unexpected character immediately following quoted string in nginx config",
                    ));
                }
                tokens.push(Token::Word {
                    value: val,
                    quoted: true,
                });
            }
            _ => {
                let mut val = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                        return Err(bad_nginx(
                            "nginx token contains forbidden control character",
                        ));
                    }
                    if c.is_ascii_whitespace() || matches!(c, '{' | '}' | ';') {
                        break;
                    }
                    if c == '#' {
                        return Err(bad_nginx(
                            "unquoted nginx token must not contain '#' (separate comments with whitespace)",
                        ));
                    }
                    if matches!(c, '"' | '\'') {
                        return Err(bad_nginx(
                            "unquoted nginx token must not contain embedded quotes",
                        ));
                    }
                    chars.next();
                    if c == '\\' {
                        let Some(escaped) = chars.next() else {
                            return Err(bad_nginx("trailing backslash escape in nginx config"));
                        };
                        if escaped.is_control() || escaped == '#' {
                            return Err(bad_nginx(
                                "nginx escape contains forbidden control character or '#'",
                            ));
                        }
                        val.push('\\');
                        val.push(escaped);
                    } else {
                        val.push(c);
                    }
                }
                tokens.push(Token::Word {
                    value: val,
                    quoted: false,
                });
            }
        }
    }

    Ok(tokens)
}

fn parse_block(
    tokens: &[Token],
    pos: &mut usize,
    ctx: BlockCtx,
    depth: usize,
) -> Result<usize, DomainError> {
    if depth > MAX_NGINX_AST_DEPTH {
        return Err(bad_nginx(format!(
            "nginx config block nesting depth exceeds maximum {MAX_NGINX_AST_DEPTH}"
        )));
    }
    let mut stmt_count = 0usize;
    let mut limit_req_zone_count = 0usize;

    while *pos < tokens.len() {
        match &tokens[*pos] {
            Token::RBrace => {
                if ctx == BlockCtx::TopLevel {
                    return Err(bad_nginx("unexpected '}' at top level of nginx config"));
                }
                return Ok(stmt_count);
            }
            Token::LBrace => {
                return Err(bad_nginx("unexpected '{' without directive name"));
            }
            Token::Semicolon => {
                return Err(bad_nginx("unexpected empty statement ';' in nginx config"));
            }
            Token::Word { value, quoted } => {
                if *quoted || value.is_empty() {
                    return Err(bad_nginx(
                        "nginx directive name must be an unquoted keyword",
                    ));
                }
                let directive = value.as_str();
                *pos += 1;
                let mut args: Vec<&str> = Vec::new();
                loop {
                    match tokens.get(*pos) {
                        Some(Token::Word { value: arg, .. }) => {
                            args.push(arg.as_str());
                            *pos += 1;
                        }
                        Some(Token::Semicolon) => {
                            *pos += 1;
                            if ctx == BlockCtx::TopLevel && directive == "limit_req_zone" {
                                limit_req_zone_count += 1;
                                if limit_req_zone_count > MAX_NGINX_LIMIT_REQ_ZONES {
                                    return Err(bad_nginx(format!(
                                        "nginx config exceeds maximum {MAX_NGINX_LIMIT_REQ_ZONES} top-level 'limit_req_zone' directives"
                                    )));
                                }
                            }
                            validate_simple_directive(ctx, directive, &args)?;
                            stmt_count += 1;
                            break;
                        }
                        Some(Token::LBrace) => {
                            *pos += 1;
                            let child_ctx = validate_block_directive(ctx, directive, &args)?;
                            let _ = parse_block(tokens, pos, child_ctx, depth + 1)?;
                            if !matches!(tokens.get(*pos), Some(Token::RBrace)) {
                                return Err(bad_nginx(format!(
                                    "unclosed '{{' for nginx block '{directive}'"
                                )));
                            }
                            *pos += 1;
                            stmt_count += 1;
                            break;
                        }
                        Some(Token::RBrace) => {
                            return Err(bad_nginx(format!(
                                "unterminated nginx directive '{directive}' before '}}'"
                            )));
                        }
                        None => {
                            return Err(bad_nginx(format!(
                                "unterminated nginx directive '{directive}' at end of config"
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(stmt_count)
}

fn validate_block_directive(
    ctx: BlockCtx,
    directive: &str,
    args: &[&str],
) -> Result<BlockCtx, DomainError> {
    if args.iter().any(|a| a.chars().any(char::is_control)) {
        return Err(bad_nginx(format!(
            "nginx block '{directive}' forbids control characters or CRLF in arguments"
        )));
    }
    if args
        .iter()
        .any(|a| a.to_ascii_lowercase().contains("unix:"))
    {
        return Err(bad_nginx(format!(
            "nginx block '{directive}' forbids unix: socket targets"
        )));
    }
    match (ctx, directive) {
        (BlockCtx::TopLevel, "server") => {
            if !args.is_empty() {
                return Err(bad_nginx("nginx 'server' block must not take arguments"));
            }
            Ok(BlockCtx::Server)
        }
        (BlockCtx::TopLevel, "upstream") => {
            if args.len() != 1 || !is_valid_upstream_name(args[0]) {
                return Err(bad_nginx(
                    "nginx 'upstream' block requires one valid identifier argument",
                ));
            }
            Ok(BlockCtx::Upstream)
        }
        (BlockCtx::Server | BlockCtx::Location, "location") => {
            match args {
                [uri] => {
                    if uri.is_empty() {
                        return Err(bad_nginx("nginx 'location' URI must not be empty"));
                    }
                }
                [modifier, uri] => {
                    if !matches!(*modifier, "=" | "~" | "~*" | "^~") || uri.is_empty() {
                        return Err(bad_nginx(format!(
                            "nginx 'location' has invalid modifier '{modifier}'"
                        )));
                    }
                }
                _ => {
                    return Err(bad_nginx(
                        "nginx 'location' block requires a URI and optional modifier",
                    ));
                }
            }
            Ok(BlockCtx::Location)
        }
        _ => Err(bad_nginx(format!(
            "nginx block directive '{directive}' is forbidden in this context"
        ))),
    }
}

fn is_valid_upstream_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && !name.starts_with('-')
        && !name.contains('$')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn validate_simple_directive(
    ctx: BlockCtx,
    directive: &str,
    args: &[&str],
) -> Result<(), DomainError> {
    if args.is_empty() {
        return Err(bad_nginx(format!(
            "nginx directive '{directive}' requires at least one argument"
        )));
    }
    if args.iter().any(|a| a.chars().any(char::is_control)) {
        return Err(bad_nginx(format!(
            "nginx directive '{directive}' forbids control characters or CRLF in arguments"
        )));
    }
    if args
        .iter()
        .any(|a| a.to_ascii_lowercase().contains("unix:"))
    {
        return Err(bad_nginx(format!(
            "nginx directive '{directive}' forbids unix: socket targets"
        )));
    }

    match ctx {
        BlockCtx::TopLevel => match directive {
            "limit_req_zone" => validate_top_level_limit_req_zone(args),
            _ => Err(bad_nginx(format!(
                "top-level nginx directive '{directive}' is forbidden"
            ))),
        },
        BlockCtx::Upstream => match directive {
            "server" => validate_upstream_server_directive(args),
            "keepalive" => {
                if args.len() != 1
                    || args[0].contains('$')
                    || args[0].parse::<u32>().ok().filter(|&n| n > 0).is_none()
                {
                    return Err(bad_nginx(
                        "nginx 'keepalive' requires a positive integer argument",
                    ));
                }
                Ok(())
            }
            _ => Err(bad_nginx(format!(
                "nginx directive '{directive}' is forbidden inside upstream block"
            ))),
        },
        BlockCtx::Server | BlockCtx::Location => match directive {
            "listen" => {
                for arg in args {
                    if arg.contains('$') || arg.starts_with('/') {
                        return Err(bad_nginx(
                            "nginx 'listen' forbids variables and filesystem socket paths",
                        ));
                    }
                }
                Ok(())
            }
            "server_name" => {
                if args.iter().any(|a| a.contains('$')) {
                    return Err(bad_nginx(
                        "nginx 'server_name' forbids variable interpolation",
                    ));
                }
                Ok(())
            }
            "proxy_pass" => {
                if args.len() != 1 {
                    return Err(bad_nginx("nginx 'proxy_pass' requires exactly 1 argument"));
                }
                validate_proxy_pass_target(args[0])
            }
            "ssl_certificate" => {
                if args.len() != 1
                    || !is_confined_nginx_posix_path(args[0], ALLOWED_NGINX_CERT_INSPECT_ROOTS)
                {
                    return Err(bad_nginx(
                        "nginx 'ssl_certificate' must be a normalized path inside an allowed TLS certificate root",
                    ));
                }
                Ok(())
            }
            "ssl_certificate_key" => {
                if args.len() != 1
                    || !is_confined_nginx_posix_path(args[0], ALLOWED_NGINX_KEY_ROOTS)
                {
                    return Err(bad_nginx(
                        "nginx 'ssl_certificate_key' must be a normalized path inside an allowed TLS key root",
                    ));
                }
                Ok(())
            }
            "access_log" => validate_access_log_directive(args),
            "error_log" => validate_error_log_directive(args),
            "proxy_set_header" => {
                if args.len() != 2 {
                    return Err(bad_nginx(
                        "nginx 'proxy_set_header' requires header name and value",
                    ));
                }
                if args.iter().any(|a| a.contains("\\r") || a.contains("\\n")) {
                    return Err(bad_nginx(
                        "nginx 'proxy_set_header' forbids escaped CRLF sequences",
                    ));
                }
                Ok(())
            }
            "proxy_http_version" => {
                if args.len() != 1 || !matches!(args[0], "1.0" | "1.1") {
                    return Err(bad_nginx(
                        "nginx 'proxy_http_version' must be '1.0' or '1.1'",
                    ));
                }
                Ok(())
            }
            "proxy_buffering"
            | "proxy_ssl_server_name"
            | "proxy_ssl_verify"
            | "ssl_prefer_server_ciphers"
            | "ssl_session_tickets"
            | "gzip"
            | "gzip_vary" => {
                if args.len() != 1 || !matches!(args[0], "on" | "off") {
                    return Err(bad_nginx(format!(
                        "nginx '{directive}' must be 'on' or 'off'"
                    )));
                }
                Ok(())
            }
            "proxy_read_timeout"
            | "proxy_connect_timeout"
            | "proxy_send_timeout"
            | "keepalive_timeout"
            | "ssl_session_timeout"
            | "client_max_body_size"
            | "gzip_min_length"
            | "gzip_comp_level"
            | "limit_req_status" => {
                if args.iter().any(|a| a.contains('$')) {
                    return Err(bad_nginx(format!(
                        "nginx '{directive}' forbids variable interpolation"
                    )));
                }
                Ok(())
            }
            "proxy_redirect" | "add_header" | "return" => {
                if args.iter().any(|a| a.contains("\\r") || a.contains("\\n")) {
                    return Err(bad_nginx(format!(
                        "nginx '{directive}' forbids escaped CRLF sequences"
                    )));
                }
                Ok(())
            }
            "proxy_next_upstream"
            | "ssl_protocols"
            | "ssl_ciphers"
            | "ssl_session_cache"
            | "gzip_types"
            | "limit_req" => Ok(()),
            _ => Err(bad_nginx(format!(
                "nginx directive '{directive}' is not on the security allowlist"
            ))),
        },
    }
}

fn validate_top_level_limit_req_zone(args: &[&str]) -> Result<(), DomainError> {
    if args.len() != 3 || args[0] != "$binary_remote_addr" {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' must be '$binary_remote_addr zone=k8sagents_rl_<id>:<1..=16>m rate=<1..=100000>r/s'",
        ));
    }
    let Some(zone_spec) = args[1].strip_prefix("zone=") else {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' second argument must start with 'zone='",
        ));
    };
    let Some((zone_name, size_raw)) = zone_spec.split_once(':') else {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' zone must specify '<name>:<size>m'",
        ));
    };
    let Some(zone_suffix) = zone_name.strip_prefix("k8sagents_rl_") else {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' zone name must start with 'k8sagents_rl_'",
        ));
    };
    if zone_suffix.is_empty()
        || zone_suffix.len() > 48
        || !zone_suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(bad_nginx("invalid 'limit_req_zone' zone identifier"));
    }
    let Some(mb_str) = size_raw.strip_suffix('m') else {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' memory size must use '<1..=16>m'",
        ));
    };
    let mb = mb_str
        .parse::<u16>()
        .ok()
        .filter(|&n| (1..=16).contains(&n))
        .ok_or_else(|| bad_nginx("top-level 'limit_req_zone' size must be within 1..=16m"))?;
    let _ = mb;
    let Some(rate_val) = args[2]
        .strip_prefix("rate=")
        .and_then(|s| s.strip_suffix("r/s"))
    else {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' rate must use 'rate=<1..=100000>r/s'",
        ));
    };
    if rate_val
        .parse::<u32>()
        .ok()
        .filter(|&r| (1..=100_000).contains(&r))
        .is_none()
    {
        return Err(bad_nginx(
            "top-level 'limit_req_zone' rate must be within 1..=100000r/s",
        ));
    }
    Ok(())
}

fn validate_access_log_directive(args: &[&str]) -> Result<(), DomainError> {
    if args[0] == "off" {
        if args.len() != 1 {
            return Err(bad_nginx("nginx 'access_log off' takes no extra arguments"));
        }
        return Ok(());
    }
    if !is_confined_nginx_posix_path(args[0], &[ALLOWED_NGINX_LOG_ROOT]) {
        return Err(bad_nginx(
            "nginx 'access_log' must be 'off' or a normalized path under /var/log/nginx/",
        ));
    }
    for extra in &args[1..] {
        let lower = extra.to_ascii_lowercase();
        if extra.contains('$') || lower.contains("syslog:") || lower.starts_with("if=") {
            return Err(bad_nginx(
                "nginx 'access_log' forbids variables, syslog:, or conditional parameters",
            ));
        }
    }
    Ok(())
}

fn validate_error_log_directive(args: &[&str]) -> Result<(), DomainError> {
    if args.len() > 2 {
        return Err(bad_nginx("nginx 'error_log' accepts at most 2 arguments"));
    }
    if !is_confined_nginx_posix_path(args[0], &[ALLOWED_NGINX_LOG_ROOT]) {
        return Err(bad_nginx(
            "nginx 'error_log' must be a normalized path under /var/log/nginx/",
        ));
    }
    if let Some(&level) = args.get(1)
        && !ALLOWED_ERROR_LOG_LEVELS.contains(&level)
    {
        return Err(bad_nginx(format!(
            "nginx 'error_log' has invalid severity level '{level}'"
        )));
    }
    Ok(())
}

fn validate_upstream_server_directive(args: &[&str]) -> Result<(), DomainError> {
    let target = args[0];
    if target.is_empty()
        || target.contains('$')
        || target.contains("://")
        || target.contains('\\')
        || target.contains('/')
        || target.contains('?')
        || target.contains('#')
        || target.contains('@')
    {
        return Err(bad_nginx(format!(
            "nginx upstream server target '{target}' is invalid or forbidden"
        )));
    }
    for param in &args[1..] {
        if param.contains('$') {
            return Err(bad_nginx(
                "nginx upstream server parameters forbid variable interpolation",
            ));
        }
    }
    if let Some(bare_port) = target.strip_prefix(':') {
        let port = bare_port
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| bad_nginx(format!("invalid upstream bare port '{target}'")))?;
        if SENSITIVE_LOCAL_PROXY_PORTS.contains(&port) {
            return Err(bad_nginx(format!(
                "nginx upstream bare local port {port} is forbidden"
            )));
        }
        return Ok(());
    }
    let synthetic = format!("http://{target}");
    let parsed = Url::parse(&synthetic)
        .map_err(|_| bad_nginx(format!("invalid nginx upstream server target '{target}'")))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(bad_nginx(format!(
            "invalid nginx upstream server target '{target}'"
        )));
    }
    let host = parsed
        .host()
        .ok_or_else(|| bad_nginx("nginx upstream server missing host"))?;
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p > 0)
        .ok_or_else(|| bad_nginx("nginx upstream server missing valid port"))?;
    validate_proxy_host_and_port(host, port)
}

pub(super) fn validate_proxy_pass_target(target: &str) -> Result<(), DomainError> {
    if target.is_empty() || target.contains('$') || target.contains('\\') {
        return Err(bad_nginx(
            "nginx 'proxy_pass' forbids empty targets, backslashes, or variable interpolation",
        ));
    }
    let lower = target.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(bad_nginx(
            "nginx 'proxy_pass' target must use http:// or https://",
        ));
    }
    if let Some((_, rest)) = target.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(bad_nginx(
                "nginx 'proxy_pass' URL must not contain credentials/userinfo",
            ));
        }
    }
    let parsed = Url::parse(target)
        .map_err(|_| bad_nginx(format!("invalid nginx 'proxy_pass' URL '{target}'")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad_nginx(
            "nginx 'proxy_pass' URL must not contain credentials/userinfo",
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| bad_nginx("nginx 'proxy_pass' URL missing host"))?;
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p > 0)
        .ok_or_else(|| bad_nginx("nginx 'proxy_pass' URL missing valid port"))?;
    validate_proxy_host_and_port(host, port)
}

fn validate_proxy_ipv4(v4: Ipv4Addr, port: u16) -> Result<(), DomainError> {
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    if v4.is_link_local() || is_cgnat {
        return Err(bad_nginx(
            "nginx proxy target forbids link-local / IMDS (169.254.0.0/16) and CGNAT / Alibaba IMDS (100.64.0.0/10)",
        ));
    }
    if (v4.is_loopback() || oct[0] == 0) && SENSITIVE_LOCAL_PROXY_PORTS.contains(&port) {
        return Err(bad_nginx(format!(
            "nginx proxy target forbids sensitive local port {port}"
        )));
    }
    Ok(())
}

/// Validates a resolved IP address and port against IMDS, link-local, CGNAT, and sensitive local port rules.
pub fn validate_proxy_ip_and_port(ip: IpAddr, port: u16) -> Result<(), DomainError> {
    match ip {
        IpAddr::V4(v4) => validate_proxy_host_and_port(Host::Ipv4(v4), port),
        IpAddr::V6(v6) => validate_proxy_host_and_port(Host::Ipv6(v6), port),
    }
}

/// Validates an Nginx `proxy_pass` / `upstream server` host and port fail-closed against SSRF targets.
pub fn validate_proxy_host_and_port(host: Host<&str>, port: u16) -> Result<(), DomainError> {
    match host {
        Host::Ipv4(v4) => validate_proxy_ipv4(v4, port)?,
        Host::Ipv6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                if SENSITIVE_LOCAL_PROXY_PORTS.contains(&port) {
                    return Err(bad_nginx(format!(
                        "nginx proxy target forbids sensitive local IPv6 port {port}"
                    )));
                }
                return Ok(());
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_proxy_ipv4(mapped, port);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::/96) and IPv4-translated SIIT (::ffff:0:0:0/96).
            if segs[0..6] == [0, 0, 0, 0, 0, 0]
                || (segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0)
            {
                let embedded = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
                return validate_proxy_ipv4(embedded, port);
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_nat64_wkp = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            if is_link_local || v6 == AWS_IPV6_IMDS || is_nat64_wkp || is_nat64_local {
                return Err(bad_nginx(
                    "nginx proxy target forbids IPv6 link-local, NAT64, or AWS IMDS address",
                ));
            }
        }
        Host::Domain(domain) => {
            let norm = domain.trim_end_matches('.').to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "metadata.google.internal"
                    | "metadata.goog"
                    | "metadata"
                    | "instance-data"
                    | "instance-data.ec2.internal"
            ) {
                return Err(bad_nginx(
                    "nginx proxy target forbids cloud metadata hostnames",
                ));
            }
            let is_loopback_alias = matches!(
                norm.as_str(),
                "localhost"
                    | "localhost.localdomain"
                    | "localhost6"
                    | "localhost6.localdomain6"
                    | "ip6-localhost"
                    | "ip6-loopback"
            ) || norm.ends_with(".localhost");
            if is_loopback_alias && SENSITIVE_LOCAL_PROXY_PORTS.contains(&port) {
                return Err(bad_nginx(format!(
                    "nginx proxy target forbids sensitive localhost port {port}"
                )));
            }
        }
    }
    Ok(())
}
