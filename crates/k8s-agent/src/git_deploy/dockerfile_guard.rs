//! Hardened `Dockerfile` parser-directive, `FROM`, `COPY/ADD --from=`, `RUN --mount`, and remote `ADD` SSRF guard.

use std::collections::HashSet;

use common::{AgentResponse, ErrorCode, is_blocked_proxy_env_key};

use crate::config::git_deploy::DeployBuildNetwork;

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix.as_bytes())
        .then(|| s.get(prefix.len()..))
        .flatten()
}

fn unquote_matching(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Splits a Dockerfile line into tokens respecting `'...'` and `"..."` quotes (keeping quotes intact).
fn split_dockerfile_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if let Some(q) = quote {
            if q == '"' && ch == '\\' {
                cur.push(ch);
                escape = true;
            } else {
                cur.push(ch);
                if ch == q {
                    quote = None;
                }
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            cur.push(ch);
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Splits `--mount=...` CSV options on commas outside `'...'` and `"..."`.
fn split_unquoted_csv(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b',' {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// Skips `first` instruction and all leading `--flag` tokens, returning `(flags, remaining_slice)`.
fn split_instruction_flags_and_rest(line: &str) -> Option<(&str, Vec<String>, &str)> {
    let trimmed = line.trim_start();
    let first_end = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let first = &trimmed[..first_end];
    if first.is_empty() {
        return None;
    }
    let mut rest = trimmed[first_end..].trim_start();
    let mut flags = Vec::new();

    while rest.starts_with("--") {
        let mut end = 0usize;
        let mut quote: Option<char> = None;
        let mut escape = false;
        for (idx, ch) in rest.char_indices() {
            if escape {
                escape = false;
                end = idx + ch.len_utf8();
                continue;
            }
            if let Some(q) = quote {
                if q == '"' && ch == '\\' {
                    escape = true;
                } else if ch == q {
                    quote = None;
                }
                end = idx + ch.len_utf8();
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
                end = idx + ch.len_utf8();
            } else if ch.is_ascii_whitespace() {
                break;
            } else {
                end = idx + ch.len_utf8();
            }
        }
        let tok = &rest[..end];
        if tok == "--" {
            rest = rest[end..].trim_start();
            break;
        }
        flags.push(tok.to_owned());
        rest = rest[end..].trim_start();
    }
    Some((first, flags, rest))
}

/// Extracts external image refs from `Dockerfile` `FROM`, `COPY/ADD --from=`, and `RUN --mount=...from=...`
/// while enforcing strict `DeployBuildNetwork::None` network isolation and rejecting `ONBUILD`,
/// `# syntax=` / non-`\` `# escape=` directives, remote `ADD` URLs, and `$` registry host interpolation.
pub fn extract_dockerfile_from_images(dockerfile: &str) -> Result<Vec<String>, Box<AgentResponse>> {
    extract_dockerfile_from_images_for_network(dockerfile, DeployBuildNetwork::None)
}

/// Extracts external image refs from `Dockerfile` while enforcing `RUN --network=` parity against `build_network`
/// (`None` allows ONLY `--network=none`; `Default` allows `--network=none|default`, always rejecting `host`).
pub fn extract_dockerfile_from_images_for_network(
    dockerfile: &str,
    build_network: DeployBuildNetwork,
) -> Result<Vec<String>, Box<AgentResponse>> {
    let cleaned = dockerfile.strip_prefix('\u{feff}').unwrap_or(dockerfile);
    let mut logical_lines = Vec::new();
    let mut current = String::new();
    let mut in_directives = true;

    for raw_line in cleaned.lines() {
        let no_cr = raw_line.trim_end_matches('\r');
        let trimmed = no_cr.trim();
        if in_directives {
            if let Some(comment) = trimmed.strip_prefix('#') {
                if let Some((k, v)) = comment.trim().split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    let is_directive_ident = !key.is_empty()
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
                    if is_directive_ident {
                        if key.eq_ignore_ascii_case("escape") {
                            if val != "\\" {
                                return Err(Box::new(AgentResponse::Error {
                                    code: ErrorCode::InvalidInput,
                                    message: "Dockerfile '# escape=' directive must be '\\'"
                                        .to_owned(),
                                }));
                            }
                        } else {
                            return Err(Box::new(AgentResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: format!(
                                    "Dockerfile '# {key}=' parser directive is forbidden"
                                ),
                            }));
                        }
                    }
                }
                continue;
            }
            if trimmed.is_empty() {
                continue;
            }
            in_directives = false;
        }
        let trimmed_start = no_cr.trim_start_matches([' ', '\t']);
        if trimmed_start.starts_with('#') {
            continue;
        }
        if trimmed_start.is_empty() {
            continue;
        }
        let piece = if current.is_empty() {
            trimmed_start
        } else {
            no_cr
        };
        let no_trail_ws = piece.trim_end_matches([' ', '\t']);
        if let Some(before_bs) = no_trail_ws.strip_suffix('\\') {
            current.push_str(before_bs);
        } else {
            current.push_str(no_trail_ws);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push(current);
    }

    let mut stages: HashSet<String> = HashSet::new();
    let mut images = Vec::new();
    for line in logical_lines {
        let Some((first, flags, rest)) = split_instruction_flags_and_rest(&line) else {
            continue;
        };
        if first.eq_ignore_ascii_case("ONBUILD") {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "Dockerfile ONBUILD instruction is forbidden by security policy"
                    .to_owned(),
            }));
        }
        if first.eq_ignore_ascii_case("FROM") {
            let mut tokens = split_dockerfile_tokens(rest).into_iter();
            let image_tok = tokens.next();
            let mut stage_alias: Option<String> = None;
            while let Some(tok) = tokens.next() {
                if tok.eq_ignore_ascii_case("AS") {
                    if let Some(name) = tokens.next() {
                        stage_alias = Some(unquote_matching(&name).to_ascii_lowercase());
                    }
                    break;
                }
            }
            if let Some(img) = image_tok {
                push_external_dockerfile_image(
                    unquote_matching(&img),
                    &stages,
                    &mut images,
                    "FROM",
                    false,
                )?;
            }
            if let Some(alias) = stage_alias {
                stages.insert(alias);
            }
        } else if first.eq_ignore_ascii_case("COPY") || first.eq_ignore_ascii_case("ADD") {
            for tok in &flags {
                if let Some(raw_from) = strip_ascii_prefix_ignore_case(tok, "--from=") {
                    let src = unquote_matching(raw_from);
                    push_external_dockerfile_image(
                        src,
                        &stages,
                        &mut images,
                        "COPY/ADD --from",
                        true,
                    )?;
                }
            }
            if first.eq_ignore_ascii_case("ADD") {
                validate_add_sources_local_only(rest)?;
            }
        } else if first.eq_ignore_ascii_case("RUN") {
            validate_run_flags_fail_closed(&flags, &stages, build_network)?;
        } else if first.eq_ignore_ascii_case("ARG") {
            validate_arg_not_proxy_env(rest)?;
        } else if first.eq_ignore_ascii_case("ENV") {
            validate_env_not_proxy_env(rest)?;
        }
    }
    Ok(images)
}

fn validate_run_flags_fail_closed(
    flags: &[String],
    stages: &HashSet<String>,
    build_network: DeployBuildNetwork,
) -> Result<(), Box<AgentResponse>> {
    for tok in flags {
        if tok.contains('$') {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("Dockerfile RUN flag '{tok}' forbids variable interpolation"),
            }));
        }
        if let Some(raw_net) = strip_ascii_prefix_ignore_case(tok, "--network=") {
            let net = unquote_matching(raw_net).to_ascii_lowercase();
            let allowed = match build_network {
                DeployBuildNetwork::None => net == "none",
                DeployBuildNetwork::Default => matches!(net.as_str(), "default" | "none"),
            };
            if !allowed {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "Dockerfile RUN --network='{net}' is forbidden under build network mode '{}'",
                        build_network.as_docker_flag_value()
                    ),
                }));
            }
        } else if let Some(raw_sec) = strip_ascii_prefix_ignore_case(tok, "--security=") {
            let sec = unquote_matching(raw_sec).to_ascii_lowercase();
            if sec != "sandbox" {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "Dockerfile RUN --security='{sec}' is forbidden; only 'sandbox' allowed"
                    ),
                }));
            }
        } else if let Some(raw_mount) = strip_ascii_prefix_ignore_case(tok, "--mount=") {
            validate_run_mount_option(unquote_matching(raw_mount), stages)?;
        } else {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("Dockerfile RUN flag '{tok}' is not on the security allowlist"),
            }));
        }
    }
    Ok(())
}

fn validate_run_mount_option(
    mount_val: &str,
    stages: &HashSet<String>,
) -> Result<(), Box<AgentResponse>> {
    if mount_val.is_empty() || mount_val.contains('$') {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "Dockerfile RUN --mount forbids empty values or variable interpolation"
                .to_owned(),
        }));
    }
    let mut mount_type: Option<String> = None;
    let mut saw_from = false;

    for opt in split_unquoted_csv(mount_val) {
        let opt_clean = opt.trim().trim_matches(|c| c == '"' || c == '\'');
        if opt_clean.is_empty() {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "Dockerfile RUN --mount contains empty option".to_owned(),
            }));
        }
        if let Some(raw_ty) = strip_ascii_prefix_ignore_case(opt_clean, "type=") {
            if mount_type.is_some() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "Dockerfile RUN --mount must not specify duplicate type=".to_owned(),
                }));
            }
            let ty = unquote_matching(raw_ty).to_ascii_lowercase();
            if !matches!(ty.as_str(), "cache" | "tmpfs") {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "Dockerfile RUN --mount type='{ty}' is forbidden; only explicit type=cache or type=tmpfs allowed"
                    ),
                }));
            }
            mount_type = Some(ty);
        } else if let Some(raw_from) = strip_ascii_prefix_ignore_case(opt_clean, "from=") {
            saw_from = true;
            let src = unquote_matching(raw_from).trim().to_ascii_lowercase();
            if src.is_empty() || !stages.contains(&src) {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!("Dockerfile RUN --mount external from='{src}' is forbidden"),
                }));
            }
        }
    }

    match mount_type.as_deref() {
        Some("cache") => Ok(()),
        Some("tmpfs") if !saw_from => Ok(()),
        Some("tmpfs") => Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "Dockerfile RUN --mount type=tmpfs forbids from=".to_owned(),
        })),
        _ => Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "Dockerfile RUN --mount requires explicit type=cache or type=tmpfs".to_owned(),
        })),
    }
}

fn validate_arg_not_proxy_env(rest: &str) -> Result<(), Box<AgentResponse>> {
    for tok in split_dockerfile_tokens(rest) {
        let key = tok.split_once('=').map_or(tok.as_str(), |(k, _)| k);
        let clean = unquote_matching(key);
        if is_blocked_proxy_env_key(clean) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!(
                    "Dockerfile ARG '{clean}' is a blocked proxy environment variable"
                ),
            }));
        }
    }
    Ok(())
}

fn validate_env_not_proxy_env(rest: &str) -> Result<(), Box<AgentResponse>> {
    let tokens = split_dockerfile_tokens(rest);
    let Some(first) = tokens.first() else {
        return Ok(());
    };
    if first.contains('=') {
        for tok in &tokens {
            if let Some((k, _)) = tok.split_once('=') {
                let clean = unquote_matching(k);
                if is_blocked_proxy_env_key(clean) {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: format!(
                            "Dockerfile ENV '{clean}' is a blocked proxy environment variable"
                        ),
                    }));
                }
            }
        }
    } else {
        let clean = unquote_matching(first);
        if is_blocked_proxy_env_key(clean) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!(
                    "Dockerfile ENV '{clean}' is a blocked proxy environment variable"
                ),
            }));
        }
    }
    Ok(())
}

fn validate_add_sources_local_only(rest: &str) -> Result<(), Box<AgentResponse>> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let args: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).map_err(|err| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("invalid JSON-form Dockerfile ADD instruction: {err}"),
            })
        })?
    } else {
        split_dockerfile_tokens(trimmed)
            .into_iter()
            .map(|t| unquote_matching(&t).to_owned())
            .collect()
    };
    let srcs = if args.len() >= 2 {
        &args[..args.len() - 1]
    } else {
        &args[..]
    };
    for src in srcs {
        let s = src.trim();
        if s.contains("://")
            || strip_ascii_prefix_ignore_case(s, "git@").is_some()
            || s.split('/')
                .next()
                .is_some_and(|seg| seg.contains('$') || seg.ends_with(':'))
        {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!(
                    "Dockerfile ADD source '{s}' is forbidden (remote URL, git@, or leading '$' variable)"
                ),
            }));
        }
    }
    Ok(())
}

fn push_external_dockerfile_image(
    raw: &str,
    stages: &HashSet<String>,
    images: &mut Vec<String>,
    directive: &str,
    allow_numeric_stage: bool,
) -> Result<(), Box<AgentResponse>> {
    let img = raw.trim();
    if img.is_empty() {
        return Ok(());
    }
    let lower = img.to_ascii_lowercase();
    if lower == "scratch"
        || stages.contains(&lower)
        || (allow_numeric_stage && img.bytes().all(|b| b.is_ascii_digit()))
    {
        return Ok(());
    }
    if img.starts_with('$') || img.split('/').next().is_some_and(|seg| seg.contains('$')) {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!(
                "Dockerfile {directive} '{img}' forbids variable interpolation in image registry host"
            ),
        }));
    }
    images.push(img.to_owned());
    Ok(())
}
