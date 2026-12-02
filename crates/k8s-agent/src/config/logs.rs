//! Multi-path `path_jail` log source configuration, 1-level wildcard expansion, and S3 cold archive env parsing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, PathBuf};

use anyhow::{Context, bail, ensure};
use common::{NodeId, parse_s3_uri_parts};

use crate::backup::path_jail::validate_contained_path;
use crate::logs_watcher::LogSourceSpec;

pub const MAX_LOG_SOURCES: usize = 64;
pub const DEFAULT_LOG_FILTER: &str = "info,k8s_agent=info";
pub const DEFAULT_LOG_PATHS: [&str; 2] = ["/var/log/syslog", "/var/log/messages"];
pub const DEFAULT_ALLOWED_LOG_ROOTS: [&str; 1] = ["/var/log"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogArchiveAgentConfig {
    pub s3_uri: Option<String>,
    pub region: Option<String>,
    pub endpoint_url: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_insecure_http_for_tests: bool,
}

pub(crate) fn parse_optional_node_id(raw: Option<String>) -> anyhow::Result<Option<NodeId>> {
    let Some(trimmed) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let node_id = trimmed
        .parse::<NodeId>()
        .with_context(|| format!("AGENT_NODE_ID '{trimmed}' is not a valid UUID"))?;
    Ok(Some(node_id))
}

pub(crate) fn parse_log_filter(raw: Option<String>) -> anyhow::Result<String> {
    let filter = raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_LOG_FILTER.to_owned());
    tracing_subscriber::EnvFilter::try_new(&filter)
        .with_context(|| format!("RUST_LOG directive '{filter}' is invalid"))?;
    Ok(filter)
}

/// Parses `AGENT_ALLOWED_LOG_ROOTS`: unset defaults to `["/var/log"]`; explicit empty `""` fails closed with `[]`.
pub(crate) fn parse_allowed_log_roots(raw: Option<String>) -> anyhow::Result<Vec<PathBuf>> {
    let Some(val) = raw else {
        return Ok(DEFAULT_ALLOWED_LOG_ROOTS
            .into_iter()
            .map(PathBuf::from)
            .collect());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut roots = Vec::new();
    for segment in trimmed.split(',') {
        let entry = segment.trim();
        ensure!(
            !entry.is_empty(),
            "AGENT_ALLOWED_LOG_ROOTS must not contain empty entries"
        );
        ensure!(
            !entry.contains('\0'),
            "AGENT_ALLOWED_LOG_ROOTS must not contain NUL bytes"
        );
        ensure!(
            !entry.contains('*') && !entry.contains('?'),
            "AGENT_ALLOWED_LOG_ROOTS must not contain glob wildcards"
        );
        let path = PathBuf::from(entry);
        ensure!(
            !path.components().any(|c| matches!(c, Component::ParentDir)),
            "AGENT_ALLOWED_LOG_ROOTS must not contain '..' traversal"
        );
        roots.push(path);
    }
    Ok(roots)
}

pub(crate) fn parse_log_paths(raw: Option<String>) -> anyhow::Result<(Vec<LogSourceSpec>, bool)> {
    let Some(trimmed) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        let defaults = DEFAULT_LOG_PATHS
            .into_iter()
            .map(|p| LogSourceSpec {
                source: format!("host:{p}"),
                path: PathBuf::from(p),
            })
            .collect();
        return Ok((defaults, false));
    };
    let parsed = trimmed
        .split(',')
        .map(parse_log_entry)
        .collect::<anyhow::Result<Vec<LogSourceSpec>>>()?;
    Ok((parsed, true))
}

fn parse_log_entry(segment: &str) -> anyhow::Result<LogSourceSpec> {
    let entry = segment.trim();
    ensure!(
        !entry.is_empty(),
        "AGENT_LOG_PATHS must not contain empty entries"
    );
    ensure!(
        !entry.contains('\0'),
        "AGENT_LOG_PATHS must not contain NUL bytes"
    );
    let (source, raw_path) = match entry.split_once('=') {
        Some((src, path)) => {
            let (s, p) = (src.trim(), path.trim());
            ensure!(
                !s.is_empty() && !p.is_empty(),
                "AGENT_LOG_PATHS source=path must be non-empty"
            );
            ensure!(
                s.len() <= crate::logs_ring::MAX_LOG_SOURCE_BYTES,
                "AGENT_LOG_PATHS source label exceeds 255 bytes"
            );
            (s.to_owned(), p)
        }
        None => (format!("host:{entry}"), entry),
    };

    let path = PathBuf::from(raw_path);
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "AGENT_LOG_PATHS must not contain '..' path traversal"
    );

    if let Some(parent) = path.parent() {
        let parent_str = parent.to_string_lossy();
        ensure!(
            !parent_str.contains('*') && !parent_str.contains('?') && !parent_str.contains('['),
            "AGENT_LOG_PATHS wildcards are only allowed in the final filename component (1-level)"
        );
    }
    if let Some(file_name) = path.file_name().map(|f| f.to_string_lossy()) {
        ensure!(
            !file_name.contains("**") && !file_name.contains('?') && !file_name.contains('['),
            "AGENT_LOG_PATHS only supports bounded '*' wildcards in the final filename component"
        );
        let star_count = file_name.bytes().filter(|&b| b == b'*').count();
        ensure!(
            star_count <= 2,
            "AGENT_LOG_PATHS filename pattern must contain at most 2 '*' wildcards"
        );
    }

    Ok(LogSourceSpec { source, path })
}

pub(crate) fn parse_log_archive_config(
    map: &mut HashMap<String, String>,
    aws_region_fallback: Option<&str>,
) -> anyhow::Result<LogArchiveAgentConfig> {
    let raw_s3_uri = map
        .remove("AGENT_LOG_ARCHIVE_S3_URI")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let s3_uri = match raw_s3_uri {
        Some(raw) => {
            let (bucket, prefix) = parse_s3_uri_parts(&raw, false).map_err(|msg| {
                anyhow::anyhow!("invalid AGENT_LOG_ARCHIVE_S3_URI '{raw}': {msg}")
            })?;
            if prefix.is_empty() {
                Some(format!("s3://{bucket}"))
            } else {
                Some(format!("s3://{bucket}/{prefix}"))
            }
        }
        None => None,
    };

    let region = map
        .remove("AGENT_LOG_ARCHIVE_REGION")
        .or_else(|| aws_region_fallback.map(ToOwned::to_owned))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let raw_endpoint = map
        .remove("AGENT_LOG_ARCHIVE_ENDPOINT_URL")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut allow_insecure = false;
    let endpoint_url = match raw_endpoint {
        Some(ep) => {
            ensure!(
                !ep.contains('\0') && !ep.contains('?') && !ep.contains('#') && !ep.contains('@'),
                "AGENT_LOG_ARCHIVE_ENDPOINT_URL must not contain query, fragment, credentials, or NUL bytes"
            );
            let validated = validate_archive_endpoint_url(&ep, &mut allow_insecure)?;
            Some(validated.trim_end_matches('/').to_owned())
        }
        None => None,
    };

    Ok(LogArchiveAgentConfig {
        s3_uri,
        region,
        endpoint_url,
        #[cfg(any(test, feature = "test-support"))]
        allow_insecure_http_for_tests: allow_insecure,
    })
}

fn validate_archive_endpoint_url(
    raw: &str,
    allow_insecure_out: &mut bool,
) -> anyhow::Result<String> {
    #[cfg(any(test, feature = "test-support"))]
    {
        if raw.starts_with("http://") {
            let validated = common::validate_url_allowing_http_loopback_for_test(raw, None, &[])
                .map_err(|err| {
                    anyhow::anyhow!("AGENT_LOG_ARCHIVE_ENDPOINT_URL rejected by SSRF guard: {err}")
                })?;
            *allow_insecure_out = true;
            return Ok(validated.url.into());
        }
    }
    let _ = allow_insecure_out;
    let validated = common::validate_https_url_and_port(raw, None).map_err(|err| {
        anyhow::anyhow!("AGENT_LOG_ARCHIVE_ENDPOINT_URL must use https://: {err}")
    })?;
    Ok(validated.url.into())
}

/// Resolves exact + bounded 1-level wildcard log paths strictly jailed inside `allowed_roots`, capped at `MAX_LOG_SOURCES`.
pub(crate) fn resolve_log_sources_jailed(
    specs: &[LogSourceSpec],
    explicit: bool,
    allowed_roots: &[PathBuf],
    fail_on_violation: bool,
) -> anyhow::Result<Vec<LogSourceSpec>> {
    if allowed_roots.is_empty() {
        if explicit && fail_on_violation && !specs.is_empty() {
            bail!("AGENT_ALLOWED_LOG_ROOTS is empty; explicit AGENT_LOG_PATHS is fail-closed");
        }
        return Ok(Vec::new());
    }

    let mut resolved = Vec::new();
    let mut seen_canon: HashSet<PathBuf> = HashSet::new();

    for spec in specs {
        if resolved.len() >= MAX_LOG_SOURCES {
            tracing::warn!(
                limit = MAX_LOG_SOURCES,
                "AGENT_LOG_PATHS reached MAX_LOG_SOURCES cap; ignoring trailing log entries"
            );
            break;
        }

        let pattern_name = spec
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        if pattern_name.contains('*') {
            let Some(parent_raw) = spec.path.parent() else {
                if explicit && fail_on_violation {
                    bail!(
                        "wildcard log path `{}` must have a parent directory",
                        spec.path.display()
                    );
                }
                continue;
            };
            let canon_dir =
                match validate_contained_path(parent_raw, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
                {
                    Ok(dir) => dir,
                    Err(err) => {
                        if explicit && fail_on_violation {
                            bail!(
                                "log directory `{}` rejected by path jail: {err}",
                                parent_raw.display()
                            );
                        }
                        tracing::warn!(
                            path = %parent_raw.display(),
                            error = %err,
                            "ignoring log directory outside AGENT_ALLOWED_LOG_ROOTS"
                        );
                        continue;
                    }
                };

            let read_dir = match fs::read_dir(&canon_dir) {
                Ok(rd) => rd,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    if explicit && fail_on_violation {
                        return Err(err).with_context(|| {
                            format!("failed reading log directory {}", canon_dir.display())
                        });
                    }
                    tracing::warn!(
                        path = %canon_dir.display(),
                        error = %err,
                        "skipping unreadable log directory"
                    );
                    continue;
                }
            };

            let mut matched: BTreeMap<String, PathBuf> = BTreeMap::new();
            for entry_res in read_dir {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if !wildcard_matches(pattern_name, &fname_str) {
                    continue;
                }
                let candidate = entry.path();
                match validate_contained_path(&candidate, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
                {
                    Ok(canon_file) => {
                        let Ok(meta) = fs::metadata(&canon_file) else {
                            continue;
                        };
                        if !meta.is_file() {
                            continue;
                        }
                        matched.insert(fname_str.into_owned(), canon_file);
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %candidate.display(),
                            error = %err,
                            "skipping wildcard log match rejected by AGENT_ALLOWED_LOG_ROOTS path jail"
                        );
                    }
                }
            }

            let implicit_prefix = format!("host:{}", spec.path.display());
            let has_custom_label = spec.source != implicit_prefix;
            for (fname, canon_file) in matched {
                if resolved.len() >= MAX_LOG_SOURCES {
                    tracing::warn!(
                        limit = MAX_LOG_SOURCES,
                        "AGENT_LOG_PATHS reached MAX_LOG_SOURCES cap during wildcard expansion"
                    );
                    break;
                }
                if !seen_canon.insert(canon_file.clone()) {
                    continue;
                }
                let source = if has_custom_label {
                    truncate_source_label(&format!("{}:{fname}", spec.source))
                } else {
                    truncate_source_label(&format!("host:{}", parent_raw.join(&fname).display()))
                };
                resolved.push(LogSourceSpec {
                    path: canon_file,
                    source,
                });
            }
            continue;
        }

        let canon_path =
            match validate_contained_path(&spec.path, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS") {
                Ok(p) => p,
                Err(err) => {
                    if explicit && fail_on_violation {
                        bail!(
                            "log path `{}` rejected by AGENT_ALLOWED_LOG_ROOTS path jail: {err}",
                            spec.path.display()
                        );
                    }
                    if explicit {
                        tracing::warn!(
                            path = %spec.path.display(),
                            error = %err,
                            "ignoring log path rejected by AGENT_ALLOWED_LOG_ROOTS path jail"
                        );
                    }
                    continue;
                }
            };

        if !explicit && !canon_path.exists() {
            continue;
        }
        if canon_path.exists() && fs::metadata(&canon_path).is_ok_and(|m| m.is_dir()) {
            if explicit && fail_on_violation {
                bail!(
                    "explicit log path `{}` names a directory; use filename wildcard instead",
                    canon_path.display()
                );
            }
            continue;
        }
        if !seen_canon.insert(canon_path.clone()) {
            continue;
        }
        resolved.push(LogSourceSpec {
            path: canon_path,
            source: spec.source.clone(),
        });
    }

    Ok(resolved)
}

fn truncate_source_label(raw: &str) -> String {
    let max_len = crate::logs_ring::MAX_LOG_SOURCE_BYTES;
    if raw.len() <= max_len {
        return raw.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

/// Bounded wildcard matcher supporting up to two `*` globs within one filename string.
pub(crate) fn wildcard_matches(pattern: &str, candidate: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    match parts.as_slice() {
        [exact] => candidate == *exact,
        [prefix, suffix] => {
            candidate.len() >= prefix.len() + suffix.len()
                && candidate.starts_with(prefix)
                && candidate.ends_with(suffix)
        }
        [prefix, middle, suffix] => {
            if candidate.len() < prefix.len() + middle.len() + suffix.len() {
                return false;
            }
            if !candidate.starts_with(prefix) || !candidate.ends_with(suffix) {
                return false;
            }
            let mid_slice = &candidate[prefix.len()..candidate.len() - suffix.len()];
            mid_slice.contains(middle)
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::{AgentConfig, ConfigError, parse_workspace_from_token};
    use uuid::Uuid;

    const VALID_WS: &str = "11111111-2222-4333-8444-555555555555";
    const VALID_TOKEN: &str = "k8sa_11111111-2222-4333-8444-555555555555_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid_vars() -> Vec<(&'static str, String)> {
        vec![
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal:8080/api/v1/agents/tunnel".to_owned(),
            ),
            ("AGENT_AUTH_TOKEN", VALID_TOKEN.to_owned()),
            ("AGENT_HOSTNAME", "edge-unit-01".to_owned()),
        ]
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn defaults_and_jail_validation_match_m4b_policy() {
        let cfg = AgentConfig::from_vars(valid_vars()).unwrap();
        assert_eq!(cfg.log_filter, DEFAULT_LOG_FILTER);
        assert!(!cfg.log_paths_explicit);
        assert_eq!(cfg.allowed_log_roots, vec![PathBuf::from("/var/log")]);
        assert!(cfg.log_archive.s3_uri.is_none());
        assert!(cfg.node_id.is_none());
        assert_eq!(
            cfg.log_paths,
            vec![
                LogSourceSpec {
                    source: "host:/var/log/syslog".to_owned(),
                    path: PathBuf::from("/var/log/syslog"),
                },
                LogSourceSpec {
                    source: "host:/var/log/messages".to_owned(),
                    path: PathBuf::from("/var/log/messages"),
                },
            ]
        );
        assert_eq!(
            parse_workspace_from_token(VALID_TOKEN).unwrap().to_string(),
            VALID_WS
        );
        assert!(matches!(
            parse_workspace_from_token("bad"),
            Err(ConfigError::InvalidAuthTokenFormat)
        ));

        let mut empty_roots = valid_vars();
        empty_roots.push(("AGENT_ALLOWED_LOG_ROOTS", String::new()));
        let cfg_empty = AgentConfig::from_vars(empty_roots).unwrap();
        assert!(cfg_empty.allowed_log_roots.is_empty());
        assert!(cfg_empty.resolve_log_sources().is_empty());
    }

    #[test]
    fn resolves_explicit_and_one_level_wildcards_capped_at_64_and_rejects_escapes() {
        let base = temp_dir("log_cfg_jail");
        let root = base.join("allowed");
        let app_dir = root.join("app");
        let nested_dir = app_dir.join("nested");
        let outside = base.join("outside");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&nested_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let exact_a = root.join("a.log");
        fs::write(&exact_a, "exact\n").unwrap();
        for idx in 0..70u32 {
            fs::write(app_dir.join(format!("svc-{idx:03}.log")), "wild\n").unwrap();
        }
        // Nested files must NOT be matched by 1-level `app/*.log`.
        fs::write(nested_dir.join("deep.log"), "nested\n").unwrap();
        let outside_file = outside.join("secret.log");
        fs::write(&outside_file, "secret\n").unwrap();

        let mut vars = valid_vars();
        vars.extend([
            ("RUST_LOG", "warn,k8s_agent=debug".to_owned()),
            (
                "AGENT_ALLOWED_LOG_ROOTS",
                root.to_string_lossy().into_owned(),
            ),
            (
                "AGENT_LOG_PATHS",
                format!(
                    "api={}, app={}",
                    exact_a.display(),
                    app_dir.join("*.log").display()
                ),
            ),
        ]);
        let cfg = AgentConfig::from_vars(vars).unwrap();
        assert_eq!(cfg.log_filter, "warn,k8s_agent=debug");
        assert!(cfg.log_paths_explicit);

        let resolved = cfg.try_resolve_log_sources().unwrap();
        assert_eq!(resolved.len(), MAX_LOG_SOURCES);
        assert_eq!(resolved[0].source, "api");
        assert!(
            resolved
                .iter()
                .all(|s| !s.path.to_string_lossy().contains("deep.log"))
        );

        // Outside path fails path_jail
        let mut bad_outside = valid_vars();
        bad_outside.extend([
            (
                "AGENT_ALLOWED_LOG_ROOTS",
                root.to_string_lossy().into_owned(),
            ),
            (
                "AGENT_LOG_PATHS",
                outside_file.to_string_lossy().into_owned(),
            ),
        ]);
        let bad_cfg = AgentConfig::from_vars(bad_outside).unwrap();
        assert!(bad_cfg.try_resolve_log_sources().is_err());
        assert!(bad_cfg.resolve_log_sources().is_empty());

        // Malformed syntax rejected at parse time
        for (k, v) in [
            (
                "AGENT_LOG_PATHS",
                format!("{}, , {}", exact_a.display(), exact_a.display()),
            ),
            ("AGENT_LOG_PATHS", format!("={}", exact_a.display())),
            ("AGENT_LOG_PATHS", "api=".to_owned()),
            ("AGENT_LOG_PATHS", "api=/var/log/a\0.log".to_owned()),
            ("AGENT_LOG_PATHS", "/var/log/../etc/passwd".to_owned()),
            ("AGENT_LOG_PATHS", "/var/*/app/*.log".to_owned()),
            ("AGENT_LOG_PATHS", "/var/log/**/*.log".to_owned()),
            ("AGENT_ALLOWED_LOG_ROOTS", "/var/log, , /tmp".to_owned()),
            ("AGENT_ALLOWED_LOG_ROOTS", "/var/log/../etc".to_owned()),
            ("AGENT_ALLOWED_LOG_ROOTS", "/var/log/*".to_owned()),
            ("RUST_LOG", "invalid[[directive".to_owned()),
        ] {
            let mut bad = valid_vars();
            bad.push((k, v.clone()));
            assert!(
                AgentConfig::from_vars(bad).is_err(),
                "expected {k}='{v}' to fail validation"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_archive_s3_uri_region_endpoint_and_node_id() {
        let nid = Uuid::new_v4();
        let mut vars = valid_vars();
        vars.extend([
            ("AGENT_NODE_ID", nid.to_string()),
            ("AWS_REGION", "us-west-2".to_owned()),
            (
                "AGENT_LOG_ARCHIVE_S3_URI",
                "s3://cold-logs-bucket/prod/edge/".to_owned(),
            ),
            (
                "AGENT_LOG_ARCHIVE_ENDPOINT_URL",
                "http://127.0.0.1:9000/".to_owned(),
            ),
        ]);
        let cfg = AgentConfig::from_vars(vars).unwrap();
        assert_eq!(cfg.node_id, Some(NodeId::from(nid)));
        assert_eq!(
            cfg.log_archive.s3_uri.as_deref(),
            Some("s3://cold-logs-bucket/prod/edge")
        );
        assert_eq!(cfg.log_archive.region.as_deref(), Some("us-west-2"));
        assert_eq!(
            cfg.log_archive.endpoint_url.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert!(cfg.log_archive.allow_insecure_http_for_tests);

        for (k, v) in [
            ("AGENT_NODE_ID", "not-a-uuid"),
            ("AGENT_LOG_ARCHIVE_S3_URI", "https://not-s3/bucket"),
            ("AGENT_LOG_ARCHIVE_S3_URI", "s3://bad/prefix/../escape"),
            ("AGENT_LOG_ARCHIVE_S3_URI", "s3://bucket?query=1"),
            (
                "AGENT_LOG_ARCHIVE_ENDPOINT_URL",
                "http://169.254.169.254/latest",
            ),
            (
                "AGENT_LOG_ARCHIVE_ENDPOINT_URL",
                "https://s3.internal/path?x=1",
            ),
        ] {
            let mut bad = valid_vars();
            bad.push((k, v.to_owned()));
            assert!(
                AgentConfig::from_vars(bad).is_err(),
                "expected {k}='{v}' to fail"
            );
        }
    }
}
