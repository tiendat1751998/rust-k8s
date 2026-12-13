//! Pure-Rust O(N*M) linear byte-glob matching (`watch_paths`, `refs/tags/*`) and bounded
//! GitHub/GitLab/Gitea push changed-path extraction (zero regex backtracking / ReDoS).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use common::validate_git_branch;
use serde_json::Value;

use crate::deploy::DeployAppDto;

pub(crate) const MAX_WEBHOOK_COMMITS_INSPECTED: usize = 64;
pub(crate) const MAX_WEBHOOK_CHANGED_PATHS: usize = 1_024;
pub(crate) const MAX_PERSISTED_CHANGED_PATHS: usize = 128;
const MAX_GLOB_PATTERN_LEN: usize = 128;
const MAX_CHANGED_PATH_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushRefTarget<'a> {
    Branch(&'a str),
    Tag(&'a str),
}

impl<'a> PushRefTarget<'a> {
    pub(crate) const fn ref_value(self) -> &'a str {
        match self {
            Self::Branch(b) | Self::Tag(b) => b,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExtractedChangedPaths {
    pub paths: Vec<String>,
    pub truncated: bool,
}

/// Parses `refs/heads/<branch>` or `refs/tags/<tag>` into a validated `PushRefTarget`.
pub(crate) fn parse_push_ref_target(ref_name: Option<&str>) -> Option<PushRefTarget<'_>> {
    let raw = ref_name?.trim();
    if let Some(branch) = raw.strip_prefix("refs/heads/") {
        return (!branch.is_empty() && validate_git_branch(branch).is_ok())
            .then_some(PushRefTarget::Branch(branch));
    }
    if let Some(tag) = raw.strip_prefix("refs/tags/") {
        return (!tag.is_empty() && validate_git_branch(tag).is_ok())
            .then_some(PushRefTarget::Tag(tag));
    }
    None
}

/// Normalizes a webhook file path stripping leading `./` & `/` and rejecting `..`, `\`, or control chars.
pub(crate) fn normalize_webhook_path(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > MAX_CHANGED_PATH_LEN
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return None;
    }
    let mut p = raw.trim();
    loop {
        if let Some(s) = p.strip_prefix("./") {
            p = s;
        } else if let Some(s) = p.strip_prefix('/') {
            p = s;
        } else {
            break;
        }
    }
    if p.is_empty()
        || p.len() > MAX_CHANGED_PATH_LEN
        || p.contains("..")
        || p.contains("//")
        || p.split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(p.to_owned())
}

fn collect_commit_paths(
    commit: &Value,
    out: &mut BTreeSet<String>,
    truncated: &mut bool,
    saw_file_list: &mut bool,
) {
    for field in ["added", "modified", "removed"] {
        if let Some(arr) = commit.get(field).and_then(Value::as_array) {
            *saw_file_list = true;
            for item in arr {
                let Some(raw) = item.as_str() else {
                    continue;
                };
                let Some(norm) = normalize_webhook_path(raw) else {
                    continue;
                };
                if out.len() >= MAX_WEBHOOK_CHANGED_PATHS && !out.contains(&norm) {
                    *truncated = true;
                    return;
                }
                out.insert(norm);
            }
        }
    }
}

/// Extracts bounded normalized paths from GitHub/GitLab/Gitea `commits[].{added,modified,removed}`.
pub(crate) fn extract_push_changed_paths(payload: &Value) -> ExtractedChangedPaths {
    let mut set = BTreeSet::new();
    let mut truncated = false;
    let mut saw_file_list = false;

    let commits = payload.get("commits").and_then(Value::as_array);
    match commits {
        Some(arr) if !arr.is_empty() => {
            if arr.len() > MAX_WEBHOOK_COMMITS_INSPECTED {
                truncated = true;
            }
            if payload
                .get("total_commits_count")
                .and_then(Value::as_u64)
                .is_some_and(|total| total > arr.len() as u64)
            {
                truncated = true;
            }
            if !truncated {
                for commit in arr.iter().take(MAX_WEBHOOK_COMMITS_INSPECTED) {
                    collect_commit_paths(commit, &mut set, &mut truncated, &mut saw_file_list);
                    if truncated {
                        break;
                    }
                }
            }
        }
        _ => {
            if let Some(hc) = payload.get("head_commit") {
                collect_commit_paths(hc, &mut set, &mut truncated, &mut saw_file_list);
            }
            if !saw_file_list {
                truncated = true;
            }
        }
    }
    if !saw_file_list
        || (payload.get("forced").and_then(Value::as_bool) == Some(true) && set.is_empty())
    {
        truncated = true;
    }
    ExtractedChangedPaths {
        paths: set.into_iter().collect(),
        truncated,
    }
}

/// Reconstructs stored `changed_paths` & `paths_truncated` from `payload_summary_json`.
pub(crate) fn extract_persisted_changed_paths(summary: &Value) -> ExtractedChangedPaths {
    let mut truncated = summary
        .get("paths_truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(arr) = summary.get("changed_paths").and_then(Value::as_array) else {
        return ExtractedChangedPaths {
            paths: Vec::new(),
            truncated: true,
        };
    };
    let mut paths = Vec::with_capacity(arr.len().min(MAX_WEBHOOK_CHANGED_PATHS));
    for item in arr.iter().take(MAX_WEBHOOK_CHANGED_PATHS) {
        if let Some(raw) = item.as_str()
            && let Some(norm) = normalize_webhook_path(raw)
        {
            paths.push(norm);
        }
    }
    if arr.len() > MAX_WEBHOOK_CHANGED_PATHS {
        truncated = true;
    }
    ExtractedChangedPaths { paths, truncated }
}

/// Iterative O(N*M) linear wildcard matcher (`*` and `?`) with O(1) memory and zero ReDoS.
pub(crate) fn wildcard_match_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0_usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Matches a Git tag name against a bounded glob pattern (`v*`, `api-v*`, `release/*`).
pub(crate) fn glob_match_tag(pattern: &str, tag: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= MAX_GLOB_PATTERN_LEN
        && !tag.is_empty()
        && tag.len() <= MAX_GLOB_PATTERN_LEN
        && wildcard_match_bytes(pattern.as_bytes(), tag.as_bytes())
}

/// Matches a normalized repo-relative path against a `watch_paths` prefix or glob (`services/api/**`, `services/api/`).
pub(crate) fn glob_match_watch_path(pattern: &str, path: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > MAX_GLOB_PATTERN_LEN
        || path.is_empty()
        || path.len() > MAX_CHANGED_PATH_LEN
    {
        return false;
    }
    let has_wildcard = pattern.contains('*') || pattern.contains('?');
    if !has_wildcard {
        if pattern.ends_with('/') {
            return path.starts_with(pattern);
        }
        return path == pattern
            || (path.len() > pattern.len()
                && path.starts_with(pattern)
                && path.as_bytes()[pattern.len()] == b'/');
    }
    let p_segs: Vec<&str> = if let Some(stripped) = pattern.strip_suffix('/') {
        let mut segs: Vec<&str> = stripped.split('/').collect();
        segs.push("*");
        segs.push("**");
        segs
    } else {
        pattern.split('/').collect()
    };
    let t_segs: Vec<&str> = path.split('/').collect();
    let t_len = t_segs.len();
    let mut dp = vec![false; t_len + 1];
    let mut next = vec![false; t_len + 1];
    dp[0] = true;
    for p_seg in p_segs {
        next.fill(false);
        if p_seg == "**" {
            next[0] = dp[0];
            for j in 1..=t_len {
                next[j] = dp[j] || next[j - 1];
            }
        } else {
            for j in 1..=t_len {
                if dp[j - 1] && wildcard_match_bytes(p_seg.as_bytes(), t_segs[j - 1].as_bytes()) {
                    next[j] = true;
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }
    dp[t_len]
}

/// Evaluates whether `app` matches a push/tag target and extracted changed paths.
pub(crate) fn app_matches_push_target(
    app: &DeployAppDto,
    target: PushRefTarget<'_>,
    changed: &ExtractedChangedPaths,
) -> bool {
    match target {
        PushRefTarget::Branch(branch) => {
            app.branch == branch
                && app.tag_pattern.as_deref().is_none_or(str::is_empty)
                && (app.watch_paths.is_empty()
                    || changed.truncated
                    || changed.paths.iter().any(|p| {
                        app.watch_paths
                            .iter()
                            .any(|pat| glob_match_watch_path(pat, p))
                    }))
        }
        PushRefTarget::Tag(tag) => app
            .tag_pattern
            .as_deref()
            .filter(|s| !s.is_empty())
            .is_some_and(|pat| glob_match_tag(pat, tag)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn linear_glob_and_path_extraction_handle_monorepo_tags_and_traversal() {
        assert!(glob_match_watch_path(
            "services/api/**",
            "services/api/src/main.rs"
        ));
        assert!(!glob_match_watch_path(
            "services/api/**",
            "services/api-v2/main.rs"
        ));
        assert!(glob_match_watch_path(
            "services/api/",
            "services/api/Dockerfile"
        ));
        assert!(glob_match_watch_path("**/Cargo.toml", "Cargo.toml"));
        assert!(glob_match_watch_path(
            "**/Cargo.toml",
            "crates/api/Cargo.toml"
        ));
        assert!(glob_match_watch_path(
            "services/*/Dockerfile",
            "services/web/Dockerfile"
        ));
        assert!(!glob_match_watch_path(
            "services/*/Dockerfile",
            "services/a/b/Dockerfile"
        ));
        assert!(glob_match_tag("v*", "v1.2.0"));
        assert!(!glob_match_tag("v*", "beta-1"));
        assert!(glob_match_tag("release/*", "release/2026-12"));
        assert_eq!(
            normalize_webhook_path("./services/api/main.rs").as_deref(),
            Some("services/api/main.rs")
        );
        assert_eq!(
            normalize_webhook_path("/packages/shared/a.rs").as_deref(),
            Some("packages/shared/a.rs")
        );
        assert_eq!(normalize_webhook_path("../secret"), None);
        assert_eq!(normalize_webhook_path("a/../b"), None);
        assert!(glob_match_watch_path(
            "services/*/",
            "services/api/src/main.rs"
        ));
        assert!(glob_match_watch_path(
            "services/*/",
            "services/web/Dockerfile"
        ));
        assert!(!glob_match_watch_path("services/*/", "services/README.md"));
        assert!(glob_match_watch_path("services/**/", "services/README.md"));
        assert!(glob_match_watch_path(
            "services/**/",
            "services/api/src/main.rs"
        ));
        assert!(!glob_match_watch_path("services/**/", "services"));
        let trunc = extract_push_changed_paths(&json!({ "forced": true, "commits": [] }));
        assert!(trunc.truncated);
        let many_commits: Vec<Value> = (0..=MAX_WEBHOOK_COMMITS_INSPECTED)
            .map(|i| json!({ "added": [format!("svc/{i}.rs")] }))
            .collect();
        let trunc_commits = extract_push_changed_paths(&json!({ "commits": many_commits }));
        assert!(trunc_commits.truncated);
        assert!(trunc_commits.paths.is_empty());
    }
}
