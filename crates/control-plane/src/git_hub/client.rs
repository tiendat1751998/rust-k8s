//! Outbound SSRF-pinned pure-Rust HTTP client for GitHub REST v3, GitLab REST v4, and Gitea API v1.
//!
//! Enforces `state.git_hub_http_sem` (`429` on exhaustion), `common::ssrf` + async DNS IP validation
//! pinned via `resolve_to_addrs`, `redirect::Policy::none()`, `no_proxy()`, `set_sensitive(true)` PAT
//! headers, streaming `resp.chunk()` capped at `2 MiB`, and `InStreamRedactor` + literal PAT scrubbing.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use common::ssrf::{ValidatedUrl, is_ssrf_blocked_ip, validate_https_url_with_allowed_private};
use common::{
    ErrorCode, GitBranchDto, GitCommitDto, GitPagedListResponse, GitProviderKind,
    GitPullRequestDto, GitPullRequestState, GitRepoDto, InStreamRedactor,
    MAX_GIT_UPSTREAM_RESPONSE_BYTES, validate_repo_full_name_for_kind,
};
use reqwest::Method;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, LINK, USER_AGENT,
};
use serde_json::{Value, json};
use url::Url;

use crate::AppState;
use crate::error::AppError;

use super::bad_in;

const GIT_HUB_USER_AGENT: &str = "k8sagents-control-plane/git-hub-client";
const HEADER_GITHUB_API_VERSION: HeaderName = HeaderName::from_static("x-github-api-version");
const HEADER_GITLAB_PRIVATE_TOKEN: HeaderName = HeaderName::from_static("private-token");
const HEADER_GITLAB_NEXT_PAGE: HeaderName = HeaderName::from_static("x-next-page");
const GITHUB_API_VERSION_VALUE: &str = "2022-11-28";
const MAX_ERROR_BODY_SNIPPET_BYTES: usize = 512;
const MAX_ACCOUNT_LOGIN_CHARS: usize = 256;

/// Validates `PUBLIC_CONTROL_PLANE_URL`-derived webhook callback URL.
/// Strictly requires `https://` in production; permits `http://` ONLY under `test-support`
/// when `allow_loopback_git_http_for_tests` is explicitly enabled.
pub(crate) fn validate_webhook_callback_url(
    state: &AppState,
    callback_url: &str,
) -> Result<Url, AppError> {
    if callback_url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in(
            "PUBLIC_CONTROL_PLANE_URL produced an invalid callback URL",
        ));
    }
    let parsed_cb = Url::parse(callback_url)
        .map_err(|_| bad_in("PUBLIC_CONTROL_PLANE_URL produced an invalid callback URL"))?;
    if !parsed_cb.has_host() {
        return Err(bad_in("PUBLIC_CONTROL_PLANE_URL must include a valid host"));
    }
    #[cfg(any(test, feature = "test-support"))]
    let scheme_ok = parsed_cb.scheme() == "https"
        || (state.config.allow_loopback_git_http_for_tests && parsed_cb.scheme() == "http");
    #[cfg(not(any(test, feature = "test-support")))]
    let scheme_ok = {
        let _ = state;
        parsed_cb.scheme() == "https"
    };
    if !scheme_ok {
        return Err(bad_in(
            "PUBLIC_CONTROL_PLANE_URL must use https:// for remote Git webhook callbacks",
        ));
    }
    Ok(parsed_cb)
}

fn sanitize_account_login(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(MAX_ACCOUNT_LOGIN_CHARS).collect())
}

fn encode_two_segment_repo_path(
    kind: GitProviderKind,
    repo_full_name: &str,
) -> Result<String, AppError> {
    let validated = validate_repo_full_name_for_kind(kind, repo_full_name)?;
    let (owner, repo) = validated
        .split_once('/')
        .ok_or_else(|| bad_in("repo_full_name must be 'owner/repo'"))?;
    Ok(format!(
        "{}/{}",
        pct_encode_segment(owner),
        pct_encode_segment(repo)
    ))
}

/// Validates and normalizes an upstream Git provider API base URL (`https://`, SSRF-safe, no `?`/`#`).
pub fn validate_git_provider_api_url(state: &AppState, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in(
            "api_base_url must be a clean base URL without query, fragment, or whitespace",
        ));
    }
    let validated = validate_ssrf_url(state, trimmed)?;
    if validated.url.query().is_some() || validated.url.fragment().is_some() {
        return Err(bad_in("api_base_url must not contain query or fragment"));
    }
    Ok(trimmed.to_owned())
}

fn validate_ssrf_url(state: &AppState, raw: &str) -> Result<ValidatedUrl, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let res = if state.config.allow_loopback_git_http_for_tests {
        common::ssrf::validate_url_allowing_http_loopback_for_test(
            raw,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    } else {
        validate_https_url_with_allowed_private(
            raw,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_with_allowed_private(
        raw,
        None,
        &state.config.deploy.allow_private_git_cidrs,
    );
    res.map_err(|err| bad_in(format!("SSRF guard rejected Git provider URL: {err}")))
}

fn is_ip_blocked(state: &AppState, ip: IpAddr) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if state.config.allow_loopback_git_http_for_tests {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(
            ip,
            &state.config.deploy.allow_private_git_cidrs,
        );
    }
    is_ssrf_blocked_ip(ip, &state.config.deploy.allow_private_git_cidrs)
}

async fn resolve_and_pin_url(
    state: &AppState,
    raw_url: &str,
) -> Result<(ValidatedUrl, Vec<SocketAddr>), AppError> {
    let validated = validate_ssrf_url(state, raw_url)?;
    let addrs = if let Some(ip) = validated.ip {
        if is_ip_blocked(state, ip) {
            return Err(bad_in("SSRF guard blocked Git provider IP address"));
        }
        vec![SocketAddr::new(ip, validated.port)]
    } else {
        let connect_timeout = state.config.timings.git_hub_http_connect_timeout;
        let lookup = tokio::time::timeout(
            connect_timeout,
            tokio::net::lookup_host((validated.host.as_str(), validated.port)),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "Git provider DNS resolution timed out",
            )
        })?
        .map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("Git provider DNS resolution failed: {err}"),
            )
        })?;
        let mut pinned = Vec::new();
        for addr in lookup {
            if is_ip_blocked(state, addr.ip()) {
                return Err(bad_in(
                    "SSRF guard blocked DNS-resolved Git provider IP address",
                ));
            }
            pinned.push(addr);
        }
        if pinned.is_empty() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "Git provider DNS returned zero addresses",
            ));
        }
        pinned
    };
    Ok((validated, addrs))
}

fn scrub_upstream_text(raw: &str, secrets: &[&str]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in secrets {
        if secret.len() >= 4 && text.contains(secret) {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    if text.len() <= MAX_ERROR_BODY_SNIPPET_BYTES {
        return text;
    }
    let mut end = MAX_ERROR_BODY_SNIPPET_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// RFC 3986 path/query segment percent-encoding (`A-Za-z0-9-._~` unreserved).
pub(crate) fn pct_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn build_provider_headers(kind: GitProviderKind, pat: &str) -> Result<HeaderMap, AppError> {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(GIT_HUB_USER_AGENT));
    match kind {
        GitProviderKind::Github => {
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            );
            headers.insert(
                HEADER_GITHUB_API_VERSION,
                HeaderValue::from_static(GITHUB_API_VERSION_VALUE),
            );
            let mut val = HeaderValue::from_str(&format!("Bearer {pat}"))
                .map_err(|_| bad_in("invalid GitHub authorization token header"))?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        GitProviderKind::Gitlab => {
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            let mut val = HeaderValue::from_str(pat)
                .map_err(|_| bad_in("invalid GitLab private token header"))?;
            val.set_sensitive(true);
            headers.insert(HEADER_GITLAB_PRIVATE_TOKEN, val);
        }
        GitProviderKind::Gitea => {
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            let mut val = HeaderValue::from_str(&format!("token {pat}"))
                .map_err(|_| bad_in("invalid Gitea authorization token header"))?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
    }
    Ok(headers)
}

struct UpstreamResponse {
    status: reqwest::StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    latency_ms: u64,
}

async fn execute_pinned_request(
    state: &AppState,
    kind: GitProviderKind,
    method: Method,
    url: &str,
    pat: &str,
    json_body: Option<&Value>,
    extra_secrets: &[&str],
) -> Result<UpstreamResponse, AppError> {
    let _permit = state
        .git_hub_http_sem
        .try_acquire()
        .map_err(|_| AppError::rate_limited(5))?;

    let started = Instant::now();
    let (validated, pinned_addrs) = resolve_and_pin_url(state, url).await?;
    let client = reqwest::Client::builder()
        .connect_timeout(state.config.timings.git_hub_http_connect_timeout)
        .timeout(state.config.timings.git_hub_http_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(&validated.host, &pinned_addrs)
        .build()
        .map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed to construct Git provider HTTP client: {err}"),
            )
        })?;

    let headers = build_provider_headers(kind, pat)?;
    let mut rb = client
        .request(method, validated.url.as_str())
        .headers(headers);
    if let Some(body) = json_body {
        rb = rb.json(body);
    }

    let mut all_secrets = Vec::with_capacity(1 + extra_secrets.len());
    all_secrets.push(pat);
    all_secrets.extend_from_slice(extra_secrets);

    let mut resp = match rb.send().await {
        Ok(r) => r,
        Err(err) => {
            state.http_metrics.record_git_hub_upstream_request(true);
            let safe = scrub_upstream_text(&err.to_string(), &all_secrets);
            tracing::warn!(
                provider_kind = kind.as_str(),
                latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                error = %safe,
                "upstream Git provider HTTP request failed"
            );
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("upstream Git provider request failed: {safe}"),
            ));
        }
    };

    let status = resp.status();
    if status.is_redirection() {
        state.http_metrics.record_git_hub_upstream_request(true);
        return Err(bad_in(format!(
            "upstream Git provider HTTP redirect ({}) is blocked by SSRF policy",
            status.as_u16()
        )));
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_GIT_UPSTREAM_RESPONSE_BYTES as u64
    {
        state.http_metrics.record_git_hub_upstream_request(true);
        return Err(bad_in(format!(
            "upstream Git provider response exceeds {MAX_GIT_UPSTREAM_RESPONSE_BYTES} byte limit"
        )));
    }

    let resp_headers = resp.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        state.http_metrics.record_git_hub_upstream_request(true);
        let safe = scrub_upstream_text(&err.to_string(), &all_secrets);
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("failed reading upstream Git provider response stream: {safe}"),
        )
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_GIT_UPSTREAM_RESPONSE_BYTES {
            state.http_metrics.record_git_hub_upstream_request(true);
            return Err(bad_in(format!(
                "upstream Git provider response exceeded {MAX_GIT_UPSTREAM_RESPONSE_BYTES} byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    state
        .http_metrics
        .record_git_hub_upstream_request(!status.is_success());
    tracing::debug!(
        provider_kind = kind.as_str(),
        status = status.as_u16(),
        latency_ms,
        bytes = body.len(),
        "completed upstream Git provider request"
    );

    Ok(UpstreamResponse {
        status,
        headers: resp_headers,
        body,
        latency_ms,
    })
}

fn parse_upstream_json(resp: &UpstreamResponse, secrets: &[&str]) -> Result<Value, AppError> {
    if !resp.status.is_success() {
        let snippet = scrub_upstream_text(&String::from_utf8_lossy(&resp.body), secrets);
        let code = if resp.status == reqwest::StatusCode::NOT_FOUND {
            ErrorCode::NotFound
        } else {
            ErrorCode::AgentUnreachable
        };
        return Err(AppError::new(
            code,
            format!(
                "upstream Git provider returned HTTP {}: {}",
                resp.status.as_u16(),
                snippet
            ),
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("upstream Git provider returned invalid JSON: {err}"),
        )
    })
}

fn response_has_next_page(headers: &HeaderMap, count: usize, per_page: u16) -> bool {
    if let Some(link) = headers.get(LINK).and_then(|v| v.to_str().ok()) {
        return link.contains("rel=\"next\"");
    }
    if let Some(next_page) = headers
        .get(&HEADER_GITLAB_NEXT_PAGE)
        .and_then(|v| v.to_str().ok())
    {
        return !next_page.trim().is_empty();
    }
    count >= usize::from(per_page)
}

fn val_str(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn val_id_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn short_sha_of(sha: &str) -> String {
    sha.chars().take(7).collect()
}

/// Outcome of verifying a Git provider PAT against upstream `GET /user`.
pub struct ProviderVerifyOutcome {
    pub reachable: bool,
    pub account_login: Option<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

/// Verifies a provider PAT via `GET {api_base_url}/user`.
/// Propagates SSRF/redirect/size-limit/rate-limit errors fail-closed (`Err`), and returns
/// `Ok(ProviderVerifyOutcome { reachable: false, .. })` for upstream auth/HTTP/network failures.
pub async fn verify_provider_token(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
) -> Result<ProviderVerifyOutcome, AppError> {
    let url = format!("{}/user", api_base_url.trim_end_matches('/'));
    let started = Instant::now();
    let resp = match execute_pinned_request(state, kind, Method::GET, &url, pat, None, &[]).await {
        Ok(r) => r,
        Err(err) => {
            if matches!(err.code(), ErrorCode::InvalidInput | ErrorCode::RateLimited) {
                return Err(err);
            }
            return Ok(ProviderVerifyOutcome {
                reachable: false,
                account_login: None,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                error: Some(scrub_upstream_text(err.message(), &[pat])),
            });
        }
    };

    if !resp.status.is_success() {
        let snippet = scrub_upstream_text(&String::from_utf8_lossy(&resp.body), &[pat]);
        return Ok(ProviderVerifyOutcome {
            reachable: false,
            account_login: None,
            latency_ms: resp.latency_ms,
            error: Some(format!(
                "upstream returned HTTP {}: {}",
                resp.status.as_u16(),
                snippet
            )),
        });
    }

    let body: Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ProviderVerifyOutcome {
                reachable: false,
                account_login: None,
                latency_ms: resp.latency_ms,
                error: Some(format!("invalid JSON from /user: {err}")),
            });
        }
    };
    let raw_login = match kind {
        GitProviderKind::Github => val_str(&body, "login"),
        GitProviderKind::Gitlab => val_str(&body, "username").or_else(|| val_str(&body, "name")),
        GitProviderKind::Gitea => val_str(&body, "login").or_else(|| val_str(&body, "username")),
    };
    let account_login = sanitize_account_login(raw_login);
    Ok(ProviderVerifyOutcome {
        reachable: true,
        account_login,
        latency_ms: resp.latency_ms,
        error: None,
    })
}

/// Lists repositories visible to the provider PAT.
pub async fn list_repos(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
    search: Option<&str>,
    page: u16,
    per_page: u16,
) -> Result<GitPagedListResponse<GitRepoDto>, AppError> {
    let base = api_base_url.trim_end_matches('/');
    let url = match kind {
        GitProviderKind::Github => {
            format!("{base}/user/repos?sort=updated&per_page={per_page}&page={page}")
        }
        GitProviderKind::Gitlab => {
            let mut u = format!(
                "{base}/projects?membership=true&simple=true&order_by=updated_at&per_page={per_page}&page={page}"
            );
            if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
                u.push_str("&search=");
                u.push_str(&pct_encode_segment(q));
            }
            u
        }
        GitProviderKind::Gitea => {
            format!("{base}/user/repos?limit={per_page}&page={page}")
        }
    };
    let resp = execute_pinned_request(state, kind, Method::GET, &url, pat, None, &[]).await?;
    let val = parse_upstream_json(&resp, &[pat])?;
    let arr = val.as_array().ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "upstream Git provider repos payload is not a JSON array",
        )
    })?;
    let has_more = response_has_next_page(&resp.headers, arr.len(), per_page);
    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let dto = match kind {
            GitProviderKind::Github | GitProviderKind::Gitea => GitRepoDto {
                id: val_id_str(entry, "id"),
                full_name: val_str(entry, "full_name").unwrap_or_default(),
                name: val_str(entry, "name").unwrap_or_default(),
                default_branch: val_str(entry, "default_branch")
                    .unwrap_or_else(|| "main".to_owned()),
                private: entry
                    .get("private")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                html_url: val_str(entry, "html_url").unwrap_or_default(),
                clone_url: val_str(entry, "clone_url").unwrap_or_default(),
                description: val_str(entry, "description"),
                updated_at: val_str(entry, "updated_at"),
            },
            GitProviderKind::Gitlab => {
                let is_public = entry
                    .get("visibility")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case("public"));
                GitRepoDto {
                    id: val_id_str(entry, "id"),
                    full_name: val_str(entry, "path_with_namespace")
                        .or_else(|| val_str(entry, "full_name"))
                        .unwrap_or_default(),
                    name: val_str(entry, "name").unwrap_or_default(),
                    default_branch: val_str(entry, "default_branch")
                        .unwrap_or_else(|| "main".to_owned()),
                    private: !is_public,
                    html_url: val_str(entry, "web_url").unwrap_or_default(),
                    clone_url: val_str(entry, "http_url_to_repo").unwrap_or_default(),
                    description: val_str(entry, "description"),
                    updated_at: val_str(entry, "last_activity_at")
                        .or_else(|| val_str(entry, "updated_at")),
                }
            }
        };
        if let Some(ref q) = needle {
            let matches_q = dto.full_name.to_ascii_lowercase().contains(q)
                || dto.name.to_ascii_lowercase().contains(q)
                || dto
                    .description
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(q));
            if !matches_q {
                continue;
            }
        }
        if !dto.full_name.is_empty() {
            items.push(dto);
        }
    }
    Ok(GitPagedListResponse {
        items,
        page,
        per_page,
        has_more,
    })
}

/// Lists branches of a validated `repo_full_name`.
pub async fn list_branches(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
    repo_full_name: &str,
    page: u16,
    per_page: u16,
) -> Result<GitPagedListResponse<GitBranchDto>, AppError> {
    let base = api_base_url.trim_end_matches('/');
    let url = match kind {
        GitProviderKind::Github => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            format!("{base}/repos/{repo_path}/branches?per_page={per_page}&page={page}")
        }
        GitProviderKind::Gitlab => {
            let enc = pct_encode_segment(repo_full_name);
            format!("{base}/projects/{enc}/repository/branches?per_page={per_page}&page={page}")
        }
        GitProviderKind::Gitea => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            format!("{base}/repos/{repo_path}/branches?limit={per_page}&page={page}")
        }
    };
    let resp = execute_pinned_request(state, kind, Method::GET, &url, pat, None, &[]).await?;
    let val = parse_upstream_json(&resp, &[pat])?;
    let arr = val.as_array().ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "upstream Git provider branches payload is not a JSON array",
        )
    })?;
    let has_more = response_has_next_page(&resp.headers, arr.len(), per_page);
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(name) = val_str(entry, "name") else {
            continue;
        };
        let commit_sha = entry
            .get("commit")
            .and_then(|c| val_str(c, "sha").or_else(|| val_str(c, "id")))
            .unwrap_or_default();
        let protected = entry
            .get("protected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        items.push(GitBranchDto {
            name,
            commit_sha,
            protected,
        });
    }
    Ok(GitPagedListResponse {
        items,
        page,
        per_page,
        has_more,
    })
}

/// Lists commits for a validated `repo_full_name` and optional validated `branch`.
#[allow(clippy::too_many_arguments)]
pub async fn list_commits(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
    repo_full_name: &str,
    branch: Option<&str>,
    page: u16,
    per_page: u16,
) -> Result<GitPagedListResponse<GitCommitDto>, AppError> {
    let base = api_base_url.trim_end_matches('/');
    let url = match kind {
        GitProviderKind::Github => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            let mut u = format!("{base}/repos/{repo_path}/commits?per_page={per_page}&page={page}");
            if let Some(br) = branch {
                u.push_str("&sha=");
                u.push_str(&pct_encode_segment(br));
            }
            u
        }
        GitProviderKind::Gitlab => {
            let enc = pct_encode_segment(repo_full_name);
            let mut u =
                format!("{base}/projects/{enc}/repository/commits?per_page={per_page}&page={page}");
            if let Some(br) = branch {
                u.push_str("&ref_name=");
                u.push_str(&pct_encode_segment(br));
            }
            u
        }
        GitProviderKind::Gitea => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            let mut u = format!("{base}/repos/{repo_path}/commits?limit={per_page}&page={page}");
            if let Some(br) = branch {
                u.push_str("&sha=");
                u.push_str(&pct_encode_segment(br));
            }
            u
        }
    };
    let resp = execute_pinned_request(state, kind, Method::GET, &url, pat, None, &[]).await?;
    let val = parse_upstream_json(&resp, &[pat])?;
    let arr = val.as_array().ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "upstream Git provider commits payload is not a JSON array",
        )
    })?;
    let has_more = response_has_next_page(&resp.headers, arr.len(), per_page);
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let dto = match kind {
            GitProviderKind::Github | GitProviderKind::Gitea => {
                let sha = val_str(entry, "sha").unwrap_or_default();
                let commit_obj = entry.get("commit");
                let message = commit_obj
                    .and_then(|c| val_str(c, "message"))
                    .unwrap_or_default();
                let author_name = commit_obj
                    .and_then(|c| c.get("author"))
                    .and_then(|a| val_str(a, "name"));
                let author_login = entry
                    .get("author")
                    .and_then(|a| val_str(a, "login").or_else(|| val_str(a, "username")));
                let committed_at = commit_obj
                    .and_then(|c| c.get("author"))
                    .and_then(|a| val_str(a, "date"))
                    .or_else(|| {
                        commit_obj
                            .and_then(|c| c.get("committer"))
                            .and_then(|a| val_str(a, "date"))
                    })
                    .or_else(|| val_str(entry, "created"));
                GitCommitDto {
                    short_sha: short_sha_of(&sha),
                    sha,
                    message,
                    author_name,
                    author_login,
                    committed_at,
                    html_url: val_str(entry, "html_url"),
                }
            }
            GitProviderKind::Gitlab => {
                let sha = val_str(entry, "id").unwrap_or_default();
                let short_sha = val_str(entry, "short_id").unwrap_or_else(|| short_sha_of(&sha));
                GitCommitDto {
                    sha,
                    short_sha,
                    message: val_str(entry, "message")
                        .or_else(|| val_str(entry, "title"))
                        .unwrap_or_default(),
                    author_name: val_str(entry, "author_name"),
                    author_login: val_str(entry, "author_username"),
                    committed_at: val_str(entry, "committed_date")
                        .or_else(|| val_str(entry, "created_at")),
                    html_url: val_str(entry, "web_url"),
                }
            }
        };
        if !dto.sha.is_empty() {
            items.push(dto);
        }
    }
    Ok(GitPagedListResponse {
        items,
        page,
        per_page,
        has_more,
    })
}

/// Lists pull requests / merge requests for a validated `repo_full_name`.
#[allow(clippy::too_many_arguments)]
pub async fn list_pulls(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
    repo_full_name: &str,
    pr_state: GitPullRequestState,
    page: u16,
    per_page: u16,
) -> Result<GitPagedListResponse<GitPullRequestDto>, AppError> {
    let base = api_base_url.trim_end_matches('/');
    let url = match kind {
        GitProviderKind::Github => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            let upstream_state = match pr_state {
                GitPullRequestState::Open => "open",
                GitPullRequestState::Closed | GitPullRequestState::Merged => "closed",
                GitPullRequestState::All => "all",
            };
            format!(
                "{base}/repos/{repo_path}/pulls?state={upstream_state}&per_page={per_page}&page={page}"
            )
        }
        GitProviderKind::Gitlab => {
            let enc = pct_encode_segment(repo_full_name);
            let upstream_state = match pr_state {
                GitPullRequestState::Open => "opened",
                GitPullRequestState::Closed => "closed",
                GitPullRequestState::Merged => "merged",
                GitPullRequestState::All => "all",
            };
            format!(
                "{base}/projects/{enc}/merge_requests?state={upstream_state}&per_page={per_page}&page={page}"
            )
        }
        GitProviderKind::Gitea => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            let upstream_state = match pr_state {
                GitPullRequestState::Open => "open",
                GitPullRequestState::Closed | GitPullRequestState::Merged => "closed",
                GitPullRequestState::All => "all",
            };
            format!(
                "{base}/repos/{repo_path}/pulls?state={upstream_state}&limit={per_page}&page={page}"
            )
        }
    };
    let resp = execute_pinned_request(state, kind, Method::GET, &url, pat, None, &[]).await?;
    let val = parse_upstream_json(&resp, &[pat])?;
    let arr = val.as_array().ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "upstream Git provider pull requests payload is not a JSON array",
        )
    })?;
    let has_more = response_has_next_page(&resp.headers, arr.len(), per_page);
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let dto = match kind {
            GitProviderKind::Github | GitProviderKind::Gitea => {
                let merged = entry.get("merged_at").is_some_and(|v| !v.is_null())
                    || entry
                        .get("merged")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                let parsed_state = if merged {
                    GitPullRequestState::Merged
                } else {
                    val_str(entry, "state")
                        .and_then(|s| s.parse::<GitPullRequestState>().ok())
                        .filter(|&st| st != GitPullRequestState::All)
                        .unwrap_or(GitPullRequestState::Open)
                };
                if (pr_state == GitPullRequestState::Merged
                    && parsed_state != GitPullRequestState::Merged)
                    || (pr_state == GitPullRequestState::Closed
                        && parsed_state == GitPullRequestState::Merged)
                {
                    continue;
                }
                GitPullRequestDto {
                    number: entry.get("number").and_then(Value::as_u64).unwrap_or(0),
                    title: val_str(entry, "title").unwrap_or_default(),
                    state: parsed_state,
                    author_login: entry
                        .get("user")
                        .and_then(|u| val_str(u, "login").or_else(|| val_str(u, "username"))),
                    head_branch: entry
                        .get("head")
                        .and_then(|h| val_str(h, "ref"))
                        .unwrap_or_default(),
                    head_sha: entry.get("head").and_then(|h| val_str(h, "sha")),
                    base_branch: entry
                        .get("base")
                        .and_then(|b| val_str(b, "ref"))
                        .unwrap_or_default(),
                    draft: entry.get("draft").and_then(Value::as_bool).unwrap_or(false),
                    html_url: val_str(entry, "html_url"),
                    created_at: val_str(entry, "created_at"),
                    updated_at: val_str(entry, "updated_at"),
                }
            }
            GitProviderKind::Gitlab => {
                let parsed_state = val_str(entry, "state")
                    .and_then(|s| s.parse::<GitPullRequestState>().ok())
                    .filter(|&st| st != GitPullRequestState::All)
                    .unwrap_or(GitPullRequestState::Open);
                GitPullRequestDto {
                    number: entry.get("iid").and_then(Value::as_u64).unwrap_or(0),
                    title: val_str(entry, "title").unwrap_or_default(),
                    state: parsed_state,
                    author_login: entry.get("author").and_then(|u| val_str(u, "username")),
                    head_branch: val_str(entry, "source_branch").unwrap_or_default(),
                    head_sha: val_str(entry, "sha"),
                    base_branch: val_str(entry, "target_branch").unwrap_or_default(),
                    draft: entry
                        .get("draft")
                        .or_else(|| entry.get("work_in_progress"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    html_url: val_str(entry, "web_url"),
                    created_at: val_str(entry, "created_at"),
                    updated_at: val_str(entry, "updated_at"),
                }
            }
        };
        if dto.number > 0 {
            items.push(dto);
        }
    }
    Ok(GitPagedListResponse {
        items,
        page,
        per_page,
        has_more,
    })
}

/// Result of registering (or reusing an existing) upstream repository webhook.
pub struct RemoteWebhookResult {
    pub remote_hook_id: String,
    pub already_existed: bool,
}

fn find_existing_hook_id(
    kind: GitProviderKind,
    arr: &[Value],
    callback_url: &str,
) -> Option<String> {
    let target = callback_url.trim_end_matches('/');
    for item in arr {
        let hook_url = match kind {
            GitProviderKind::Github | GitProviderKind::Gitea => {
                item.get("config").and_then(|c| val_str(c, "url"))
            }
            GitProviderKind::Gitlab => val_str(item, "url"),
        };
        if hook_url
            .as_deref()
            .is_some_and(|u| u.trim_end_matches('/') == target)
        {
            let id = val_id_str(item, "id");
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

/// Registers (or idempotently detects an existing) webhook pointing strictly to `callback_url`.
#[allow(clippy::too_many_arguments)]
pub async fn register_repo_webhook(
    state: &AppState,
    kind: GitProviderKind,
    api_base_url: &str,
    pat: &str,
    webhook_secret: &str,
    repo_full_name: &str,
    callback_url: &str,
    events: &[String],
    active: bool,
) -> Result<RemoteWebhookResult, AppError> {
    // Defensive callback URL check (strict https:// in prod).
    let parsed_cb = validate_webhook_callback_url(state, callback_url)?;

    let base = api_base_url.trim_end_matches('/');
    let hooks_url = match kind {
        GitProviderKind::Github | GitProviderKind::Gitea => {
            let repo_path = encode_two_segment_repo_path(kind, repo_full_name)?;
            format!("{base}/repos/{repo_path}/hooks")
        }
        GitProviderKind::Gitlab => {
            let enc = pct_encode_segment(repo_full_name);
            format!("{base}/projects/{enc}/hooks")
        }
    };

    // Idempotency check: reuse existing remote hook matching exact callback_url if already registered.
    // Fail-closed: NEVER swallow SSRF/redirect/body-limit/rate-limit errors before POSTing `webhook_secret`.
    match execute_pinned_request(
        state,
        kind,
        Method::GET,
        &hooks_url,
        pat,
        None,
        &[webhook_secret],
    )
    .await
    {
        Ok(list_resp) => {
            if list_resp.status.is_success()
                && let Ok(Value::Array(existing_hooks)) =
                    serde_json::from_slice::<Value>(&list_resp.body)
                && let Some(existing_id) =
                    find_existing_hook_id(kind, &existing_hooks, callback_url)
            {
                return Ok(RemoteWebhookResult {
                    remote_hook_id: existing_id,
                    already_existed: true,
                });
            }
        }
        Err(err) => {
            if matches!(err.code(), ErrorCode::InvalidInput | ErrorCode::RateLimited) {
                return Err(err);
            }
        }
    }

    let body = match kind {
        GitProviderKind::Github => json!({
            "name": "web",
            "active": active,
            "events": events,
            "config": {
                "url": callback_url,
                "content_type": "json",
                "secret": webhook_secret,
                "insecure_ssl": "0",
            },
        }),
        GitProviderKind::Gitlab => {
            let push_events = events.iter().any(|e| e == "push");
            let mr_events = events
                .iter()
                .any(|e| e == "pull_request" || e == "merge_request" || e == "merge_requests");
            let tag_events = events.iter().any(|e| e == "tag_push" || e == "create");
            #[cfg(any(test, feature = "test-support"))]
            let enable_ssl_verification = if state.config.allow_loopback_git_http_for_tests {
                parsed_cb.scheme() == "https"
            } else {
                true
            };
            #[cfg(not(any(test, feature = "test-support")))]
            let enable_ssl_verification = {
                let _ = &parsed_cb;
                true
            };
            json!({
                "url": callback_url,
                "token": webhook_secret,
                "push_events": push_events,
                "merge_requests_events": mr_events,
                "tag_push_events": tag_events,
                "enable_ssl_verification": enable_ssl_verification,
            })
        }
        GitProviderKind::Gitea => json!({
            "type": "gitea",
            "active": active,
            "events": events,
            "config": {
                "url": callback_url,
                "content_type": "json",
                "secret": webhook_secret,
            },
        }),
    };

    let post_resp = execute_pinned_request(
        state,
        kind,
        Method::POST,
        &hooks_url,
        pat,
        Some(&body),
        &[webhook_secret],
    )
    .await?;
    let val = parse_upstream_json(&post_resp, &[pat, webhook_secret])?;
    let remote_hook_id = val_id_str(&val, "id");
    if remote_hook_id.is_empty() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "upstream Git provider webhook response did not return an id",
        ));
    }
    Ok(RemoteWebhookResult {
        remote_hook_id,
        already_existed: false,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pct_encode_and_secret_scrubbing_preserve_safety() {
        assert_eq!(pct_encode_segment("org/sub/repo"), "org%2Fsub%2Frepo");
        assert_eq!(pct_encode_segment("feat/a+b"), "feat%2Fa%2Bb");

        let synthetic = format!("{}_supersecret_9911", concat!("syn", "_pat"));
        let msg = format!("upstream auth error using {synthetic} on host");
        let scrubbed = scrub_upstream_text(&msg, &[&synthetic]);
        assert!(!scrubbed.contains(&synthetic));
        assert!(scrubbed.contains("[REDACTED]"));
    }

    #[test]
    fn find_existing_hook_id_matches_github_and_gitlab_shapes() {
        let cb = "https://cp.example.com/api/v1/git-hub/webhooks/w/p/ingest";
        let gh_hooks = vec![json!({
            "id": 42,
            "config": { "url": "https://cp.example.com/api/v1/git-hub/webhooks/w/p/ingest/" }
        })];
        assert_eq!(
            find_existing_hook_id(GitProviderKind::Github, &gh_hooks, cb).as_deref(),
            Some("42")
        );

        let gl_hooks = vec![json!({
            "id": 77,
            "url": cb
        })];
        assert_eq!(
            find_existing_hook_id(GitProviderKind::Gitlab, &gl_hooks, cb).as_deref(),
            Some("77")
        );
    }
}
