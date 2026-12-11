#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::net::SocketAddr;
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "test-support")]
use base64::Engine as _;
#[cfg(feature = "test-support")]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(feature = "test-support")]
use common::{
    AgentCommand, AgentResponse, DEPLOY_IMAGE_PREFIX, DeployBuildKind, DeployReleaseStatus,
    DeployRuntimeEnvSecret, EphemeralRegistryAuth, ErrorCode, GitDeployBuildRequest,
    GitDeployRollbackRequest, GitFetchManifestRequest, sha256_hex,
};
use k8s_agent::config::{
    AgentConfig, DEFAULT_DEPLOY_APPS_DIR, DEFAULT_DEPLOY_MAX_CONCURRENCY,
    DEFAULT_DEPLOY_TIMEOUT_SECS, DEFAULT_ENABLE_GIT_DEPLOY,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use uuid::Uuid;

fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "stage5_m5_git_deploy_tok_77"
    )
}

#[cfg(feature = "test-support")]
fn synthetic_pat_value() -> String {
    format!("{}{}", concat!("pat_m5_", "deploy_"), "8899aabbccdd")
}

#[cfg(feature = "test-support")]
fn synthetic_env_secret_value() -> String {
    format!("{}{}", concat!("env_m5_", "runtime_"), "776655443322")
}

#[cfg(feature = "test-support")]
fn synthetic_reg_secret_value() -> String {
    format!("{}{}", concat!("reg_m5_", "oci_"), "334455667788")
}

#[cfg(feature = "test-support")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-support")]
fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(bin_name);
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .arg("--edition=2021")
        .arg("-O")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile test shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[cfg(feature = "test-support")]
fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("real git CLI must be installed");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Creates a real bare git repository on branch `main` with initial files and returns `(bare_dir, work_dir, head_sha)`.
#[cfg(feature = "test-support")]
fn init_bare_git_repo(
    root: &Path,
    name: &str,
    files: &[(&str, &str)],
) -> (PathBuf, PathBuf, String) {
    let bare = root.join(format!("{name}.git"));
    let work = root.join(format!("{name}_work"));
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&work, &["init", "--initial-branch=main"]);
    run_git(&work, &["config", "user.name", "K8sAgents Test"]);
    run_git(&work, &["config", "user.email", "test@example.com"]);
    for (rel, content) in files {
        let p = work.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
    run_git(&work, &["add", "-A"]);
    run_git(&work, &["commit", "-m", "initial commit"]);
    let sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()]);
    run_git(&work, &["push", "-u", "origin", "main"]);
    (bare, work, sha)
}

#[cfg(feature = "test-support")]
fn push_new_commit(work: &Path, rel: &str, content: &str, msg: &str) -> String {
    let p = work.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    run_git(work, &["add", "-A"]);
    run_git(work, &["commit", "-m", msg]);
    let sha = run_git(work, &["rev-parse", "HEAD"]);
    run_git(work, &["push", "origin", "main"]);
    sha
}

#[cfg(feature = "test-support")]
fn agent_cfg_git_deploy(
    apps_dir: &Path,
    enabled: bool,
    private_cidrs: &str,
    allowed_vol_roots: &[PathBuf],
) -> AgentConfig {
    let token = synthetic_agent_token();
    let mut vars = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://cp.internal:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-m5-git-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        ("AGENT_ENABLE_GIT_DEPLOY".to_owned(), enabled.to_string()),
        (
            "AGENT_DEPLOY_APPS_DIR".to_owned(),
            apps_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ALLOW_PRIVATE_GIT_CIDRS".to_owned(),
            private_cidrs.to_owned(),
        ),
    ];
    if !allowed_vol_roots.is_empty() {
        let joined = allowed_vol_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(",");
        vars.push(("AGENT_ALLOWED_VOLUME_ROOTS".to_owned(), joined));
    }
    AgentConfig::from_vars(vars).unwrap()
}

// ---------------------------------------------------------------------------
// Config Tests (always run, with or without test-support)
// ---------------------------------------------------------------------------

#[test]
fn git_deploy_config_is_fail_closed_clamps_bounds_and_rejects_bad_paths_or_imds() {
    let token = synthetic_agent_token();
    let base = vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-git-cfg"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ];

    let def = AgentConfig::from_vars(base.clone()).unwrap();
    assert_eq!(def.git_deploy.enabled, DEFAULT_ENABLE_GIT_DEPLOY);
    assert!(!def.git_deploy.enabled);
    assert_eq!(
        def.git_deploy.apps_dir,
        PathBuf::from(DEFAULT_DEPLOY_APPS_DIR)
    );
    assert_eq!(
        def.git_deploy.timeout,
        Duration::from_secs(DEFAULT_DEPLOY_TIMEOUT_SECS)
    );
    assert_eq!(
        def.git_deploy.max_concurrency,
        DEFAULT_DEPLOY_MAX_CONCURRENCY
    );
    assert!(def.git_deploy.allow_private_git_cidrs.is_empty());

    let mut low = base.clone();
    low.extend([
        ("AGENT_ENABLE_GIT_DEPLOY", "true"),
        ("AGENT_DEPLOY_TIMEOUT_SECS", "5"),
        ("AGENT_DEPLOY_MAX_CONCURRENCY", "0"),
        ("AGENT_ALLOW_PRIVATE_GIT_CIDRS", "10.0.0.0/8,192.168.1.0/24"),
    ]);
    let low_cfg = AgentConfig::from_vars(low).unwrap();
    assert!(low_cfg.git_deploy.enabled);
    assert_eq!(low_cfg.git_deploy.timeout, Duration::from_secs(30));
    assert_eq!(low_cfg.git_deploy.max_concurrency, 1);
    assert_eq!(low_cfg.git_deploy.allow_private_git_cidrs.len(), 2);

    let mut high = base.clone();
    high.extend([
        ("AGENT_DEPLOY_TIMEOUT_SECS", "9999"),
        ("AGENT_DEPLOY_MAX_CONCURRENCY", "99"),
    ]);
    let high_cfg = AgentConfig::from_vars(high).unwrap();
    assert_eq!(high_cfg.git_deploy.timeout, Duration::from_secs(540));
    assert_eq!(high_cfg.git_deploy.max_concurrency, 2);

    for (k, v) in [
        ("AGENT_ENABLE_GIT_DEPLOY", "maybe"),
        ("AGENT_DEPLOY_APPS_DIR", "/"),
        ("AGENT_DEPLOY_APPS_DIR", "relative/apps"),
        ("AGENT_DEPLOY_APPS_DIR", "/var/lib/../etc/apps"),
        ("AGENT_DEPLOY_APPS_DIR", "/etc/apps"),
        ("AGENT_DEPLOY_TIMEOUT_SECS", "nan"),
        ("AGENT_DEPLOY_MAX_CONCURRENCY", "two"),
        ("AGENT_ALLOW_PRIVATE_GIT_CIDRS", "169.254.169.254/32"),
        ("AGENT_ALLOW_PRIVATE_GIT_CIDRS", "127.0.0.0/8"),
    ] {
        let mut bad = base.clone();
        bad.push((k, v));
        assert!(
            AgentConfig::from_vars(bad).is_err(),
            "expected {k}='{v}' to fail config validation"
        );
    }
}

// ---------------------------------------------------------------------------
// Loopback HTTP Docker Engine for real bollard 0.18 container swap/rollback
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[derive(Debug, Clone)]
struct FakeContainer {
    id: String,
    name: String,
    image: String,
    running: bool,
    env: Vec<String>,
    host_config: Value,
}

#[cfg(feature = "test-support")]
struct FakeDockerState {
    images: Vec<String>,
    containers: Vec<FakeContainer>,
    seq: AtomicUsize,
    fail_next_start: AtomicBool,
    rename_log: Vec<(String, String)>,
    remove_log: Vec<String>,
}

#[cfg(feature = "test-support")]
impl FakeDockerState {
    fn new() -> Self {
        Self {
            images: Vec::new(),
            containers: Vec::new(),
            seq: AtomicUsize::new(1),
            fail_next_start: AtomicBool::new(false),
            rename_log: Vec::new(),
            remove_log: Vec::new(),
        }
    }
}

#[cfg(feature = "test-support")]
fn strip_api_version(route: &str) -> &str {
    if let Some(rest) = route.strip_prefix("/v1.")
        && let Some((_, tail)) = rest.split_once('/')
    {
        return tail;
    }
    route.trim_start_matches('/')
}

#[cfg(feature = "test-support")]
fn decode_percent(raw: &str) -> String {
    url::form_urlencoded::parse(format!("k={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_owned())
}

#[cfg(feature = "test-support")]
async fn spawn_loopback_docker() -> (SocketAddr, Arc<Mutex<FakeDockerState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(FakeDockerState::new()));
    let srv_state = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&srv_state);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let mut content_len = 0usize;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = &buf[hdr_end..(hdr_end + content_len).min(buf.len())];
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let (route_raw, query_raw) = raw_target.split_once('?').unwrap_or((raw_target, ""));
                let endpoint = strip_api_version(route_raw);
                let query: HashMap<String, String> =
                    url::form_urlencoded::parse(query_raw.as_bytes())
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();

                let (status, resp_body) = match (method, endpoint) {
                    ("GET", path) if path.starts_with("images/") && path.ends_with("/json") => {
                        let raw = path
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let img = decode_percent(raw);
                        let guard = st.lock().unwrap();
                        if guard.images.iter().any(|i| i == &img) {
                            (
                                "200 OK",
                                json!({"Id": format!("sha256:{img}"), "RepoTags": [img]})
                                    .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": format!("No such image: {img}")}).to_string(),
                            )
                        }
                    }
                    ("GET", path) if path.starts_with("containers/") && path.ends_with("/json") => {
                        let key = decode_percent(
                            path.strip_prefix("containers/")
                                .and_then(|s| s.strip_suffix("/json"))
                                .unwrap_or(""),
                        );
                        let guard = st.lock().unwrap();
                        if let Some(c) = guard
                            .containers
                            .iter()
                            .find(|c| c.id == key || c.name == key)
                        {
                            (
                                "200 OK",
                                json!({
                                    "Id": c.id,
                                    "Name": format!("/{}", c.name),
                                    "State": {
                                        "Status": if c.running { "running" } else { "exited" },
                                        "Running": c.running,
                                        "ExitCode": if c.running { 0 } else { 1 }
                                    },
                                    "Config": {
                                        "Image": c.image,
                                        "Env": c.env,
                                    },
                                    "HostConfig": c.host_config,
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": format!("No such container: {key}")}).to_string(),
                            )
                        }
                    }
                    ("POST", "containers/create") => {
                        let name = query.get("name").cloned().unwrap_or_default();
                        let payload: Value = serde_json::from_slice(body).unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        if guard.containers.iter().any(|c| c.name == name) {
                            (
                                "409 Conflict",
                                json!({"message": format!("Conflict: name '{name}' in use")})
                                    .to_string(),
                            )
                        } else {
                            let id_num = guard.seq.fetch_add(1, Ordering::SeqCst);
                            let id = format!("cid_{id_num:04}");
                            let image = payload
                                .get("Image")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let env = payload
                                .get("Env")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(ToOwned::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let host_config = payload
                                .get("HostConfig")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            guard.containers.push(FakeContainer {
                                id: id.clone(),
                                name,
                                image,
                                running: false,
                                env,
                                host_config,
                            });
                            ("201 Created", json!({"Id": id, "Warnings": []}).to_string())
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/stop") =>
                    {
                        let key = decode_percent(
                            path.strip_prefix("containers/")
                                .and_then(|s| s.strip_suffix("/stop"))
                                .unwrap_or(""),
                        );
                        let mut guard = st.lock().unwrap();
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = false;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/rename") =>
                    {
                        let key = decode_percent(
                            path.strip_prefix("containers/")
                                .and_then(|s| s.strip_suffix("/rename"))
                                .unwrap_or(""),
                        );
                        let new_name = query.get("name").cloned().unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.name = new_name.clone();
                            guard.rename_log.push((key, new_name));
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/start") =>
                    {
                        let key = decode_percent(
                            path.strip_prefix("containers/")
                                .and_then(|s| s.strip_suffix("/start"))
                                .unwrap_or(""),
                        );
                        let mut guard = st.lock().unwrap();
                        let is_probe = guard
                            .containers
                            .iter()
                            .any(|c| (c.id == key || c.name == key) && c.name.contains("-probe-"));
                        if !is_probe && guard.fail_next_start.swap(false, Ordering::SeqCst) {
                            (
                                "500 Internal Server Error",
                                json!({"message": "simulated start failure: port in use"})
                                    .to_string(),
                            )
                        } else if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = true;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("DELETE", path) if path.starts_with("containers/") => {
                        let key = decode_percent(path.strip_prefix("containers/").unwrap_or(""));
                        let mut guard = st.lock().unwrap();
                        guard.remove_log.push(key.clone());
                        guard.containers.retain(|c| c.id != key && c.name != key);
                        ("204 No Content", String::new())
                    }
                    _ => (
                        "404 Not Found",
                        json!({"message": format!("unhandled {method} {endpoint}")}).to_string(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    (addr, state)
}

// ---------------------------------------------------------------------------
// Class 1: Happy-Path Real Git Clone, Manifest Fetch, Dockerfile Swap & Rollback, Compose + .env Unlink
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_git_fetch_manifest_clones_real_bare_repo_and_wipes_tempdir() {
    let tmp = TempDirGuard::new("m5_git_manifest");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();

    let manifest_body = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo-web\n";
    let (bare, _work, head_sha) =
        init_bare_git_repo(&repos_dir, "k8s-app", &[("deploy/k8s.yaml", manifest_body)]);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        None,
        None,
        Some(repos_dir.clone()),
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            1,
            AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                slug: "demo-web".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                manifest_path: "deploy/k8s.yaml".to_owned(),
                deploy_username: None,
                deploy_token: None,
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;

    match resp {
        AgentResponse::GitManifestFetched(res) => {
            assert_eq!(res.commit_sha, head_sha);
            assert_eq!(res.manifest_yaml, manifest_body);
            assert_eq!(res.manifest_sha256, sha256_hex(manifest_body.as_bytes()));
            assert_eq!(res.slug, "demo-web");
        }
        other => panic!("expected GitManifestFetched, got {other:?}"),
    }

    let leftovers: Vec<_> = fs::read_dir(&apps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".clone-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "ephemeral clone tempdir must be wiped on drop, found: {leftovers:?}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_dockerfile_build_zero_downtime_swap_auto_rollback_and_explicit_rollback() {
    let tmp = TempDirGuard::new("m5_git_dockerfile");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let (bare, _work, head_sha) = init_bare_git_repo(
        &repos_dir,
        "web-api",
        &[("Dockerfile", "FROM alpine:3.20\nEXPOSE 8080\n")],
    );
    let short_sha = &head_sha[..12];
    let expected_tag = format!("{DEPLOY_IMAGE_PREFIX}web-api:{short_sha}");
    let prev_tag = format!("{DEPLOY_IMAGE_PREFIX}web-api:000000000001");

    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    {
        let mut st = docker_state.lock().unwrap();
        st.images.push(prev_tag.clone());
        st.images.push(expected_tag.clone());
        st.containers.push(FakeContainer {
            id: "cid_old".to_owned(),
            name: format!("{DEPLOY_IMAGE_PREFIX}web-api"),
            image: prev_tag.clone(),
            running: true,
            env: vec!["OLD_KEY=old_val".to_owned()],
            host_config: json!({}),
        });
    }

    let log_capture_path = tmp.path().join("docker_build_argv.txt");
    let secret_env = synthetic_env_secret_value();
    let pat_secret = synthetic_pat_value();
    let reg_secret = synthetic_reg_secret_value();

    let shim_src = format!(
        r#"
use std::env;
use std::fs;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    fs::write(r"{}", args.join("\n")).unwrap();
    println!("building ok leaked_pat={} leaked_env={} leaked_reg={}");
}}
"#,
        log_capture_path.display(),
        pat_secret,
        secret_env,
        reg_secret
    );
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_build", &shim_src);

    let docker_ops = DockerOps::connect_http_for_tests(
        &format!("http://{docker_addr}"),
        Duration::from_secs(10),
    )
    .unwrap();
    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        );
    let (tx, _rx) = mpsc::channel(4);

    let build_cmd = AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "web-api".to_owned(),
        repo_url: bare.to_string_lossy().into_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: None,
        build_kind: DeployBuildKind::Dockerfile,
        dockerfile_path: Some("Dockerfile".to_owned()),
        build_context_dir: Some(".".to_owned()),
        compose_path: None,
        allow_bind_mounts: false,
        allow_privileged_ports: false,
        allow_existing_volumes: false,
        healthcheck_kind: common::HealthcheckKind::Container,
        healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
        healthcheck_timeout_secs: 2,
        nginx_auto_proxy: false,
        public_domain: None,
        active_slot: None,
        active_upstream_port: None,
        memory_mb: None,
        cpu_millicores: None,
        docker_network: None,
        volume_bindings: Vec::new(),
        target_port: Some(8080),
        host_port: Some(18080),
        build_args: BTreeMap::from([("APP_VERSION".to_owned(), "2.1.0".to_owned())]),
        env_vars: vec![DeployRuntimeEnvSecret {
            key: "API_SECRET".to_owned(),
            value: SecretString::from(secret_env.clone()),
        }],
        deploy_username: Some("ci-bot".to_owned()),
        deploy_token: Some(SecretString::from(pat_secret.clone())),
        registries: vec![EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("bot".to_owned()),
            secret: zeroize::Zeroizing::new(reg_secret.clone()),
            tls_verify: true,
        }],
        timeout_secs: Some(60),
    }));

    let resp = dispatcher.handle_command(2, build_cmd, tx.clone()).await;
    match resp {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::Succeeded);
            assert_eq!(out.commit_sha.as_deref(), Some(head_sha.as_str()));
            assert_eq!(out.image_tag.as_deref(), Some(expected_tag.as_str()));
            assert!(out.container_id.is_some());
            assert!(!out.build_log.contains(&pat_secret), "PAT must be scrubbed");
            assert!(
                !out.build_log.contains(&secret_env),
                "runtime env secret must be scrubbed"
            );
            assert!(
                !out.build_log.contains(&reg_secret),
                "registry secret must be scrubbed"
            );
            assert!(out.build_log.contains("[REDACTED]"));
        }
        other => panic!("expected GitDeployResult Succeeded, got {other:?}"),
    }

    // Verify docker build argv carried ONLY non-secret build_args and NEVER env_vars or deploy_token.
    let argv_dump = fs::read_to_string(&log_capture_path).unwrap();
    assert!(argv_dump.contains(&expected_tag));
    assert!(argv_dump.contains("APP_VERSION=2.1.0"));
    assert!(!argv_dump.contains(&secret_env));
    assert!(!argv_dump.contains(&pat_secret));
    assert!(!argv_dump.contains(&reg_secret));

    // Verify zero-downtime swap: old container removed, new container running with runtime env.
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        let active = &st.containers[0];
        assert_eq!(active.name, format!("{DEPLOY_IMAGE_PREFIX}web-api"));
        assert_eq!(active.image, expected_tag);
        assert!(active.running);
        assert!(
            active
                .env
                .iter()
                .any(|e| e == &format!("API_SECRET={secret_env}"))
        );
        assert!(st.remove_log.iter().any(|id| id == "cid_old"));
    }

    // Verify automatic rollback when replacement container fails to start!
    docker_state
        .lock()
        .unwrap()
        .fail_next_start
        .store(true, Ordering::SeqCst);
    let resp_fail = dispatcher
        .handle_command(
            3,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "web-api".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Container,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: 2,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: Some(8080),
                host_port: Some(18080),
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    match resp_fail {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::RolledBack);
            assert!(out.error_message.is_some());
        }
        other => panic!("expected RolledBack after start failure, got {other:?}"),
    }
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        assert!(st.containers[0].running);
        assert_eq!(
            st.containers[0].name,
            format!("{DEPLOY_IMAGE_PREFIX}web-api")
        );
    }

    // Verify GitDeployRollback skips git clone completely and swaps back to prev_tag!
    let rb_resp = dispatcher
        .handle_command(
            4,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "web-api".to_owned(),
                image_tag: prev_tag.clone(),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: None,
                host_port: None,
                allow_privileged_ports: false,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx,
        )
        .await;
    match rb_resp {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::RolledBack);
            assert_eq!(out.image_tag.as_deref(), Some(prev_tag.as_str()));
            assert!(out.container_id.is_some());
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        assert_eq!(st.containers[0].image, prev_tag);
        assert!(st.containers[0].running);
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_compose_deploy_uses_pinned_sha_and_unlinks_dotenv_immediately() {
    let tmp = TempDirGuard::new("m5_git_compose");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let compose_v1 = "services:\n  web:\n    image: nginx:1.27\n";
    let compose_v2 = "services:\n  web:\n    image: nginx:1.28\n";
    let (bare, work, sha_v1) = init_bare_git_repo(
        &repos_dir,
        "stack-app",
        &[("docker-compose.yml", compose_v1)],
    );
    let _sha_v2 = push_new_commit(&work, "docker-compose.yml", compose_v2, "bump v2");

    let secret_val = synthetic_env_secret_value();
    let seen_file = tmp.path().join("compose_seen.txt");
    let shim_src = format!(
        r#"
use std::env;
use std::fs;
fn main() {{
    let cwd = env::current_dir().unwrap();
    let dotenv = fs::read_to_string(cwd.join(".env")).unwrap_or_default();
    let comp = fs::read_to_string(cwd.join("docker-compose.yml")).unwrap_or_default();
    let args: Vec<String> = env::args().skip(1).collect();
    fs::write(r"{}", format!("ARGS={{}}\nDOTENV={{}}\nCOMP={{}}", args.join(" "), dotenv, comp)).unwrap();
    println!("compose up ok secret={}");
}}
"#,
        seen_file.display(),
        secret_val
    );
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_compose", &shim_src);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        None,
        Some(docker_shim.to_string_lossy().into_owned()),
        Some(repos_dir.clone()),
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            5,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "stack-app".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: Some(sha_v1.clone()),
                build_kind: DeployBuildKind::Compose,
                dockerfile_path: None,
                build_context_dir: None,
                compose_path: Some("docker-compose.yml".to_owned()),
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Http,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: None,
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: vec![DeployRuntimeEnvSecret {
                    key: "APP_SECRET".to_owned(),
                    value: SecretString::from(secret_val.clone()),
                }],
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;

    match resp {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::Succeeded);
            assert_eq!(out.commit_sha.as_deref(), Some(sha_v1.as_str()));
            assert!(!out.build_log.contains(&secret_val));
            assert!(out.build_log.contains("[REDACTED]"));
        }
        other => panic!("expected compose Succeeded, got {other:?}"),
    }

    let seen = fs::read_to_string(&seen_file).unwrap();
    assert!(seen.contains("compose -p k8sagents-app-stack-app"));
    assert!(seen.contains("up -d --build"));
    assert!(seen.contains(&format!("APP_SECRET=\"{secret_val}\"")));
    assert!(
        seen.contains("nginx:1.27"),
        "pinned_commit_sha must check out commit v1, got: {seen}"
    );
    assert!(
        !apps_dir.join("stack-app").join(".env").exists(),
        "RAII TempEnvFileGuard must unlink .env immediately after compose exits"
    );
}

// ---------------------------------------------------------------------------
// Class 2: Adversarial (Fail-Closed, SSRF, Origin-Pinned PAT, Symlink/Escape, Compose Guard)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_fail_closed_when_git_deploy_disabled() {
    let tmp = TempDirGuard::new("m5_git_disabled");
    let cfg = agent_cfg_git_deploy(tmp.path(), false, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let r1 = dispatcher
        .handle_command(
            10,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "web".to_owned(),
                image_tag: format!("{DEPLOY_IMAGE_PREFIX}web:abc123456789"),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: None,
                host_port: None,
                allow_privileged_ports: false,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        r1,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    let r2 = dispatcher
        .handle_command(
            11,
            AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                slug: "web".to_owned(),
                repo_url: "https://github.com/org/repo.git".to_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                manifest_path: "k8s.yaml".to_owned(),
                deploy_username: None,
                deploy_token: None,
                timeout_secs: None,
            })),
            tx,
        )
        .await;
    assert!(matches!(
        r2,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_blocks_ssrf_non_https_urls_and_path_traversal() {
    let tmp = TempDirGuard::new("m5_git_ssrf");
    let cfg = agent_cfg_git_deploy(tmp.path(), true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    for bad_url in [
        "https://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "http://127.0.0.1/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "git://github.com/org/repo.git",
        "https://10.0.0.5/private/repo.git",
    ] {
        let resp = dispatcher
            .handle_command(
                12,
                AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                    slug: "web".to_owned(),
                    repo_url: bad_url.to_owned(),
                    branch: "main".to_owned(),
                    pinned_commit_sha: None,
                    manifest_path: "k8s.yaml".to_owned(),
                    deploy_username: None,
                    deploy_token: None,
                    timeout_secs: None,
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected SSRF/protocol rejection for {bad_url}, got {resp:?}"
        );
    }

    for bad_path in ["../secret.yaml", "/etc/passwd", "a\\b.yaml", "C:evil.yaml"] {
        let resp = dispatcher
            .handle_command(
                13,
                AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                    slug: "web".to_owned(),
                    repo_url: "https://github.com/org/repo.git".to_owned(),
                    branch: "main".to_owned(),
                    pinned_commit_sha: None,
                    manifest_path: bad_path.to_owned(),
                    deploy_username: None,
                    deploy_token: None,
                    timeout_secs: None,
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected traversal rejection for {bad_path}, got {resp:?}"
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_origin_pinned_pat_env_flags_and_stderr_scrubbing() {
    let tmp = TempDirGuard::new("m5_git_pat");
    let apps_dir = tmp.path().join("apps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let pat = synthetic_pat_value();
    let expected_b64 = B64.encode(format!("deploy-bot:{pat}").as_bytes());
    let capture_file = tmp.path().join("git_env_args.txt");

    let shim_src = format!(
        r#"
use std::env;
use std::fs;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let mut lines = vec![format!("ARGS={{}}", args.join("|"))];
    for key in [
        "GIT_TERMINAL_PROMPT",
        "GIT_LFS_SKIP_SMUDGE",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_KEY_1",
        "GIT_CONFIG_VALUE_1",
        "GIT_ALLOW_PROTOCOL",
    ] {{
        lines.push(format!("{{}}={{}}", key, env::var(key).unwrap_or_default()));
    }}
    fs::write(r"{}", lines.join("\n")).unwrap();
    eprintln!("fatal: auth failed for {} basic={}");
    std::process::exit(128);
}}
"#,
        capture_file.display(),
        pat,
        expected_b64
    );
    let git_shim = compile_rust_shim(&bin_dir, "fake_git_pat", &shim_src);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "10.99.0.0/16", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        Some(git_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            14,
            AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                slug: "priv-app".to_owned(),
                repo_url: "https://10.99.0.10/org/priv.git".to_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                manifest_path: "deploy/app.yaml".to_owned(),
                deploy_username: Some("deploy-bot".to_owned()),
                deploy_token: Some(SecretString::from(pat.clone())),
                timeout_secs: Some(30),
            })),
            tx,
        )
        .await;

    match resp {
        AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message,
        } => {
            assert!(!message.contains(&pat), "PAT leaked in error: {message}");
            assert!(
                !message.contains(&expected_b64),
                "base64 PAT leaked in error: {message}"
            );
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected scrubbed UnprocessableEntity error, got {other:?}"),
    }

    let captured = fs::read_to_string(&capture_file).unwrap();
    assert!(!captured.lines().next().unwrap().contains(&pat));
    assert!(captured.contains("core.fsmonitor=false"));
    assert!(captured.contains("core.symlinks=false"));
    assert!(captured.contains("protocol.allow=never"));
    assert!(captured.contains("protocol.https.allow=always"));
    assert!(captured.contains("http.followRedirects=false"));
    assert!(captured.contains("http.sslVerify=true"));
    assert!(captured.contains("--no-recurse-submodules"));
    assert!(captured.contains("GIT_TERMINAL_PROMPT=0"));
    assert!(captured.contains("GIT_LFS_SKIP_SMUDGE=1"));
    assert!(captured.contains("GIT_CONFIG_NOSYSTEM=1"));
    assert!(captured.contains("GIT_CONFIG_COUNT=2"));
    assert!(captured.contains("GIT_CONFIG_KEY_0=http.https://10.99.0.10/.extraHeader"));
    assert!(captured.contains(&format!(
        "GIT_CONFIG_VALUE_0=Authorization: Basic {expected_b64}"
    )));
    assert!(captured.contains("GIT_CONFIG_KEY_1=http.followRedirects"));
    assert!(captured.contains("GIT_CONFIG_VALUE_1=false"));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_compose_guard_rejects_privileged_and_unapproved_bind_before_docker_exec() {
    let tmp = TempDirGuard::new("m5_git_comp_guard");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let evil_compose = "services:\n  pwn:\n    image: alpine:3.20\n    privileged: true\n";
    let (bare, _work, _sha) = init_bare_git_repo(
        &repos_dir,
        "evil-stack",
        &[("docker-compose.yml", evil_compose)],
    );

    let invoked_marker = tmp.path().join("docker_should_not_run.flag");
    let shim_src = format!(
        "fn main() {{ std::fs::write(r\"{}\", \"INVOKED\").unwrap(); }}",
        invoked_marker.display()
    );
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_guard", &shim_src);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        None,
        Some(docker_shim.to_string_lossy().into_owned()),
        Some(repos_dir.clone()),
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            15,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "evil-stack".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Compose,
                dockerfile_path: None,
                build_context_dir: None,
                compose_path: Some("docker-compose.yml".to_owned()),
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Http,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: None,
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(30),
            })),
            tx,
        )
        .await;

    assert!(
        matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                ..
            }
        ),
        "compose_guard must reject privileged: true, got {resp:?}"
    );
    assert!(
        !invoked_marker.exists(),
        "docker compose MUST NOT be executed after compose_guard rejection"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_git_symlinks_disabled_prevents_host_file_exfiltration() {
    let tmp = TempDirGuard::new("m5_git_symlink");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();

    let outside_secret = tmp.path().join("host_secret.txt");
    fs::write(&outside_secret, "TOP_SECRET_HOST_DATA").unwrap();

    let (bare, work, _sha) = init_bare_git_repo(&repos_dir, "sym-app", &[("README.md", "hi\n")]);
    // Inject a mode-120000 git symlink entry directly into the git index pointing outside the repo.
    let target_str = outside_secret.to_string_lossy().into_owned();
    let hash_out = std::process::Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(&work)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut child = hash_out;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(target_str.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let blob_sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        run_git(
            &work,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{blob_sha},escape.yaml"),
            ],
        );
    }
    run_git(&work, &["commit", "-m", "add symlink escape"]);
    run_git(&work, &["push", "origin", "main"]);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        None,
        None,
        Some(repos_dir.clone()),
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            16,
            AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
                slug: "sym-app".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                manifest_path: "escape.yaml".to_owned(),
                deploy_username: None,
                deploy_token: None,
                timeout_secs: Some(30),
            })),
            tx,
        )
        .await;

    // Because `core.symlinks=false` is enforced, git checks out the link text, NEVER host file contents!
    match resp {
        AgentResponse::GitManifestFetched(res) => {
            assert!(
                !res.manifest_yaml.contains("TOP_SECRET_HOST_DATA"),
                "core.symlinks=false must prevent reading host secret outside repo"
            );
        }
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        } => {}
        other => panic!("unexpected response for symlink test: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Class 3: Concurrency (Per-App Serialization) & Timeout Process-Group Kill
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_concurrent_deploys_on_same_slug_serialize_without_overlap() {
    let tmp = TempDirGuard::new("m5_git_serial");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let (bare, _work, _sha) = init_bare_git_repo(
        &repos_dir,
        "serial-app",
        &[(
            "docker-compose.yml",
            "services:\n  api:\n    image: nginx:1.27\n",
        )],
    );

    let active_lock = tmp.path().join("active.lock");
    let overlap_flag = tmp.path().join("overlap.flag");
    let shim_src = format!(
        r#"
use std::fs::OpenOptions;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;
fn main() {{
    let lock = Path::new(r"{}");
    let overlap = Path::new(r"{}");
    if OpenOptions::new().write(true).create_new(true).open(lock).is_err() {{
        let _ = fs::write(overlap, "OVERLAP");
        std::process::exit(99);
    }}
    thread::sleep(Duration::from_millis(350));
    let _ = fs::remove_file(lock);
    println!("serial step done");
}}
"#,
        active_lock.display(),
        overlap_flag.display()
    );
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_serial", &shim_src);

    let mut cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    cfg.git_deploy.max_concurrency = 2; // Global sem allows 2, so ONLY per-app lock enforces serialization!
    let dispatcher = Arc::new(
        AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        ),
    );
    let (tx, _rx) = mpsc::channel(8);

    let mk_cmd = || {
        AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
            release_id: Uuid::new_v4(),
            slug: "serial-app".to_owned(),
            repo_url: bare.to_string_lossy().into_owned(),
            branch: "main".to_owned(),
            pinned_commit_sha: None,
            build_kind: DeployBuildKind::Compose,
            dockerfile_path: None,
            build_context_dir: None,
            compose_path: Some("docker-compose.yml".to_owned()),
            allow_bind_mounts: false,
            allow_privileged_ports: false,
            allow_existing_volumes: false,
            healthcheck_kind: common::HealthcheckKind::Http,
            healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
            healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
            nginx_auto_proxy: false,
            public_domain: None,
            active_slot: None,
            active_upstream_port: None,
            memory_mb: None,
            cpu_millicores: None,
            docker_network: None,
            volume_bindings: Vec::new(),
            target_port: None,
            host_port: None,
            build_args: BTreeMap::new(),
            env_vars: Vec::new(),
            deploy_username: None,
            deploy_token: None,
            registries: Vec::new(),
            timeout_secs: Some(60),
        }))
    };

    let d1 = Arc::clone(&dispatcher);
    let d2 = Arc::clone(&dispatcher);
    let tx1 = tx.clone();
    let tx2 = tx.clone();
    let (r1, r2) = tokio::join!(
        async move { d1.handle_command(20, mk_cmd(), tx1).await },
        async move { d2.handle_command(21, mk_cmd(), tx2).await },
    );

    assert!(
        !overlap_flag.exists(),
        "concurrent builds for same slug MUST serialize via per-app tokio::Mutex"
    );
    for (idx, r) in [r1, r2].into_iter().enumerate() {
        match r {
            AgentResponse::GitDeployResult(out) => {
                assert_eq!(
                    out.status,
                    DeployReleaseStatus::Succeeded,
                    "call {idx} failed: {:?}",
                    out.error_message
                );
            }
            other => panic!("call {idx} unexpected response: {other:?}"),
        }
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_timeout_kills_slow_build_and_cleans_tempdir() {
    let tmp = TempDirGuard::new("m5_git_timeout");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let (bare, _work, _sha) = init_bare_git_repo(
        &repos_dir,
        "slow-app",
        &[("Dockerfile", "FROM alpine:3.20\n")],
    );

    let shim_src = r#"
use std::thread;
use std::time::Duration;
fn main() {
    thread::sleep(Duration::from_secs(20));
}
"#;
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_slow", shim_src);

    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg).with_git_deploy_overrides(
        None,
        Some(docker_shim.to_string_lossy().into_owned()),
        Some(repos_dir.clone()),
        Some(Duration::from_secs(1)),
    );
    let (tx, _rx) = mpsc::channel(4);

    let started = std::time::Instant::now();
    let resp = dispatcher
        .handle_command(
            22,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "slow-app".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Http,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: None,
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: None,
            })),
            tx,
        )
        .await;

    assert!(
        matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                ..
            }
        ),
        "expected UpstreamTimeout, got {resp:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "timeout must kill subprocess promptly, elapsed={:?}",
        started.elapsed()
    );

    let leftovers: Vec<_> = fs::read_dir(&apps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".clone-") || n.starts_with(".deploy-docker-cfg-")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "ephemeral clone/docker work dirs must be removed after timeout: {leftovers:?}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_dockerfile_from_ssrf_secret_build_args_and_rollback_port_preservation() {
    let tmp = TempDirGuard::new("m5_git_remed");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // 1. Dockerfile FROM SSRF (169.254.169.254) and variable interpolation ($REG) rejected BEFORE docker build!
    let (bare_ssrf, _w1, _) = init_bare_git_repo(
        &repos_dir,
        "df-ssrf",
        &[("Dockerfile", "FROM 169.254.169.254:5000/evil:latest\n")],
    );
    let (bare_var, _w2, _) = init_bare_git_repo(
        &repos_dir,
        "df-var",
        &[("Dockerfile", "ARG REG\nFROM ${REG}/evil:latest\n")],
    );
    let invoked = tmp.path().join("df_should_not_run.flag");
    let docker_shim = compile_rust_shim(
        &bin_dir,
        "fake_docker_df_guard",
        &format!(
            "fn main() {{ std::fs::write(r\"{}\", \"INVOKED\").unwrap(); }}",
            invoked.display()
        ),
    );
    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    let docker_ops = DockerOps::connect_http_for_tests(
        &format!("http://{docker_addr}"),
        Duration::from_secs(10),
    )
    .unwrap();
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        );
    let (tx, _rx) = mpsc::channel(4);

    for (slug, repo) in [("df-ssrf", &bare_ssrf), ("df-var", &bare_var)] {
        let resp = disp
            .handle_command(
                30,
                AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                    release_id: Uuid::new_v4(),
                    slug: slug.to_owned(),
                    repo_url: repo.to_string_lossy().into_owned(),
                    branch: "main".to_owned(),
                    pinned_commit_sha: None,
                    build_kind: DeployBuildKind::Dockerfile,
                    dockerfile_path: Some("Dockerfile".to_owned()),
                    build_context_dir: Some(".".to_owned()),
                    compose_path: None,
                    allow_bind_mounts: false,
                    allow_privileged_ports: false,
                    allow_existing_volumes: false,
                    healthcheck_kind: common::HealthcheckKind::Http,
                    healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                    healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                    nginx_auto_proxy: false,
                    public_domain: None,
                    active_slot: None,
                    active_upstream_port: None,
                    memory_mb: None,
                    cpu_millicores: None,
                    docker_network: None,
                    volume_bindings: Vec::new(),
                    target_port: None,
                    host_port: None,
                    build_args: BTreeMap::new(),
                    env_vars: Vec::new(),
                    deploy_username: None,
                    deploy_token: None,
                    registries: Vec::new(),
                    timeout_secs: Some(30),
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Dockerfile FROM rejection for {slug}, got {resp:?}"
        );
    }
    assert!(
        !invoked.exists(),
        "docker build must NOT run after Dockerfile FROM SSRF/interpolation rejection"
    );

    // 2. Multi-stage Dockerfile parser allows `FROM alpine:3.20 AS build` + `FROM build` + `FROM scratch`,
    //    local `ADD ./dist/$ARCH/app /app`, safe `RUN --mount=type=cache`, UTF-8 COPY flags without panic,
    //    rejects `# syntax=` / `# check=` / non-`\` `# escape=` / remote `ADD` / `RUN --mount=type=bind`,
    //    and extracts spliced `FR\nOM` + `COPY --from=`!
    let parsed = k8s_agent::git_deploy::docker_build::extract_dockerfile_from_images(
        "FROM --platform=linux/amd64 alpine:3.20 AS builder\nCOPY --from=0 /a /b\nCOPY --ééé /a /b\nADD ./dist/$ARCH/app /app\nRUN --mount=type=cache,target=/root/.cache echo ok\nFROM builder\nFROM scratch\n",
    )
    .unwrap();
    assert_eq!(parsed, vec!["alpine:3.20"]);

    for bad_df in [
        "# syntax=169.254.169.254:5000/evil\nFROM alpine:3.20\n",
        "# check=skip=all\nFROM alpine:3.20\n",
        "# escape=`\nFROM alpine:3.20\n",
        "FROM alpine:3.20\nADD http://127.0.0.1:9100/metrics /m\n",
        "FROM alpine:3.20\nADD [\"http://169.254.169.254/latest/meta-data/\", \"/m\"]\n",
        "FROM alpine:3.20\nADD git@github.com:org/repo.git /repo\n",
        "FROM alpine:3.20\nADD $REMOTE_URL /m\n",
        "FROM alpine:3.20\nADD h$P /tmp/m\n",
        "FROM alpine:3.20\nADD http:/$S /tmp/m\n",
        "FROM alpine:3.20\nRUN --mount=aééé echo ok\n",
        "FROM alpine:3.20\nRUN --mount=\"from=169.254.169.254:5000/qmnt,type=bind,source=/,target=/mnt\" ls\n",
        "FROM alpine:3.20\nRUN --mount=type=bind,\"from=169.254.169.254:5000/fieldq\",source=/,target=/mnt ls\n",
        "FROM alpine:3.20\nRUN --mount=type=bind,source=\"/a b\",from=169.254.169.254:5000/space,target=/mnt ls\n",
    ] {
        assert!(
            k8s_agent::git_deploy::docker_build::extract_dockerfile_from_images(bad_df).is_err(),
            "must reject Dockerfile: {bad_df}"
        );
    }

    let spliced = k8s_agent::git_deploy::docker_build::extract_dockerfile_from_images(
        "FROM \\\n\n169.254.169.254:5000/blankline\nFR\\\nOM 169.254.169.254:5000/spliced AS b\nCOPY --fr\\\nom=169.254.169.254:5000/evil /a /b\n",
    )
    .unwrap();
    for expected in [
        "169.254.169.254:5000/blankline",
        "169.254.169.254:5000/spliced",
        "169.254.169.254:5000/evil",
    ] {
        assert!(
            spliced.contains(&expected.to_owned()),
            "missing extracted image {expected} in {spliced:?}"
        );
    }

    // End-to-end SSRF rejection for COPY --from, # syntax=, spliced FR\OM, and ADD http:// BEFORE docker build runs!
    let (bare_copy_ssrf, _w3, _) = init_bare_git_repo(
        &repos_dir,
        "df-copy-ssrf",
        &[(
            "Dockerfile",
            "FROM alpine:3.20\nCOPY --from=169.254.169.254:5000/evil /a /b\n",
        )],
    );
    let (bare_syntax, _w4, _) = init_bare_git_repo(
        &repos_dir,
        "df-syntax",
        &[(
            "Dockerfile",
            "# syntax=169.254.169.254:5000/evil\nFROM alpine:3.20\n",
        )],
    );
    let (bare_spliced, _w5, _) = init_bare_git_repo(
        &repos_dir,
        "df-spliced",
        &[("Dockerfile", "FR\\\nOM 169.254.169.254:5000/evil\n")],
    );
    let (bare_add_url, _w6, _) = init_bare_git_repo(
        &repos_dir,
        "df-add-url",
        &[(
            "Dockerfile",
            "FROM alpine:3.20\nADD [\"http://169.254.169.254/latest/meta-data/\", \"/m\"]\n",
        )],
    );
    for (slug, repo) in [
        ("df-copy-ssrf", &bare_copy_ssrf),
        ("df-syntax", &bare_syntax),
        ("df-spliced", &bare_spliced),
        ("df-add-url", &bare_add_url),
    ] {
        let resp = disp
            .handle_command(
                32,
                AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                    release_id: Uuid::new_v4(),
                    slug: slug.to_owned(),
                    repo_url: repo.to_string_lossy().into_owned(),
                    branch: "main".to_owned(),
                    pinned_commit_sha: None,
                    build_kind: DeployBuildKind::Dockerfile,
                    dockerfile_path: Some("Dockerfile".to_owned()),
                    build_context_dir: Some(".".to_owned()),
                    compose_path: None,
                    allow_bind_mounts: false,
                    allow_privileged_ports: false,
                    allow_existing_volumes: false,
                    healthcheck_kind: common::HealthcheckKind::Http,
                    healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                    healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                    nginx_auto_proxy: false,
                    public_domain: None,
                    active_slot: None,
                    active_upstream_port: None,
                    memory_mb: None,
                    cpu_millicores: None,
                    docker_network: None,
                    volume_bindings: Vec::new(),
                    target_port: None,
                    host_port: None,
                    build_args: BTreeMap::new(),
                    env_vars: Vec::new(),
                    deploy_username: None,
                    deploy_token: None,
                    registries: Vec::new(),
                    timeout_secs: Some(30),
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Dockerfile directive/COPY --from rejection for {slug}, got {resp:?}"
        );
    }
    assert!(!invoked.exists());

    // 3. GitDeployRollback with replace_env=true & target_port=None preserves existing port bindings!
    let prev_tag = format!("{DEPLOY_IMAGE_PREFIX}port-app:111122223333");
    {
        let mut st = docker_state.lock().unwrap();
        st.images.push(prev_tag.clone());
        st.containers.push(FakeContainer {
            id: "cid_port".to_owned(),
            name: format!("{DEPLOY_IMAGE_PREFIX}port-app"),
            image: format!("{DEPLOY_IMAGE_PREFIX}port-app:999988887777"),
            running: true,
            env: vec!["OLD=1".to_owned()],
            host_config: json!({
                "PortBindings": { "8080/tcp": [{ "HostPort": "18080" }] }
            }),
        });
    }
    let rb = disp
        .handle_command(
            31,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "port-app".to_owned(),
                image_tag: prev_tag,
                env_vars: vec![DeployRuntimeEnvSecret {
                    key: "NEW_KEY".to_owned(),
                    value: SecretString::from("new_val".to_owned()),
                }],
                replace_env: true,
                target_port: None,
                host_port: None,
                allow_privileged_ports: false,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx,
        )
        .await;
    assert!(matches!(
        rb,
        AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::RolledBack
    ));
    let st = docker_state.lock().unwrap();
    let active = &st.containers[0];
    assert_eq!(active.env, vec!["NEW_KEY=new_val".to_owned()]);
    assert!(
        active.host_config["PortBindings"]["8080/tcp"][0]["HostPort"] == "18080",
        "rollback with replace_env=true and target_port=None must preserve PortBindings: {:?}",
        active.host_config
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_docker_build_and_compose_receive_writable_ephemeral_home_and_docker_config_even_without_registries()
 {
    let tmp = TempDirGuard::new("m5_git_docker_home");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let (bare_df, _w1, sha_df) = init_bare_git_repo(
        &repos_dir,
        "df-no-reg",
        &[("Dockerfile", "FROM alpine:3.20\nEXPOSE 8080\n")],
    );
    let (bare_comp, _w2, _sha_comp) = init_bare_git_repo(
        &repos_dir,
        "comp-no-reg",
        &[(
            "docker-compose.yml",
            "services:\n  web:\n    image: nginx:1.27\n",
        )],
    );

    let expected_tag = format!("{DEPLOY_IMAGE_PREFIX}df-no-reg:{}", &sha_df[..12]);
    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    docker_state
        .lock()
        .unwrap()
        .images
        .push(expected_tag.clone());

    let capture_file = tmp.path().join("docker_env_capture.txt");
    let shim_src = format!(
        r#"
use std::env;
use std::fs;
use std::path::PathBuf;
fn main() {{
    let mut lines = Vec::new();
    for key in ["DOCKER_CONFIG", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"] {{
        let val = env::var(key).unwrap_or_default();
        let writable = if val.is_empty() {{
            false
        }} else {{
            let probe = PathBuf::from(&val).join("probe.tmp");
            fs::write(&probe, "ok").is_ok()
        }};
        lines.push(format!("{{key}}={{val}}"));
        lines.push(format!("{{key}}_WRITABLE={{writable}}"));
    }}
    let dc = env::var("DOCKER_CONFIG").unwrap_or_default();
    let cfg_path = PathBuf::from(&dc).join("config.json");
    let has_cfg = !dc.is_empty() && cfg_path.is_file();
    lines.push(format!("HAS_CONFIG_JSON={{has_cfg}}"));
    if has_cfg {{
        let body = fs::read_to_string(&cfg_path).unwrap_or_default();
        lines.push(format!("CONFIG_JSON={{body}}"));
    }}
    fs::write(r"{}", lines.join("\n")).unwrap();
    println!("docker shim ok");
}}
"#,
        capture_file.display()
    );
    let docker_shim = compile_rust_shim(&bin_dir, "fake_docker_env_check", &shim_src);

    let docker_ops = DockerOps::connect_http_for_tests(
        &format!("http://{docker_addr}"),
        Duration::from_secs(10),
    )
    .unwrap();
    let cfg = agent_cfg_git_deploy(&apps_dir, true, "", &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        );
    let (tx, _rx) = mpsc::channel(4);

    let apps_dir_canon = fs::canonicalize(&apps_dir).unwrap();
    let assert_ephemeral_env = |label: &str,
                                expect_config_json: bool,
                                expected_auth: Option<&str>| {
        let raw = fs::read_to_string(&capture_file).unwrap();
        let kv: HashMap<&str, &str> = raw.lines().filter_map(|l| l.split_once('=')).collect();
        let mut seen_paths = Vec::new();
        for key in ["DOCKER_CONFIG", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"] {
            let val = kv.get(key).copied().unwrap_or("");
            assert!(
                !val.is_empty(),
                "{label}: {key} must be set inside apps_dir (got empty); dump:\n{raw}"
            );
            let writable_key = format!("{key}_WRITABLE");
            assert_eq!(
                kv.get(writable_key.as_str()).copied(),
                Some("true"),
                "{label}: {key}='{val}' must exist and be writable; dump:\n{raw}"
            );
            let p = PathBuf::from(val);
            assert!(
                p.starts_with(&apps_dir) || p.starts_with(&apps_dir_canon),
                "{label}: {key}='{val}' must be inside apps_dir '{}'",
                apps_dir.display()
            );
            assert!(
                !p.exists(),
                "{label}: ephemeral {key}='{val}' must be wiped on Drop after command exits"
            );
            seen_paths.push(p);
        }
        // All 4 subdirs must be distinct paths under the same ephemeral work root.
        let unique: std::collections::BTreeSet<_> = seen_paths.iter().collect();
        assert_eq!(
            unique.len(),
            4,
            "{label}: DOCKER_CONFIG/HOME/XDG_CONFIG_HOME/XDG_CACHE_HOME must be distinct subdirs: {seen_paths:?}"
        );
        assert_eq!(
            kv.get("HAS_CONFIG_JSON").copied(),
            Some(if expect_config_json { "true" } else { "false" }),
            "{label}: unexpected HAS_CONFIG_JSON; dump:\n{raw}"
        );
        if let Some(auth_sub) = expected_auth {
            let cfg_body = kv.get("CONFIG_JSON").copied().unwrap_or("");
            assert!(
                cfg_body.contains(auth_sub),
                "{label}: config.json must carry registry auth '{auth_sub}', got: {cfg_body}"
            );
        }
        let leftovers: Vec<_> = fs::read_dir(&apps_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(".deploy-docker-cfg-") || n.starts_with(".clone-")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "{label}: ephemeral dirs must be wiped on Drop, found: {leftovers:?}"
        );
    };

    // 1. Dockerfile build with empty registries -> writable DOCKER_CONFIG/HOME/XDG_* inside apps_dir.
    let resp_df = dispatcher
        .handle_command(
            40,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "df-no-reg".to_owned(),
                repo_url: bare_df.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Container,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: 2,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: Some(8080),
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            resp_df,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::Succeeded
        ),
        "expected Dockerfile build Succeeded, got {resp_df:?}"
    );
    assert_ephemeral_env("dockerfile-empty-registries", false, None);

    // 2. Compose deploy with empty registries -> writable DOCKER_CONFIG/HOME/XDG_* inside apps_dir.
    let resp_comp = dispatcher
        .handle_command(
            41,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "comp-no-reg".to_owned(),
                repo_url: bare_comp.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Compose,
                dockerfile_path: None,
                build_context_dir: None,
                compose_path: Some("docker-compose.yml".to_owned()),
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Http,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: None,
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            resp_comp,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::Succeeded
        ),
        "expected Compose deploy Succeeded, got {resp_comp:?}"
    );
    assert_ephemeral_env("compose-empty-registries", false, None);

    // 3. Compose deploy WITH registry auth -> config.json written inside same DOCKER_CONFIG + wiped on Drop.
    let reg_secret = synthetic_reg_secret_value();
    let expected_b64 = B64.encode(format!("bot:{reg_secret}").as_bytes());
    let resp_reg = dispatcher
        .handle_command(
            42,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "comp-no-reg".to_owned(),
                repo_url: bare_comp.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Compose,
                dockerfile_path: None,
                build_context_dir: None,
                compose_path: Some("docker-compose.yml".to_owned()),
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::Http,
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                target_port: None,
                host_port: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: vec![EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("bot".to_owned()),
                    secret: zeroize::Zeroizing::new(reg_secret),
                    tls_verify: true,
                }],
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;
    assert!(
        matches!(
            resp_reg,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::Succeeded
        ),
        "expected Compose with registry auth Succeeded, got {resp_reg:?}"
    );
    assert_ephemeral_env("compose-with-registry", true, Some(&expected_b64));
}
