//! Stage 6 Track 1 Wave 1A agent hardening 3-Class real-boundary regression tests (`crates/k8s-agent`).
//!
//! Covers SEC-P0-1, SEC-P0-3, SEC-P1-2, SEC-P1-3, SEC-P1-5, and SEC-P2-3 using real tempdirs,
//! ephemeral `rcgen` X.509 certs, real loopback HTTP Docker Engine server, and compiled Rust shims.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, ErrorCode, NginxCertHealthStatus,
    NginxVhostLayout, ReadHostFileChunkRequest, SystemdAction, ValidatedUnitName, generate_ca_cert,
};
#[cfg(feature = "test-support")]
use common::{
    ComposeActionKind, ComposeStackActionRequest, ContainerMountSpec, CreateContainerRequest,
    DeployBuildKind, DockerMountKind, DockerMountSpec, DockerPullPolicy, DockerRestartPolicy,
    DockerStackServiceSpec, DockerStackSpec, DockerStackVolumeSpec, GitDeployBuildRequest,
    RecreateContainerRequest, sha256_hex,
};
use k8s_agent::backup::BackupExecError;
use k8s_agent::backup::exec_transport::{ExecLocation, ExecSpec, run_captured_exec};
use k8s_agent::config::{AgentConfig, DeployBuildNetwork};
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::git_deploy::docker_build::{
    extract_dockerfile_from_images, extract_dockerfile_from_images_for_network,
};
use k8s_agent::git_deploy::git_clone::{build_git_config_env_entries, format_git_curlopt_resolve};
use k8s_agent::host_ops::{validate_systemd_unit_denylist_only, validate_systemd_unit_policy};
use k8s_agent::pty_session::{
    PtyCommandSpec, PtyOpenOpts, discover_descendant_pgids_in_proc_root, open_host_pty,
    parse_proc_stat_ppid_and_pgid,
};
#[cfg(feature = "test-support")]
use k8s_agent::sysops::nginx::inspect_ssl_cert_pem_path_in_roots;
use k8s_agent::sysops::nginx::{
    filter_nginx_test_stderr, inspect_ssl_cert_pem_path, parse_nginx_vhost_directives,
};
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs = dir.join(format!("{name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let out = dir.join(exe_name);
    fs::write(&rs, src).unwrap();
    let status = StdCommand::new("rustc")
        .arg(&rs)
        .arg("-o")
        .arg(&out)
        .status()
        .expect("rustc must be available to compile test shim");
    assert!(status.success(), "failed compiling shim {name}");
    out
}

fn base_agent_vars(root: &Path) -> Vec<(&'static str, String)> {
    let tok = format!("{}{}_s6tok", concat!("k8sa", "_"), Uuid::new_v4());
    vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN", tok),
        ("AGENT_HOSTNAME", "edge-s6-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
        (
            "AGENT_COMPOSE_STACKS_DIR",
            root.join("stacks").to_string_lossy().into_owned(),
        ),
        (
            "AGENT_DEPLOY_APPS_DIR",
            root.join("apps").to_string_lossy().into_owned(),
        ),
    ]
}

// ---------------------------------------------------------------------------
// SEC-P0-1: Cert Inspect Root Jail + Symlink Escape + `nginx -t` Filter
// ---------------------------------------------------------------------------

#[test]
fn sec_p0_1_cert_inspect_enforces_root_jail_zero_oracle_and_certbot_archive_symlinks() {
    let tmp = TempDirGuard::new("s6_p0_1_cert");
    let live_dir = tmp.path().join("live").join("app");
    let archive_dir = tmp.path().join("archive").join("app");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&live_dir).unwrap();
    fs::create_dir_all(&archive_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let ca = generate_ca_cert("tls.example.com", 60).unwrap();
    let archive_cert = archive_dir.join("fullchain1.pem");
    let outside_cert = outside_dir.join("stolen.pem");
    let live_direct_cert = live_dir.join("direct.pem");
    fs::write(&archive_cert, &ca.cert_pem).unwrap();
    fs::write(&outside_cert, &ca.cert_pem).unwrap();
    fs::write(&live_direct_cert, &ca.cert_pem).unwrap();

    // Class 2: Default production entrypoint returns uniform Invalid for ALL paths outside
    // ALLOWED_NGINX_CERT_INSPECT_ROOTS — existing file, missing file, traversal, /etc/shadow.
    for probe in [
        live_direct_cert.to_string_lossy().into_owned(),
        outside_cert.to_string_lossy().into_owned(),
        tmp.path()
            .join("does_not_exist.pem")
            .to_string_lossy()
            .into_owned(),
        "/etc/shadow".to_owned(),
        "/etc/nonexistent_probe_xyz".to_owned(),
        "/etc/letsencrypt/live/../../etc/shadow".to_owned(),
    ] {
        let dto = inspect_ssl_cert_pem_path(&probe, Utc::now());
        assert_eq!(
            dto.status,
            NginxCertHealthStatus::Invalid,
            "zero-oracle check failed for {probe}"
        );
        assert!(dto.subject.is_none());
    }

    #[cfg(feature = "test-support")]
    {
        let lex_roots = [tmp.path().join("live")];
        let canon_roots = [tmp.path().join("live"), tmp.path().join("archive")];
        let lex_refs: Vec<&Path> = lex_roots.iter().map(PathBuf::as_path).collect();
        let canon_refs: Vec<&Path> = canon_roots.iter().map(PathBuf::as_path).collect();

        // Direct cert inside live root passes.
        let ok = inspect_ssl_cert_pem_path_in_roots(
            &live_direct_cert.to_string_lossy(),
            Utc::now(),
            &lex_refs,
            &canon_refs,
        );
        assert_eq!(ok.status, NginxCertHealthStatus::Ok);
        assert!(ok.subject.as_deref().unwrap().contains("tls.example.com"));

        // Traversal inside lexical check rejected as uniform Invalid.
        let trav = format!("{}/../outside/stolen.pem", live_dir.display());
        let trav_dto =
            inspect_ssl_cert_pem_path_in_roots(&trav, Utc::now(), &lex_refs, &canon_refs);
        assert_eq!(trav_dto.status, NginxCertHealthStatus::Invalid);

        // Unix symlink tests: Certbot live->archive allowed; live->outside rejected as uniform Invalid!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_link_ok = live_dir.join("fullchain.pem");
            symlink(&archive_cert, &live_link_ok).unwrap();
            let linked_ok = inspect_ssl_cert_pem_path_in_roots(
                &live_link_ok.to_string_lossy(),
                Utc::now(),
                &lex_refs,
                &canon_refs,
            );
            assert_eq!(linked_ok.status, NginxCertHealthStatus::Ok);

            let live_link_escape = live_dir.join("escape.pem");
            symlink(&outside_cert, &live_link_escape).unwrap();
            let escaped = inspect_ssl_cert_pem_path_in_roots(
                &live_link_escape.to_string_lossy(),
                Utc::now(),
                &lex_refs,
                &canon_refs,
            );
            assert_eq!(escaped.status, NginxCertHealthStatus::Invalid);
            assert!(escaped.subject.is_none());
        }
    }
}

#[test]
fn sec_p0_1_filter_nginx_test_stderr_drops_non_vhost_file_lines() {
    let staged = Path::new("/etc/nginx/sites-available/app.conf");
    let enabled = Path::new("/etc/nginx/sites-enabled/app.conf");
    let raw = "\
nginx: [emerg] unknown directive \"root:x:0:0:root\" in /etc/shadow:1
nginx: [emerg] duplicate server_name in /etc/nginx/sites-available/other-tenant.conf:4
nginx: [emerg] invalid parameter in /etc/nginx/sites-available/app.conf:7
nginx: [warn] conflicting server name in /etc/nginx/sites-enabled/app.conf:2
nginx: configuration file /etc/nginx/nginx.conf test failed
";
    let filtered = filter_nginx_test_stderr(raw, staged, Some(enabled));
    assert!(filtered.contains("sites-available/app.conf:7"));
    assert!(filtered.contains("sites-enabled/app.conf:2"));
    assert!(filtered.contains("nginx: configuration file /etc/nginx/nginx.conf test failed"));
    assert!(!filtered.contains("/etc/shadow"));
    assert!(!filtered.contains("other-tenant.conf"));

    let only_leaks = "nginx: [emerg] secret line in /etc/shadow:1\n";
    let redacted = filter_nginx_test_stderr(only_leaks, staged, None);
    assert!(!redacted.contains("/etc/shadow"));
    assert!(redacted.contains("redacted"));

    // Mid-word `#` must NOT be treated as a comment boundary by nginx_parse metadata extraction.
    let mid_hash_vhost = "\
server {
    listen 443 ssl;
    server_name app.example.com;
    add_header X-Tag v1# ; ssl_certificate /etc/nginx/ssl/app.pem;
}
";
    let meta = parse_nginx_vhost_directives(mid_hash_vhost);
    assert_eq!(
        meta.ssl_cert_paths,
        vec!["/etc/nginx/ssl/app.pem".to_owned()],
        "mid-word '#' must not swallow subsequent ssl_certificate directive"
    );
}

#[tokio::test]
async fn sec_p0_1_dispatcher_rejects_malicious_nginx_vhost_before_staging() {
    let tmp = TempDirGuard::new("s6_p0_1_disp");
    let nginx_dir = tmp.path().join("nginx");
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();

    let mut vars = base_agent_vars(tmp.path());
    vars.push(("AGENT_ENABLE_SYSOPS", "true".to_owned()));
    vars.push((
        "AGENT_SYSOPS_NGINX_DIR",
        nginx_dir.to_string_lossy().into_owned(),
    ));
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let resp = disp
        .handle_command(
            1,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "evil.conf".to_owned(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "server { listen 80; include /etc/shadow; }\n".to_owned(),
                enabled: true,
                expected_sha256: None,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        resp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    assert!(!nginx_dir.join("sites-available/evil.conf").exists());
}

// ---------------------------------------------------------------------------
// SEC-P0-3: BuildKit Guard, Build Network Config, Docker Build Args, Git DNS Pin
// ---------------------------------------------------------------------------

#[test]
fn sec_p0_3_deploy_build_network_config_and_dockerfile_guard_fail_closed() {
    let tmp = TempDirGuard::new("s6_p0_3_cfg");

    // Default -> DeployBuildNetwork::None
    let cfg_def = AgentConfig::from_vars(base_agent_vars(tmp.path())).unwrap();
    assert_eq!(cfg_def.git_deploy.build_network, DeployBuildNetwork::None);

    // Explicit "default" -> DeployBuildNetwork::Default
    let mut vars_default = base_agent_vars(tmp.path());
    vars_default.push(("AGENT_DEPLOY_BUILD_NETWORK", "default".to_owned()));
    let cfg_bridge = AgentConfig::from_vars(vars_default).unwrap();
    assert_eq!(
        cfg_bridge.git_deploy.build_network,
        DeployBuildNetwork::Default
    );

    // Invalid "host" -> fail-fast startup error!
    let mut vars_host = base_agent_vars(tmp.path());
    vars_host.push(("AGENT_DEPLOY_BUILD_NETWORK", "host".to_owned()));
    assert!(AgentConfig::from_vars(vars_host).is_err());

    // Valid hardened Dockerfile passes under default BuildNetwork::None
    let ok_df_none = "\
# escape=\\
FROM alpine:3.20 AS builder
RUN --network=none --security=sandbox --mount=type=cache,target=/root/.cache echo build
RUN --mount=type=tmpfs,target=/tmp/work echo ok
ARG APP_ENV=prod
ENV LOG_LEVEL=info
";
    assert_eq!(
        extract_dockerfile_from_images(ok_df_none).unwrap(),
        vec!["alpine:3.20"]
    );

    // P1: RUN --network=default MUST be rejected under DeployBuildNetwork::None (cannot override --network=none),
    //     and allowed ONLY when agent is explicitly configured with DeployBuildNetwork::Default!
    let df_net_default = "FROM alpine:3.20\nRUN --network=default echo fetch\n";
    assert!(
        extract_dockerfile_from_images(df_net_default).is_err(),
        "RUN --network=default must be rejected when build_network=none"
    );
    assert!(
        extract_dockerfile_from_images_for_network(df_net_default, DeployBuildNetwork::None)
            .is_err()
    );
    assert_eq!(
        extract_dockerfile_from_images_for_network(df_net_default, DeployBuildNetwork::Default)
            .unwrap(),
        vec!["alpine:3.20"]
    );
    assert!(
        extract_dockerfile_from_images_for_network(
            "FROM alpine:3.20\nRUN --network=host id\n",
            DeployBuildNetwork::Default,
        )
        .is_err(),
        "RUN --network=host must remain rejected even under build_network=default"
    );

    // All adversarial BuildKit / ONBUILD / proxy-env Dockerfiles rejected fail-closed
    for bad in [
        "# syntax=docker/dockerfile:1\nFROM alpine:3.20\n",
        "# check=error=true\nFROM alpine:3.20\n",
        "FROM alpine:3.20\nONBUILD RUN --network=host id\n",
        "FROM alpine:3.20\nONBUILD ADD http://169.254.169.254/latest/meta-data/ /tmp/m\n",
        "FROM alpine:3.20\nONBUILD ENV HTTP_PROXY=http://127.0.0.1:9999\n",
        "FROM alpine:3.20\nRUN --network=host id\n",
        "FROM alpine:3.20\nRUN --network=$NET id\n",
        "FROM alpine:3.20\nRUN --security=insecure id\n",
        "FROM alpine:3.20\nRUN --security=$SEC id\n",
        "FROM alpine:3.20\nRUN --mount=target=/mnt ls\n",
        "FROM alpine:3.20\nRUN --mount=type=bind,source=.,target=/mnt ls\n",
        "FROM alpine:3.20\nRUN --mount=type=ssh git ls-remote\n",
        "FROM alpine:3.20\nRUN --mount=type=secret,id=aws cat /run/secrets/aws\n",
        "FROM alpine:3.20\nRUN --mount=type=cache,from=alpine:3.20,target=/c ls\n",
        "FROM alpine:3.20\nRUN --mount=type=cache,target=/c/$VAR ls\n",
        "FROM alpine:3.20\nRUN --device=/dev/kmsg id\n",
        "FROM alpine:3.20\nARG HTTP_PROXY=http://127.0.0.1:9999\n",
        "FROM alpine:3.20\nARG https_proxy\n",
        "FROM alpine:3.20\nENV NO_PROXY *\n",
        "FROM alpine:3.20\nENV A=1 all_proxy=socks5://evil\n",
    ] {
        assert!(
            extract_dockerfile_from_images(bad).is_err(),
            "Dockerfile must be rejected fail-closed: {bad}"
        );
    }
}

#[test]
fn sec_p0_3_git_dns_pinning_and_config_index_zero_contract() {
    let addrs: Vec<IpAddr> = vec![
        "93.184.216.34".parse().unwrap(),
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
    ];
    let pin = format_git_curlopt_resolve("github.com", 443, &addrs);
    assert_eq!(
        pin,
        "github.com:443:93.184.216.34,[2606:2800:220:1:248:1893:25c8:1946]"
    );
    assert!(
        !pin.starts_with('+'),
        "curloptResolve must omit '+' so libcurl pins DNS permanently for the process lifetime"
    );

    // With deploy_token: GIT_CONFIG_KEY_0 / GIT_CONFIG_VALUE_0 MUST remain extraHeader!
    let tok = SecretString::from(format!("{}_pin_tok", concat!("synth_", "pat")));
    let entries = build_git_config_env_entries(
        Some("https://github.com/"),
        Some(&pin),
        Some("ci-bot"),
        Some(&tok),
    );
    let map: HashMap<String, String> = entries
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
    assert_eq!(map.get("GIT_CONFIG_COUNT").map(String::as_str), Some("3"));
    assert_eq!(
        map.get("GIT_CONFIG_KEY_0").map(String::as_str),
        Some("http.https://github.com/.extraHeader")
    );
    assert!(
        map.get("GIT_CONFIG_VALUE_0")
            .unwrap()
            .starts_with("Authorization: Basic ")
    );
    assert_eq!(
        map.get("GIT_CONFIG_KEY_1").map(String::as_str),
        Some("http.curloptResolve")
    );
    assert_eq!(
        map.get("GIT_CONFIG_VALUE_1").map(String::as_str),
        Some(pin.as_str())
    );
    assert_eq!(
        map.get("GIT_CONFIG_KEY_2").map(String::as_str),
        Some("http.followRedirects")
    );
    assert_eq!(
        map.get("GIT_CONFIG_VALUE_2").map(String::as_str),
        Some("false")
    );

    // Without deploy_token: index 0 is curloptResolve, index 1 is followRedirects.
    let no_tok = build_git_config_env_entries(Some("https://github.com/"), Some(&pin), None, None);
    let map2: HashMap<String, String> = no_tok
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
    assert_eq!(map2.get("GIT_CONFIG_COUNT").map(String::as_str), Some("2"));
    assert_eq!(
        map2.get("GIT_CONFIG_KEY_0").map(String::as_str),
        Some("http.curloptResolve")
    );
    assert_eq!(
        map2.get("GIT_CONFIG_KEY_1").map(String::as_str),
        Some("http.followRedirects")
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn sec_p0_3_docker_build_passes_network_isolation_blackhole_hosts_and_clean_env() {
    let tmp = TempDirGuard::new("s6_p0_3_build");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&repos_dir).unwrap();
    let repo_dir = repos_dir.join("app");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("Dockerfile"),
        "FROM alpine:3.20\nRUN --network=none echo hi\n",
    )
    .unwrap();

    // Fake git shim that copies our fixture repo into target clone path and returns a 40-hex SHA.
    let sha = "a".repeat(40);
    let git_shim_src = format!(
        r#"
use std::fs;
use std::path::Path;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "rev-parse") {{
        println!("{sha}");
        return;
    }}
    if let Some(dest) = args.last() {{
        let d = Path::new(dest);
        fs::create_dir_all(d).unwrap();
        fs::copy(r"{df}", d.join("Dockerfile")).unwrap();
    }}
}}
"#,
        df = repo_dir.join("Dockerfile").display()
    );
    let fake_git = compile_rust_shim(tmp.path(), "fake_git_s6", &git_shim_src);

    // Fake docker shim that records argv + env and fails build (so we don't need a swap container).
    let record_file = tmp.path().join("docker_build_record.txt");
    let docker_shim_src = format!(
        r#"
use std::fs;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = format!("ARGS={{}}\n", args.join(" "));
    for (k, v) in std::env::vars() {{
        out.push_str(&format!("ENV:{{k}}={{v}}\n"));
    }}
    fs::write(r"{rec}", out).unwrap();
    std::process::exit(1);
}}
"#,
        rec = record_file.display()
    );
    let fake_docker = compile_rust_shim(tmp.path(), "fake_docker_s6", &docker_shim_src);

    let mut vars = base_agent_vars(tmp.path());
    vars.push(("AGENT_ENABLE_GIT_DEPLOY", "true".to_owned()));
    vars.push((
        "AGENT_DEPLOY_GIT_BIN",
        fake_git.to_string_lossy().into_owned(),
    ));
    vars.push((
        "AGENT_DEPLOY_DOCKER_BIN",
        fake_docker.to_string_lossy().into_owned(),
    ));
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let resp = disp
        .handle_command(
            1,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "demo-app".to_owned(),
                repo_url: "https://github.com/org/repo.git".to_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                target_port: Some(3000),
                host_port: Some(13000),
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
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;
    assert!(matches!(resp, AgentResponse::GitDeployResult(_)));

    let recorded = fs::read_to_string(&record_file).unwrap();
    assert!(
        recorded.contains("--network=none"),
        "missing --network=none: {recorded}"
    );
    assert!(recorded.contains("--add-host=host.docker.internal:0.0.0.0"));
    assert!(recorded.contains("--add-host=metadata.google.internal:0.0.0.0"));
    assert!(!recorded.contains("--security-opt"));
    assert!(recorded.contains("ENV:DOCKER_BUILDKIT=1"));
    assert!(recorded.contains("ENV:BUILDKIT_PROGRESS=plain"));
    assert!(!recorded.contains("ENV:CARGO_PKG_NAME="));

    // SEC-P0-3 / Stage 6 A3: GitDeployRollbackRequest::validate() enforces host_port >= 1024 fail-closed when allow_privileged_ports=false.
    let rb_resp = disp
        .handle_command(
            2,
            AgentCommand::GitDeployRollback(Box::new(common::GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "demo-app".to_owned(),
                image_tag: "k8sagents-app-demo-app:aaaaaaaaaaaa".to_owned(),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: Some(80),
                host_port: Some(80),
                allow_privileged_ports: false,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            mpsc::channel(4).0,
        )
        .await;
    match rb_resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InvalidInput);
            assert!(
                message.contains("allow_privileged_ports"),
                "expected allow_privileged_ports rejection in rollback validation, got {message}"
            );
        }
        other => panic!("expected InvalidInput Error for privileged rollback port, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// SEC-P1-2: Unified Named Volume Policy Across Create, Stack Deploy, Compose CLI
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[derive(Default)]
struct FakeDockerVolState {
    volumes: HashMap<String, Value>,
    containers: HashMap<String, Value>,
    created_containers: usize,
    renamed_containers: usize,
}

#[cfg(feature = "test-support")]
async fn spawn_volume_policy_docker() -> (std::net::SocketAddr, Arc<Mutex<FakeDockerVolState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(FakeDockerVolState::default()));
    let st_bg = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&st_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req_str.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                    let path = raw_path
                        .trim_start_matches('/')
                        .split_once('/')
                        .and_then(|(first, rest)| first.starts_with("v1.").then_some(rest))
                        .unwrap_or_else(|| raw_path.trim_start_matches('/'));

                    let (status, body) = match (method, path) {
                        ("GET", p) if p.starts_with("volumes/") => {
                            let name = p.strip_prefix("volumes/").unwrap_or("");
                            let guard = st.lock().unwrap();
                            if let Some(v) = guard.volumes.get(name) {
                                ("200 OK", v.to_string())
                            } else {
                                (
                                    "404 Not Found",
                                    json!({"message": format!("no such volume {name}")}).to_string(),
                                )
                            }
                        }
                        ("GET", "volumes") => (
                            "200 OK",
                            json!({"Volumes": [], "Warnings": []}).to_string(),
                        ),
                        ("POST", "volumes/create") => (
                            "201 Created",
                            json!({"Name": "created", "Driver": "local", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {}}).to_string(),
                        ),
                        ("GET", p) if p.starts_with("images/") && p.ends_with("/json") => (
                            "200 OK",
                            json!({"Id": "sha256:1111", "RepoTags": ["nginx:1.27"]}).to_string(),
                        ),
                        ("GET", "containers/json") => ("200 OK", "[]".to_owned()),
                        ("POST", "containers/create") => {
                            st.lock().unwrap().created_containers += 1;
                            ("201 Created", json!({"Id": "cid1234567890", "Warnings": []}).to_string())
                        }
                        ("POST", p) if p.starts_with("containers/") && p.ends_with("/rename") => {
                            st.lock().unwrap().renamed_containers += 1;
                            ("204 No Content", String::new())
                        }
                        ("POST", p) if p.starts_with("containers/") && p.ends_with("/stop") => {
                            ("204 No Content", String::new())
                        }
                        ("DELETE", p) if p.starts_with("containers/") => {
                            ("204 No Content", String::new())
                        }
                        ("POST", p) if p.starts_with("containers/") && p.ends_with("/start") => {
                            ("204 No Content", String::new())
                        }
                        ("GET", p) if p.starts_with("containers/") && p.ends_with("/json") => {
                            let cname = p
                                .strip_prefix("containers/")
                                .and_then(|s| s.strip_suffix("/json"))
                                .unwrap_or("");
                            let guard = st.lock().unwrap();
                            if let Some(c) = guard.containers.get(cname) {
                                ("200 OK", c.to_string())
                            } else {
                                (
                                    "200 OK",
                                    json!({"Id": "cid1234567890", "Name": "/c1", "State": {"Status": "running", "Running": true}}).to_string(),
                                )
                            }
                        }
                        ("GET", "networks") => ("200 OK", "[]".to_owned()),
                        _ => ("404 Not Found", json!({"message": "not found"}).to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    (addr, state)
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn sec_p1_2_named_volume_policy_enforced_across_create_stack_and_compose() {
    let tmp = TempDirGuard::new("s6_p1_2_vols");
    let (addr, state) = spawn_volume_policy_docker().await;
    {
        let mut g = state.lock().unwrap();
        g.volumes.insert(
            "existing_clean".to_owned(),
            json!({"Name": "existing_clean", "Driver": "local", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            "evil_bind".to_owned(),
            json!({"Name": "evil_bind", "Driver": "local", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {"type": "none", "o": "bind", "device": "/etc"}}),
        );
        g.volumes.insert(
            "evil_nfs".to_owned(),
            json!({"Name": "evil_nfs", "Driver": "nfs", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            "mystack_owned".to_owned(),
            json!({
                "Name": "mystack_owned",
                "Driver": "local",
                "Mountpoint": "/v",
                "Labels": {"com.k8sagents.managed": "true", "com.k8sagents.stack": "mystack"},
                "Scope": "local",
                "Options": {}
            }),
        );
        g.volumes.insert(
            "compstack_data".to_owned(),
            json!({
                "Name": "compstack_data",
                "Driver": "local",
                "Mountpoint": "/v",
                "Labels": {"com.docker.compose.project": "compstack"},
                "Scope": "local",
                "Options": {}
            }),
        );
    }

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let fake_docker_bin = compile_rust_shim(
        tmp.path(),
        "fake_compose_s6",
        "fn main() { println!(\"compose ok\"); }",
    );
    let cfg = AgentConfig::from_vars(base_agent_vars(tmp.path())).unwrap();
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker)
        .with_docker_compose_bin_override(fake_docker_bin.to_string_lossy().into_owned());
    let (tx, _rx) = mpsc::channel(8);

    let mk_create = |vol: &str, allow_existing: bool| {
        AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
            name: "c1".to_owned(),
            image: "nginx:1.27".to_owned(),
            pull_policy: DockerPullPolicy::Never,
            restart_policy: DockerRestartPolicy::No,
            restart_max_retries: None,
            env: Vec::new(),
            ports: Vec::new(),
            mounts: vec![ContainerMountSpec {
                kind: DockerMountKind::Volume,
                source: vol.to_owned(),
                target: "/data".to_owned(),
                read_only: false,
            }],
            allow_bind_mounts: false,
            allow_existing_volumes: allow_existing,
            allow_privileged_ports: false,
            network: None,
            extra_networks: Vec::new(),
            cmd: Vec::new(),
            entrypoint: Vec::new(),
            working_dir: None,
            hostname: None,
            labels: BTreeMap::new(),
            memory_limit_bytes: None,
            nano_cpus: None,
            start: true,
            registry: None,
        }))
    };

    // 1. CreateContainer: 404 fresh -> OK; existing unlabeled w/ false -> Forbidden; w/ true -> OK;
    //    evil_bind / evil_nfs -> Forbidden EVEN w/ allow_existing_volumes=true!
    assert!(matches!(
        disp.handle_command(1, mk_create("brand_new_vol", false), tx.clone())
            .await,
        AgentResponse::ContainerCreated(_)
    ));
    assert!(matches!(
        disp.handle_command(2, mk_create("existing_clean", false), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        disp.handle_command(3, mk_create("existing_clean", true), tx.clone())
            .await,
        AgentResponse::ContainerCreated(_)
    ));
    for evil in ["evil_bind", "evil_nfs"] {
        assert!(matches!(
            disp.handle_command(4, mk_create(evil, true), tx.clone())
                .await,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
    }

    // 2. DeployDockerStack: foreign existing volume rejected w/ false; own stack-labeled volume allowed w/ false.
    let mk_stack = |vol: &str, external: bool, allow_existing: bool| {
        let mut spec = DockerStackSpec::default();
        spec.volumes.insert(
            vol.to_owned(),
            DockerStackVolumeSpec {
                driver: None,
                driver_opts: BTreeMap::new(),
                external,
                labels: BTreeMap::new(),
            },
        );
        spec.services.insert(
            "web".to_owned(),
            DockerStackServiceSpec {
                image: "nginx:1.27".to_owned(),
                replicas: 1,
                command: Vec::new(),
                environment: BTreeMap::new(),
                ports: Vec::new(),
                volumes: vec![DockerMountSpec {
                    kind: DockerMountKind::Volume,
                    source: vol.to_owned(),
                    target: "/data".to_owned(),
                    read_only: false,
                }],
                networks: Vec::new(),
                restart_policy: None,
                labels: BTreeMap::new(),
                memory_limit_bytes: None,
                nano_cpus: None,
            },
        );
        let sha = sha256_hex(&serde_json::to_vec(&spec).unwrap());
        AgentCommand::DeployDockerStack {
            stack_name: "mystack".to_owned(),
            spec_sha256: sha,
            spec,
            registries: Vec::new(),
            allow_existing_volumes: allow_existing,
            allow_privileged_ports: false,
        }
    };
    assert!(matches!(
        disp.handle_command(5, mk_stack("existing_clean", true, false), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        disp.handle_command(6, mk_stack("owned", false, false), tx.clone())
            .await,
        AgentResponse::DockerStackDeployed(_)
    ));
    assert!(matches!(
        disp.handle_command(7, mk_stack("evil_bind", true, true), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 2b. Stage 7 P1: DeployDockerStack exposing privileged host port (< 1024) fails closed
    //     Forbidden when allow_privileged_ports=false, and succeeds when allow_privileged_ports=true.
    let mk_priv_stack = |allow_priv: bool| {
        let mut spec = DockerStackSpec::default();
        spec.services.insert(
            "edge".to_owned(),
            DockerStackServiceSpec {
                image: "nginx:1.27".to_owned(),
                replicas: 1,
                command: Vec::new(),
                environment: BTreeMap::new(),
                ports: vec![common::DockerPortPublishSpec {
                    host_ip: Some("0.0.0.0".to_owned()),
                    host_port: Some(80),
                    container_port: 8080,
                    protocol: "tcp".to_owned(),
                }],
                volumes: Vec::new(),
                networks: Vec::new(),
                restart_policy: None,
                labels: BTreeMap::new(),
                memory_limit_bytes: None,
                nano_cpus: None,
            },
        );
        let sha = sha256_hex(&serde_json::to_vec(&spec).unwrap());
        AgentCommand::DeployDockerStack {
            stack_name: "privstack".to_owned(),
            spec_sha256: sha,
            spec,
            registries: Vec::new(),
            allow_existing_volumes: false,
            allow_privileged_ports: allow_priv,
        }
    };
    assert!(matches!(
        disp.handle_command(8, mk_priv_stack(false), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        disp.handle_command(9, mk_priv_stack(true), tx.clone())
            .await,
        AgentResponse::DockerStackDeployed(_)
    ));

    // 3. ComposeStackAction:
    //    (a) Docker unavailable + named volume -> fail-closed Forbidden!
    let disp_no_docker = AgentDispatcher::from_config(&cfg)
        .with_docker_compose_bin_override(fake_docker_bin.to_string_lossy().into_owned());
    let yaml_ext = "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - existing_clean:/data\nvolumes:\n  existing_clean:\n    external: true\n";
    let mk_compose = |stack: &str, yaml: &str, allow_existing: bool| {
        AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
            stack_name: stack.to_owned(),
            action: ComposeActionKind::Up,
            compose_yaml: Some(yaml.to_owned()),
            env_dotenv: None,
            clear_env: false,
            remove_volumes: false,
            remove_files: false,
            allow_existing_volumes: allow_existing,
            service: None,
            tail_lines: None,
            registries: Vec::new(),
        }))
    };
    assert!(matches!(
        disp_no_docker
            .handle_command(8, mk_compose("compstack", yaml_ext, true), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    //    (b) With real Docker: unlabeled external volume rejected w/ false, allowed w/ true;
    //        stack-owned compose volume allowed w/ false; evil_nfs rejected even w/ true!
    assert!(matches!(
        disp.handle_command(9, mk_compose("compstack", yaml_ext, false), tx.clone())
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        disp.handle_command(10, mk_compose("compstack", yaml_ext, true), tx.clone())
            .await,
        AgentResponse::ComposeStackResult(_)
    ));
    let yaml_owned = "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - data:/data\nvolumes:\n  data:\n";
    assert!(matches!(
        disp.handle_command(11, mk_compose("compstack", yaml_owned, false), tx.clone())
            .await,
        AgentResponse::ComposeStackResult(_)
    ));
    let yaml_nfs = "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - evil_nfs:/data\nvolumes:\n  evil_nfs:\n    external: true\n";
    assert!(matches!(
        disp.handle_command(12, mk_compose("compstack", yaml_nfs, true), tx)
            .await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// SEC-P1-3: PTY & Backup Exec `.env_clear()` + Safe PGID Reaping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_p1_3_pty_and_backup_exec_clear_parent_env_and_reap_on_timeout() {
    let tmp = TempDirGuard::new("s6_p1_3_env");
    let env_shim_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("sleep") {
        std::thread::sleep(std::time::Duration::from_secs(30));
        return;
    }
    for (k, v) in std::env::vars() {
        println!("{k}={v}");
    }
}
"#;
    let shim = compile_rust_shim(tmp.path(), "env_dump_shim", env_shim_src);

    // 1. Host PTY env isolation: CARGO_PKG_NAME / CARGO_MANIFEST_DIR must be stripped,
    //    while TERM=xterm-256color, COLUMNS, LINES, PATH are present!
    let (tx, mut rx) = mpsc::channel(32);
    let streams = StreamRegistry::standalone();
    let spec = PtyCommandSpec {
        program: shim.to_string_lossy().into_owned(),
        args: Vec::new(),
    };
    let resp = open_host_pty(
        42,
        PtyOpenOpts {
            host_shell_enabled: true,
            cols: 100,
            rows: 30,
            max_duration: Duration::from_secs(5),
            cmd_override: Some(&spec),
        },
        tx,
        &streams,
    )
    .await;
    assert!(matches!(
        resp,
        AgentResponse::StreamOpened { stream_id: 42 }
    ));

    let mut pty_stdout = String::new();
    while let Some(frame) = rx.recv().await {
        if frame.kind == common::FrameKind::StreamClose {
            break;
        }
        if frame.kind == common::FrameKind::StreamData
            && let Ok(common::TerminalStreamFrame::Stdout { data_b64 }) =
                serde_json::from_slice::<common::TerminalStreamFrame>(&frame.payload)
        {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data_b64)
                .unwrap();
            pty_stdout.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(
        pty_stdout.contains("TERM=xterm-256color"),
        "pty_stdout: {pty_stdout}"
    );
    assert!(pty_stdout.contains("COLUMNS=100"));
    assert!(pty_stdout.contains("LINES=30"));
    assert!(pty_stdout.contains("PATH=") || pty_stdout.contains("Path="));
    assert!(!pty_stdout.contains("CARGO_PKG_NAME="));
    assert!(!pty_stdout.contains("CARGO_MANIFEST_DIR="));

    // 2. Host PTY timeout reap terminates cleanly without hanging.
    let (tx_t, mut rx_t) = mpsc::channel(16);
    let sleep_spec = PtyCommandSpec {
        program: shim.to_string_lossy().into_owned(),
        args: vec!["sleep".to_owned()],
    };
    let resp_t = open_host_pty(
        43,
        PtyOpenOpts {
            host_shell_enabled: true,
            cols: 80,
            rows: 24,
            max_duration: Duration::from_millis(150),
            cmd_override: Some(&sleep_spec),
        },
        tx_t,
        &streams,
    )
    .await;
    assert!(matches!(
        resp_t,
        AgentResponse::StreamOpened { stream_id: 43 }
    ));
    let closed = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(frame) = rx_t.recv().await {
            if frame.kind == common::FrameKind::StreamClose {
                return true;
            }
        }
        false
    })
    .await
    .expect("PTY timeout must reap child promptly");
    assert!(closed);

    // 3. Backup exec_transport env isolation + timeout reap.
    let out = run_captured_exec(
        ExecSpec {
            location: ExecLocation::Host,
            program: shim.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: vec![("BACKUP_EXPLICIT_VAR".to_owned(), "ok_val".to_owned())],
        },
        None,
        None,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let exec_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(exec_stdout.contains("BACKUP_EXPLICIT_VAR=ok_val"));
    assert!(!exec_stdout.contains("CARGO_PKG_NAME="));
    assert!(!exec_stdout.contains("CARGO_MANIFEST_DIR="));

    let err = run_captured_exec(
        ExecSpec {
            location: ExecLocation::Host,
            program: shim.to_string_lossy().into_owned(),
            args: vec!["sleep".to_owned()],
            env: Vec::new(),
        },
        None,
        None,
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BackupExecError::Timeout(_)));
}

// ---------------------------------------------------------------------------
// SEC-P1-5: Fail-Closed Empty `AGENT_ALLOWED_SYSTEMD_UNITS` & Unified Denylist
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_p1_5_empty_systemd_allowlist_fails_closed_while_readonly_survives() {
    for unit_str in [
        "nginx.service",
        "docker.service",
        "containerd.service",
        "postgresql.service",
    ] {
        let u = ValidatedUnitName::parse(unit_str).unwrap();
        // Mutations MUST fail closed when AGENT_ALLOWED_SYSTEMD_UNITS is empty!
        let err = validate_systemd_unit_policy(&u, &[]).unwrap_err();
        assert_eq!(err.0, ErrorCode::Forbidden);
        // Read-only denylist check permits these units!
        assert!(validate_systemd_unit_denylist_only(&u).is_ok());
    }

    // Security/OS/firewall daemons are permanently denied even for read-only & even if allowlisted.
    for perm_denied in [
        "k8s-control-plane.service",
        "ufw.service",
        "firewalld.service",
        "nftables.service",
        "fail2ban.service",
        "auditd.service",
        "apparmor.service",
        "dbus-broker.service",
        "sshd-keygen.service",
    ] {
        let u = ValidatedUnitName::parse(perm_denied).unwrap();
        assert_eq!(
            validate_systemd_unit_denylist_only(&u).unwrap_err().0,
            ErrorCode::Forbidden
        );
        assert_eq!(
            validate_systemd_unit_policy(&u, &[perm_denied.to_owned()])
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );
    }

    // Dispatcher with empty AGENT_ALLOWED_SYSTEMD_UNITS rejects Restart with Forbidden.
    let tmp = TempDirGuard::new("s6_p1_5_disp");
    let cfg = AgentConfig::from_vars(base_agent_vars(tmp.path())).unwrap();
    assert!(cfg.allowed_systemd_units.is_empty());
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);
    let resp = disp
        .handle_command(
            1,
            AgentCommand::SystemdOp {
                unit: ValidatedUnitName::parse("nginx.service").unwrap(),
                action: SystemdAction::Restart,
            },
            tx,
        )
        .await;
    assert!(matches!(
        resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // P2: Exact unit-type suffix preservation (`nginx.service` does NOT allow `nginx.socket`/`nginx.timer`,
    //     bare `nginx` normalizes to `nginx.service`, and `worker@.service` rejects `worker@2.socket`).
    let nginx_svc = ValidatedUnitName::parse("nginx.service").unwrap();
    let nginx_sock = ValidatedUnitName::parse("nginx.socket").unwrap();
    let nginx_timer = ValidatedUnitName::parse("nginx.timer").unwrap();
    assert!(validate_systemd_unit_policy(&nginx_svc, &["nginx.service".to_owned()]).is_ok());
    assert!(validate_systemd_unit_policy(&nginx_svc, &["nginx".to_owned()]).is_ok());
    assert_eq!(
        validate_systemd_unit_policy(&nginx_sock, &["nginx.service".to_owned()])
            .unwrap_err()
            .0,
        ErrorCode::Forbidden
    );
    assert_eq!(
        validate_systemd_unit_policy(&nginx_timer, &["nginx".to_owned()])
            .unwrap_err()
            .0,
        ErrorCode::Forbidden
    );
    let worker_svc = ValidatedUnitName::parse("worker@2.service").unwrap();
    let worker_sock = ValidatedUnitName::parse("worker@2.socket").unwrap();
    assert!(validate_systemd_unit_policy(&worker_svc, &["worker@.service".to_owned()]).is_ok());
    assert_eq!(
        validate_systemd_unit_policy(&worker_sock, &["worker@.service".to_owned()])
            .unwrap_err()
            .0,
        ErrorCode::Forbidden
    );
}

// ---------------------------------------------------------------------------
// SEC-P2-3: `HostFileJail` Expanded Permanent Denylist & Chained Backup Suffixes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_p2_3_host_file_jail_blocks_persistence_paths_and_chained_backup_suffixes() {
    let tmp = TempDirGuard::new("s6_p2_3_jail");
    let allowed = tmp.path().join("allowed_etc_like");
    fs::create_dir_all(&allowed).unwrap();

    // 1. `/etc` itself MUST remain legal in AGENT_ALLOWED_FILE_ROOTS.
    let mut etc_vars = base_agent_vars(tmp.path());
    etc_vars.push(("AGENT_ALLOWED_FILE_ROOTS", "/etc".to_owned()));
    assert!(
        AgentConfig::from_vars(etc_vars).is_ok(),
        "/etc must remain legal in AGENT_ALLOWED_FILE_ROOTS"
    );

    // 2. Chained backup suffixes on denied secret/key/kubeconfig filenames inside allowed root
    //    MUST fail closed Forbidden, while normal app.conf & nginx.conf.bak succeed!
    let mut vars = base_agent_vars(tmp.path());
    vars.push((
        "AGENT_ALLOWED_FILE_ROOTS",
        allowed.to_string_lossy().into_owned(),
    ));
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let ok_file = allowed.join("nginx.conf.bak");
    fs::write(&ok_file, b"server { listen 80; }\n").unwrap();
    let ok_resp = disp
        .handle_command(
            1,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: ok_file.to_string_lossy().into_owned(),
                offset: 0,
                length: 1024,
                from_end: false,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(ok_resp, AgentResponse::HostFileChunk(_)),
        "benign nginx.conf.bak must remain readable, got {ok_resp:?}"
    );

    for denied_name in [
        ".env",
        ".env.production",
        ".env.local.bak.old~",
        "secrets.env.rpmsave",
        ".secrets.env.swp",
        "..env.swp",
        ".admin.conf.swo",
        ".tls.key.swp",
        ".pgpass",
        ".pgpass.backup",
        ".netrc",
        ".netrc.dpkg-old",
        "cert.pem",
        "cert.pem.bak.tmp",
        "tls.key.swp",
        "keystore.p12.orig",
        "keystore.pfx.rpmnew",
        "admin.conf",
        "admin.conf.bak~",
        "kubeconfig.old.bak",
        "authorized_keys~",
        "id_rsa.bak",
        "id_ed25519.old",
        "id_ecdsa.1",
        "id_dsa.old",
        "ssh_host_ed25519_key.rpmsave",
    ] {
        let p = allowed.join(denied_name);
        fs::write(&p, b"synthetic-placeholder").unwrap();
        let resp = disp
            .handle_command(
                2,
                AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                    path: p.to_string_lossy().into_owned(),
                    offset: 0,
                    length: 1024,
                    from_end: false,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "filename '{denied_name}' must be permanently denied, got {resp:?}"
        );
    }

    // Benign Vim swap for non-secret file remains readable.
    let benign_swp = allowed.join(".nginx.conf.swp");
    fs::write(&benign_swp, b"benign").unwrap();
    assert!(matches!(
        disp.handle_command(
            3,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: benign_swp.to_string_lossy().into_owned(),
                offset: 0,
                length: 64,
                from_end: false,
            }),
            tx,
        )
        .await,
        AgentResponse::HostFileChunk(_)
    ));

    // 3. Expanded system persistence & secret directory denylist blocks all newly added paths.
    let jail = k8s_agent::host_files::HostFileJail::from_agent_config(&cfg);
    for denied_sys_path in [
        "/etc/cron.d/pwn",
        "/etc/crontab",
        "/etc/crontab.bak",
        "/etc/cron.daily/pwn",
        "/etc/cron.hourly/pwn",
        "/etc/cron.weekly/pwn",
        "/etc/cron.monthly/pwn",
        "/etc/systemd/system/pwn.service",
        "/etc/ld.so.preload",
        "/etc/ld.so.preload.old",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/pwn.conf",
        "/etc/profile.d/pwn.sh",
        "/etc/profile",
        "/etc/pam.d/common-auth",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config~",
        "/etc/ssh/sshd_config.d/99-pwn.conf",
        "/etc/kubernetes/manifests/pod.yaml",
        "/etc/ssl/private/cert.crt",
        "/var/spool/cron/crontabs/root",
        "/etc/init.d/evil",
        "/lib/systemd/system/evil.service",
    ] {
        assert!(
            matches!(
                jail.resolve_path(denied_sys_path, false),
                Err(k8s_agent::host_files::HostFileError::Forbidden(_))
            ),
            "system path '{denied_sys_path}' must be permanently denied"
        );
    }
}

#[test]
fn sec_p1_3_linux_proc_stat_and_setsid_descendant_pgid_discovery() {
    // Spaces and nested parentheses inside comm must parse accurately.
    assert_eq!(
        parse_proc_stat_ppid_and_pgid("501 (my (bash) -i) S 500 501 501 0 -1"),
        Some((500, 501))
    );
    assert_eq!(parse_proc_stat_ppid_and_pgid("malformed line"), None);
    assert_eq!(
        parse_proc_stat_ppid_and_pgid("1 (init) S 0 0 0"),
        None,
        "pgrp <= 0 must be rejected"
    );

    // Build a synthetic `/proc` tree modeling `/usr/bin/script (500)` -> `bash -i (501, setsid pgrp=501)` -> `sleep (502, pgrp=502)`.
    let tmp = TempDirGuard::new("s6_p1_3_proc");
    let proc_root = tmp.path();
    fs::create_dir_all(proc_root.join("500/task/500")).unwrap();
    fs::create_dir_all(proc_root.join("501/task/501")).unwrap();
    fs::create_dir_all(proc_root.join("502")).unwrap();
    fs::create_dir_all(proc_root.join("999")).unwrap();
    fs::write(proc_root.join("500/stat"), "500 (script) S 10 500 500 0 0").unwrap();
    fs::write(proc_root.join("500/task/500/children"), "501").unwrap();
    fs::write(proc_root.join("501/stat"), "501 (bash) S 500 501 501 0 0").unwrap();
    // Leave 501/task/501/children absent to exercise fallback `/proc/*/stat` scan for child 502!
    fs::write(
        proc_root.join("502/stat"),
        "502 (sleep (bg)) S 501 502 501 0 0",
    )
    .unwrap();
    // Unrelated agent self process in self_pgid=999 must never be returned.
    fs::write(
        proc_root.join("999/stat"),
        "999 (k8s-agent) S 501 999 999 0 0",
    )
    .unwrap();

    let mut discovered = discover_descendant_pgids_in_proc_root(proc_root, 500, Some(999));
    discovered.sort_unstable();
    assert_eq!(discovered, vec![501, 502]);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn sec_p0_3_and_p1_2_git_compose_volumes_preserved_ports_and_64hex_label_spoofing() {
    let tmp = TempDirGuard::new("s6_audit_docker_paths");
    let (addr, state) = spawn_volume_policy_docker().await;
    let hex_spoof_custom = "a".repeat(64);
    let hex_spoof_compose = "b".repeat(64);
    let hex_anon_empty = "c".repeat(64);
    let hex_anon_marked = "d".repeat(64);
    {
        let mut g = state.lock().unwrap();
        g.volumes.insert(
            "existing_foreign".to_owned(),
            json!({"Name": "existing_foreign", "Driver": "local", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            "k8sagents-app-gitcomp_data".to_owned(),
            json!({
                "Name": "k8sagents-app-gitcomp_data",
                "Driver": "local",
                "Mountpoint": "/v",
                "Labels": {"com.docker.compose.project": "k8sagents-app-gitcomp"},
                "Scope": "local",
                "Options": {}
            }),
        );
        g.volumes.insert(
            hex_spoof_custom.clone(),
            json!({"Name": hex_spoof_custom, "Driver": "local", "Mountpoint": "/v", "Labels": {"app": "victim"}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            hex_spoof_compose.clone(),
            json!({"Name": hex_spoof_compose, "Driver": "local", "Mountpoint": "/v", "Labels": {"com.docker.compose.project": "victim"}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            hex_anon_empty.clone(),
            json!({"Name": hex_anon_empty, "Driver": "local", "Mountpoint": "/v", "Labels": {}, "Scope": "local", "Options": {}}),
        );
        g.volumes.insert(
            hex_anon_marked.clone(),
            json!({"Name": hex_anon_marked, "Driver": "local", "Mountpoint": "/v", "Labels": {"com.docker.volume.anonymous": ""}, "Scope": "local", "Options": {}}),
        );
        // Existing container with preserved privileged port 80 for container_swap rollback test.
        g.containers.insert(
            "k8sagents-app-privapp".to_owned(),
            json!({
                "Id": "old_priv_cid",
                "Name": "/k8sagents-app-privapp",
                "Config": {"Image": "k8sagents-app-privapp:old", "Env": []},
                "HostConfig": {
                    "PortBindings": {
                        "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}]
                    }
                },
                "State": {"Status": "running", "Running": true}
            }),
        );
        // Containers for 64-hex volume recreate tests.
        for (cid, vol) in [
            ("c_spoof_custom", &hex_spoof_custom),
            ("c_spoof_compose", &hex_spoof_compose),
            ("c_anon_empty", &hex_anon_empty),
            ("c_anon_marked", &hex_anon_marked),
        ] {
            g.containers.insert(
                cid.to_owned(),
                json!({
                    "Id": cid,
                    "Name": format!("/{cid}"),
                    "Config": {"Image": "nginx:1.27", "Env": [], "Labels": {}},
                    "HostConfig": {"Binds": []},
                    "Mounts": [{"Type": "volume", "Name": vol, "Destination": "/data", "RW": true}],
                    "State": {"Status": "running", "Running": true}
                }),
            );
        }
    }

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let compose_fixture = tmp.path().join("docker-compose.yml");
    let git_shim_src = format!(
        r#"
use std::fs;
use std::path::Path;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "rev-parse") {{
        println!("{}");
        return;
    }}
    if let Some(dest) = args.last() {{
        let d = Path::new(dest);
        fs::create_dir_all(d).unwrap();
        fs::copy(r"{src}", d.join("docker-compose.yml")).unwrap();
    }}
}}
"#,
        "b".repeat(40),
        src = compose_fixture.display()
    );
    let fake_git = compile_rust_shim(tmp.path(), "fake_git_comp_s6", &git_shim_src);
    let fake_docker = compile_rust_shim(
        tmp.path(),
        "fake_docker_comp_s6",
        "fn main() { println!(\"compose ok\"); }",
    );

    let mut vars = base_agent_vars(tmp.path());
    vars.push(("AGENT_ENABLE_GIT_DEPLOY", "true".to_owned()));
    vars.push((
        "AGENT_DEPLOY_GIT_BIN",
        fake_git.to_string_lossy().into_owned(),
    ));
    vars.push((
        "AGENT_DEPLOY_DOCKER_BIN",
        fake_docker.to_string_lossy().into_owned(),
    ));
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);

    // 1. P0 SEC-P1-2 (5th path: git_deploy deploy_compose_from_clone):
    //    (a) Pre-existing foreign external volume MUST be rejected Forbidden BEFORE compose up!
    fs::write(
        &compose_fixture,
        "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - existing_foreign:/data\nvolumes:\n  existing_foreign:\n    external: true\n",
    )
    .unwrap();
    let mk_git_comp = || {
        AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
            release_id: Uuid::new_v4(),
            slug: "gitcomp".to_owned(),
            repo_url: "https://github.com/org/repo.git".to_owned(),
            branch: "main".to_owned(),
            pinned_commit_sha: None,
            build_kind: DeployBuildKind::Compose,
            dockerfile_path: None,
            build_context_dir: None,
            compose_path: Some("docker-compose.yml".to_owned()),
            build_args: BTreeMap::new(),
            env_vars: Vec::new(),
            target_port: None,
            host_port: None,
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
            deploy_username: None,
            deploy_token: None,
            registries: Vec::new(),
            timeout_secs: Some(60),
        }))
    };
    assert!(matches!(
        disp.handle_command(1, mk_git_comp(), tx.clone()).await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    //    (b) Stack-owned volume (`k8sagents-app-gitcomp_data` with `com.docker.compose.project`) succeeds!
    fs::write(
        &compose_fixture,
        "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - data:/data\nvolumes:\n  data:\n",
    )
    .unwrap();
    assert!(matches!(
        disp.handle_command(2, mk_git_comp(), tx.clone()).await,
        AgentResponse::GitDeployResult(ref o) if o.status == common::DeployReleaseStatus::Succeeded
    ));
    //    (c) Stage 7 P1: git_deploy Compose exposing privileged port 80 with allow_privileged_ports=false
    //        MUST fail closed Forbidden BEFORE running compose up; succeeds with allow_privileged_ports=true!
    fs::write(
        &compose_fixture,
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"80:8080\"\n",
    )
    .unwrap();
    assert!(matches!(
        disp.handle_command(21, mk_git_comp(), tx.clone()).await,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    let mut allow_priv_git_comp = mk_git_comp();
    if let AgentCommand::GitDeployBuild(ref mut req) = allow_priv_git_comp {
        req.allow_privileged_ports = true;
    }
    assert!(matches!(
        disp.handle_command(22, allow_priv_git_comp, tx.clone()).await,
        AgentResponse::GitDeployResult(ref o) if o.status == common::DeployReleaseStatus::Succeeded
    ));

    // 2. P1 SEC-P0-3 (container_swap preserved privileged port guard on rollback):
    //    Preserved host_port=80 MUST be rejected BEFORE renaming/stopping the container!
    let rb_priv = disp
        .handle_command(
            3,
            AgentCommand::GitDeployRollback(Box::new(common::GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "privapp".to_owned(),
                image_tag: "k8sagents-app-privapp:aaaaaaaaaaaa".to_owned(),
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
    match rb_priv {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, common::DeployReleaseStatus::Failed);
            assert!(
                out.error_message
                    .as_deref()
                    .unwrap_or("")
                    .contains("allow_privileged_ports"),
                "expected preserved privileged port rejection, got {out:?}"
            );
        }
        other => panic!("expected Failed GitDeployResult for preserved port 80, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().renamed_containers,
        0,
        "container must NOT be renamed/stopped when preserved privileged port fails policy"
    );

    // 3. P1 SEC-P1-2 (64-hex volume spoofing on RecreateContainer + reserved label rejection):
    let mk_recreate = |cid: &str| {
        AgentCommand::RecreateContainer(RecreateContainerRequest {
            container_id: cid.to_owned(),
            new_image: None,
            pull_image: false,
            stop_timeout_secs: 5,
            allow_bind_mounts: false,
            allow_existing_volumes: false,
            ..Default::default()
        })
    };
    for spoof_cid in ["c_spoof_custom", "c_spoof_compose"] {
        assert!(
            matches!(
                disp.handle_command(4, mk_recreate(spoof_cid), tx.clone())
                    .await,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "64-hex volume with foreign/custom labels ({spoof_cid}) must be Forbidden on recreate"
        );
    }
    for ok_anon_cid in ["c_anon_empty", "c_anon_marked"] {
        assert!(
            matches!(
                disp.handle_command(5, mk_recreate(ok_anon_cid), tx.clone())
                    .await,
                AgentResponse::ContainerRecreated(_)
            ),
            "genuine anonymous 64-hex volume ({ok_anon_cid}) must succeed on recreate"
        );
    }

    // Reserved `com.docker.compose.*` and `com.docker.volume.anonymous` labels rejected in CreateContainer & CreateDockerVolume!
    for reserved_key in ["com.docker.compose.project", "com.docker.volume.anonymous"] {
        let mut labels = BTreeMap::new();
        labels.insert(reserved_key.to_owned(), "victim".to_owned());
        assert!(matches!(
            disp.handle_command(
                6,
                AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
                    name: "forge-c".to_owned(),
                    image: "nginx:1.27".to_owned(),
                    pull_policy: DockerPullPolicy::Never,
                    restart_policy: DockerRestartPolicy::No,
                    restart_max_retries: None,
                    env: Vec::new(),
                    ports: Vec::new(),
                    mounts: Vec::new(),
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    allow_privileged_ports: false,
                    network: None,
                    extra_networks: Vec::new(),
                    cmd: Vec::new(),
                    entrypoint: Vec::new(),
                    working_dir: None,
                    hostname: None,
                    labels: labels.clone(),
                    memory_limit_bytes: None,
                    nano_cpus: None,
                    start: false,
                    registry: None,
                })),
                tx.clone(),
            )
            .await,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
        assert!(matches!(
            disp.handle_command(
                7,
                AgentCommand::CreateDockerVolume {
                    name: "forge-v".to_owned(),
                    driver: None,
                    labels,
                },
                tx.clone(),
            )
            .await,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }
}
