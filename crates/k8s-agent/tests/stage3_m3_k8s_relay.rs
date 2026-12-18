#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, ErrorCode, IpCidr, K8sApiProxyRequest,
    MAX_K8S_PROXY_RESPONSE_BODY_BYTES, generate_ca_cert,
};
use flate2::read::GzDecoder;
use k8s_agent::config::{AgentConfig, DEFAULT_K8S_SA_DIR};
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::k8s_relay::{ALLOWED_K8S_API_PORTS, K8sRelayConfig, MAX_RAW_K8S_RESPONSE_BYTES};
use serde_json::Value;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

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

fn base_agent_config(extra: &[(&str, &str)]) -> AgentConfig {
    let mut vars = vec![
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_11111111-2222-4333-8444-555555555555_testsecretvalue",
        ),
        ("AGENT_HOSTNAME", "edge-k8s-relay-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ];
    vars.extend_from_slice(extra);
    let tmp = std::env::temp_dir().join(format!("k8sagent-s3-cfg-{}", Uuid::new_v4()));
    let mut owned: Vec<(&str, String)> = vars.into_iter().map(|(k, v)| (k, v.to_owned())).collect();
    for (key, sub) in [
        ("AGENT_STATE_DIR", "state"),
        ("AGENT_COMPOSE_STACKS_DIR", "stacks"),
        ("AGENT_DEPLOY_APPS_DIR", "apps"),
        ("AGENT_DB_OPS_DUMP_DIR", "db-dumps"),
        ("AGENT_MTLS_CERT_DIR", "certs"),
        ("AGENT_ETCD_SNAPSHOT_SCRATCH_DIR", "etcd-scratch"),
    ] {
        if !extra.iter().any(|(k, _)| *k == key) {
            owned.push((key, tmp.join(sub).to_string_lossy().into_owned()));
        }
    }
    AgentConfig::from_vars(owned).unwrap()
}

fn base_proxy_req(api_server_url: &str, path_and_query: &str) -> K8sApiProxyRequest {
    K8sApiProxyRequest {
        method: "GET".to_owned(),
        path_and_query: path_and_query.to_owned(),
        content_type: None,
        accept: Some("application/json".to_owned()),
        body_b64: None,
        api_server_url: api_server_url.to_owned(),
        ca_pem: None,
        bearer_token: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: false,
        use_host_local_kubeconfig: false,
    }
}

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct StubUpstreamResponse {
    status: u16,
    content_type: Option<String>,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl StubUpstreamResponse {
    fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: Some("application/json".to_owned()),
            extra_headers: Vec::new(),
            body,
        }
    }
}

async fn read_http_request<S>(stream: &mut S) -> Option<CapturedHttpRequest>
where
    S: AsyncReadExt + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 128 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    let mut content_len = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    while buf.len() < hdr_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some(CapturedHttpRequest {
        method,
        path,
        headers,
        body: buf[hdr_end..hdr_end + content_len].to_vec(),
    })
}

async fn write_http_response<S>(stream: &mut S, resp: &StubUpstreamResponse)
where
    S: AsyncWriteExt + Unpin,
{
    let reason = match resp.status {
        200 => "OK",
        302 => "Found",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.body.len()
    );
    if let Some(ref ct) = resp.content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in &resp.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&resp.body).await;
    let _ = stream.shutdown().await;
}

async fn spawn_http_k8s_server<F, Fut>(
    handler: F,
    stop: CancellationToken,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
)
where
    F: Fn(CapturedHttpRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = StubUpstreamResponse> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let captured = Arc::new(Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&hits);
    let cap_c = Arc::clone(&captured);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    let h = Arc::clone(&handler);
                    let hits_c = Arc::clone(&hits_c);
                    let cap_c = Arc::clone(&cap_c);
                    tokio::spawn(async move {
                        if let Some(req) = read_http_request(&mut sock).await {
                            hits_c.fetch_add(1, Ordering::SeqCst);
                            cap_c.lock().await.push(req.clone());
                            let resp = h(req).await;
                            write_http_response(&mut sock, &resp).await;
                        }
                    });
                }
            }
        }
    });

    (addr, hits, captured)
}

async fn dispatch_proxy(dispatcher: &AgentDispatcher, req: K8sApiProxyRequest) -> AgentResponse {
    let (tx, _rx) = mpsc::channel(4);
    dispatcher
        .handle_command(0, AgentCommand::K8sApiProxy(req), tx)
        .await
}

fn assert_error_code(resp: AgentResponse, expected: ErrorCode) -> String {
    match resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(
                code, expected,
                "expected {expected:?}, got {code:?}: {message}"
            );
            message
        }
        other => panic!("expected Error({expected:?}), got {other:?}"),
    }
}

#[test]
fn class1_agent_config_k8s_defaults_and_cidr_policy() {
    let cfg = base_agent_config(&[]);
    assert!(cfg.k8s_allow_cidrs.is_empty());
    assert!(!cfg.k8s_in_cluster);
    assert_eq!(cfg.k8s_sa_dir, PathBuf::from(DEFAULT_K8S_SA_DIR));

    let relay_cfg = K8sRelayConfig::from_agent_config(&cfg);
    assert!(relay_cfg.allow_cidrs.is_empty());
    assert!(!relay_cfg.in_cluster);
    assert_eq!(relay_cfg.sa_dir, PathBuf::from(DEFAULT_K8S_SA_DIR));

    assert_eq!(ALLOWED_K8S_API_PORTS, [443, 6443, 8443, 10443]);

    let cfg_allowed = base_agent_config(&[
        ("AGENT_K8S_ALLOW_CIDRS", "10.96.0.0/12, 192.168.50.0/24"),
        ("AGENT_K8S_IN_CLUSTER", "true"),
        ("AGENT_K8S_SA_DIR", "/var/run/k8s-sa"),
    ]);
    assert_eq!(
        cfg_allowed.k8s_allow_cidrs,
        vec![
            IpCidr::parse("10.96.0.0/12").unwrap(),
            IpCidr::parse("192.168.50.0/24").unwrap(),
        ]
    );
    assert!(cfg_allowed.k8s_in_cluster);
    assert_eq!(cfg_allowed.k8s_sa_dir, PathBuf::from("/var/run/k8s-sa"));

    for bad in [
        "127.0.0.0/8",
        "127.0.0.1/32",
        "169.254.0.0/16",
        "169.254.169.254/32",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
        "fd00:ec2::254/128",
    ] {
        let err = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            (
                "AGENT_AUTH_TOKEN",
                "k8sa_11111111-2222-4333-8444-555555555555_testsecretvalue",
            ),
            ("AGENT_HOSTNAME", "edge-k8s-relay-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
            ("AGENT_K8S_ALLOW_CIDRS", bad),
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("AGENT_K8S_ALLOW_CIDRS"),
            "unexpected error for {bad}: {err}"
        );
    }
}

#[tokio::test]
async fn class2_adversarial_ssrf_imds_ports_in_cluster_and_pem_rejections() {
    let prod_cfg = base_agent_config(&[]);
    let prod_disp = AgentDispatcher::from_config(&prod_cfg);

    let loopback_disp = AgentDispatcher::from_config(&prod_cfg).with_k8s_relay_config(
        K8sRelayConfig::for_tests_with_loopback(
            Vec::new(),
            false,
            PathBuf::from(DEFAULT_K8S_SA_DIR),
        ),
    );

    // 1. Private IP 10.20.30.40:6443 rejected when AGENT_K8S_ALLOW_CIDRS is empty (prod & loopback-test).
    for disp in [&prod_disp, &loopback_disp] {
        let resp =
            dispatch_proxy(disp, base_proxy_req("https://10.20.30.40:6443", "/version")).await;
        assert_error_code(resp, ErrorCode::Forbidden);
    }

    // 2. IMDS & internal metadata endpoints unconditionally blocked (even in loopback-test mode).
    for imds_url in [
        "https://169.254.169.254:443",
        "https://[fd00:ec2::254]:443",
        "https://metadata.google.internal:443",
    ] {
        for disp in [&prod_disp, &loopback_disp] {
            let resp = dispatch_proxy(disp, base_proxy_req(imds_url, "/latest/meta-data/")).await;
            assert!(
                matches!(
                    resp,
                    AgentResponse::Error {
                        code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
                        ..
                    }
                ),
                "IMDS target {imds_url} must be rejected, got {resp:?}"
            );
        }
    }

    // 3. Production dispatcher rejects loopback IPs, plain http://, and non-K8s ports (e.g. :8080).
    for bad_prod_url in [
        "https://127.0.0.1:6443",
        "http://127.0.0.1:6443",
        "https://localhost:6443",
        "https://8.8.8.8:8080",
        "https://8.8.8.8:22",
    ] {
        let resp = dispatch_proxy(&prod_disp, base_proxy_req(bad_prod_url, "/version")).await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
                    ..
                }
            ),
            "prod mode must reject {bad_prod_url}, got {resp:?}"
        );
    }

    // 4. kubernetes.default.svc(.cluster.local) & use_in_cluster_sa=true rejected when AGENT_K8S_IN_CLUSTER=false.
    let mut in_cluster_req = base_proxy_req("https://kubernetes.default.svc:443", "/version");
    in_cluster_req.use_in_cluster_sa = true;
    let resp_disabled = dispatch_proxy(&prod_disp, in_cluster_req).await;
    assert_error_code(resp_disabled, ErrorCode::Forbidden);

    let resp_svc_no_sa = dispatch_proxy(
        &prod_disp,
        base_proxy_req(
            "https://kubernetes.default.svc.cluster.local:6443",
            "/version",
        ),
    )
    .await;
    assert_error_code(resp_svc_no_sa, ErrorCode::Forbidden);

    // 5. Malformed PEM syntax rejected platform-independently before network IO.
    let mut bad_ca_req = base_proxy_req("https://127.0.0.1:6443", "/version");
    bad_ca_req.ca_pem = Some("not-a-valid-pem".to_owned());
    assert_error_code(
        dispatch_proxy(&loopback_disp, bad_ca_req).await,
        ErrorCode::InvalidInput,
    );

    let mut bad_client_cert_req = base_proxy_req("https://127.0.0.1:6443", "/version");
    bad_client_cert_req.client_cert_pem =
        Some("-----BEGIN CERTIFICATE-----\n%%%BAD%%%\n-----END CERTIFICATE-----".to_owned());
    bad_client_cert_req.client_key_pem = Some(Zeroizing::new(
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_owned(),
    ));
    assert_error_code(
        dispatch_proxy(&loopback_disp, bad_client_cert_req).await,
        ErrorCode::InvalidInput,
    );
}

#[tokio::test]
async fn class2_in_cluster_sa_rejects_escape_directory_oversize_and_accepts_projected_data_dir() {
    let tmp = TempDirGuard::new("k8s_sa_containment");
    let sa_dir = tmp.path().join("serviceaccount");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&sa_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("secret_token"), b"outside-secret-token").unwrap();

    let ca = generate_ca_cert("in-cluster-ca", 30).unwrap();
    fs::write(outside_dir.join("outside_ca.crt"), ca.cert_pem.as_bytes()).unwrap();

    let stop = CancellationToken::new();
    let (addr, hits, captured) = spawn_http_k8s_server(
        |_| async { StubUpstreamResponse::json(200, br#"{"gitVersion":"v1.31.1"}"#.to_vec()) },
        stop.clone(),
    )
    .await;

    let disp = AgentDispatcher::from_config(&base_agent_config(&[])).with_k8s_relay_config(
        K8sRelayConfig::for_tests_with_loopback(Vec::new(), true, sa_dir.clone()),
    );

    let make_sa_req = || {
        let mut r = base_proxy_req(&format!("http://{addr}"), "/version");
        r.use_in_cluster_sa = true;
        r
    };

    // 1. Directory in place of `token` must fail closed.
    fs::create_dir_all(sa_dir.join("token")).unwrap();
    fs::write(sa_dir.join("ca.crt"), ca.cert_pem.as_bytes()).unwrap();
    assert_error_code(
        dispatch_proxy(&disp, make_sa_req()).await,
        ErrorCode::Forbidden,
    );
    fs::remove_dir_all(sa_dir.join("token")).unwrap();

    // 2. Oversized `token` (> 16 KiB) must fail closed.
    fs::write(sa_dir.join("token"), vec![b'a'; 16 * 1024 + 64]).unwrap();
    assert_error_code(
        dispatch_proxy(&disp, make_sa_req()).await,
        ErrorCode::InvalidInput,
    );
    fs::remove_file(sa_dir.join("token")).unwrap();

    // 3. External symlink escape (Unix) or escaping junction (Windows) must fail closed with Forbidden.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside_dir.join("secret_token"), sa_dir.join("token")).unwrap();
        assert_error_code(
            dispatch_proxy(&disp, make_sa_req()).await,
            ErrorCode::Forbidden,
        );
        fs::remove_file(sa_dir.join("token")).unwrap();

        fs::write(sa_dir.join("token"), b"valid-sa-token").unwrap();
        fs::remove_file(sa_dir.join("ca.crt")).unwrap();
        std::os::unix::fs::symlink(outside_dir.join("outside_ca.crt"), sa_dir.join("ca.crt"))
            .unwrap();
        assert_error_code(
            dispatch_proxy(&disp, make_sa_req()).await,
            ErrorCode::Forbidden,
        );
        fs::remove_file(sa_dir.join("ca.crt")).unwrap();
        fs::remove_file(sa_dir.join("token")).unwrap();
    }
    #[cfg(windows)]
    {
        let escape_junction = sa_dir.join("token");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                escape_junction.to_string_lossy().as_ref(),
                outside_dir.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mklink /J must create test escape junction"
        );
        assert_error_code(
            dispatch_proxy(&disp, make_sa_req()).await,
            ErrorCode::Forbidden,
        );
        fs::remove_dir(&escape_junction).unwrap();
    }

    // 4. Projected volume atomic `..data` symlink layout inside `sa_dir` succeeds on Unix;
    // regular files inside `sa_dir` succeed everywhere (with `..data` junction tested on Windows too).
    let ts_dir = sa_dir.join("..2026_12_01_00_00_00");
    fs::create_dir_all(&ts_dir).unwrap();
    fs::write(ts_dir.join("token"), b"projected-sa-jwt-token\n").unwrap();
    fs::write(ts_dir.join("ca.crt"), ca.cert_pem.as_bytes()).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("..2026_12_01_00_00_00", sa_dir.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/token", sa_dir.join("token")).unwrap();
        std::os::unix::fs::symlink("..data/ca.crt", sa_dir.join("ca.crt")).unwrap();
    }
    #[cfg(windows)]
    {
        let data_junction = sa_dir.join("..data");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                data_junction.to_string_lossy().as_ref(),
                ts_dir.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must create ..data junction");
        fs::copy(data_junction.join("token"), sa_dir.join("token")).unwrap();
        fs::copy(data_junction.join("ca.crt"), sa_dir.join("ca.crt")).unwrap();
    }

    let ok_resp = dispatch_proxy(&disp, make_sa_req()).await;
    match ok_resp {
        AgentResponse::K8sApiProxied(p) => assert_eq!(p.status, 200),
        other => panic!("projected SA volume must succeed, got {other:?}"),
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let reqs = captured.lock().await;
    assert_eq!(
        reqs[0].headers.get("authorization").map(String::as_str),
        Some("Bearer projected-sa-jwt-token")
    );

    stop.cancel();
}

#[tokio::test]
async fn class2_http_302_redirect_is_never_followed_and_errors_are_redacted() {
    let stop = CancellationToken::new();
    let (sink_addr, sink_hits, _) = spawn_http_k8s_server(
        |_| async { StubUpstreamResponse::json(200, br#"{"secret":"leak"}"#.to_vec()) },
        stop.clone(),
    )
    .await;
    let redirect_target = format!("http://{sink_addr}/stolen");
    let (redir_addr, redir_hits, _) = spawn_http_k8s_server(
        move |_| {
            let loc = redirect_target.clone();
            async move {
                StubUpstreamResponse {
                    status: 302,
                    content_type: Some("application/json".to_owned()),
                    extra_headers: vec![("Location".to_owned(), loc)],
                    body: br#"{"redirect":true}"#.to_vec(),
                }
            }
        },
        stop.clone(),
    )
    .await;

    let disp = AgentDispatcher::from_config(&base_agent_config(&[])).with_k8s_relay_config(
        K8sRelayConfig::for_tests_with_loopback(
            Vec::new(),
            false,
            PathBuf::from(DEFAULT_K8S_SA_DIR),
        ),
    );

    let mut req = base_proxy_req(&format!("http://{redir_addr}"), "/api/v1/pods");
    req.bearer_token = Some(Zeroizing::new("super-secret-relay-token-999".to_owned()));
    let resp = dispatch_proxy(&disp, req).await;
    match resp {
        AgentResponse::K8sApiProxied(p) => {
            assert_eq!(p.status, 302);
            let raw = B64.decode(&p.body_b64).unwrap();
            assert_eq!(raw, br#"{"redirect":true}"#);
        }
        other => panic!("expected raw 302 without redirect follow, got {other:?}"),
    }
    assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "HTTP 302 Location must never be followed"
    );

    // Immediate EOF / dropped connection returns AgentUnreachable and scrubs token.
    let drop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_addr = drop_listener.local_addr().unwrap();
    let drop_stop = stop.child_token();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = drop_stop.cancelled() => break,
                accepted = drop_listener.accept() => {
                    if let Ok((sock, _)) = accepted {
                        drop(sock);
                    } else {
                        break;
                    }
                }
            }
        }
    });
    let mut eof_req = base_proxy_req(&format!("http://{drop_addr}"), "/version");
    eof_req.bearer_token = Some(Zeroizing::new("opaque-token-must-not-leak-xyz".to_owned()));
    let eof_msg = assert_error_code(
        dispatch_proxy(&disp, eof_req).await,
        ErrorCode::AgentUnreachable,
    );
    assert!(!eof_msg.contains("opaque-token-must-not-leak-xyz"));

    // Closed port hits AgentUnreachable or 2s connect-timeout UpstreamTimeout without leaking token.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let mut err_req = base_proxy_req(&format!("http://{closed_addr}"), "/version");
    err_req.bearer_token = Some(Zeroizing::new("opaque-token-must-not-leak-xyz".to_owned()));
    match dispatch_proxy(&disp, err_req).await {
        AgentResponse::Error { code, message } => {
            assert!(
                matches!(
                    code,
                    ErrorCode::AgentUnreachable | ErrorCode::UpstreamTimeout
                ),
                "unexpected closed-port error code {code:?}: {message}"
            );
            assert!(!message.contains("opaque-token-must-not-leak-xyz"));
        }
        other => panic!("expected Error on closed port, got {other:?}"),
    }

    stop.cancel();
}

#[tokio::test]
async fn class3_loopback_patch_gzip_oversize_abort_and_semaphore_concurrency() {
    let stop = CancellationToken::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_c = Arc::clone(&in_flight);
    let peak_c = Arc::clone(&peak_in_flight);

    let (addr, _hits, captured) = spawn_http_k8s_server(
        move |req| {
            let in_flight = Arc::clone(&in_flight_c);
            let peak = Arc::clone(&peak_c);
            async move {
                if req.path == "/slow" {
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    return StubUpstreamResponse::json(200, br#"{"ok":true}"#.to_vec());
                }
                if req.path == "/large-list" {
                    let item = r#"{"metadata":{"name":"pod-abc","namespace":"default"},"status":{"phase":"Running"}},"#;
                    let mut json_buf = String::from(r#"{"kind":"PodList","items":["#);
                    while json_buf.len() < 1_250_000 {
                        json_buf.push_str(item);
                    }
                    json_buf.push_str(r#"{"metadata":{"name":"pod-last"}}]}"#);
                    assert!(json_buf.len() > 1_200_000);
                    return StubUpstreamResponse::json(200, json_buf.into_bytes());
                }
                if req.path == "/too-large" {
                    return StubUpstreamResponse::json(
                        200,
                        vec![b'x'; MAX_RAW_K8S_RESPONSE_BYTES + 8192],
                    );
                }
                StubUpstreamResponse::json(200, br#"{"patched":true}"#.to_vec())
            }
        },
        stop.clone(),
    )
    .await;

    let disp = Arc::new(
        AgentDispatcher::from_config(&base_agent_config(&[])).with_k8s_relay_config(
            K8sRelayConfig::for_tests_with_loopback(
                Vec::new(),
                false,
                PathBuf::from(DEFAULT_K8S_SA_DIR),
            ),
        ),
    );

    // 1. PATCH application/apply-patch+yaml with Bearer token.
    let patch_body = b"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n";
    let patch_req = K8sApiProxyRequest {
        method: "PATCH".to_owned(),
        path_and_query: "/apis/apps/v1/namespaces/default/deployments/web?fieldManager=k8sagents"
            .to_owned(),
        content_type: Some("application/apply-patch+yaml".to_owned()),
        accept: Some("application/json".to_owned()),
        body_b64: Some(B64.encode(patch_body)),
        api_server_url: format!("http://{addr}"),
        ca_pem: None,
        bearer_token: Some(Zeroizing::new("k8s-bearer-123".to_owned())),
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: false,
        use_host_local_kubeconfig: false,
    };
    match dispatch_proxy(&disp, patch_req).await {
        AgentResponse::K8sApiProxied(p) => {
            assert_eq!(p.status, 200);
            assert!(!p.is_gzip);
            assert_eq!(B64.decode(&p.body_b64).unwrap(), br#"{"patched":true}"#);
        }
        other => panic!("expected patched 200 response, got {other:?}"),
    }
    {
        let reqs = captured.lock().await;
        assert_eq!(reqs[0].method, "PATCH");
        assert_eq!(
            reqs[0].headers.get("content-type").map(String::as_str),
            Some("application/apply-patch+yaml")
        );
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer k8s-bearer-123")
        );
        assert_eq!(reqs[0].body.as_slice(), patch_body);
    }

    // 2. Large 1.2 MiB response automatically gzip-compressed (`is_gzip == true`, `<= 700 KiB`).
    let large_resp = dispatch_proxy(
        &disp,
        base_proxy_req(&format!("http://{addr}"), "/large-list"),
    )
    .await;
    match large_resp {
        AgentResponse::K8sApiProxied(p) => {
            p.validate().unwrap();
            assert!(p.is_gzip, "1.2 MiB JSON must trigger gzip compression");
            let gz_bytes = B64.decode(&p.body_b64).unwrap();
            assert!(gz_bytes.len() <= MAX_K8S_PROXY_RESPONSE_BODY_BYTES);
            let mut inflated = Vec::new();
            GzDecoder::new(Cursor::new(gz_bytes))
                .read_to_end(&mut inflated)
                .unwrap();
            assert!(inflated.len() > 1_200_000);
            let parsed: Value = serde_json::from_slice(&inflated).unwrap();
            assert_eq!(parsed["kind"], "PodList");
        }
        other => panic!("expected gzipped K8sApiProxied, got {other:?}"),
    }

    // 3. > 4 MiB response aborted fail-closed.
    let too_large = dispatch_proxy(
        &disp,
        base_proxy_req(&format!("http://{addr}"), "/too-large"),
    )
    .await;
    assert_error_code(too_large, ErrorCode::InvalidInput);

    // 4. Concurrency bound: 16 simultaneous calls cap active upstream requests at <= 8.
    let mut set = JoinSet::new();
    for _ in 0..16 {
        let d = Arc::clone(&disp);
        let url = format!("http://{addr}");
        set.spawn(async move { dispatch_proxy(&d, base_proxy_req(&url, "/slow")).await });
    }
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            AgentResponse::K8sApiProxied(p) => assert_eq!(p.status, 200),
            other => panic!("expected 200 under bounded concurrency, got {other:?}"),
        }
    }
    let observed_peak = peak_in_flight.load(Ordering::SeqCst);
    assert!(
        (1..=8).contains(&observed_peak),
        "Semaphore(8) must bound in-flight requests to 1..=8, got {observed_peak}"
    );

    stop.cancel();
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[tokio::test]
async fn class3_windows_gnu_fails_closed_on_https_tls_requests() {
    let disp = AgentDispatcher::from_config(&base_agent_config(&[])).with_k8s_relay_config(
        K8sRelayConfig::for_tests_with_loopback(
            Vec::new(),
            false,
            PathBuf::from(DEFAULT_K8S_SA_DIR),
        ),
    );
    let resp = dispatch_proxy(&disp, base_proxy_req("https://127.0.0.1:6443", "/version")).await;
    let msg = assert_error_code(resp, ErrorCode::InvalidInput);
    assert!(msg.contains("windows-gnu"));
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
mod tls_e2e {
    use super::*;
    use common::P256SigningKey;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, SanType, SerialNumber,
    };
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::IpAddr;
    use tokio_rustls::TlsAcceptor;

    fn parse_first_cert(pem_str: &str) -> CertificateDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        CertificateDer::from(parsed.contents)
    }

    fn parse_first_key(pem_str: &str) -> PrivateKeyDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(parsed.contents))
    }

    struct TlsFixture {
        ca_pem: String,
        wrong_ca_pem: String,
        server_cert_pem: String,
        server_key_pem: String,
        client_cert_pem: String,
        client_key_pem: String,
    }

    fn build_tls_fixture() -> TlsFixture {
        let ca_kp = P256SigningKey::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.serial_number = Some(SerialNumber::from(1_u64));
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(ca_kp.subject_key_id());
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "k8s-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let issuer = Issuer::new(ca_params, ca_kp);

        let wrong_ca = generate_ca_cert("wrong-k8s-ca", 30).unwrap();

        let srv_kp = P256SigningKey::generate().unwrap();
        let mut srv_params = CertificateParams::default();
        srv_params.is_ca = IsCa::NoCa;
        srv_params.subject_alt_names = vec![
            SanType::IpAddress(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        srv_params.use_authority_key_identifier_extension = true;
        srv_params.serial_number = Some(SerialNumber::from(2_u64));
        srv_params.key_identifier_method = KeyIdMethod::PreSpecified(srv_kp.subject_key_id());
        let srv_cert = srv_params.signed_by(&srv_kp, &issuer).unwrap();

        let cli_kp = P256SigningKey::generate().unwrap();
        let mut cli_params = CertificateParams::default();
        cli_params.is_ca = IsCa::NoCa;
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        cli_params.use_authority_key_identifier_extension = true;
        cli_params.serial_number = Some(SerialNumber::from(3_u64));
        cli_params.key_identifier_method = KeyIdMethod::PreSpecified(cli_kp.subject_key_id());
        let mut cli_dn = DistinguishedName::new();
        cli_dn.push(DnType::CommonName, "k8s-admin-client");
        cli_params.distinguished_name = cli_dn;
        let cli_cert = cli_params.signed_by(&cli_kp, &issuer).unwrap();

        TlsFixture {
            ca_pem: ca_cert.pem(),
            wrong_ca_pem: wrong_ca.cert_pem,
            server_cert_pem: srv_cert.pem(),
            server_key_pem: (*srv_kp.to_pkcs8_pem().unwrap()).clone(),
            client_cert_pem: cli_cert.pem(),
            client_key_pem: (*cli_kp.to_pkcs8_pem().unwrap()).clone(),
        }
    }

    async fn spawn_https_k8s_server<F, Fut>(
        fixture: &TlsFixture,
        require_mtls: bool,
        handler: F,
        stop: CancellationToken,
    ) -> SocketAddr
    where
        F: Fn(CapturedHttpRequest) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = StubUpstreamResponse> + Send + 'static,
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if require_mtls {
            let mut roots = RootCertStore::empty();
            roots.add(parse_first_cert(&fixture.ca_pem)).unwrap();
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let tls_cfg = builder
            .with_single_cert(
                vec![parse_first_cert(&fixture.server_cert_pem)],
                parse_first_key(&fixture.server_key_pem),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let acc = acceptor.clone();
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(tcp).await else { return; };
                            if let Some(req) = read_http_request(&mut tls).await {
                                let resp = h(req).await;
                                write_http_response(&mut tls, &resp).await;
                            }
                        });
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn class3_https_pinned_ca_wrong_ca_mtls_and_gzip_over_tls() {
        let fix = build_tls_fixture();
        let stop = CancellationToken::new();

        let bearer_addr = spawn_https_k8s_server(
            &fix,
            false,
            |req| async move {
                if req.headers.get("authorization").map(String::as_str) != Some("Bearer tls-tok-1")
                {
                    return StubUpstreamResponse::json(401, br#"{"code":401}"#.to_vec());
                }
                if req.path == "/big" {
                    let row = br#"{"name":"pod-item","status":"Running"},"#;
                    let mut payload = Vec::from(br#"{"items":["#);
                    while payload.len() < 1_250_000 {
                        payload.extend_from_slice(row);
                    }
                    payload.extend_from_slice(br#"{"name":"end"}]}"#);
                    return StubUpstreamResponse::json(200, payload);
                }
                StubUpstreamResponse::json(200, br#"{"gitVersion":"v1.31.2"}"#.to_vec())
            },
            stop.clone(),
        )
        .await;

        let mtls_addr = spawn_https_k8s_server(
            &fix,
            true,
            |req| async move {
                assert_eq!(req.method, "PATCH");
                StubUpstreamResponse::json(200, json!({"applied": true}).to_string().into_bytes())
            },
            stop.clone(),
        )
        .await;

        let disp = AgentDispatcher::from_config(&base_agent_config(&[])).with_k8s_relay_config(
            K8sRelayConfig::for_tests_with_loopback(
                Vec::new(),
                false,
                PathBuf::from(DEFAULT_K8S_SA_DIR),
            ),
        );

        // 1. Wrong CA certificate fails TLS handshake.
        let mut wrong_ca_req = base_proxy_req(&format!("https://{bearer_addr}"), "/version");
        wrong_ca_req.ca_pem = Some(fix.wrong_ca_pem.clone());
        wrong_ca_req.bearer_token = Some(Zeroizing::new("tls-tok-1".to_owned()));
        assert_error_code(
            dispatch_proxy(&disp, wrong_ca_req).await,
            ErrorCode::AgentUnreachable,
        );

        // 2. Pinned CA + Bearer GET + 1.2 MiB gzip relay over real TLS.
        let mut ok_req = base_proxy_req(&format!("https://{bearer_addr}"), "/big");
        ok_req.ca_pem = Some(fix.ca_pem.clone());
        ok_req.bearer_token = Some(Zeroizing::new("tls-tok-1".to_owned()));
        match dispatch_proxy(&disp, ok_req).await {
            AgentResponse::K8sApiProxied(p) => {
                assert_eq!(p.status, 200);
                assert!(p.is_gzip);
                let gz = B64.decode(&p.body_b64).unwrap();
                assert!(gz.len() <= MAX_K8S_PROXY_RESPONSE_BODY_BYTES);
            }
            other => panic!("expected HTTPS gzipped response, got {other:?}"),
        }

        // 3. mTLS client certificate verified by WebPkiClientVerifier.
        let mut no_client_cert =
            base_proxy_req(&format!("https://{mtls_addr}"), "/apis/apps/v1/deployments");
        no_client_cert.method = "PATCH".to_owned();
        no_client_cert.ca_pem = Some(fix.ca_pem.clone());
        assert_error_code(
            dispatch_proxy(&disp, no_client_cert).await,
            ErrorCode::AgentUnreachable,
        );

        let mut mtls_req =
            base_proxy_req(&format!("https://{mtls_addr}"), "/apis/apps/v1/deployments");
        mtls_req.method = "PATCH".to_owned();
        mtls_req.content_type = Some("application/apply-patch+yaml".to_owned());
        mtls_req.body_b64 = Some(B64.encode(b"kind: Deployment"));
        mtls_req.ca_pem = Some(fix.ca_pem.clone());
        mtls_req.client_cert_pem = Some(fix.client_cert_pem.clone());
        mtls_req.client_key_pem = Some(Zeroizing::new(fix.client_key_pem.clone()));
        match dispatch_proxy(&disp, mtls_req).await {
            AgentResponse::K8sApiProxied(p) => assert_eq!(p.status, 200),
            other => panic!("expected mTLS 200 response, got {other:?}"),
        }

        stop.cancel();
    }
}
