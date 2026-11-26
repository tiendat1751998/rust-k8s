#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{Duration as ChronoDuration, Utc};
use common::WorkspaceId;
use k8s_agent::backup::aws_creds::AwsCredentialProvider;
use k8s_agent::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriteOnlyClient};
use k8s_agent::config::{AgentConfig, AwsEnvConfig};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CapturedReq {
    method_path: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> CapturedReq {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading mock HTTP request");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap().to_owned();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap();
    let path = parts.next().unwrap();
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
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[hdr_end..hdr_end + content_len]).into_owned();
    CapturedReq {
        method_path: format!("{method} {path}"),
        headers,
        body,
    }
}

async fn spawn_http_mock<F, Fut>(handler: F) -> String
where
    F: Fn(CapturedReq) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (u16, String)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let req = read_http_req(&mut sock).await;
                let (status, body) = h(req).await;
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn empty_aws_env() -> AwsEnvConfig {
    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_testsecret");
    AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_HOSTNAME", "aws-test-node"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AWS_EC2_METADATA_DISABLED", "true"),
        ("AWS_REGION", "us-west-2"),
    ])
    .unwrap()
    .aws_creds
}

#[tokio::test]
async fn static_session_token_signs_x_amz_security_token_into_s3_requests() {
    let captured_headers: Arc<Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_headers);
    let endpoint = spawn_http_mock(move |req| {
        let cap = Arc::clone(&cap_clone);
        async move {
            cap.lock().await.push(req.headers);
            (200, String::new())
        }
    })
    .await;

    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_testsecret");
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_HOSTNAME", "aws-sts-node"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AWS_ACCESS_KEY_ID", "ASIASTATICKEY00001"),
        ("AWS_SECRET_ACCESS_KEY", "static-secret-key"),
        ("AWS_SESSION_TOKEN", "sts-temp-token-xyz"),
        ("AWS_REGION", "us-west-2"),
        ("AWS_ENDPOINT_URL", endpoint.as_str()),
    ])
    .unwrap();

    let provider = Arc::new(AwsCredentialProvider::new(cfg.aws_creds).unwrap());
    let client = S3WriteOnlyClient::with_provider(
        Some(endpoint),
        "us-west-2".to_owned(),
        DEFAULT_S3_PART_SIZE_BYTES,
        provider,
    )
    .unwrap()
    .with_insecure_http_for_tests(true);

    client
        .put_object("worm-bucket", "nightly/run.k8sbk", b"payload".to_vec())
        .await
        .unwrap();

    let headers_list = captured_headers.lock().await;
    assert_eq!(headers_list.len(), 1);
    let h = &headers_list[0];
    assert_eq!(
        h.get("x-amz-security-token").map(String::as_str),
        Some("sts-temp-token-xyz")
    );
    let authz = h.get("authorization").unwrap();
    assert!(authz.contains("x-amz-security-token"));
}

#[tokio::test]
async fn irsa_pod_identity_ecs_imdsv2_and_cache_refresh_chain() {
    let tmp = TempDirGuard::new("aws_chain");

    // 1. IRSA mock STS server + 5-min early TTL refresh test.
    let sts_calls = Arc::new(AtomicUsize::new(0));
    let sts_calls_srv = Arc::clone(&sts_calls);
    let sts_url = spawn_http_mock(move |req| {
        let cnt = Arc::clone(&sts_calls_srv);
        async move {
            let n = cnt.fetch_add(1, Ordering::SeqCst) + 1;
            assert!(req.body.contains("Action=AssumeRoleWithWebIdentity"));
            assert!(req.body.contains("WebIdentityToken=jwt-irsa-token"));
            let exp = if n == 1 {
                Utc::now() + ChronoDuration::minutes(2)
            } else {
                Utc::now() + ChronoDuration::hours(1)
            };
            (
                200,
                format!(
                    "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                     <AccessKeyId>ASIAIRSA{n}</AccessKeyId>\
                     <SecretAccessKey>irsa-sec-{n}</SecretAccessKey>\
                     <SessionToken>irsa-tok-{n}</SessionToken>\
                     <Expiration>{}</Expiration>\
                     </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
                    exp.to_rfc3339()
                ),
            )
        }
    })
    .await;

    let token_path = tmp.0.join("irsa.jwt");
    fs::write(&token_path, "jwt-irsa-token\n").unwrap();
    let mut irsa_env = empty_aws_env();
    irsa_env.web_identity_token_file = Some(token_path);
    irsa_env.role_arn = Some("arn:aws:iam::123456789012:role/irsa".to_owned());
    irsa_env.sts_endpoint_override = Some(sts_url);

    let irsa_provider = AwsCredentialProvider::new(irsa_env).unwrap();
    let c1 = irsa_provider.resolve_credentials().await.unwrap();
    assert_eq!(c1.access_key_id, "ASIAIRSA1");
    let c2 = irsa_provider.resolve_credentials().await.unwrap();
    assert_eq!(c2.access_key_id, "ASIAIRSA2");
    let c3 = irsa_provider.resolve_credentials().await.unwrap();
    assert_eq!(c3.access_key_id, "ASIAIRSA2");
    assert_eq!(sts_calls.load(Ordering::SeqCst), 2);

    // 2. EKS Pod Identity mock server.
    let pod_url = spawn_http_mock(|req| async move {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("pod-token-abc")
        );
        (
            200,
            json!({
                "AccessKeyId": "ASIAPODID1",
                "SecretAccessKey": "pod-sec",
                "Token": "pod-sts-tok",
                "Expiration": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
            })
            .to_string(),
        )
    })
    .await;
    let pod_tok_path = tmp.0.join("pod.tok");
    fs::write(&pod_tok_path, "pod-token-abc").unwrap();
    let mut pod_env = empty_aws_env();
    pod_env.container_credentials_full_uri = Some(format!("{pod_url}/v1/credentials"));
    pod_env.container_authorization_token_file = Some(pod_tok_path);
    let pod_creds = AwsCredentialProvider::new(pod_env)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap();
    assert_eq!(pod_creds.access_key_id, "ASIAPODID1");
    assert_eq!(pod_creds.normalized_session_token(), Some("pod-sts-tok"));

    // 3. ECS Task Role mock server.
    let ecs_url = spawn_http_mock(|_req| async move {
        (
            200,
            json!({
                "AccessKeyId": "ASIAECS1",
                "SecretAccessKey": "ecs-sec",
                "Token": "ecs-tok",
                "Expiration": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
            })
            .to_string(),
        )
    })
    .await;
    let mut ecs_env = empty_aws_env();
    ecs_env.container_credentials_relative_uri = Some("/v2/credentials/ecs-role".to_owned());
    ecs_env.ecs_endpoint_override = Some(ecs_url);
    let ecs_creds = AwsCredentialProvider::new(ecs_env)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap();
    assert_eq!(ecs_creds.access_key_id, "ASIAECS1");

    // 4. EC2 IMDSv2 mock server (`PUT /latest/api/token` -> `GET role` -> `GET role creds`).
    let imds_url = spawn_http_mock(|req| async move {
        match req.method_path.as_str() {
            "PUT /latest/api/token" => {
                assert!(
                    req.headers
                        .contains_key("x-aws-ec2-metadata-token-ttl-seconds")
                );
                (200, "imds-v2-session-tok".to_owned())
            }
            "GET /latest/meta-data/iam/security-credentials/" => {
                assert_eq!(
                    req.headers
                        .get("x-aws-ec2-metadata-token")
                        .map(String::as_str),
                    Some("imds-v2-session-tok")
                );
                (200, "node-role\n".to_owned())
            }
            "GET /latest/meta-data/iam/security-credentials/node-role" => {
                assert_eq!(
                    req.headers
                        .get("x-aws-ec2-metadata-token")
                        .map(String::as_str),
                    Some("imds-v2-session-tok")
                );
                (
                    200,
                    json!({
                        "Code": "Success",
                        "AccessKeyId": "ASIAIMDS1",
                        "SecretAccessKey": "imds-sec",
                        "Token": "imds-tok",
                        "Expiration": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
                    })
                    .to_string(),
                )
            }
            other => panic!("unexpected IMDS route: {other}"),
        }
    })
    .await;
    let mut imds_env = empty_aws_env();
    imds_env.ec2_metadata_disabled = false;
    imds_env.imds_endpoint_override = Some(imds_url.clone());
    let imds_creds = AwsCredentialProvider::new(imds_env)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap();
    assert_eq!(imds_creds.access_key_id, "ASIAIMDS1");
    assert_eq!(imds_creds.normalized_session_token(), Some("imds-tok"));

    // Verify AWS_EC2_METADATA_DISABLED=true refuses IMDS fallback.
    let mut disabled_env = empty_aws_env();
    disabled_env.ec2_metadata_disabled = true;
    disabled_env.imds_endpoint_override = Some(imds_url);
    assert!(
        AwsCredentialProvider::new(disabled_env)
            .unwrap()
            .resolve_credentials()
            .await
            .is_err()
    );
}
