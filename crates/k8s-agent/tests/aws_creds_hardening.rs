#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{Duration as ChronoDuration, Utc};
use common::WorkspaceId;
use k8s_agent::backup::aws_creds::AwsCredentialProvider;
use k8s_agent::backup::s3_writer::S3WriterError;
use k8s_agent::config::{AgentConfig, AwsEnvConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::sleep;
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

async fn spawn_http_mock<F, Fut>(handler: F) -> String
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (u16, String)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let first_line = String::from_utf8_lossy(&buf[..hdr_end])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, body) = h(format!("{method} {path}")).await;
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
async fn aws_creds_ssrf_role_sanitization_bounded_scrub_and_singleflight() {
    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_testsecret");

    for bad_uri in [
        "http://user:pw@127.0.0.1/v1/credentials",
        "https://user@localhost/v1/credentials",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/v1/credentials",
        "https://[::ffff:169.254.169.254]/v1/credentials",
        "https://10.0.0.5/v1/credentials",
        "https://evil.example.com/v1/credentials",
        "ftp://127.0.0.1/v1/credentials",
    ] {
        let cfg_err = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_HOSTNAME", "edge-ssrf-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", bad_uri),
        ]);
        assert!(
            cfg_err.is_err(),
            "AgentConfig must eagerly reject `{bad_uri}`"
        );

        let mut runtime_env = empty_aws_env();
        runtime_env.container_credentials_full_uri = Some(bad_uri.to_owned());
        let provider = AwsCredentialProvider::new(runtime_env).unwrap();
        let err = provider
            .resolve_credentials()
            .await
            .expect_err("runtime Pod Identity resolver must reject SSRF/userinfo URI");
        assert!(
            matches!(err, S3WriterError::InvalidUri(_)),
            "expected InvalidUri for `{bad_uri}`, got {err:?}"
        );
    }

    for ok_uri in [
        "https://LocalHost:8443/v1/credentials",
        "https://127.0.0.1:8443/v1/credentials",
        "https://[::1]:8443/v1/credentials",
        "http://169.254.170.2/v2/credentials/abc",
        "http://169.254.170.23/v1/credentials",
        "http://[fd00:ec2::23]/v1/credentials",
    ] {
        assert!(
            AgentConfig::from_vars([
                (
                    "CONTROL_PLANE_URL",
                    "wss://cp.internal/api/v1/agents/tunnel"
                ),
                ("AGENT_AUTH_TOKEN", auth.as_str()),
                ("AGENT_HOSTNAME", "edge-ok-01"),
                ("AGENT_OS_PAGE_SIZE", "4096"),
                ("AWS_CONTAINER_CREDENTIALS_FULL_URI", ok_uri),
            ])
            .is_ok(),
            "AgentConfig must allow official Pod Identity / loopback URI `{ok_uri}`"
        );
    }

    for bad_role in [
        "../../user-data\n",
        "role/sub\n",
        "role?x=1\n",
        "role#frag\n",
        "bad role\n",
    ] {
        let role_val = bad_role.to_owned();
        let imds_url = spawn_http_mock(move |method_path| {
            let rv = role_val.clone();
            async move {
                match method_path.as_str() {
                    "PUT /latest/api/token" => (200, "tok".to_owned()),
                    "GET /latest/meta-data/iam/security-credentials/" => (200, rv),
                    other => panic!("unsafe role request reached server: {other}"),
                }
            }
        })
        .await;
        let mut env = empty_aws_env();
        env.ec2_metadata_disabled = false;
        env.imds_endpoint_override = Some(imds_url);
        assert!(
            AwsCredentialProvider::new(env)
                .unwrap()
                .resolve_credentials()
                .await
                .is_err(),
            "IMDSv2 must reject unsafe role name `{bad_role}`"
        );
    }

    let tmp = TempDirGuard::new("aws_bound_sf");
    let tok_path = tmp.0.join("irsa.jwt");
    fs::write(&tok_path, "jwt-irsa-token\n").unwrap();

    let err_sts = spawn_http_mock(|_| async move {
        let mut body = "sts fail token=super_sts_leak password=db_pw ".to_owned();
        body.push_str(&"X".repeat(8192));
        (500, body)
    })
    .await;
    let mut err_env = empty_aws_env();
    err_env.web_identity_token_file = Some(tok_path.clone());
    err_env.role_arn = Some("arn:aws:iam::123456789012:role/err".to_owned());
    err_env.sts_endpoint_override = Some(err_sts);
    let err = AwsCredentialProvider::new(err_env)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap_err();
    match err {
        S3WriterError::HttpStatus { status, body } => {
            assert_eq!(status, 500);
            assert!(
                body.len() <= 4096,
                "error body exceeded 4 KiB: {}",
                body.len()
            );
            assert!(
                !body.contains("super_sts_leak"),
                "leaked STS token in error body: {body}"
            );
            assert!(
                !body.contains("db_pw"),
                "leaked password in error body: {body}"
            );
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }

    let big_sts = spawn_http_mock(|_| async move {
        let pad = "a".repeat(70 * 1024);
        (200, format!("{{\"pad\":\"{pad}\"}}"))
    })
    .await;
    let mut big_env = empty_aws_env();
    big_env.web_identity_token_file = Some(tok_path.clone());
    big_env.role_arn = Some("arn:aws:iam::123456789012:role/big".to_owned());
    big_env.sts_endpoint_override = Some(big_sts);
    assert!(
        AwsCredentialProvider::new(big_env)
            .unwrap()
            .resolve_credentials()
            .await
            .is_err(),
        "expected >64 KiB STS payload to be rejected"
    );

    let sf_calls = Arc::new(AtomicUsize::new(0));
    let sf_srv = Arc::clone(&sf_calls);
    let sf_sts = spawn_http_mock(move |_| {
        let cnt = Arc::clone(&sf_srv);
        async move {
            cnt.fetch_add(1, Ordering::SeqCst);
            sleep(std::time::Duration::from_millis(60)).await;
            let exp = Utc::now() + ChronoDuration::hours(1);
            (
                200,
                format!(
                    "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                     <AccessKeyId>ASIASF00001</AccessKeyId>\
                     <SecretAccessKey>sf-secret</SecretAccessKey>\
                     <SessionToken>sf-token</SessionToken>\
                     <Expiration>{}</Expiration>\
                     </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
                    exp.to_rfc3339()
                ),
            )
        }
    })
    .await;
    let mut sf_env = empty_aws_env();
    sf_env.web_identity_token_file = Some(tok_path);
    sf_env.role_arn = Some("arn:aws:iam::123456789012:role/sf".to_owned());
    sf_env.sts_endpoint_override = Some(sf_sts);
    let sf_provider = Arc::new(AwsCredentialProvider::new(sf_env).unwrap());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&sf_provider);
        handles.push(tokio::spawn(async move { p.resolve_credentials().await }));
    }
    for h in handles {
        let creds = h.await.unwrap().unwrap();
        assert_eq!(creds.access_key_id, "ASIASF00001");
    }
    assert_eq!(
        sf_calls.load(Ordering::SeqCst),
        1,
        "concurrent refreshes must coalesce"
    );
}
