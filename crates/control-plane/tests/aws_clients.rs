#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use common::SigV4Credentials;
use control_plane::aws::{
    ALLOWED_SECRET_OVERLAY_KEYS, AwsClientError, AwsCredentialProvider, KmsClient,
    SecretsManagerClient, StsClient, apply_secrets_manager_overlay, generate_eks_token,
    generate_rds_auth_token,
};
use control_plane::config::{AppConfig, AwsEnvConfig};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

fn base_aws_cfg(region: &str) -> AwsEnvConfig {
    AwsEnvConfig {
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        web_identity_token_file: None,
        role_arn: None,
        role_session_name: "test-session".to_owned(),
        container_credentials_full_uri: None,
        container_authorization_token_file: None,
        container_authorization_token: None,
        container_credentials_relative_uri: None,
        ec2_metadata_disabled: true,
        region: Some(region.to_owned()),
        secrets_manager_secret_id: None,
        sts_endpoint_override: None,
        ecs_endpoint_override: None,
        imds_endpoint_override: None,
        kms_endpoint_override: None,
        secrets_manager_endpoint_override: None,
    }
}

async fn spawn_mock(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn parse_amz_json(headers: &HeaderMap, raw: &[u8]) -> Value {
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/x-amz-json-1.1")
    );
    serde_json::from_slice(raw).unwrap()
}

#[derive(Clone, Default)]
struct CredMockState {
    hits: Arc<AtomicUsize>,
    near_expiry: Arc<AtomicBool>,
    last_auth: Arc<tokio::sync::Mutex<Option<String>>>,
}

#[tokio::test]
async fn aws_credential_chain_cache_early_refresh_irsa_ecs_imds_and_ssrf_guard() {
    // 1. Pod Identity URI SSRF allow/deny validation via AppConfig & AwsCredentialProvider
    let pod_cfg = |uri: &'static str| {
        AppConfig::from_vars([
            ("DATABASE_URL", "postgres://app:pw@127.0.0.1:5432/k8s"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", uri),
        ])
    };
    for ok_uri in [
        "http://169.254.170.23/v1/credentials",
        "http://169.254.170.2/v2/credentials/abc",
        "http://127.0.0.1:8123/creds",
    ] {
        assert!(pod_cfg(ok_uri).is_ok(), "expected allow for {ok_uri}");
    }

    for bad in [
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.12/creds",
        "http://pod-creds.example.com/creds",
        "https://user:pass@localhost/creds",
    ] {
        assert!(
            pod_cfg(bad).is_err(),
            "expected AppConfig SSRF rejection for {bad}"
        );
        let mut cfg = base_aws_cfg("us-east-1");
        cfg.container_credentials_full_uri = Some(bad.to_owned());
        assert!(
            AwsCredentialProvider::new(cfg)
                .unwrap()
                .resolve_credentials()
                .await
                .is_err(),
            "expected runtime SSRF rejection for {bad}"
        );
    }

    // 2. Static credentials resolve without hitting metadata endpoints
    let mut static_cfg = base_aws_cfg("us-east-1");
    static_cfg.access_key_id = Some("AKIASTATICTEST0001".to_owned());
    static_cfg.secret_access_key = Some(SecretString::from("static-secret-key-0001"));
    static_cfg.session_token = Some(SecretString::from("static-session-tok"));
    let static_provider = AwsCredentialProvider::new(static_cfg).unwrap();
    let static_creds = static_provider.resolve_credentials().await.unwrap();
    assert_eq!(static_creds.access_key_id, "AKIASTATICTEST0001");
    assert_eq!(
        static_creds.normalized_secret_access_key(),
        "static-secret-key-0001"
    );
    assert_eq!(
        static_creds.normalized_session_token(),
        Some("static-session-tok")
    );

    // 3. ECS Task Role caching + 5m early refresh window
    let st = CredMockState {
        hits: Arc::new(AtomicUsize::new(0)),
        near_expiry: Arc::new(AtomicBool::new(true)),
        last_auth: Arc::new(tokio::sync::Mutex::new(None)),
    };
    let ecs_app = Router::new()
        .route(
            "/v2/credentials/task-1",
            get(
                |State(s): State<CredMockState>, headers: HeaderMap| async move {
                    let count = s.hits.fetch_add(1, Ordering::SeqCst) + 1;
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    *s.last_auth.lock().await = auth;
                    let offset = if s.near_expiry.load(Ordering::SeqCst) {
                        ChronoDuration::minutes(2)
                    } else {
                        ChronoDuration::minutes(30)
                    };
                    let exp = (Utc::now() + offset).to_rfc3339();
                    Json(json!({
                        "AccessKeyId": format!("ASIATESTTASK{count:04}"),
                        "SecretAccessKey": "ecs-secret-value",
                        "Token": "ecs-session-token",
                        "Expiration": exp
                    }))
                },
            ),
        )
        .with_state(st.clone());
    let (ecs_base, ecs_srv) = spawn_mock(ecs_app).await;

    let mut ecs_cfg = base_aws_cfg("us-east-1");
    ecs_cfg.container_credentials_relative_uri = Some("/v2/credentials/task-1".to_owned());
    ecs_cfg.container_authorization_token = Some(SecretString::from("Bearer ecs-tok-xyz"));
    ecs_cfg.ecs_endpoint_override = Some(ecs_base);
    let ecs_provider = AwsCredentialProvider::new(ecs_cfg).unwrap();

    let c1 = ecs_provider.resolve_credentials().await.unwrap();
    assert_eq!(c1.access_key_id, "ASIATESTTASK0001");
    assert_eq!(
        st.last_auth.lock().await.as_deref(),
        Some("Bearer ecs-tok-xyz")
    );
    st.near_expiry.store(false, Ordering::SeqCst);
    // Expiration < 5m triggers immediate early refresh on second resolve:
    let c2 = ecs_provider.resolve_credentials().await.unwrap();
    assert_eq!(c2.access_key_id, "ASIATESTTASK0002");
    // Now Expiration is +30m, so third resolve serves from RwLock cache without HTTP:
    let c3 = ecs_provider.resolve_credentials().await.unwrap();
    assert_eq!(c3.access_key_id, "ASIATESTTASK0002");
    assert_eq!(st.hits.load(Ordering::SeqCst), 2);
    ecs_srv.abort();

    // 4. IRSA AssumeRoleWithWebIdentity XML flow
    let tmp_dir = std::env::temp_dir().join(format!("aws-irsa-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tok_file = tmp_dir.join("jwt");
    std::fs::write(&tok_file, "irsa.jwt.token.abc").unwrap();

    let irsa_seen = Arc::new(tokio::sync::Mutex::new(HashMap::<String, String>::new()));
    let irsa_app = Router::new()
        .route(
            "/",
            post(
                |State(seen): State<Arc<tokio::sync::Mutex<HashMap<String, String>>>>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    *seen.lock().await = form;
                    let exp = (Utc::now() + ChronoDuration::minutes(30)).to_rfc3339();
                    format!(
                        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                         <AccessKeyId>ASIAIRSAKEY123456</AccessKeyId>\
                         <SecretAccessKey>irsa-secret-key</SecretAccessKey>\
                         <SessionToken>irsa-session-tok</SessionToken>\
                         <Expiration>{exp}</Expiration>\
                         </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
                    )
                },
            ),
        )
        .with_state(irsa_seen.clone());
    let (irsa_base, irsa_srv) = spawn_mock(irsa_app).await;
    let mut irsa_cfg = base_aws_cfg("us-west-2");
    irsa_cfg.web_identity_token_file = Some(tok_file.clone());
    irsa_cfg.role_arn = Some("arn:aws:iam::123456789012:role/k8sagents-cp".to_owned());
    irsa_cfg.sts_endpoint_override = Some(irsa_base);
    let irsa_creds = AwsCredentialProvider::new(irsa_cfg)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap();
    assert_eq!(irsa_creds.access_key_id, "ASIAIRSAKEY123456");
    let form_map = irsa_seen.lock().await;
    assert_eq!(
        form_map.get("Action").map(String::as_str),
        Some("AssumeRoleWithWebIdentity")
    );
    assert_eq!(
        form_map.get("WebIdentityToken").map(String::as_str),
        Some("irsa.jwt.token.abc")
    );
    irsa_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 5. EC2 IMDSv2 token + role + credentials chain
    let imds_app = Router::new()
        .route(
            "/latest/api/token",
            put(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get("x-aws-ec2-metadata-token-ttl-seconds")
                        .and_then(|v| v.to_str().ok()),
                    Some("21600")
                );
                "imds-v2-session-tok"
            }),
        )
        .route(
            "/latest/meta-data/iam/security-credentials/",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get("x-aws-ec2-metadata-token")
                        .and_then(|v| v.to_str().ok()),
                    Some("imds-v2-session-tok")
                );
                "cp-ec2-role"
            }),
        )
        .route(
            "/latest/meta-data/iam/security-credentials/cp-ec2-role",
            get(|| async move {
                let exp = (Utc::now() + ChronoDuration::minutes(30)).to_rfc3339();
                Json(json!({
                    "AccessKeyId": "ASIAIMDSKEY999999",
                    "SecretAccessKey": "imds-secret-val",
                    "Token": "imds-sts-tok",
                    "Expiration": exp
                }))
            }),
        );
    let (imds_base, imds_srv) = spawn_mock(imds_app).await;
    let mut imds_cfg = base_aws_cfg("eu-central-1");
    imds_cfg.ec2_metadata_disabled = false;
    imds_cfg.imds_endpoint_override = Some(imds_base);
    let imds_creds = AwsCredentialProvider::new(imds_cfg)
        .unwrap()
        .resolve_credentials()
        .await
        .unwrap();
    assert_eq!(imds_creds.access_key_id, "ASIAIMDSKEY999999");
    imds_srv.abort();
}

#[tokio::test]
async fn kms_secrets_manager_sts_assume_role_eks_and_rds_iam_work() {
    let raw_dek = [0x5Au8; 32];
    let wrapped_blob = b"mock-kms-ciphertext-dek-v1";

    let kms_app = Router::new().route(
        "/",
        post(
            move |headers: HeaderMap, raw_body: axum::body::Bytes| async move {
                let body = parse_amz_json(&headers, &raw_body);
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAKMSTEST/"));
                let target = headers
                    .get("x-amz-target")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match target {
                    "TrentService.GenerateDataKey" => {
                        assert_eq!(body["KeySpec"], "AES_256");
                        assert_eq!(body["EncryptionContext"]["workspace_id"], "ws-1");
                        (
                            StatusCode::OK,
                            Json(json!({
                                "CiphertextBlob": BASE64.encode(wrapped_blob),
                                "Plaintext": BASE64.encode(raw_dek),
                                "KeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"
                            })),
                        )
                    }
                    "TrentService.Decrypt" => {
                        if body["EncryptionContext"]["workspace_id"] != "ws-1" {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "__type": "InvalidCiphertextException" })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "Plaintext": BASE64.encode(raw_dek) })),
                        )
                    }
                    other => panic!("unexpected KMS target: {other}"),
                }
            },
        ),
    );
    let (kms_base, kms_srv) = spawn_mock(kms_app).await;

    let mut kms_cfg = base_aws_cfg("us-east-1");
    kms_cfg.access_key_id = Some("AKIAKMSTEST".to_owned());
    kms_cfg.secret_access_key = Some(SecretString::from("kms-secret-access-key"));
    kms_cfg.kms_endpoint_override = Some(kms_base);
    let provider = Arc::new(AwsCredentialProvider::new(kms_cfg.clone()).unwrap());
    let kms = KmsClient::new(provider.clone(), &kms_cfg).unwrap();

    let mut ctx = BTreeMap::new();
    ctx.insert("workspace_id".to_owned(), "ws-1".to_owned());
    let generated = kms.generate_data_key("alias/cp-cmk", &ctx).await.unwrap();
    assert_eq!(generated.plaintext_dek.as_slice(), &raw_dek);
    assert_eq!(generated.ciphertext_blob, wrapped_blob);

    let dec = kms
        .decrypt(&generated.ciphertext_blob, Some("alias/cp-cmk"), &ctx)
        .await
        .unwrap();
    assert_eq!(dec.as_slice(), &raw_dek);

    let mut bad_ctx = BTreeMap::new();
    bad_ctx.insert("workspace_id".to_owned(), "ws-2".to_owned());
    assert!(matches!(
        kms.decrypt(&generated.ciphertext_blob, None, &bad_ctx)
            .await,
        Err(AwsClientError::HttpStatus { status: 400, .. })
    ));
    kms_srv.abort();

    // Secrets Manager GetSecretValue + allowlisted boot overlay
    let sm_app = Router::new().route(
        "/",
        post(
            |headers: HeaderMap, raw_body: axum::body::Bytes| async move {
                let body = parse_amz_json(&headers, &raw_body);
                assert_eq!(
                    headers.get("x-amz-target").and_then(|v| v.to_str().ok()),
                    Some("secretsmanager.GetSecretValue")
                );
                assert_eq!(body["SecretId"], "prod/k8sagents/boot");
                Json(json!({
                    "SecretString": json!({
                        "JWT_SECRET": "sm-injected-jwt-secret-must-be-32-bytes",
                        "DATABASE_URL": "postgres://app:sm@127.0.0.1:5432/k8sagents",
                        "CRYPTO_BACKEND": "master_key",
                        "UNALLOWED_FLAG": "ignored"
                    }).to_string()
                }))
            },
        ),
    );
    let (sm_base, sm_srv) = spawn_mock(sm_app).await;
    let mut sm_cfg = kms_cfg.clone();
    sm_cfg.secrets_manager_endpoint_override = Some(sm_base);
    let sm = SecretsManagerClient::new(provider.clone(), &sm_cfg).unwrap();
    let secret_payload = sm.get_secret_value("prod/k8sagents/boot").await.unwrap();
    let mut env_vars = HashMap::from([("CRYPTO_BACKEND".to_owned(), "kms".to_owned())]);
    let applied =
        apply_secrets_manager_overlay(&mut env_vars, secret_payload.expose_secret()).unwrap();
    assert_eq!(applied, 2);
    assert_eq!(ALLOWED_SECRET_OVERLAY_KEYS.len(), 5);
    assert_eq!(
        env_vars.get("JWT_SECRET").map(String::as_str),
        Some("sm-injected-jwt-secret-must-be-32-bytes")
    );
    assert_eq!(
        env_vars.get("CRYPTO_BACKEND").map(String::as_str),
        Some("kms"),
        "non-allowlisted keys in Secrets Manager JSON must NEVER overwrite env"
    );
    assert!(!env_vars.contains_key("UNALLOWED_FLAG"));
    sm_srv.abort();

    // STS AssumeRole mock + deterministic EKS & RDS IAM presigned token tests
    let sts_app = Router::new().route(
        "/",
        post(|Form(form): Form<HashMap<String, String>>| async move {
            assert_eq!(form.get("Action").map(String::as_str), Some("AssumeRole"));
            assert_eq!(form.get("ExternalId").map(String::as_str), Some("ext-99"));
            "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
             <AccessKeyId>ASIAASSUMED999</AccessKeyId>\
             <SecretAccessKey>assumed-secret</SecretAccessKey>\
             <SessionToken>assumed-tok</SessionToken>\
             <Expiration>2099-01-01T00:00:00Z</Expiration>\
             </Credentials></AssumeRoleResult></AssumeRoleResponse>"
        }),
    );
    let (sts_base, sts_srv) = spawn_mock(sts_app).await;
    let mut sts_cfg = kms_cfg;
    sts_cfg.sts_endpoint_override = Some(sts_base);
    let sts = StsClient::new(provider, &sts_cfg).unwrap();
    let assumed = sts
        .assume_role(
            "arn:aws:iam::123456789012:role/tenant-eks",
            "k8sagents-probe",
            Some("ext-99"),
        )
        .await
        .unwrap();
    assert_eq!(assumed.creds.access_key_id, "ASIAASSUMED999");
    sts_srv.abort();

    let fixed_now = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();
    let fixed_creds = SigV4Credentials {
        access_key_id: "AKIAEXAMPLE12345".to_owned(),
        secret_access_key: SecretString::from("example-secret-key-for-sigv4-signing"),
        session_token: Some(SecretString::from("FwoGZXIvYXdzTEST")),
    };
    let eks_tok = generate_eks_token(&fixed_creds, "prod-eks-01", "us-east-1", fixed_now).unwrap();
    let raw_eks = eks_tok.expose_secret();
    let encoded_url = raw_eks.strip_prefix("k8s-aws-v1.").unwrap();
    let decoded_url = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded_url).unwrap()).unwrap();
    fn q<'a>(m: &'a HashMap<String, String>, k: &str) -> Option<&'a str> {
        m.get(k).map(String::as_str)
    }
    let parsed_eks = Url::parse(&decoded_url).unwrap();
    assert_eq!(parsed_eks.host_str(), Some("sts.us-east-1.amazonaws.com"));
    let qs: HashMap<String, String> = parsed_eks.query_pairs().into_owned().collect();
    assert_eq!(q(&qs, "Action"), Some("GetCallerIdentity"));
    assert_eq!(q(&qs, "X-Amz-Expires"), Some("60"));
    assert_eq!(q(&qs, "X-Amz-SignedHeaders"), Some("host;x-k8s-aws-id"));
    assert_eq!(q(&qs, "X-Amz-Security-Token"), Some("FwoGZXIvYXdzTEST"));
    assert_eq!(q(&qs, "X-Amz-Signature").map(str::len), Some(64));

    let rds_tok = generate_rds_auth_token(
        &fixed_creds,
        "db.abc.us-east-1.rds.amazonaws.com",
        5432,
        "us-east-1",
        "iam_app_user",
        fixed_now,
    )
    .unwrap();
    let rds_str = rds_tok.expose_secret();
    assert!(rds_str.starts_with("db.abc.us-east-1.rds.amazonaws.com:5432/?"));
    let parsed_rds = Url::parse(&format!("https://{rds_str}")).unwrap();
    let rds_qs: HashMap<String, String> = parsed_rds.query_pairs().into_owned().collect();
    assert_eq!(q(&rds_qs, "Action"), Some("connect"));
    assert_eq!(q(&rds_qs, "DBUser"), Some("iam_app_user"));
    assert_eq!(q(&rds_qs, "X-Amz-Expires"), Some("900"));
    assert_eq!(q(&rds_qs, "X-Amz-Signature").map(str::len), Some(64));
    assert!(
        generate_rds_auth_token(
            &fixed_creds,
            "https://bad",
            5432,
            "us-east-1",
            "u",
            fixed_now
        )
        .is_err()
    );
    assert!(
        generate_rds_auth_token(&fixed_creds, "db.local", 0, "us-east-1", "u", fixed_now).is_err()
    );
}
