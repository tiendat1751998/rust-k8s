#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State as AxumState};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::put;
use common::{BackupDestKind, BackupDriver, BackupRunId, PolicyId, SecretRefName, WorkspaceId};
use control_plane::backups::verify::{
    S3AuditorClient, S3AuditorConfig, verify_s3_artifact_with_client,
};
use k8s_agent::backup::crypto_stream::{parse_x25519_private_key, parse_x25519_public_key};
use k8s_agent::backup::s3_writer::{ParsedS3Uri, S3WriteOnlyClient, S3WriterConfig};
use k8s_agent::backup::{
    BackupRequest, BackupRuntimeConfig, RestoreExecRequest, execute_run_backup, execute_run_restore,
};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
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

fn gen_x25519_pair_hex() -> (Zeroizing<String>, String, [u8; 32], Zeroizing<[u8; 32]>) {
    let mut raw_priv = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_priv.as_mut());
    let static_sec = StaticSecret::from(*raw_priv);
    let pub_key = PublicKey::from(&static_sec);
    let priv_hex = Zeroizing::new(hex::encode(*raw_priv));
    let pub_hex = hex::encode(pub_key.as_bytes());
    (priv_hex, pub_hex, *pub_key.as_bytes(), raw_priv)
}

#[derive(Default)]
struct MockS3Store {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    uploads: Mutex<BTreeMap<String, BTreeMap<u32, Vec<u8>>>>,
    auth_headers: Mutex<Vec<String>>,
    head_count: AtomicUsize,
    range_get_count: AtomicUsize,
    full_get_count: AtomicUsize,
}

async fn spawn_mock_s3() -> (SocketAddr, Arc<MockS3Store>, CancellationToken) {
    let store = Arc::new(MockS3Store::default());
    let app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(mock_s3_put)
                .post(mock_s3_post)
                .head(mock_s3_head)
                .get(mock_s3_get),
        )
        .with_state(Arc::clone(&store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let shutdown = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, store, cancel)
}

async fn mock_s3_put(
    AxumState(store): AxumState<Arc<MockS3Store>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 "),
        "expected SigV4 auth header"
    );
    store.auth_headers.lock().unwrap().push(auth);

    let full_key = format!("{bucket}/{key}");
    if let (Some(upload_id), Some(part_str)) = (q.get("uploadId"), q.get("partNumber")) {
        let part_num: u32 = part_str.parse().unwrap();
        let mut uploads = store.uploads.lock().unwrap();
        let parts = uploads.entry(upload_id.clone()).or_default();
        parts.insert(part_num, body.to_vec());
        return (
            StatusCode::OK,
            [("etag", format!("\"part-{part_num}\""))],
            "",
        )
            .into_response();
    }
    store
        .objects
        .lock()
        .unwrap()
        .insert(full_key, body.to_vec());
    (StatusCode::OK, [("etag", "\"single-etag\"".to_owned())], "").into_response()
}

async fn mock_s3_post(
    AxumState(store): AxumState<Arc<MockS3Store>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 "),
        "expected SigV4 auth header"
    );
    store.auth_headers.lock().unwrap().push(auth);

    let full_key = format!("{bucket}/{key}");
    if q.contains_key("uploads") {
        let upload_id = Uuid::new_v4().to_string();
        store
            .uploads
            .lock()
            .unwrap()
            .insert(upload_id.clone(), BTreeMap::new());
        let xml = format!(
            "<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{key}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
        );
        return (StatusCode::OK, xml).into_response();
    }
    if let Some(upload_id) = q.get("uploadId") {
        let parts = store.uploads.lock().unwrap().remove(upload_id).unwrap();
        let mut merged = Vec::new();
        for (_n, bytes) in parts {
            merged.extend_from_slice(&bytes);
        }
        store.objects.lock().unwrap().insert(full_key, merged);
        return (
            StatusCode::OK,
            "<CompleteMultipartUploadResult><ETag>\"mp-etag\"</ETag></CompleteMultipartUploadResult>",
        )
            .into_response();
    }
    StatusCode::BAD_REQUEST.into_response()
}

async fn mock_s3_head(
    AxumState(store): AxumState<Arc<MockS3Store>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 "),
        "expected SigV4 on HEAD"
    );
    store.head_count.fetch_add(1, Ordering::Relaxed);
    let full_key = format!("{bucket}/{key}");
    let objs = store.objects.lock().unwrap();
    if let Some(data) = objs.get(&full_key) {
        (
            StatusCode::OK,
            [
                ("content-length", data.len().to_string()),
                ("x-amz-object-lock-mode", "COMPLIANCE".to_owned()),
            ],
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_s3_get(
    AxumState(store): AxumState<Arc<MockS3Store>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let presigned_ok = q
        .get("X-Amz-Algorithm")
        .is_some_and(|v| v == "AWS4-HMAC-SHA256")
        && q.get("X-Amz-Signature").is_some_and(|v| !v.is_empty())
        && q.get("X-Amz-Credential")
            .is_some_and(|c| c.starts_with("AKIAREADONLYAUDITOR1/"));
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 ") || presigned_ok,
        "expected SigV4 header or Read-Only Auditor pre-signed GET"
    );
    let full_key = format!("{bucket}/{key}");
    let objs = store.objects.lock().unwrap();
    let Some(data) = objs.get(&full_key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        store.range_get_count.fetch_add(1, Ordering::Relaxed);
        assert_eq!(range, "bytes=0-255");
        let end = data.len().min(256);
        return (
            StatusCode::PARTIAL_CONTENT,
            Bytes::copy_from_slice(&data[..end]),
        )
            .into_response();
    }
    store.full_get_count.fetch_add(1, Ordering::Relaxed);
    (StatusCode::OK, Bytes::copy_from_slice(data)).into_response()
}

#[tokio::test]
async fn live_mock_s3_agent_multipart_upload_and_ro_auditor_verify_plus_ssrf_guard() {
    let (s3_addr, s3_store, s3_cancel) = spawn_mock_s3().await;
    let endpoint = format!("http://{s3_addr}");
    let (_priv_hex, pub_hex, pub_bytes, priv_bytes) = gen_x25519_pair_hex();
    let ws_id = WorkspaceId::from_uuid(Uuid::from_u128(1));
    let policy_id = PolicyId::new_v4();
    let run_id = BackupRunId::new_v4();

    let tmp = TempDirGuard::new("k8s-mock-s3-vol");
    let src_dir = tmp.path().join("src");
    let restore_dir = tmp.path().join("restored");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("data.bin"), vec![0x5Au8; 180_000]).unwrap();

    let agent_cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: Some(S3WriterConfig {
            endpoint_url: Some(endpoint.clone()),
            region: "us-east-1".into(),
            access_key_id: SecretString::from("AKIAWRITEONLYAGENT01"),
            secret_access_key: SecretString::from("write-only-secret-key"),
            part_size_bytes: 64 * 1024,
            allow_insecure_http_for_tests: true,
        }),
        aws_creds: None,
        secret_overrides: Default::default(),
        allowed_volume_roots: vec![std::env::temp_dir()],
        allowed_local_nfs_roots: vec![std::env::temp_dir()],
    };
    let manifest = execute_run_backup(
        &agent_cfg,
        BackupRequest {
            run_id,
            policy_id,
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src_dir.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOLUME_BACKUP_REF").unwrap(),
            x25519_public_key: pub_hex.clone(),
            dest_kind: BackupDestKind::S3Worm,
            dest_uri: "s3://worm-bucket/nightly".into(),
        },
    )
    .await
    .unwrap();

    assert!(
        manifest
            .artifact_uri
            .starts_with("s3://worm-bucket/nightly/")
    );
    assert!(
        s3_store
            .auth_headers
            .lock()
            .unwrap()
            .iter()
            .all(|h| h.contains("AKIAWRITEONLYAGENT01"))
    );

    let auditor_cfg = S3AuditorConfig {
        endpoint_url: Some(endpoint),
        region: "us-east-1".into(),
        access_key_id: SecretString::from("AKIAREADONLYAUDITOR1"),
        secret_access_key: SecretString::from("read-only-auditor-secret"),
        allow_insecure_http_for_tests: true,
    };
    let auditor = S3AuditorClient::new(auditor_cfg).unwrap();
    let verify_ok = verify_s3_artifact_with_client(
        &auditor,
        &manifest.artifact_uri,
        &manifest.sha256_manifest,
        &pub_bytes,
    )
    .await
    .unwrap();
    assert_eq!(verify_ok.object_lock_mode.as_deref(), Some("COMPLIANCE"));
    assert_eq!(s3_store.head_count.load(Ordering::Relaxed), 1);
    assert_eq!(s3_store.range_get_count.load(Ordering::Relaxed), 1);
    assert_eq!(s3_store.full_get_count.load(Ordering::Relaxed), 1);

    let parsed_s3 = ParsedS3Uri::parse(&manifest.artifact_uri).unwrap();
    let full_key = format!("{}/{}", parsed_s3.bucket, parsed_s3.key);
    {
        let mut guard = s3_store.objects.lock().unwrap();
        let bytes = guard.get_mut(&full_key).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
    }
    assert!(
        verify_s3_artifact_with_client(
            &auditor,
            &manifest.artifact_uri,
            &manifest.sha256_manifest,
            &pub_bytes,
        )
        .await
        .is_err()
    );

    for evil_ep in [
        "http://169.254.169.254",
        "https://127.0.0.1:9000",
        "https://10.0.0.5:9000",
    ] {
        let evil_cfg = S3AuditorConfig {
            endpoint_url: Some(evil_ep.into()),
            region: "us-east-1".into(),
            access_key_id: SecretString::from("AKIA1"),
            secret_access_key: SecretString::from("sec1"),
            allow_insecure_http_for_tests: false,
        };
        assert!(S3AuditorClient::new(evil_cfg).is_err());
    }

    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();
    let nfs_run_id = BackupRunId::new_v4();
    let nfs_manifest = execute_run_backup(
        &agent_cfg,
        BackupRequest {
            run_id: nfs_run_id,
            policy_id,
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src_dir.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOLUME_BACKUP_REF").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap();
    let _ = (
        S3WriteOnlyClient::new,
        parse_x25519_public_key,
        parse_x25519_private_key,
    );
    let priv_hex_str = Zeroizing::new(hex::encode(*priv_bytes));
    // Verify S3Worm restore fails fast without control-plane presigned_get_url (no s3:GetObject on agent)
    assert!(
        execute_run_restore(
            &agent_cfg,
            RestoreExecRequest {
                run_id: BackupRunId::new_v4(),
                source_run_id: run_id,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: restore_dir.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOLUME_BACKUP_REF").unwrap(),
                dest_kind: BackupDestKind::S3Worm,
                artifact_uri: manifest.artifact_uri,
                dry_run: true,
                x25519_private_key: SecretString::from(priv_hex_str.to_string()),
                presigned_get_url: None,
                expected_sha256_manifest: Some(manifest.sha256_manifest.clone()),
            },
        )
        .await
        .is_err()
    );

    execute_run_restore(
        &agent_cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: nfs_run_id,
            driver: BackupDriver::VolumeDir,
            target_path_or_db: restore_dir.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOLUME_BACKUP_REF").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: nfs_manifest.artifact_uri,
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex_str.to_string()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(nfs_manifest.sha256_manifest.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(restore_dir.join("data.bin")).unwrap(),
        vec![0x5Au8; 180_000]
    );

    s3_cancel.cancel();
}
