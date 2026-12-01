#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use common::{
    BackupDestKind, BackupDriver, BackupRunId, ErrorCode, PolicyId, SecretRefName, WorkspaceId,
};
use k8s_agent::backup::{
    BackupRequest, BackupRuntimeConfig, RestoreExecRequest, crypto_stream::encrypt_stream,
    execute_run_backup, execute_run_restore,
};
use rand::rngs::OsRng;
use secrecy::SecretString;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_x25519_hex() -> (String, String) {
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    (hex::encode(sk.to_bytes()), hex::encode(pk.to_bytes()))
}

#[tokio::test]
async fn empty_volume_and_nfs_allowlists_and_system_denylist_fail_closed() {
    let tmp = TempDirGuard::new("jail_empty");
    let src = tmp.path().join("src");
    let nfs = tmp.path().join("nfs");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&nfs).unwrap();
    fs::write(src.join("a.txt"), b"hello").unwrap();

    let (_priv_hex, pub_hex) = gen_x25519_hex();
    let ws = WorkspaceId::new_v4();

    // Empty allowlists must fail closed for VolumeDir and LocalNfs.
    let empty_cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs.clone()],
    };
    let err_vol = execute_run_backup(
        &empty_cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            x25519_public_key: pub_hex.clone(),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_vol.error_code(), ErrorCode::Forbidden);

    let empty_nfs_cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: vec![src.clone()],
        allowed_local_nfs_roots: Vec::new(),
    };
    let err_nfs = execute_run_backup(
        &empty_nfs_cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            x25519_public_key: pub_hex.clone(),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_nfs.error_code(), ErrorCode::Forbidden);

    // Permanent system denylist overrides even misconfigured allowlists containing `/` or `/etc`.
    let misconfigured_cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: vec![
            PathBuf::from("/"),
            PathBuf::from("/etc"),
            PathBuf::from("/etc/k8s-agent"),
            PathBuf::from("/proc"),
        ],
        allowed_local_nfs_roots: vec![PathBuf::from("/"), PathBuf::from("/etc")],
    };
    for denied in ["/etc", "/etc/k8s-agent", "/proc", "/usr", "/sys", "/"] {
        let err = execute_run_backup(
            &misconfigured_cfg,
            BackupRequest {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::VolumeDir,
                target_path_or_db: denied.to_owned(),
                secret_ref: SecretRefName::parse("env:VOL").unwrap(),
                x25519_public_key: pub_hex.clone(),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs.to_string_lossy().into_owned(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::Forbidden, "path={denied}");
    }

    // Traversal `..` outside allowed root must fail closed even when normalized string seems tricky.
    let traversal_cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: vec![src.clone()],
        allowed_local_nfs_roots: vec![nfs.clone()],
    };
    let traversal_target = src.join("..").join("nfs");
    let err_trav = execute_run_backup(
        &traversal_cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::VolumeDir,
            target_path_or_db: traversal_target.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_trav.error_code(), ErrorCode::Forbidden);
}

#[tokio::test]
async fn volume_restore_requires_manifest_stages_atomically_and_preserves_target_on_mismatch() {
    let tmp = TempDirGuard::new("jail_staging");
    let vol_root = tmp.path().join("volumes");
    let src = vol_root.join("src");
    let dst = vol_root.join("dst");
    let nfs = tmp.path().join("nfs");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::create_dir_all(&nfs).unwrap();
    fs::write(src.join("fresh.txt"), b"new-verified-payload").unwrap();
    fs::write(dst.join("existing.txt"), b"keep-me-intact").unwrap();

    let (priv_hex, pub_hex) = gen_x25519_hex();
    let cfg = BackupRuntimeConfig {
        workspace_id: WorkspaceId::new_v4(),
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: vec![vol_root.clone()],
        allowed_local_nfs_roots: vec![nfs.clone()],
    };

    let src_run = BackupRunId::new_v4();
    let manifest = execute_run_backup(
        &cfg,
        BackupRequest {
            run_id: src_run,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs.to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap();

    // 1. None manifest fails closed without mutating `dst`.
    assert!(
        execute_run_restore(
            &cfg,
            RestoreExecRequest {
                run_id: BackupRunId::new_v4(),
                source_run_id: src_run,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: dst.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri.clone(),
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex.clone()),
                presigned_get_url: None,
                expected_sha256_manifest: None,
            },
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read(dst.join("existing.txt")).unwrap(),
        b"keep-me-intact"
    );

    // 2. Wrong sha256_manifest fails closed after staging, cleans `.staging.*`, and keeps `dst` intact!
    let wrong_sha = "0".repeat(64);
    assert!(
        execute_run_restore(
            &cfg,
            RestoreExecRequest {
                run_id: BackupRunId::new_v4(),
                source_run_id: src_run,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: dst.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri.clone(),
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex.clone()),
                presigned_get_url: None,
                expected_sha256_manifest: Some(wrong_sha),
            },
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read(dst.join("existing.txt")).unwrap(),
        b"keep-me-intact"
    );
    assert!(!dst.join("fresh.txt").exists());
    let leftovers: Vec<_> = fs::read_dir(&vol_root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".restore-")
                || n.starts_with(".staging.")
                || n.starts_with(".pre-restore.")
        })
        .collect();
    assert!(leftovers.is_empty(), "leftover staging dirs: {leftovers:?}");

    // 3. Matching sha256_manifest atomically swaps `dst`, replacing old files cleanly.
    execute_run_restore(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::VolumeDir,
            target_path_or_db: dst.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: manifest.artifact_uri,
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(manifest.sha256_manifest),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(dst.join("fresh.txt")).unwrap(),
        b"new-verified-payload"
    );
    assert!(!dst.join("existing.txt").exists());
}

#[tokio::test]
async fn postgres_restore_verifies_manifest_before_pg_restore_and_presigned_url_blocks_ssrf() {
    let tmp = TempDirGuard::new("jail_pg_ssrf");
    let nfs = tmp.path().join("nfs");
    fs::create_dir_all(&nfs).unwrap();
    let ws = WorkspaceId::new_v4();
    let src_run = BackupRunId::new_v4();
    let policy_id = PolicyId::new_v4();
    let (priv_hex, pub_hex) = gen_x25519_hex();
    let pub_raw: [u8; 32] = hex::decode(&pub_hex).unwrap().try_into().unwrap();

    // Encrypt dummy pg_dump artifact cleanly to LocalNfs.
    let artifact = nfs.join(format!("{policy_id}_{src_run}.k8sbk"));
    let mut out = fs::File::create(&artifact).unwrap();
    let _enc = encrypt_stream(
        std::io::Cursor::new(b"PGDMP_DUMMY".as_slice()),
        &mut out,
        ws,
        src_run,
        &pub_raw,
    )
    .unwrap();

    let mut overrides = HashMap::new();
    overrides.insert(
        "PG_DSN".to_owned(),
        SecretString::from("postgres://u:p@127.0.0.1:1/app_db"),
    );
    let cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs.clone()],
    };

    let err_pg = execute_run_restore(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Postgres,
            target_path_or_db: "app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: artifact.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some("f".repeat(64)),
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_pg.to_string().to_ascii_lowercase().contains("manifest"),
        "Postgres restore must fail on manifest mismatch BEFORE invoking pg_restore, got: {err_pg}"
    );

    for ssrf_url in [
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://100.64.0.1/bucket/obj",
        "http://169.254.169.254/latest/meta-data",
    ] {
        let err_ssrf = execute_run_restore(
            &cfg,
            RestoreExecRequest {
                run_id: BackupRunId::new_v4(),
                source_run_id: src_run,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: tmp.path().join("vol").to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
                dest_kind: BackupDestKind::S3Worm,
                artifact_uri: "s3://bucket/prefix/run.k8sbk".to_owned(),
                dry_run: true,
                x25519_private_key: SecretString::from(priv_hex.clone()),
                presigned_get_url: Some(SecretString::from(ssrf_url)),
                expected_sha256_manifest: Some("a".repeat(64)),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_ssrf.to_string().to_ascii_lowercase().contains("ssrf")
                || err_ssrf.error_code() == ErrorCode::Forbidden
                || err_ssrf.error_code() == ErrorCode::InvalidInput,
            "unexpected SSRF error for {ssrf_url}: {err_ssrf}"
        );
    }
}
