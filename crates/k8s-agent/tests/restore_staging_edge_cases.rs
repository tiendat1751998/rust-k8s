#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    BackupDestKind, BackupDriver, BackupRunId, ErrorCode, PolicyId, SecretRefName, WorkspaceId,
};
use k8s_agent::backup::crypto_stream::encrypt_stream;
use k8s_agent::backup::path_jail::validate_contained_path;
use k8s_agent::backup::volume_tar::unpack_volume_dir;
use k8s_agent::backup::{
    BackupRequest, BackupRuntimeConfig, RestoreExecRequest, execute_run_backup, execute_run_restore,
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
async fn verbatim_prefix_target_equals_root_and_forward_symlink_escape_are_rejected() {
    let tmp = TempDirGuard::new("jail_edge");
    let root = tmp.0.join("vol_root");
    let nfs = tmp.0.join("nfs");
    let src = root.join("src_data");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&nfs).unwrap();
    fs::write(src.join("ok.txt"), b"ok").unwrap();

    for raw in [
        format!(r"\\?\{}", src.display()),
        format!("//?/{}", src.to_string_lossy().replace('\\', "/")),
        format!(r"\\?/{}", src.to_string_lossy().replace('\\', "/")),
    ] {
        let err = validate_contained_path(
            Path::new(&raw),
            std::slice::from_ref(&root),
            "AGENT_ALLOWED_VOLUME_ROOTS",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::Forbidden, "raw={raw}");
    }

    let ws = WorkspaceId::new_v4();
    let run_id = BackupRunId::new_v4();
    let (priv_hex, pub_hex) = gen_x25519_hex();
    let cfg = BackupRuntimeConfig {
        workspace_id: ws,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::new(),
        allowed_volume_roots: vec![root.clone()],
        allowed_local_nfs_roots: vec![nfs.clone()],
    };
    let manifest = execute_run_backup(
        &cfg,
        BackupRequest {
            run_id,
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
    .unwrap();
    let err_eq = execute_run_restore(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: run_id,
            driver: BackupDriver::VolumeDir,
            target_path_or_db: root.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: manifest.artifact_uri,
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(manifest.sha256_manifest),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_eq.error_code(), ErrorCode::Forbidden);
    let escaped_tmp: Vec<_> = fs::read_dir(&tmp.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".restore-")
                || n.starts_with(".staging.")
                || n.starts_with(".pre-restore.")
        })
        .collect();
    assert!(
        escaped_tmp.is_empty(),
        "staging escaped root: {escaped_tmp:?}"
    );

    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut h1 = tar::Header::new_gnu();
        h1.set_entry_type(tar::EntryType::Symlink);
        h1.set_size(0);
        h1.set_mode(0o777);
        builder
            .append_link(&mut h1, "a/link1", "link2/../..")
            .unwrap();
        let mut h2 = tar::Header::new_gnu();
        h2.set_entry_type(tar::EntryType::Symlink);
        h2.set_size(0);
        h2.set_mode(0o777);
        builder.append_link(&mut h2, "a/link2", "..").unwrap();
        builder.finish().unwrap();
    }
    let dry_target = root.join("symlink_dry_target");
    assert!(
        unpack_volume_dir(std::io::Cursor::new(&tar_bytes), &dry_target, true).is_err(),
        "forward-referenced multi-hop symlink chain must be rejected"
    );

    // Postgres restore stages into private `agent_restore_staging` dir and cleans dump file up.
    let pg_src_run = BackupRunId::new_v4();
    let policy_id = PolicyId::new_v4();
    let pub_raw: [u8; 32] = hex::decode(&pub_hex).unwrap().try_into().unwrap();
    let pg_art = nfs.join(format!("{policy_id}_{pg_src_run}.k8sbk"));
    let mut out = fs::File::create(&pg_art).unwrap();
    let _ = encrypt_stream(
        std::io::Cursor::new(b"PGDMP_DUMMY".as_slice()),
        &mut out,
        ws,
        pg_src_run,
        &pub_raw,
    )
    .unwrap();
    let pg_run_id = BackupRunId::new_v4();
    let _ = execute_run_restore(
        &cfg,
        RestoreExecRequest {
            run_id: pg_run_id,
            source_run_id: pg_src_run,
            driver: BackupDriver::Postgres,
            target_path_or_db: "app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: pg_art.to_string_lossy().into_owned(),
            dry_run: true,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some("0".repeat(64)),
        },
    )
    .await
    .unwrap_err();
    let pg_staging = std::env::temp_dir().join("agent_restore_staging");
    assert!(pg_staging.is_dir());
    assert!(
        !fs::symlink_metadata(&pg_staging)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let leftovers: Vec<_> = fs::read_dir(&pg_staging)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(&pg_run_id.to_string())
        })
        .collect();
    assert!(leftovers.is_empty(), "leftover pg dump: {leftovers:?}");
}
