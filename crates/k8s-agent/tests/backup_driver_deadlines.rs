#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "test-support")]

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{
    BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase, BackupRunId, ErrorCode,
    FrameKind, PolicyId, SecretRefName, WorkspaceId,
};
use k8s_agent::backup::crypto_stream::encrypt_stream;
use k8s_agent::backup::valkey_driver::{
    ValkeyServiceHooks, crc64_jones, execute_valkey_restore_with_hooks_for_test,
};
use k8s_agent::backup::{
    BackupExecOptions, BackupRequest, BackupRuntimeConfig, RestoreExecRequest,
    execute_run_backup_with_options, execute_run_restore_with_options,
};
use k8s_agent::docker_ops::DockerOps;
use rand::rngs::OsRng;
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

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

fn docker_stdout_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(1);
    frame.extend_from_slice(&[0u8; 3]);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_authentic_rdb(version: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 4 + payload.len() + 1 + 8);
    out.extend_from_slice(b"REDIS");
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(payload);
    out.push(0xFF);
    let crc = crc64_jones(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[tokio::test]
async fn shared_deadline_and_abort_on_drop_cleanly_cancel_mysql_mongo_valkey() {
    let tmp = TempDirGuard::new("deadline_abort");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let pub_hex = hex::encode(pk.as_bytes());
    let priv_hex = hex::encode(sk.to_bytes());
    let ws_id = WorkspaceId::new_v4();
    let art_run = BackupRunId::new_v4();
    let art_path = nfs_dir.join("mongo_abort.enc");
    let mut enc_out = Vec::new();
    let enc = encrypt_stream(
        Cursor::new(vec![0x22u8; 64 * 1024]),
        &mut enc_out,
        ws_id,
        art_run,
        pk.as_bytes(),
    )
    .unwrap();
    fs::write(&art_path, &enc_out).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (dropped_tx, mut dropped_rx) = tokio::sync::watch::channel(false);
    let rm_called = Arc::new(AtomicUsize::new(0));
    let rm_c = Arc::clone(&rm_called);
    let cmds: Arc<tokio::sync::Mutex<HashMap<String, String>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let next_exec = Arc::new(AtomicUsize::new(0));
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (rm_c, dtx, cmds, next_exec) = (
                Arc::clone(&rm_c),
                dropped_tx.clone(),
                Arc::clone(&cmds),
                Arc::clone(&next_exec),
            );
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = s.read(&mut tmp).await else {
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
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = s.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body =
                    String::from_utf8_lossy(&buf[hdr_end..buf.len().min(hdr_end + content_len)])
                        .into_owned();

                if method == "PUT" && path.contains("/archive") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "POST"
                    && path.contains("/containers/")
                    && path.ends_with("/exec")
                {
                    let id_num = next_exec.fetch_add(1, Ordering::SeqCst) + 1;
                    let exec_id = format!("exec-{id_num}");
                    cmds.lock().await.insert(exec_id.clone(), body);
                    let json = format!(r#"{{"Id":"{exec_id}"}}"#);
                    let hdr = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                } else if method == "POST" && path.ends_with("/start") {
                    let id = path.rsplit('/').nth(1).unwrap_or("");
                    let cmd = cmds.lock().await.get(id).cloned().unwrap_or_default();
                    let _ = s
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    if cmd.contains("SHOW REPLICA STATUS") {
                        tokio::time::sleep(Duration::from_millis(550)).await;
                        let f = docker_stdout_frame(
                            b"Replica_IO_Running: Yes\nReplica_SQL_Running: Yes\nSeconds_Behind_Source: 0\n",
                        );
                        let _ = s.write_all(&f).await;
                    } else if cmd.contains("mariadb-dump") || cmd.contains("--rdb") {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    } else if cmd.contains("mongorestore") {
                        let (mut sr, mut sw) = tokio::io::split(s);
                        let drain_task = tokio::spawn(async move {
                            let mut drain = [0u8; 1024];
                            while matches!(sr.read(&mut drain).await, Ok(n) if n > 0) {}
                        });
                        let heartbeat = [1u8, 0, 0, 0, 0, 0, 0, 1, b'\n'];
                        for _ in 0..80 {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            if sw.write_all(&heartbeat).await.is_err() || sw.flush().await.is_err()
                            {
                                let _ = dtx.send(true);
                                break;
                            }
                        }
                        drain_task.abort();
                        return;
                    } else if cmd.contains("\"rm\"") {
                        rm_c.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                } else if method == "GET" && path.ends_with("/json") {
                    let body = r#"{"Running":false,"ExitCode":0}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::from([
            (
                "MYSQL_DSN".into(),
                SecretString::from("mysql://bk:pw@127.0.0.1:3306/app"),
            ),
            (
                "MONGO_DSN".into(),
                SecretString::from("mongodb://bk:pw@127.0.0.1:27017/app"),
            ),
            (
                "VALKEY_DSN".into(),
                SecretString::from("redis://:pw@127.0.0.1:6379"),
            ),
        ]),
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let nfs_uri = nfs_dir.to_string_lossy().into_owned();
    let opts = |prefer_replica: bool| BackupExecOptions {
        timeout_secs: None,
        driver_options: BackupDriverOptions {
            prefer_replica,
            max_replica_lag_secs: prefer_replica.then_some(10),
            ..Default::default()
        },
        docker: Some(docker.clone()),
        ..Default::default()
    };
    let mk_bk = |driver: BackupDriver, target: &str, sec: &str| BackupRequest {
        run_id: BackupRunId::new_v4(),
        policy_id: PolicyId::new_v4(),
        driver,
        target_path_or_db: target.into(),
        secret_ref: SecretRefName::parse(sec).unwrap(),
        x25519_public_key: pub_hex.clone(),
        dest_kind: BackupDestKind::LocalNfs,
        dest_uri: nfs_uri.clone(),
    };
    let mg_req = RestoreExecRequest {
        run_id: BackupRunId::new_v4(),
        source_run_id: art_run,
        driver: BackupDriver::Mongodb,
        target_path_or_db: "docker:mg-ddl/app".into(),
        secret_ref: SecretRefName::parse("env:MONGO_DSN").unwrap(),
        dest_kind: BackupDestKind::LocalNfs,
        artifact_uri: art_path.to_string_lossy().into_owned(),
        dry_run: false,
        x25519_private_key: SecretString::from(priv_hex),
        presigned_get_url: None,
        expected_sha256_manifest: Some(enc.sha256_manifest),
    };

    let cancel_budget = Duration::from_millis(800);
    let (mysql_res, mongo_res, valkey_res) = tokio::join!(
        tokio::time::timeout(
            cancel_budget,
            execute_run_backup_with_options(
                &cfg,
                mk_bk(BackupDriver::Mysql, "docker:my-ddl/app", "env:MYSQL_DSN"),
                opts(true),
            )
        ),
        tokio::time::timeout(
            cancel_budget,
            execute_run_restore_with_options(&cfg, mg_req, opts(false))
        ),
        tokio::time::timeout(
            cancel_budget,
            execute_run_backup_with_options(
                &cfg,
                mk_bk(
                    BackupDriver::Valkey,
                    "docker:vk-ddl:/data/dump.rdb",
                    "env:VALKEY_DSN",
                ),
                opts(false),
            )
        ),
    );
    assert!(
        mysql_res.is_err(),
        "expected outer cancellation for mysql: {mysql_res:?}"
    );
    assert!(
        mongo_res.is_err(),
        "expected outer cancellation for mongo: {mongo_res:?}"
    );
    assert!(
        valkey_res.is_err(),
        "expected outer cancellation for valkey: {valkey_res:?}"
    );
    tokio::time::timeout(Duration::from_secs(1), dropped_rx.wait_for(|&d| d))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while rm_called.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    srv.abort();
}

#[tokio::test]
async fn valkey_tight_deadline_reserves_budget_for_automatic_aof_rollback() {
    let tmp = TempDirGuard::new("valkey_deadline_rb");
    let vol_root = tmp.path().join("volumes");
    let nfs_dir = tmp.path().join("nfs");
    let data_dir = vol_root.join("valkey");
    let aof_dir = data_dir.join("appendonlydir");
    fs::create_dir_all(&aof_dir).unwrap();
    fs::create_dir_all(&nfs_dir).unwrap();

    let orig_rdb = build_authentic_rdb("0011", b"ORIG_BEFORE_DEADLINE");
    let new_rdb = build_authentic_rdb("0011", b"NEW_TOO_SLOW_PING");
    let rdb_path = data_dir.join("dump.rdb");
    fs::write(&rdb_path, &orig_rdb).unwrap();
    fs::write(aof_dir.join("appendonly.aof.1.base.rdb"), b"BASE_AOF").unwrap();

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let ws_id = WorkspaceId::new_v4();
    let src_run = BackupRunId::new_v4();
    let art_path = nfs_dir.join("vk.enc");
    let mut enc_out = Vec::new();
    let enc = encrypt_stream(
        Cursor::new(&new_rdb),
        &mut enc_out,
        ws_id,
        src_run,
        pk.as_bytes(),
    )
    .unwrap();
    fs::write(&art_path, &enc_out).unwrap();

    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::from([(
            "VK_DSN".into(),
            SecretString::from("redis://:secret@127.0.0.1:6379"),
        )]),
        allowed_volume_roots: vec![vol_root],
        allowed_local_nfs_roots: vec![nfs_dir],
    };
    let (prog_tx, mut prog_rx) = mpsc::channel(32);
    let err = execute_valkey_restore_with_hooks_for_test(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: rdb_path.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc.sha256_manifest),
        },
        BackupExecOptions {
            timeout_secs: Some(1),
            progress_tx: Some(prog_tx),
            ..Default::default()
        },
        ValkeyServiceHooks {
            stop_service: Arc::new(|_| Ok(())),
            start_service: Arc::new(|_| Ok(())),
            ping: Arc::new(|| Ok(false)),
            is_aof_active: Arc::new(|| Ok(true)),
            bgrewriteaof: Arc::new(|| Ok(())),
            ping_timeout: Duration::from_secs(30),
            ping_interval: Duration::from_millis(50),
        },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("rolled back"), "got: {err}");
    assert_eq!(fs::read(&rdb_path).unwrap(), orig_rdb);
    assert_eq!(
        fs::read(aof_dir.join("appendonly.aof.1.base.rdb")).unwrap(),
        b"BASE_AOF"
    );
    let mut phases = Vec::new();
    while let Ok(frame) = prog_rx.try_recv() {
        assert_eq!(frame.kind, FrameKind::BackupProgress);
        phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(
        phases.contains(&BackupJobPhase::RolledBack),
        "phases: {phases:?}"
    );
}

#[tokio::test]
async fn valkey_host_path_jail_rejects_root_equality_dir_symlink_and_empty_systemd_allowlist() {
    let tmp = TempDirGuard::new("vk_jail_p1");
    let vol_root = tmp.path().join("valkey_root");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&vol_root).unwrap();
    fs::create_dir_all(&nfs_dir).unwrap();

    let new_rdb = build_authentic_rdb("0011", b"JAIL_TEST_DATA");
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let src_run = BackupRunId::new_v4();
    let art_path = nfs_dir.join("vk_jail.enc");
    let mut enc_out = Vec::new();
    let enc = encrypt_stream(
        Cursor::new(&new_rdb),
        &mut enc_out,
        WorkspaceId::new_v4(),
        src_run,
        pk.as_bytes(),
    )
    .unwrap();
    fs::write(&art_path, &enc_out).unwrap();

    let cfg = BackupRuntimeConfig {
        workspace_id: WorkspaceId::new_v4(),
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::from([(
            "VK_DSN".into(),
            SecretString::from("redis://:secret@127.0.0.1:6379"),
        )]),
        allowed_volume_roots: vec![vol_root.clone()],
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let pub_hex = hex::encode(pk.as_bytes());
    let priv_hex = hex::encode(sk.to_bytes());
    let nfs_uri = nfs_dir.to_string_lossy().into_owned();
    let art_uri = art_path.to_string_lossy().into_owned();

    let existing_subdir = vol_root.join("dir_target");
    fs::create_dir_all(&existing_subdir).unwrap();
    let non_existent_root_only = tmp.path().join("uncreated_root");
    let cfg_uncreated = BackupRuntimeConfig {
        allowed_volume_roots: vec![non_existent_root_only.clone()],
        ..cfg.clone()
    };

    // 1. target_path_or_db == allowed_root (both existing and uncreated) + existing directory MUST reject on backup, dry_run, and live restore
    for (cfg_ref, bad_target) in [
        (&cfg, vol_root.to_string_lossy().into_owned()),
        (
            &cfg_uncreated,
            non_existent_root_only.to_string_lossy().into_owned(),
        ),
        (&cfg, existing_subdir.to_string_lossy().into_owned()),
    ] {
        let bk_err = execute_run_backup_with_options(
            cfg_ref,
            BackupRequest {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::Valkey,
                target_path_or_db: bad_target.clone(),
                secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
                x25519_public_key: pub_hex.clone(),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_uri.clone(),
            },
            BackupExecOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            bk_err.error_code(),
            ErrorCode::Forbidden,
            "backup bad_target={bad_target}: {bk_err}"
        );

        for dry_run in [true, false] {
            let rs_err = execute_run_restore_with_options(
                cfg_ref,
                RestoreExecRequest {
                    run_id: BackupRunId::new_v4(),
                    source_run_id: src_run,
                    driver: BackupDriver::Valkey,
                    target_path_or_db: bad_target.clone(),
                    secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
                    dest_kind: BackupDestKind::LocalNfs,
                    artifact_uri: art_uri.clone(),
                    dry_run,
                    x25519_private_key: SecretString::from(priv_hex.clone()),
                    presigned_get_url: None,
                    expected_sha256_manifest: Some(enc.sha256_manifest.clone()),
                },
                BackupExecOptions::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                rs_err.error_code(),
                ErrorCode::Forbidden,
                "restore(dry_run={dry_run}) bad_target={bad_target}: {rs_err}"
            );
        }
    }

    // Verify parent dir of vol_root never gained any .restore.tmp.* or .pre-restore.* artifacts!
    let stray: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name();
            let s = n.to_string_lossy();
            s.starts_with(".restore.tmp.") || s.starts_with(".pre-restore.")
        })
        .collect();
    assert!(
        stray.is_empty(),
        "unexpected staging/quarantine in parent: {stray:?}"
    );

    // 2. Unix symlink target (even inside allowed_roots) MUST reject!
    #[cfg(unix)]
    {
        let real_target = vol_root.join("real.rdb");
        fs::write(&real_target, b"placeholder").unwrap();
        let sym_target = vol_root.join("sym.rdb");
        std::os::unix::fs::symlink(&real_target, &sym_target).unwrap();
        let sym_err = execute_run_restore_with_options(
            &cfg,
            RestoreExecRequest {
                run_id: BackupRunId::new_v4(),
                source_run_id: src_run,
                driver: BackupDriver::Valkey,
                target_path_or_db: sym_target.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: art_uri.clone(),
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex.clone()),
                presigned_get_url: None,
                expected_sha256_manifest: Some(enc.sha256_manifest.clone()),
            },
            BackupExecOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(sym_err.error_code(), ErrorCode::Forbidden);
    }

    // 3. P3-1: systemd:<unit> with empty AGENT_ALLOWED_SYSTEMD_UNITS fails closed on backup AND dry_run!
    let valid_systemd_target = format!(
        "systemd:valkey.service:{}",
        vol_root.join("dump.rdb").display()
    );
    let sd_bk_err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Valkey,
            target_path_or_db: valid_systemd_target.clone(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_uri,
        },
        BackupExecOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(sd_bk_err.error_code(), ErrorCode::Forbidden);

    let sd_dry_err = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: valid_systemd_target,
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_uri,
            dry_run: true,
            x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc.sha256_manifest),
        },
        BackupExecOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(sd_dry_err.error_code(), ErrorCode::Forbidden);
}

fn build_tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        for (name, data) in entries {
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o600);
            builder.append_data(&mut hdr, name, *data).unwrap();
        }
        builder.finish().unwrap();
    }
    out
}

fn decode_http_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_line = std::str::from_utf8(&raw[pos..pos + crlf_rel]).unwrap_or("");
        let len_hex = len_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(len_hex, 16) else {
            break;
        };
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

#[tokio::test]
async fn valkey_docker_live_restore_aof_quarantine_and_ping_failure_rollback() {
    let tmp = TempDirGuard::new("vk_docker_aof_rb");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let orig_rdb = build_authentic_rdb("0011", b"DOCKER_ORIG_RDB_BYTES");
    let orig_manifest = b"file appendonly.aof.2.base.rdb seq 2 type b\nfile appendonly.aof.2.incr.aof seq 2 type i\n".to_vec();
    let orig_aof_base = build_authentic_rdb("0011", b"DOCKER_ORIG_AOF_BASE");
    let orig_aof_incr = b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$3\r\nval\r\n".to_vec();
    let orig_aof_file = b"*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n".to_vec();
    let new_rdb = build_authentic_rdb("0011", b"DOCKER_NEW_BAD_PING_RDB");

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let ws_id = WorkspaceId::new_v4();
    let src_run = BackupRunId::new_v4();
    let art_path = nfs_dir.join("vk_docker_rb.enc");
    let mut enc_out = Vec::new();
    let enc = encrypt_stream(
        Cursor::new(&new_rdb),
        &mut enc_out,
        ws_id,
        src_run,
        pk.as_bytes(),
    )
    .unwrap();
    fs::write(&art_path, &enc_out).unwrap();

    let fs_state = Arc::new(tokio::sync::Mutex::new(HashMap::from([
        ("dump.rdb".to_owned(), orig_rdb.clone()),
        (
            "appendonlydir/appendonly.aof.manifest".to_owned(),
            orig_manifest.clone(),
        ),
        (
            "appendonlydir/appendonly.aof.2.base.rdb".to_owned(),
            orig_aof_base.clone(),
        ),
        (
            "appendonlydir/appendonly.aof.2.incr.aof".to_owned(),
            orig_aof_incr.clone(),
        ),
        ("appendonly.aof".to_owned(), orig_aof_file.clone()),
    ])));
    type ContainerFsMap = HashMap<String, Vec<u8>>;
    let swap_snapshot = Arc::new(tokio::sync::Mutex::new(None::<ContainerFsMap>));
    let stop_count = Arc::new(AtomicUsize::new(0));
    let start_count = Arc::new(AtomicUsize::new(0));
    let put_count = Arc::new(AtomicUsize::new(0));
    let exec_seq = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (fs_srv, snap_srv, stop_srv, start_srv, put_srv, seq_srv) = (
        Arc::clone(&fs_state),
        Arc::clone(&swap_snapshot),
        Arc::clone(&stop_count),
        Arc::clone(&start_count),
        Arc::clone(&put_count),
        Arc::clone(&exec_seq),
    );
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (fs_c, snap_c, stop_c, start_c, put_c, seq_c) = (
                Arc::clone(&fs_srv),
                Arc::clone(&snap_srv),
                Arc::clone(&stop_srv),
                Arc::clone(&start_srv),
                Arc::clone(&put_srv),
                Arc::clone(&seq_srv),
            );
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
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let (route, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
                let is_chunked = head
                    .to_ascii_lowercase()
                    .contains("transfer-encoding: chunked");
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if is_chunked {
                    while !buf[hdr_end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                } else {
                    while buf.len() < hdr_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                }
                let body = if is_chunked {
                    decode_http_chunked_body(&buf[hdr_end..])
                } else {
                    buf[hdr_end..buf.len().min(hdr_end + content_len)].to_vec()
                };

                if method == "POST" && route.ends_with("/containers/vk-aof-rb/stop") {
                    stop_c.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "POST" && route.ends_with("/containers/vk-aof-rb/start") {
                    if start_c.fetch_add(1, Ordering::SeqCst) == 0 {
                        let snap = fs_c.lock().await.clone();
                        *snap_c.lock().await = Some(snap);
                    }
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "GET" && route.ends_with("/containers/vk-aof-rb/archive") {
                    let state = fs_c.lock().await;
                    let q_decoded = query.replace("%2F", "/");
                    let tar_bytes = if q_decoded.contains("/data/dump.rdb") {
                        state
                            .get("dump.rdb")
                            .map(|b| build_tar_entries(&[("dump.rdb", b)]))
                    } else if q_decoded.contains("/data/appendonlydir") {
                        let items: Vec<(&str, &[u8])> = state
                            .iter()
                            .filter(|(k, _)| k.starts_with("appendonlydir/"))
                            .map(|(k, v)| (k.as_str(), v.as_slice()))
                            .collect();
                        (!items.is_empty()).then(|| build_tar_entries(&items))
                    } else if q_decoded.contains("/data/appendonly.aof") {
                        state
                            .get("appendonly.aof")
                            .map(|b| build_tar_entries(&[("appendonly.aof", b)]))
                    } else {
                        None
                    };
                    drop(state);
                    if let Some(tb) = tar_bytes {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            tb.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&tb).await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                } else if method == "PUT" && route.ends_with("/containers/vk-aof-rb/archive") {
                    put_c.fetch_add(1, Ordering::SeqCst);
                    let mut arch = tar::Archive::new(Cursor::new(&body));
                    let mut state = fs_c.lock().await;
                    if let Ok(entries) = arch.entries() {
                        for mut entry in entries.flatten() {
                            if entry.header().entry_type().is_file()
                                && let Ok(path) = entry.path()
                            {
                                let key = path.to_string_lossy().replace('\\', "/");
                                let mut content = Vec::new();
                                if entry.read_to_end(&mut content).is_ok() {
                                    state.insert(key, content);
                                }
                            }
                        }
                    }
                    drop(state);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "POST" && route.ends_with("/containers/vk-aof-rb/exec") {
                    let n = seq_c.fetch_add(1, Ordering::SeqCst);
                    let id_json = serde_json::json!({"Id": format!("vk-rb-{n}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{id_json}",
                        id_json.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let _ = sock.write_all(&docker_stdout_frame(b"LOADING\n")).await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.ends_with("/json") {
                    let body = r#"{"Running":false,"ExitCode":0}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: HashMap::from([(
            "VK_DSN".into(),
            SecretString::from("redis://:VkRollbackPw@127.0.0.1:6379"),
        )]),
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let (prog_tx, mut prog_rx) = mpsc::channel(32);

    let err = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: "docker:vk-aof-rb:/data/dump.rdb".to_owned(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc.sha256_manifest),
        },
        BackupExecOptions {
            progress_tx: Some(prog_tx),
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("rolled back"), "got: {err}");
    assert_eq!(stop_count.load(Ordering::SeqCst), 2);
    assert_eq!(start_count.load(Ordering::SeqCst), 2);
    assert_eq!(put_count.load(Ordering::SeqCst), 4); // 1 live swap + 3 rollback archives

    let mid_swap = swap_snapshot.lock().await.clone().unwrap();
    assert_eq!(mid_swap.get("dump.rdb").unwrap(), &new_rdb);
    assert_eq!(
        mid_swap
            .get("appendonlydir/appendonly.aof.1.base.rdb")
            .unwrap(),
        &new_rdb
    );
    assert_eq!(
        mid_swap
            .get("appendonlydir/appendonly.aof.manifest")
            .unwrap(),
        b"file appendonly.aof.1.base.rdb seq 1 type b\n"
    );
    assert_eq!(mid_swap.get("appendonly.aof").unwrap(), &new_rdb);

    let final_state = fs_state.lock().await.clone();
    assert_eq!(final_state.get("dump.rdb").unwrap(), &orig_rdb);
    assert_eq!(
        final_state
            .get("appendonlydir/appendonly.aof.manifest")
            .unwrap(),
        &orig_manifest
    );
    assert_eq!(
        final_state
            .get("appendonlydir/appendonly.aof.2.base.rdb")
            .unwrap(),
        &orig_aof_base
    );
    assert_eq!(
        final_state
            .get("appendonlydir/appendonly.aof.2.incr.aof")
            .unwrap(),
        &orig_aof_incr
    );
    assert_eq!(final_state.get("appendonly.aof").unwrap(), &orig_aof_file);

    let mut phases = Vec::new();
    while let Ok(frame) = prog_rx.try_recv() {
        assert_eq!(frame.kind, FrameKind::BackupProgress);
        phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(phases.contains(&BackupJobPhase::Swapping));
    assert!(phases.contains(&BackupJobPhase::RolledBack));
    assert!(!phases.contains(&BackupJobPhase::Failed));
    srv.abort();
}
