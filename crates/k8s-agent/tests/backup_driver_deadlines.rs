#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "test-support")]

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{
    BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase, BackupRunId, FrameKind,
    PolicyId, SecretRefName, WorkspaceId,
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
