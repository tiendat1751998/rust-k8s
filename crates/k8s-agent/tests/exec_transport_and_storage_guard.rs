#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "test-support")]
use std::sync::Arc;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase,
    BackupRunId, ErrorCode, FrameKind, PolicyId, SecretRefName, WorkspaceId,
};
use k8s_agent::backup::exec_transport::{
    ExecLocation, ExecSpec, ExecTarget, ValkeyTarget, resolve_host_command_argv, run_captured_exec,
    spawn_streaming_exec, validate_container_name,
};
use k8s_agent::backup::pg_driver::{
    build_pg_dump_exec_spec, build_pg_replica_check_spec, build_pg_restore_exec_spec,
    parse_pg_replica_status,
};
use k8s_agent::backup::storage_guard::{
    BackupProgressEmitter, BwLimitedReader, BwLimitedWriter, DiskHeadroomStats,
    MIN_DISK_FREE_BYTES, SharedBwLimiter, check_disk_headroom, evaluate_disk_headroom,
};
use k8s_agent::backup::volume_tar::{
    SwapPhase, atomic_swap_staging_dir_with_hook, pack_volume_dir, prepare_staging_dir,
    unpack_volume_dir,
};
use k8s_agent::backup::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, build_pg_dump_spec,
    build_pg_restore_spec, execute_run_backup_with_options,
};
#[cfg(feature = "test-support")]
use k8s_agent::backup::{RestoreExecRequest, execute_run_restore_with_options};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
use rand::rngs::OsRng;
use secrecy::SecretString;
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

#[test]
fn exec_transport_parses_host_docker_valkey_targets_and_rejects_metachars() {
    assert_eq!(
        ExecTarget::parse("prod_db").unwrap(),
        ExecTarget::Host {
            target: "prod_db".to_owned()
        }
    );
    assert_eq!(
        ExecTarget::parse("docker:pg-primary.1/app_db").unwrap(),
        ExecTarget::Docker {
            container: "pg-primary.1".to_owned(),
            target: "app_db".to_owned(),
        }
    );

    assert_eq!(
        ValkeyTarget::parse("/var/lib/valkey/dump.rdb").unwrap(),
        ValkeyTarget::Host {
            systemd_unit: None,
            rdb_path: PathBuf::from("/var/lib/valkey/dump.rdb"),
        }
    );
    let native_rdb = std::env::temp_dir().join("valkey_dump.rdb");
    assert_eq!(
        ValkeyTarget::parse(&native_rdb.to_string_lossy()).unwrap(),
        ValkeyTarget::Host {
            systemd_unit: None,
            rdb_path: native_rdb.clone(),
        }
    );
    assert_eq!(
        ValkeyTarget::parse(&format!("systemd:valkey.service:{}", native_rdb.display())).unwrap(),
        ValkeyTarget::Host {
            systemd_unit: Some(common::ValidatedUnitName::parse("valkey.service").unwrap()),
            rdb_path: native_rdb,
        }
    );
    assert_eq!(
        ValkeyTarget::parse("systemd:valkey.service:/var/lib/valkey/dump.rdb").unwrap(),
        ValkeyTarget::Host {
            systemd_unit: Some(common::ValidatedUnitName::parse("valkey.service").unwrap()),
            rdb_path: PathBuf::from("/var/lib/valkey/dump.rdb"),
        }
    );
    assert_eq!(
        ValkeyTarget::parse("docker:valkey-1:/data/dump.rdb").unwrap(),
        ValkeyTarget::Docker {
            container: "valkey-1".to_owned(),
            container_rdb_path: "/data/dump.rdb".to_owned(),
        }
    );

    for bad_container in [
        "",
        ".",
        "..",
        "-bad",
        "pg..1",
        "pg;rm",
        "pg&&id",
        "pg|cat",
        "pg space",
        "pg/sub",
        "pg:1",
        "pg\0null",
        &"a".repeat(129),
    ] {
        assert!(
            validate_container_name(bad_container).is_err(),
            "expected container rejection for {bad_container:?}"
        );
        assert!(
            ExecTarget::parse(&format!("docker:{bad_container}/db")).is_err(),
            "expected ExecTarget rejection for container {bad_container:?}"
        );
    }

    for bad_target in [
        "",
        "   ",
        "docker:pg",
        "docker:/db",
        "docker:pg/",
        "docker:pg/db;drop",
        "docker:pg/db && id",
        "docker:pg/../db",
        "docker:pg/db\0x",
        "db;rm -rf /",
        "db && whoami",
        "../secret",
    ] {
        assert!(
            ExecTarget::parse(bad_target).is_err(),
            "expected ExecTarget rejection for {bad_target:?}"
        );
    }

    for bad_valkey in [
        "",
        "relative/dump.rdb",
        "/var/lib/../dump.rdb",
        "systemd:../bad.service:/var/lib/dump.rdb",
        "docker:../vk:/data/dump.rdb",
        "docker:vk:relative/dump.rdb",
        "docker:vk:/data/../dump.rdb",
    ] {
        assert!(
            ValkeyTarget::parse(bad_valkey).is_err(),
            "expected ValkeyTarget rejection for {bad_valkey:?}"
        );
    }
}

#[test]
fn exec_spec_debug_redacts_env_and_host_wrapper_handles_nice_ionice() {
    let spec = ExecSpec {
        location: ExecLocation::Host,
        program: "pg_dump".to_owned(),
        args: vec!["--format=custom".to_owned()],
        env: vec![
            ("PGPASSWORD".to_owned(), "SuperSecretPass99".to_owned()),
            ("PGDATABASE".to_owned(), "prod_db".to_owned()),
        ],
    };
    let dbg = format!("{spec:?}");
    assert!(dbg.contains("[REDACTED]"), "got: {dbg}");
    assert!(!dbg.contains("SuperSecretPass99"), "secret leaked: {dbg}");
    assert!(!dbg.contains("prod_db"), "env value must redact: {dbg}");

    let args = vec!["--format=custom".to_owned()];
    assert_eq!(
        resolve_host_command_argv("pg_dump", &args, true, true),
        (
            "nice".to_owned(),
            vec![
                "-n",
                "10",
                "ionice",
                "-c",
                "2",
                "-n",
                "7",
                "pg_dump",
                "--format=custom",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        )
    );
    assert_eq!(
        resolve_host_command_argv("pg_dump", &args, true, false),
        (
            "nice".to_owned(),
            vec!["-n", "10", "pg_dump", "--format=custom"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        )
    );
    assert_eq!(
        resolve_host_command_argv("pg_dump", &args, false, false),
        ("pg_dump".to_owned(), vec!["--format=custom".to_owned()])
    );
}

#[tokio::test]
async fn host_exec_transport_streams_stdout_handles_stdin_and_scrubs_nonzero_stderr() {
    #[cfg(windows)]
    let ok_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "cmd.exe".to_owned(),
        args: vec![
            "/Q".to_owned(),
            "/C".to_owned(),
            "echo %MY_MARKER%".to_owned(),
        ],
        env: vec![("MY_MARKER".to_owned(), "stream-ok-42".to_owned())],
    };
    #[cfg(unix)]
    let ok_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "/bin/sh".to_owned(),
        args: vec!["-c".to_owned(), "printf '%s' \"$MY_MARKER\"".to_owned()],
        env: vec![("MY_MARKER".to_owned(), "stream-ok-42".to_owned())],
    };

    let mut handle = spawn_streaming_exec(ok_spec, None, None, Duration::from_secs(5))
        .await
        .unwrap();
    let mut out = Vec::new();
    while let Some(chunk) = handle.stdout_rx.recv().await {
        out.extend_from_slice(&chunk);
    }
    handle.wait_task.await.unwrap().unwrap();
    assert!(
        String::from_utf8_lossy(&out).contains("stream-ok-42"),
        "expected stdout from host exec, got: {:?}",
        String::from_utf8_lossy(&out)
    );

    #[cfg(windows)]
    let err_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "cmd.exe".to_owned(),
        args: vec![
            "/Q".to_owned(),
            "/C".to_owned(),
            "echo fatal postgres://u:VerySecretPw@db:5432/app 1>&2 & exit /b 3".to_owned(),
        ],
        env: Vec::new(),
    };
    #[cfg(unix)]
    let err_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            "echo 'fatal postgres://u:VerySecretPw@db:5432/app' >&2; exit 3".to_owned(),
        ],
        env: Vec::new(),
    };

    let err = run_captured_exec(err_spec, None, None, Duration::from_secs(5))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.contains("VerySecretPw"),
        "secret leaked in error: {msg}"
    );
    assert!(msg.contains("[REDACTED]"), "expected redaction in: {msg}");
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn docker_exec_transport_streams_bollard_multiplexed_io_and_checks_exit_code() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exit_code_val = Arc::new(AtomicUsize::new(0));
    let saw_env = Arc::new(AtomicUsize::new(0));
    let exit_srv = Arc::clone(&exit_code_val);
    let env_srv = Arc::clone(&saw_env);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let exit_srv = Arc::clone(&exit_srv);
            let env_srv = Arc::clone(&env_srv);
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
                let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");

                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }

                if method == "POST" && route.ends_with("/containers/pg-box/exec") {
                    let req_body =
                        String::from_utf8_lossy(&buf[hdr_end..hdr_end + content_len]).into_owned();
                    let parsed: serde_json::Value = serde_json::from_str(&req_body).unwrap();
                    assert_eq!(parsed["AttachStdin"], true);
                    assert_eq!(parsed["AttachStdout"], true);
                    assert_eq!(parsed["AttachStderr"], true);
                    assert_eq!(parsed["Tty"], false);
                    if parsed["Env"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|v| v == "PGPASSWORD=ExecSecret"))
                    {
                        env_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    let body = serde_json::json!({"Id": "exec-bk-1"}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/exec-bk-1/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let stdout_payload = b"PGDMP_STREAM_OK";
                    let mut out_frame = vec![1u8, 0, 0, 0];
                    out_frame.extend_from_slice(&(stdout_payload.len() as u32).to_be_bytes());
                    out_frame.extend_from_slice(stdout_payload);
                    let stderr_payload = b"warn password=LeakInStderr";
                    let mut err_frame = vec![2u8, 0, 0, 0];
                    err_frame.extend_from_slice(&(stderr_payload.len() as u32).to_be_bytes());
                    err_frame.extend_from_slice(stderr_payload);
                    let _ = sock.write_all(&out_frame).await;
                    let _ = sock.write_all(&err_frame).await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.ends_with("/exec/exec-bk-1/json") {
                    let code = exit_srv.load(Ordering::SeqCst);
                    let body = serde_json::json!({"Running": false, "ExitCode": code}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();

    let spec_ok = ExecSpec {
        location: ExecLocation::Docker {
            container: "pg-box".to_owned(),
            socket_path: None,
        },
        program: "pg_dump".to_owned(),
        args: vec!["--format=custom".to_owned()],
        env: vec![("PGPASSWORD".to_owned(), "ExecSecret".to_owned())],
    };
    let mut handle =
        spawn_streaming_exec(spec_ok.clone(), Some(&docker), None, Duration::from_secs(5))
            .await
            .unwrap();
    let mut got = Vec::new();
    while let Some(chunk) = handle.stdout_rx.recv().await {
        got.extend_from_slice(&chunk);
    }
    handle.wait_task.await.unwrap().unwrap();
    assert_eq!(got, b"PGDMP_STREAM_OK");
    assert_eq!(saw_env.load(Ordering::SeqCst), 1);

    exit_code_val.store(2, Ordering::SeqCst);
    let mut fail_handle =
        spawn_streaming_exec(spec_ok, Some(&docker), None, Duration::from_secs(5))
            .await
            .unwrap();
    while fail_handle.stdout_rx.recv().await.is_some() {}
    let err = fail_handle.wait_task.await.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("LeakInStderr"), "stderr secret leaked: {msg}");
    assert!(
        msg.contains("[REDACTED]"),
        "expected redacted stderr: {msg}"
    );
}

#[test]
fn storage_guard_enforces_statvfs_headroom_and_92_pct_thresholds() {
    let tmp = std::env::temp_dir();
    assert!(check_disk_headroom(&tmp, None).is_ok());

    let low_avail = DiskHeadroomStats {
        total_bytes: 100 * MIN_DISK_FREE_BYTES,
        available_bytes: MIN_DISK_FREE_BYTES - 1,
        used_pct: 50.0,
    };
    assert!(matches!(
        evaluate_disk_headroom(&tmp, low_avail, None),
        Err(BackupExecError::InsufficientDiskSpace(_))
    ));

    let custom_floor = DiskHeadroomStats {
        total_bytes: 100 * MIN_DISK_FREE_BYTES,
        available_bytes: 4 * MIN_DISK_FREE_BYTES,
        used_pct: 50.0,
    };
    assert!(matches!(
        evaluate_disk_headroom(&tmp, custom_floor, Some(5 * MIN_DISK_FREE_BYTES)),
        Err(BackupExecError::InsufficientDiskSpace(_))
    ));

    let high_pct = DiskHeadroomStats {
        total_bytes: 1_000 * MIN_DISK_FREE_BYTES,
        available_bytes: 80 * MIN_DISK_FREE_BYTES,
        used_pct: 92.0,
    };
    assert!(matches!(
        evaluate_disk_headroom(&tmp, high_pct, None),
        Err(BackupExecError::InsufficientDiskSpace(_))
    ));

    let healthy = DiskHeadroomStats {
        total_bytes: 100 * MIN_DISK_FREE_BYTES,
        available_bytes: 9 * MIN_DISK_FREE_BYTES,
        used_pct: 91.0,
    };
    assert!(evaluate_disk_headroom(&tmp, healthy, None).is_ok());
}

#[tokio::test]
async fn storage_guard_bwlimit_paces_stream_and_progress_emitter_throttles_with_redaction() {
    // 1. Bandwidth throttling accuracy on > 256 KiB (320 KiB at 256 KiB/s -> ~1.25s)
    let payload = vec![0xABu8; 320 * 1024];
    let mut reader = BwLimitedReader::new(Cursor::new(&payload), Some(256)).unwrap();
    let start = Instant::now();
    let mut copied = Vec::new();
    reader.read_to_end(&mut copied).unwrap();
    let read_elapsed = start.elapsed();
    assert_eq!(copied.len(), payload.len());
    assert!(
        read_elapsed >= Duration::from_millis(900),
        "expected bwlimit_kbps=256 pacing >= 900ms for 320 KiB, took {read_elapsed:?}"
    );

    let mut sink = Vec::new();
    let mut writer = BwLimitedWriter::new(&mut sink, Some(512)).unwrap();
    let w_start = Instant::now();
    writer.write_all(&payload).unwrap();
    writer.flush().unwrap();
    let write_elapsed = w_start.elapsed();
    assert_eq!(sink.len(), payload.len());
    assert!(
        write_elapsed >= Duration::from_millis(400),
        "expected writer bwlimit_kbps=512 pacing >= 400ms for 320 KiB, took {write_elapsed:?}"
    );

    assert!(BwLimitedReader::new(Cursor::new(b""), Some(255)).is_err());
    assert!(BwLimitedReader::new(Cursor::new(b""), Some(10_485_761)).is_err());

    // Async shared limiter without mutex held across await
    let limiter = SharedBwLimiter::new(Some(512)).unwrap();
    let a_start = Instant::now();
    tokio::join!(limiter.consume(128 * 1024), limiter.consume(128 * 1024));
    assert!(a_start.elapsed() >= Duration::from_millis(350));

    // 2. BackupProgressEmitter cadence: immediate phase transitions + 1s OR 4 MiB coalescing + redaction
    let run_id = BackupRunId::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let emitter = BackupProgressEmitter::new(run_id, Some(tx));
    let t0 = Instant::now();
    emitter.set_phase_at(
        BackupJobPhase::Preflight,
        Some("checking postgres://bk:TopSecret99@db:5432/prod"),
        t0,
    );
    emitter.set_phase_at(
        BackupJobPhase::Dumping,
        None,
        t0 + Duration::from_millis(10),
    );

    // Three 1 MiB updates within 500ms -> should NOT emit (< 4 MiB and < 1s)
    emitter.record_bytes_at(1024 * 1024, t0 + Duration::from_millis(100));
    emitter.record_bytes_at(1024 * 1024, t0 + Duration::from_millis(200));
    emitter.record_bytes_at(1024 * 1024, t0 + Duration::from_millis(300));
    assert!(rx.try_recv().is_ok()); // Preflight
    assert!(rx.try_recv().is_ok()); // Dumping
    assert!(rx.try_recv().is_err(), "must coalesce before 4 MiB / 1s");

    // Reaching 4 MiB triggers emission
    emitter.record_bytes_at(1024 * 1024, t0 + Duration::from_millis(400));
    let f4m = rx.try_recv().expect("4 MiB boundary must emit");
    assert_eq!(f4m.kind, FrameKind::BackupProgress);
    let decoded_4m = f4m.decode_backup_progress().unwrap();
    assert_eq!(decoded_4m.bytes_processed, 4 * 1024 * 1024);

    // 64 KiB within 200ms -> coalesced; after >= 1s -> emits
    emitter.record_bytes_at(64 * 1024, t0 + Duration::from_millis(600));
    assert!(rx.try_recv().is_err());
    emitter.record_bytes_at(64 * 1024, t0 + Duration::from_millis(1450));
    let f1s = rx.try_recv().expect("1s cadence must emit");
    assert_eq!(
        f1s.decode_backup_progress().unwrap().bytes_processed,
        4 * 1024 * 1024 + 128 * 1024
    );

    // Non-blocking when channel is full (capacity = 1)
    let (tiny_tx, mut tiny_rx) = mpsc::channel(1);
    let full_emitter = BackupProgressEmitter::new(run_id, Some(tiny_tx));
    full_emitter.set_phase(
        BackupJobPhase::Preflight,
        Some("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
    );
    full_emitter.set_phase(BackupJobPhase::Dumping, None);
    let first = tiny_rx
        .try_recv()
        .unwrap()
        .decode_backup_progress()
        .unwrap();
    assert!(!first.log_line.unwrap().contains("eyJhbGciOiJIUzI1NiJ9"));
}

#[test]
fn pg_driver_supports_docker_single_transaction_and_replica_lag_guard() {
    let dsn = "postgres://bk:SecretPg88@10.0.0.5:5432/prod?sslmode=require";
    let dump_docker = build_pg_dump_exec_spec("docker:pg-16/prod_db", dsn, None).unwrap();
    assert_eq!(
        dump_docker.location,
        ExecLocation::Docker {
            container: "pg-16".to_owned(),
            socket_path: None,
        }
    );
    assert_eq!(dump_docker.program, "pg_dump");
    assert!(!format!("{dump_docker:?}").contains("SecretPg88"));
    assert!(!dump_docker.args.iter().any(|a| a.contains("SecretPg88")));
    assert!(
        dump_docker
            .env
            .iter()
            .any(|(k, v)| k == "PGPASSWORD" && v == "SecretPg88")
    );
    assert!(
        dump_docker
            .env
            .iter()
            .any(|(k, v)| k == "PGDATABASE" && v == "prod_db")
    );

    let legacy_dump = build_pg_dump_spec("docker:pg-16/prod_db", dsn).unwrap();
    assert!(
        legacy_dump
            .env
            .iter()
            .any(|(k, v)| k == "PGDATABASE" && v == "prod_db")
    );

    let live_restore = build_pg_restore_spec("prod_db", dsn, false).unwrap();
    assert!(
        live_restore
            .args
            .contains(&"--single-transaction".to_owned())
    );
    assert!(live_restore.args.contains(&"--dbname=prod_db".to_owned()));

    let dry_restore = build_pg_restore_spec("prod_db", dsn, true).unwrap();
    assert!(dry_restore.args.contains(&"--list".to_owned()));
    assert!(
        !dry_restore
            .args
            .contains(&"--single-transaction".to_owned())
    );

    let docker_restore =
        build_pg_restore_exec_spec("docker:pg-16/prod_db", dsn, false, None).unwrap();
    assert!(
        docker_restore
            .args
            .contains(&"--single-transaction".to_owned())
    );
    assert_eq!(
        docker_restore.location,
        ExecLocation::Docker {
            container: "pg-16".to_owned(),
            socket_path: None,
        }
    );

    // Replica lag parser
    assert_eq!(parse_pg_replica_status("t|4\n", Some(10)).unwrap(), 4);
    assert_eq!(parse_pg_replica_status("t|0\n", Some(0)).unwrap(), 0);
    assert!(parse_pg_replica_status("t|11\n", Some(10)).is_err());
    assert!(parse_pg_replica_status("f|\n", Some(10)).is_err());
    assert!(parse_pg_replica_status("t|\n", Some(10)).is_err());
}

#[test]
fn volume_tar_atomic_swap_rolls_back_pre_restore_on_post_extract_failure() {
    let tmp = TempDirGuard::new("vol_swap_rb");
    let vol_root = tmp.path().join("volumes");
    let src_dir = vol_root.join("src");
    let target_dir = vol_root.join("app_data");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(target_dir.join("sub")).unwrap();
    fs::write(src_dir.join("new_file.txt"), b"new-payload").unwrap();
    fs::write(target_dir.join("vital.txt"), b"original-vital-data").unwrap();
    fs::write(target_dir.join("sub/nested.txt"), b"nested-original").unwrap();

    let mut archive = Vec::new();
    pack_volume_dir(&src_dir, &mut archive).unwrap();

    let run_id = BackupRunId::new_v4();
    let (staging_dir, mut guard) =
        prepare_staging_dir(&target_dir, std::slice::from_ref(&vol_root), run_id).unwrap();
    assert!(
        staging_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".staging.")
    );
    unpack_volume_dir(Cursor::new(&archive), &staging_dir, false).unwrap();

    // Simulate post-extract PreRenameToTarget failure after target_dir moved to .pre-restore.<run_id>
    let err = atomic_swap_staging_dir_with_hook(&mut guard, &target_dir, run_id, |phase| {
        if phase == SwapPhase::PreRenameToTarget {
            Err(io::Error::other("simulated rename/sync EIO failure"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(err.to_string().contains("simulated"));
    drop(guard);

    // Original directory contents MUST be completely intact, and staging/pre-restore cleaned!
    assert_eq!(
        fs::read(target_dir.join("vital.txt")).unwrap(),
        b"original-vital-data"
    );
    assert_eq!(
        fs::read(target_dir.join("sub/nested.txt")).unwrap(),
        b"nested-original"
    );
    assert!(!target_dir.join("new_file.txt").exists());
    let leftovers: Vec<_> = fs::read_dir(&vol_root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".staging.") || n.starts_with(".pre-restore.")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover staging/backup dirs: {leftovers:?}"
    );

    // Also simulate PostRenameSync failure (after staging renamed onto target_dir) -> must STILL rollback!
    let run_id2 = BackupRunId::new_v4();
    let (staging_dir2, mut guard2) =
        prepare_staging_dir(&target_dir, std::slice::from_ref(&vol_root), run_id2).unwrap();
    unpack_volume_dir(Cursor::new(&archive), &staging_dir2, false).unwrap();
    let err2 = atomic_swap_staging_dir_with_hook(&mut guard2, &target_dir, run_id2, |phase| {
        if phase == SwapPhase::PostRenameSync {
            Err(io::Error::other("simulated post-rename fsync failure"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(err2.to_string().contains("post-rename"));
    drop(guard2);
    assert_eq!(
        fs::read(target_dir.join("vital.txt")).unwrap(),
        b"original-vital-data"
    );
    assert!(!target_dir.join("new_file.txt").exists());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn pg_backup_with_prefer_replica_and_progress_tx_records_lag_metadata() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("pg_replica_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exec_counter = Arc::new(AtomicUsize::new(0));
    let exec_srv = Arc::clone(&exec_counter);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let exec_srv = Arc::clone(&exec_srv);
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
                let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");

                if method == "POST" && route.ends_with("/containers/pg-rep/exec") {
                    let id = exec_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = serde_json::json!({"Id": format!("ex-{id}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/ex-1/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let payload = b"t|3\n";
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "POST" && route.ends_with("/exec/ex-2/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let payload = b"PGDMP_REPLICA_TEST";
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "GET"
                    && (route.ends_with("/exec/ex-1/json") || route.ends_with("/exec/ex-2/json"))
                {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let pub_hex = hex::encode(pk.as_bytes());
    let mut overrides = HashMap::new();
    overrides.insert(
        "PG_DSN".to_owned(),
        SecretString::from("postgres://bk:RepPass@127.0.0.1:5432/prod"),
    );

    let cfg = BackupRuntimeConfig {
        workspace_id: WorkspaceId::new_v4(),
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let (progress_tx, mut progress_rx) = mpsc::channel(32);

    let manifest = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "docker:pg-rep/prod".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            bwlimit_kbps: Some(10_240),
            timeout_secs: Some(60),
            driver_options: BackupDriverOptions {
                prefer_replica: true,
                max_replica_lag_secs: Some(5),
                ..Default::default()
            },
            progress_tx: Some(progress_tx),
            docker: Some(docker),
            docker_sock_path: None,
            min_free_bytes: None,
            allowed_systemd_units: Vec::new(),
            etcd_backup: Default::default(),
        },
    )
    .await
    .unwrap();

    assert_eq!(manifest.run_metadata["replica_lag_secs"], 3);
    let mut phases = Vec::new();
    while let Ok(frame) = progress_rx.try_recv() {
        assert_eq!(frame.kind, FrameKind::BackupProgress);
        phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(phases.contains(&BackupJobPhase::Preflight));
    assert!(phases.contains(&BackupJobPhase::Dumping));
    assert!(phases.contains(&BackupJobPhase::Completed));

    // Also verify lag > max_replica_lag_secs aborts BEFORE spawning pg_dump!
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let exec_counter2 = Arc::new(AtomicUsize::new(0));
    let exec_srv2 = Arc::clone(&exec_counter2);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener2.accept().await {
            let exec_srv2 = Arc::clone(&exec_srv2);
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
                let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");

                if method == "POST" && route.ends_with("/containers/pg-lag/exec") {
                    let id = exec_srv2.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = serde_json::json!({"Id": format!("lag-{id}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/lag-1/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let payload = b"t|45\n";
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.ends_with("/exec/lag-1/json") {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let docker2 =
        DockerOps::connect_http_for_tests(&format!("http://{addr2}"), Duration::from_secs(5))
            .unwrap();
    let (progress_tx2, mut progress_rx2) = mpsc::channel(32);
    let lag_err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "docker:pg-lag/prod".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            x25519_public_key: hex::encode(pk.as_bytes()),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            bwlimit_kbps: None,
            timeout_secs: Some(60),
            driver_options: BackupDriverOptions {
                prefer_replica: true,
                max_replica_lag_secs: Some(10),
                ..Default::default()
            },
            progress_tx: Some(progress_tx2),
            docker: Some(docker2),
            docker_sock_path: None,
            min_free_bytes: None,
            allowed_systemd_units: Vec::new(),
            etcd_backup: Default::default(),
        },
    )
    .await
    .unwrap_err();
    assert!(lag_err.to_string().contains("exceeds max_replica_lag_secs"));
    assert_eq!(
        exec_counter2.load(Ordering::SeqCst),
        1,
        "pg_dump must NOT spawn when replica lag exceeds limit"
    );
    let mut lag_phases = Vec::new();
    while let Ok(frame) = progress_rx2.try_recv() {
        lag_phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(lag_phases.contains(&BackupJobPhase::Failed));
}

#[tokio::test]
async fn dispatcher_wires_progress_frames_bwlimit_and_timeout_end_to_end() {
    let tmp = TempDirGuard::new("disp_wire_e2e");
    let vol_root = tmp.path().join("volumes");
    let src_dir = vol_root.join("src");
    let dst_dir = vol_root.join("dst");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();
    fs::create_dir_all(&nfs_dir).unwrap();
    fs::write(src_dir.join("payload.bin"), vec![0x42u8; 64 * 1024]).unwrap();

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let priv_hex = hex::encode(sk.to_bytes());
    let pub_hex = hex::encode(pk.as_bytes());
    let ws_id = WorkspaceId::new_v4();

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", &format!("k8sa_{ws_id}_dispsecret")),
        ("AGENT_HOSTNAME", "edge-backup-01"),
        ("AGENT_ALLOWED_VOLUME_ROOTS", &vol_root.to_string_lossy()),
        ("AGENT_ALLOWED_LOCAL_NFS_ROOTS", &nfs_dir.to_string_lossy()),
    ])
    .unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let streams = StreamRegistry::standalone();

    let run_id = BackupRunId::new_v4();
    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RunBackup {
                run_id,
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::VolumeDir,
                target_path_or_db: src_dir.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL").unwrap(),
                x25519_public_key: pub_hex,
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.to_string_lossy().into_owned(),
                bwlimit_kbps: Some(10_240),
                timeout_secs: Some(60),
                driver_options: BackupDriverOptions::default(),
            },
            out_tx.clone(),
            &streams,
        )
        .await;
    let manifest = match resp {
        AgentResponse::BackupManifest(m) => m,
        other => panic!("expected BackupManifest, got: {other:?}"),
    };
    let mut bk_phases = Vec::new();
    while let Ok(frame) = out_rx.try_recv() {
        assert_eq!(frame.kind, FrameKind::BackupProgress);
        bk_phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(bk_phases.contains(&BackupJobPhase::Preflight));
    assert!(bk_phases.contains(&BackupJobPhase::Dumping));
    assert!(bk_phases.contains(&BackupJobPhase::Uploading));
    assert!(bk_phases.contains(&BackupJobPhase::Completed));

    let restore_resp = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::RunRestore {
                run_id: BackupRunId::new_v4(),
                source_run_id: run_id,
                driver: BackupDriver::VolumeDir,
                target_path_or_db: dst_dir.to_string_lossy().into_owned(),
                secret_ref: SecretRefName::parse("env:VOL").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri,
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex),
                presigned_get_url: None,
                expected_sha256_manifest: Some(manifest.sha256_manifest),
                bwlimit_kbps: Some(10_240),
                timeout_secs: Some(60),
                driver_options: BackupDriverOptions::default(),
            },
            out_tx,
            &streams,
        )
        .await;
    assert!(matches!(restore_resp, AgentResponse::CommandOk { .. }));
    assert_eq!(
        fs::read(dst_dir.join("payload.bin")).unwrap(),
        vec![0x42u8; 64 * 1024]
    );
    let mut rs_phases = Vec::new();
    while let Ok(frame) = out_rx.try_recv() {
        rs_phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(rs_phases.contains(&BackupJobPhase::Restoring));
    assert!(rs_phases.contains(&BackupJobPhase::Swapping));
    assert!(rs_phases.contains(&BackupJobPhase::Completed));

    // Verify timeout kills slow Host child process cleanly
    #[cfg(windows)]
    let slow_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "cmd.exe".to_owned(),
        args: vec![
            "/Q".to_owned(),
            "/C".to_owned(),
            "ping -n 6 127.0.0.1 >nul".to_owned(),
        ],
        env: Vec::new(),
    };
    #[cfg(unix)]
    let slow_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "/bin/sleep".to_owned(),
        args: vec!["5".to_owned()],
        env: Vec::new(),
    };
    let timeout_err = run_captured_exec(slow_spec, None, None, Duration::from_millis(100))
        .await
        .unwrap_err();
    assert_eq!(timeout_err.error_code(), ErrorCode::UpstreamTimeout);

    // Verify Host stdin streaming + EOF delivery (`run_captured_exec` with `stdin_bytes`)
    #[cfg(windows)]
    let stdin_echo_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "findstr".to_owned(),
        args: vec![".*".to_owned()],
        env: Vec::new(),
    };
    #[cfg(unix)]
    let stdin_echo_spec = ExecSpec {
        location: ExecLocation::Host,
        program: "/bin/cat".to_owned(),
        args: Vec::new(),
        env: Vec::new(),
    };
    let stdin_out = run_captured_exec(
        stdin_echo_spec,
        None,
        Some(b"stdin-streaming-line\n"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        String::from_utf8_lossy(&stdin_out.stdout).contains("stdin-streaming-line"),
        "expected stdin echoed back cleanly"
    );

    // Verify preflight disk headroom fails closed with BackupJobPhase::Preflight before dumping
    let huge_floor_err = execute_run_backup_with_options(
        &BackupRuntimeConfig {
            workspace_id: ws_id,
            secrets_env_path: None,
            s3_writer: None,
            aws_creds: None,
            secret_overrides: HashMap::new(),
            allowed_volume_roots: vec![vol_root.clone()],
            allowed_local_nfs_roots: vec![nfs_dir.clone()],
        },
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::VolumeDir,
            target_path_or_db: src_dir.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VOL").unwrap(),
            x25519_public_key: hex::encode(pk.as_bytes()),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            min_free_bytes: Some(u64::MAX / 2),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        huge_floor_err,
        BackupExecError::InsufficientDiskSpace(_)
    ));
}

#[test]
fn pg_command_spec_redacts_all_env_and_includes_no_password_flag() {
    let dsn = "postgres://bk_user:SuperSecretPass99@db.internal:5432/prod_db?sslmode=require";

    let dump = build_pg_dump_spec("prod_db", dsn).unwrap();
    let live_restore = build_pg_restore_spec("prod_db", dsn, false).unwrap();
    let dry_restore = build_pg_restore_spec("prod_db", dsn, true).unwrap();
    let replica_check = build_pg_replica_check_spec("prod_db", dsn, None).unwrap();

    for spec in [&dump, &live_restore, &dry_restore] {
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("[REDACTED]"));
        for leaked in [
            "SuperSecretPass99",
            "bk_user",
            "db.internal",
            "5432",
            "require",
        ] {
            assert!(
                !dbg.contains(leaked),
                "PgCommandSpec Debug output leaked `{leaked}`: {dbg}"
            );
        }
        assert!(spec.args.contains(&"--no-password".to_owned()));
    }
    assert!(replica_check.args.contains(&"--no-password".to_owned()));
    let replica_dbg = format!("{replica_check:?}");
    for leaked in [
        "SuperSecretPass99",
        "bk_user",
        "db.internal",
        "prod_db",
        "5432",
    ] {
        assert!(
            !replica_dbg.contains(leaked),
            "ExecSpec Debug output leaked `{leaked}`: {replica_dbg}"
        );
    }

    assert!(ValkeyTarget::parse("docker:valkey-1:\\\\tmp\\\\dump.rdb").is_err());
    assert!(ValkeyTarget::parse("docker:valkey-1://?/C:/dump.rdb").is_err());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn pg_restore_docker_exec_streams_stdin_with_single_transaction_and_cleans_staging() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, watch};

    let tmp = TempDirGuard::new("pg_restore_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let payload: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_payload = payload.clone();
    let captured_create_cmd = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let captured_stdin = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (restore_stdin_tx, restore_stdin_rx) = watch::channel(false);
    let exec_counter = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cmd = Arc::clone(&captured_create_cmd);
    let srv_stdin = Arc::clone(&captured_stdin);
    let srv_counter = Arc::clone(&exec_counter);
    let srv_payload = Arc::new(payload);

    let srv_handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let srv_cmd = Arc::clone(&srv_cmd);
            let srv_stdin = Arc::clone(&srv_stdin);
            let srv_done_tx = restore_stdin_tx.clone();
            let mut srv_done_rx = restore_stdin_rx.clone();
            let srv_counter = Arc::clone(&srv_counter);
            let srv_payload = Arc::clone(&srv_payload);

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
                let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("Content-Length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }

                if method == "POST" && route.ends_with("/containers/pg-restore-box/exec") {
                    if let Ok(json_body) =
                        serde_json::from_slice::<serde_json::Value>(&buf[hdr_end..])
                    {
                        srv_cmd.lock().await.push(json_body);
                    }
                    let id = srv_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = serde_json::json!({"Id": format!("ex-{id}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/ex-1/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(srv_payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&srv_payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "POST" && route.ends_with("/exec/ex-2/start") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let mut received = buf[hdr_end + content_len..].to_vec();
                    let mut rbuf = [0u8; 8192];
                    loop {
                        match tokio::time::timeout(Duration::from_secs(3), sock.read(&mut rbuf))
                            .await
                        {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => {
                                received.extend_from_slice(&rbuf[..n]);
                                if received.len() >= srv_payload.len() {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    *srv_stdin.lock().await = received;
                    let out = b"pg_restore: committed\n";
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(out.len() as u32).to_be_bytes());
                    frame.extend_from_slice(out);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                    let _ = srv_done_tx.send(true);
                } else if method == "GET" && route.ends_with("/exec/ex-1/json") {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" && route.ends_with("/exec/ex-2/json") {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        srv_done_rx.wait_for(|&done| done),
                    )
                    .await;
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let mut overrides = HashMap::new();
    overrides.insert(
        "PG_DSN".to_owned(),
        SecretString::from("postgres://bk:RestoreSecret88@127.0.0.1:5432/appdb"),
    );

    let cfg = BackupRuntimeConfig {
        workspace_id: WorkspaceId::new_v4(),
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();

    let backup_run_id = BackupRunId::new_v4();
    let manifest = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: backup_run_id,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "docker:pg-restore-box/appdb".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            x25519_public_key: hex::encode(pk.as_bytes()),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            docker: Some(docker.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let restore_run_id = BackupRunId::new_v4();
    let (prog_tx, mut prog_rx) = mpsc::channel(64);
    let restore_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: restore_run_id,
            source_run_id: backup_run_id,
            driver: BackupDriver::Postgres,
            target_path_or_db: "docker:pg-restore-box/appdb".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: manifest.artifact_uri.clone(),
            presigned_get_url: None,
            expected_sha256_manifest: Some(manifest.sha256_manifest),
            dry_run: false,
        },
        BackupExecOptions {
            docker: Some(docker),
            progress_tx: Some(prog_tx),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(restore_msg.contains("dry_run=false"));
    let got_stdin = captured_stdin.lock().await.clone();
    assert_eq!(got_stdin.len(), expected_payload.len());
    assert_eq!(got_stdin, expected_payload);

    let cmds = captured_create_cmd.lock().await;
    let restore_exec = &cmds[1];
    assert_eq!(
        restore_exec["Cmd"],
        serde_json::json!([
            "pg_restore",
            "--single-transaction",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-password",
            "--dbname=appdb"
        ])
    );
    assert_eq!(restore_exec["AttachStdin"], serde_json::json!(true));
    let env_list = restore_exec["Env"].as_array().unwrap();
    assert!(
        env_list
            .iter()
            .any(|v| v.as_str() == Some("PGPASSWORD=RestoreSecret88"))
    );

    let mut phases = Vec::new();
    while let Ok(frame) = prog_rx.try_recv() {
        phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(phases.contains(&BackupJobPhase::Preflight));
    assert!(phases.contains(&BackupJobPhase::Restoring));
    assert!(phases.contains(&BackupJobPhase::Completed));

    let pg_staging = std::env::temp_dir().join("agent_restore_staging");
    if pg_staging.exists() {
        let prefix = format!(".k8s-pg-restore-{restore_run_id}-");
        let leftovers: Vec<_> = fs::read_dir(&pg_staging)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected staged pg dump file cleanup, found {leftovers:?}"
        );
    }

    srv_handle.abort();
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn outer_timeout_cancels_pg_restore_aborts_stream_and_cleans_staging() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    let tmp = TempDirGuard::new("pg_timeout_cancel");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let (dropped_tx, mut dropped_rx) = watch::channel(false);
    let exec_counter = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_counter = Arc::clone(&exec_counter);
    let srv_handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let srv_counter = Arc::clone(&srv_counter);
            let srv_dropped_tx = dropped_tx.clone();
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
                let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");

                if method == "POST" && route.ends_with("/containers/pg-slow/exec") {
                    let id = srv_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = serde_json::json!({"Id": format!("ex-{id}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/ex-1/start") {
                    // Instant pg_dump producing a 128 KiB artifact.
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let payload = vec![0x77u8; 128 * 1024];
                    let mut frame = vec![1u8, 0, 0, 0];
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "POST" && route.ends_with("/exec/ex-2/start") {
                    // pg_restore streams keepalive stdout until cancelled client drops stream.
                    let _ = sock
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                        .await;
                    let heartbeat = [1u8, 0, 0, 0, 0, 0, 0, 1, b'\n'];
                    for _ in 0..100 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if sock.write_all(&heartbeat).await.is_err() || sock.flush().await.is_err()
                        {
                            let _ = srv_dropped_tx.send(true);
                            break;
                        }
                    }
                } else if method == "GET" && route.ends_with("/exec/ex-2/json") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let body = serde_json::json!({"Running": true, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" && route.ends_with("/json") {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let mut overrides = HashMap::new();
    overrides.insert(
        "PG_DSN".to_owned(),
        SecretString::from("postgres://bk:SlowPass@127.0.0.1:5432/slowdb"),
    );

    let cfg = BackupRuntimeConfig {
        workspace_id: WorkspaceId::new_v4(),
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();

    let valid_run_id = BackupRunId::new_v4();
    let manifest = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: valid_run_id,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "docker:pg-slow/slowdb".to_owned(),
            secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
            x25519_public_key: hex::encode(pk.as_bytes()),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            docker: Some(docker.clone()),
            timeout_secs: Some(60),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Verify outer caller cancellation (`tokio::time::timeout`) drops pg_restore Docker stream
    // immediately and cleans up `.k8s-pg-restore-*` staging files with zero leaked open handles.
    let restore_run_id = BackupRunId::new_v4();
    let started = Instant::now();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(450),
        execute_run_restore_with_options(
            &cfg,
            RestoreExecRequest {
                run_id: restore_run_id,
                source_run_id: valid_run_id,
                driver: BackupDriver::Postgres,
                target_path_or_db: "docker:pg-slow/slowdb".to_owned(),
                secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
                x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri,
                presigned_get_url: None,
                expected_sha256_manifest: Some(manifest.sha256_manifest),
                dry_run: false,
            },
            BackupExecOptions {
                docker: Some(docker),
                timeout_secs: Some(60),
                ..Default::default()
            },
        ),
    )
    .await;

    assert!(
        cancelled.is_err(),
        "expected outer caller timeout to cancel long pg_restore"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "outer timeout took too long: {:?}",
        started.elapsed()
    );
    tokio::time::timeout(
        Duration::from_secs(1),
        dropped_rx.wait_for(|&dropped| dropped),
    )
    .await
    .expect("cancelled pg_restore did not drop Docker exec stream")
    .unwrap();

    let pg_staging = std::env::temp_dir().join("agent_restore_staging");
    if pg_staging.exists() {
        let prefix = format!(".k8s-pg-restore-{restore_run_id}-");
        let leftovers: Vec<_> = fs::read_dir(&pg_staging)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected staged pg dump cleanup after outer cancellation, found {leftovers:?}"
        );
    }

    srv_handle.abort();
}
