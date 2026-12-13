#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase,
    BackupRunId, ErrorCode, FrameKind, PolicyId, SecretRefName, ValidatedUnitName, WorkspaceId,
};
use k8s_agent::backup::crypto_stream::encrypt_stream;
use k8s_agent::backup::exec_transport::ExecLocation;
use k8s_agent::backup::mongo_driver::{
    MongoHostConfigGuard, build_mongodump_exec_spec, build_mongorestore_exec_spec,
    build_mongosh_replica_check_spec, parse_mongo_dsn, parse_mongo_replica_status,
};
use k8s_agent::backup::mysql_driver::{
    build_mysql_dump_exec_spec, build_mysql_replica_check_spec, build_mysql_restore_exec_spec,
    filter_mysql_restore_stream, parse_mysql_dsn, parse_mysql_replica_status,
    validate_mysql_dump_stream,
};
use k8s_agent::backup::valkey_driver::{
    ValkeyServiceHooks, build_valkey_cli_exec_spec, crc64_jones, crc64_jones_update,
    execute_valkey_restore_with_hooks_for_test, parse_valkey_secret, verify_rdb_stream,
};
use k8s_agent::backup::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, RestoreExecRequest,
    execute_run_backup_with_options, execute_run_restore_with_options,
};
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

fn gen_x25519_hex() -> (String, String, [u8; 32]) {
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    let pk_bytes = *pk.as_bytes();
    (hex::encode(sk.to_bytes()), hex::encode(pk_bytes), pk_bytes)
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

#[test]
fn mysql_dsn_exec_specs_replica_lag_and_definer_gtid_stream_filters() {
    let dsn = "mariadb://bk_user:SuperMysqlSecret99@10.0.0.12:3307/orders_db";
    let parsed = parse_mysql_dsn(dsn).unwrap();
    assert_eq!(parsed.host, "10.0.0.12");
    assert_eq!(parsed.port, Some(3307));
    assert!(!format!("{parsed:?}").contains("SuperMysqlSecret99"));

    for bad_dsn in [
        "",
        "postgres://u:p@host:5432/db",
        "mysql://",
        "mariadb:///no_host",
        "mysql://u:p@host\n/db",
    ] {
        assert!(
            parse_mysql_dsn(bad_dsn).is_err(),
            "expected error for malformed mysql DSN: {bad_dsn:?}"
        );
    }

    let dump_spec =
        build_mysql_dump_exec_spec("docker:maria-1/orders_db", dsn, "mariadb-dump", false, None)
            .unwrap();
    assert_eq!(
        dump_spec.location,
        ExecLocation::Docker {
            container: "maria-1".to_owned(),
            socket_path: None,
        }
    );
    assert_eq!(dump_spec.program, "mariadb-dump");
    for required_flag in [
        "--protocol=TCP",
        "--single-transaction",
        "--quick",
        "--routines",
        "--triggers",
        "--events",
        "--hex-blob",
        "--default-character-set=utf8mb4",
    ] {
        assert!(
            dump_spec.args.iter().any(|a| a == required_flag),
            "missing flag {required_flag}: {:?}",
            dump_spec.args
        );
    }
    assert!(
        !dump_spec
            .args
            .iter()
            .any(|a| a.contains("SuperMysqlSecret99")
                || a.starts_with("-p")
                || a.starts_with("--password")),
        "password leaked into CLI args: {:?}",
        dump_spec.args
    );
    assert!(
        dump_spec
            .env
            .iter()
            .any(|(k, v)| k == "MYSQL_PWD" && v == "SuperMysqlSecret99")
    );
    assert!(!format!("{dump_spec:?}").contains("SuperMysqlSecret99"));

    let mysqldump_gtid_off =
        build_mysql_dump_exec_spec("orders_db", dsn, "mysqldump", true, None).unwrap();
    assert!(
        mysqldump_gtid_off
            .args
            .contains(&"--set-gtid-purged=OFF".to_owned())
    );

    let restore_spec = build_mysql_restore_exec_spec("orders_db", dsn, "mariadb", None).unwrap();
    assert_eq!(restore_spec.program, "mariadb");
    assert!(
        restore_spec
            .env
            .iter()
            .any(|(k, v)| k == "MYSQL_PWD" && v == "SuperMysqlSecret99")
    );
    assert!(
        !restore_spec
            .args
            .iter()
            .any(|a| a.contains("SuperMysqlSecret99"))
    );

    let rep_spec =
        build_mysql_replica_check_spec("orders_db", dsn, "mariadb", "SHOW REPLICA STATUS\\G", None)
            .unwrap();
    assert!(
        rep_spec
            .env
            .iter()
            .any(|(k, v)| k == "MYSQL_PWD" && v == "SuperMysqlSecret99")
    );

    // Replica lag parser: supports both SHOW REPLICA STATUS and SHOW SLAVE STATUS keys.
    let rep_ok = "*************************** 1. row ***************************\n\
                  Slave_IO_Running: Yes\n\
                  Seconds_Behind_Source: 4\n";
    assert_eq!(parse_mysql_replica_status(rep_ok, Some(10)).unwrap(), 4);

    let slave_ok = "*************************** 1. row ***************************\n\
                    Seconds_Behind_Master: 2\n";
    assert_eq!(parse_mysql_replica_status(slave_ok, Some(5)).unwrap(), 2);

    assert!(parse_mysql_replica_status("Seconds_Behind_Source: 15\n", Some(10)).is_err());
    assert!(parse_mysql_replica_status("Seconds_Behind_Source: NULL\n", Some(10)).is_err());
    assert!(parse_mysql_replica_status("", Some(10)).is_err());

    // Dry-run SQL structural validator
    let valid_sql = concat!(
        "/*M!999999\\- enable the sandbox mode */\n",
        "-- MariaDB dump 10.19  Distrib 10.11.6-MariaDB, for Linux (x86_64)\n",
        "CREATE TABLE `items` (`id` INT PRIMARY KEY);\n",
        "INSERT INTO `items` VALUES (1);\n",
        "-- Dump completed on 2026-12-01 12:00:00\n",
    );
    let stats = validate_mysql_dump_stream(Cursor::new(valid_sql.as_bytes())).unwrap();
    assert_eq!(stats.statement_count, 2);

    for bad_sql in [
        "CREATE TABLE t (id INT);\n-- Dump completed\n", // missing dump header
        "-- MySQL dump 10.13\nCREATE TABLE t (id INT);\n", // missing footer
        "-- MySQL dump 10.13\n-- no semicolon here\n-- Dump completed\n", // zero delimiters
        "-- MySQL dump 10.13\nINSERT INTO t VALUES ('unclosed);\n-- Dump completed\n", // unclosed quote
        "-- MySQL dump 10.13\n/* unclosed comment;\n-- Dump completed\n", // unclosed comment
    ] {
        assert!(
            validate_mysql_dump_stream(Cursor::new(bad_sql.as_bytes())).is_err(),
            "expected dry_run SQL validator rejection for:\n{bad_sql}"
        );
    }

    // Streaming DEFINER & GTID_PURGED filter across tiny 5-byte boundary chunks
    let dirty_sql = concat!(
        "-- MySQL dump 10.13\n",
        "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3E11FA47-71CA-11E1-9E33-C80AA9429562:1-5';\n",
        "/*!50013 DEFINER=`admin`@`10.0.%` SQL SECURITY DEFINER */\n",
        "CREATE ALGORITHM=UNDEFINED DEFINER='ops'@'localhost' SQL SECURITY DEFINER VIEW `v_items` AS SELECT 1;\n",
        "CREATE DEFINER=`root`@`localhost` TRIGGER `tr_items` BEFORE INSERT ON `items` FOR EACH ROW SET NEW.id = NEW.id;\n",
        "/*!50017 DEFINER=`root`@`%`*/\n",
        "INSERT INTO `logs` VALUES ('literal DEFINER=`keep`@`me` inside string;');\n",
        "-- Dump completed on 2026-12-01 12:00:00\n",
    );
    struct TinyChunkReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }
    impl Read for TinyChunkReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = out.len().min(self.step).min(self.data.len() - self.pos);
            out[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    let mut filtered = Vec::new();
    filter_mysql_restore_stream(
        TinyChunkReader {
            data: dirty_sql.as_bytes(),
            pos: 0,
            step: 5,
        },
        &mut filtered,
        true,
        true,
    )
    .unwrap();
    let out_sql = String::from_utf8(filtered).unwrap();
    assert!(
        !out_sql.contains("GTID_PURGED"),
        "GTID_PURGED survived: {out_sql}"
    );
    assert!(
        !out_sql.contains("DEFINER=`admin`"),
        "50013 DEFINER survived: {out_sql}"
    );
    assert!(
        !out_sql.contains("DEFINER='ops'"),
        "VIEW DEFINER survived: {out_sql}"
    );
    assert!(
        !out_sql.contains("DEFINER=`root`"),
        "TRIGGER/50017 DEFINER survived: {out_sql}"
    );
    assert!(
        out_sql.contains("CREATE ALGORITHM=UNDEFINED SQL SECURITY DEFINER VIEW `v_items`"),
        "VIEW SQL broken: {out_sql}"
    );
    assert!(
        out_sql.contains("CREATE TRIGGER `tr_items`"),
        "TRIGGER SQL broken: {out_sql}"
    );
    assert!(
        out_sql.contains("'literal DEFINER=`keep`@`me` inside string;'"),
        "string literal inside INSERT was corrupted: {out_sql}"
    );
    assert!(out_sql.contains("-- Dump completed"));
}

#[test]
fn mongo_raii_0600_config_guard_zeroizes_and_unlinks_on_ok_and_err_plus_specs() {
    let dsn = "mongodb://bk:MongoSecretPass42@10.0.0.20:27017/prod_app?authSource=admin";
    let parsed = parse_mongo_dsn(dsn).unwrap();
    assert_eq!(parsed.dsn_db.as_deref(), Some("prod_app"));
    assert!(!format!("{parsed:?}").contains("MongoSecretPass42"));

    for bad_dsn in [
        "",
        "mysql://u:p@host/db",
        "mongodb://u:p@host/db\nuri: evil",
        "mongodb:///missing_host",
    ] {
        assert!(
            parse_mongo_dsn(bad_dsn).is_err(),
            "accepted bad dsn: {bad_dsn:?}"
        );
    }

    // 1. Ok-path drop cleanup & 0600/0700 permissions
    let (cfg_file_path, cfg_dir_path) = {
        let guard = MongoHostConfigGuard::create(dsn).unwrap();
        let p = guard.path().to_path_buf();
        let d = guard.dir_path().to_path_buf();
        assert!(p.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
            let dmode = fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o777;
            assert_eq!(fmode, 0o600);
            assert_eq!(dmode, 0o700);
        }
        let yaml = fs::read_to_string(&p).unwrap();
        assert!(yaml.contains("uri:"));
        assert!(yaml.contains("MongoSecretPass42"));
        (p, d)
    };
    assert!(
        !cfg_file_path.exists(),
        "mongo config file left behind after drop"
    );
    assert!(
        !cfg_dir_path.exists(),
        "mongo config temp dir left behind after drop"
    );

    // 2. Err-path drop cleanup
    let (err_file_path, err_dir_path) = {
        let guard = MongoHostConfigGuard::create(dsn).unwrap();
        let p = guard.path().to_path_buf();
        let d = guard.dir_path().to_path_buf();
        let res: Result<(), BackupExecError> = {
            assert!(p.exists());
            Err(BackupExecError::Process(
                "simulated mongodump error".to_owned(),
            ))
        };
        assert!(res.is_err());
        drop(guard);
        (p, d)
    };
    assert!(!err_file_path.exists());
    assert!(!err_dir_path.exists());

    // 3. mongodump / mongosh / mongorestore specs & flags
    let dump_oplog = build_mongodump_exec_spec("prod_app", "/tmp/cfg.yaml", true, None).unwrap();
    assert_eq!(dump_oplog.program, "mongodump");
    assert!(dump_oplog.args.contains(&"--archive".to_owned()));
    assert!(dump_oplog.args.contains(&"--oplog".to_owned()));
    assert!(
        dump_oplog
            .args
            .contains(&"--readPreference=secondaryPreferred".to_owned())
    );
    assert!(
        !dump_oplog
            .args
            .iter()
            .any(|a| a.contains("mongodb://") || a.contains("MongoSecretPass42"))
    );

    let dump_single =
        build_mongodump_exec_spec("docker:mongo-1/prod_app", "/tmp/c.yaml", false, None).unwrap();
    assert_eq!(
        dump_single.location,
        ExecLocation::Docker {
            container: "mongo-1".to_owned(),
            socket_path: None,
        }
    );
    assert!(dump_single.args.contains(&"--db=prod_app".to_owned()));
    assert!(!dump_single.args.contains(&"--oplog".to_owned()));

    let (mongosh_spec, js_stdin) = build_mongosh_replica_check_spec("prod_app", dsn, None).unwrap();
    assert_eq!(mongosh_spec.program, "mongosh");
    assert_eq!(mongosh_spec.args, vec!["--nodb", "--quiet"]);
    assert!(
        mongosh_spec
            .env
            .iter()
            .any(|(k, v)| k == "MONGODB_URI" && v == dsn)
    );
    assert!(js_stdin.contains("replSetGetStatus"));
    assert!(!format!("{mongosh_spec:?}").contains("MongoSecretPass42"));

    assert_eq!(
        parse_mongo_replica_status(
            r#"{"is_replica":true,"state_str":"SECONDARY","lag_secs":4}"#,
            Some(10)
        )
        .unwrap(),
        4
    );
    assert!(
        parse_mongo_replica_status(
            r#"{"is_replica":true,"state_str":"SECONDARY","lag_secs":12}"#,
            Some(10)
        )
        .is_err()
    );
    assert!(
        parse_mongo_replica_status(
            r#"{"is_replica":false,"state_str":"STANDALONE","lag_secs":0}"#,
            Some(10)
        )
        .is_err()
    );

    let dry_restore =
        build_mongorestore_exec_spec("prod_app", dsn, "/tmp/cfg.yaml", true, false, None).unwrap();
    assert!(dry_restore.args.contains(&"--archive".to_owned()));
    assert!(dry_restore.args.contains(&"--dryRun".to_owned()));
    assert!(!dry_restore.args.contains(&"--drop".to_owned()));

    let clone_restore =
        build_mongorestore_exec_spec("clone_app", dsn, "/tmp/cfg.yaml", false, true, None).unwrap();
    assert!(clone_restore.args.contains(&"--drop".to_owned()));
    assert!(clone_restore.args.contains(&"--oplogReplay".to_owned()));
    assert!(
        clone_restore
            .args
            .contains(&"--nsFrom=prod_app.*".to_owned())
    );
    assert!(
        clone_restore
            .args
            .contains(&"--nsTo=clone_app.*".to_owned())
    );
}

#[test]
fn valkey_crc64_jones_vector_and_rdb_stream_validator_rejects_single_bit_flip() {
    // Canonical Redis/Valkey CRC-64/Jones vector ("123456789" -> 0xe9c6d914c4b8d9ca)
    assert_eq!(crc64_jones(b"123456789"), 0xe9c6_d914_c4b8_d9ca);
    assert_eq!(crc64_jones(b""), 0);
    let partial = crc64_jones_update(0, b"1234");
    assert_eq!(crc64_jones_update(partial, b"56789"), 0xe9c6_d914_c4b8_d9ca);

    // Authentic minimal & multi-KB RDB v11
    let mut big_payload = vec![0xFA, 0x09];
    big_payload.extend_from_slice(b"redis-ver7.2.4");
    big_payload.extend(vec![0x00u8; 70_000]);
    let authentic = build_authentic_rdb("0011", &big_payload);

    let info = verify_rdb_stream(Cursor::new(&authentic)).unwrap();
    assert_eq!(info.version, 11);
    assert_eq!(info.bytes_total, authentic.len() as u64);

    // Single-bit flip anywhere in header, payload, EOF opcode, or trailing CRC MUST fail!
    for idx in [0, 6, 9, 32_768, authentic.len() - 9, authentic.len() - 1] {
        let mut flipped = authentic.clone();
        flipped[idx] ^= 0x01;
        assert!(
            verify_rdb_stream(Cursor::new(&flipped)).is_err(),
            "single-bit flip at offset {idx} was NOT detected!"
        );
    }

    // Version < 0006, bad magic, missing 0xFF, and truncated stream must fail
    assert!(verify_rdb_stream(Cursor::new(&build_authentic_rdb("0005", b""))).is_err());
    let mut bad_magic = authentic.clone();
    bad_magic[0] = b'X';
    assert!(verify_rdb_stream(Cursor::new(&bad_magic)).is_err());
    assert!(verify_rdb_stream(Cursor::new(&authentic[..authentic.len() - 2])).is_err());

    // Valkey CLI auth strictly via REDISCLI_AUTH env (never -a)
    let parsed_tls = parse_valkey_secret("valkeys://default:VkSecret77@10.0.0.30:6380").unwrap();
    assert!(parsed_tls.tls);
    let cli_spec = build_valkey_cli_exec_spec(
        ExecLocation::Host,
        "valkeys://default:VkSecret77@10.0.0.30:6380",
        "valkey-cli",
        &["--rdb", "-"],
    )
    .unwrap();
    assert!(cli_spec.args.contains(&"--tls".to_owned()));
    assert!(
        !cli_spec
            .args
            .iter()
            .any(|a| a == "-a" || a.contains("VkSecret77"))
    );
    assert!(
        cli_spec
            .env
            .iter()
            .any(|(k, v)| k == "REDISCLI_AUTH" && v == "VkSecret77")
    );
    assert!(!format!("{cli_spec:?}").contains("VkSecret77"));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn mysql_docker_replica_lag_guard_binary_fallback_and_dry_run_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("mysql_docker_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exec_counter = Arc::new(AtomicUsize::new(0));
    let exec_srv = Arc::clone(&exec_counter);
    let saw_pwd = Arc::new(AtomicUsize::new(0));
    let pwd_srv = Arc::clone(&saw_pwd);

    let sql_dump = concat!(
        "-- MariaDB dump 10.19\n",
        "-- CHANGE MASTER TO MASTER_LOG_FILE='mysql-bin.000042', MASTER_LOG_POS=9001;\n",
        "SET @@GLOBAL.GTID_PURGED='11111111-1111-1111-1111-111111111111:1-9';\n",
        "CREATE TABLE `t` (`id` INT PRIMARY KEY);\n",
        "-- Dump completed on 2026-12-01 12:00:00\n",
    );

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let exec_srv = Arc::clone(&exec_srv);
            let pwd_srv = Arc::clone(&pwd_srv);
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
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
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

                if method == "POST" && route.ends_with("/containers/maria-box/exec") {
                    let body_str = String::from_utf8_lossy(&buf[hdr_end..hdr_end + content_len]);
                    let parsed: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                    let cmd = parsed["Cmd"].as_array().unwrap();
                    let prog = cmd[0].as_str().unwrap();
                    if parsed["Env"]
                        .as_array()
                        .is_some_and(|e| e.iter().any(|v| v == "MYSQL_PWD=DbSecret88"))
                    {
                        pwd_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    assert!(
                        !cmd.iter()
                            .any(|a| a.as_str().is_some_and(|s| s.contains("DbSecret88"))),
                        "password leaked into docker exec Cmd: {cmd:?}"
                    );
                    let id_tag = match (prog, exec_srv.fetch_add(1, Ordering::SeqCst)) {
                        ("mariadb", 0) => "rep",
                        ("mariadb-dump", _) => "mdump-missing",
                        ("mysqldump", _) => "mysqldump-ok",
                        _ => "other",
                    };
                    let body = serde_json::json!({"Id": id_tag}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST"
                    && route.starts_with("/exec/")
                    && route.ends_with("/start")
                {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    let id = route
                        .trim_start_matches("/exec/")
                        .trim_end_matches("/start");
                    let (stream_ty, payload): (u8, &[u8]) = match id {
                        "rep" => (1, b"Seconds_Behind_Source: 3\n"),
                        "mdump-missing" => (2, b"mariadb-dump: not found in $PATH"),
                        "mysqldump-ok" => (1, sql_dump.as_bytes()),
                        _ => (2, b"unknown"),
                    };
                    let mut frame = vec![stream_ty, 0, 0, 0];
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(payload);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.starts_with("/exec/") && route.ends_with("/json")
                {
                    let id = route.trim_start_matches("/exec/").trim_end_matches("/json");
                    let code = if id == "mdump-missing" || id == "other" {
                        127
                    } else {
                        0
                    };
                    let body = serde_json::json!({"Running": false, "ExitCode": code}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let (priv_hex, pub_hex, _) = gen_x25519_hex();
    let mut overrides = HashMap::new();
    overrides.insert(
        "MYSQL_DSN".to_owned(),
        SecretString::from("mysql://bk:DbSecret88@127.0.0.1:3306/app_db"),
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

    let run_id = BackupRunId::new_v4();
    let manifest = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Mysql,
            target_path_or_db: "docker:maria-box/app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
            x25519_public_key: pub_hex,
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
            progress_tx: None,
            docker: Some(docker.clone()),
            docker_sock_path: None,
            min_free_bytes: None,
            allowed_systemd_units: Vec::new(),
            etcd_backup: Default::default(),
        },
    )
    .await
    .unwrap();

    assert_eq!(manifest.run_metadata["replica_lag_secs"], 3);
    assert_eq!(manifest.run_metadata["binlog_file"], "mysql-bin.000042");
    assert_eq!(manifest.run_metadata["binlog_pos"], 9001);
    assert_eq!(
        manifest.run_metadata["gtid_executed"],
        "11111111-1111-1111-1111-111111111111:1-9"
    );
    assert!(saw_pwd.load(Ordering::SeqCst) >= 3);

    // Dry-run restore validates decrypted SQL stream without touching Docker container
    let dry_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: run_id,
            driver: BackupDriver::Mysql,
            target_path_or_db: "docker:maria-box/app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: manifest.artifact_uri,
            dry_run: true,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(manifest.sha256_manifest),
        },
        BackupExecOptions {
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        dry_msg.contains("dry_run") || dry_msg.contains("validated"),
        "got: {dry_msg}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn mongo_docker_0600_tar_upload_and_cleanup_on_ok_and_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("mongo_docker_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uploaded_tar_modes = Arc::new(tokio::sync::Mutex::new(Vec::<u32>::new()));
    let rm_cleanups = Arc::new(AtomicUsize::new(0));
    let fail_mongodump = Arc::new(AtomicBool::new(false));

    let modes_srv = Arc::clone(&uploaded_tar_modes);
    let rm_srv = Arc::clone(&rm_cleanups);
    let fail_srv = Arc::clone(&fail_mongodump);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let modes_srv = Arc::clone(&modes_srv);
            let rm_srv = Arc::clone(&rm_srv);
            let fail_srv = Arc::clone(&fail_srv);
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
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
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
                let body_bytes = &buf[hdr_end..hdr_end + content_len];

                if method == "PUT" && route.ends_with("/containers/mg-box/archive") {
                    let mut modes = Vec::new();
                    {
                        let mut arch = tar::Archive::new(Cursor::new(body_bytes));
                        for entry in arch.entries().unwrap() {
                            let mut e = entry.unwrap();
                            modes.push(e.header().mode().unwrap());
                            let mut txt = String::new();
                            e.read_to_string(&mut txt).unwrap();
                            assert!(txt.contains("MongoContainerSecret"));
                        }
                    }
                    modes_srv.lock().await.extend(modes);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "POST" && route.ends_with("/containers/mg-box/exec") {
                    let parsed: serde_json::Value = serde_json::from_slice(body_bytes).unwrap();
                    let cmd = parsed["Cmd"].as_array().unwrap();
                    let prog = cmd[0].as_str().unwrap();
                    if prog == "rm" {
                        rm_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    assert!(
                        !cmd.iter().any(|a| a
                            .as_str()
                            .is_some_and(|s| s.contains("MongoContainerSecret"))),
                        "URI secret leaked into docker exec Cmd: {cmd:?}"
                    );
                    let id = if prog == "mongodump" {
                        "mg-dump"
                    } else {
                        "mg-rm"
                    };
                    let body = serde_json::json!({"Id": id}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/mg-dump/start") {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    if !fail_srv.load(Ordering::SeqCst) {
                        let payload = b"MONGO_ARCHIVE_BYTES";
                        let mut frame = vec![1u8, 0, 0, 0];
                        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        frame.extend_from_slice(payload);
                        let _ = sock.write_all(&frame).await;
                    }
                    let _ = sock.flush().await;
                } else if method == "POST" && route.ends_with("/exec/mg-rm/start") {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.ends_with("/exec/mg-dump/json") {
                    let code = if fail_srv.load(Ordering::SeqCst) {
                        1
                    } else {
                        0
                    };
                    let body = serde_json::json!({"Running": false, "ExitCode": code}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" && route.ends_with("/exec/mg-rm/json") {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let (_, pub_hex, _) = gen_x25519_hex();
    let mut overrides = HashMap::new();
    overrides.insert(
        "MONGO_DSN".to_owned(),
        SecretString::from("mongodb://bk:MongoContainerSecret@127.0.0.1:27017/app_db"),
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

    // Ok path uploads 0600 tar and cleans up via rm
    execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Mongodb,
            target_path_or_db: "docker:mg-box/app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MONGO_DSN").unwrap(),
            x25519_public_key: pub_hex.clone(),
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
    assert_eq!(*uploaded_tar_modes.lock().await, vec![0o600]);
    assert_eq!(rm_cleanups.load(Ordering::SeqCst), 1);

    // Err path MUST ALSO run rm cleanup inside container!
    fail_mongodump.store(true, Ordering::SeqCst);
    let err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Mongodb,
            target_path_or_db: "docker:mg-box/app_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MONGO_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BackupExecError::Process(_)));
    assert_eq!(rm_cleanups.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn valkey_aof_stop_then_swap_auto_rollback_and_dry_run_and_jail_tests() {
    let tmp = TempDirGuard::new("valkey_aof_swap");
    let vol_root = tmp.path().join("valkey_root");
    let data_dir = vol_root.join("instance1");
    let aof_dir = data_dir.join("appendonlydir");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&aof_dir).unwrap();
    fs::create_dir_all(&nfs_dir).unwrap();

    let rdb_path = data_dir.join("dump.rdb");
    let orig_rdb = build_authentic_rdb("0011", b"ORIGINAL_VALKEY_RDB");
    let orig_aof_base = b"ORIGINAL_AOF_BASE".to_vec();
    let orig_aof_manifest = b"file appendonly.aof.1.base.rdb seq 1 type b\n".to_vec();
    let orig_aof_incr = b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$3\r\nval\r\n".to_vec();
    fs::write(&rdb_path, &orig_rdb).unwrap();
    fs::write(aof_dir.join("appendonly.aof.1.base.rdb"), &orig_aof_base).unwrap();
    fs::write(aof_dir.join("appendonly.aof.manifest"), &orig_aof_manifest).unwrap();
    fs::write(data_dir.join("appendonly.aof.1.incr.aof"), &orig_aof_incr).unwrap();

    let ws_id = WorkspaceId::new_v4();
    let policy_id = PolicyId::new_v4();
    let src_run = BackupRunId::new_v4();
    let (priv_hex, _pub_hex, pub_raw) = gen_x25519_hex();

    let new_rdb = build_authentic_rdb("0011", b"RESTORED_VALKEY_STATE");
    let art_path = nfs_dir.join(format!("{policy_id}_{src_run}.k8sbk"));
    let enc_res = {
        let mut f = fs::File::create(&art_path).unwrap();
        encrypt_stream(Cursor::new(&new_rdb), &mut f, ws_id, src_run, &pub_raw).unwrap()
    };

    let mut overrides = HashMap::new();
    overrides.insert(
        "VALKEY_DSN".to_owned(),
        SecretString::from("redis://:VkPass@127.0.0.1:6379"),
    );
    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: vec![vol_root.clone()],
        allowed_local_nfs_roots: vec![nfs_dir.clone()],
    };

    // 1. Fail-closed checks: empty allowed_volume_roots, empty allowed_systemd_units, denied sshd.service
    let empty_vol_cfg = BackupRuntimeConfig {
        allowed_volume_roots: Vec::new(),
        ..cfg.clone()
    };
    let err_jail = execute_run_restore_with_options(
        &empty_vol_cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: rdb_path.to_string_lossy().into_owned(),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: true,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc_res.sha256_manifest.clone()),
        },
        BackupExecOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_jail.error_code(), ErrorCode::Forbidden);

    let err_empty_systemd = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: format!("systemd:valkey.service:{}", rdb_path.display()),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc_res.sha256_manifest.clone()),
        },
        BackupExecOptions {
            allowed_systemd_units: Vec::new(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_empty_systemd.error_code(), ErrorCode::Forbidden);

    // 2. dry_run = true validates full CRC-64/Jones without modifying original files
    let dry_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: format!("systemd:valkey.service:{}", rdb_path.display()),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: true,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc_res.sha256_manifest.clone()),
        },
        BackupExecOptions {
            allowed_systemd_units: vec!["valkey.service".to_owned()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        dry_msg.contains("CRC-64") || dry_msg.contains("dry_run"),
        "got: {dry_msg}"
    );
    assert_eq!(fs::read(&rdb_path).unwrap(), orig_rdb);

    // 3. Corrupted RDB (1-bit flipped) MUST abort BEFORE stopping service!
    let mut bad_rdb = new_rdb.clone();
    bad_rdb[10] ^= 0x01;
    let bad_src_run = BackupRunId::new_v4();
    let bad_art_path = nfs_dir.join(format!("{policy_id}_{bad_src_run}.k8sbk"));
    let bad_enc = {
        let mut f = fs::File::create(&bad_art_path).unwrap();
        encrypt_stream(Cursor::new(&bad_rdb), &mut f, ws_id, bad_src_run, &pub_raw).unwrap()
    };
    let stop_before_bad = Arc::new(AtomicUsize::new(0));
    let stop_bad_clone = Arc::clone(&stop_before_bad);
    let bad_err = execute_valkey_restore_with_hooks_for_test(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: bad_src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: format!("systemd:valkey.service:{}", rdb_path.display()),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: bad_art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(bad_enc.sha256_manifest),
        },
        BackupExecOptions {
            allowed_systemd_units: vec!["valkey.service".to_owned()],
            ..Default::default()
        },
        ValkeyServiceHooks {
            stop_service: Arc::new(move |_| {
                stop_bad_clone.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            start_service: Arc::new(|_| Ok(())),
            ping: Arc::new(|| Ok(true)),
            is_aof_active: Arc::new(|| Ok(true)),
            bgrewriteaof: Arc::new(|| Ok(())),
            ping_timeout: Duration::from_millis(200),
            ping_interval: Duration::from_millis(20),
        },
    )
    .await
    .unwrap_err();
    assert!(bad_err.to_string().contains("CRC-64"), "got: {bad_err}");
    assert_eq!(
        stop_before_bad.load(Ordering::SeqCst),
        0,
        "must never stop service on corrupt RDB"
    );

    // 4. Simulated PING timeout after stop-then-swap MUST rollback dump.rdb + appendonlydir/ + emit RolledBack!
    let (prog_tx, mut prog_rx) = mpsc::channel(32);
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let start_calls = Arc::new(AtomicUsize::new(0));
    let stop_c = Arc::clone(&stop_calls);
    let start_c = Arc::clone(&start_calls);
    let rdb_during_swap = rdb_path.clone();
    let aof_during_swap = aof_dir.clone();
    let saw_new_rdb_during_ping = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_new_rdb_during_ping);
    let expected_new_rdb = new_rdb.clone();

    let rb_err = execute_valkey_restore_with_hooks_for_test(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: format!("systemd:valkey.service:{}", rdb_path.display()),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex.clone()),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc_res.sha256_manifest.clone()),
        },
        BackupExecOptions {
            progress_tx: Some(prog_tx),
            allowed_systemd_units: vec!["valkey.service".to_owned()],
            ..Default::default()
        },
        ValkeyServiceHooks {
            stop_service: Arc::new(move |u| {
                assert_eq!(
                    u,
                    Some(&ValidatedUnitName::parse("valkey.service").unwrap())
                );
                stop_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            start_service: Arc::new(move |_| {
                start_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            ping: Arc::new(move || {
                // Confirm swap happened AND appendonlydir was quarantined before starting!
                if fs::read(&rdb_during_swap).ok().as_deref() == Some(expected_new_rdb.as_slice())
                    && !aof_during_swap.exists()
                {
                    saw_flag.store(true, Ordering::SeqCst);
                }
                Ok(false) // simulate failed PING until timeout -> triggers rollback!
            }),
            is_aof_active: Arc::new(|| Ok(true)),
            bgrewriteaof: Arc::new(|| Ok(())),
            ping_timeout: Duration::from_millis(80),
            ping_interval: Duration::from_millis(20),
        },
    )
    .await
    .unwrap_err();
    assert!(rb_err.to_string().contains("rolled back"), "got: {rb_err}");
    assert!(saw_new_rdb_during_ping.load(Ordering::SeqCst));
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        2,
        "stop on swap + stop on rollback"
    );
    assert_eq!(
        start_calls.load(Ordering::SeqCst),
        2,
        "start on swap + start after rollback"
    );

    // Verify original dump.rdb + full appendonlydir/ + appendonly.aof.1.incr.aof were restored cleanly!
    assert_eq!(fs::read(&rdb_path).unwrap(), orig_rdb);
    assert_eq!(
        fs::read(aof_dir.join("appendonly.aof.1.base.rdb")).unwrap(),
        orig_aof_base
    );
    assert_eq!(
        fs::read(aof_dir.join("appendonly.aof.manifest")).unwrap(),
        orig_aof_manifest
    );
    assert_eq!(
        fs::read(data_dir.join("appendonly.aof.1.incr.aof")).unwrap(),
        orig_aof_incr
    );
    let mut phases = Vec::new();
    while let Ok(frame) = prog_rx.try_recv() {
        assert_eq!(frame.kind, FrameKind::BackupProgress);
        phases.push(frame.decode_backup_progress().unwrap().phase);
    }
    assert!(phases.contains(&BackupJobPhase::Restoring));
    assert!(phases.contains(&BackupJobPhase::Swapping));
    assert!(
        phases.contains(&BackupJobPhase::RolledBack),
        "phases: {phases:?}"
    );
    assert!(!phases.contains(&BackupJobPhase::Failed));

    // 5. Successful live swap with PING=PONG + BGREWRITEAOF triggered!
    let bgrewrite_calls = Arc::new(AtomicUsize::new(0));
    let bgr_c = Arc::clone(&bgrewrite_calls);
    let (ok_tx, mut ok_rx) = mpsc::channel(32);
    let ok_msg = execute_valkey_restore_with_hooks_for_test(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Valkey,
            target_path_or_db: format!("systemd:valkey.service:{}", rdb_path.display()),
            secret_ref: SecretRefName::parse("env:VALKEY_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc_res.sha256_manifest),
        },
        BackupExecOptions {
            progress_tx: Some(ok_tx),
            allowed_systemd_units: vec!["valkey.service".to_owned()],
            ..Default::default()
        },
        ValkeyServiceHooks {
            stop_service: Arc::new(|_| Ok(())),
            start_service: Arc::new(|_| Ok(())),
            ping: Arc::new(|| Ok(true)),
            is_aof_active: Arc::new(|| Ok(true)),
            bgrewriteaof: Arc::new(move || {
                bgr_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            ping_timeout: Duration::from_secs(1),
            ping_interval: Duration::from_millis(20),
        },
    )
    .await
    .unwrap();
    assert!(ok_msg.contains("valkey"), "got: {ok_msg}");
    assert_eq!(bgrewrite_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&rdb_path).unwrap(), new_rdb);

    // No .restore.tmp or .pre-restore leftovers remain
    let leftovers: Vec<_> = fs::read_dir(&data_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(".restore.tmp.") || n.starts_with(".pre-restore.")
        })
        .collect();
    assert!(leftovers.is_empty(), "leftovers remain: {leftovers:?}");
    let mut ok_phases = Vec::new();
    while let Ok(f) = ok_rx.try_recv() {
        ok_phases.push(f.decode_backup_progress().unwrap().phase);
    }
    assert!(ok_phases.contains(&BackupJobPhase::Completed));
}

#[tokio::test]
async fn dispatcher_routes_mysql_mongo_valkey_without_pending_stub() {
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_00000000-0000-0000-0000-000000000001_00",
        ),
        ("AGENT_HOSTNAME", "edge-drivers-01"),
    ])
    .unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    for (driver, target) in [
        (BackupDriver::Mysql, "app_db"),
        (BackupDriver::Mongodb, "app_db"),
        (BackupDriver::Valkey, "/var/lib/valkey/dump.rdb"),
    ] {
        let resp = dispatcher
            .handle_command_with_context(
                10,
                AgentCommand::RunBackup {
                    run_id: BackupRunId::new_v4(),
                    policy_id: PolicyId::new_v4(),
                    driver,
                    target_path_or_db: target.to_owned(),
                    secret_ref: SecretRefName::parse("env:MISSING_BK_SECRET").unwrap(),
                    x25519_public_key: "11".repeat(32),
                    dest_kind: BackupDestKind::LocalNfs,
                    dest_uri: "/backups".to_owned(),
                    bwlimit_kbps: None,
                    timeout_secs: None,
                    driver_options: BackupDriverOptions::default(),
                },
                tx.clone(),
                &streams,
            )
            .await;
        match resp {
            AgentResponse::Error { code, message } => {
                assert!(
                    !message.contains("pending Wave 6B/6C"),
                    "driver {driver:?} still returning pending stub: {message}"
                );
                assert!(
                    matches!(code, ErrorCode::InvalidInput | ErrorCode::Forbidden),
                    "unexpected error code for {driver:?}: {code:?} ({message})"
                );
            }
            other => panic!("expected error response when secret/roots missing, got {other:?}"),
        }
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn valkey_docker_backup_validates_crc64_aborts_corrupt_stream_and_live_restore_rolls_back() {
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("valkey_docker_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let authentic_rdb = build_authentic_rdb("0011", b"DOCKER_VALKEY_DATA");
    let mut corrupt_rdb = authentic_rdb.clone();
    corrupt_rdb[12] ^= 0x01;

    let mut orig_tar = Vec::new();
    {
        let orig_rdb = build_authentic_rdb("0011", b"DOCKER_ORIG_DATA");
        let mut builder = tar::Builder::new(&mut orig_tar);
        let mut hdr = tar::Header::new_ustar();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(orig_rdb.len() as u64);
        hdr.set_mode(0o600);
        builder
            .append_data(&mut hdr, "dump.rdb", orig_rdb.as_slice())
            .unwrap();
        builder.finish().unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let emit_corrupt = Arc::new(AtomicBool::new(false));
    let ping_ok = Arc::new(AtomicBool::new(true));
    let stop_count = Arc::new(AtomicUsize::new(0));
    let start_count = Arc::new(AtomicUsize::new(0));
    let put_count = Arc::new(AtomicUsize::new(0));
    let bgrewrite_count = Arc::new(AtomicUsize::new(0));
    let exec_seq = Arc::new(AtomicUsize::new(0));

    let emit_c = Arc::clone(&emit_corrupt);
    let ping_c = Arc::clone(&ping_ok);
    let stop_c = Arc::clone(&stop_count);
    let start_c = Arc::clone(&start_count);
    let put_c = Arc::clone(&put_count);
    let bgr_c = Arc::clone(&bgrewrite_count);
    let seq_c = Arc::clone(&exec_seq);
    let good_rdb_srv = authentic_rdb.clone();
    let bad_rdb_srv = corrupt_rdb.clone();
    let orig_tar_srv = orig_tar.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let emit_c = Arc::clone(&emit_c);
            let ping_c = Arc::clone(&ping_c);
            let stop_c = Arc::clone(&stop_c);
            let start_c = Arc::clone(&start_c);
            let put_c = Arc::clone(&put_c);
            let bgr_c = Arc::clone(&bgr_c);
            let seq_c = Arc::clone(&seq_c);
            let good_rdb = good_rdb_srv.clone();
            let bad_rdb = bad_rdb_srv.clone();
            let orig_tar = orig_tar_srv.clone();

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

                if method == "POST" && route.ends_with("/containers/vk-box/stop") {
                    stop_c.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "POST" && route.ends_with("/containers/vk-box/start") {
                    start_c.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "GET" && route.ends_with("/containers/vk-box/archive") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        orig_tar.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&orig_tar).await;
                } else if method == "PUT" && route.ends_with("/containers/vk-box/archive") {
                    put_c.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "POST" && route.ends_with("/containers/vk-box/exec") {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&buf[hdr_end..hdr_end + content_len]).unwrap();
                    let cmd: Vec<&str> = parsed["Cmd"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str())
                        .collect();
                    assert!(
                        parsed["Env"]
                            .as_array()
                            .is_some_and(|e| e.iter().any(|v| v == "REDISCLI_AUTH=VkDockerPw")),
                        "REDISCLI_AUTH missing: {:?}",
                        parsed["Env"]
                    );
                    assert!(!cmd.iter().any(|a| *a == "-a" || a.contains("VkDockerPw")));
                    let n = seq_c.fetch_add(1, Ordering::SeqCst);
                    let tag = if cmd[0] == "valkey-cli" && cmd.contains(&"--rdb") && n == 0 {
                        "vk-missing"
                    } else if cmd.contains(&"--rdb") {
                        "vk-rdb"
                    } else if cmd.contains(&"PING") {
                        "vk-ping"
                    } else if cmd.contains(&"appendonly") {
                        "vk-aof"
                    } else {
                        bgr_c.fetch_add(1, Ordering::SeqCst);
                        "vk-bgr"
                    };
                    let body = serde_json::json!({"Id": format!("{tag}-{n}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST"
                    && route.starts_with("/exec/")
                    && route.ends_with("/start")
                {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    let id = route
                        .trim_start_matches("/exec/")
                        .trim_end_matches("/start");
                    let (ty, data): (u8, Vec<u8>) = if id.starts_with("vk-missing") {
                        (2, b"valkey-cli: not found in $PATH".to_vec())
                    } else if id.starts_with("vk-rdb") {
                        (
                            1,
                            if emit_c.load(Ordering::SeqCst) {
                                bad_rdb
                            } else {
                                good_rdb
                            },
                        )
                    } else if id.starts_with("vk-ping") {
                        (
                            1,
                            if ping_c.load(Ordering::SeqCst) {
                                b"PONG\n".to_vec()
                            } else {
                                b"LOADING\n".to_vec()
                            },
                        )
                    } else if id.starts_with("vk-aof") {
                        (1, b"appendonly\nyes\n".to_vec())
                    } else {
                        (
                            1,
                            b"Background append only file rewriting started\n".to_vec(),
                        )
                    };
                    let mut frame = vec![ty, 0, 0, 0];
                    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&data);
                    let _ = sock.write_all(&frame).await;
                    let _ = sock.flush().await;
                } else if method == "GET" && route.starts_with("/exec/") && route.ends_with("/json")
                {
                    let id = route.trim_start_matches("/exec/").trim_end_matches("/json");
                    let code = if id.starts_with("vk-missing") { 127 } else { 0 };
                    let body = serde_json::json!({"Running": false, "ExitCode": code}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let (priv_hex, pub_hex, _) = gen_x25519_hex();
    let mut overrides = HashMap::new();
    overrides.insert(
        "VK_DSN".to_owned(),
        SecretString::from("redis://:VkDockerPw@127.0.0.1:6379"),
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

    // 1. Valid backup via valkey-cli -> redis-cli fallback stores rdb_version + rdb_crc64
    let run_id = BackupRunId::new_v4();
    let manifest = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Valkey,
            target_path_or_db: "docker:vk-box:/data/dump.rdb".to_owned(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            x25519_public_key: pub_hex.clone(),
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
    assert_eq!(manifest.run_metadata["rdb_version"], "0011");
    assert_eq!(
        manifest.run_metadata["rdb_crc64"],
        format!(
            "{:016x}",
            crc64_jones(&authentic_rdb[..authentic_rdb.len() - 8])
        )
    );

    // 2. Corrupt RDB from valkey-cli MUST abort BEFORE committing .k8sbk to LocalNfs!
    emit_corrupt.store(true, Ordering::SeqCst);
    let bad_run = BackupRunId::new_v4();
    let bad_err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: bad_run,
            policy_id: PolicyId::new_v4(),
            driver: BackupDriver::Valkey,
            target_path_or_db: "docker:vk-box:/data/dump.rdb".to_owned(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            docker: Some(docker.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(bad_err.to_string().contains("CRC-64"), "got: {bad_err}");
    let bad_committed: Vec<_> = fs::read_dir(&nfs_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(&bad_run.to_string())
        })
        .collect();
    assert!(
        bad_committed.is_empty(),
        "corrupt RDB committed file: {bad_committed:?}"
    );

    // 3. Docker live restore: stop -> download -> upload -> start -> PING=PONG -> BGREWRITEAOF
    let ok_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: run_id,
            driver: BackupDriver::Valkey,
            target_path_or_db: "docker:vk-box:/data/dump.rdb".to_owned(),
            secret_ref: SecretRefName::parse("env:VK_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: manifest.artifact_uri,
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(manifest.sha256_manifest),
        },
        BackupExecOptions {
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(ok_msg.contains("valkey docker live restore"));
    assert_eq!(stop_count.load(Ordering::SeqCst), 1);
    assert_eq!(start_count.load(Ordering::SeqCst), 1);
    assert_eq!(put_count.load(Ordering::SeqCst), 1);
    assert_eq!(bgrewrite_count.load(Ordering::SeqCst), 1);
    let _ = std::io::sink().write(&[0]);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn mysql_live_restore_strips_definer_gtid_and_replica_lag_aborts_before_dump() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("mysql_live_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let (priv_hex, pub_hex, pub_raw) = gen_x25519_hex();
    let ws_id = WorkspaceId::new_v4();
    let policy_id = PolicyId::new_v4();
    let src_run = BackupRunId::new_v4();
    let dirty_sql = concat!(
        "-- MySQL dump 10.13\n",
        "/*!80000 SET @@GLOBAL.GTID_PURGED='uuid:1-9' */;\n",
        "CREATE DEFINER=`admin`@`localhost` VIEW `v1` AS SELECT 1;\n",
        "INSERT INTO `t` VALUES ('DEFINER=`keep`@`in_str`');\n",
        "-- Dump completed on 2026-12-01\n",
    );
    let art_path = nfs_dir.join(format!("{policy_id}_{src_run}.k8sbk"));
    let enc = {
        let mut f = fs::File::create(&art_path).unwrap();
        encrypt_stream(
            Cursor::new(dirty_sql.as_bytes()),
            &mut f,
            ws_id,
            src_run,
            &pub_raw,
        )
        .unwrap()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_stdin = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let stdin_srv = Arc::clone(&captured_stdin);
    let exec_srv = Arc::clone(&exec_calls);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let stdin_srv = Arc::clone(&stdin_srv);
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
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }

                if method == "POST" && route.ends_with("/containers/my-box/exec") {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&buf[hdr_end..hdr_end + content_len]).unwrap();
                    let cmd: Vec<&str> = parsed["Cmd"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str())
                        .collect();
                    let n = exec_srv.fetch_add(1, Ordering::SeqCst);
                    let id = if cmd[0] == "mariadb" && cmd.contains(&"--version") {
                        "probe-missing"
                    } else if cmd[0] == "mysql" {
                        "mysql-restore"
                    } else if cmd.iter().any(|a| a.contains("SHOW REPLICA STATUS")) {
                        "rep-syntax"
                    } else {
                        "slave-lag"
                    };
                    let body = serde_json::json!({"Id": format!("{id}-{n}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST"
                    && route.starts_with("/exec/")
                    && route.ends_with("/start")
                {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    let id = route
                        .trim_start_matches("/exec/")
                        .trim_end_matches("/start");
                    if id.starts_with("mysql-restore") {
                        let mut in_buf = Vec::new();
                        let mut r = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut r).await {
                            if n == 0 {
                                break;
                            }
                            in_buf.extend_from_slice(&r[..n]);
                        }
                        stdin_srv.lock().await.extend_from_slice(&in_buf);
                    } else if id.starts_with("probe-missing") {
                        let msg = b"mariadb: not found in $PATH";
                        let mut f = vec![2u8, 0, 0, 0];
                        f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        f.extend_from_slice(msg);
                        let _ = sock.write_all(&f).await;
                    } else if id.starts_with("rep-syntax") {
                        let msg = b"ERROR 1064: You have an error in your SQL syntax";
                        let mut f = vec![2u8, 0, 0, 0];
                        f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        f.extend_from_slice(msg);
                        let _ = sock.write_all(&f).await;
                    } else {
                        let msg = b"Seconds_Behind_Master: 99\n";
                        let mut f = vec![1u8, 0, 0, 0];
                        f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        f.extend_from_slice(msg);
                        let _ = sock.write_all(&f).await;
                    }
                    let _ = sock.flush().await;
                } else if method == "GET" && route.starts_with("/exec/") && route.ends_with("/json")
                {
                    let id = route.trim_start_matches("/exec/").trim_end_matches("/json");
                    let code = if id.starts_with("probe-missing") {
                        127
                    } else if id.starts_with("rep-syntax") {
                        1
                    } else {
                        0
                    };
                    let body = serde_json::json!({"Running": false, "ExitCode": code}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut overrides = HashMap::new();
    overrides.insert(
        "MYSQL_DSN".to_owned(),
        SecretString::from("mysql://bk:Pw99@127.0.0.1:3306/app"),
    );
    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
        secrets_env_path: None,
        s3_writer: None,
        aws_creds: None,
        secret_overrides: overrides,
        allowed_volume_roots: Vec::new(),
        allowed_local_nfs_roots: vec![nfs_dir],
    };
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();

    // 1. Live restore falls back mariadb -> mysql and filters GTID_PURGED + DEFINER on stdin
    let live_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Mysql,
            target_path_or_db: "docker:my-box/app".to_owned(),
            secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc.sha256_manifest),
        },
        BackupExecOptions {
            driver_options: BackupDriverOptions {
                mysql_gtid_purged_off: true,
                strip_definer: true,
                ..Default::default()
            },
            docker: Some(docker.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(live_msg.contains("mysql"), "got: {live_msg}");
    let fed_sql = String::from_utf8(captured_stdin.lock().await.clone()).unwrap();
    assert!(
        !fed_sql.contains("GTID_PURGED"),
        "GTID_PURGED leaked to stdin: {fed_sql}"
    );
    assert!(
        !fed_sql.contains("DEFINER=`admin`"),
        "DEFINER leaked to stdin: {fed_sql}"
    );
    assert!(
        fed_sql.contains("CREATE VIEW `v1`"),
        "VIEW damaged: {fed_sql}"
    );
    assert!(
        fed_sql.contains("'DEFINER=`keep`@`in_str`'"),
        "string literal damaged: {fed_sql}"
    );

    // 2. Replica lag > max_replica_lag_secs falls back SHOW REPLICA -> SHOW SLAVE and aborts BEFORE dump
    exec_calls.store(0, Ordering::SeqCst);
    let lag_err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id,
            driver: BackupDriver::Mysql,
            target_path_or_db: "docker:my-box/app".to_owned(),
            secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: tmp.path().join("nfs").to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            driver_options: BackupDriverOptions {
                prefer_replica: true,
                max_replica_lag_secs: Some(10),
                ..Default::default()
            },
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(lag_err.to_string().contains("exceeds max_replica_lag_secs"));
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        2,
        "must not spawn mariadb-dump after lag abort"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn mongo_prefer_replica_lag_guard_and_live_clone_restore_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = TempDirGuard::new("mongo_live_e2e");
    let nfs_dir = tmp.path().join("nfs");
    fs::create_dir_all(&nfs_dir).unwrap();

    let (priv_hex, pub_hex, pub_raw) = gen_x25519_hex();
    let ws_id = WorkspaceId::new_v4();
    let policy_id = PolicyId::new_v4();
    let src_run = BackupRunId::new_v4();
    let art_path = nfs_dir.join(format!("{policy_id}_{src_run}.k8sbk"));
    let enc = {
        let mut f = fs::File::create(&art_path).unwrap();
        encrypt_stream(
            Cursor::new(b"MONGO_ARCHIVE_PAYLOAD".as_slice()),
            &mut f,
            ws_id,
            src_run,
            &pub_raw,
        )
        .unwrap()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let restore_stdin = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let mongosh_stdin = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let exec_srv = Arc::clone(&exec_calls);
    let r_stdin_srv = Arc::clone(&restore_stdin);
    let m_stdin_srv = Arc::clone(&mongosh_stdin);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let exec_srv = Arc::clone(&exec_srv);
            let r_stdin_srv = Arc::clone(&r_stdin_srv);
            let m_stdin_srv = Arc::clone(&m_stdin_srv);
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
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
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

                if method == "PUT" && route.ends_with("/containers/mg-live/archive") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "POST" && route.ends_with("/containers/mg-live/exec") {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&buf[hdr_end..hdr_end + content_len]).unwrap();
                    let cmd: Vec<&str> = parsed["Cmd"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str())
                        .collect();
                    let n = exec_srv.fetch_add(1, Ordering::SeqCst);
                    let id = if cmd[0] == "mongosh" {
                        assert!(parsed["Env"].as_array().is_some_and(|e| e.iter().any(|v| {
                            v.as_str()
                                .unwrap_or("")
                                .starts_with("MONGODB_URI=mongodb://")
                        })));
                        "mongosh"
                    } else if cmd[0] == "mongorestore" {
                        assert!(cmd.contains(&"--drop"));
                        assert!(cmd.contains(&"--oplogReplay"));
                        assert!(cmd.contains(&"--nsFrom=orig_db.*"));
                        assert!(cmd.contains(&"--nsTo=clone_db.*"));
                        "mongorestore"
                    } else {
                        "rm"
                    };
                    let body = serde_json::json!({"Id": format!("{id}-{n}")}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST"
                    && route.starts_with("/exec/")
                    && route.ends_with("/start")
                {
                    let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                    let id = route
                        .trim_start_matches("/exec/")
                        .trim_end_matches("/start");
                    if id.starts_with("mongosh") {
                        let mut in_buf = Vec::new();
                        let mut r = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut r).await {
                            if n == 0 {
                                break;
                            }
                            in_buf.extend_from_slice(&r[..n]);
                        }
                        m_stdin_srv.lock().await.extend_from_slice(&in_buf);
                        let msg = br#"{"is_replica":true,"state_str":"SECONDARY","lag_secs":42}"#;
                        let mut f = vec![1u8, 0, 0, 0];
                        f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        f.extend_from_slice(msg);
                        let _ = sock.write_all(&f).await;
                    } else if id.starts_with("mongorestore") {
                        let mut in_buf = Vec::new();
                        let mut r = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut r).await {
                            if n == 0 {
                                break;
                            }
                            in_buf.extend_from_slice(&r[..n]);
                        }
                        r_stdin_srv.lock().await.extend_from_slice(&in_buf);
                    }
                    let _ = sock.flush().await;
                } else if method == "GET" && route.starts_with("/exec/") && route.ends_with("/json")
                {
                    let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut overrides = HashMap::new();
    overrides.insert(
        "MONGO_DSN".to_owned(),
        SecretString::from("mongodb://bk:Pw@127.0.0.1:27017/orig_db"),
    );
    let cfg = BackupRuntimeConfig {
        workspace_id: ws_id,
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

    // 1. prefer_replica runs mongosh with JS on stdin and aborts BEFORE mongodump when lag > max_replica_lag_secs
    let lag_err = execute_run_backup_with_options(
        &cfg,
        BackupRequest {
            run_id: BackupRunId::new_v4(),
            policy_id,
            driver: BackupDriver::Mongodb,
            target_path_or_db: "docker:mg-live/orig_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MONGO_DSN").unwrap(),
            x25519_public_key: pub_hex,
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: nfs_dir.to_string_lossy().into_owned(),
        },
        BackupExecOptions {
            driver_options: BackupDriverOptions {
                prefer_replica: true,
                max_replica_lag_secs: Some(15),
                ..Default::default()
            },
            docker: Some(docker.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(lag_err.to_string().contains("exceeds max_replica_lag_secs"));
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        1,
        "mongodump must not run when lag exceeds limit"
    );
    assert!(String::from_utf8_lossy(&mongosh_stdin.lock().await).contains("replSetGetStatus"));

    // 2. Live clone restore streams decrypted archive into mongorestore stdin and cleans up config
    let live_msg = execute_run_restore_with_options(
        &cfg,
        RestoreExecRequest {
            run_id: BackupRunId::new_v4(),
            source_run_id: src_run,
            driver: BackupDriver::Mongodb,
            target_path_or_db: "docker:mg-live/clone_db".to_owned(),
            secret_ref: SecretRefName::parse("env:MONGO_DSN").unwrap(),
            dest_kind: BackupDestKind::LocalNfs,
            artifact_uri: art_path.to_string_lossy().into_owned(),
            dry_run: false,
            x25519_private_key: SecretString::from(priv_hex),
            presigned_get_url: None,
            expected_sha256_manifest: Some(enc.sha256_manifest),
        },
        BackupExecOptions {
            driver_options: BackupDriverOptions {
                mongo_oplog: true,
                ..Default::default()
            },
            docker: Some(docker),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(live_msg.contains("mongorestore completed"));
    assert_eq!(&*restore_stdin.lock().await, b"MONGO_ARCHIVE_PAYLOAD");
}

#[tokio::test]
async fn concurrent_streaming_mysql_filter_and_rdb_verifier_handle_256kb_chunk_boundaries() {
    let mut big_sql = String::from("-- MariaDB dump 10.19\n");
    big_sql.push_str("/*!80000 SET @@GLOBAL.GTID_PURGED='abc:1-2' */;\n");
    big_sql.push_str("CREATE TABLE aDEFINER=keep_col (id INT);\n");
    big_sql.push_str("CREATE DEFINER=CURRENT_USER() PROCEDURE p() BEGIN SELECT 1; END;\n");
    big_sql.push_str("INSERT INTO logs VALUES ('");
    big_sql.push_str(&"X".repeat(260 * 1024));
    big_sql.push_str("');\n-- Dump completed on 2026-12-01\n");

    let big_rdb = build_authentic_rdb("0012", &vec![0x5Au8; 270 * 1024]);

    let sql_task = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        filter_mysql_restore_stream(Cursor::new(big_sql.as_bytes()), &mut out, true, true)?;
        validate_mysql_dump_stream(Cursor::new(&out))?;
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("GTID_PURGED"));
        assert!(s.contains("CREATE TABLE aDEFINER=keep_col"));
        assert!(s.contains("CREATE PROCEDURE p()"));
        Ok::<(), BackupExecError>(())
    });
    let rdb_task = tokio::task::spawn_blocking(move || {
        let info = verify_rdb_stream(Cursor::new(&big_rdb))?;
        assert_eq!(info.version, 12);
        Ok::<(), BackupExecError>(())
    });
    let (r1, r2) = tokio::join!(sql_task, rdb_task);
    r1.unwrap().unwrap();
    r2.unwrap().unwrap();
}
