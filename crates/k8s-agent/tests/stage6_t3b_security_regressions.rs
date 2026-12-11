#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Stage 6 Track 3B Wave 3B-1 Security & Reliability Regression Suite.
//!
//! Exercises every P0/P1/P2 finding at real OS/filesystem/process/HTTP boundaries:
//! - P0-1: `psql` meta-command RCE & `COPY ... PROGRAM` pre-scan (never spawns `psql`) + `> 64 KiB` stdout no-SIGPIPE
//! - P0-2: `tar::Entries::raw(true)` PAX `'x'` (`> 8 KiB`), GNU LongName `'L'` (`> 4 KiB`), `'g'`/`'K'`, & PAX `size=` bypass
//! - P1-1: `SearchHostFiles` stateful multi-line PEM redaction + zero secret-extraction oracle + exact line numbers
//! - P1-2: Canonical-alias self-move & self-copy rejection with `overwrite: true` (source bytes intact)
//! - P1-3: `DbRestore` TTL reschedule unlink + concurrent `<= 2` slot race
//! - P1-5: `ExecContainer.user` fail-closed root / UID-0 / GID-0 policy (`AGENT_ALLOW_ROOT_CONTAINER_EXEC=false`)
//! - P1-6: `StreamDbDump` mid-stream `StreamClose` cancellation & prompt child reaping
//! - Edge cases: `ReadHostFileChunk` `from_end: true` (`file_size == 0`, `length > file_size`, `offset > 0`)

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, CopyHostPathRequest, DbAccessMode, DbConnectionCredentials,
    DbDumpDestination, DbDumpPrepareRequest, DbEngine, DbRestoreBeginRequest,
    DbRestoreChunkRequest, DbRestoreCommitRequest, DbTargetSpec, DbTlsMode, ErrorCode,
    ExtractHostArchiveRequest, FrameKind, MoveHostPathRequest, ReadHostFileChunkRequest,
    SearchHostFilesRequest, StreamOutputChunk, TunnelFrame,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("k8sagent-s6t3b-sec-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_agent_config(overrides: &[(&str, String)]) -> AgentConfig {
    let mut env = HashMap::from([
        (
            "CONTROL_PLANE_URL".to_owned(),
            "ws://127.0.0.1:8080/ws/agent".to_owned(),
        ),
        ("AGENT_HOSTNAME".to_owned(), "stage6-t3b-sec".to_owned()),
        (
            "AGENT_AUTH_TOKEN".to_owned(),
            format!(
                "{}_{}_{}",
                "k8sa",
                Uuid::new_v4(),
                concat!("synth_t3b", "_sec")
            ),
        ),
    ]);
    for (k, v) in overrides {
        env.insert((*k).to_owned(), v.clone());
    }
    AgentConfig::from_vars(env).unwrap()
}

fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> String {
    let rs_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(bin_name);
    fs::write(&rs_path, src).unwrap();
    let status = StdCommand::new("rustc")
        .args([
            "-C",
            "opt-level=0",
            "-C",
            "debuginfo=0",
            "--edition=2021",
            rs_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status()
        .expect("spawn rustc for test shim");
    assert!(status.success(), "rustc failed compiling shim {name}");
    bin_path.to_string_lossy().into_owned()
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_tar_header_block(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
    let mut blk = [0u8; 512];
    let nb = name.as_bytes();
    let nlen = nb.len().min(100);
    blk[..nlen].copy_from_slice(&nb[..nlen]);
    blk[100..108].copy_from_slice(b"0000644\0");
    blk[108..116].copy_from_slice(b"0000000\0");
    blk[116..124].copy_from_slice(b"0000000\0");
    let sz_oct = format!("{size:011o}\0");
    blk[124..136].copy_from_slice(sz_oct.as_bytes());
    blk[136..148].copy_from_slice(b"00000000000\0");
    blk[148..156].copy_from_slice(b"        ");
    blk[156] = typeflag;
    blk[257..263].copy_from_slice(b"ustar\0");
    blk[263..265].copy_from_slice(b"00");
    let cksum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    let ck_str = format!("{cksum:06o}\0 ");
    blk[148..156].copy_from_slice(ck_str.as_bytes());
    blk
}

fn append_tar_raw_entry(tar_buf: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
    tar_buf.extend_from_slice(&write_tar_header_block(
        name,
        payload.len() as u64,
        typeflag,
    ));
    tar_buf.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    tar_buf.extend(std::iter::repeat_n(0u8, pad));
}

fn finalize_tar_gz(tar_buf: &mut Vec<u8>) -> Vec<u8> {
    tar_buf.extend_from_slice(&[0u8; 1024]);
    gzip_bytes(tar_buf)
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!("{key}={val}\n");
    let mut len = body.len() + 2;
    loop {
        let cand = format!("{len} {body}");
        if cand.len() == len {
            return cand.into_bytes();
        }
        len = cand.len();
    }
}

// ===========================================================================
// P0-1 & P1-3: `psql` Meta-Command Pre-Scan RCE Prevention, >64KiB stdout, TTL & Concurrency
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p0_1_and_p1_3_db_restore_blocks_psql_rce_before_spawn_handles_large_stdout_ttl_and_slot_race()
 {
    let tmp = TempDirGuard::new("p0_1_restore");
    let dump_dir = tmp.path().join("db_dumps");
    fs::create_dir_all(&dump_dir).unwrap();
    let marker_file = tmp.path().join("psql_was_spawned.marker");

    let psql_src = format!(
        r#"
use std::io::{{Read, Write}};
fn main() {{
    let pgopts = std::env::var("PGOPTIONS").unwrap_or_default();
    assert!(
        pgopts.contains("standard_conforming_strings=on"),
        "expected PGOPTIONS to enforce standard_conforming_strings=on, got: {{pgopts}}"
    );
    let mut sql = String::new();
    std::io::stdin().read_to_string(&mut sql).unwrap();
    std::fs::write(r"{marker}", &sql).unwrap();
    // Emit > 80 KiB of stdout to verify read_pipe_capped_local drains without SIGPIPE!
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for i in 0..2500u32 {{
        writeln!(out, "NOTICE: restored statement {{i:05}} ok padding-0123456789abcdef").unwrap();
    }}
    out.flush().unwrap();
}}
"#,
        marker = marker_file.display()
    );
    let psql_bin = compile_rust_shim(tmp.path(), "psql_rce_guard_shim", &psql_src);

    let pg_target = DbTargetSpec {
        engine: DbEngine::Postgres,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some("127.0.0.1".to_owned()),
        port: Some(5432),
        database: Some("appdb".to_owned()),
        redis_db: None,
        tls_mode: DbTlsMode::Disable,
    };

    let cfg = test_agent_config(&[
        ("AGENT_ENABLE_DB_OPS", "true".to_owned()),
        ("AGENT_ALLOW_DB_MUTATIONS", "true".to_owned()),
        (
            "AGENT_DB_OPS_DUMP_DIR",
            dump_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let disp = AgentDispatcher::from_config(&cfg)
        .with_db_ops_overrides(Some(psql_bin.clone()), None, None, None, None)
        .with_db_ops_mutations_for_tests(true, None, None);
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    // 1) Every malicious psql meta-command, lexer-differential vector & COPY bypass MUST fail Forbidden BEFORE psql spawns!
    let overlong_tag = "a".repeat(65);
    let overlong_dollar = format!("${overlong_tag}$ ' ${overlong_tag}$ ; \\! id -- '");
    let malicious_sqls = vec![
        "SELECT 1;\n\\! id\n".to_owned(),
        "SELECT 1; \\g |sh\n".to_owned(),
        "\\o |sh\nSELECT 1;\n".to_owned(),
        "\\copy users FROM PROGRAM 'id'\n".to_owned(),
        "\\i /etc/shadow\n".to_owned(),
        "SELECT 1; \\! touch /tmp/pwned\n".to_owned(),
        "COPY users FROM PROGRAM 'id';\n".to_owned(),
        "COPY users FROM stdin;\n\\! id\n\\.\n".to_owned(),
        "-- note\r\\! id\n".to_owned(),
        "SELECT 1 AS a$$; \\! id -- $$\n".to_owned(),
        "SELECT 'a\\' , ' ; \\! id -- '\n".to_owned(),
        "COPY (SELECT x FROM stdin) TO stdout;\nSELECT 1; \\! id\n\\.\n".to_owned(),
        overlong_dollar,
        "SELECT \u{00e4}e'\\'; \\! id -- '\n".to_owned(),
        "COPY t FROM '/etc/passwd';\n".to_owned(),
        "COPY t TO '/tmp/x';\n".to_owned(),
        "COPY t FROM stdin BINARY;\n1\n\\.\n".to_owned(),
        "COPY t FROM stdin WITH (FORMAT $$binary$$);\n1\n\\.\n".to_owned(),
        "SELECT 1e2$$; \\! id -- $$\n".to_owned(),
        "SELECT 0x1$$; \\! id -- $$\n".to_owned(),
        "SELECT 1e'\\'; \\! id -- '\n".to_owned(),
        "SELECT 1.e'\\'; \\! id -- '\n".to_owned(),
        "SELECT $1e'\\'; \\! id -- '\n".to_owned(),
        "SELECT :e'\\'; \\! id -- '\n".to_owned(),
        "SELECT :a$$; \\! id -- $$\n".to_owned(),
        "SELECT :'DBNAME';\n".to_owned(),
        "SELECT :DBNAME;\n".to_owned(),
    ];
    for (idx, sql) in malicious_sqls.iter().enumerate() {
        let gz = gzip_bytes(sql.as_bytes());
        let rid = Uuid::new_v4();
        let begin = disp
            .handle_command_with_context(
                idx as u64 + 1,
                AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                    restore_id: rid,
                    target: pg_target.clone(),
                    credentials: DbConnectionCredentials::default(),
                    total_compressed_bytes: gz.len() as u64,
                    expected_sha256: Some(sha256_hex(&gz)),
                })),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(begin, AgentResponse::DbRestoreStaged(_)));

        let chunk = disp
            .handle_command_with_context(
                idx as u64 + 100,
                AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                    restore_id: rid,
                    offset: 0,
                    data_b64: B64.encode(&gz),
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(chunk, AgentResponse::DbRestoreStaged(_)));

        let commit = disp
            .handle_command_with_context(
                idx as u64 + 200,
                AgentCommand::DbRestoreCommit(DbRestoreCommitRequest {
                    restore_id: rid,
                    expected_sha256: None,
                    timeout_secs: Some(15),
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(
                commit,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for malicious SQL {sql:?}, got {commit:?}"
        );
        // Critical atomicity proof: psql was NEVER even spawned!
        assert!(
            !marker_file.exists(),
            "psql shim must NEVER be spawned for rejected payload {sql:?}"
        );
    }

    // 2) Valid SQL with quoted `\!`, comments, dollar quotes, and COPY FROM stdin MUST pass AND >64KiB stdout must NOT SIGPIPE!
    let valid_sql = concat!(
        "-- \\! comment\n",
        "/* nested /* \\! comment */ end */\n",
        "SELECT 'literal \\! inside string', E'escaped \\' \\! quote';\n",
        "SELECT $tag$\\! inside dollar$tag$;\n",
        "COPY public.items (id, name) FROM stdin;\n",
        "1\trow1\n",
        "\\N\trow2\n",
        "\\.\n",
    );
    let gz_ok = gzip_bytes(valid_sql.as_bytes());
    let rid_ok = Uuid::new_v4();
    assert!(matches!(
        disp.handle_command_with_context(
            300,
            AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                restore_id: rid_ok,
                target: pg_target.clone(),
                credentials: DbConnectionCredentials::default(),
                total_compressed_bytes: gz_ok.len() as u64,
                expected_sha256: Some(sha256_hex(&gz_ok)),
            })),
            tx.clone(),
            &streams,
        )
        .await,
        AgentResponse::DbRestoreStaged(_)
    ));
    assert!(matches!(
        disp.handle_command_with_context(
            301,
            AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                restore_id: rid_ok,
                offset: 0,
                data_b64: B64.encode(&gz_ok),
            }),
            tx.clone(),
            &streams,
        )
        .await,
        AgentResponse::DbRestoreStaged(_)
    ));
    match disp
        .handle_command_with_context(
            302,
            AgentCommand::DbRestoreCommit(DbRestoreCommitRequest {
                restore_id: rid_ok,
                expected_sha256: None,
                timeout_secs: Some(15),
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbRestoreCommitted(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(
                res.output_truncated,
                "expected >64 KiB stdout to be truncated cleanly without SIGPIPE"
            );
            assert_eq!(fs::read_to_string(&marker_file).unwrap(), valid_sql);
        }
        other => panic!("expected DbRestoreCommitted, got {other:?}"),
    }

    // 3) TTL active unlink after chunk deadline extension + concurrent <= 2 slot race!
    let disp_ttl = AgentDispatcher::from_config(&cfg)
        .with_db_ops_overrides(Some(psql_bin), None, None, None, None)
        .with_db_ops_mutations_for_tests(true, Some(Duration::from_millis(120)), None);

    let gz_len = gz_ok.len() as u64;
    let futs: Vec<_> = (0..3)
        .map(|i| {
            let d = &disp_ttl;
            let tgt = pg_target.clone();
            let tx_c = tx.clone();
            let st_c = &streams;
            async move {
                d.handle_command_with_context(
                    400 + i,
                    AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                        restore_id: Uuid::new_v4(),
                        target: tgt,
                        credentials: DbConnectionCredentials::default(),
                        total_compressed_bytes: gz_len,
                        expected_sha256: None,
                    })),
                    tx_c,
                    st_c,
                )
                .await
            }
        })
        .collect();
    let results = futures_util::future::join_all(futs).await;
    let staged_ids: Vec<Uuid> = results
        .iter()
        .filter_map(|r| match r {
            AgentResponse::DbRestoreStaged(s) => Some(s.restore_id),
            _ => None,
        })
        .collect();
    let rate_limited = results
        .iter()
        .filter(|r| {
            matches!(
                r,
                AgentResponse::Error {
                    code: ErrorCode::RateLimited,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        staged_ids.len(),
        2,
        "must admit at most 2 concurrent restore slots"
    );
    assert_eq!(
        rate_limited, 1,
        "3rd concurrent restore must fail RateLimited"
    );

    // Extend slot 0's TTL via restore_chunk after 70ms, then wait 300ms and prove BOTH temp files are actively unlinked!
    tokio::time::sleep(Duration::from_millis(70)).await;
    let _ = disp_ttl
        .handle_command_with_context(
            410,
            AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                restore_id: staged_ids[0],
                offset: 0,
                data_b64: B64.encode(&gz_ok[..2]),
            }),
            tx.clone(),
            &streams,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(320)).await;
    let remaining: Vec<_> = fs::read_dir(&dump_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("dbrestore-"))
        .collect();
    assert!(
        remaining.is_empty(),
        "expected TTL eviction loop to unlink extended & abandoned staging files, found: {remaining:?}"
    );
}

// ===========================================================================
// P0-2: `ExtractHostArchive` PAX/GNU LongName Bounds & PAX `size=` Bypass
// ===========================================================================

#[tokio::test]
async fn p0_2_host_archive_rejects_oversized_pax_gnu_headers_g_k_and_pax_size_bypass() {
    let tmp = TempDirGuard::new("p0_2_tar");
    let root = tmp.path().join("jail");
    fs::create_dir_all(&root).unwrap();

    let cfg = test_agent_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    // 1) Oversized PAX 'x' header (> 8 KiB) rejected cleanly without heap OOM.
    let mut tar_big_pax = Vec::new();
    let big_pax_payload = vec![b'a'; 10 * 1024];
    append_tar_raw_entry(&mut tar_big_pax, "PaxHeaders/f", b'x', &big_pax_payload);
    append_tar_raw_entry(&mut tar_big_pax, "ok.txt", b'0', b"hi");
    let big_pax_tgz = root.join("big_pax.tar.gz");
    fs::write(&big_pax_tgz, finalize_tar_gz(&mut tar_big_pax)).unwrap();

    let r1 = disp
        .handle_command_with_context(
            1,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: big_pax_tgz.to_string_lossy().into_owned(),
                destination_dir: root.join("out1").to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            r1,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "expected InvalidInput for >8 KiB PAX header, got {r1:?}"
    );

    // 2) Oversized GNU LongName 'L' (> 4 KiB) rejected cleanly.
    let mut tar_big_gnu = Vec::new();
    let big_gnu_name = vec![b'x'; 5 * 1024];
    append_tar_raw_entry(&mut tar_big_gnu, "././@LongLink", b'L', &big_gnu_name);
    append_tar_raw_entry(&mut tar_big_gnu, "short.txt", b'0', b"hi");
    let big_gnu_tgz = root.join("big_gnu.tar.gz");
    fs::write(&big_gnu_tgz, finalize_tar_gz(&mut tar_big_gnu)).unwrap();

    let r2 = disp
        .handle_command_with_context(
            2,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: big_gnu_tgz.to_string_lossy().into_owned(),
                destination_dir: root.join("out2").to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            r2,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "expected InvalidInput for >4 KiB GNU LongName header, got {r2:?}"
    );

    // 3) PAX Global Header ('g') and GNU LongLink ('K') rejected Forbidden.
    for (idx, (tf, fname)) in [(b'g', "pax_global.tar.gz"), (b'K', "gnu_longlink.tar.gz")]
        .into_iter()
        .enumerate()
    {
        let mut t = Vec::new();
        append_tar_raw_entry(&mut t, "meta", tf, b"payload");
        append_tar_raw_entry(&mut t, "file.txt", b'0', b"hi");
        let p = root.join(fname);
        fs::write(&p, finalize_tar_gz(&mut t)).unwrap();
        let res = disp
            .handle_command_with_context(
                10 + idx as u64,
                AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                    archive_path: p.to_string_lossy().into_owned(),
                    destination_dir: root
                        .join(format!("out_gk_{idx}"))
                        .to_string_lossy()
                        .into_owned(),
                    overwrite: true,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(
                res,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for tar typeflag {}, got {res:?}",
            tf as char
        );
    }

    // 4) PAX `size=` override exceeding 64 MiB (70 MiB declared in PAX while USTAR header says 0) rejected!
    let mut tar_pax_size = Vec::new();
    let pax_70m = pax_record("size", &(70_u64 * 1024 * 1024).to_string());
    append_tar_raw_entry(&mut tar_pax_size, "PaxHeaders/bomb", b'x', &pax_70m);
    append_tar_raw_entry(&mut tar_pax_size, "bomb.bin", b'0', b"");
    let pax_size_tgz = root.join("pax_size_bomb.tar.gz");
    fs::write(&pax_size_tgz, finalize_tar_gz(&mut tar_pax_size)).unwrap();

    let r4 = disp
        .handle_command_with_context(
            20,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: pax_size_tgz.to_string_lossy().into_owned(),
                destination_dir: root.join("out4").to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            r4,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "expected InvalidInput for PAX size > 64 MiB, got {r4:?}"
    );

    // 5) Valid bounded PAX 'x' (`path=...`) + GNU LongName 'L' extract safely inside jail!
    let mut tar_valid_ext = Vec::new();
    let pax_p = pax_record("path", "sub/via_pax.txt");
    append_tar_raw_entry(&mut tar_valid_ext, "PaxHeaders/v", b'x', &pax_p);
    append_tar_raw_entry(&mut tar_valid_ext, "placeholder", b'0', b"pax-ok");
    append_tar_raw_entry(
        &mut tar_valid_ext,
        "././@LongLink",
        b'L',
        b"sub/via_gnu.txt\0",
    );
    append_tar_raw_entry(&mut tar_valid_ext, "placeholder2", b'0', b"gnu-ok");
    let valid_ext_tgz = root.join("valid_ext.tar.gz");
    fs::write(&valid_ext_tgz, finalize_tar_gz(&mut tar_valid_ext)).unwrap();

    let out_valid = root.join("out_valid");
    let r5 = disp
        .handle_command_with_context(
            21,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: valid_ext_tgz.to_string_lossy().into_owned(),
                destination_dir: out_valid.to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(r5, AgentResponse::HostArchiveExtracted(_)));
    assert_eq!(
        fs::read_to_string(out_valid.join("sub/via_pax.txt")).unwrap(),
        "pax-ok"
    );
    assert_eq!(
        fs::read_to_string(out_valid.join("sub/via_gnu.txt")).unwrap(),
        "gnu-ok"
    );
}

// ===========================================================================
// P1-1, P1-2 & Edge Cases: PEM Search Oracle, Self-Overwrite Alias, & Tail Paging
// ===========================================================================

#[tokio::test]
async fn p1_1_and_p1_2_search_pem_oracle_self_alias_overwrite_and_tail_edge_cases() {
    let tmp = TempDirGuard::new("p1_files");
    let root = tmp.path().join("jail");
    fs::create_dir_all(&root).unwrap();

    // Synthesize multi-line PEM block dynamically (zero literal private keys in source!).
    let pem_begin = format!("{}{} PRIVATE KEY-----", "-----BEG", "IN");
    let pem_end = format!("{}{} PRIVATE KEY-----", "-----E", "ND");
    let pem_body_line = format!("{}_{}", concat!("MIIEvQIBADAN", "SYNTHBODY"), "998877");
    let secret_tok = format!("{}_{}", concat!("k8sa", "_oracle"), "AABBCCDDEEFF00112233");

    let doc_path = root.join("notes.conf");
    let doc_content = format!(
        "line1=alpha\n{pem_begin}\n{pem_body_line}\n{pem_end}\nline5_after_pem=hello_world\napi_token={secret_tok}\n"
    );
    fs::write(&doc_path, &doc_content).unwrap();

    let cfg = test_agent_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    // 1) Secret-oracle test: querying PEM body interior OR secret token value MUST return ZERO hits!
    for forbidden_needle in [&pem_body_line, &secret_tok] {
        match disp
            .handle_command_with_context(
                1,
                AgentCommand::SearchHostFiles(SearchHostFilesRequest {
                    root_path: root.to_string_lossy().into_owned(),
                    name_query: None,
                    content_query: Some(forbidden_needle.clone()),
                    max_depth: 4,
                    max_results: 20,
                    case_sensitive: false,
                }),
                tx.clone(),
                &streams,
            )
            .await
        {
            AgentResponse::HostFilesSearched(res) => {
                assert!(
                    res.hits.is_empty(),
                    "secret-oracle leak! searching for redacted value returned hits: {:?}",
                    res.hits
                );
            }
            other => panic!("expected HostFilesSearched, got {other:?}"),
        }
    }

    // 2) Non-secret line AFTER multi-line PEM block MUST still match with exact 1-based line_number == 5!
    match disp
        .handle_command_with_context(
            2,
            AgentCommand::SearchHostFiles(SearchHostFilesRequest {
                root_path: root.to_string_lossy().into_owned(),
                name_query: None,
                content_query: Some("hello_world".to_owned()),
                max_depth: 4,
                max_results: 20,
                case_sensitive: false,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFilesSearched(res) => {
            assert_eq!(res.hits.len(), 1);
            assert_eq!(res.hits[0].line_number, Some(5));
            assert_eq!(
                res.hits[0].snippet.as_deref(),
                Some("line5_after_pem=hello_world")
            );
        }
        other => panic!("expected HostFilesSearched, got {other:?}"),
    }

    // 3) Canonical-alias self-move & self-copy with overwrite=true MUST reject AND preserve source bytes!
    let target = root.join("important.txt");
    fs::write(&target, b"CRITICAL_SOURCE_DATA_DO_NOT_LOSE").unwrap();
    let alias_path = format!("{}//important.txt", root.to_string_lossy());

    let self_mv = disp
        .handle_command_with_context(
            3,
            AgentCommand::MoveHostPath(MoveHostPathRequest {
                src_path: alias_path.clone(),
                dst_path: target.to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        self_mv,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    assert_eq!(
        fs::read(&target).unwrap(),
        b"CRITICAL_SOURCE_DATA_DO_NOT_LOSE"
    );

    let self_cp = disp
        .handle_command_with_context(
            4,
            AgentCommand::CopyHostPath(CopyHostPathRequest {
                src_path: alias_path,
                dst_path: target.to_string_lossy().into_owned(),
                recursive: false,
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        self_cp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    assert_eq!(
        fs::read(&target).unwrap(),
        b"CRITICAL_SOURCE_DATA_DO_NOT_LOSE"
    );

    // 4) `ReadHostFileChunk` `from_end: true` edge cases: empty file, length > size, offset > 0!
    let empty_file = root.join("empty.log");
    fs::write(&empty_file, b"").unwrap();
    match disp
        .handle_command_with_context(
            5,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: empty_file.to_string_lossy().into_owned(),
                offset: 0,
                length: 1024,
                from_end: true,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => {
            assert_eq!(c.offset, 0);
            assert_eq!(c.bytes_read, 0);
            assert_eq!(c.total_size, 0);
            assert!(c.eof);
        }
        other => panic!("expected HostFileChunk for empty file, got {other:?}"),
    }

    let small_file = root.join("small.log");
    fs::write(&small_file, b"0123456789").unwrap();
    // length > file_size
    match disp
        .handle_command_with_context(
            6,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: small_file.to_string_lossy().into_owned(),
                offset: 0,
                length: 4096,
                from_end: true,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => {
            assert_eq!(c.offset, 0);
            assert_eq!(c.bytes_read, 10);
            assert_eq!(B64.decode(c.data_b64.as_bytes()).unwrap(), b"0123456789");
            assert!(c.eof);
        }
        other => panic!("expected HostFileChunk for length > size, got {other:?}"),
    }
    // offset > 0 (step backward 3 bytes from EOF, read 4 bytes -> bytes [3..7] = "3456")
    match disp
        .handle_command_with_context(
            7,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: small_file.to_string_lossy().into_owned(),
                offset: 3,
                length: 4,
                from_end: true,
            }),
            tx,
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => {
            assert_eq!(c.offset, 3);
            assert_eq!(c.bytes_read, 4);
            assert_eq!(B64.decode(c.data_b64.as_bytes()).unwrap(), b"3456");
            assert!(!c.eof);
        }
        other => panic!("expected HostFileChunk for offset > 0, got {other:?}"),
    }
}

// ===========================================================================
// P1-5: `ExecContainer.user` Fail-Closed Root / UID-0 / GID-0 Guard
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_5_exec_container_user_blocks_root_uid0_gid0_by_default_and_allows_nonroot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_users: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_users);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = &buf[..n];
                let head_end = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..head_end]);
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let norm = path
                    .split('?')
                    .next()
                    .unwrap_or(path)
                    .trim_start_matches("/v1.47");
                let body = &raw[head_end..];

                let (status, resp_body) = match (method, norm) {
                    ("POST", p) if p.ends_with("/exec") => {
                        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
                        st.lock()
                            .unwrap()
                            .push(v.get("User").and_then(|u| u.as_str()).map(str::to_owned));
                        ("201 Created", json!({ "Id": "exec-ok" }).to_string())
                    }
                    ("POST", "/exec/exec-ok/start") => {
                        let resp = b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nok\n";
                        let _ = stream.write_all(resp).await;
                        let _ = stream.flush().await;
                        return;
                    }
                    ("POST", "/exec/exec-ok/resize") => ("200 OK", String::new()),
                    ("GET", "/exec/exec-ok/json") => (
                        "200 OK",
                        json!({ "Running": false, "ExitCode": 0 }).to_string(),
                    ),
                    _ => (
                        "404 Not Found",
                        json!({ "message": "not found" }).to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Default config: AGENT_ALLOW_ROOT_CONTAINER_EXEC is false!
    let cfg_default = test_agent_config(&[]);
    assert!(!cfg_default.allow_root_container_exec);
    let docker_ro =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let disp_ro = AgentDispatcher::try_from_config_with_docker(
        &cfg_default,
        Arc::new(AgentTelemetryState::new()),
        Vec::new(),
        docker_ro,
    )
    .unwrap();

    let (tx, _rx) = mpsc::channel(32);
    let streams = StreamRegistry::standalone();

    for blocked_user in [
        "root", "ROOT", "0", "00", "0:0", "1000:0", "0:1000", "app:root",
    ] {
        let resp = disp_ro
            .handle_command_with_context(
                10,
                AgentCommand::ExecContainer {
                    container_id: "c_live_111111".to_owned(),
                    cmd: vec!["/bin/sh".to_owned()],
                    cols: 80,
                    rows: 24,
                    fallback_to_sh: false,
                    user: Some(blocked_user.to_owned()),
                },
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for user '{blocked_user}', got {resp:?}"
        );
    }
    assert!(
        seen_users.lock().unwrap().is_empty(),
        "blocked root execs must never reach Docker create_exec"
    );

    // Non-root user "1000:1000" MUST succeed even with default config.
    let ok_nonroot = disp_ro
        .handle_command_with_context(
            20,
            AgentCommand::ExecContainer {
                container_id: "c_live_111111".to_owned(),
                cmd: vec!["/bin/sh".to_owned()],
                cols: 80,
                rows: 24,
                fallback_to_sh: false,
                user: Some("1000:1000".to_owned()),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert_eq!(ok_nonroot, AgentResponse::StreamOpened { stream_id: 20 });

    // Opt-in AGENT_ALLOW_ROOT_CONTAINER_EXEC=true permits "root".
    let cfg_allow_root =
        test_agent_config(&[("AGENT_ALLOW_ROOT_CONTAINER_EXEC", "true".to_owned())]);
    assert!(cfg_allow_root.allow_root_container_exec);
    let docker_rw =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let disp_rw = AgentDispatcher::try_from_config_with_docker(
        &cfg_allow_root,
        Arc::new(AgentTelemetryState::new()),
        Vec::new(),
        docker_rw,
    )
    .unwrap();
    let ok_root = disp_rw
        .handle_command_with_context(
            21,
            AgentCommand::ExecContainer {
                container_id: "c_live_111111".to_owned(),
                cmd: vec!["/bin/sh".to_owned()],
                cols: 80,
                rows: 24,
                fallback_to_sh: false,
                user: Some("root".to_owned()),
            },
            tx,
            &streams,
        )
        .await;
    assert_eq!(ok_root, AgentResponse::StreamOpened { stream_id: 21 });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let recorded = seen_users.lock().unwrap().clone();
    assert!(recorded.contains(&Some("1000:1000".to_owned())));
    assert!(recorded.contains(&Some("root".to_owned())));
    srv.abort();
}

// ===========================================================================
// P1-6: `StreamDbDump` Mid-Stream `StreamClose` Cancellation & Prompt Reap
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_6_stream_db_dump_cancels_promptly_on_stream_close() {
    let tmp = TempDirGuard::new("p1_6_cancel");
    let dump_dir = tmp.path().join("db_dumps");
    fs::create_dir_all(&dump_dir).unwrap();

    // Slow continuous `pg_dump` shim that emits chunks forever until killed/reaped!
    let slow_dump_src = r#"
use std::io::Write;
use std::time::Duration;
fn main() {
    let mut out = std::io::stdout();
    let line = "INSERT INTO public.events (id, payload) VALUES (1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');\n";
    let block = line.repeat(400);
    for _ in 0..10_000 {
        if out.write_all(block.as_bytes()).is_err() {
            break;
        }
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(30));
    }
}
"#;
    let slow_dump_bin = compile_rust_shim(tmp.path(), "slow_pg_dump_shim", slow_dump_src);

    let cfg = test_agent_config(&[
        ("AGENT_ENABLE_DB_OPS", "true".to_owned()),
        (
            "AGENT_DB_OPS_DUMP_DIR",
            dump_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(slow_dump_bin),
        None,
        None,
        None,
    );

    let (stream_tx, mut stream_rx) = mpsc::channel(64);
    let streams = StreamRegistry::standalone();
    let opened = disp
        .handle_command_with_context(
            88,
            AgentCommand::StreamDbDump(Box::new(DbDumpPrepareRequest {
                dump_id: Uuid::new_v4(),
                target: DbTargetSpec {
                    engine: DbEngine::Postgres,
                    access_mode: DbAccessMode::HostTcp,
                    container_name: None,
                    host: Some("127.0.0.1".to_owned()),
                    port: Some(5432),
                    database: Some("appdb".to_owned()),
                    redis_db: None,
                    tls_mode: DbTlsMode::Disable,
                },
                credentials: DbConnectionCredentials::default(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(60),
            })),
            stream_tx,
            &streams,
        )
        .await;
    assert_eq!(opened, AgentResponse::StreamOpened { stream_id: 88 });

    // Wait for Phase or first Binary chunk, then trigger StreamClose cancellation!
    let mut saw_initial = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = stream_rx.recv().await {
            if frame.kind == FrameKind::StreamData {
                let ch = frame.decode_stream_chunk().unwrap();
                if matches!(
                    ch,
                    StreamOutputChunk::Phase { .. } | StreamOutputChunk::Binary { .. }
                ) {
                    saw_initial = true;
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_initial);

    let cancel_started = std::time::Instant::now();
    streams.dispatch_inbound(TunnelFrame {
        version: common::TUNNEL_PROTOCOL_VERSION,
        kind: FrameKind::StreamClose,
        stream_id: 88,
        payload: Vec::new(),
    });

    // Must observe StreamClose promptly (< 5s, NOT waiting for the 60s timeout!).
    let mut closed = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = stream_rx.recv().await {
            if frame.kind == FrameKind::StreamClose {
                closed = true;
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        closed,
        "expected StreamClose frame promptly after cancellation"
    );
    assert!(
        cancel_started.elapsed() < Duration::from_secs(5),
        "cancellation took too long: {:?}",
        cancel_started.elapsed()
    );
}
