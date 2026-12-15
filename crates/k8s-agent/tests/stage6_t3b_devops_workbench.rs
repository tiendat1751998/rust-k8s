#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, ChmodHostPathRequest, ComposeActionKind,
    ComposeStackActionRequest, CompressHostPathsRequest, ContainerEnvSecret, ContainerPortBinding,
    CopyHostPathRequest, DbAccessMode, DbConnectionCredentials, DbDumpDestination,
    DbDumpPrepareRequest, DbEngine, DbInspectTableRequest, DbListActivityRequest,
    DbListTablesRequest, DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest,
    DbRestoreCommitRequest, DbSignalSessionRequest, DbTargetSpec, DbTlsMode, DockerPortProtocol,
    DockerRestartPolicy, ErrorCode, ExtractHostArchiveRequest, FrameKind, MoveHostPathRequest,
    PgSessionSignalKind, ReadHostFileChunkRequest, RecreateContainerRequest,
    RedisBrowseKeysRequest, RedisGetKeyRequest, RedisKeyType, RedisMutateAction,
    RedisMutateKeyRequest, STREAM_BINARY_CHUNK_MAX_BYTES, SearchHostFilesRequest,
    StreamOutputChunk, TunnelFrame, TunnelHeartbeat, sha256_hex,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::health_summary::sample_node_health_summary;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "k8sagents_s6t3b_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        #[cfg(windows)]
        let canonical = {
            let s = canonical.to_string_lossy();
            if let Some(stripped) = s.strip_prefix("\\\\?\\") {
                PathBuf::from(stripped)
            } else {
                canonical
            }
        };
        Self { path: canonical }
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
        ("AGENT_HOSTNAME".to_owned(), "stage6-t3b-node".to_owned()),
        (
            "AGENT_AUTH_TOKEN".to_owned(),
            format!(
                "{}_{}_{}",
                "k8sa",
                Uuid::new_v4(),
                concat!("synth_t3b", "_fixture")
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
            "--edition=2021",
            "-O",
            rs_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status()
        .expect("rustc must be available to compile test CLI shims");
    assert!(status.success(), "rustc failed compiling shim '{name}'");
    bin_path.to_string_lossy().into_owned()
}

/// Crafts a raw 512-byte USTAR tar entry header with valid octal checksum (allows adversarial names/types).
fn make_ustar_header(name: &str, typeflag: u8, size: u64, linkname: &str) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nbytes = name.as_bytes();
    hdr[..nbytes.len().min(100)].copy_from_slice(&nbytes[..nbytes.len().min(100)]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"14500000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    let lbytes = linkname.as_bytes();
    hdr[157..157 + lbytes.len().min(100)].copy_from_slice(&lbytes[..lbytes.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
    hdr
}

fn write_raw_tar_gz(path: &Path, entries: &[(&str, u8, &[u8], &str)]) {
    let file = fs::File::create(path).unwrap();
    let mut gz = GzEncoder::new(file, Compression::fast());
    for &(name, typeflag, data, linkname) in entries {
        let hdr = make_ustar_header(name, typeflag, data.len() as u64, linkname);
        gz.write_all(&hdr).unwrap();
        if !data.is_empty() {
            gz.write_all(data).unwrap();
            let rem = data.len() % 512;
            if rem != 0 {
                gz.write_all(&vec![0u8; 512 - rem]).unwrap();
            }
        }
    }
    gz.write_all(&[0u8; 1024]).unwrap();
    gz.finish().unwrap();
}

// ===========================================================================
// 1. Host File Manager Extensions (mv, cp, chmod, search+redaction, tail >2MiB)
// ===========================================================================

#[tokio::test]
async fn class1_and_2_host_files_ext_mv_cp_chmod_search_redaction_and_large_tail_paging() {
    let tmp = TempDirGuard::new("host_files_ext");
    let root = tmp.path().join("srv");
    fs::create_dir_all(root.join("nested/sub")).unwrap();

    let cfg = test_agent_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Seed files including a synthetic secret token, a binary file, and a denied `.env`.
    let synth_bearer = format!("{}_{}", concat!("k8sa", "_live"), "99887766554433221100");
    let conf_a = root.join("nested/app.conf");
    fs::write(
        &conf_a,
        format!("upstream api 10.0.0.5:8080\nAuthorization: Bearer {synth_bearer}\n"),
    )
    .unwrap();
    let bin_file = root.join("nested/blob.bin");
    fs::write(&bin_file, b"upstream\0binary\0payload").unwrap();
    let denied_env = root.join("nested/.env");
    fs::write(&denied_env, b"upstream=secret_env_must_never_appear\n").unwrap();

    // 1) CopyHostPath (file + recursive directory + reject non-recursive dir).
    let copied_file = root.join("nested/app_copy.conf");
    let cp_resp = disp
        .handle_command_with_context(
            1,
            AgentCommand::CopyHostPath(CopyHostPathRequest {
                src_path: conf_a.to_string_lossy().into_owned(),
                dst_path: copied_file.to_string_lossy().into_owned(),
                recursive: false,
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match cp_resp {
        AgentResponse::HostPathCopied(res) => {
            assert_eq!(res.entries_copied, 1);
            assert!(res.bytes_copied > 10);
        }
        other => panic!("expected HostPathCopied, got {other:?}"),
    }
    assert_eq!(fs::read(&conf_a).unwrap(), fs::read(&copied_file).unwrap());

    // Directory copy without recursive=true rejected.
    let dir_copy_dst = root.join("nested_copy");
    let cp_dir_err = disp
        .handle_command_with_context(
            2,
            AgentCommand::CopyHostPath(CopyHostPathRequest {
                src_path: root.join("nested/sub").to_string_lossy().into_owned(),
                dst_path: dir_copy_dst.to_string_lossy().into_owned(),
                recursive: false,
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        cp_dir_err,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // 2) MoveHostPath (file move + conflict when overwrite=false + replace when overwrite=true).
    let moved_file = root.join("nested/sub/app_moved.conf");
    let mv_resp = disp
        .handle_command_with_context(
            3,
            AgentCommand::MoveHostPath(MoveHostPathRequest {
                src_path: copied_file.to_string_lossy().into_owned(),
                dst_path: moved_file.to_string_lossy().into_owned(),
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(mv_resp, AgentResponse::HostPathMoved(_)));
    assert!(!copied_file.exists());
    assert!(moved_file.exists());

    // 3) ChmodHostPath: 0o0644 succeeds; 0o4755 / 0o0777 / 0o0666 strictly rejected!
    let chmod_ok = disp
        .handle_command_with_context(
            4,
            AgentCommand::ChmodHostPath(ChmodHostPathRequest {
                path: moved_file.to_string_lossy().into_owned(),
                mode: 0o0644,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match chmod_ok {
        AgentResponse::HostPathChmodded(res) => {
            assert_eq!(res.mode, 0o0644);
            assert_eq!(res.mode_octal, "0644");
        }
        other => panic!("expected HostPathChmodded, got {other:?}"),
    }
    for bad_mode in [0o4755, 0o2755, 0o1755, 0o0777, 0o0666] {
        let bad = disp
            .handle_command_with_context(
                5,
                AgentCommand::ChmodHostPath(ChmodHostPathRequest {
                    path: moved_file.to_string_lossy().into_owned(),
                    mode: bad_mode,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(
                bad,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "mode {bad_mode:#o} must be Forbidden, got {bad:?}"
        );
    }

    // 4) SearchHostFiles: skips binary + skips denied `.env` + redacts secrets in snippets!
    let search_resp = disp
        .handle_command_with_context(
            6,
            AgentCommand::SearchHostFiles(SearchHostFilesRequest {
                root_path: root.to_string_lossy().into_owned(),
                name_query: None,
                content_query: Some("Authorization".to_owned()),
                case_sensitive: false,
                max_depth: 6,
                max_results: 50,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match search_resp {
        AgentResponse::HostFilesSearched(res) => {
            assert!(!res.hits.is_empty(), "expected hits for Authorization");
            for hit in &res.hits {
                assert!(!hit.path.ends_with(".env"), "denied .env must be skipped");
                assert!(!hit.path.ends_with(".bin"), "binary file must be skipped");
                let snip = hit.snippet.as_deref().unwrap_or("");
                assert!(
                    !snip.contains(&synth_bearer),
                    "secret bearer token must be redacted in search snippet: {snip}"
                );
                assert!(snip.contains("[REDACTED]"), "expected [REDACTED] in {snip}");
            }
        }
        other => panic!("expected HostFilesSearched, got {other:?}"),
    }

    // 5) ReadHostFileChunk `from_end: true` tail paging on > 2 MiB file!
    let big_log = root.join("huge.log");
    let mut big_data = vec![b'A'; 2 * 1024 * 1024 + 123_456];
    let tail_marker = b"TAIL-MARKER-2026-END\n";
    big_data.extend_from_slice(tail_marker);
    fs::write(&big_log, &big_data).unwrap();

    let tail_resp = disp
        .handle_command_with_context(
            7,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: big_log.to_string_lossy().into_owned(),
                offset: 0,
                length: 65_536,
                from_end: true,
            }),
            tx,
            &streams,
        )
        .await;
    match tail_resp {
        AgentResponse::HostFileChunk(chunk) => {
            assert_eq!(chunk.total_size, big_data.len() as u64);
            assert_eq!(chunk.bytes_read, 65_536);
            assert_eq!(chunk.offset, (big_data.len() - 65_536) as u64);
            assert!(chunk.eof);
            let decoded = B64.decode(chunk.data_b64.as_bytes()).unwrap();
            assert_eq!(decoded.len(), 65_536);
            assert!(decoded.ends_with(tail_marker));
        }
        other => panic!("expected HostFileChunk for tail read, got {other:?}"),
    }
}

// ===========================================================================
// 2. Pure-Rust `.tar.gz` Compress/Extract + ZipSlip, Symlink & Zip-Bomb Defense
// ===========================================================================

#[tokio::test]
async fn class1_and_2_host_archive_roundtrip_and_blocks_zipslip_symlink_and_zipbomb() {
    let tmp = TempDirGuard::new("host_archive");
    let root = tmp.path().join("srv");
    let src_dir = root.join("bundle_src");
    fs::create_dir_all(src_dir.join("conf.d")).unwrap();
    fs::write(src_dir.join("main.conf"), b"worker_processes auto;\n").unwrap();
    fs::write(src_dir.join("conf.d/site.conf"), b"server { listen 80; }\n").unwrap();

    let cfg = test_agent_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // 1) CompressHostPaths roundtrip.
    let archive_path = root.join("backup.tar.gz");
    let comp = disp
        .handle_command_with_context(
            1,
            AgentCommand::CompressHostPaths(CompressHostPathsRequest {
                source_paths: vec![src_dir.to_string_lossy().into_owned()],
                archive_path: archive_path.to_string_lossy().into_owned(),
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match comp {
        AgentResponse::HostArchiveCreated(res) => {
            assert!(res.entries_archived >= 4);
            assert!(res.compressed_bytes > 20);
            assert_eq!(res.sha256.len(), 64);
        }
        other => panic!("expected HostArchiveCreated, got {other:?}"),
    }

    // 2) ExtractHostArchive roundtrip + overwrite=false skip check.
    let extract_dir = root.join("extracted");
    let ext = disp
        .handle_command_with_context(
            2,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: archive_path.to_string_lossy().into_owned(),
                destination_dir: extract_dir.to_string_lossy().into_owned(),
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match ext {
        AgentResponse::HostArchiveExtracted(res) => {
            assert!(res.entries_extracted >= 4);
            assert_eq!(res.skipped_existing, 0);
        }
        other => panic!("expected HostArchiveExtracted, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(extract_dir.join("bundle_src/conf.d/site.conf")).unwrap(),
        "server { listen 80; }\n"
    );

    let ext_skip = disp
        .handle_command_with_context(
            3,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: archive_path.to_string_lossy().into_owned(),
                destination_dir: extract_dir.to_string_lossy().into_owned(),
                overwrite: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    match ext_skip {
        AgentResponse::HostArchiveExtracted(res) => {
            assert_eq!(res.skipped_existing, 2);
        }
        other => panic!("expected skip result, got {other:?}"),
    }

    // 3) Adversarial ZipSlip (`../escape.txt`) MUST be rejected with Forbidden!
    let zipslip_tar = root.join("zipslip.tar.gz");
    write_raw_tar_gz(&zipslip_tar, &[("../escape.txt", b'0', b"pwned", "")]);
    let zipslip_dest = root.join("zipslip_out");
    let z_resp = disp
        .handle_command_with_context(
            4,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: zipslip_tar.to_string_lossy().into_owned(),
                destination_dir: zipslip_dest.to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            z_resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "ZipSlip must return Forbidden, got {z_resp:?}"
    );
    assert!(!root.join("escape.txt").exists());

    // 4) Adversarial Symlink, Hardlink, and FIFO inside tar MUST be unconditionally rejected!
    for (idx, (tflag, link_target)) in [
        (b'2', "/etc/passwd"), // Symlink
        (b'1', "main.conf"),   // Hardlink
        (b'6', ""),            // FIFO
    ]
    .into_iter()
    .enumerate()
    {
        let bad_tar = root.join(format!("special_{idx}.tar.gz"));
        write_raw_tar_gz(&bad_tar, &[("evil_entry", tflag, b"", link_target)]);
        let bad_out = root.join(format!("special_out_{idx}"));
        let resp = disp
            .handle_command_with_context(
                10 + idx as u64,
                AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                    archive_path: bad_tar.to_string_lossy().into_owned(),
                    destination_dir: bad_out.to_string_lossy().into_owned(),
                    overwrite: true,
                }),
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
            "tar special entry typeflag {} must be Forbidden, got {resp:?}",
            tflag as char
        );
    }

    // 5) Adversarial Zip-Bomb (`65 MiB` single zeroed member > `64 MiB` cap) compressed to ~66 KiB!
    let bomb_tar = root.join("bomb.tar.gz");
    {
        let bomb_size: u64 = 65 * 1024 * 1024;
        let file = fs::File::create(&bomb_tar).unwrap();
        let mut gz = GzEncoder::new(file, Compression::fast());
        let hdr = make_ustar_header("huge.bin", b'0', bomb_size, "");
        gz.write_all(&hdr).unwrap();
        let zeros = vec![0u8; 64 * 1024];
        let mut remaining = bomb_size;
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            gz.write_all(&zeros[..chunk]).unwrap();
            remaining -= chunk as u64;
        }
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap();
    }
    let bomb_out = root.join("bomb_out");
    let b_resp = disp
        .handle_command_with_context(
            20,
            AgentCommand::ExtractHostArchive(ExtractHostArchiveRequest {
                archive_path: bomb_tar.to_string_lossy().into_owned(),
                destination_dir: bomb_out.to_string_lossy().into_owned(),
                overwrite: true,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            b_resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "zip-bomb exceeding 64 MiB single-file limit must return InvalidInput, got {b_resp:?}"
    );
}

// ===========================================================================
// 3. Docker & Compose Workbench Extensions + Health Summary Sampler
// ===========================================================================

#[cfg(feature = "test-support")]
#[derive(Default)]
struct DockerWorkbenchMockState {
    paused: Vec<String>,
    unpaused: Vec<String>,
    exec_users_seen: Vec<Option<String>>,
    created_bodies: Vec<Value>,
}

#[cfg(feature = "test-support")]
async fn spawn_workbench_docker_server() -> (SocketAddr, Arc<Mutex<DockerWorkbenchMockState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(DockerWorkbenchMockState::default()));
    let state_bg = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state_bg);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&raw[..end]);
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let full_path = parts.next().unwrap_or("");
                let path = full_path.split('?').next().unwrap_or(full_path);
                let stripped = strip_docker_api_ver(path);
                let body = &raw[end..raw.len().min(end + content_len)];

                let (status, resp_body) = match (method, stripped) {
                    ("POST", p) if p.ends_with("/pause") => {
                        let cid = p
                            .trim_start_matches("/containers/")
                            .trim_end_matches("/pause");
                        st.lock().unwrap().paused.push(cid.to_owned());
                        ("204 No Content", String::new())
                    }
                    ("POST", p) if p.ends_with("/unpause") => {
                        let cid = p
                            .trim_start_matches("/containers/")
                            .trim_end_matches("/unpause");
                        st.lock().unwrap().unpaused.push(cid.to_owned());
                        ("204 No Content", String::new())
                    }
                    ("GET", "/system/df") => (
                        "200 OK",
                        json!({
                            "Volumes": [
                                {
                                    "Name": "pg_data",
                                    "Driver": "local",
                                    "Mountpoint": "/var/lib/docker/volumes/pg_data/_data",
                                    "Scope": "local",
                                    "Labels": { "tier": "db" },
                                    "Options": {},
                                    "UsageData": { "Size": 104857600, "RefCount": 1 }
                                }
                            ]
                        })
                        .to_string(),
                    ),
                    ("GET", "/containers/json") => (
                        "200 OK",
                        json!([
                            {
                                "Id": "c_run_111111",
                                "Names": ["/web-live"],
                                "Image": "nginx:1.27",
                                "State": "running",
                                "Status": "Up 1h",
                                "Mounts": [{ "Type": "volume", "Name": "pg_data", "Destination": "/var/lib/postgresql/data" }]
                            },
                            {
                                "Id": "c_stop_222222",
                                "Names": ["/worker-exited"],
                                "Image": "alpine:3.20",
                                "State": "exited",
                                "Status": "Exited (1) 5m ago",
                                "Mounts": []
                            },
                            {
                                "Id": "c_oom_333333",
                                "Names": ["/api-oom"],
                                "Image": "node:22",
                                "State": "exited",
                                "Status": "Exited (137) 2m ago",
                                "Mounts": []
                            }
                        ])
                        .to_string(),
                    ),
                    ("GET", "/containers/c_run_111111/json") => (
                        "200 OK",
                        json!({
                            "Id": "c_run_111111",
                            "Name": "/web-live",
                            "State": { "Status": "running", "Running": true, "OOMKilled": false },
                            "Config": {
                                "Image": "nginx:1.27",
                                "Env": ["KEEP_ME=1", "OVERRIDE_ME=old"],
                                "Hostname": "web-live"
                            },
                            "HostConfig": {
                                "Privileged": false,
                                "NetworkMode": "bridge",
                                "RestartPolicy": { "Name": "no", "MaximumRetryCount": 0 }
                            },
                            "NetworkSettings": { "Networks": { "bridge": {} } }
                        })
                        .to_string(),
                    ),
                    ("GET", "/containers/c_stop_222222/json") => (
                        "200 OK",
                        json!({
                            "Id": "c_stop_222222",
                            "Name": "/worker-exited",
                            "State": { "Status": "exited", "Running": false, "OOMKilled": false }
                        })
                        .to_string(),
                    ),
                    ("GET", "/containers/c_oom_333333/json") => (
                        "200 OK",
                        json!({
                            "Id": "c_oom_333333",
                            "Name": "/api-oom",
                            "State": { "Status": "exited", "Running": false, "OOMKilled": true }
                        })
                        .to_string(),
                    ),
                    ("GET", p) if p.ends_with("/stats") => (
                        "200 OK",
                        json!({
                            "read": "2026-12-11T00:00:00Z",
                            "preread": "2026-12-11T00:00:00Z",
                            "pids_stats": { "current": 12 },
                            "blkio_stats": {},
                            "num_procs": 0,
                            "storage_stats": {},
                            "cpu_stats": {
                                "cpu_usage": { "total_usage": 200_000_000, "usage_in_kernelmode": 0, "usage_in_usermode": 0 },
                                "system_cpu_usage": 1_000_000_000,
                                "online_cpus": 2,
                                "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
                            },
                            "precpu_stats": {
                                "cpu_usage": { "total_usage": 100_000_000, "usage_in_kernelmode": 0, "usage_in_usermode": 0 },
                                "system_cpu_usage": 500_000_000,
                                "online_cpus": 2,
                                "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
                            },
                            "memory_stats": { "usage": 67_108_864, "limit": 536_870_912 },
                            "networks": { "eth0": { "rx_bytes": 1024, "tx_bytes": 2048, "rx_packets": 1, "tx_packets": 1, "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0 } }
                        })
                        .to_string(),
                    ),
                    ("GET", "/networks/app-net") => (
                        "200 OK",
                        json!({
                            "Id": "net-998877",
                            "Name": "app-net",
                            "Driver": "bridge",
                            "Scope": "local",
                            "Internal": false,
                            "Attachable": true,
                            "EnableIPv6": false,
                            "IPAM": {
                                "Driver": "default",
                                "Config": [{ "Subnet": "172.24.0.0/16", "Gateway": "172.24.0.1" }]
                            },
                            "Containers": {
                                "c_run_111111": {
                                    "Name": "web-live",
                                    "IPv4Address": "172.24.0.10/16",
                                    "MacAddress": "02:42:ac:18:00:0a"
                                }
                            },
                            "Options": { "com.docker.network.bridge.name": "br-app" },
                            "Labels": { "env": "prod" }
                        })
                        .to_string(),
                    ),
                    ("POST", p) if p.starts_with("/containers/") && p.ends_with("/exec") => {
                        let parsed: Value = serde_json::from_slice(body).unwrap_or_default();
                        let u = parsed
                            .get("User")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        st.lock().unwrap().exec_users_seen.push(u);
                        ("201 Created", json!({ "Id": "exec-77" }).to_string())
                    }
                    ("POST", "/exec/exec-77/start") => {
                        let resp = b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nhello-user\n";
                        let _ = stream.write_all(resp).await;
                        let _ = stream.flush().await;
                        return;
                    }
                    ("POST", "/exec/exec-77/resize") => ("200 OK", String::new()),
                    ("GET", "/exec/exec-77/json") => {
                        ("200 OK", json!({ "Running": false, "ExitCode": 0 }).to_string())
                    }
                    ("POST", "/containers/create") => {
                        let parsed: Value = serde_json::from_slice(body).unwrap_or_default();
                        st.lock().unwrap().created_bodies.push(parsed);
                        ("201 Created", json!({ "Id": "c_new_999999", "Warnings": [] }).to_string())
                    }
                    ("GET", "/containers/c_new_999999/json") => (
                        "200 OK",
                        json!({
                            "Id": "c_new_999999",
                            "Name": "/web-live",
                            "State": { "Status": "running", "Running": true, "ExitCode": 0 }
                        })
                        .to_string(),
                    ),
                    ("POST", p)
                        if p.ends_with("/stop")
                            || p.ends_with("/rename")
                            || p.ends_with("/start") =>
                    {
                        ("204 No Content", String::new())
                    }
                    ("DELETE", p) if p.starts_with("/containers/") => ("204 No Content", String::new()),
                    _ => ("404 Not Found", json!({ "message": format!("unhandled {method} {stripped}") }).to_string()),
                };

                let http = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http.as_bytes()).await;
            });
        }
    });

    (addr, state)
}

#[cfg(feature = "test-support")]
fn strip_docker_api_ver(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v")
        && let Some(idx) = rest.find('/')
    {
        return &rest[idx..];
    }
    path
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_and_2_docker_workbench_compose_restart_and_health_summary_sampler() {
    let tmp = TempDirGuard::new("docker_workbench");
    let (addr, state) = spawn_workbench_docker_server().await;
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_millis(300))
            .unwrap();

    // Compile a shell-free `docker` CLI shim to inspect exact `docker compose` argv!
    let compose_shim = compile_rust_shim(
        tmp.path(),
        "docker_compose_shim",
        r#"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    println!("ARGV:{}", args.join("|"));
}
"#,
    );
    let stacks_dir = tmp.path().join("stacks");
    fs::create_dir_all(stacks_dir.join("demo")).unwrap();
    fs::write(
        stacks_dir.join("demo/compose.yml"),
        "services:\n  api:\n    image: nginx:1.27\n",
    )
    .unwrap();

    let cfg = test_agent_config(&[
        (
            "AGENT_COMPOSE_STACKS_DIR",
            stacks_dir.to_string_lossy().into_owned(),
        ),
        ("AGENT_COMPOSE_DOCKER_BIN", compose_shim),
    ]);
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker.clone());
    let (tx, mut rx) = mpsc::channel(32);
    let streams = StreamRegistry::standalone();

    // 1) Pause & Unpause container.
    assert!(matches!(
        disp.handle_command_with_context(
            1,
            AgentCommand::PauseContainer {
                container_id: "c_run_111111".to_owned(),
            },
            tx.clone(),
            &streams,
        )
        .await,
        AgentResponse::CommandOk { .. }
    ));
    assert!(matches!(
        disp.handle_command_with_context(
            2,
            AgentCommand::UnpauseContainer {
                container_id: "c_run_111111".to_owned(),
            },
            tx.clone(),
            &streams,
        )
        .await,
        AgentResponse::CommandOk { .. }
    ));
    assert_eq!(state.lock().unwrap().paused, vec!["c_run_111111"]);
    assert_eq!(state.lock().unwrap().unpaused, vec!["c_run_111111"]);

    // 2) InspectContainerLiveStats (single container).
    match disp
        .handle_command_with_context(
            3,
            AgentCommand::InspectContainerLiveStats {
                container_id: Some("c_run_111111".to_owned()),
            },
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::ContainerLiveStats(snap) => {
            assert!(snap.docker_available);
            assert_eq!(snap.containers.len(), 1);
            assert_eq!(snap.containers[0].name, "web-live");
            assert_eq!(snap.containers[0].pids, 12);
            assert_eq!(snap.containers[0].mem_usage_bytes, 67_108_864);
        }
        other => panic!("expected ContainerLiveStats, got {other:?}"),
    }

    // 3) InspectDockerVolumeUsage.
    match disp
        .handle_command_with_context(
            4,
            AgentCommand::InspectDockerVolumeUsage,
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DockerVolumeUsage(rep) => {
            assert_eq!(rep.volumes.len(), 1);
            assert_eq!(rep.volumes[0].name, "pg_data");
            assert_eq!(rep.volumes[0].size_bytes, Some(104_857_600));
            assert_eq!(rep.volumes[0].used_by_containers, vec!["web-live"]);
            assert_eq!(rep.total_size_bytes, 104_857_600);
        }
        other => panic!("expected DockerVolumeUsage, got {other:?}"),
    }

    // 4) InspectDockerNetworkDetail.
    match disp
        .handle_command_with_context(
            5,
            AgentCommand::InspectDockerNetworkDetail {
                id_or_name: "app-net".to_owned(),
            },
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DockerNetworkDetail(net) => {
            assert_eq!(net.name, "app-net");
            assert_eq!(net.ipam_pools.len(), 1);
            assert_eq!(net.ipam_pools[0].subnet.as_deref(), Some("172.24.0.0/16"));
            assert_eq!(net.endpoints.len(), 1);
            assert_eq!(net.endpoints[0].container_name, "web-live");
        }
        other => panic!("expected DockerNetworkDetail, got {other:?}"),
    }

    // 5) ExecContainer with `user: Some("1000:1000")` forwards User to Docker create_exec!
    let exec_resp = disp
        .handle_command_with_context(
            55,
            AgentCommand::ExecContainer {
                container_id: "c_run_111111".to_owned(),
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
    assert_eq!(exec_resp, AgentResponse::StreamOpened { stream_id: 55 });
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = rx.recv().await {
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        state.lock().unwrap().exec_users_seen,
        vec![Some("1000:1000".to_owned())]
    );

    // 6) RecreateContainer with env_overrides, port_bindings, restart_policy, memory_mb, cpu_millicores!
    let rec = disp
        .handle_command_with_context(
            6,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "c_run_111111".to_owned(),
                new_image: None,
                pull_image: false,
                stop_timeout_secs: 5,
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                env_overrides: vec![
                    ContainerEnvSecret {
                        key: "OVERRIDE_ME".to_owned(),
                        value: SecretString::from("new_val".to_owned()),
                    },
                    ContainerEnvSecret {
                        key: "ADDED_KEY".to_owned(),
                        value: SecretString::from("added_val".to_owned()),
                    },
                ],
                port_bindings: Some(vec![ContainerPortBinding {
                    host_ip: Some("127.0.0.1".to_owned()),
                    host_port: Some(8080),
                    container_port: 80,
                    protocol: DockerPortProtocol::Tcp,
                }]),
                allow_privileged_ports: false,
                restart_policy: Some(DockerRestartPolicy::UnlessStopped),
                memory_mb: Some(512),
                cpu_millicores: Some(1500),
                registry: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(rec, AgentResponse::ContainerRecreated(ref r) if r.recreated));
    let created_body = state.lock().unwrap().created_bodies[0].clone();
    let env_arr = created_body["Env"].as_array().unwrap();
    assert!(env_arr.contains(&json!("KEEP_ME=1")));
    assert!(env_arr.contains(&json!("OVERRIDE_ME=new_val")));
    assert!(env_arr.contains(&json!("ADDED_KEY=added_val")));
    assert_eq!(
        created_body["HostConfig"]["Memory"],
        json!(512 * 1024 * 1024)
    );
    assert_eq!(created_body["HostConfig"]["NanoCpus"], json!(1_500_000_000));
    assert_eq!(
        created_body["HostConfig"]["RestartPolicy"]["Name"],
        json!("unless-stopped")
    );
    assert_eq!(
        created_body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"],
        json!("8080")
    );

    // 7) ComposeActionKind::Restart passes `"--", "api"` to shell-free `docker compose`!
    match disp
        .handle_command_with_context(
            7,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo".to_owned(),
                action: ComposeActionKind::Restart,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: Some("api".to_owned()),
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx,
            &streams,
        )
        .await
    {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(
                res.output.contains("restart|--|api"),
                "expected '--' before service in compose argv, got: {}",
                res.output
            );
        }
        other => panic!("expected ComposeStackResult, got {other:?}"),
    }

    // 8) Heartbeat NodeHealthSummary sampler captures stopped + OOM-killed containers + failed systemd units!
    let systemctl_shim = compile_rust_shim(
        tmp.path(),
        "systemctl_failed_shim",
        r#"
fn main() {
    println!("nginx.service loaded failed failed A high performance web server");
    println!("● worker.service loaded failed failed Background Worker");
}
"#,
    );
    let summary = sample_node_health_summary(&docker, Some(&systemctl_shim)).await;
    assert_eq!(summary.stopped_containers, vec!["worker-exited", "api-oom"]);
    assert_eq!(summary.oom_killed_containers, vec!["api-oom"]);
    assert_eq!(
        summary.failed_systemd_units,
        vec!["nginx.service", "worker.service"]
    );

    let telemetry = AgentTelemetryState::new();
    telemetry.set_health_summary(Some(summary.clone()));
    let hb = TunnelHeartbeat {
        agent_version: "0.1.0".to_owned(),
        os_arch: "x86_64".to_owned(),
        host_shell_enabled: false,
        dropped_logs_total: 0,
        sent_at_ms: Some(1_732_350_000_000),
        docker_available: Some(true),
        swarm_active: Some(false),
        script_runner_enabled: false,
        file_manager_enabled: true,
        sysops_enabled: false,
        health_summary: telemetry.health_summary(),
        agent_x25519_pubkey_hex: None,
        discovered_capabilities: None,
    };
    let decoded = TunnelFrame::encode_heartbeat(&hb)
        .unwrap()
        .decode_heartbeat()
        .unwrap()
        .unwrap();
    assert_eq!(decoded.health_summary, Some(summary));
}

// ===========================================================================
// 4. PG16 & Redis 8 Workbench: Mutations Gate, Inspectors, StreamDbDump, Restore
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_2_and_3_pg16_and_redis_workbench_fail_closed_streaming_dump_and_chunked_restore() {
    let tmp = TempDirGuard::new("db_workbench");
    let dump_dir = tmp.path().join("db_dumps");
    fs::create_dir_all(&dump_dir).unwrap();
    let restore_capture = tmp.path().join("restored_sql.txt");

    let synth_pg_pw = format!("{}_{}", concat!("synth_pg", "_secret"), "882211");
    let synth_query_tok = format!("{}_{}", concat!("k8sa", "_live"), "11223344556677889900");

    // Compile native `psql` shim verifying env vars, SQL queries, and stdin restore streaming.
    let psql_src = format!(
        r#"
use std::io::Read;
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    let joined = args.join(" ");
    let pw = std::env::var("PGPASSWORD").unwrap_or_default();
    if pw != "{synth_pg_pw}" {{
        eprintln!("auth failed: unexpected PGPASSWORD");
        std::process::exit(2);
    }}
    if joined.contains("pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind") {{
        assert!(args.iter().any(|a| a == "--csv"), "expected --csv for list_tables");
        println!("nspname,relname,relkind,reltuples,total_bytes,index_bytes");
        println!("public,orders,table,42,16384,8192");
        println!("public,users,table,10,8192,4096");
        return;
    }}
    if joined.contains("pg_total_relation_size(c.oid)") && joined.contains("c.relname = 'orders'") {{
        assert!(args.iter().any(|a| a == "--csv"), "expected --csv for table meta");
        println!("reltuples,total_bytes,index_bytes");
        println!("42,16384,8192");
        return;
    }}
    if joined.contains("FROM pg_attribute") {{
        assert!(args.iter().any(|a| a == "--csv"), "expected --csv for columns");
        println!("attname,format_type,nullable,default_expr,is_pk");
        println!("id,bigint,f,\"nextval('orders_id_seq'::regclass)\",t");
        println!("total_cents,integer,f,\"('a' || 'b' || 'c|d')\",f");
        return;
    }}
    if joined.contains("FROM pg_index i") {{
        assert!(args.iter().any(|a| a == "--csv"), "expected --csv for indexes");
        println!("relname,indisunique,indisprimary,indexdef,size_bytes");
        println!("orders_pkey,t,t,\"CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)\",8192");
        return;
    }}
    if joined.contains("BEGIN READ ONLY") && joined.contains("SET LOCAL statement_timeout = '5000ms'") && joined.contains("\"public\".\"orders\"") {{
        println!("id,total_cents");
        println!("1,2500");
        println!("2,9900");
        return;
    }}
    if joined.contains("FROM pg_stat_activity") && joined.contains("wait_event_type") {{
        assert!(args.iter().any(|a| a == "--csv"), "expected --csv for activity");
        println!("pid,usename,datname,application_name,client_addr,state,wait_event_type,wait_event,duration_ms,is_current,query");
        println!("9123,app,appdb,\"api|svc\",127.0.0.1,active,,,150,f,\"SELECT * FROM t WHERE tok = '{synth_query_tok}'\"");
        return;
    }}
    if joined.contains("pg_cancel_backend(pid)") && joined.contains("pid = 9123 AND datname = current_database() AND pid <> pg_backend_pid()") {{
        println!("t");
        return;
    }}
    if joined.contains("ON_ERROR_STOP=1") && !joined.contains(" -c ") {{
        let mut sql = String::new();
        std::io::stdin().read_to_string(&mut sql).unwrap();
        std::fs::write(r"{capture}", &sql).unwrap();
        println!("CREATE TABLE\nINSERT 0 2");
        return;
    }}
    eprintln!("unhandled psql args: {{joined}}");
    std::process::exit(3);
}}
"#,
        capture = restore_capture.display()
    );
    let psql_bin = compile_rust_shim(tmp.path(), "psql_wb_shim", &psql_src);

    // Compile `pg_dump` shim producing > 600 KiB deterministic SQL (multi-chunk binary stream!).
    let pg_dump_src = r#"
use std::io::Write;
fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for i in 0..8000u32 {
        writeln!(out, "INSERT INTO public.orders (id, note) VALUES ({i}, 'row-{i:06}-payload-0123456789abcdef-{:08x}');", i.wrapping_mul(2654435761)).unwrap();
    }
    out.flush().unwrap();
}
"#;
    let pg_dump_bin = compile_rust_shim(tmp.path(), "pg_dump_wb_shim", pg_dump_src);

    // Compile `redis-cli` shim rejecting `KEYS`/`HGETALL`/`SMEMBERS`, handling `--no-raw` `SCAN MATCH`, `HSCAN`, `TYPE`/`TTL`/`PTTL`/`MEMORY USAGE`/`GET`, and `-x SETEX` via stdin.
    let redis_src = format!(
        r#"
use std::io::Read;
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a.eq_ignore_ascii_case("KEYS") || a.eq_ignore_ascii_case("HGETALL") || a.eq_ignore_ascii_case("SMEMBERS")) {{
        eprintln!("FORBIDDEN: unbounded KEYS/HGETALL/SMEMBERS must never be used");
        std::process::exit(9);
    }}
    assert!(args.iter().any(|a| a == "--no-raw"), "redis-cli must be invoked with --no-raw, got {{args:?}}");
    let joined = args.join(" ");
    if joined.contains("SCAN 0 MATCH session:* COUNT 50") {{
        println!("1) \"42\"");
        println!("2) 1) \"session:1\"");
        println!("   2) \"session:hash\"");
        return;
    }}
    if joined.ends_with("TYPE session:1") {{
        println!("string");
        return;
    }}
    if joined.ends_with("TYPE session:hash") {{
        println!("hash");
        return;
    }}
    if joined.contains("PTTL session:") {{
        println!("(integer) 300000");
        return;
    }}
    if joined.contains("TTL session:") {{
        println!("(integer) 300");
        return;
    }}
    if joined.contains("MEMORY USAGE session:") {{
        println!("(integer) 128");
        return;
    }}
    if joined.ends_with("GET session:1") || joined.contains("GETRANGE session:1 0 65536") {{
        println!("\"Bearer {synth_query_tok}\"");
        return;
    }}
    if joined.ends_with("HLEN session:hash") {{
        println!("(integer) 2");
        return;
    }}
    if joined.contains("HSCAN session:hash 0") {{
        println!("1) \"0\"");
        println!("2) 1) \"user\"");
        println!("   2) \"alice\"");
        println!("   3) \"auth\"");
        println!("   4) \"Bearer {synth_query_tok}\"");
        return;
    }}
    if joined.contains("-x SETEX session:new 60") {{
        assert!(!args.iter().any(|a| a.contains("hello_val")), "value must NEVER appear in argv");
        let mut stdin_val = String::new();
        std::io::stdin().read_to_string(&mut stdin_val).unwrap();
        assert_eq!(stdin_val, "hello_val", "expected value over stdin");
        println!("OK");
        return;
    }}
    if joined.ends_with("DEL session:new") || joined.ends_with("EXPIRE session:new 120") {{
        println!("(integer) 1");
        return;
    }}
    eprintln!("unhandled redis args: {{joined}}");
    std::process::exit(4);
}}
"#
    );
    let redis_bin = compile_rust_shim(tmp.path(), "redis_wb_shim", &redis_src);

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
    let redis_target = DbTargetSpec {
        engine: DbEngine::Redis,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some("127.0.0.1".to_owned()),
        port: Some(6379),
        database: None,
        redis_db: Some(0),
        tls_mode: DbTlsMode::Disable,
    };
    // Exercise `env:<KEY>` secret resolution!
    let pg_creds = DbConnectionCredentials {
        username: Some("postgres".to_owned()),
        password: Some(SecretString::from("env:TEST_PG_PASS".to_owned())),
    };
    let secret_overrides = HashMap::from([(
        "TEST_PG_PASS".to_owned(),
        SecretString::from(synth_pg_pw.clone()),
    )]);

    // Phase A: AGENT_ALLOW_DB_MUTATIONS=false (default!) -> ALL mutating DB/Redis ops MUST fail closed!
    let cfg_ro = test_agent_config(&[
        ("AGENT_ENABLE_DB_OPS", "true".to_owned()),
        (
            "AGENT_DB_OPS_DUMP_DIR",
            dump_dir.to_string_lossy().into_owned(),
        ),
    ]);
    assert!(!cfg_ro.db_ops.allow_mutations);
    let disp_ro = AgentDispatcher::from_config(&cfg_ro)
        .with_db_ops_overrides(
            Some(psql_bin.clone()),
            Some(pg_dump_bin.clone()),
            Some(redis_bin.clone()),
            None,
            None,
        )
        .with_db_ops_mutations_for_tests(false, None, Some(secret_overrides.clone()));

    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    for mut_cmd in [
        AgentCommand::DbSignalSession(Box::new(DbSignalSessionRequest {
            target: pg_target.clone(),
            credentials: pg_creds.clone(),
            pid: 9123,
            signal: PgSessionSignalKind::Cancel,
        })),
        AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
            restore_id: Uuid::new_v4(),
            target: pg_target.clone(),
            credentials: pg_creds.clone(),
            total_compressed_bytes: 64,
            expected_sha256: None,
        })),
        AgentCommand::RedisMutateKey(Box::new(RedisMutateKeyRequest {
            target: redis_target.clone(),
            credentials: DbConnectionCredentials::default(),
            key: "session:new".to_owned(),
            action: RedisMutateAction::Set,
            value: Some(SecretString::from("hello_val".to_owned())),
            ttl_secs: Some(60),
            field: None,
            index: None,
            count: None,
            score: None,
            stream_id: None,
            stream_fields: None,
        })),
    ] {
        let resp = disp_ro
            .handle_command_with_context(1, mut_cmd, tx.clone(), &streams)
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "mutation must be Forbidden when AGENT_ALLOW_DB_MUTATIONS=false, got {resp:?}"
        );
    }

    // Read-only PG & Redis workbench ops succeed even when allow_mutations=false!
    match disp_ro
        .handle_command_with_context(
            2,
            AgentCommand::DbListTables(Box::new(DbListTablesRequest {
                target: pg_target.clone(),
                credentials: pg_creds.clone(),
                schema: Some("public".to_owned()),
                search: Some("ord".to_owned()),
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbTablesList(res) => {
            assert_eq!(res.tables.len(), 1);
            assert_eq!(res.tables[0].name, "orders");
            assert_eq!(res.tables[0].row_estimate, 42);
        }
        other => panic!("expected DbTablesList, got {other:?}"),
    }

    match disp_ro
        .handle_command_with_context(
            3,
            AgentCommand::DbInspectTable(Box::new(DbInspectTableRequest {
                target: pg_target.clone(),
                credentials: pg_creds.clone(),
                schema: "public".to_owned(),
                table: "orders".to_owned(),
                preview_limit: 50,
                preview_offset: 0,
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbTableDetail(detail) => {
            assert_eq!(detail.columns.len(), 2);
            assert!(detail.columns[0].is_primary_key);
            assert_eq!(
                detail.columns[1].default_expr.as_deref(),
                Some("('a' || 'b' || 'c|d')")
            );
            assert_eq!(detail.indexes.len(), 1);
            assert_eq!(detail.preview_columns, vec!["id", "total_cents"]);
            assert_eq!(detail.preview_rows.len(), 2);
        }
        other => panic!("expected DbTableDetail, got {other:?}"),
    }

    match disp_ro
        .handle_command_with_context(
            4,
            AgentCommand::DbListActivity(Box::new(DbListActivityRequest {
                target: pg_target.clone(),
                credentials: pg_creds.clone(),
                include_idle: false,
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbActivityList(act) => {
            assert_eq!(act.sessions.len(), 1);
            assert_eq!(act.sessions[0].pid, 9123);
            assert_eq!(act.sessions[0].application_name, "api|svc");
            assert!(
                !act.sessions[0].query_preview.contains(&synth_query_tok),
                "pg_stat_activity query_preview must redact secrets: {}",
                act.sessions[0].query_preview
            );
            assert!(act.sessions[0].query_preview.contains("[REDACTED]"));
        }
        other => panic!("expected DbActivityList, got {other:?}"),
    }

    // RedisBrowseKeys & RedisGetKey (string + hash, redacted!).
    match disp_ro
        .handle_command_with_context(
            5,
            AgentCommand::RedisBrowseKeys(Box::new(RedisBrowseKeysRequest {
                target: redis_target.clone(),
                credentials: DbConnectionCredentials::default(),
                cursor: 0,
                pattern: "session:*".to_owned(),
                count: 50,
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::RedisKeysBrowsed(res) => {
            assert_eq!(res.next_cursor, 42);
            assert_eq!(res.keys.len(), 2);
            assert_eq!(res.keys[0].key, "session:1");
            assert_eq!(res.keys[0].key_type, "string");
            assert_eq!(res.keys[0].ttl_secs, 300);
        }
        other => panic!("expected RedisKeysBrowsed, got {other:?}"),
    }

    match disp_ro
        .handle_command_with_context(
            6,
            AgentCommand::RedisGetKey(Box::new(RedisGetKeyRequest {
                target: redis_target.clone(),
                credentials: DbConnectionCredentials::default(),
                key: "session:hash".to_owned(),
                max_items: 50,
                cursor: 0,
                list_offset: 0,
                field_pattern: None,
                stream_start: None,
                stream_end: None,
                stream_reverse: false,
                zset_use_scan: false,
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::RedisKeyValue(res) => {
            assert_eq!(res.key_type, RedisKeyType::Hash);
            assert_eq!(
                res.hash_entries.get("user").map(String::as_str),
                Some("alice")
            );
            let auth_val = res.hash_entries.get("auth").unwrap();
            assert!(!auth_val.contains(&synth_query_tok));
            assert!(auth_val.contains("[REDACTED]"));
        }
        other => panic!("expected RedisKeyValue, got {other:?}"),
    }

    // StreamDbDump: O(1)-RAM gzipped Binary chunks (`<= 256 KiB` each) + valid SHA-256 + gunzip check!
    let (stream_tx, mut stream_rx) = mpsc::channel(64);
    let dump_id = Uuid::new_v4();
    let stream_resp = disp_ro
        .handle_command_with_context(
            77,
            AgentCommand::StreamDbDump(Box::new(DbDumpPrepareRequest {
                dump_id,
                target: pg_target.clone(),
                credentials: pg_creds.clone(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(30),
            })),
            stream_tx,
            &streams,
        )
        .await;
    assert_eq!(stream_resp, AgentResponse::StreamOpened { stream_id: 77 });

    let mut compressed_stream = Vec::new();
    let mut binary_chunk_count = 0usize;
    let mut done_summary: Option<Value> = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(frame) = stream_rx.recv().await {
            if frame.kind == FrameKind::StreamData {
                let chunk = frame.decode_stream_chunk().unwrap();
                match chunk {
                    StreamOutputChunk::Binary { data_b64, .. } => {
                        let raw = B64.decode(data_b64.as_bytes()).unwrap();
                        assert!(raw.len() <= STREAM_BINARY_CHUNK_MAX_BYTES);
                        compressed_stream.extend_from_slice(&raw);
                        binary_chunk_count += 1;
                    }
                    StreamOutputChunk::Done {
                        exit_code,
                        summary_json,
                        ..
                    } => {
                        assert_eq!(exit_code, 0);
                        done_summary = summary_json;
                    }
                    StreamOutputChunk::Error { code, message, .. } => {
                        panic!("unexpected StreamDbDump error: {code:?} {message}");
                    }
                    _ => {}
                }
            }
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(binary_chunk_count >= 1);
    let summary = done_summary.expect("expected Done summary from StreamDbDump");
    assert_eq!(
        summary["sha256_hex"].as_str().unwrap(),
        sha256_hex(&compressed_stream)
    );
    let mut gunzipped = String::new();
    GzDecoder::new(compressed_stream.as_slice())
        .read_to_string(&mut gunzipped)
        .unwrap();
    assert!(gunzipped.contains("row-000000-payload"));
    assert!(gunzipped.contains("row-007999-payload"));

    // Phase B: AGENT_ALLOW_DB_MUTATIONS=true -> signal_session, chunked restore, and RedisMutateKey!
    let cfg_rw = test_agent_config(&[
        ("AGENT_ENABLE_DB_OPS", "true".to_owned()),
        ("AGENT_ALLOW_DB_MUTATIONS", "true".to_owned()),
        (
            "AGENT_DB_OPS_DUMP_DIR",
            dump_dir.to_string_lossy().into_owned(),
        ),
    ]);
    assert!(cfg_rw.db_ops.allow_mutations);
    let disp_rw = AgentDispatcher::from_config(&cfg_rw)
        .with_db_ops_overrides(
            Some(psql_bin),
            Some(pg_dump_bin),
            Some(redis_bin),
            None,
            None,
        )
        .with_db_ops_mutations_for_tests(true, None, Some(secret_overrides));

    // DbSignalSession
    match disp_rw
        .handle_command_with_context(
            8,
            AgentCommand::DbSignalSession(Box::new(DbSignalSessionRequest {
                target: pg_target.clone(),
                credentials: pg_creds.clone(),
                pid: 9123,
                signal: PgSessionSignalKind::Cancel,
            })),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbSessionSignaled(res) => {
            assert!(res.signaled);
            assert_eq!(res.pid, 9123);
        }
        other => panic!("expected DbSessionSignaled, got {other:?}"),
    }

    // RedisMutateKey (Set, Expire, Delete)
    for (act, val, ttl) in [
        (
            RedisMutateAction::Set,
            Some(SecretString::from("hello_val".to_owned())),
            Some(60),
        ),
        (RedisMutateAction::Expire, None, Some(120)),
        (RedisMutateAction::Delete, None, None),
    ] {
        match disp_rw
            .handle_command_with_context(
                9,
                AgentCommand::RedisMutateKey(Box::new(RedisMutateKeyRequest {
                    target: redis_target.clone(),
                    credentials: DbConnectionCredentials::default(),
                    key: "session:new".to_owned(),
                    action: act,
                    value: val,
                    ttl_secs: ttl,
                    field: None,
                    index: None,
                    count: None,
                    score: None,
                    stream_id: None,
                    stream_fields: None,
                })),
                tx.clone(),
                &streams,
            )
            .await
        {
            AgentResponse::RedisKeyMutated(res) => {
                assert!(res.applied);
                assert_eq!(res.action, act);
            }
            other => panic!("expected RedisKeyMutated for {act:?}, got {other:?}"),
        }
    }

    // DbRestore: reject invalid (non-gzip) payload on chunk 0 + clean up temp file!
    let bad_rid = Uuid::new_v4();
    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                10,
                AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                    restore_id: bad_rid,
                    target: pg_target.clone(),
                    credentials: pg_creds.clone(),
                    total_compressed_bytes: 16,
                    expected_sha256: None,
                })),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::DbRestoreStaged(_)
    ));
    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                11,
                AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                    restore_id: bad_rid,
                    offset: 0,
                    data_b64: B64.encode(b"NOT_GZIP_HEADER!"),
                }),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    assert!(
        !dump_dir
            .join(format!(".k8sagents-dbrestore-{bad_rid}.sql.gz"))
            .exists(),
        "invalid gzip restore staging file must be immediately unlinked"
    );

    // DbRestore valid multi-chunk upload -> commit -> verify restored SQL & unconditional temp unlink!
    let sql_payload =
        b"CREATE TABLE restored_ok (id int);\nINSERT INTO restored_ok VALUES (1),(2);\n";
    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(sql_payload).unwrap();
    let gz_bytes = gz_enc.finish().unwrap();
    let gz_sha = sha256_hex(&gz_bytes);
    let mid = gz_bytes.len() / 2;

    let rid = Uuid::new_v4();
    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                12,
                AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                    restore_id: rid,
                    target: pg_target.clone(),
                    credentials: pg_creds.clone(),
                    total_compressed_bytes: gz_bytes.len() as u64,
                    expected_sha256: Some(gz_sha.clone()),
                })),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::DbRestoreStaged(_)
    ));
    let staged_file = dump_dir.join(format!(".k8sagents-dbrestore-{rid}.sql.gz"));
    assert!(staged_file.exists());

    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                13,
                AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                    restore_id: rid,
                    offset: 0,
                    data_b64: B64.encode(&gz_bytes[..mid]),
                }),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::DbRestoreStaged(ref r) if r.bytes_received == mid as u64
    ));
    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                14,
                AgentCommand::DbRestoreChunk(DbRestoreChunkRequest {
                    restore_id: rid,
                    offset: mid as u64,
                    data_b64: B64.encode(&gz_bytes[mid..]),
                }),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::DbRestoreStaged(ref r) if r.bytes_received == gz_bytes.len() as u64
    ));

    match disp_rw
        .handle_command_with_context(
            15,
            AgentCommand::DbRestoreCommit(DbRestoreCommitRequest {
                restore_id: rid,
                expected_sha256: Some(gz_sha.clone()),
                timeout_secs: Some(60),
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::DbRestoreCommitted(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.sha256_hex, gz_sha);
            assert_eq!(res.bytes_decompressed, sql_payload.len() as u64);
        }
        other => panic!("expected DbRestoreCommitted, got {other:?}"),
    }
    assert_eq!(
        fs::read(&restore_capture).unwrap(),
        sql_payload,
        "psql stdin must receive exact decompressed SQL"
    );
    assert!(
        !staged_file.exists(),
        "staging restore temp file must be unconditionally deleted after commit"
    );

    // DbRestore bounded concurrency (<= 2) + DbRestoreAbort cleanup!
    let r1 = Uuid::new_v4();
    let r2 = Uuid::new_v4();
    let r3 = Uuid::new_v4();
    for id in [r1, r2] {
        assert!(matches!(
            disp_rw
                .handle_command_with_context(
                    16,
                    AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                        restore_id: id,
                        target: pg_target.clone(),
                        credentials: pg_creds.clone(),
                        total_compressed_bytes: 32,
                        expected_sha256: None,
                    })),
                    tx.clone(),
                    &streams,
                )
                .await,
            AgentResponse::DbRestoreStaged(_)
        ));
    }
    assert!(matches!(
        disp_rw
            .handle_command_with_context(
                17,
                AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
                    restore_id: r3,
                    target: pg_target,
                    credentials: pg_creds,
                    total_compressed_bytes: 32,
                    expected_sha256: None,
                })),
                tx.clone(),
                &streams,
            )
            .await,
        AgentResponse::Error {
            code: ErrorCode::RateLimited,
            ..
        }
    ));
    for id in [r1, r2] {
        assert!(matches!(
            disp_rw
                .handle_command_with_context(
                    18,
                    AgentCommand::DbRestoreAbort(DbRestoreAbortRequest { restore_id: id }),
                    tx.clone(),
                    &streams,
                )
                .await,
            AgentResponse::CommandOk { .. }
        ));
        assert!(
            !dump_dir
                .join(format!(".k8sagents-dbrestore-{id}.sql.gz"))
                .exists()
        );
    }
}
