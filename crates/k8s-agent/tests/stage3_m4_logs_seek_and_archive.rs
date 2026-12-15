#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, LogArchiveCodec, MAX_ARCHIVE_INFLATE_BYTES,
    NodeId, TunnelFrame, WorkspaceId, compress_log_archive_gzip, compress_log_archive_zstd_rle,
    decompress_log_archive_bounded, sha256_hex, validate_archive_object_key_for_node_with_prefix,
};
use futures_util::StreamExt;
use k8s_agent::config::{AgentConfig, MAX_LOG_SOURCES};
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::logs_query::binary_seek_until_probe_with_stats;
use k8s_agent::logs_watcher::LogTailWatcher;
use k8s_agent::tunnel_client::connect_once;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const VALID_WS: &str = "11111111-2222-4333-8444-555555555555";
const VALID_TOKEN: &str = "k8sa_11111111-2222-4333-8444-555555555555_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone)]
struct CapturedS3Put {
    path: String,
    authorization: String,
    amz_date: String,
    amz_sha256: String,
    body: Vec<u8>,
}

struct LoopbackS3Server {
    endpoint_url: String,
    puts: Arc<Mutex<Vec<CapturedS3Put>>>,
    shutdown: CancellationToken,
}

impl LoopbackS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let puts: Arc<Mutex<Vec<CapturedS3Put>>> = Arc::new(Mutex::new(Vec::new()));
        let shutdown = CancellationToken::new();

        let puts_srv = Arc::clone(&puts);
        let cancel_srv = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel_srv.cancelled() => break,
                    accept_res = listener.accept() => {
                        let Ok((mut sock, _)) = accept_res else { break; };
                        let puts_conn = Arc::clone(&puts_srv);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(64 * 1024);
                            let mut tmp = [0u8; 8192];
                            let header_end;
                            loop {
                                let Ok(n) = sock.read(&mut tmp).await else { return; };
                                if n == 0 { return; }
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = pos + 4;
                                    break;
                                }
                            }
                            let hdr_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                            let mut lines = hdr_text.split("\r\n");
                            let req_line = lines.next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("").to_owned();
                            let path = parts.next().unwrap_or("").to_owned();

                            let mut content_len: usize = 0;
                            let mut authorization = String::new();
                            let mut amz_date = String::new();
                            let mut amz_sha256 = String::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    let kl = k.trim().to_ascii_lowercase();
                                    let vt = v.trim();
                                    match kl.as_str() {
                                        "content-length" => {
                                            content_len = vt.parse::<usize>().unwrap_or(0);
                                        }
                                        "authorization" => authorization = vt.to_owned(),
                                        "x-amz-date" => amz_date = vt.to_owned(),
                                        "x-amz-content-sha256" => amz_sha256 = vt.to_owned(),
                                        _ => {}
                                    }
                                }
                            }

                            while buf.len() < header_end + content_len {
                                let Ok(n) = sock.read(&mut tmp).await else { return; };
                                if n == 0 { break; }
                                buf.extend_from_slice(&tmp[..n]);
                            }
                            let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
                            if method == "PUT" {
                                assert!(
                                    authorization.starts_with("AWS4-HMAC-SHA256 "),
                                    "missing SigV4 Authorization header: {authorization}"
                                );
                                assert!(!amz_date.is_empty(), "missing x-amz-date");
                                assert_eq!(amz_sha256, sha256_hex(&body), "x-amz-content-sha256 mismatch");
                                puts_conn.lock().unwrap().push(CapturedS3Put {
                                    path,
                                    authorization,
                                    amz_date,
                                    amz_sha256,
                                    body,
                                });
                            }
                            let resp = "HTTP/1.1 200 OK\r\nETag: \"deadbeef\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            endpoint_url: format!("http://{addr}"),
            puts,
            shutdown,
        }
    }
}

impl Drop for LoopbackS3Server {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_sparse_file_with_blocks(path: &Path, total_len: u64, blocks: &[(u64, &[u8])]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .unwrap();

    #[cfg(windows)]
    {
        let status = std::process::Command::new("fsutil")
            .args(["sparse", "setflag", &path.to_string_lossy()])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "fsutil sparse setflag must succeed on NTFS"
        );
    }

    file.set_len(total_len).unwrap();
    for &(offset, data) in blocks {
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(data).unwrap();
    }
    file.flush().unwrap();
}

#[tokio::test]
async fn class1_50gib_sparse_binary_seek_histogram_and_path_jail() {
    const GIB: u64 = 1024 * 1024 * 1024;
    const SIZE_50_GIB: u64 = 50 * GIB;

    let base = temp_test_dir("m4b_class1_50gb");
    let log_root = base.join("logs");
    let outside_dir = base.join("outside");
    fs::create_dir_all(&log_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let sparse_path = log_root.join("huge.log");
    let b0 = concat!(
        "2026-12-01T00:00:01Z INFO boot start at 0\n",
        "2026-12-01T00:00:02Z INFO boot init at 0\n",
    );
    let b12 = concat!(
        "2026-12-01T04:00:01Z INFO block12 line 1\n",
        "2026-12-01T04:00:02Z WARN block12 line 2\n",
    );
    let b25 = concat!(
        "2026-12-01T08:00:01Z INFO block25 pre-window\n",
        "2026-12-01T08:00:02Z INFO block25 second line\n",
        "2026-12-01T08:00:03Z WARN block25 target-a\n",
        "2026-12-01T08:00:05Z ERROR block25 target-b needle-50gb\n",
        "2026-12-01T08:00:07Z INFO block25 target-c\n",
        "2026-12-01T08:00:09Z ERROR block25 post-until\n",
        "2026-12-01T08:00:10Z INFO block25 tail\n",
    );
    let b37 = concat!(
        "2026-12-01T12:00:01Z INFO block37 line 1\n",
        "2026-12-01T12:00:02Z ERROR block37 line 2\n",
    );
    let b50 = concat!(
        "2026-12-01T16:00:01Z INFO block50 tail 1\n",
        "2026-12-01T16:00:02Z INFO block50 tail 2\n",
    );

    create_sparse_file_with_blocks(
        &sparse_path,
        SIZE_50_GIB,
        &[
            (0, b0.as_bytes()),
            (12 * GIB, b12.as_bytes()),
            (25 * GIB, b25.as_bytes()),
            (37 * GIB, b37.as_bytes()),
            (SIZE_50_GIB - 64 * 1024, b50.as_bytes()),
        ],
    );
    assert_eq!(fs::metadata(&sparse_path).unwrap().len(), SIZE_50_GIB);

    let since: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 12, 1, 8, 0, 3).unwrap();
    let until: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 12, 1, 8, 0, 8).unwrap();

    // Verify bounded <= 48 seek probes directly
    let mut check_f = fs::File::open(&sparse_path).unwrap();
    let (scan_end, seeks) =
        binary_seek_until_probe_with_stats(&mut check_f, SIZE_50_GIB, until).unwrap();
    assert!(
        seeks <= 48,
        "binary seek used {seeks} probes, expected <= 48"
    );
    assert!(
        (25 * GIB..26 * GIB).contains(&scan_end),
        "scan_end {scan_end} did not converge near 25 GiB"
    );

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-50gb-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
        (
            "AGENT_LOG_PATHS",
            &format!("huge={}", sparse_path.display()),
        ),
    ])
    .unwrap();
    let sources = cfg.try_resolve_log_sources().unwrap();
    assert_eq!(sources.len(), 1);
    let dispatcher =
        AgentDispatcher::try_from_config(&cfg, Arc::new(AgentTelemetryState::new()), sources)
            .unwrap();

    let (out_tx, _out_rx) = mpsc::channel(8);
    let t0 = Instant::now();
    let resp = dispatcher
        .handle_command(
            1,
            AgentCommand::QueryLogs {
                source: Some("huge".to_owned()),
                query: None,
                limit: 50,
                since: Some(since),
                until: Some(until),
                include_rotated: false,
            },
            out_tx.clone(),
        )
        .await;
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "50 GiB QueryLogs took {:?}, expected < 500ms",
        elapsed
    );

    match resp {
        AgentResponse::LogQueryResult { items, .. } => {
            let lines: Vec<&str> = items.iter().map(|i| i.line.as_str()).collect();
            assert_eq!(
                lines.len(),
                3,
                "expected 3 lines in [08:00:03..08:00:08], got {lines:?}"
            );
            assert!(lines[0].contains("target-a"));
            assert!(lines[1].contains("needle-50gb"));
            assert!(lines[2].contains("target-c"));
        }
        other => panic!("expected LogQueryResult, got {other:?}"),
    }

    // Also verify QueryLogHistogram respects since..until at 25 GiB
    let hist_resp = dispatcher
        .handle_command(
            2,
            AgentCommand::QueryLogHistogram {
                source: Some("huge".to_owned()),
                query: None,
                window_secs: 60,
                bucket_secs: 60,
                since: Some(since),
                until: Some(until),
                include_rotated: false,
            },
            out_tx,
        )
        .await;
    match hist_resp {
        AgentResponse::LogHistogramResult { buckets } => {
            let errs: u64 = buckets.iter().map(|b| b.error_count).sum();
            let warns: u64 = buckets.iter().map(|b| b.warn_count).sum();
            let infos: u64 = buckets.iter().map(|b| b.info_count).sum();
            assert_eq!((errs, warns, infos), (1, 1, 1), "buckets={buckets:?}");
        }
        other => panic!("expected LogHistogramResult, got {other:?}"),
    }

    // Path jail escape rejections: explicit outside file & escaping symlink (when OS permits symlink)
    let outside_secret = outside_dir.join("etc_shadow.log");
    fs::write(&outside_secret, "2026-12-01T00:00:00Z ERROR secret\n").unwrap();
    let esc_cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-50gb-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
        ("AGENT_LOG_PATHS", &outside_secret.to_string_lossy()),
    ])
    .unwrap();
    assert!(esc_cfg.try_resolve_log_sources().is_err());
    assert!(esc_cfg.resolve_log_sources().is_empty());

    let symlink_path = log_root.join("escape.log");
    let sym_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_secret, &symlink_path).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&outside_secret, &symlink_path).is_ok()
        }
    };
    if sym_created {
        let sym_cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", VALID_TOKEN),
            ("AGENT_HOSTNAME", "edge-50gb-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
            ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
            ("AGENT_LOG_PATHS", &symlink_path.to_string_lossy()),
        ])
        .unwrap();
        assert!(sym_cfg.try_resolve_log_sources().is_err());
    }

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn class2_rotated_gz_zst_stream_redaction_list_sources_and_bomb_abort() {
    let base = temp_test_dir("m4b_class2_rot");
    let log_root = base.join("logs");
    fs::create_dir_all(&log_root).unwrap();

    let active = log_root.join("app.log");
    fs::write(&active, "2026-12-01T10:03:00Z INFO active request ok\n").unwrap();

    let gz_path = log_root.join("app.log.1.gz");
    let gz_bytes = compress_log_archive_gzip(
        b"2026-12-01T10:01:00Z WARN rotated gz line\n2026-12-01T10:01:30Z ERROR gz err\n",
    )
    .unwrap();
    fs::write(&gz_path, &gz_bytes).unwrap();

    let zst_path = log_root.join("app.log.2.zst");
    let zst_raw = concat!(
        "2026-12-01T10:02:00Z INFO auth header Authorization: Bearer super-secret-jwt-999\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEAtestmultilinepemsecretlineone\n",
        "MIIEowIBAAKCAQEAtestmultilinepemsecretlinetwo\n",
        "-----END RSA PRIVATE KEY-----\n",
        "2026-12-01T10:02:10Z ERROR after pem failure\n",
    );
    let zst_bytes = compress_log_archive_zstd_rle(zst_raw.as_bytes()).unwrap();
    fs::write(&zst_path, &zst_bytes).unwrap();

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-rot-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
        ("AGENT_LOG_PATHS", &format!("app={}", active.display())),
    ])
    .unwrap();
    assert_eq!(MAX_LOG_SOURCES, 64);

    let sources = cfg.try_resolve_log_sources().unwrap();
    let dispatcher =
        AgentDispatcher::try_from_config(&cfg, Arc::new(AgentTelemetryState::new()), sources)
            .unwrap();

    let (out_tx, _out_rx) = mpsc::channel(8);

    // 1. ListLogSources reports active bytes + 2 rotated segments + rotated bytes
    let list_resp = dispatcher
        .handle_command(1, AgentCommand::ListLogSources, out_tx.clone())
        .await;
    match list_resp {
        AgentResponse::LogSources { sources } => {
            assert_eq!(sources.len(), 1);
            assert_eq!(sources[0].rotated_segments, 2);
            assert!(sources[0].active_bytes > 0);
            assert_eq!(
                sources[0].rotated_bytes,
                (gz_bytes.len() + zst_bytes.len()) as u64
            );
        }
        other => panic!("expected LogSources, got {other:?}"),
    }

    // 2. include_rotated = false sees only active file
    let active_only = dispatcher
        .handle_command(
            2,
            AgentCommand::QueryLogs {
                source: Some("app".to_owned()),
                query: None,
                limit: 50,
                since: None,
                until: None,
                include_rotated: false,
            },
            out_tx.clone(),
        )
        .await;
    match active_only {
        AgentResponse::LogQueryResult { items, .. } => {
            assert_eq!(items.len(), 1);
            assert!(items[0].line.contains("active request ok"));
        }
        other => panic!("expected LogQueryResult, got {other:?}"),
    }

    // 3. include_rotated = true streams .gz & .zst with redaction
    let with_rot = dispatcher
        .handle_command(
            3,
            AgentCommand::QueryLogs {
                source: Some("app".to_owned()),
                query: None,
                limit: 50,
                since: None,
                until: None,
                include_rotated: true,
            },
            out_tx.clone(),
        )
        .await;
    match with_rot {
        AgentResponse::LogQueryResult { items, .. } => {
            let joined = items
                .iter()
                .map(|it| it.line.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                joined.contains("rotated gz line"),
                "missing gz line: {joined}"
            );
            assert!(
                joined.contains("after pem failure"),
                "missing zst line: {joined}"
            );
            assert!(
                joined.contains("active request ok"),
                "missing active line: {joined}"
            );
            assert!(
                joined.contains("[REDACTED]"),
                "missing [REDACTED]: {joined}"
            );
            assert!(!joined.contains("super-secret-jwt-999"), "Bearer leaked!");
            assert!(
                !joined.contains("testmultilinepemsecretlineone"),
                "PEM body leaked!"
            );
        }
        other => panic!("expected LogQueryResult, got {other:?}"),
    }

    // 4. Gzip decompression bomb (> 32 MiB) MUST abort fail-closed!
    let bomb_path = log_root.join("app.log.3.gz");
    let bomb_raw = vec![b'x'; 34 * 1024 * 1024];
    let bomb_gz = compress_log_archive_gzip(&bomb_raw).unwrap();
    fs::write(&bomb_path, &bomb_gz).unwrap();

    let bomb_resp = dispatcher
        .handle_command(
            4,
            AgentCommand::QueryLogs {
                source: Some("app".to_owned()),
                query: None,
                limit: 50,
                since: None,
                until: None,
                include_rotated: true,
            },
            out_tx,
        )
        .await;
    match bomb_resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InvalidInput, "msg={message}");
        }
        other => panic!("expected fail-closed Error on >32 MiB bomb, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn class3_s3_cold_archive_shipper_redaction_chunking_idempotency_and_ws_headers() {
    let base = temp_test_dir("m4b_class3_ship");
    let log_root = base.join("logs");
    fs::create_dir_all(&log_root).unwrap();

    let active = log_root.join("svc.log");
    fs::write(&active, "2026-12-01T11:10:00Z INFO active still open\n").unwrap();

    // Closed rotated .1 plain file containing secrets
    let rot1 = log_root.join("svc.log.1");
    let rot1_txt = concat!(
        "2026-12-01T11:00:01Z INFO token Bearer secret-bearer-alpha\n",
        "-----BEGIN PRIVATE KEY-----\n",
        "AAAASECRETBASE64KEYBODYLINEONE\n",
        "AAAASECRETBASE64KEYBODYLINETWO\n",
        "-----END PRIVATE KEY-----\n",
        "2026-12-01T11:00:05Z WARN after private key\n",
    );
    fs::write(&rot1, rot1_txt).unwrap();

    // Closed rotated .2.gz expanding to ~17.5 MiB (> 16 MiB MAX_ARCHIVE_INFLATE_BYTES -> must split into 2 line-boundary chunks!)
    let rot2_gz = log_root.join("svc.log.2.gz");
    let line = "2026-12-01T11:01:00Z INFO chunking padding line with 120 bytes of steady diagnostic payload for deterministic 17mib size\n";
    let needed_lines = (17 * 1024 * 1024) / line.len() + 5000;
    let mut big_plain = String::with_capacity(needed_lines * line.len());
    for _ in 0..needed_lines {
        big_plain.push_str(line);
    }
    assert!(big_plain.len() > MAX_ARCHIVE_INFLATE_BYTES);
    let rot2_gz_bytes = compress_log_archive_gzip(big_plain.as_bytes()).unwrap();
    drop(big_plain);
    fs::write(&rot2_gz, &rot2_gz_bytes).unwrap();

    let s3_server = LoopbackS3Server::start().await;

    // Spin up minimal loopback WebSocket server emitting x-node-id & x-workspace-id headers on 101 upgrade
    let ws_id: WorkspaceId = VALID_WS.parse().unwrap();
    let expected_node_id = NodeId::new_v4();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let received_bg_frames: Arc<Mutex<Vec<TunnelFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let bg_frames_srv = Arc::clone(&received_bg_frames);
    let ws_shutdown = CancellationToken::new();
    let ws_cancel_srv = ws_shutdown.clone();
    let nid_hdr = expected_node_id.to_string();
    let wid_hdr = ws_id.to_string();

    #[allow(clippy::result_large_err)]
    async fn serve_ws_once(
        ws_listener: TcpListener,
        nid: String,
        wid: String,
        bg_frames_srv: Arc<Mutex<Vec<TunnelFrame>>>,
        ws_cancel_srv: CancellationToken,
    ) {
        let Ok((stream, _)) = ws_listener.accept().await else {
            return;
        };
        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            move |_req: &Request, mut resp: Response| {
                resp.headers_mut().insert("x-node-id", nid.parse().unwrap());
                resp.headers_mut()
                    .insert("x-workspace-id", wid.parse().unwrap());
                Ok(resp)
            },
        )
        .await
        .unwrap();
        let (mut _tx, mut rx) = ws.split();
        loop {
            tokio::select! {
                () = ws_cancel_srv.cancelled() => break,
                msg = rx.next() => match msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Ok(frame) = TunnelFrame::decode(&bytes)
                            && frame.kind == FrameKind::LogArchiveManifest
                        {
                            bg_frames_srv.lock().unwrap().push(frame);
                        }
                    }
                    Some(Ok(_)) => {}
                    _ => break,
                }
            }
        }
    }

    let ws_task = tokio::spawn(serve_ws_once(
        ws_listener,
        nid_hdr,
        wid_hdr,
        bg_frames_srv,
        ws_cancel_srv,
    ));

    let ws_url = format!("ws://{ws_addr}/api/v1/agents/tunnel");
    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", ws_url.as_str()),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-ship-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
        ("AGENT_LOG_PATHS", &format!("svc={}", active.display())),
        (
            "AGENT_LOG_ARCHIVE_S3_URI",
            "s3://cold-logs-bucket/prod/edge",
        ),
        ("AGENT_LOG_ARCHIVE_REGION", "us-east-1"),
        (
            "AGENT_LOG_ARCHIVE_ENDPOINT_URL",
            s3_server.endpoint_url.as_str(),
        ),
        ("AWS_REGION", "us-east-1"),
        ("AWS_ACCESS_KEY_ID", "test-access-key"),
        ("AWS_SECRET_ACCESS_KEY", "test-secret-key"),
    ])
    .unwrap();

    let sources = cfg.try_resolve_log_sources().unwrap();
    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(
        AgentDispatcher::try_from_config(&cfg, Arc::clone(&telemetry), sources)
            .unwrap()
            .with_archive_interval(Duration::from_millis(80)),
    );

    let (out_tx, _out_rx) = mpsc::channel(8);

    // 1. Fail-closed BEFORE node_id is known
    let pre_err = dispatcher
        .handle_command(
            1,
            AgentCommand::ShipLogArchives {
                s3_uri: "s3://cold-logs-bucket/prod/edge".to_owned(),
            },
            out_tx.clone(),
        )
        .await;
    match pre_err {
        AgentResponse::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidInput),
        other => panic!("expected fail-closed InvalidInput when node_id missing, got {other:?}"),
    }
    assert_eq!(s3_server.puts.lock().unwrap().len(), 0);

    // 2. Connect tunnel -> x-node-id & x-workspace-id populate identity AND periodic background shipper emits FrameKind::LogArchiveManifest = 9
    let client_cancel = CancellationToken::new();
    let cfg_c = cfg.clone();
    let tel_c = Arc::clone(&telemetry);
    let disp_c = Arc::clone(&dispatcher);
    let tc_cfg = cfg.tunnel_config;
    let c_cancel = client_cancel.clone();
    let tunnel_handle = tokio::spawn(async move {
        let _ = connect_once(&cfg_c, tel_c, disp_c, tc_cfg, c_cancel).await;
    });

    // Wait up to 15s for tunnel handshake + periodic background manifest frames (>= 3 chunks)
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if dispatcher.node_identity().1 == Some(expected_node_id)
            && received_bg_frames.lock().unwrap().len() >= 3
        {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for tunnel identity {:?}, bg_frames={}, puts={}",
            dispatcher.node_identity(),
            received_bg_frames.lock().unwrap().len(),
            s3_server.puts.lock().unwrap().len(),
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    assert_eq!(dispatcher.node_identity(), (ws_id, Some(expected_node_id)));

    // Verify captured background FrameKind::LogArchiveManifest frames & S3 PUTs
    let bg_frames = received_bg_frames.lock().unwrap().clone();
    assert!(
        bg_frames.len() >= 3,
        "expected >=3 manifests (1 from svc.log.1 + 2 chunks from 17.5MiB svc.log.2.gz), got {}",
        bg_frames.len()
    );
    for frame in &bg_frames {
        let manifest = frame.decode_log_archive_manifest().unwrap();
        manifest.validate().unwrap();
        validate_archive_object_key_for_node_with_prefix(
            ws_id,
            expected_node_id,
            "prod/edge",
            &manifest.object_key,
        )
        .unwrap();
        assert_eq!(manifest.codec, LogArchiveCodec::Gzip);
        assert!(manifest.raw_bytes <= MAX_ARCHIVE_INFLATE_BYTES as u64);
    }

    let puts = s3_server.puts.lock().unwrap().clone();
    assert_eq!(puts.len(), bg_frames.len());
    for (idx, put) in puts.iter().enumerate() {
        let expected_key = bg_frames[idx]
            .decode_log_archive_manifest()
            .unwrap()
            .object_key;
        assert_eq!(put.path, format!("/cold-logs-bucket/{expected_key}"));
        assert!(put.authorization.starts_with("AWS4-HMAC-SHA256 "));
        assert!(!put.amz_date.is_empty());
        let manifest = bg_frames[idx].decode_log_archive_manifest().unwrap();
        assert_eq!(put.amz_sha256, manifest.sha256_hex);
        assert_eq!(sha256_hex(&put.body), manifest.sha256_hex);
        let inflated = decompress_log_archive_bounded(
            &put.body,
            LogArchiveCodec::Gzip,
            MAX_ARCHIVE_INFLATE_BYTES,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&inflated);
        assert!(
            !text.contains("secret-bearer-alpha"),
            "Bearer secret must be scrubbed before upload!"
        );
        assert!(
            !text.contains("AAAASECRETBASE64KEYBODYLINEONE"),
            "PEM body must be scrubbed before upload!"
        );
    }
    let rot1_has_redacted = puts.iter().any(|p| {
        let raw = decompress_log_archive_bounded(
            &p.body,
            LogArchiveCodec::Gzip,
            MAX_ARCHIVE_INFLATE_BYTES,
        )
        .unwrap();
        let s = String::from_utf8_lossy(&raw);
        s.contains("[REDACTED]") && s.contains("after private key")
    });
    assert!(rot1_has_redacted, "expected redacted lines from svc.log.1");

    // 3. Explicit ShipLogArchives immediately after must be 100% idempotent (0 new S3 PUTs!)
    let puts_before = s3_server.puts.lock().unwrap().len();
    let idem_resp = dispatcher
        .handle_command(
            2,
            AgentCommand::ShipLogArchives {
                s3_uri: "s3://cold-logs-bucket/prod/edge".to_owned(),
            },
            out_tx.clone(),
        )
        .await;
    match idem_resp {
        AgentResponse::LogArchivesShipped { manifests } => {
            assert!(
                manifests.is_empty(),
                "repeat ShipLogArchives should skip already shipped segments, got {manifests:?}"
            );
        }
        other => panic!("expected LogArchivesShipped, got {other:?}"),
    }
    assert_eq!(s3_server.puts.lock().unwrap().len(), puts_before);

    // 4. Add one new closed rotated .zst segment and confirm explicit ShipLogArchives ships ONLY the new segment
    let rot3_zst = log_root.join("svc.log.3.zst");
    let zst_payload = compress_log_archive_zstd_rle(
        b"2026-12-01T11:05:00Z ERROR new rotated zst with Bearer tok-xyz\n",
    )
    .unwrap();
    fs::write(&rot3_zst, zst_payload).unwrap();

    let new_resp = dispatcher
        .handle_command(
            3,
            AgentCommand::ShipLogArchives {
                s3_uri: "s3://cold-logs-bucket/prod/edge".to_owned(),
            },
            out_tx,
        )
        .await;
    match new_resp {
        AgentResponse::LogArchivesShipped { manifests } => {
            assert_eq!(manifests.len(), 1);
            manifests[0].validate().unwrap();
            assert_eq!(manifests[0].source, "svc");
        }
        other => panic!("expected LogArchivesShipped, got {other:?}"),
    }
    assert_eq!(s3_server.puts.lock().unwrap().len(), puts_before + 1);

    client_cancel.cancel();
    ws_shutdown.cancel();
    let _ = tunnel_handle.await;
    let _ = ws_task.await;
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn class4_post_startup_symlink_and_junction_escape_rejected_everywhere() {
    let base = temp_test_dir("m4b_class4_post_startup_jail");
    let log_root = base.join("allowed_logs");
    let outside_dir = base.join("outside");
    fs::create_dir_all(&log_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let outside_secret = outside_dir.join("secret.log");
    fs::write(
        &outside_secret,
        "2026-12-01T12:00:00Z ERROR TOP_SECRET_LEAK_TOKEN_999\n",
    )
    .unwrap();

    let late_mount = log_root.join("mount");
    let late_file = late_mount.join("secret.log");

    // 1. Configure and start BEFORE `mount` exists inside `log_root`
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-toctou-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_LOG_ROOTS", &log_root.to_string_lossy()),
        ("AGENT_LOG_PATHS", &format!("late={}", late_file.display())),
    ])
    .unwrap();
    let sources = cfg.try_resolve_log_sources().unwrap();
    assert_eq!(sources.len(), 1);

    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(
        AgentDispatcher::try_from_config(&cfg, Arc::clone(&telemetry), sources.clone()).unwrap(),
    );
    let mut watcher =
        LogTailWatcher::new_jailed("edge-toctou-01", sources, Arc::from([log_root.clone()]))
            .unwrap();

    // 2. AFTER startup, create directory symlink / NTFS junction `log_root/mount -> outside_dir`
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_dir, &late_mount).unwrap();
    }
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &late_mount.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must create NTFS junction");
    }

    // 3. Re-validation on every open MUST block QueryLogs, QueryLogHistogram, AND LogTailWatcher
    let (out_tx, _out_rx) = mpsc::channel(8);
    let q_resp = dispatcher
        .handle_command(
            1,
            AgentCommand::QueryLogs {
                source: Some("late".to_owned()),
                query: None,
                limit: 50,
                since: None,
                until: None,
                include_rotated: true,
            },
            out_tx.clone(),
        )
        .await;
    match q_resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden, "msg={message}");
            assert!(!message.contains("TOP_SECRET_LEAK_TOKEN_999"));
        }
        other => panic!("QueryLogs must fail closed with Forbidden, got {other:?}"),
    }

    let h_resp = dispatcher
        .handle_command(
            2,
            AgentCommand::QueryLogHistogram {
                source: Some("late".to_owned()),
                query: None,
                window_secs: 300,
                bucket_secs: 60,
                since: None,
                until: None,
                include_rotated: true,
            },
            out_tx,
        )
        .await;
    match h_resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden, "msg={message}");
            assert!(!message.contains("TOP_SECRET_LEAK_TOKEN_999"));
        }
        other => panic!("QueryLogHistogram must fail closed with Forbidden, got {other:?}"),
    }

    let mut tailed = Vec::new();
    let poll_res = watcher.poll_lines(&mut tailed);
    assert!(
        poll_res.is_err(),
        "LogTailWatcher::poll_lines must fail closed on post-startup escape"
    );
    assert!(
        tailed.is_empty(),
        "zero outside lines may leak into tailed slab: {tailed:?}"
    );

    // 4. Also assert mismatched x-workspace-id is ignored cleanly by dispatcher
    let wrong_ws = WorkspaceId::new_v4();
    let bogus_node = NodeId::new_v4();
    assert!(dispatcher.set_node_identity(wrong_ws, bogus_node).is_err());
    assert_eq!(dispatcher.node_identity().1, None);
    assert_ne!(dispatcher.node_identity().0, wrong_ws);

    #[cfg(windows)]
    let _ = fs::remove_dir(&late_mount);
    let _ = fs::remove_dir_all(&base);
}
