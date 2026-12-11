#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AbortHostFileWriteRequest, AgentCommand, AgentResponse, AppendHostFileChunkRequest,
    BeginHostFileWriteRequest, CommitHostFileWriteRequest, CreateHostDirRequest,
    DeleteHostPathRequest, ErrorCode, FrameKind, HOST_FILE_CHUNK_BYTES, HostFileEntryKind,
    ListHostDirRequest, MAX_CONCURRENT_FILE_SESSIONS, MAX_HOST_DIR_ENTRIES,
    MAX_HOST_FILE_TRANSFER_BYTES, MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_STREAM_BYTES,
    MAX_TUNNEL_FRAME_BYTES, ReadHostFileChunkRequest, RpcResponse, RunHostScriptRequest,
    ScriptShellKind, ScriptTargetStatus, TunnelFrame, WorkspaceId, WriteHostFileRequest,
};
use futures_util::StreamExt;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::connect_once;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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
        #[cfg(windows)]
        {
            // Clean up any NTFS directory junction inside temp tree before remove_dir_all.
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(meta) = fs::symlink_metadata(&p) {
                        use std::os::windows::fs::MetadataExt;
                        if (meta.file_attributes() & 0x0400) != 0 {
                            let _ = fs::remove_dir(&p);
                        }
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_agent_token() -> String {
    let ws = WorkspaceId::new_v4();
    format!("{}_{ws}_{}", concat!("k8s", "a"), "a1b2c3d4e5f6".repeat(4))
}

fn build_config_with_token(token: &str, extra: &[(&str, String)]) -> AgentConfig {
    let mut vars: Vec<(String, String)> = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "ws://127.0.0.1:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token.to_owned()),
        ("AGENT_HOSTNAME".to_owned(), "edge-stage5-m1".to_owned()),
    ];
    for (k, v) in extra {
        vars.push(((*k).to_owned(), v.clone()));
    }
    AgentConfig::from_vars(vars).unwrap()
}

fn build_config(extra: &[(&str, String)]) -> AgentConfig {
    let token = synthetic_agent_token();
    build_config_with_token(&token, extra)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn count_tmp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".k8sagents-tmp-")
        })
        .count()
}

#[tokio::test]
async fn class1_host_files_list_read_write_backup_mkdir_delete_and_no_redaction() {
    let tmp = TempDirGuard::new("s5m1_files_c1");
    let root = tmp.path();
    let subdir = root.join("alpha_dir");
    fs::create_dir_all(&subdir).unwrap();

    // Config file containing a secret-looking assignment MUST NOT be redacted by ReadHostFileChunk.
    let raw_secret_line = format!(
        "db_{}={}\n",
        concat!("pass", "word"),
        concat!("CfgKeep", "Verbatim42!")
    );
    let conf_path = root.join("beta.conf");
    fs::write(&conf_path, raw_secret_line.as_bytes()).unwrap();

    let bin_path = root.join("blob.bin");
    fs::write(&bin_path, [0x00_u8, 0x01, 0x7f, 0xff, 0x00]).unwrap();

    // Internal scratch temp file must be hidden from ListHostDir.
    fs::write(root.join(".k8sagents-tmp-orphan"), b"scratch").unwrap();

    let cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    assert!(cfg.host_files.is_enabled());
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // 1. ListHostDir: dirs-first, metadata populated, scratch file hidden.
    let list_resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::ListHostDir(ListHostDirRequest {
                path: root.to_string_lossy().into_owned(),
            }),
            tx.clone(),
            &streams,
        )
        .await;
    let listing = match list_resp {
        AgentResponse::HostDirListing(l) => l,
        other => panic!("expected HostDirListing, got {other:?}"),
    };
    assert!(!listing.truncated);
    assert_eq!(listing.entries.len(), 3);
    assert_eq!(listing.entries[0].name, "alpha_dir");
    assert_eq!(listing.entries[0].kind, HostFileEntryKind::Dir);
    assert_eq!(listing.entries[1].name, "beta.conf");
    assert_eq!(listing.entries[1].kind, HostFileEntryKind::File);
    assert_eq!(listing.entries[1].size_bytes, raw_secret_line.len() as u64);
    assert!(!listing.entries[1].mode_octal.is_empty());
    assert!(listing.entries[1].modified_at.is_some());
    assert_eq!(listing.entries[2].name, "blob.bin");
    assert!(
        listing
            .entries
            .iter()
            .all(|e| !e.name.starts_with(".k8sagents-tmp-"))
    );

    // 2. ReadHostFileChunk: paginated read + verbatim (non-redacted) config fidelity + sha256.
    let first_chunk = match disp
        .handle_command_with_context(
            0,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: conf_path.to_string_lossy().into_owned(),
                offset: 0,
                length: 6,
                from_end: false,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => c,
        other => panic!("expected HostFileChunk, got {other:?}"),
    };
    assert!(!first_chunk.eof);
    assert!(!first_chunk.is_binary);
    assert_eq!(first_chunk.bytes_read, 6);
    assert_eq!(first_chunk.total_size, raw_secret_line.len() as u64);
    assert_eq!(first_chunk.sha256, sha256_hex(raw_secret_line.as_bytes()));

    let rest_chunk = match disp
        .handle_command_with_context(
            0,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: conf_path.to_string_lossy().into_owned(),
                offset: 6,
                length: 1024,
                from_end: false,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => c,
        other => panic!("expected HostFileChunk, got {other:?}"),
    };
    assert!(rest_chunk.eof);
    let mut reconstructed = B64.decode(&first_chunk.data_b64).unwrap();
    reconstructed.extend_from_slice(&B64.decode(&rest_chunk.data_b64).unwrap());
    assert_eq!(String::from_utf8(reconstructed).unwrap(), raw_secret_line);

    // Binary file detection
    let bin_chunk = match disp
        .handle_command_with_context(
            0,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: bin_path.to_string_lossy().into_owned(),
                offset: 0,
                length: 64,
                from_end: false,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileChunk(c) => c,
        other => panic!("expected HostFileChunk, got {other:?}"),
    };
    assert!(bin_chunk.is_binary);
    assert!(bin_chunk.eof);

    // 3. Single-RPC WriteHostFile with CAS expected_sha256 + create_backup=true.
    let updated_content = b"server_port=8443\n";
    let write_resp = match disp
        .handle_command_with_context(
            0,
            AgentCommand::WriteHostFile(WriteHostFileRequest {
                path: conf_path.to_string_lossy().into_owned(),
                content_b64: B64.encode(updated_content),
                expected_sha256: Some(first_chunk.sha256.clone()),
                create_backup: true,
                mode: Some(0o640),
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileWritten(r) => r,
        other => panic!("expected HostFileWritten, got {other:?}"),
    };
    assert_eq!(write_resp.bytes_written, updated_content.len() as u64);
    assert_eq!(write_resp.sha256, sha256_hex(updated_content));
    let bak_path = PathBuf::from(write_resp.backup_path.expect("backup_path expected"));
    assert_eq!(fs::read(&conf_path).unwrap(), updated_content);
    assert_eq!(fs::read(&bak_path).unwrap(), raw_secret_line.as_bytes());
    // Only the pre-seeded .k8sagents-tmp-orphan remains; our write left zero new temp files.
    assert_eq!(count_tmp_files(root), 1);

    // 4. CreateHostDir + conflict on duplicate + DeleteHostPath (file, non-empty dir guard, recursive).
    let created_dir = root.join("new_sub");
    let mkdir_ok = disp
        .handle_command_with_context(
            0,
            AgentCommand::CreateHostDir(CreateHostDirRequest {
                path: created_dir.to_string_lossy().into_owned(),
                mode: Some(0o750),
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(mkdir_ok, AgentResponse::CommandOk { .. }));
    assert!(created_dir.is_dir());

    let mkdir_dup = disp
        .handle_command_with_context(
            0,
            AgentCommand::CreateHostDir(CreateHostDirRequest {
                path: created_dir.to_string_lossy().into_owned(),
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        mkdir_dup,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));

    let nested_file = created_dir.join("child.txt");
    fs::write(&nested_file, b"keep").unwrap();

    // Non-empty directory with recursive=false MUST fail cleanly without deleting.
    let del_nonempty = disp
        .handle_command_with_context(
            0,
            AgentCommand::DeleteHostPath(DeleteHostPathRequest {
                path: created_dir.to_string_lossy().into_owned(),
                recursive: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        del_nonempty,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert!(nested_file.exists());

    // Delete single file cleanly.
    let del_file = disp
        .handle_command_with_context(
            0,
            AgentCommand::DeleteHostPath(DeleteHostPathRequest {
                path: nested_file.to_string_lossy().into_owned(),
                recursive: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(del_file, AgentResponse::CommandOk { .. }));
    assert!(!nested_file.exists());

    // Recreate child and delete recursively.
    fs::write(&nested_file, b"gone").unwrap();
    let del_rec = disp
        .handle_command_with_context(
            0,
            AgentCommand::DeleteHostPath(DeleteHostPathRequest {
                path: created_dir.to_string_lossy().into_owned(),
                recursive: true,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(del_rec, AgentResponse::CommandOk { .. }));
    assert!(!created_dir.exists());
}

#[tokio::test]
async fn class1_staged_multi_chunk_upload_over_512kib_with_backup_and_sha256() {
    let tmp = TempDirGuard::new("s5m1_staged_c1");
    let root = tmp.path();
    let target = root.join("large_bundle.bin");
    let old_bytes = b"old-bundle-v1";
    fs::write(&target, old_bytes).unwrap();
    let old_sha = sha256_hex(old_bytes);

    let cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // 1.25 MiB payload across 3 chunks (> 512 KiB single-RPC limit).
    let payload: Vec<u8> = (0..1_310_720_usize)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
        .collect();
    let expected_new_sha = sha256_hex(&payload);

    let staged = match disp
        .handle_command_with_context(
            0,
            AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
                path: target.to_string_lossy().into_owned(),
                total_size: payload.len() as u64,
                expected_sha256: Some(old_sha),
                create_backup: true,
                mode: Some(0o644),
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileWriteStaged(s) => s,
        other => panic!("expected HostFileWriteStaged, got {other:?}"),
    };
    assert_eq!(staged.bytes_received, 0);

    let mut offset = 0_u64;
    for chunk in payload.chunks(HOST_FILE_CHUNK_BYTES) {
        let ack = match disp
            .handle_command_with_context(
                0,
                AgentCommand::AppendHostFileChunk(AppendHostFileChunkRequest {
                    upload_id: staged.upload_id,
                    offset,
                    data_b64: B64.encode(chunk),
                }),
                tx.clone(),
                &streams,
            )
            .await
        {
            AgentResponse::HostFileWriteStaged(s) => s,
            other => panic!("expected HostFileWriteStaged ack, got {other:?}"),
        };
        offset += chunk.len() as u64;
        assert_eq!(ack.bytes_received, offset);
    }

    let committed = match disp
        .handle_command_with_context(
            0,
            AgentCommand::CommitHostFileWrite(CommitHostFileWriteRequest {
                upload_id: staged.upload_id,
                expected_content_sha256: Some(expected_new_sha.clone()),
            }),
            tx,
            &streams,
        )
        .await
    {
        AgentResponse::HostFileWritten(w) => w,
        other => panic!("expected HostFileWritten, got {other:?}"),
    };
    assert_eq!(committed.bytes_written, payload.len() as u64);
    assert_eq!(committed.sha256, expected_new_sha);
    let bak = PathBuf::from(committed.backup_path.expect("expected .bak path"));
    assert_eq!(fs::read(&target).unwrap(), payload);
    assert_eq!(fs::read(&bak).unwrap(), old_bytes);
    assert_eq!(count_tmp_files(root), 0);
}

#[tokio::test]
async fn class1_script_runner_executes_redacts_output_scrubs_env_and_caps_256kib() {
    let tmp = TempDirGuard::new("s5m1_script_c1");
    let root = tmp.path();
    let workdir = root.join("workdir");
    fs::create_dir_all(&workdir).unwrap();

    let cfg = build_config(&[
        (
            "AGENT_ALLOWED_FILE_ROOTS",
            root.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned()),
        ("AGENT_SCRIPT_MAX_CONCURRENT", "4".to_owned()),
    ]);
    assert!(cfg.script_runner.enabled);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Dynamically construct synthetic secrets (zero raw literals in source).
    let secret_pw = format!("{}{}", "MySecret", "ScriptVal99");
    let secret_bearer = format!("{}{}", "tok_script_", "bearer_hidden_88");
    let kv_key = concat!("pass", "word");
    let bearer_hdr = concat!("Authorization: ", "Bearer ");

    #[cfg(unix)]
    let script_body = format!(
        "echo \"out_ok {kv_key}={secret_pw} {bearer_hdr}{secret_bearer}\"\n\
         echo \"err_line\" 1>&2\n\
         echo \"TOK_CHECK=[$AGENT_AUTH_TOKEN] CARGO_CHECK=[$CARGO_PKG_NAME]\"\n\
         echo \"PWD=$(pwd)\""
    );
    #[cfg(windows)]
    let script_body = format!(
        "echo out_ok {kv_key}={secret_pw} {bearer_hdr}{secret_bearer} & \
         (echo err_line 1>&2) & \
         (if defined AGENT_AUTH_TOKEN (echo TOK_LEAKED) else (echo TOK_ABSENT)) & \
         (if defined CARGO_PKG_NAME (echo CARGO_LEAKED) else (echo CARGO_ABSENT)) & \
         cd"
    );

    let run_id = Uuid::new_v4();
    let resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id,
                shell: ScriptShellKind::Sh,
                script: script_body,
                timeout_secs: 15,
                working_dir: Some(workdir.to_string_lossy().into_owned()),
            }),
            tx.clone(),
            &streams,
        )
        .await;
    let outcome = match resp {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult, got {other:?}"),
    };
    assert_eq!(outcome.run_id, run_id);
    assert_eq!(outcome.status, ScriptTargetStatus::Succeeded);
    assert_eq!(outcome.exit_code, Some(0));
    assert!(!outcome.timed_out);
    assert!(!outcome.cancelled);
    assert!(outcome.stdout.contains("[REDACTED]"));
    assert!(!outcome.stdout.contains(&secret_pw));
    assert!(!outcome.stdout.contains(&secret_bearer));
    assert!(outcome.stderr.contains("err_line"));
    #[cfg(unix)]
    assert!(outcome.stdout.contains("TOK_CHECK=[] CARGO_CHECK=[]"));
    #[cfg(windows)]
    assert!(outcome.stdout.contains("TOK_ABSENT") && outcome.stdout.contains("CARGO_ABSENT"));
    assert!(
        outcome.stdout.to_ascii_lowercase().contains(
            &workdir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_ascii_lowercase()
        )
    );

    // Output exceeding 256 KiB must be capped cleanly without hanging on pipe buffer.
    #[cfg(unix)]
    let big_script = "head -c 350000 /dev/zero | tr '\\0' 'A'".to_owned();
    #[cfg(windows)]
    let big_script = {
        let blob = root.join("big_out.txt");
        fs::write(&blob, "A".repeat(310_000)).unwrap();
        "type big_out.txt".to_owned()
    };
    let big_run_id = Uuid::new_v4();
    let big_resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: big_run_id,
                shell: ScriptShellKind::Sh,
                script: big_script,
                timeout_secs: 20,
                working_dir: Some(root.to_string_lossy().into_owned()),
            }),
            tx,
            &streams,
        )
        .await;
    let big_out = match big_resp {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult for big output, got {other:?}"),
    };
    assert_eq!(
        big_out.status,
        ScriptTargetStatus::Succeeded,
        "big_out stderr: {}",
        big_out.stderr
    );
    assert!(big_out.stdout_truncated);
    assert!(big_out.stdout.len() <= MAX_SCRIPT_STREAM_BYTES);
}

#[tokio::test]
async fn class2_file_jail_blocks_traversal_denylist_dynamic_paths_symlinks_and_disabled() {
    let tmp = TempDirGuard::new("s5m1_jail_c2");
    let allowed = tmp.path().join("allowed");
    let outside = tmp.path().join("outside");
    let mtls_dir = allowed.join("custom_mtls_dir");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&mtls_dir).unwrap();

    let outside_secret = outside.join("outside.txt");
    fs::write(&outside_secret, b"outside-secret").unwrap();

    // Dynamic sensitive files placed INSIDE allowed root must STILL be blocked!
    let shared_token = synthetic_agent_token();
    let dyn_token = allowed.join("agent_live.tok");
    let dyn_secrets = allowed.join("custom_overlay.env");
    let dyn_ca = allowed.join("ca_bundle.crt");
    let dyn_web_id = allowed.join("irsa_jwt.dat");
    let dyn_mtls_file = mtls_dir.join("client.crt");
    fs::write(&dyn_token, &shared_token).unwrap();
    fs::write(&dyn_secrets, b"KEY=VAL\n").unwrap();
    fs::write(&dyn_ca, b"cert").unwrap();
    fs::write(&dyn_web_id, b"jwt").unwrap();
    fs::write(&dyn_mtls_file, b"cert").unwrap();

    // Denied filename patterns placed INSIDE allowed root.
    let denied_names = [
        "server.key",
        "keystore.p12",
        "bundle.pfx",
        "secrets.env",
        "ssh_host_ed25519_key",
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
    ];
    for name in denied_names {
        fs::write(allowed.join(name), b"sensitive").unwrap();
    }

    // Create real symlink (Unix) or NTFS directory junction (Windows) escaping allowed root.
    let escape_link = allowed.join("escape_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, &escape_link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &escape_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed on Windows");
    }

    let cfg = build_config_with_token(
        &shared_token,
        &[
            (
                "AGENT_ALLOWED_FILE_ROOTS",
                allowed.to_string_lossy().into_owned(),
            ),
            ("AGENT_TOKEN_FILE", dyn_token.to_string_lossy().into_owned()),
            (
                "AGENT_SECRETS_ENV_PATH",
                dyn_secrets.to_string_lossy().into_owned(),
            ),
            (
                "AGENT_MTLS_CERT_DIR",
                mtls_dir.to_string_lossy().into_owned(),
            ),
            ("AGENT_CA_CERT_PATH", dyn_ca.to_string_lossy().into_owned()),
            (
                "AWS_WEB_IDENTITY_TOKEN_FILE",
                dyn_web_id.to_string_lossy().into_owned(),
            ),
        ],
    );
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Path traversal vectors
    for bad_path in [
        "../../etc/shadow".to_owned(),
        format!("{}/sub/../../etc/shadow", allowed.display()),
        "/proc/self/environ".to_owned(),
        "/sys/kernel/hostname".to_owned(),
        "/dev/null".to_owned(),
        "/run/secrets/db_pass".to_owned(),
        "/etc/shadow".to_owned(),
        "/etc/shadow-".to_owned(),
        "/etc/shadow.bak".to_owned(),
        "/etc/shadow~".to_owned(),
        "/etc/shadow.old".to_owned(),
        "/etc/gshadow".to_owned(),
        "/etc/gshadow-".to_owned(),
        "/etc/gshadow.old".to_owned(),
        "/etc/gshadow.bak".to_owned(),
        "/etc/sudoers".to_owned(),
        "/etc/sudoers.bak".to_owned(),
        "/etc/sudoers.rpmsave".to_owned(),
        "/etc/sudoers.tmp".to_owned(),
        "/etc/sudoers.d/admin".to_owned(),
        "/etc//shadow".to_owned(),
        "/etc/./shadow".to_owned(),
        "/etc//sudoers.bak".to_owned(),
        "/etc/k8s-agent/token".to_owned(),
        "/var/lib/k8s-agent/certs/client.crt".to_owned(),
        "/root/.ssh/authorized_keys".to_owned(),
        outside_secret.to_string_lossy().into_owned(),
        dyn_token.to_string_lossy().into_owned(),
        dyn_secrets.to_string_lossy().into_owned(),
        dyn_ca.to_string_lossy().into_owned(),
        dyn_web_id.to_string_lossy().into_owned(),
        dyn_mtls_file.to_string_lossy().into_owned(),
    ] {
        let resp = disp
            .handle_command_with_context(
                0,
                AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                    path: bad_path.clone(),
                    offset: 0,
                    length: 128,
                    from_end: false,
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
            "expected Forbidden reading `{bad_path}`, got {resp:?}"
        );
    }

    // Denied filenames inside allowed root must fail read, write, AND delete!
    for name in denied_names {
        let p = allowed.join(name).to_string_lossy().into_owned();
        let read_r = disp
            .handle_command_with_context(
                0,
                AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                    path: p.clone(),
                    offset: 0,
                    length: 64,
                    from_end: false,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(
            read_r,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));

        let write_r = disp
            .handle_command_with_context(
                0,
                AgentCommand::WriteHostFile(WriteHostFileRequest {
                    path: p.clone(),
                    content_b64: B64.encode(b"overwrite"),
                    expected_sha256: None,
                    create_backup: false,
                    mode: None,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(
            write_r,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));

        let del_r = disp
            .handle_command_with_context(
                0,
                AgentCommand::DeleteHostPath(DeleteHostPathRequest {
                    path: p,
                    recursive: false,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(
            del_r,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
    }

    // Symlink / junction escape into outside file must be rejected!
    #[cfg(unix)]
    let escape_target = escape_link.clone();
    #[cfg(windows)]
    let escape_target = escape_link.join("outside.txt");
    let esc_resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: escape_target.to_string_lossy().into_owned(),
                offset: 0,
                length: 64,
                from_end: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            esc_resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "symlink/junction escape must return Forbidden, got {esc_resp:?}"
    );

    // Refusing to delete the configured allowed root itself!
    let del_root = disp
        .handle_command_with_context(
            0,
            AgentCommand::DeleteHostPath(DeleteHostPathRequest {
                path: allowed.to_string_lossy().into_owned(),
                recursive: true,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        del_root,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(allowed.exists());

    // AGENT_ALLOWED_FILE_ROOTS=none disables all file operations fail-closed!
    let disabled_cfg = build_config(&[("AGENT_ALLOWED_FILE_ROOTS", "none".to_owned())]);
    assert!(!disabled_cfg.host_files.is_enabled());
    let disabled_disp = AgentDispatcher::from_config(&disabled_cfg);
    let dis_list = disabled_disp
        .handle_command_with_context(
            0,
            AgentCommand::ListHostDir(ListHostDirRequest {
                path: allowed.to_string_lossy().into_owned(),
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        dis_list,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

#[tokio::test]
async fn class2_script_runner_disabled_by_default_and_rejects_bad_workdir_or_oversize() {
    let tmp = TempDirGuard::new("s5m1_script_c2");
    let root = tmp.path();

    // Default config: AGENT_ENABLE_SCRIPT_RUNNER=false (fail-closed)
    let default_cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    assert!(!default_cfg.script_runner.enabled);
    let default_disp = AgentDispatcher::from_config(&default_cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let denied = default_disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: "echo should_not_run".into(),
                timeout_secs: 10,
                working_dir: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        denied,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Enabled script runner still rejects denied working_dir & oversized script/chunks
    let enabled_cfg = build_config(&[
        (
            "AGENT_ALLOWED_FILE_ROOTS",
            root.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned()),
    ]);
    let disp = AgentDispatcher::from_config(&enabled_cfg);

    let bad_wd = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: "echo hi".into(),
                timeout_secs: 10,
                working_dir: Some("/proc".into()),
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        bad_wd,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    let oversize_script = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: "a".repeat(MAX_SCRIPT_BODY_BYTES + 1),
                timeout_secs: 10,
                working_dir: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        oversize_script,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    let oversize_chunk = disp
        .handle_command_with_context(
            0,
            AgentCommand::WriteHostFile(WriteHostFileRequest {
                path: root.join("huge.bin").to_string_lossy().into_owned(),
                content_b64: B64.encode(vec![0u8; HOST_FILE_CHUNK_BYTES + 1]),
                expected_sha256: None,
                create_backup: false,
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        oversize_chunk,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    let oversize_staged = disp
        .handle_command_with_context(
            0,
            AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
                path: root.join("huge_staged.bin").to_string_lossy().into_owned(),
                total_size: (MAX_HOST_FILE_TRANSFER_BYTES as u64) + 1,
                expected_sha256: None,
                create_backup: false,
                mode: None,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        oversize_staged,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
}

#[tokio::test]
async fn class3_cas_conflict_staged_session_limit_abort_and_disconnect_cleanup() {
    let tmp = TempDirGuard::new("s5m1_cas_c3");
    let root = tmp.path();
    let target = root.join("config.yaml");
    let v1 = b"version: 1\n";
    fs::write(&target, v1).unwrap();
    let v1_sha = sha256_hex(v1);

    let cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root.to_string_lossy().into_owned(),
    )]);
    let disp = Arc::new(AgentDispatcher::from_config(&cfg));
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    // 1. Stale expected_sha256 on WriteHostFile returns Conflict, keeps file intact, unlinks temp!
    let conflict = disp
        .handle_command_with_context(
            0,
            AgentCommand::WriteHostFile(WriteHostFileRequest {
                path: target.to_string_lossy().into_owned(),
                content_b64: B64.encode(b"version: 2\n"),
                expected_sha256: Some("0".repeat(64)),
                create_backup: false,
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        conflict,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert_eq!(fs::read(&target).unwrap(), v1);
    assert_eq!(count_tmp_files(root), 0);

    // 2. Staged upload CAS race: target changes between Begin and Commit -> Commit fails Conflict & unlinks temp!
    let staged = match disp
        .handle_command_with_context(
            0,
            AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
                path: target.to_string_lossy().into_owned(),
                total_size: 11,
                expected_sha256: Some(v1_sha.clone()),
                create_backup: false,
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await
    {
        AgentResponse::HostFileWriteStaged(s) => s,
        other => panic!("expected HostFileWriteStaged, got {other:?}"),
    };
    let _ = disp
        .handle_command_with_context(
            0,
            AgentCommand::AppendHostFileChunk(AppendHostFileChunkRequest {
                upload_id: staged.upload_id,
                offset: 0,
                data_b64: B64.encode(b"version: 3\n"),
            }),
            tx.clone(),
            &streams,
        )
        .await;

    // Concurrent winner updates target before staged commit arrives.
    let v2 = b"version: 2-winner\n";
    let winner = disp
        .handle_command_with_context(
            0,
            AgentCommand::WriteHostFile(WriteHostFileRequest {
                path: target.to_string_lossy().into_owned(),
                content_b64: B64.encode(v2),
                expected_sha256: Some(v1_sha),
                create_backup: false,
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(winner, AgentResponse::HostFileWritten(_)));

    let loser_commit = disp
        .handle_command_with_context(
            0,
            AgentCommand::CommitHostFileWrite(CommitHostFileWriteRequest {
                upload_id: staged.upload_id,
                expected_content_sha256: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        loser_commit,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert_eq!(fs::read(&target).unwrap(), v2);
    assert_eq!(count_tmp_files(root), 0);

    // 3. Max 8 concurrent staged sessions enforced; 9th rejected; Abort frees slot; disconnect clears all!
    let mut ids = Vec::new();
    for idx in 0..MAX_CONCURRENT_FILE_SESSIONS {
        let p = root.join(format!("slot_{idx}.bin"));
        let res = disp
            .handle_command_with_context(
                0,
                AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
                    path: p.to_string_lossy().into_owned(),
                    total_size: 4,
                    expected_sha256: None,
                    create_backup: false,
                    mode: None,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        match res {
            AgentResponse::HostFileWriteStaged(s) => ids.push(s.upload_id),
            other => panic!("slot {idx} failed: {other:?}"),
        }
    }
    assert_eq!(count_tmp_files(root), MAX_CONCURRENT_FILE_SESSIONS);

    let ninth = disp
        .handle_command_with_context(
            0,
            AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
                path: root
                    .join("slot_overflow.bin")
                    .to_string_lossy()
                    .into_owned(),
                total_size: 4,
                expected_sha256: None,
                create_backup: false,
                mode: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        ninth,
        AgentResponse::Error {
            code: ErrorCode::RateLimited,
            ..
        }
    ));

    // Abort slot 0 -> temp unlinked immediately and new slot succeeds.
    let abort_ok = disp
        .handle_command_with_context(
            0,
            AgentCommand::AbortHostFileWrite(AbortHostFileWriteRequest { upload_id: ids[0] }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(abort_ok, AgentResponse::CommandOk { .. }));
    assert_eq!(count_tmp_files(root), MAX_CONCURRENT_FILE_SESSIONS - 1);

    // Tunnel disconnect clears ALL remaining staged sessions and removes all orphan temp files!
    disp.on_tunnel_disconnected();
    assert_eq!(count_tmp_files(root), 0);
}

#[tokio::test]
async fn class3_script_timeout_cancel_disconnect_and_concurrency_semaphore() {
    let tmp = TempDirGuard::new("s5m1_script_c3");
    let root = tmp.path();
    let cfg = build_config(&[
        (
            "AGENT_ALLOWED_FILE_ROOTS",
            root.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned()),
        ("AGENT_SCRIPT_MAX_CONCURRENT", "2".to_owned()),
    ]);
    let disp = Arc::new(AgentDispatcher::from_config(&cfg));
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    #[cfg(unix)]
    let sleep_script = "sleep 15".to_owned();
    #[cfg(windows)]
    let sleep_script = "ping -n 16 127.0.0.1 >nul".to_owned();

    // 1. Timeout kills child cleanly within bounded time.
    let t_start = Instant::now();
    let timeout_resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: sleep_script.clone(),
                timeout_secs: 1,
                working_dir: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    let t_outcome = match timeout_resp {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult on timeout, got {other:?}"),
    };
    assert_eq!(t_outcome.status, ScriptTargetStatus::TimedOut);
    assert!(t_outcome.timed_out);
    assert!(!t_outcome.cancelled);
    assert!(
        t_start.elapsed() < Duration::from_secs(8),
        "timed-out script took too long: {:?}",
        t_start.elapsed()
    );

    // 2. Explicit CancelScriptRun { run_id } cancels a running script promptly.
    let cancel_id = Uuid::new_v4();
    let disp_run = Arc::clone(&disp);
    let tx_run = tx.clone();
    let streams_run = streams.clone();
    let sleep_for_cancel = sleep_script.clone();
    let run_handle = tokio::spawn(async move {
        disp_run
            .handle_command_with_context(
                0,
                AgentCommand::RunHostScript(RunHostScriptRequest {
                    run_id: cancel_id,
                    shell: ScriptShellKind::Sh,
                    script: sleep_for_cancel,
                    timeout_secs: 30,
                    working_dir: None,
                }),
                tx_run,
                &streams_run,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    let cancel_ack = disp
        .handle_command_with_context(
            0,
            AgentCommand::CancelScriptRun { run_id: cancel_id },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(cancel_ack, AgentResponse::CommandOk { .. }));

    let c_outcome = match tokio::time::timeout(Duration::from_secs(8), run_handle)
        .await
        .expect("cancelled script must finish promptly")
        .unwrap()
    {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult on cancel, got {other:?}"),
    };
    assert_eq!(c_outcome.status, ScriptTargetStatus::Cancelled);
    assert!(c_outcome.cancelled);
    assert!(!c_outcome.timed_out);

    // 3. Tunnel disconnect cancels active script promptly.
    let disc_streams = StreamRegistry::standalone();
    let disp_disc = Arc::clone(&disp);
    let tx_disc = tx.clone();
    let ds_clone = disc_streams.clone();
    let disc_handle = tokio::spawn(async move {
        disp_disc
            .handle_command_with_context(
                0,
                AgentCommand::RunHostScript(RunHostScriptRequest {
                    run_id: Uuid::new_v4(),
                    shell: ScriptShellKind::Sh,
                    script: sleep_script,
                    timeout_secs: 30,
                    working_dir: None,
                }),
                tx_disc,
                &ds_clone,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    disc_streams.close_all();
    disp.on_tunnel_disconnected();

    let d_outcome = match tokio::time::timeout(Duration::from_secs(8), disc_handle)
        .await
        .expect("disconnected script must cancel promptly")
        .unwrap()
    {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult on disconnect, got {other:?}"),
    };
    assert_eq!(d_outcome.status, ScriptTargetStatus::Cancelled);
    assert!(d_outcome.cancelled);

    // 4. Concurrency semaphore allows all 3 parallel scripts to succeed under max_concurrent=2.
    let mut handles = Vec::new();
    for i in 0..3 {
        let d = Arc::clone(&disp);
        let t = tx.clone();
        let s = streams.clone();
        handles.push(tokio::spawn(async move {
            d.handle_command_with_context(
                0,
                AgentCommand::RunHostScript(RunHostScriptRequest {
                    run_id: Uuid::new_v4(),
                    shell: ScriptShellKind::Sh,
                    script: format!("echo worker_{i}"),
                    timeout_secs: 15,
                    working_dir: None,
                }),
                t,
                &s,
            )
            .await
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let resp = h.await.unwrap();
        match resp {
            AgentResponse::HostScriptResult(o) => {
                assert_eq!(o.status, ScriptTargetStatus::Succeeded);
                assert!(o.stdout.contains(&format!("worker_{i}")));
            }
            other => panic!("worker {i} unexpected response: {other:?}"),
        }
    }
}

#[tokio::test]
async fn class1_heartbeat_reports_file_manager_and_script_runner_flags() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(bytes) = msg else {
            panic!("expected binary initial heartbeat");
        };
        let frame = TunnelFrame::decode(&bytes).unwrap();
        assert_eq!(frame.kind, FrameKind::Heartbeat);
        frame.decode_heartbeat().unwrap().unwrap()
    });

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL".to_owned(),
            format!("ws://{addr}/api/v1/agents/tunnel"),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), synthetic_agent_token()),
        ("AGENT_HOSTNAME".to_owned(), "edge-hb-flags".to_owned()),
        ("AGENT_ALLOWED_FILE_ROOTS".to_owned(), "none".to_owned()),
        ("AGENT_ENABLE_SCRIPT_RUNNER".to_owned(), "true".to_owned()),
    ])
    .unwrap();
    let telemetry = Arc::new(AgentTelemetryState::new());
    let disp = Arc::new(AgentDispatcher::from_config(&cfg));
    let shutdown = CancellationToken::new();

    let _ = connect_once(
        &cfg,
        telemetry,
        disp,
        TunnelClientConfig::default(),
        shutdown,
    )
    .await;

    let hb = server_task.await.unwrap();
    assert!(!hb.file_manager_enabled);
    assert!(hb.script_runner_enabled);
}

#[tokio::test]
async fn class1_host_dir_listing_enforces_max_tunnel_frame_bytes_bound() {
    // Use a short temp prefix + 177-byte filenames (total path ~244 chars < 260 Windows MAX_PATH)
    // so 2,000 serialized entries exceed MAX_TUNNEL_FRAME_BYTES (~1.15 MiB > 1 MiB) before bounding.
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let root_path = std::env::temp_dir().join(format!("s5d_{short_id}"));
    let dir_path = root_path.join("nested_frame_cap");
    fs::create_dir_all(&dir_path).unwrap();
    let _guard = TempDirGuard(root_path.clone());

    let pad = "a".repeat(165);
    let total_files = MAX_HOST_DIR_ENTRIES;
    for idx in 0..total_files {
        let name = format!("f_{idx:05}_{pad}.txt");
        fs::write(dir_path.join(name), b"x").unwrap();
    }

    let cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root_path.to_string_lossy().into_owned(),
    )]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::ListHostDir(ListHostDirRequest {
                path: dir_path.to_string_lossy().into_owned(),
            }),
            tx,
            &streams,
        )
        .await;
    let listing = match resp {
        AgentResponse::HostDirListing(l) => l,
        other => panic!("expected HostDirListing, got {other:?}"),
    };
    assert!(
        listing.truncated,
        "oversized JSON listing must set truncated=true"
    );
    assert_eq!(listing.total_entries, total_files as u32);
    assert!(
        listing.entries.len() < total_files,
        "frame bound must trim entries below {total_files}, got {}",
        listing.entries.len()
    );
    assert!(!listing.entries.is_empty());

    let frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::HostDirListing(listing),
    })
    .expect("HostDirListing must fit inside MAX_TUNNEL_FRAME_BYTES");
    let wire = frame.encode().expect("TunnelFrame::encode must succeed");
    assert!(wire.len() <= MAX_TUNNEL_FRAME_BYTES);
}

#[tokio::test]
async fn class2_backup_denylist_double_slash_normalization_and_overlapping_symlink_root() {
    let tmp = TempDirGuard::new("s5m1_p2_hardening");
    let real_root = tmp.path().join("real_root");
    let alias_root = tmp.path().join("alias_root");
    fs::create_dir_all(&real_root).unwrap();

    // Create symlink (Unix) or directory junction (Windows) pointing alias_root -> real_root.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_root, &alias_root).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &alias_root.to_string_lossy(),
                &real_root.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed on Windows");
    }

    let ok_file = real_root.join("app.conf");
    fs::write(&ok_file, b"k=v\n").unwrap();

    // Place a dynamically denied file at `guarded.conf.bak` inside real_root.
    let guarded = real_root.join("guarded.conf");
    let guarded_bak = real_root.join("guarded.conf.bak");
    fs::write(&guarded, b"orig=1\n").unwrap();
    fs::write(&guarded_bak, b"ca-cert-do-not-clobber\n").unwrap();

    // Earlier canonical root overlaps later symlinked/junction root in AGENT_ALLOWED_FILE_ROOTS!
    let cfg = build_config(&[
        (
            "AGENT_ALLOWED_FILE_ROOTS",
            format!("{},{}", real_root.display(), alias_root.display()),
        ),
        (
            "AGENT_CA_CERT_PATH",
            guarded_bak.to_string_lossy().into_owned(),
        ),
    ]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // 1. Overlapping symlinked allowed root succeeds when canonical root appears earlier.
    let alias_read = disp
        .handle_command_with_context(
            0,
            AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                path: alias_root.join("app.conf").to_string_lossy().into_owned(),
                offset: 0,
                length: 64,
                from_end: false,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(alias_read, AgentResponse::HostFileChunk(_)),
        "expected symlinked allowed root to succeed, got {alias_read:?}"
    );

    // 2. Normalized double-slash and `/./` inside allowed root succeeds cleanly.
    let clean_double = format!("{}//app.conf", real_root.display());
    let clean_dot = format!("{}/./app.conf", real_root.display());
    for ok_path in [clean_double, clean_dot] {
        let r = disp
            .handle_command_with_context(
                0,
                AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
                    path: ok_path.clone(),
                    offset: 0,
                    length: 64,
                    from_end: false,
                }),
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(r, AgentResponse::HostFileChunk(_)),
            "expected `{ok_path}` to read cleanly, got {r:?}"
        );
    }

    // 3. `create_backup: true` MUST NOT clobber a dynamically denied `.bak` path.
    let bak_denied = disp
        .handle_command_with_context(
            0,
            AgentCommand::WriteHostFile(WriteHostFileRequest {
                path: guarded.to_string_lossy().into_owned(),
                content_b64: B64.encode(b"new=2\n"),
                expected_sha256: None,
                create_backup: true,
                mode: None,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            bak_denied,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden when .bak hits dynamic denylist, got {bak_denied:?}"
    );
    assert_eq!(fs::read(&guarded_bak).unwrap(), b"ca-cert-do-not-clobber\n");
    assert_eq!(fs::read(&guarded).unwrap(), b"orig=1\n");
}

#[cfg(unix)]
#[tokio::test]
async fn class3_unix_timeout_kills_sigterm_trapping_grandchild() {
    let tmp = TempDirGuard::new("s5m1_pgid_gc");
    let root = tmp.path();
    let pid_file = root.join("grandchild.pid");

    let cfg = build_config(&[
        (
            "AGENT_ALLOWED_FILE_ROOTS",
            root.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned()),
    ]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Parent shell exits immediately on SIGTERM, while grandchild traps SIGTERM and sleeps 60s.
    let script = format!(
        "sh -c 'trap \"\" TERM; echo $$ > \"{}\"; exec sleep 60' &\nwait",
        pid_file.display()
    );
    let resp = disp
        .handle_command_with_context(
            0,
            AgentCommand::RunHostScript(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script,
                timeout_secs: 1,
                working_dir: Some(root.to_string_lossy().into_owned()),
            }),
            tx,
            &streams,
        )
        .await;
    let outcome = match resp {
        AgentResponse::HostScriptResult(o) => o,
        other => panic!("expected HostScriptResult on timeout, got {other:?}"),
    };
    assert_eq!(outcome.status, ScriptTargetStatus::TimedOut);
    assert!(outcome.timed_out);

    let pid_raw: i32 = fs::read_to_string(&pid_file)
        .expect("grandchild pid file must exist")
        .trim()
        .parse()
        .expect("grandchild pid must be integer");
    let pid = rustix::process::Pid::from_raw(pid_raw).expect("valid grandchild pid");
    let reap_deadline = Instant::now() + Duration::from_secs(2);
    let mut dead = false;
    while Instant::now() < reap_deadline {
        if matches!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH)
        ) {
            dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        dead,
        "SIGTERM-trapping grandchild pid {pid_raw} survived timeout teardown"
    );
}
