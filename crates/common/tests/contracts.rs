#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use common::{
    AgentCommand, BackupDestKind, BackupDriver, BackupRunId, DomainError, ErrorCode, FrameKind,
    InStreamRedactor, MAX_TUNNEL_FRAME_BYTES, REDACTOR_TAIL_CAPACITY, SecretRefName,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, ValidatedUnitName,
};
use secrecy::SecretString;

fn mk_frame(payload: Vec<u8>) -> TunnelFrame {
    TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id: 7,
        kind: FrameKind::LogBatch,
        payload,
    }
}

fn stream_chunks(chunks: &[&[u8]]) -> String {
    let mut r = InStreamRedactor::new();
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&r.redact_chunk(c));
        assert!(r.tail_len() <= REDACTOR_TAIL_CAPACITY);
    }
    out.extend_from_slice(&r.finish());
    String::from_utf8(out).unwrap()
}

#[test]
fn tunnel_frame_roundtrips_at_1mib_and_rejects_oversize() {
    let exact = mk_frame(vec![0xAB; MAX_TUNNEL_FRAME_BYTES]);
    let wire = exact.encode().unwrap();
    assert_eq!(TunnelFrame::decode(&wire).unwrap(), exact);

    let oversize = mk_frame(vec![0xCD; MAX_TUNNEL_FRAME_BYTES + 1]);
    assert_eq!(
        oversize.encode().unwrap_err().error_code(),
        ErrorCode::InvalidInput
    );

    let mut forged = vec![1, FrameKind::RpcRequest as u8, 0, 0, 0, 0, 0, 0, 0, 8];
    forged.extend_from_slice(&1_048_577u32.to_be_bytes());
    let err = TunnelFrame::decode(&forged).unwrap_err();
    assert!(matches!(
        err,
        DomainError::FrameTooLarge {
            size: 1_048_577,
            max: 1_048_576
        }
    ));
}

#[test]
fn validated_unit_name_and_secret_ref_enforce_allowlists() {
    assert_eq!(
        ValidatedUnitName::parse("docker.service").unwrap().as_str(),
        "docker.service"
    );
    let long = "a".repeat(129);
    for bad in [
        "",
        "nginx;rm",
        "nginx|cat",
        "$(id)",
        "../etc",
        "-rf",
        long.as_str(),
    ] {
        assert!(ValidatedUnitName::parse(bad).is_err());
    }
    let secret = SecretRefName::parse("env:PG_BACKUP_DSN").unwrap();
    assert_eq!(secret.env_var_name(), "PG_BACKUP_DSN");
    for bad in [
        "postgres://u:p@h/d",
        "env:",
        "env:lower",
        "env:BAD-DASH",
        "PG_BACKUP_DSN",
    ] {
        assert!(SecretRefName::parse(bad).is_err());
    }
}

#[test]
fn run_restore_debug_and_command_validation_enforce_security() {
    let raw_key = "AGE-SECRET-KEY-1TESTPRIVATEKEYMATERIAL999999";
    let cmd = AgentCommand::RunRestore {
        run_id: BackupRunId::new_v4(),
        driver: BackupDriver::Postgres,
        target_path_or_db: "prod_db".into(),
        secret_ref: SecretRefName::parse("env:PG_BACKUP_DSN").unwrap(),
        dest_kind: BackupDestKind::S3Worm,
        artifact_uri: "s3://backups/run-1.k8sbk".into(),
        dry_run: true,
        x25519_private_key: SecretString::from(raw_key),
    };
    let dbg = format!("{cmd:?}");
    assert!(dbg.contains("[REDACTED]") && !dbg.contains(raw_key));
    assert!(
        serde_json::from_str::<AgentCommand>(r#"{"kind":"inspect_host","shell":"id"}"#).is_err()
    );
    let ok: AgentCommand = serde_json::from_str(r#"{"kind":"inspect_host"}"#).unwrap();
    assert!(matches!(ok, AgentCommand::InspectHost {}));

    let invalid = [
        AgentCommand::ScaleSwarmService {
            service_id: "w".into(),
            replicas: 501,
        },
        AgentCommand::QueryLogs {
            source: None,
            query: None,
            limit: 101,
        },
        AgentCommand::QueryLogHistogram {
            source: None,
            query: None,
            window_secs: 3600,
            bucket_secs: 10,
        },
    ];
    for c in invalid {
        assert!(c.validate().is_err());
    }
}

#[test]
fn redacts_all_secret_families_and_preserves_normal_logs() {
    assert_eq!(InStreamRedactor::redact_str(""), "");
    assert!(InStreamRedactor::new().finish().is_empty());
    let ok = "2026-11-23T08:00:00Z level=INFO url=http://10.0.0.1:8080/healthz msg=\"ok\"\n";
    assert_eq!(InStreamRedactor::redact_str(ok), ok);
    let line = concat!(
        "Authorization: Bearer tok_super_secret_123 ",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_xyz ",
        "dsn=postgres://app_user:MyDbPass99!@10.0.0.5:5432/k8 ",
        "aws=AKIAIOSFODNN7EXAMPLE password=hunter2 secret=\"top_secret\" token=abc123 api_key='key_999'\n",
    );
    let scrubbed = InStreamRedactor::redact_str(line);
    assert!(scrubbed.contains("Authorization: Bearer [REDACTED]"));
    assert!(scrubbed.contains("postgres://app_user:[REDACTED]@10.0.0.5:5432/k8"));
    let kv = "password=[REDACTED] secret=\"[REDACTED]\" token=[REDACTED] api_key='[REDACTED]'";
    assert!(scrubbed.contains(kv));
    for secret in [
        "tok_super_secret_123",
        "eyJhbGciOiJIUzI1NiJ9",
        "MyDbPass99!",
        "AKIAIOSFODNN7EXAMPLE",
        "hunter2",
        "top_secret",
        "abc123",
        "key_999",
    ] {
        assert!(!scrubbed.contains(secret));
    }
}

#[test]
fn scrubs_split_secrets_pem_blocks_and_utf8_across_8kb_boundaries() {
    let split_8k = |d: &[u8]| stream_chunks(&d.chunks(8192).collect::<Vec<_>>());
    let mut stream = vec![b'a'; 8174];
    stream.extend_from_slice(b" Bearer split_secret_token_across_8kb_boundary done\n");
    assert!(split_8k(&stream).contains(" Bearer [REDACTED] done\n"));

    let mut emoji = vec![b'a'; 8190];
    emoji.extend_from_slice("🚀".as_bytes());
    emoji.extend_from_slice(b" postgres://u:s3cr3t@db/app\n");
    let t2 = split_8k(&emoji);
    assert!(t2.contains("🚀") && t2.contains("postgres://u:[REDACTED]@db/app\n"));

    let pem = [
        b"prefix\n-----BEGIN EC PRI".as_slice(),
        b"VATE KEY-----\nMHcCAQEEIPart1Secret\n-----END EC PRI".as_slice(),
        b"VATE KEY-----\nsuffix ok\n".as_slice(),
    ];
    assert_eq!(stream_chunks(&pem), "prefix\n[REDACTED]\nsuffix ok\n");
}
