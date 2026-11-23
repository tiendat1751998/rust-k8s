#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use common::{BackupRunId, SecretRefName, WorkspaceId};
use k8s_agent::backup::crypto_stream::{
    BACKUP_CHUNK_SIZE, BACKUP_HEADER_LEN, ENVELOPE_MAGIC, decrypt_stream, encrypt_stream,
};
use k8s_agent::backup::volume_tar::{pack_volume_dir, unpack_volume_dir};
use k8s_agent::backup::{
    build_pg_dump_spec, build_pg_restore_spec, check_unix_mode, resolve_agent_secret,
};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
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

fn gen_x25519_pair() -> ([u8; 32], Zeroizing<[u8; 32]>) {
    let mut raw_priv = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_priv.as_mut());
    let static_sec = StaticSecret::from(*raw_priv);
    let pub_key = PublicKey::from(&static_sec);
    (*pub_key.as_bytes(), raw_priv)
}

#[test]
fn streaming_x25519_10_5_mib_roundtrips_and_rejects_wrong_key_aad_tamper_and_truncation() {
    let (pub_bytes, priv_bytes) = gen_x25519_pair();
    let (_wrong_pub, wrong_priv) = gen_x25519_pair();

    let ws_id = WorkspaceId::new_v4();
    let run_id = BackupRunId::new_v4();

    // 10.5 MiB deterministic mixed payload (> 168 chunks of 64 KiB)
    let total_len = 10 * 1024 * 1024 + 512 * 1024;
    let mut plaintext = Vec::with_capacity(total_len);
    for i in 0..total_len {
        let b = if (i / 1024) % 3 == 0 {
            0x41
        } else {
            ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8
        };
        plaintext.push(b);
    }

    let mut encrypted = Vec::new();
    let enc_meta = encrypt_stream(
        Cursor::new(&plaintext),
        &mut encrypted,
        ws_id,
        run_id,
        &pub_bytes,
    )
    .unwrap();

    assert_eq!(enc_meta.bytes_uncompressed, total_len as u64);
    assert_eq!(enc_meta.bytes_compressed, encrypted.len() as u64);
    assert_eq!(&encrypted[0..8], ENVELOPE_MAGIC);
    assert!(encrypted.len() > BACKUP_HEADER_LEN);
    assert_eq!(
        enc_meta.sha256_manifest,
        hex::encode(Sha256::digest(&encrypted))
    );

    let mut decrypted = Vec::new();
    let dec_meta = decrypt_stream(
        Cursor::new(&encrypted),
        &mut decrypted,
        ws_id,
        run_id,
        &priv_bytes,
    )
    .unwrap();
    assert_eq!(dec_meta.sha256_manifest, enc_meta.sha256_manifest);
    assert_eq!(decrypted, plaintext);

    // Wrong private key must fail
    assert!(
        decrypt_stream(
            Cursor::new(&encrypted),
            Vec::new(),
            ws_id,
            run_id,
            &wrong_priv
        )
        .is_err()
    );

    // Tampered workspace_id / run_id AAD must fail
    assert!(
        decrypt_stream(
            Cursor::new(&encrypted),
            Vec::new(),
            WorkspaceId::new_v4(),
            run_id,
            &priv_bytes,
        )
        .is_err()
    );
    assert!(
        decrypt_stream(
            Cursor::new(&encrypted),
            Vec::new(),
            ws_id,
            BackupRunId::new_v4(),
            &priv_bytes,
        )
        .is_err()
    );

    // Truncated stream (missing final EOF marker chunk!) must fail
    let truncated_before_eof = &encrypted[..encrypted.len() - 21];
    assert!(
        decrypt_stream(
            Cursor::new(truncated_before_eof),
            Vec::new(),
            ws_id,
            run_id,
            &priv_bytes,
        )
        .is_err()
    );

    // Truncated right after header (0 chunks) must fail
    assert!(
        decrypt_stream(
            Cursor::new(&encrypted[..BACKUP_HEADER_LEN]),
            Vec::new(),
            ws_id,
            run_id,
            &priv_bytes,
        )
        .is_err()
    );

    // Trailing garbage appended after EOF marker must fail
    let mut with_trailing = encrypted.clone();
    with_trailing.extend_from_slice(&[0u8; 8]);
    assert!(
        decrypt_stream(
            Cursor::new(&with_trailing),
            Vec::new(),
            ws_id,
            run_id,
            &priv_bytes,
        )
        .is_err()
    );

    // Flipped is_final flag on chunk 0 fails AAD check
    let mut flipped_eof = encrypted[..BACKUP_HEADER_LEN + 64].to_vec();
    flipped_eof[BACKUP_HEADER_LEN] = 1;
    assert!(
        decrypt_stream(
            Cursor::new(&flipped_eof),
            Vec::new(),
            ws_id,
            run_id,
            &priv_bytes,
        )
        .is_err()
    );

    let _ = BACKUP_CHUNK_SIZE;
}

fn build_malicious_tar_bytes(
    entry_path: &str,
    entry_type: EntryType,
    link_target: Option<&str>,
) -> Vec<u8> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        let mut hdr = Header::new_ustar();
        hdr.set_entry_type(entry_type);
        hdr.set_mode(0o644);
        hdr.set_size(if entry_type == EntryType::Regular {
            5
        } else {
            0
        });
        let name_bytes = entry_path.as_bytes();
        let hdr_raw = hdr.as_mut_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr_raw[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        if copy_len < 100 {
            hdr_raw[copy_len..100].fill(0);
        }
        if let Some(link) = link_target {
            let lb = link.as_bytes();
            let lcopy = lb.len().min(100);
            hdr_raw[157..157 + lcopy].copy_from_slice(&lb[..lcopy]);
        }
        hdr.set_cksum();
        if entry_type == EntryType::Regular {
            builder.append(&hdr, &b"hello"[..]).unwrap();
        } else {
            builder.append(&hdr, std::io::empty()).unwrap();
        }
        builder.finish().unwrap();
    }
    raw
}

#[test]
fn volume_tar_rejects_zip_slip_absolute_paths_and_escaping_symlinks_on_dry_run_and_unpack() {
    let tmp = TempDirGuard::new("k8s-tar-sec");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("nested").join("config.toml"), b"port = 8080\n").unwrap();

    let mut archive = Vec::new();
    pack_volume_dir(&src, &mut archive).unwrap();
    assert!(unpack_volume_dir(Cursor::new(&archive), &dst, true).unwrap() >= 1);
    assert!(!dst.join("nested").join("config.toml").exists());
    assert!(unpack_volume_dir(Cursor::new(&archive), &dst, false).unwrap() >= 1);
    assert_eq!(
        fs::read_to_string(dst.join("nested").join("config.toml")).unwrap(),
        "port = 8080\n"
    );

    let evil_cases = [
        ("../../etc/passwd", EntryType::Regular, None),
        ("sub/../../escape.txt", EntryType::Regular, None),
        ("/etc/shadow", EntryType::Regular, None),
        ("C:\\Windows\\System32\\evil", EntryType::Regular, None),
        ("bad_symlink", EntryType::Symlink, Some("../../etc/passwd")),
        ("abs_symlink", EntryType::Symlink, Some("/etc/passwd")),
        ("bad_hardlink", EntryType::Link, Some("../outside")),
    ];
    for (path, etype, link) in evil_cases {
        let evil_tar = build_malicious_tar_bytes(path, etype, link);
        assert!(unpack_volume_dir(Cursor::new(&evil_tar), &dst, true).is_err());
        assert!(unpack_volume_dir(Cursor::new(&evil_tar), &dst, false).is_err());
    }

    // Chained symlink escape: `a/b/up -> ../..` (ok lexically) followed by `a/b/out -> up/../../etc/passwd`
    let mut chained_tar = Vec::new();
    {
        let mut raw_1 = build_malicious_tar_bytes("a/b/up", EntryType::Symlink, Some("../.."));
        raw_1.truncate(raw_1.len().saturating_sub(1024));
        let raw_2 =
            build_malicious_tar_bytes("a/b/out", EntryType::Symlink, Some("up/../../etc/passwd"));
        chained_tar.extend_from_slice(&raw_1);
        chained_tar.extend_from_slice(&raw_2);
    }
    let chain_dst = tmp.path().join("chain_dst");
    assert!(
        unpack_volume_dir(Cursor::new(&chained_tar), &chain_dst, true).is_err(),
        "dry_run must reject chained symlink escape"
    );
    assert!(
        unpack_volume_dir(Cursor::new(&chained_tar), &chain_dst, false).is_err(),
        "live unpack must reject chained symlink escape"
    );
}

#[test]
fn secret_ref_permissions_and_pg_subprocess_specs_enforce_isolation() {
    assert!(check_unix_mode(0o600).is_ok());
    assert!(check_unix_mode(0o400).is_ok());
    assert!(check_unix_mode(0o644).is_err());
    assert!(check_unix_mode(0o640).is_err());
    assert!(check_unix_mode(0o604).is_err());

    let tmp = TempDirGuard::new("k8s-sec-env");
    let env_file = tmp.path().join("secrets.env");
    fs::write(
        &env_file,
        "PG_BACKUP_DSN=postgres://bk:Secret99@127.0.0.1:5432/prod\n",
    )
    .unwrap();
    let sref = SecretRefName::parse("env:PG_BACKUP_DSN").unwrap();
    let resolved = resolve_agent_secret(&sref, Some(&env_file), None).unwrap();
    assert_eq!(
        resolved.as_str(),
        "postgres://bk:Secret99@127.0.0.1:5432/prod"
    );

    let dump_spec = build_pg_dump_spec("prod_db", &resolved).unwrap();
    assert_eq!(dump_spec.program, "pg_dump");
    assert!(!format!("{dump_spec:?}").contains("Secret99"));
    assert!(!dump_spec.args.iter().any(|a| a.contains("Secret99")));
    assert!(!dump_spec.args.iter().any(|a| a == "-c" || a == "sh"));
    assert!(
        dump_spec
            .env
            .iter()
            .any(|(k, v)| k == "PGPASSWORD" && v.as_str() == "Secret99")
    );

    let restore_dry = build_pg_restore_spec("prod_db", &resolved, true).unwrap();
    assert_eq!(restore_dry.program, "pg_restore");
    assert!(restore_dry.args.contains(&"--list".to_owned()));
    assert!(!restore_dry.args.iter().any(|a| a.contains("Secret99")));
}
