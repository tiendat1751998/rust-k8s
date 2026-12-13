//! Root-jail path canonicalization, permanent system denylist, manifest CT-compare, and SSRF pinning.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use common::{BackupDestKind, BackupRunId, PolicyId};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::BackupExecError;
use super::crypto_stream::BackupCryptoError;
use super::s3_writer::{ParsedS3Uri, S3WriterError, validate_local_nfs_artifact_path};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

const UNIX_SYSTEM_DENYLIST: &[&str] = &[
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/root",
    "/proc",
    "/sys",
    "/etc/k8s-agent",
];

#[cfg(windows)]
const WINDOWS_SYSTEM_DENYLIST: &[&str] = &[
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
];

/// Validates a `VolumeDir` or `LocalNfs` filesystem target against an explicit allowlist and permanent denylist.
pub fn validate_contained_path(
    raw_path: &Path,
    allowed_roots: &[PathBuf],
    env_var_name: &str,
) -> Result<PathBuf, BackupExecError> {
    let raw_str = raw_path.to_string_lossy();
    if raw_str.trim().is_empty() || raw_str.contains('\0') {
        return Err(BackupExecError::Forbidden(format!(
            "empty or NUL-containing path rejected for {env_var_name}"
        )));
    }
    if raw_str.starts_with("\\\\?\\")
        || raw_str.starts_with("//?/")
        || raw_str.starts_with("\\\\?/")
        || raw_str.starts_with("//?\\")
    {
        return Err(BackupExecError::Forbidden(format!(
            "verbatim path prefix is forbidden for `{}`",
            raw_path.display()
        )));
    }
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BackupExecError::Forbidden(format!(
            "path traversal ('..') is forbidden for `{}`",
            raw_path.display()
        )));
    }
    if is_lexical_unix_system_path(&raw_str) {
        return Err(BackupExecError::Forbidden(format!(
            "system path `{}` is permanently forbidden",
            raw_path.display()
        )));
    }
    if !raw_path.is_absolute() {
        return Err(BackupExecError::Forbidden(format!(
            "relative path `{}` is forbidden; require absolute path under {env_var_name}",
            raw_path.display()
        )));
    }

    let canon_target = canonicalize_with_ancestor(raw_path)?;
    check_system_denylist(&canon_target)?;

    if allowed_roots.is_empty() {
        return Err(BackupExecError::Forbidden(format!(
            "{env_var_name} is empty; path access is fail-closed"
        )));
    }

    let norm_target = normalize_for_compare(&canon_target);
    for root in allowed_roots {
        let Ok(canon_root) = canonicalize_with_ancestor(root) else {
            continue;
        };
        let norm_root = normalize_for_compare(&canon_root);
        if norm_target == norm_root || norm_target.starts_with(&norm_root) {
            return Ok(norm_target);
        }
    }

    Err(BackupExecError::Forbidden(format!(
        "path `{}` escapes configured {env_var_name}",
        raw_path.display()
    )))
}

/// Validates a Valkey host RDB file path: rejects trailing slashes, directories/symlinks, and requires BOTH file and parent dir (`data_dir`) to stay jailed under `AGENT_ALLOWED_VOLUME_ROOTS`.
pub fn validate_valkey_host_rdb_path(
    rdb_path: &Path,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, BackupExecError> {
    let raw_str = rdb_path.to_string_lossy();
    if raw_str.ends_with('/') || raw_str.ends_with('\\') {
        return Err(BackupExecError::InvalidInput(
            "valkey host target must name an RDB file, not a directory".to_owned(),
        ));
    }
    let Some(file_name) = rdb_path.file_name() else {
        return Err(BackupExecError::InvalidInput(
            "valkey host target must include parent directory and filename".to_owned(),
        ));
    };
    let name_str = file_name.to_string_lossy();
    if name_str.is_empty() || name_str == "." || name_str == ".." {
        return Err(BackupExecError::InvalidInput(
            "valkey host target has invalid RDB filename".to_owned(),
        ));
    }
    let Some(raw_parent) = rdb_path.parent() else {
        return Err(BackupExecError::InvalidInput(
            "valkey host target must include parent directory and filename".to_owned(),
        ));
    };
    if raw_parent.as_os_str().is_empty() {
        return Err(BackupExecError::InvalidInput(
            "valkey host target must include parent directory and filename".to_owned(),
        ));
    }

    reject_dir_or_symlink(rdb_path)?;
    validate_contained_path(rdb_path, allowed_roots, "AGENT_ALLOWED_VOLUME_ROOTS")?;
    let canon_parent =
        validate_contained_path(raw_parent, allowed_roots, "AGENT_ALLOWED_VOLUME_ROOTS")?;
    reject_dir_or_symlink(&canon_parent.join(file_name))?;
    let canon_rdb = validate_contained_path(
        &canon_parent.join(file_name),
        allowed_roots,
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )?;
    reject_dir_or_symlink(&canon_rdb)?;
    Ok(canon_rdb)
}

fn reject_dir_or_symlink(path: &Path) -> Result<(), BackupExecError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_dir() || ft.is_symlink() {
                return Err(BackupExecError::Forbidden(format!(
                    "valkey host RDB path `{}` must not be a directory or symlink",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BackupExecError::Io(err)),
    }
}

pub(super) fn canonicalize_with_ancestor(raw: &Path) -> Result<PathBuf, BackupExecError> {
    let mut probe = raw.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    let canon_base = loop {
        match fs::symlink_metadata(&probe) {
            Ok(_) => break fs::canonicalize(&probe)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name().map(ToOwned::to_owned) else {
                    return Err(BackupExecError::Forbidden(format!(
                        "path `{}` has no reachable ancestor root",
                        raw.display()
                    )));
                };
                tail.push(name);
                let Some(parent) = probe.parent() else {
                    return Err(BackupExecError::Forbidden(format!(
                        "path `{}` reached root without existing ancestor",
                        raw.display()
                    )));
                };
                probe = parent.to_path_buf();
            }
            Err(err) => return Err(BackupExecError::Io(err)),
        }
    };

    let mut out = canon_base;
    for part in tail.into_iter().rev() {
        out.push(part);
    }
    Ok(out)
}

fn is_lexical_unix_system_path(raw: &str) -> bool {
    let slash_norm = raw.replace('\\', "/");
    if slash_norm == "/" {
        return true;
    }
    UNIX_SYSTEM_DENYLIST.iter().any(|denied| {
        slash_norm == *denied
            || slash_norm
                .strip_prefix(denied)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn check_system_denylist(canon_path: &Path) -> Result<(), BackupExecError> {
    if canon_path.parent().is_none() {
        return Err(BackupExecError::Forbidden(
            "filesystem root is permanently forbidden".to_owned(),
        ));
    }
    let norm = normalize_for_compare(canon_path);
    for denied in UNIX_SYSTEM_DENYLIST {
        let denied_path = Path::new(denied);
        let denied_canon = canonicalize_with_ancestor(denied_path)
            .map(|p| normalize_for_compare(&p))
            .unwrap_or_else(|_| denied_path.to_path_buf());
        for d in [denied_path, denied_canon.as_path()] {
            if norm == d || norm.starts_with(d) || d.starts_with(&norm) {
                return Err(BackupExecError::Forbidden(format!(
                    "system directory `{}` is permanently forbidden",
                    canon_path.display()
                )));
            }
        }
    }

    #[cfg(windows)]
    {
        let lower = norm.to_string_lossy().to_ascii_lowercase();
        for denied in WINDOWS_SYSTEM_DENYLIST {
            if lower == *denied
                || lower.starts_with(&format!("{denied}\\"))
                || denied.starts_with(&format!("{lower}\\"))
            {
                return Err(BackupExecError::Forbidden(format!(
                    "Windows system directory `{}` is permanently forbidden",
                    canon_path.display()
                )));
            }
        }
    }

    Ok(())
}

pub(super) fn normalize_for_compare(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix("\\\\?\\UNC\\") {
            return PathBuf::from(format!("\\\\{stripped}"));
        }
        if let Some(stripped) = s.strip_prefix("\\\\?\\") {
            return PathBuf::from(stripped);
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Decodes required 64-hex `expected_sha256_manifest` into 32 bytes, failing closed when omitted.
pub fn parse_required_expected_manifest(
    expected: Option<&str>,
) -> Result<[u8; 32], BackupExecError> {
    let raw = expected.ok_or_else(|| {
        BackupExecError::InvalidInput("restore requires expected_sha256_manifest".to_owned())
    })?;
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed).map_err(|_| {
        BackupExecError::InvalidInput("expected_sha256_manifest must be 64 hex chars".to_owned())
    })?;
    let arr: [u8; 32] = decoded.try_into().map_err(|_| {
        BackupExecError::InvalidInput("expected_sha256_manifest must be 32-byte SHA-256".to_owned())
    })?;
    Ok(arr)
}

/// Constant-time checks decrypted archive manifest digest against expected SHA-256.
pub fn verify_manifest_constant_time(
    actual_hex: &str,
    expected: &[u8; 32],
) -> Result<(), BackupExecError> {
    let actual = hex::decode(actual_hex.trim()).map_err(|_| {
        BackupExecError::Crypto(BackupCryptoError::Crypto(
            "invalid computed sha256_manifest",
        ))
    })?;
    if actual.len() != 32 || !bool::from(actual.as_slice().ct_eq(expected)) {
        return Err(BackupExecError::Crypto(BackupCryptoError::Crypto(
            "decrypted archive manifest sha256 mismatch",
        )));
    }
    Ok(())
}

/// Validates a presigned GET URL via `common::ssrf`, checks every resolved IP, and pins DNS in `reqwest`.
pub async fn build_ssrf_pinned_get_client(
    raw_url: &str,
    _allow_http_loopback_for_test: bool,
) -> Result<(Client, reqwest::Url), BackupExecError> {
    #[cfg(feature = "test-support")]
    let validated = if _allow_http_loopback_for_test {
        common::validate_url_allowing_http_loopback_for_test(raw_url, None, &[]).map_err(|err| {
            BackupExecError::InvalidInput(format!("SSRF guard rejected URL: {err}"))
        })?
    } else {
        common::validate_https_url_and_port(raw_url, None).map_err(|err| {
            BackupExecError::InvalidInput(format!("SSRF guard rejected URL: {err}"))
        })?
    };

    #[cfg(not(feature = "test-support"))]
    let validated = common::validate_https_url_and_port(raw_url, None)
        .map_err(|err| BackupExecError::InvalidInput(format!("SSRF guard rejected URL: {err}")))?;

    let resolved: Vec<SocketAddr> =
        tokio::net::lookup_host((validated.host.as_str(), validated.port))
            .await
            .map_err(|err| {
                BackupExecError::InvalidInput(format!("DNS resolution failed for URL: {err}"))
            })?
            .collect();
    if resolved.is_empty() {
        return Err(BackupExecError::InvalidInput(
            "DNS resolution returned no addresses for presigned URL".to_owned(),
        ));
    }

    for addr in &resolved {
        #[cfg(feature = "test-support")]
        let blocked = if _allow_http_loopback_for_test && validated.url.scheme() == "http" {
            common::is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), &[])
        } else {
            common::is_ssrf_blocked_ip(addr.ip(), &[])
        };
        #[cfg(not(feature = "test-support"))]
        let blocked = common::is_ssrf_blocked_ip(addr.ip(), &[]);

        if blocked {
            return Err(BackupExecError::Forbidden(format!(
                "SSRF guard blocked resolved address {}",
                addr.ip()
            )));
        }
    }

    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&validated.host, &resolved)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(|err| BackupExecError::InvalidInput(format!("HTTP client build failed: {err}")))?;

    Ok((client, validated.url))
}

pub(crate) struct SourceArtifactRequest<'a> {
    pub(crate) dest_kind: BackupDestKind,
    pub(crate) artifact_uri: &'a str,
    pub(crate) presigned_get_url: Option<SecretString>,
    pub(crate) allowed_nfs_roots: &'a [PathBuf],
    pub(crate) allow_http_loopback_for_test: bool,
    pub(crate) bwlimit_kbps: Option<u32>,
    pub(crate) emitter: super::storage_guard::BackupProgressEmitter,
}

/// Streams restore source ciphertext from jailed `LocalNfs` or SSRF-pinned `S3Worm` presigned GET.
pub(crate) async fn stream_source_artifact(
    req: SourceArtifactRequest<'_>,
    tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Result<(), BackupExecError> {
    let SourceArtifactRequest {
        dest_kind,
        artifact_uri,
        presigned_get_url,
        allowed_nfs_roots,
        allow_http_loopback_for_test,
        bwlimit_kbps,
        emitter,
    } = req;
    match dest_kind {
        BackupDestKind::LocalNfs => {
            let raw_path = validate_local_nfs_artifact_path(artifact_uri)?;
            let path = validate_contained_path(
                &raw_path,
                allowed_nfs_roots,
                "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            )?;
            let mut bucket = bwlimit_kbps
                .map(super::storage_guard::TokenBucket::new)
                .transpose()?;
            tokio::task::spawn_blocking(move || {
                let file = fs::File::open(&path)?;
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if let Some(ref mut b) = bucket {
                        b.consume_blocking(n);
                    }
                    emitter.record_bytes(n as u64);
                    if tx.blocking_send(Zeroizing::new(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|e| BackupExecError::Process(format!("local_nfs reader failed: {e}")))??;
            Ok(())
        }
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let _ = ParsedS3Uri::parse(artifact_uri)?;
            let signed_url = presigned_get_url.ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "S3 restore requires control-plane presigned_get_url".to_owned(),
                )
            })?;
            let limiter = super::storage_guard::SharedBwLimiter::new(bwlimit_kbps)?;
            let (client, pinned_url) = build_ssrf_pinned_get_client(
                signed_url.expose_secret(),
                allow_http_loopback_for_test,
            )
            .await?;
            let mut resp = client
                .get(pinned_url)
                .send()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(S3WriterError::HttpStatus {
                    status: resp.status().as_u16(),
                    body: "S3 restore presigned GET failed".to_owned(),
                }
                .into());
            }
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?
            {
                for slice in chunk.chunks(64 * 1024) {
                    limiter.consume(slice.len()).await;
                    emitter.record_bytes(slice.len() as u64);
                    if tx.send(Zeroizing::new(slice.to_vec())).await.is_err() {
                        return Ok(());
                    }
                }
            }
            Ok(())
        }
    }
}

/// Safe atomic `local_nfs` writer staging via `.tmp` file then renaming on completion.
pub struct LocalNfsFileWriter {
    tmp_path: PathBuf,
    final_path: PathBuf,
    inner: Option<BufWriter<File>>,
}

impl LocalNfsFileWriter {
    pub fn create(dest_dir: &Path, policy_id: PolicyId, run_id: BackupRunId) -> io::Result<Self> {
        fs::create_dir_all(dest_dir)?;
        let final_path = dest_dir.join(format!("{policy_id}_{run_id}.k8sbk"));
        let tmp_path = dest_dir.join(format!(".{policy_id}_{run_id}.k8sbk.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path)?;
        Ok(Self {
            tmp_path,
            final_path,
            inner: Some(BufWriter::with_capacity(64 * 1024, file)),
        })
    }

    pub fn finish(mut self) -> io::Result<PathBuf> {
        if let Some(mut bw) = self.inner.take() {
            bw.flush()?;
            let file = bw.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
        }
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.final_path.clone())
    }
}

impl Drop for LocalNfsFileWriter {
    fn drop(&mut self) {
        if self.inner.is_some() {
            self.inner.take();
            if let Err(err) = fs::remove_file(&self.tmp_path) {
                tracing::debug!(
                    path = %self.tmp_path.display(),
                    error = %err,
                    "cleanup temp backup file failed"
                );
            }
        }
    }
}

impl Write for LocalNfsFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(ref mut bw) = self.inner else {
            return Err(io::Error::other("writer already finalized"));
        };
        bw.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(ref mut bw) = self.inner else {
            return Ok(());
        };
        bw.flush()
    }
}
