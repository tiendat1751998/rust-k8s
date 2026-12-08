//! TOCTOU-safe, `.crt`-only local Kubernetes PKI X.509 certificate scanner and expiry classifier.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use common::{K8sCertHealthStatus, K8sPkiCertStatus, inspect_pem_certificates};

use crate::config::k8s_rescue::{
    PKI_CERT_CRITICAL_DAYS, PKI_CERT_WARN_DAYS, PKI_SCAN_MAX_BYTES, PKI_SCAN_MAX_FILES,
};

use super::{
    MAX_CTR_BYTES, MAX_DETAIL_BYTES, MAX_PATH_BYTES, sanitize_single_line_bytes,
    sanitize_text_block_bytes,
};

/// Classifies certificate expiry against `now` (`Expired < 0d`, `Critical <= 7d`, `ExpiringSoon <= 30d`, `Ok > 30d`).
pub fn classify_cert_status(
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (i64, K8sCertHealthStatus) {
    let days = (not_after - now).num_seconds().div_euclid(86_400);
    let status = if days < 0 {
        K8sCertHealthStatus::Expired
    } else if days <= PKI_CERT_CRITICAL_DAYS {
        K8sCertHealthStatus::Critical
    } else if days <= PKI_CERT_WARN_DAYS {
        K8sCertHealthStatus::ExpiringSoon
    } else {
        K8sCertHealthStatus::Ok
    };
    (days, status)
}

pub(crate) fn scan_pki_dir(
    pki_dir: &Path,
    now: DateTime<Utc>,
) -> (bool, Vec<K8sPkiCertStatus>, Option<String>) {
    let meta = match fs::symlink_metadata(pki_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (false, Vec::new(), None),
        Err(e) => {
            return (
                false,
                Vec::new(),
                Some(sanitize_text_block_bytes(&e.to_string(), MAX_DETAIL_BYTES)),
            );
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return (
            false,
            Vec::new(),
            Some("AGENT_K8S_PKI_DIR must be a real non-symlink directory".into()),
        );
    }
    let mut files = Vec::new();
    collect_crt_entries(pki_dir, None, 0, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.truncate(PKI_SCAN_MAX_FILES);
    (
        true,
        files
            .into_iter()
            .map(|(n, p)| inspect_single_crt(&n, &p, now))
            .collect(),
        None,
    )
}

fn collect_crt_entries(
    dir: &Path,
    prefix: Option<&str>,
    depth: u8,
    out: &mut Vec<(String, PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() && depth == 0 && prefix.is_none() {
            collect_crt_entries(&path, Some(&name), 1, out);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("crt"))
        {
            out.push((
                prefix.map_or_else(|| name.clone(), |p| format!("{p}/{name}")),
                path,
            ));
        }
    }
}

fn read_verified_crt_bytes(path: &Path) -> Option<Vec<u8>> {
    let pre = fs::symlink_metadata(path).ok()?;
    if pre.file_type().is_symlink() || !pre.is_file() || pre.len() > PKI_SCAN_MAX_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let (fd, post) = (file.metadata().ok()?, fs::symlink_metadata(path).ok()?);
    if post.file_type().is_symlink() || !fd.is_file() || fd.len() > PKI_SCAN_MAX_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd.dev(), fd.ino()) != (post.dev(), post.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(PKI_SCAN_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    ((buf.len() as u64) <= PKI_SCAN_MAX_BYTES).then_some(buf)
}

fn inspect_single_crt(rel_name: &str, path: &Path, now: DateTime<Utc>) -> K8sPkiCertStatus {
    let file_name = sanitize_single_line_bytes(rel_name, MAX_CTR_BYTES);
    let cert = read_verified_crt_bytes(path)
        .and_then(|buf| inspect_pem_certificates(&buf).ok())
        .and_then(|v| v.into_iter().min_by_key(|c| c.not_after));
    match cert {
        Some(c) => {
            let (days, status) = classify_cert_status(c.not_after, now);
            K8sPkiCertStatus {
                file_name,
                subject: sanitize_single_line_bytes(&c.subject, MAX_PATH_BYTES),
                not_after: Some(c.not_after),
                days_remaining: Some(days),
                status,
            }
        }
        None => K8sPkiCertStatus {
            file_name,
            subject: String::new(),
            not_after: None,
            days_remaining: None,
            status: K8sCertHealthStatus::Invalid,
        },
    }
}
