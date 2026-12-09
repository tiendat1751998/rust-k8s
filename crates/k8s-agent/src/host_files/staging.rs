//! Bounded staged multi-chunk file upload sessions (`<= 16 MiB`, max `8` concurrent, `300s` TTL, orphan cleanup).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AbortHostFileWriteRequest, AppendHostFileChunkRequest, BeginHostFileWriteRequest,
    CommitHostFileWriteRequest, HOST_FILE_CHUNK_BYTES, HostFileWriteResult, HostFileWriteStaged,
    MAX_CONCURRENT_FILE_SESSIONS, MAX_HOST_FILE_TRANSFER_BYTES, STAGED_FILE_TTL_SECS,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::config::STAGED_FILE_TTL;

use super::jail::{HostFileError, HostFileJail, TEMP_FILE_PREFIX};
use super::ops::{
    CommitTempParams, TempFileGuard, commit_temp_to_target_blocking, create_sibling_temp_file,
};

struct StagedSessionInner {
    upload_id: Uuid,
    target_raw: String,
    canon_target: PathBuf,
    temp_name: String,
    temp_path: PathBuf,
    file: Option<File>,
    total_size: u64,
    bytes_received: u64,
    hasher: Sha256,
    expected_sha256: Option<String>,
    create_backup: bool,
    mode: Option<u32>,
    expires_at: DateTime<Utc>,
    deadline: Instant,
    committed: bool,
}

impl Drop for StagedSessionInner {
    fn drop(&mut self) {
        self.file = None;
        if !self.committed {
            unlink_if_exists(&self.temp_path);
        }
    }
}

enum AppendBlockingOutcome {
    Written {
        file: File,
        hasher: Sha256,
        next_total: u64,
    },
    Rejected {
        file: File,
        hasher: Sha256,
        err: HostFileError,
    },
    IoFailed(io::Error),
}

struct RegistryEntry {
    temp_path: PathBuf,
    deadline: Instant,
    session: Arc<AsyncMutex<StagedSessionInner>>,
}

/// Manages active staged multi-chunk host file upload sessions scoped to a tunnel connection.
pub struct StagedUploadManager {
    sessions: Mutex<HashMap<Uuid, RegistryEntry>>,
}

impl Default for StagedUploadManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StagedUploadManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub async fn begin(
        &self,
        jail: HostFileJail,
        req: BeginHostFileWriteRequest,
    ) -> Result<HostFileWriteStaged, HostFileError> {
        self.evict_expired();

        if req.total_size > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            return Err(HostFileError::InvalidInput(format!(
                "total_size {} exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes",
                req.total_size
            )));
        }

        let current_count = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.len()
        };
        if current_count >= MAX_CONCURRENT_FILE_SESSIONS {
            return Err(HostFileError::RateLimited(format!(
                "maximum concurrent staged file uploads ({MAX_CONCURRENT_FILE_SESSIONS}) reached"
            )));
        }

        let upload_id = Uuid::new_v4();
        let tmp_name = format!("{TEMP_FILE_PREFIX}{upload_id}");
        let req_path = req.path.clone();
        let tmp_name_clone = tmp_name.clone();

        let (canon_target, temp_path, file) = tokio::task::spawn_blocking(move || {
            let resolved = jail.resolve_path(&req_path, false)?;
            let parent_dir = resolved.canon_path.parent().ok_or_else(|| {
                HostFileError::Forbidden("target path lacks parent directory".to_owned())
            })?;
            let temp_path = parent_dir.join(&tmp_name_clone);
            let file = create_sibling_temp_file(&jail, &req_path, &tmp_name_clone)?;
            Ok::<_, HostFileError>((resolved.canon_path, temp_path, file))
        })
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("begin_write join failed: {err}")))
        })??;

        let now_instant = Instant::now();
        let deadline = now_instant + STAGED_FILE_TTL;
        let expires_at = Utc::now() + ChronoDuration::seconds(STAGED_FILE_TTL_SECS as i64);
        let path_display = canon_target.to_string_lossy().into_owned();

        let inner = StagedSessionInner {
            upload_id,
            target_raw: req.path,
            canon_target,
            temp_name: tmp_name,
            temp_path: temp_path.clone(),
            file: Some(file),
            total_size: req.total_size,
            bytes_received: 0,
            hasher: Sha256::new(),
            expected_sha256: req.expected_sha256,
            create_backup: req.create_backup,
            mode: req.mode,
            expires_at,
            deadline,
            committed: false,
        };

        let mut inserted = false;
        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.len() < MAX_CONCURRENT_FILE_SESSIONS {
                guard.insert(
                    upload_id,
                    RegistryEntry {
                        temp_path: temp_path.clone(),
                        deadline,
                        session: Arc::new(AsyncMutex::new(inner)),
                    },
                );
                inserted = true;
            }
        }
        if !inserted {
            unlink_if_exists(&temp_path);
            return Err(HostFileError::RateLimited(format!(
                "maximum concurrent staged file uploads ({MAX_CONCURRENT_FILE_SESSIONS}) reached"
            )));
        }

        Ok(HostFileWriteStaged {
            upload_id,
            path: path_display,
            bytes_received: 0,
            expires_at,
        })
    }

    pub async fn append(
        &self,
        req: AppendHostFileChunkRequest,
    ) -> Result<HostFileWriteStaged, HostFileError> {
        self.evict_expired();

        let session_arc = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .get(&req.upload_id)
                .map(|entry| Arc::clone(&entry.session))
        }
        .ok_or_else(|| {
            HostFileError::NotFound(format!(
                "staged upload session `{}` not found or expired",
                req.upload_id
            ))
        })?;

        let mut sess = session_arc.lock().await;
        if Instant::now() >= sess.deadline {
            drop(sess);
            self.remove_entry(req.upload_id);
            return Err(HostFileError::NotFound(format!(
                "staged upload session `{}` expired",
                req.upload_id
            )));
        }
        if req.offset != sess.bytes_received {
            return Err(HostFileError::Conflict(format!(
                "unexpected chunk offset {} (expected {})",
                req.offset, sess.bytes_received
            )));
        }

        let mut file = sess.file.take().ok_or_else(|| {
            HostFileError::Conflict("staged upload session is already finalized".to_owned())
        })?;
        let mut hasher = std::mem::replace(&mut sess.hasher, Sha256::new());
        let data_b64 = req.data_b64;
        let bytes_received = sess.bytes_received;
        let total_size = sess.total_size;

        let outcome = tokio::task::spawn_blocking(move || {
            let raw_chunk = match B64.decode(data_b64.as_bytes()) {
                Ok(b) => b,
                Err(err) => {
                    return AppendBlockingOutcome::Rejected {
                        file,
                        hasher,
                        err: HostFileError::InvalidInput(format!("invalid base64 chunk: {err}")),
                    };
                }
            };
            if raw_chunk.is_empty() || raw_chunk.len() > HOST_FILE_CHUNK_BYTES {
                return AppendBlockingOutcome::Rejected {
                    file,
                    hasher,
                    err: HostFileError::InvalidInput(format!(
                        "chunk size {} must be 1..={HOST_FILE_CHUNK_BYTES} bytes",
                        raw_chunk.len()
                    )),
                };
            }
            let Some(next_total) = bytes_received.checked_add(raw_chunk.len() as u64) else {
                return AppendBlockingOutcome::Rejected {
                    file,
                    hasher,
                    err: HostFileError::InvalidInput("staged file size overflow".to_owned()),
                };
            };
            if next_total > total_size || next_total > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
                return AppendBlockingOutcome::Rejected {
                    file,
                    hasher,
                    err: HostFileError::InvalidInput(format!(
                        "appended chunk exceeds declared total_size ({total_size} bytes)"
                    )),
                };
            }
            if let Err(io_err) = file.write_all(&raw_chunk) {
                drop(file);
                return AppendBlockingOutcome::IoFailed(io_err);
            }
            hasher.update(&raw_chunk);
            AppendBlockingOutcome::Written {
                file,
                hasher,
                next_total,
            }
        })
        .await
        .map_err(|err| HostFileError::Io(io::Error::other(format!("append join failed: {err}"))))?;

        let next_total = match outcome {
            AppendBlockingOutcome::Written {
                file,
                hasher,
                next_total,
            } => {
                sess.file = Some(file);
                sess.hasher = hasher;
                next_total
            }
            AppendBlockingOutcome::Rejected { file, hasher, err } => {
                sess.file = Some(file);
                sess.hasher = hasher;
                return Err(err);
            }
            AppendBlockingOutcome::IoFailed(io_err) => {
                drop(sess);
                self.remove_entry(req.upload_id);
                return Err(HostFileError::Io(io_err));
            }
        };

        sess.bytes_received = next_total;
        let new_deadline = Instant::now() + STAGED_FILE_TTL;
        let new_expires = Utc::now() + ChronoDuration::seconds(STAGED_FILE_TTL_SECS as i64);
        sess.deadline = new_deadline;
        sess.expires_at = new_expires;
        let result = HostFileWriteStaged {
            upload_id: sess.upload_id,
            path: sess.canon_target.to_string_lossy().into_owned(),
            bytes_received: sess.bytes_received,
            expires_at: sess.expires_at,
        };
        drop(sess);

        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get_mut(&req.upload_id) {
                entry.deadline = new_deadline;
            }
        }

        Ok(result)
    }

    pub async fn commit(
        &self,
        jail: HostFileJail,
        req: CommitHostFileWriteRequest,
    ) -> Result<HostFileWriteResult, HostFileError> {
        self.evict_expired();

        let entry = self.remove_entry(req.upload_id).ok_or_else(|| {
            HostFileError::NotFound(format!(
                "staged upload session `{}` not found or expired",
                req.upload_id
            ))
        })?;

        let mut sess = entry.session.lock().await;
        if Instant::now() >= sess.deadline {
            return Err(HostFileError::NotFound(format!(
                "staged upload session `{}` expired before commit",
                req.upload_id
            )));
        }
        if sess.bytes_received != sess.total_size {
            return Err(HostFileError::InvalidInput(format!(
                "incomplete upload: received {} of {} declared bytes",
                sess.bytes_received, sess.total_size
            )));
        }

        let computed_sha256 = hex::encode(sess.hasher.clone().finalize());
        if let Some(ref exp_content) = req.expected_content_sha256
            && !exp_content.eq_ignore_ascii_case(&computed_sha256)
        {
            return Err(HostFileError::Conflict(format!(
                "uploaded content sha256 mismatch (expected {exp_content}, computed {computed_sha256})"
            )));
        }

        let file = sess.file.take().ok_or_else(|| {
            HostFileError::Conflict("staged upload session handle missing".to_owned())
        })?;
        let target_raw = sess.target_raw.clone();
        let temp_path = sess.temp_path.clone();
        let temp_name = sess.temp_name.clone();
        let bytes_written = sess.bytes_received;
        let expected_sha256 = sess.expected_sha256.clone();
        let create_backup = sess.create_backup;
        let mode = sess.mode;
        // Mark committed = true ONLY because TempFileGuard now owns temp_path cleanup.
        sess.committed = true;
        drop(sess);

        tokio::task::spawn_blocking(move || {
            let mut guard = TempFileGuard::new(temp_path.clone());
            let sync_res = file.sync_all();
            drop(file);
            sync_res?;
            let res = commit_temp_to_target_blocking(
                &jail,
                CommitTempParams {
                    target_raw: &target_raw,
                    temp_path: &temp_path,
                    temp_name: OsStr::new(&temp_name),
                    bytes_written,
                    new_sha256: computed_sha256,
                    expected_sha256: expected_sha256.as_deref(),
                    create_backup,
                    requested_mode: mode,
                },
            )?;
            guard.disarm();
            Ok::<HostFileWriteResult, HostFileError>(res)
        })
        .await
        .map_err(|err| HostFileError::Io(io::Error::other(format!("commit join failed: {err}"))))?
    }

    pub fn abort(&self, req: AbortHostFileWriteRequest) -> bool {
        self.evict_expired();
        let removed = self.remove_entry(req.upload_id);
        if let Some(entry) = removed {
            if let Ok(mut guard) = entry.session.try_lock() {
                guard.file = None;
            }
            unlink_if_exists(&entry.temp_path);
            true
        } else {
            false
        }
    }

    /// Evicts every expired session and unlinks its orphan `.k8sagents-tmp-*` sibling file.
    pub fn evict_expired(&self) {
        let now = Instant::now();
        let expired: Vec<RegistryEntry> = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let keys: Vec<Uuid> = guard
                .iter()
                .filter(|(_, entry)| now >= entry.deadline)
                .map(|(k, _)| *k)
                .collect();
            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
        };
        for entry in expired {
            if let Ok(mut guard) = entry.session.try_lock() {
                guard.file = None;
            }
            unlink_if_exists(&entry.temp_path);
        }
    }

    /// Aborts every active staged upload session and removes orphan temp files (invoked on tunnel drop).
    pub fn abort_all(&self) {
        let drained: Vec<RegistryEntry> = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            if let Ok(mut guard) = entry.session.try_lock() {
                guard.file = None;
            }
            unlink_if_exists(&entry.temp_path);
        }
    }

    fn remove_entry(&self, upload_id: Uuid) -> Option<RegistryEntry> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&upload_id)
    }
}

impl Drop for StagedUploadManager {
    fn drop(&mut self) {
        self.abort_all();
    }
}

fn unlink_if_exists(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::debug!(
            path = %path.display(),
            error = %err,
            "failed to unlink staged upload temp file"
        );
    }
}
