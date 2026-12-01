//! Zip-Slip and symlink-escape safe tar streaming pack & unpack for `volume_dir` backups.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use common::BackupRunId;
use tar::{Archive, Builder, EntryType, Header};

pub use super::tar_guard::VolumeTarError;
use super::tar_guard::{
    ensure_ancestors_confined, to_tar_slash_path, validate_link_target, validate_rel_archive_path,
    verify_disk_symlink_confined, verify_virtual_symlink_chain_confined,
};

fn pack_recursive<W: Write>(
    canonical_base: &Path,
    cur_dir: &Path,
    rel_prefix: &Path,
    builder: &mut Builder<W>,
) -> Result<(), VolumeTarError> {
    let mut children = Vec::new();
    for entry in fs::read_dir(cur_dir)? {
        children.push(entry?.path());
    }
    children.sort();

    for path in children {
        let name = path
            .file_name()
            .ok_or_else(|| VolumeTarError::InvalidRoot("missing entry filename".to_owned()))?;
        let rel_path = rel_prefix.join(name);
        let tar_path = to_tar_slash_path(&rel_path)?;
        let meta = fs::symlink_metadata(&path)?;
        let ftype = meta.file_type();

        if ftype.is_symlink() {
            let target = fs::read_link(&path)?;
            let target_str = target.to_str().ok_or_else(|| {
                VolumeTarError::UnsafeLink("<non-utf8>".to_owned(), "non-UTF-8 symlink target")
            })?;
            let _ = validate_link_target(&rel_path, target_str.as_bytes(), false)?;
            verify_disk_symlink_confined(canonical_base, &path)?;
            let mut hdr = Header::new_ustar();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            builder.append_link(&mut hdr, &tar_path, &target)?;
        } else if ftype.is_dir() {
            let canon_dir = fs::canonicalize(&path)?;
            if !canon_dir.starts_with(canonical_base) {
                return Err(VolumeTarError::UnsafePath(
                    tar_path,
                    "directory escapes canonical base",
                ));
            }
            let mut hdr = Header::new_ustar();
            hdr.set_metadata(&meta);
            hdr.set_entry_type(EntryType::Directory);
            hdr.set_size(0);
            builder.append_data(&mut hdr, &tar_path, io::empty())?;
            pack_recursive(canonical_base, &path, &rel_path, builder)?;
        } else if ftype.is_file() {
            let mut hdr = Header::new_ustar();
            hdr.set_metadata(&meta);
            hdr.set_entry_type(EntryType::Regular);
            let mut f = File::open(&path)?;
            builder.append_data(&mut hdr, &tar_path, &mut f)?;
        } else {
            return Err(VolumeTarError::UnsupportedEntry(tar_path));
        }
    }
    Ok(())
}

/// Deterministically packs `base_dir` into a streaming tar archive without following escaping symlinks.
pub fn pack_volume_dir<W: Write>(base_dir: &Path, writer: W) -> Result<(), VolumeTarError> {
    let canonical_base = fs::canonicalize(base_dir).map_err(|err| {
        VolumeTarError::InvalidRoot(format!("cannot resolve {}: {err}", base_dir.display()))
    })?;
    if !canonical_base.is_dir() {
        return Err(VolumeTarError::InvalidRoot(format!(
            "{} is not a directory",
            canonical_base.display()
        )));
    }
    let mut builder = Builder::new(writer);
    builder.follow_symlinks(false);
    pack_recursive(
        &canonical_base,
        &canonical_base,
        Path::new(""),
        &mut builder,
    )?;
    builder.finish()?;
    Ok(())
}

fn create_symlink_safe(
    target: &Path,
    dest: &Path,
    is_dir_hint: bool,
) -> Result<(), VolumeTarError> {
    #[cfg(unix)]
    {
        let _ = is_dir_hint;
        std::os::unix::fs::symlink(target, dest)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        if is_dir_hint {
            std::os::windows::fs::symlink_dir(target, dest)?;
        } else {
            std::os::windows::fs::symlink_file(target, dest)?;
        }
        Ok(())
    }
}

/// Validates and unpacks a tar stream into `target_dir` (`dry_run` verifies full stream without disk writes).
pub fn unpack_volume_dir<R: Read>(
    reader: R,
    target_dir: &Path,
    dry_run: bool,
) -> Result<u64, VolumeTarError> {
    let canonical_base = if dry_run {
        target_dir.to_path_buf()
    } else {
        fs::create_dir_all(target_dir)?;
        fs::canonicalize(target_dir)?
    };

    let mut archive = Archive::new(reader);
    let mut pending_symlinks: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut count = 0_u64;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path_bytes().into_owned();
        let rel_path = validate_rel_archive_path(&raw_path)?;
        verify_virtual_symlink_chain_confined(&pending_symlinks, &rel_path, None)?;
        let entry_type = entry.header().entry_type();

        match entry_type {
            EntryType::Regular | EntryType::Directory => {}
            EntryType::Symlink => {
                let raw_link = entry
                    .link_name_bytes()
                    .ok_or_else(|| {
                        VolumeTarError::UnsafeLink(
                            rel_path.display().to_string(),
                            "symlink entry missing link target",
                        )
                    })?
                    .into_owned();
                let safe_link = validate_link_target(&rel_path, &raw_link, false)?;
                verify_virtual_symlink_chain_confined(
                    &pending_symlinks,
                    &rel_path,
                    Some(&safe_link),
                )?;
                if !dry_run {
                    let dest = canonical_base.join(&rel_path);
                    ensure_ancestors_confined(&canonical_base, &dest)?;
                    if fs::symlink_metadata(&dest).is_ok() {
                        fs::remove_file(&dest)?;
                    }
                    let hint = dest
                        .parent()
                        .map(|p| p.join(&safe_link).is_dir())
                        .unwrap_or(false);
                    create_symlink_safe(&safe_link, &dest, hint)?;
                    if let Err(err) = verify_disk_symlink_confined(&canonical_base, &dest) {
                        if let Err(rm_err) = fs::remove_file(&dest) {
                            tracing::debug!(error = %rm_err, "failed removing unsafe symlink");
                        }
                        return Err(err);
                    }
                }
                pending_symlinks.insert(rel_path, safe_link);
                count += 1;
                continue;
            }
            EntryType::Link => {
                let raw_link = entry
                    .link_name_bytes()
                    .ok_or_else(|| {
                        VolumeTarError::UnsafeLink(
                            rel_path.display().to_string(),
                            "hardlink entry missing link target",
                        )
                    })?
                    .into_owned();
                let safe_link = validate_link_target(&rel_path, &raw_link, true)?;
                verify_virtual_symlink_chain_confined(&pending_symlinks, &safe_link, None)?;
                if !dry_run {
                    let src = canonical_base.join(&safe_link);
                    let dest = canonical_base.join(&rel_path);
                    ensure_ancestors_confined(&canonical_base, &dest)?;
                    verify_disk_symlink_confined(&canonical_base, &src)?;
                    let canon_src = fs::canonicalize(&src)?;
                    if !canon_src.starts_with(&canonical_base) {
                        return Err(VolumeTarError::UnsafeLink(
                            safe_link.display().to_string(),
                            "hardlink source outside target root",
                        ));
                    }
                    if fs::symlink_metadata(&dest).is_ok() {
                        fs::remove_file(&dest)?;
                    }
                    fs::hard_link(&canon_src, &dest)?;
                }
                count += 1;
                continue;
            }
            _ => {
                return Err(VolumeTarError::UnsupportedEntry(
                    rel_path.display().to_string(),
                ));
            }
        }

        if dry_run {
            io::copy(&mut entry, &mut io::sink())?;
        } else {
            let dest = canonical_base.join(&rel_path);
            ensure_ancestors_confined(&canonical_base, &dest)?;
            if entry_type == EntryType::Directory {
                match fs::symlink_metadata(&dest) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(VolumeTarError::UnsafeLink(
                            dest.display().to_string(),
                            "target directory is an existing symlink",
                        ));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&dest)?,
                    Err(err) => return Err(VolumeTarError::Io(err)),
                }
            } else {
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_symlink()
                {
                    fs::remove_file(&dest)?;
                }
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    let safe_mode = entry.header().mode().unwrap_or(0o600) & 0o777;
                    opts.mode(safe_mode);
                }
                let mut out_file = opts.open(&dest)?;
                io::copy(&mut entry, &mut out_file)?;
                out_file.flush()?;
            }
        }
        count += 1;
    }
    for (rel_path, link_target) in &pending_symlinks {
        verify_virtual_symlink_chain_confined(&pending_symlinks, rel_path, Some(link_target))?;
        if !dry_run {
            let dest = canonical_base.join(rel_path);
            verify_disk_symlink_confined(&canonical_base, &dest)?;
        }
    }
    Ok(count)
}

/// RAII staging directory cleaner removing `.staging.<run_id>` on error or early return.
pub struct StagingDirGuard(Option<PathBuf>);

impl StagingDirGuard {
    pub fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.0
            && let Err(err) = fs::remove_dir_all(dir)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %dir.display(), error = %err, "cleanup staging restore dir failed");
        }
    }
}

/// Phase reported to [`atomic_swap_staging_dir_with_hook`] for deterministic rollback testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapPhase {
    PreRenameToTarget,
    PostRenameSync,
}

/// Creates a clean sibling `.staging.<run_id>` directory for atomic `volume_dir` staging,
/// enforcing preflight disk headroom and rejecting `target_dir == allowed_root`.
pub fn prepare_staging_dir(
    target_dir: &Path,
    allowed_roots: &[PathBuf],
    run_id: BackupRunId,
) -> io::Result<(PathBuf, StagingDirGuard)> {
    prepare_staging_dir_with_headroom(target_dir, allowed_roots, run_id, None)
}

/// Creates a clean sibling `.staging.<run_id>` directory with explicit `min_free_bytes` disk headroom check.
pub fn prepare_staging_dir_with_headroom(
    target_dir: &Path,
    allowed_roots: &[PathBuf],
    run_id: BackupRunId,
    min_free_bytes: Option<u64>,
) -> io::Result<(PathBuf, StagingDirGuard)> {
    let parent = target_dir.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore target_dir lacks parent",
        )
    })?;
    let canon_target = super::path_jail::canonicalize_with_ancestor(target_dir)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let norm_target = super::path_jail::normalize_for_compare(&canon_target);
    let canon_parent = super::path_jail::canonicalize_with_ancestor(parent)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let norm_parent = super::path_jail::normalize_for_compare(&canon_parent);

    let mut parent_contained = false;
    for root in allowed_roots {
        let Ok(canon_root) = super::path_jail::canonicalize_with_ancestor(root) else {
            continue;
        };
        let norm_root = super::path_jail::normalize_for_compare(&canon_root);
        if norm_target == norm_root {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "restore target_dir cannot equal allowed volume root; sibling staging dir would escape root",
            ));
        }
        if norm_parent == norm_root || norm_parent.starts_with(&norm_root) {
            parent_contained = true;
        }
    }
    if !parent_contained {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging parent directory escapes configured AGENT_ALLOWED_VOLUME_ROOTS",
        ));
    }

    fs::create_dir_all(parent)?;
    super::storage_guard::check_disk_headroom(parent, min_free_bytes)
        .map_err(|err| io::Error::other(err.to_string()))?;

    let staging = parent.join(format!(".staging.{run_id}"));
    if fs::symlink_metadata(&staging).is_ok() {
        fs::remove_dir_all(&staging)?;
    }
    let builder = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        }
        #[cfg(not(unix))]
        {
            fs::DirBuilder::new()
        }
    };
    builder.create(&staging)?;
    Ok((staging.clone(), StagingDirGuard(Some(staging))))
}

fn sync_dir_best_effort(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let handle = File::open(dir)?;
        if let Err(err) = handle.sync_all() {
            // Some virtual/network filesystems return EINVAL on directory fsync; surface real I/O errors.
            if err.raw_os_error() != Some(22) {
                return Err(err);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn rollback_from_pre_restore(staging: &Path, target_dir: &Path, pre_restore: Option<&Path>) {
    if fs::symlink_metadata(target_dir).is_ok() {
        if fs::symlink_metadata(staging).is_err() {
            if let Err(err) = fs::rename(target_dir, staging) {
                tracing::error!(error = %err, "failed moving failed swap target back to staging");
                if let Err(rm_err) = fs::remove_dir_all(target_dir) {
                    tracing::error!(error = %rm_err, "failed removing partial target before rollback");
                }
            }
        } else if let Err(rm_err) = fs::remove_dir_all(target_dir) {
            tracing::error!(error = %rm_err, "failed removing partial target before rollback");
        }
    }
    if let Some(backup) = pre_restore
        && let Err(rb_err) = fs::rename(backup, target_dir)
    {
        tracing::error!(error = %rb_err, "rollback rename from .pre-restore failed after swap error");
    }
}

/// Atomically swaps `.staging.<run_id>` into `target_dir` via `.pre-restore.<run_id>`, rolling back on failure.
pub fn atomic_swap_staging_dir(
    guard: &mut StagingDirGuard,
    target_dir: &Path,
    run_id: BackupRunId,
) -> io::Result<()> {
    atomic_swap_staging_dir_with_hook(guard, target_dir, run_id, |_| Ok(()))
}

/// Atomically swaps `.staging.<run_id>` into `target_dir` with a phase hook for deterministic failure injection.
pub fn atomic_swap_staging_dir_with_hook<F>(
    guard: &mut StagingDirGuard,
    target_dir: &Path,
    run_id: BackupRunId,
    mut hook: F,
) -> io::Result<()>
where
    F: FnMut(SwapPhase) -> io::Result<()>,
{
    let staging = guard
        .0
        .take()
        .ok_or_else(|| io::Error::other("staging directory already consumed"))?;
    let parent = target_dir.parent().ok_or_else(|| {
        guard.0 = Some(staging.clone());
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore target_dir lacks parent",
        )
    })?;
    let pre_restore = parent.join(format!(".pre-restore.{run_id}"));
    if fs::symlink_metadata(&pre_restore).is_ok()
        && let Err(err) = fs::remove_dir_all(&pre_restore)
    {
        guard.0 = Some(staging);
        return Err(err);
    }

    match fs::symlink_metadata(target_dir) {
        Ok(_) => {
            if let Err(err) = fs::rename(target_dir, &pre_restore) {
                guard.0 = Some(staging);
                return Err(err);
            }
            if let Err(err) = hook(SwapPhase::PreRenameToTarget)
                .and_then(|()| fs::rename(&staging, target_dir))
                .and_then(|()| sync_dir_best_effort(target_dir))
                .and_then(|()| sync_dir_best_effort(parent))
                .and_then(|()| hook(SwapPhase::PostRenameSync))
            {
                rollback_from_pre_restore(&staging, target_dir, Some(&pre_restore));
                guard.0 = Some(staging);
                return Err(err);
            }
            if let Err(err) = fs::remove_dir_all(&pre_restore) {
                tracing::debug!(path = %pre_restore.display(), error = %err, "cleanup .pre-restore dir failed");
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Err(err) = hook(SwapPhase::PreRenameToTarget)
                .and_then(|()| fs::rename(&staging, target_dir))
                .and_then(|()| sync_dir_best_effort(target_dir))
                .and_then(|()| sync_dir_best_effort(parent))
                .and_then(|()| hook(SwapPhase::PostRenameSync))
            {
                rollback_from_pre_restore(&staging, target_dir, None);
                guard.0 = Some(staging);
                return Err(err);
            }
        }
        Err(err) => {
            guard.0 = Some(staging);
            return Err(err);
        }
    }
    Ok(())
}
