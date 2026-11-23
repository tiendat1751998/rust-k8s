//! Zip-Slip and symlink-escape safe tar streaming pack & unpack for `volume_dir` backups.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use tar::{Archive, Builder, EntryType, Header};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VolumeTarError {
    #[error("unsafe archive path '{0}': {1}")]
    UnsafePath(String, &'static str),
    #[error("unsafe symlink or hardlink target '{0}': {1}")]
    UnsafeLink(String, &'static str),
    #[error("unsupported tar entry type for '{0}'")]
    UnsupportedEntry(String),
    #[error("volume directory error: {0}")]
    InvalidRoot(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn validate_rel_archive_path(raw: &[u8]) -> Result<PathBuf, VolumeTarError> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| VolumeTarError::UnsafePath("<non-utf8>".to_owned(), "non-UTF-8 path"))?;
    if s.is_empty() || s.contains('\0') {
        return Err(VolumeTarError::UnsafePath(
            s.to_owned(),
            "empty or contains NUL",
        ));
    }
    if s.starts_with('/') || s.starts_with('\\') {
        return Err(VolumeTarError::UnsafePath(
            s.to_owned(),
            "absolute path prefix rejected",
        ));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(VolumeTarError::UnsafePath(
            s.to_owned(),
            "Windows drive prefix rejected",
        ));
    }

    let mut clean = PathBuf::new();
    for seg in s.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(VolumeTarError::UnsafePath(
                    s.to_owned(),
                    "parent directory traversal '..' rejected",
                ));
            }
            part => clean.push(part),
        }
    }

    for comp in clean.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VolumeTarError::UnsafePath(
                    s.to_owned(),
                    "disallowed path component",
                ));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(VolumeTarError::UnsafePath(
            s.to_owned(),
            "empty normalized archive path",
        ));
    }
    Ok(clean)
}

fn validate_link_target(
    entry_rel: &Path,
    raw_target: &[u8],
    is_hardlink: bool,
) -> Result<PathBuf, VolumeTarError> {
    let s = std::str::from_utf8(raw_target)
        .map_err(|_| VolumeTarError::UnsafeLink("<non-utf8>".to_owned(), "non-UTF-8 target"))?;
    if s.is_empty() || s.contains('\0') {
        return Err(VolumeTarError::UnsafeLink(
            s.to_owned(),
            "empty or NUL link target",
        ));
    }
    if s.starts_with('/') || s.starts_with('\\') {
        return Err(VolumeTarError::UnsafeLink(
            s.to_owned(),
            "absolute link target escapes archive root",
        ));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(VolumeTarError::UnsafeLink(
            s.to_owned(),
            "drive-prefixed link target rejected",
        ));
    }

    let mut stack: Vec<&str> = if is_hardlink {
        Vec::new()
    } else {
        entry_rel
            .parent()
            .into_iter()
            .flat_map(|p| p.components())
            .filter_map(|c| match c {
                Component::Normal(os) => os.to_str(),
                _ => None,
            })
            .collect()
    };

    for seg in s.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(VolumeTarError::UnsafeLink(
                        s.to_owned(),
                        "link target resolves outside base directory",
                    ));
                }
            }
            part => stack.push(part),
        }
    }

    if stack.is_empty() && is_hardlink {
        return Err(VolumeTarError::UnsafeLink(
            s.to_owned(),
            "hardlink cannot point to root directory",
        ));
    }
    let mut normalized = PathBuf::new();
    for seg in s.split(['/', '\\']) {
        if !seg.is_empty() {
            normalized.push(seg);
        }
    }
    Ok(normalized)
}

fn to_tar_slash_path(rel: &Path) -> Result<String, VolumeTarError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let piece = s.to_str().ok_or_else(|| {
                    VolumeTarError::UnsafePath("<non-utf8>".to_owned(), "non-UTF-8 segment")
                })?;
                if piece == ".." || piece.contains('\0') {
                    return Err(VolumeTarError::UnsafePath(
                        piece.to_owned(),
                        "unsafe path segment",
                    ));
                }
                parts.push(piece);
            }
            Component::CurDir => {}
            _ => {
                return Err(VolumeTarError::UnsafePath(
                    rel.display().to_string(),
                    "non-relative path segment",
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(VolumeTarError::UnsafePath(
            rel.display().to_string(),
            "empty tar path",
        ));
    }
    Ok(parts.join("/"))
}

fn pack_recursive<W: Write>(
    canonical_base: &Path,
    cur_dir: &Path,
    rel_prefix: &Path,
    builder: &mut Builder<W>,
) -> Result<(), VolumeTarError> {
    let mut children = Vec::new();
    for entry in fs::read_dir(cur_dir)? {
        let entry = entry?;
        children.push(entry.path());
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
            if let Ok(canon_target) = fs::canonicalize(&path)
                && !canon_target.starts_with(canonical_base)
            {
                return Err(VolumeTarError::UnsafeLink(
                    target_str.to_owned(),
                    "canonical symlink target escapes base directory",
                ));
            }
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

fn ensure_ancestors_confined(canonical_base: &Path, dest: &Path) -> Result<(), VolumeTarError> {
    let rel = dest.strip_prefix(canonical_base).map_err(|_| {
        VolumeTarError::UnsafePath(dest.display().to_string(), "escapes target root")
    })?;
    let mut cur = canonical_base.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    for comp in &components[..components.len() - 1] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VolumeTarError::UnsafeLink(
                        cur.display().to_string(),
                        "existing parent component is a symlink",
                    ));
                }
                if !meta.is_dir() {
                    return Err(VolumeTarError::UnsafePath(
                        cur.display().to_string(),
                        "parent path is not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(err) => return Err(VolumeTarError::Io(err)),
        }
    }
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
    let mut count = 0_u64;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path_bytes().into_owned();
        let rel_path = validate_rel_archive_path(&raw_path)?;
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
                }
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
                if !dry_run {
                    let src = canonical_base.join(&safe_link);
                    let dest = canonical_base.join(&rel_path);
                    ensure_ancestors_confined(&canonical_base, &dest)?;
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
    Ok(count)
}
