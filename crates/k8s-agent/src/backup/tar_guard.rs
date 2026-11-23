//! Zip-Slip, directory traversal, hardlink, and chained symlink containment guards for `volume_dir` tar streams.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

const MAX_SYMLINK_HOPS: usize = 32;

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

pub(crate) fn validate_rel_archive_path(raw: &[u8]) -> Result<PathBuf, VolumeTarError> {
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
            Component::Normal(_) | Component::CurDir => {}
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

pub(crate) fn validate_link_target(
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

/// Resolves an archive path + optional symlink target through known archive symlinks to defeat chained `..` escapes.
pub(crate) fn verify_virtual_symlink_chain_confined(
    pending_symlinks: &HashMap<PathBuf, PathBuf>,
    rel_entry: &Path,
    symlink_target: Option<&Path>,
) -> Result<(), VolumeTarError> {
    let mut stack: Vec<String> = Vec::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    if let Some(target) = symlink_target {
        if let Some(parent) = rel_entry.parent() {
            for c in parent.components() {
                if let Component::Normal(s) = c {
                    queue.push_back(s.to_string_lossy().into_owned());
                }
            }
        }
        // Resolve the parent prefix first through existing symlinks before stepping through `target`.
        let mut hops = 0usize;
        while let Some(seg) = queue.pop_front() {
            match seg.as_str() {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(VolumeTarError::UnsafeLink(
                            target.display().to_string(),
                            "symlink parent escapes archive root",
                        ));
                    }
                }
                part => {
                    stack.push(part.to_owned());
                    let cur: PathBuf = stack.iter().collect();
                    if let Some(mapped) = pending_symlinks.get(&cur) {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(VolumeTarError::UnsafeLink(
                                rel_entry.display().to_string(),
                                "symlink chain exceeds max depth",
                            ));
                        }
                        stack.pop();
                        prepend_path_segments(&mut queue, mapped)?;
                    }
                }
            }
        }
        prepend_path_segments(&mut queue, target)?;
        while let Some(seg) = queue.pop_front() {
            match seg.as_str() {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(VolumeTarError::UnsafeLink(
                            target.display().to_string(),
                            "chained symlink target resolves outside archive root",
                        ));
                    }
                }
                part => {
                    stack.push(part.to_owned());
                    let cur: PathBuf = stack.iter().collect();
                    if let Some(mapped) = pending_symlinks.get(&cur) {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(VolumeTarError::UnsafeLink(
                                rel_entry.display().to_string(),
                                "symlink chain exceeds max depth",
                            ));
                        }
                        stack.pop();
                        prepend_path_segments(&mut queue, mapped)?;
                    }
                }
            }
        }
        return Ok(());
    }

    for c in rel_entry.components() {
        if let Component::Normal(s) = c {
            queue.push_back(s.to_string_lossy().into_owned());
        }
    }
    let mut hops = 0usize;
    while let Some(seg) = queue.pop_front() {
        match seg.as_str() {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(VolumeTarError::UnsafePath(
                        rel_entry.display().to_string(),
                        "resolved archive path escapes root via symlink",
                    ));
                }
            }
            part => {
                stack.push(part.to_owned());
                let cur: PathBuf = stack.iter().collect();
                if let Some(mapped) = pending_symlinks.get(&cur) {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(VolumeTarError::UnsafeLink(
                            rel_entry.display().to_string(),
                            "symlink chain exceeds max depth",
                        ));
                    }
                    stack.pop();
                    prepend_path_segments(&mut queue, mapped)?;
                }
            }
        }
    }
    Ok(())
}

fn prepend_path_segments(queue: &mut VecDeque<String>, path: &Path) -> Result<(), VolumeTarError> {
    let mut segs = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(s) => segs.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => segs.push("..".to_owned()),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                return Err(VolumeTarError::UnsafeLink(
                    path.display().to_string(),
                    "absolute symlink component rejected",
                ));
            }
        }
    }
    for s in segs.into_iter().rev() {
        queue.push_front(s);
    }
    Ok(())
}

/// Walks a live symlink chain on disk from `canonical_base` to reject chained escapes even if targets do not exist.
pub(crate) fn verify_disk_symlink_confined(
    canonical_base: &Path,
    dest: &Path,
) -> Result<(), VolumeTarError> {
    if let Ok(canon) = fs::canonicalize(dest)
        && !canon.starts_with(canonical_base)
    {
        return Err(VolumeTarError::UnsafeLink(
            dest.display().to_string(),
            "canonical symlink target escapes base directory",
        ));
    }
    let Ok(rel) = dest.strip_prefix(canonical_base) else {
        return Err(VolumeTarError::UnsafeLink(
            dest.display().to_string(),
            "symlink outside base directory",
        ));
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut queue: VecDeque<std::ffi::OsString> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let mut hops = 0usize;

    while let Some(seg) = queue.pop_front() {
        if seg == "." || seg.is_empty() {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(VolumeTarError::UnsafeLink(
                    dest.display().to_string(),
                    "disk symlink chain escapes base directory",
                ));
            }
            continue;
        }
        stack.push(seg);
        let probe = stack
            .iter()
            .fold(canonical_base.to_path_buf(), |acc, s| acc.join(s));
        if let Ok(meta) = fs::symlink_metadata(&probe)
            && meta.file_type().is_symlink()
        {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(VolumeTarError::UnsafeLink(
                    dest.display().to_string(),
                    "disk symlink chain exceeds max depth",
                ));
            }
            let target = fs::read_link(&probe)?;
            if target.is_absolute() {
                return Err(VolumeTarError::UnsafeLink(
                    target.display().to_string(),
                    "absolute disk symlink target rejected",
                ));
            }
            stack.pop();
            let mut rev = Vec::new();
            for c in target.components() {
                match c {
                    Component::Normal(s) => rev.push(s.to_os_string()),
                    Component::ParentDir => rev.push(std::ffi::OsString::from("..")),
                    Component::CurDir => {}
                    Component::RootDir | Component::Prefix(_) => {
                        return Err(VolumeTarError::UnsafeLink(
                            target.display().to_string(),
                            "non-relative disk symlink component",
                        ));
                    }
                }
            }
            for s in rev.into_iter().rev() {
                queue.push_front(s);
            }
        }
    }
    Ok(())
}

pub(crate) fn to_tar_slash_path(rel: &Path) -> Result<String, VolumeTarError> {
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

pub(crate) fn ensure_ancestors_confined(
    canonical_base: &Path,
    dest: &Path,
) -> Result<(), VolumeTarError> {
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
            Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(err) => return Err(VolumeTarError::Io(err)),
        }
    }
    Ok(())
}
