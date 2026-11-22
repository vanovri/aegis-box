//! TOCTOU-proof host-guest file injection & extraction (`SYS_openat2` `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`
//! plus pre-5.6 iterative `O_NOFOLLOW | O_PATH` VFS component-walk fallback).

use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};

use aegis_sys::syscall::{
    mkdirat_mode, openat2, openat_cloexec, readlinkat_string, OpenHow, RESOLVE_IN_ROOT,
    RESOLVE_NO_MAGICLINKS,
};
use aegis_sys::{SysError, SysFd};

use crate::error::{FsError, FsResult};

const MAX_FALLBACK_SYMLINK_HOPS: usize = 16;

fn clean_guest_rel_cstr(guest_rel_path: &str) -> FsResult<(String, CString)> {
    if guest_rel_path.contains('\0') {
        return Err(FsError::PathEscape(
            "NUL byte in guest relative path".to_string(),
        ));
    }
    let trimmed = guest_rel_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(FsError::PathEscape(
            "guest file path cannot refer to `/`".to_string(),
        ));
    }
    let c =
        CString::new(trimmed).map_err(|_| FsError::PathEscape("interior NUL byte".to_string()))?;
    Ok((trimmed.to_string(), c))
}

/// Safely injects `bytes` into `guest_rel_path` strictly confined inside `rootfs_fd` using
/// `SYS_openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`.
///
/// Immune to microsecond guest symlink-flipping TOCTOU attacks (`ln -sfn /etc/shadow /workspace/race`).
pub fn copy_into_sandbox(rootfs_fd: &SysFd, guest_rel_path: &str, bytes: &[u8]) -> FsResult<()> {
    let (trimmed, rel_c) = clean_guest_rel_cstr(guest_rel_path)?;

    // Ensure intermediate directories exist strictly inside `rootfs_fd` via `openat2(RESOLVE_IN_ROOT)` + `mkdirat`.
    ensure_parent_dirs_in_root(rootfs_fd, &trimmed)?;

    let how = OpenHow {
        flags: (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64,
        mode: 0o644,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };

    match openat2(rootfs_fd.as_raw_fd(), &rel_c, how) {
        Ok(owned) => {
            let mut file = fs::File::from(owned);
            file.write_all(bytes)?;
            Ok(())
        }
        Err(e) if e.errno() == Some(libc::ENOSYS) => {
            copy_into_sandbox_fallback_nofol(rootfs_fd, &trimmed, bytes)
        }
        Err(e) => Err(FsError::Sys(e)),
    }
}

/// Safely reads up to `max_bytes` from `guest_rel_path` strictly confined inside `rootfs_fd` using
/// `SYS_openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`.
pub fn read_from_sandbox(
    rootfs_fd: &SysFd,
    guest_rel_path: &str,
    max_bytes: usize,
) -> FsResult<Vec<u8>> {
    let (trimmed, rel_c) = clean_guest_rel_cstr(guest_rel_path)?;

    let how = OpenHow {
        flags: libc::O_RDONLY as u64,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };

    match openat2(rootfs_fd.as_raw_fd(), &rel_c, how) {
        Ok(owned) => read_capped_file(fs::File::from(owned), max_bytes),
        Err(e) if e.errno() == Some(libc::ENOSYS) => {
            read_from_sandbox_fallback_nofol(rootfs_fd, &trimmed, max_bytes)
        }
        Err(e) => Err(FsError::Sys(e)),
    }
}

fn read_capped_file(mut f: fs::File, max_bytes: usize) -> FsResult<Vec<u8>> {
    let mut out = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    (&mut f).take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(FsError::PathEscape(format!(
            "sandbox file exceeds max_bytes limit ({max_bytes})"
        )));
    }
    Ok(out)
}

fn ensure_parent_dirs_in_root(rootfs_fd: &SysFd, trimmed_rel: &str) -> FsResult<()> {
    let Some(parent) = Path::new(trimmed_rel).parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    let mut cur_fd = SysFd::new(openat_cloexec(
        rootfs_fd.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?)?;
    let mut accumulated = String::new();

    for comp in parent.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        let Some(seg_str) = seg.to_str() else {
            return Err(FsError::PathEscape("non-UTF8 path segment".to_string()));
        };
        let seg_c =
            CString::new(seg_str).map_err(|_| FsError::PathEscape("interior NUL".to_string()))?;

        if !accumulated.is_empty() {
            accumulated.push('/');
        }
        accumulated.push_str(seg_str);
        let acc_c = CString::new(accumulated.as_str())
            .map_err(|_| FsError::PathEscape("interior NUL".to_string()))?;

        match mkdirat_mode(cur_fd.as_raw_fd(), &seg_c, 0o755) {
            Ok(())
            | Err(SysError::Syscall {
                errno: libc::EEXIST,
                ..
            }) => {}
            Err(e) => return Err(FsError::Sys(e)),
        }

        // Advance `cur_fd` anchored at `rootfs_fd` via `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`.
        let dir_how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
            mode: 0,
            resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
        };
        match openat2(rootfs_fd.as_raw_fd(), &acc_c, dir_how) {
            Ok(next_owned) => cur_fd = SysFd::new(next_owned)?,
            Err(e) if e.errno() == Some(libc::ENOSYS) => {
                // Handled by `copy_into_sandbox_fallback_nofol` in caller.
                return Ok(());
            }
            Err(e) => return Err(FsError::Sys(e)),
        }
    }
    Ok(())
}

/// Iterative `O_NOFOLLOW | O_PATH` directory-descriptor walk fallback for pre-5.6 kernels,
/// manually resolving symlinks strictly inside `rootfs_fd`.
pub fn copy_into_sandbox_fallback_nofol(
    rootfs_fd: &SysFd,
    rel_path: &str,
    bytes: &[u8],
) -> FsResult<()> {
    let (parent_fd, leaf_name) = resolve_parent_nofol(rootfs_fd, rel_path, true)?;
    let leaf_c = CString::new(leaf_name)
        .map_err(|_| FsError::PathEscape("interior NUL in leaf".to_string()))?;
    let file_fd = openat_cloexec(
        parent_fd.as_raw_fd(),
        &leaf_c,
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
        0o644,
    )?;
    let mut f = fs::File::from(file_fd);
    f.write_all(bytes)?;
    Ok(())
}

/// Iterative `O_NOFOLLOW | O_PATH` read fallback for pre-5.6 kernels.
pub fn read_from_sandbox_fallback_nofol(
    rootfs_fd: &SysFd,
    rel_path: &str,
    max_bytes: usize,
) -> FsResult<Vec<u8>> {
    let mut current_rel = PathBuf::from(rel_path.trim_start_matches('/'));
    let mut hops = 0usize;

    loop {
        hops += 1;
        if hops > MAX_FALLBACK_SYMLINK_HOPS {
            return Err(FsError::PathEscape(
                "symlink loop in fallback walk".to_string(),
            ));
        }
        let rel_str = current_rel.to_string_lossy().into_owned();
        let (parent_fd, leaf_name) = resolve_parent_nofol(rootfs_fd, &rel_str, false)?;
        let leaf_c = CString::new(leaf_name.clone())
            .map_err(|_| FsError::PathEscape("interior NUL".to_string()))?;

        match openat_cloexec(
            parent_fd.as_raw_fd(),
            &leaf_c,
            libc::O_RDONLY | libc::O_NOFOLLOW,
            0,
        ) {
            Ok(owned) => return read_capped_file(fs::File::from(owned), max_bytes),
            Err(e) if e.errno() == Some(libc::ELOOP) => {
                let target = readlinkat_string(parent_fd.as_raw_fd(), &leaf_c)?;
                current_rel = rebase_in_root(&current_rel, &target);
            }
            Err(e) => return Err(FsError::Sys(e)),
        }
    }
}

fn resolve_parent_nofol(
    rootfs_fd: &SysFd,
    rel_path: &str,
    create_dirs: bool,
) -> FsResult<(SysFd, String)> {
    let mut logical = normalize_in_root(Path::new(rel_path));
    let mut hops = 0usize;

    'restart: loop {
        let comps: Vec<String> = logical
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if comps.is_empty() {
            return Err(FsError::PathEscape("empty target path".to_string()));
        }

        let mut dir_stack: Vec<SysFd> = Vec::with_capacity(comps.len());
        dir_stack.push(SysFd::new(openat_cloexec(
            rootfs_fd.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )?)?);

        for (idx, seg) in comps[..comps.len() - 1].iter().enumerate() {
            let seg_c = CString::new(seg.as_str())
                .map_err(|_| FsError::PathEscape("interior NUL".to_string()))?;
            let top = dir_stack.last().expect("root on stack");

            if create_dirs {
                match mkdirat_mode(top.as_raw_fd(), &seg_c, 0o755) {
                    Ok(())
                    | Err(SysError::Syscall {
                        errno: libc::EEXIST,
                        ..
                    }) => {}
                    Err(e) => return Err(FsError::Sys(e)),
                }
            }

            match openat_cloexec(
                top.as_raw_fd(),
                &seg_c,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            ) {
                Ok(next) => dir_stack.push(SysFd::new(next)?),
                Err(e) if e.errno() == Some(libc::ELOOP) => {
                    hops += 1;
                    if hops > MAX_FALLBACK_SYMLINK_HOPS {
                        return Err(FsError::PathEscape(
                            "too many symlink hops in directory walk".to_string(),
                        ));
                    }
                    let link_target = readlinkat_string(top.as_raw_fd(), &seg_c)?;
                    let prefix: PathBuf = comps[..=idx].iter().collect();
                    let rebased_prefix = rebase_in_root(&prefix, &link_target);
                    let suffix: PathBuf = comps[idx + 1..].iter().collect();
                    logical = normalize_in_root(&rebased_prefix.join(suffix));
                    continue 'restart;
                }
                Err(e) => return Err(FsError::Sys(e)),
            }
        }

        let final_dir = dir_stack.pop().expect("non-empty stack");
        let leaf = comps.last().expect("non-empty comps").clone();
        return Ok((final_dir, leaf));
    }
}

fn rebase_in_root(origin_path: &Path, target: &str) -> PathBuf {
    if target.starts_with('/') {
        normalize_in_root(Path::new(target.trim_start_matches('/')))
    } else {
        let base = origin_path
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        normalize_in_root(&base.join(target))
    }
}

fn normalize_in_root(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                // Clamped at `/` inside sandbox root (identical to Linux `RESOLVE_IN_ROOT` semantics)!
                let _ = out.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}
