//! Rootless user-namespace UID/GID mapper (`/proc/<pid>/setgroups`, `uid_map`, `gid_map`).
//!
//! Writes mapping entries directly to procfs via native Rust file I/O (zero shell-outs).

use std::fs;
use std::path::Path;

use crate::error::{SysError, SysResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdRange {
    pub inside_id: u32,
    pub outside_id: u32,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubordinateRange {
    pub start_id: u32,
    pub count: u32,
}

/// Parses `/etc/subuid` or `/etc/subgid` for the given username or numeric UID string.
pub fn parse_subid_content(content: &str, user_or_uid: &str) -> Vec<SubordinateRange> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(owner) = parts.next() else {
            continue;
        };
        let Some(start_s) = parts.next() else {
            continue;
        };
        let Some(count_s) = parts.next() else {
            continue;
        };
        if owner == user_or_uid {
            if let (Ok(start_id), Ok(count)) = (start_s.parse::<u32>(), count_s.parse::<u32>()) {
                if count > 0 {
                    out.push(SubordinateRange { start_id, count });
                }
            }
        }
    }
    out
}

/// Discovers subordinate UID/GID ranges from `/etc/subuid` and `/etc/subgid` if present.
pub fn discover_host_subids(uid: u32) -> (Vec<SubordinateRange>, Vec<SubordinateRange>) {
    let uid_str = uid.to_string();
    let username = std::env::var("USER").unwrap_or_else(|_| uid_str.clone());

    let parse_file = |p: &str| -> Vec<SubordinateRange> {
        let Ok(raw) = fs::read_to_string(p) else {
            return Vec::new();
        };
        let by_name = parse_subid_content(&raw, &username);
        if !by_name.is_empty() {
            by_name
        } else {
            parse_subid_content(&raw, &uid_str)
        }
    };

    (parse_file("/etc/subuid"), parse_file("/etc/subgid"))
}

/// Configures rootless single-UID (`0 -> host_uid`, `0 -> host_gid`) or custom multi-range
/// mappings for `child_pid` inside `CLONE_NEWUSER`.
///
/// Note: Direct unprivileged writes by a non-root user without `CAP_SETUID` on the host
/// strictly require `"deny"` in `/proc/<pid>/setgroups` and a single extent mapping
/// `inside_uid -> geteuid()` (count = 1). Privileged callers (`CAP_SETUID`) can write
/// multi-extent subordinate maps directly.
pub fn write_userns_id_maps(
    child_pid: i32,
    uid_ranges: &[IdRange],
    gid_ranges: &[IdRange],
    deny_setgroups: bool,
) -> SysResult<()> {
    let proc_dir = format!("/proc/{child_pid}");
    if !Path::new(&proc_dir).exists() {
        return Err(SysError::from_errno("open(/proc/<pid>)", libc::ESRCH));
    }

    if deny_setgroups {
        let setgroups_path = format!("{proc_dir}/setgroups");
        fs::write(&setgroups_path, b"deny\n").map_err(|e| {
            SysError::from_errno("write(setgroups)", e.raw_os_error().unwrap_or(libc::EIO))
        })?;
    }

    let format_ranges = |ranges: &[IdRange]| -> String {
        let mut buf = String::new();
        for r in ranges {
            buf.push_str(&format!("{} {} {}\n", r.inside_id, r.outside_id, r.count));
        }
        buf
    };

    let uid_map_body = format_ranges(uid_ranges);
    fs::write(format!("{proc_dir}/uid_map"), uid_map_body.as_bytes()).map_err(|e| {
        SysError::from_errno("write(uid_map)", e.raw_os_error().unwrap_or(libc::EIO))
    })?;

    let gid_map_body = format_ranges(gid_ranges);
    fs::write(format!("{proc_dir}/gid_map"), gid_map_body.as_bytes()).map_err(|e| {
        SysError::from_errno("write(gid_map)", e.raw_os_error().unwrap_or(libc::EIO))
    })?;

    Ok(())
}

/// Applies the standard rootless sandbox identity map (`0 -> host_euid`, `0 -> host_egid`).
pub fn write_default_rootless_id_map(child_pid: i32) -> SysResult<()> {
    // SAFETY: Pure credential queries `geteuid` and `getegid`.
    let (host_uid, host_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let is_root = host_uid == 0;

    let mut uid_ranges = vec![IdRange {
        inside_id: 0,
        outside_id: host_uid,
        count: 1,
    }];
    let mut gid_ranges = vec![IdRange {
        inside_id: 0,
        outside_id: host_gid,
        count: 1,
    }];

    // When running with host root (`CAP_SETUID`/`CAP_SETGID`), map 65536 subordinate IDs as well
    // so multi-UID container layers (`nobody` 65534, `daemon` 1..1000) work seamlessly.
    if is_root {
        uid_ranges.push(IdRange {
            inside_id: 1,
            outside_id: 100_000,
            count: 65_535,
        });
        gid_ranges.push(IdRange {
            inside_id: 1,
            outside_id: 100_000,
            count: 65_535,
        });
    }

    write_userns_id_maps(child_pid, &uid_ranges, &gid_ranges, !is_root)
}
