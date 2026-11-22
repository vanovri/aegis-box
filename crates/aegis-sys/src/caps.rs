//! Runtime host kernel capability probing (`HostCapabilities::probe()`).

use std::ffi::CStr;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::syscall::{
    openat2, pidfd_open, OpenHow, RESOLVE_NO_MAGICLINKS, SYS_USERFAULTFD_NR,
    UFFD_USER_MODE_ONLY_FLAG,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UffdAvailability {
    /// Full kernel + user-space fault handling enabled.
    KernelAndUser,
    /// `UFFD_USER_MODE_ONLY` active (unprivileged Linux >= 5.11 when allowed).
    UserModeOnly,
    /// `userfaultfd` restricted by sysctl/LSM; use CoW `mmap(MAP_PRIVATE)` fallback.
    FallbackMmapCow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub kernel_release: String,
    pub kernel_version: (u32, u32, u32),
    pub is_root: bool,
    pub host_uid: u32,
    pub host_gid: u32,
    pub unprivileged_userns: bool,
    pub clone3_supported: bool,
    pub pidfd_supported: bool,
    pub openat2_supported: bool,
    pub cgroup_v2_unified: bool,
    pub cgroup_v2_controllers: Vec<String>,
    pub cgroup_v2_writable: bool,
    pub overlayfs_supported: bool,
    pub overlayfs_userxattr: bool,
    pub userfaultfd_mode: UffdAvailability,
}

impl HostCapabilities {
    #[inline]
    pub fn probe_fast_uid() -> u32 {
        // SAFETY: `geteuid` has no failure modes or preconditions.
        unsafe { libc::geteuid() }
    }

    pub fn probe() -> Self {
        let (kernel_release, kernel_version) = probe_uname();
        // SAFETY: `geteuid`/`getegid` are pure thread-credential getters without failure modes.
        let (host_uid, host_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let is_root = host_uid == 0;

        let pidfd_supported = {
            // SAFETY: `getpid` returns current process ID.
            let self_pid = unsafe { libc::getpid() };
            pidfd_open(self_pid).is_ok()
        };

        let openat2_supported = openat2(
            libc::AT_FDCWD,
            c"/",
            OpenHow {
                flags: (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                mode: 0,
                resolve: RESOLVE_NO_MAGICLINKS,
            },
        )
        .is_ok();

        let (clone3_supported, unprivileged_userns) = probe_userns_and_clone3(is_root);

        let controllers_path = Path::new("/sys/fs/cgroup/cgroup.controllers");
        let cgroup_v2_unified = controllers_path.exists();
        let cgroup_v2_controllers = fs::read_to_string(controllers_path)
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let cgroup_v2_writable = probe_cgroup_writable();

        let filesystems = fs::read_to_string("/proc/filesystems").unwrap_or_default();
        let overlayfs_supported = filesystems
            .lines()
            .any(|line| line.split_whitespace().any(|tok| tok == "overlay"));
        let overlayfs_userxattr = overlayfs_supported
            && (kernel_version.0 > 5 || (kernel_version.0 == 5 && kernel_version.1 >= 11));

        let userfaultfd_mode = probe_uffd();

        Self {
            kernel_release,
            kernel_version,
            is_root,
            host_uid,
            host_gid,
            unprivileged_userns,
            clone3_supported,
            pidfd_supported,
            openat2_supported,
            cgroup_v2_unified,
            cgroup_v2_controllers,
            cgroup_v2_writable,
            overlayfs_supported,
            overlayfs_userxattr,
            userfaultfd_mode,
        }
    }
}

fn probe_uname() -> (String, (u32, u32, u32)) {
    // SAFETY: Zero-initialized `utsname` populated by `libc::uname`.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: Valid mutable pointer to stack `utsname`.
    let rc = unsafe { libc::uname(&raw mut uts) };
    if rc != 0 {
        return ("unknown".to_string(), (0, 0, 0));
    }
    // SAFETY: `uts.release` is a NUL-terminated char array set by the kernel.
    let rel = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let ver = parse_kernel_triple(&rel);
    (rel, ver)
}

fn parse_kernel_triple(rel: &str) -> (u32, u32, u32) {
    let prefix = rel.split('-').next().unwrap_or(rel);
    let mut parts = prefix
        .split('.')
        .map(|s| {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .map(|s| s.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn probe_userns_and_clone3(is_root: bool) -> (bool, bool) {
    // Probe via short-lived child process so parent namespaces remain untouched and 0 zombies remain.
    // SAFETY: Child executes only async-signal-safe `unshare` and `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return (false, is_root);
    }
    if pid == 0 {
        // SAFETY: Async-signal-safe `unshare` + `_exit` in single-threaded child.
        unsafe {
            let rc = libc::unshare(libc::CLONE_NEWUSER);
            libc::_exit(if rc == 0 { 0 } else { 1 });
        }
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: Reaping our own probe child synchronously.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if waited == pid || (waited < 0 && crate::syscall::raw_errno() != libc::EINTR) {
            break;
        }
    }
    let userns_ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    // Linux >= 5.3 implements SYS_clone3; probe null/0 size returns EINVAL (not ENOSYS).
    // SAFETY: Passing null/0 to `SYS_clone3` performs a pure kernel ENOSYS vs EINVAL check without cloning.
    let c3 = unsafe { libc::syscall(crate::syscall::SYS_CLONE3, std::ptr::null::<u8>(), 0usize) };
    let clone3_ok = !(c3 < 0 && crate::syscall::raw_errno() == libc::ENOSYS);
    (clone3_ok, userns_ok || is_root)
}

fn probe_cgroup_writable() -> bool {
    let base = Path::new("/sys/fs/cgroup");
    if !base.join("cgroup.controllers").exists() {
        return false;
    }
    // SAFETY: `getpid()` returns current process ID for unique probe directory name.
    let pid = unsafe { libc::getpid() };
    let probe_dir = base.join(format!("aegis-cap-probe-{pid}"));
    if fs::create_dir(&probe_dir).is_ok() {
        let _ = fs::remove_dir(&probe_dir);
        return true;
    }
    false
}

fn probe_uffd() -> UffdAvailability {
    // SAFETY: Probing `SYS_userfaultfd` with `O_CLOEXEC | O_NONBLOCK` and closing immediately.
    unsafe {
        let fd_full = libc::syscall(SYS_USERFAULTFD_NR, libc::O_CLOEXEC | libc::O_NONBLOCK);
        if fd_full >= 0 {
            let _ = libc::close(fd_full as libc::c_int);
            return UffdAvailability::KernelAndUser;
        }

        let fd_user = libc::syscall(
            SYS_USERFAULTFD_NR,
            libc::O_CLOEXEC | libc::O_NONBLOCK | UFFD_USER_MODE_ONLY_FLAG,
        );
        if fd_user >= 0 {
            let _ = libc::close(fd_user as libc::c_int);
            return UffdAvailability::UserModeOnly;
        }
    }
    UffdAvailability::FallbackMmapCow
}
