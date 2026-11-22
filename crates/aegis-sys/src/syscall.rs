//! Audited thin wrappers directly over Linux `libc` / `syscall` interfaces.
//!
//! Every `unsafe` block carries an explicit `// SAFETY:` proof covering pointer
//! validity, struct ABI alignment, `EINTR` handling, and descriptor ownership.

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::error::{SysError, SysResult};
use crate::seccomp::{SockFilter, SockFprog};

// Linux UAPI syscall numbers & flags (x86_64 & aarch64 unified 400+ table).
pub const SYS_PIDFD_SEND_SIGNAL: libc::c_long = 424;
pub const SYS_PIDFD_OPEN: libc::c_long = 434;
pub const SYS_CLONE3: libc::c_long = 435;
pub const SYS_CLOSE_RANGE: libc::c_long = 436;
pub const SYS_OPENAT2: libc::c_long = 437;

#[cfg(target_arch = "x86_64")]
pub const SYS_PIVOT_ROOT_NR: libc::c_long = 155;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIVOT_ROOT_NR: libc::c_long = 41;

#[cfg(target_arch = "x86_64")]
pub const SYS_SECCOMP_NR: libc::c_long = 317;
#[cfg(target_arch = "aarch64")]
pub const SYS_SECCOMP_NR: libc::c_long = 277;

#[cfg(target_arch = "x86_64")]
pub const SYS_MEMFD_CREATE_NR: libc::c_long = 319;
#[cfg(target_arch = "aarch64")]
pub const SYS_MEMFD_CREATE_NR: libc::c_long = 279;

#[cfg(target_arch = "x86_64")]
pub const SYS_EXECVEAT_NR: libc::c_long = 322;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXECVEAT_NR: libc::c_long = 281;

#[cfg(target_arch = "x86_64")]
pub const SYS_USERFAULTFD_NR: libc::c_long = 323;
#[cfg(target_arch = "aarch64")]
pub const SYS_USERFAULTFD_NR: libc::c_long = 282;

pub const CLONE_PIDFD_FLAG: u64 = 0x0000_1000;
pub const CLONE_NEWNS_FLAG: u64 = 0x0002_0000;
pub const CLONE_NEWCGROUP_FLAG: u64 = 0x0200_0000;
pub const CLONE_NEWUTS_FLAG: u64 = 0x0400_0000;
pub const CLONE_NEWIPC_FLAG: u64 = 0x0800_0000;
pub const CLONE_NEWUSER_FLAG: u64 = 0x1000_0000;
pub const CLONE_NEWPID_FLAG: u64 = 0x2000_0000;
pub const CLONE_NEWNET_FLAG: u64 = 0x4000_0000;
pub const CLONE_INTO_CGROUP_FLAG: u64 = 0x0002_0000_0000;

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;

pub const MFD_CLOEXEC_U: libc::c_uint = 0x0001;
pub const MFD_ALLOW_SEALING_U: libc::c_uint = 0x0002;

pub const F_ADD_SEALS_CMD: libc::c_int = 1033;
pub const F_GET_SEALS_CMD: libc::c_int = 1034;
pub const F_SEAL_SEAL_BIT: libc::c_int = 0x0001;
pub const F_SEAL_SHRINK_BIT: libc::c_int = 0x0002;
pub const F_SEAL_GROW_BIT: libc::c_int = 0x0004;
pub const F_SEAL_WRITE_BIT: libc::c_int = 0x0008;
pub const ALL_IMMUTABLE_SEALS: libc::c_int =
    F_SEAL_SEAL_BIT | F_SEAL_SHRINK_BIT | F_SEAL_GROW_BIT | F_SEAL_WRITE_BIT;

pub const SECCOMP_SET_MODE_FILTER_OP: libc::c_ulong = 1;
pub const SECCOMP_FILTER_FLAG_TSYNC_BIT: libc::c_ulong = 1;
pub const FICLONE_IOCTL: libc::c_ulong = 0x4004_9409;
pub const UFFD_USER_MODE_ONLY_FLAG: libc::c_int = 1;

/// Kernel `struct clone_args` (version 2, 88 bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, Default)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

const _: () = assert!(std::mem::size_of::<CloneArgs>() == 88);

/// Kernel `struct open_how` (24 bytes) for `SYS_openat2`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

const _: () = assert!(std::mem::size_of::<OpenHow>() == 24);

#[inline]
pub fn raw_errno() -> i32 {
    // SAFETY: `__errno_location()` always returns a valid thread-local `int*` on glibc/Linux.
    unsafe { *libc::__errno_location() }
}

pub fn eintr_retry<T, F>(syscall_name: &'static str, mut f: F) -> SysResult<T>
where
    F: FnMut() -> Result<T, i32>,
{
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(libc::EINTR) => continue,
            Err(e) => return Err(SysError::from_errno(syscall_name, e)),
        }
    }
}

/// Opens a race-free `pidfd` referencing `pid` with `O_CLOEXEC`.
pub fn pidfd_open(pid: i32) -> SysResult<OwnedFd> {
    // SAFETY: `SYS_PIDFD_OPEN` creates an `O_CLOEXEC` file descriptor by default (flags=0).
    let fd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_int, 0 as libc::c_uint) };
    if fd < 0 {
        return Err(SysError::from_errno("pidfd_open", raw_errno()));
    }
    // SAFETY: `fd >= 0` is a freshly allocated descriptor owned by caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Sends signal `sig` to the process referenced by `pidfd` without PID-recycling races.
pub fn pidfd_send_signal(pidfd: &impl AsRawFd, sig: i32) -> SysResult<()> {
    // SAFETY: Passing valid `pidfd` and null `siginfo_t*` (kernel synthesizes standard `SI_USER` info).
    let rc = unsafe {
        libc::syscall(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd.as_raw_fd(),
            sig as libc::c_int,
            ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if rc < 0 {
        Err(SysError::from_errno("pidfd_send_signal", raw_errno()))
    } else {
        Ok(())
    }
}

/// Waits on a specific `pidfd` via `waitid(P_PIDFD, ...)`.
/// When `peek_only` is `true`, sets `WNOHANG | WNOWAIT` so polling never consumes the zombie prior to `wait()`!
pub fn waitid_pidfd(pidfd: &impl AsRawFd, peek_only: bool) -> SysResult<Option<(i32, i32)>> {
    const P_PIDFD_IDTYPE: libc::idtype_t = 3;
    let options = libc::WEXITED
        | if peek_only {
            libc::WNOHANG | libc::WNOWAIT
        } else {
            0
        };

    eintr_retry("waitid", || {
        // SAFETY: Zero-initialized `siginfo_t` is valid out-parameter storage for `waitid`.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `P_PIDFD` (3) waits on `pidfd.as_raw_fd()` without PID reuse races.
        let rc = unsafe {
            libc::waitid(
                P_PIDFD_IDTYPE,
                pidfd.as_raw_fd() as libc::id_t,
                &raw mut info,
                options,
            )
        };
        if rc < 0 {
            return Err(raw_errno());
        }
        // SAFETY: Accessing POSIX `si_pid`, `si_code`, and `si_status` fields populated by `waitid`.
        unsafe {
            if info.si_pid() == 0 {
                return Ok(None);
            }
            let code = info.si_code;
            let status = info.si_status();
            if code == libc::CLD_EXITED {
                Ok(Some((status, 0)))
            } else {
                Ok(Some((128 + status, status)))
            }
        }
    })
}

/// Safe `SYS_openat2` wrapper enforcing `O_CLOEXEC` and caller `OpenHow` resolution flags.
pub fn openat2(dirfd: RawFd, rel_path: &CStr, mut how: OpenHow) -> SysResult<OwnedFd> {
    how.flags |= libc::O_CLOEXEC as u64;
    let fd = eintr_retry("openat2", || {
        // SAFETY: `rel_path` is a valid C string and `how` is a valid 24-byte `OpenHow` struct.
        let r = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                dirfd,
                rel_path.as_ptr(),
                &raw const how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if r < 0 {
            Err(raw_errno())
        } else {
            Ok(r as RawFd)
        }
    })?;
    // SAFETY: `fd` is a newly opened kernel file descriptor with `O_CLOEXEC` set.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Creates an anonymous file via `SYS_memfd_create` with `MFD_CLOEXEC | MFD_ALLOW_SEALING`.
pub fn memfd_create_sealable(name: &CStr) -> SysResult<OwnedFd> {
    // SAFETY: `name` is a valid NUL-terminated identifier <= 249 bytes.
    let fd = unsafe {
        libc::syscall(
            SYS_MEMFD_CREATE_NR,
            name.as_ptr(),
            MFD_CLOEXEC_U | MFD_ALLOW_SEALING_U,
        )
    };
    if fd < 0 {
        return Err(SysError::from_errno("memfd_create", raw_errno()));
    }
    // SAFETY: `fd >= 0` is uniquely owned by caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Applies `F_ADD_SEALS` to a sealable `memfd`.
pub fn fcntl_add_seals(fd: &impl AsRawFd, seals: i32) -> SysResult<()> {
    // SAFETY: `F_ADD_SEALS` takes an `int` bitmask of `F_SEAL_*` flags.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), F_ADD_SEALS_CMD, seals) };
    if rc < 0 {
        Err(SysError::from_errno("fcntl(F_ADD_SEALS)", raw_errno()))
    } else {
        Ok(())
    }
}

/// Queries active seals on a `memfd` via `F_GET_SEALS`.
pub fn fcntl_get_seals(fd: &impl AsRawFd) -> SysResult<i32> {
    // SAFETY: `F_GET_SEALS` takes no extra arguments and returns seal bitmask.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), F_GET_SEALS_CMD) };
    if rc < 0 {
        Err(SysError::from_errno("fcntl(F_GET_SEALS)", raw_errno()))
    } else {
        Ok(rc)
    }
}

/// Performs `mount(2)` directly via `libc::mount` with zero shell-out.
pub fn mount_fs(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> SysResult<()> {
    let to_c = |s: &str| {
        CString::new(s).map_err(|_| SysError::InvalidArgument(format!("interior NUL in `{s}`")))
    };
    let src_c = source.map(to_c).transpose()?;
    let tgt_c = to_c(target)?;
    let fs_c = fstype.map(to_c).transpose()?;
    let data_c = data.map(to_c).transpose()?;

    // SAFETY: All optional `CString` values remain alive across the synchronous `mount` call.
    let rc = unsafe {
        libc::mount(
            src_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            tgt_c.as_ptr(),
            fs_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            flags,
            data_c
                .as_ref()
                .map_or(ptr::null(), |c| c.as_ptr().cast::<libc::c_void>()),
        )
    };
    if rc < 0 {
        Err(SysError::from_errno("mount", raw_errno()))
    } else {
        Ok(())
    }
}

/// Performs `umount2(2)` directly via `libc::umount2`.
pub fn umount2_fs(target: &str, flags: libc::c_int) -> SysResult<()> {
    let tgt_c = CString::new(target)
        .map_err(|_| SysError::InvalidArgument(format!("interior NUL in `{target}`")))?;
    // SAFETY: `tgt_c` is a valid NUL-terminated path string.
    let rc = unsafe { libc::umount2(tgt_c.as_ptr(), flags) };
    if rc < 0 {
        Err(SysError::from_errno("umount2", raw_errno()))
    } else {
        Ok(())
    }
}

/// Performs `SYS_pivot_root(new_root, put_old)` directly via kernel syscall.
pub fn pivot_root(new_root: &str, put_old: &str) -> SysResult<()> {
    let nr_c = CString::new(new_root)
        .map_err(|_| SysError::InvalidArgument("invalid new_root".to_string()))?;
    let po_c = CString::new(put_old)
        .map_err(|_| SysError::InvalidArgument("invalid put_old".to_string()))?;
    // SAFETY: Both `nr_c` and `po_c` are valid NUL-terminated paths.
    let rc = unsafe { libc::syscall(SYS_PIVOT_ROOT_NR, nr_c.as_ptr(), po_c.as_ptr()) };
    if rc < 0 {
        Err(SysError::from_errno("pivot_root", raw_errno()))
    } else {
        Ok(())
    }
}

/// Performs `ioctl(dst_fd, FICLONE, src_fd)` for instant CoW file reflinking where supported.
pub fn ficlone(dst_fd: &impl AsRawFd, src_fd: &impl AsRawFd) -> SysResult<()> {
    // SAFETY: `FICLONE` takes `src_fd` as integer argument and clones extents into `dst_fd`.
    let rc = unsafe { libc::ioctl(dst_fd.as_raw_fd(), FICLONE_IOCTL, src_fd.as_raw_fd()) };
    if rc < 0 {
        Err(SysError::from_errno("ioctl(FICLONE)", raw_errno()))
    } else {
        Ok(())
    }
}

/// Safe `openat(2)` wrapper enforcing `O_CLOEXEC` (used by pre-5.6 `O_NOFOLLOW | O_PATH` fallback walks).
pub fn openat_cloexec(
    dirfd: RawFd,
    rel_path: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> SysResult<OwnedFd> {
    let full_flags = flags | libc::O_CLOEXEC;
    let raw = eintr_retry("openat", || {
        // SAFETY: `rel_path` is a valid C string; `mode` is passed when `O_CREAT` may be set.
        let fd =
            unsafe { libc::openat(dirfd, rel_path.as_ptr(), full_flags, mode as libc::c_uint) };
        if fd < 0 {
            Err(raw_errno())
        } else {
            Ok(fd)
        }
    })?;
    // SAFETY: `raw >= 0` is newly allocated with `O_CLOEXEC`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Safe `mkdirat(2)` wrapper anchored to an open directory descriptor (`TOCTOU`-free).
pub fn mkdirat_mode(dirfd: RawFd, name: &CStr, mode: libc::mode_t) -> SysResult<()> {
    // SAFETY: `name` is a valid single-component C string relative to `dirfd`.
    let rc = unsafe { libc::mkdirat(dirfd, name.as_ptr(), mode) };
    if rc < 0 {
        Err(SysError::from_errno("mkdirat", raw_errno()))
    } else {
        Ok(())
    }
}

/// Safe `readlinkat(2)` wrapper returning the symlink target string without following it.
pub fn readlinkat_string(dirfd: RawFd, name: &CStr) -> SysResult<String> {
    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is a 4096-byte writable stack array; `name` is a valid C string.
    let n = unsafe {
        libc::readlinkat(
            dirfd,
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(SysError::from_errno("readlinkat", raw_errno()));
    }
    String::from_utf8(buf[..n as usize].to_vec())
        .map_err(|e| SysError::InvalidArgument(e.to_string()))
}

/// Returns current host process ID (`getpid()`).
pub fn current_pid() -> i32 {
    // SAFETY: `getpid()` has no preconditions or failure modes.
    unsafe { libc::getpid() }
}

/// Applies `prlimit64` resource ceiling to `pid` (`0` = self).
pub fn prlimit64_set(pid: i32, resource: u32, soft: u64, hard: u64) -> SysResult<()> {
    let lim = libc::rlimit64 {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: `lim` is a valid stack `rlimit64`; null `old_limit` is explicitly allowed by kernel ABI.
    let rc = unsafe { libc::prlimit64(pid, resource, &raw const lim, ptr::null_mut()) };
    if rc < 0 {
        Err(SysError::from_errno("prlimit64", raw_errno()))
    } else {
        Ok(())
    }
}

/// Opens an `inotify` instance with `IN_CLOEXEC | IN_NONBLOCK`.
pub fn inotify_init_nonblock() -> SysResult<OwnedFd> {
    // SAFETY: `IN_CLOEXEC | IN_NONBLOCK` atomically sets close-on-exec and non-blocking mode.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(SysError::from_errno("inotify_init1", raw_errno()));
    }
    // SAFETY: `fd >= 0` is newly created.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Registers an `inotify` watch on `path` for `mask` events.
pub fn inotify_watch(inotify_fd: &impl AsRawFd, path: &CStr, mask: u32) -> SysResult<i32> {
    // SAFETY: `path` is a valid C string and `inotify_fd` is an open inotify descriptor.
    let wd = unsafe { libc::inotify_add_watch(inotify_fd.as_raw_fd(), path.as_ptr(), mask) };
    if wd < 0 {
        Err(SysError::from_errno("inotify_add_watch", raw_errno()))
    } else {
        Ok(wd)
    }
}

/// Opens a raw `AF_NETLINK` (`NETLINK_ROUTE`) socket with `SOCK_CLOEXEC`.
pub fn open_netlink_route_socket() -> SysResult<OwnedFd> {
    // SAFETY: Creating raw `NETLINK_ROUTE` socket with `SOCK_CLOEXEC`.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(SysError::from_errno("socket(AF_NETLINK)", raw_errno()));
    }
    // SAFETY: `fd >= 0` is newly allocated.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Attaches a Classic BPF (`cBPF`) packet filter to a socket via `SO_ATTACH_BPF` (`SO_ATTACH_FILTER`).
pub fn setsockopt_attach_cbpf(sock: &impl AsRawFd, filters: &[SockFilter]) -> SysResult<()> {
    if filters.is_empty() || filters.len() > 4096 {
        return Err(SysError::InvalidArgument(
            "invalid socket cBPF filter length".to_string(),
        ));
    }
    let prog = SockFprog {
        len: filters.len() as u16,
        filter: filters.as_ptr(),
    };
    // SAFETY: `prog` points to `filters.len()` valid 8-byte `sock_filter` instructions for the duration of `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast::<libc::c_void>(),
            std::mem::size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(SysError::from_errno(
            "setsockopt(SO_ATTACH_FILTER)",
            raw_errno(),
        ))
    } else {
        Ok(())
    }
}

/// Installs a compiled Classic BPF (`cBPF`) Seccomp filter on the calling thread/process.
pub fn install_seccomp_filter(filters: &[SockFilter], tsync: bool) -> SysResult<()> {
    if filters.is_empty() || filters.len() > 4096 {
        return Err(SysError::InvalidArgument(format!(
            "invalid seccomp program length: {}",
            filters.len()
        )));
    }
    // SAFETY: `PR_SET_NO_NEW_PRIVS` is idempotent and required prior to unprivileged `seccomp`.
    let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp < 0 {
        return Err(SysError::from_errno(
            "prctl(PR_SET_NO_NEW_PRIVS)",
            raw_errno(),
        ));
    }

    let prog = SockFprog {
        len: filters.len() as u16,
        filter: filters.as_ptr(),
    };
    let flags = if tsync {
        SECCOMP_FILTER_FLAG_TSYNC_BIT
    } else {
        0
    };
    // SAFETY: `prog` references `filters.len()` contiguous 8-byte `SockFilter` instructions.
    let rc = unsafe {
        libc::syscall(
            SYS_SECCOMP_NR,
            SECCOMP_SET_MODE_FILTER_OP,
            flags,
            &raw const prog,
        )
    };
    if rc < 0 {
        Err(SysError::from_errno("seccomp", raw_errno()))
    } else {
        Ok(())
    }
}
