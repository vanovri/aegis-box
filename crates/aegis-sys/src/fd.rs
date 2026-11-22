//! RAII `O_CLOEXEC` file descriptors (`SysFd`) and `KernelLeakGuard` resource verifier.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::error::{SysError, SysResult};
use crate::syscall::{
    eintr_retry, fcntl_add_seals, fcntl_get_seals, memfd_create_sealable, raw_errno,
    ALL_IMMUTABLE_SEALS,
};

static LEAK_AUDIT_SERIALIZER: Mutex<()> = Mutex::new(());

/// RAII wrapper around `OwnedFd` enforcing `FD_CLOEXEC` on construction.
#[derive(Debug)]
pub struct SysFd(OwnedFd);

impl SysFd {
    /// Wraps an `OwnedFd`, verifying or setting `FD_CLOEXEC` atomically where needed.
    pub fn new(fd: OwnedFd) -> SysResult<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: `F_GETFD` / `F_SETFD` on owned valid descriptor `raw`.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            if flags < 0 {
                return Err(SysError::from_errno("fcntl(F_GETFD)", raw_errno()));
            }
            if (flags & libc::FD_CLOEXEC) == 0
                && libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0
            {
                return Err(SysError::from_errno("fcntl(F_SETFD)", raw_errno()));
            }
        }
        Ok(Self(fd))
    }

    /// Creates a unidirectional pipe pair with `O_CLOEXEC` atomically set via `pipe2`.
    pub fn pipe2_cloexec() -> SysResult<(Self, Self)> {
        let mut fds = [-1, -1];
        // SAFETY: `fds` is a valid 2-int stack buffer; `O_CLOEXEC` prevents descriptor inheritance races.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if rc < 0 {
            return Err(SysError::from_errno("pipe2", raw_errno()));
        }
        // SAFETY: `pipe2` initialized both descriptors >= 0 with `O_CLOEXEC`.
        unsafe {
            Ok((
                Self(OwnedFd::from_raw_fd(fds[0])),
                Self(OwnedFd::from_raw_fd(fds[1])),
            ))
        }
    }

    /// Creates a bidirectional `AF_UNIX` `SOCK_SEQPACKET` socketpair with `SOCK_CLOEXEC`.
    pub fn socketpair_seqpacket_cloexec() -> SysResult<(Self, Self)> {
        let mut fds = [-1, -1];
        // SAFETY: `fds` is a valid 2-int buffer; `SOCK_CLOEXEC` sets close-on-exec atomically.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc < 0 {
            return Err(SysError::from_errno("socketpair", raw_errno()));
        }
        // SAFETY: Both socket descriptors are newly allocated and owned.
        unsafe {
            Ok((
                Self(OwnedFd::from_raw_fd(fds[0])),
                Self(OwnedFd::from_raw_fd(fds[1])),
            ))
        }
    }

    /// Creates an `eventfd` with `EFD_CLOEXEC`.
    pub fn eventfd_cloexec(initval: u32, nonblock: bool) -> SysResult<Self> {
        let mut flags = libc::EFD_CLOEXEC;
        if nonblock {
            flags |= libc::EFD_NONBLOCK;
        }
        // SAFETY: `eventfd` creates a new `EFD_CLOEXEC` descriptor.
        let fd = unsafe { libc::eventfd(initval, flags) };
        if fd < 0 {
            return Err(SysError::from_errno("eventfd", raw_errno()));
        }
        // SAFETY: `fd >= 0` is freshly created.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Creates an immutable sealed `memfd` (`F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`).
    pub fn memfd_sealed(name: &CStr, payload: &[u8]) -> SysResult<Self> {
        let owned = memfd_create_sealable(name)?;
        let mut sys_fd = Self(owned);
        sys_fd.write_all_bytes(payload)?;
        fcntl_add_seals(&sys_fd, ALL_IMMUTABLE_SEALS)?;
        let active = fcntl_get_seals(&sys_fd)?;
        if (active & ALL_IMMUTABLE_SEALS) != ALL_IMMUTABLE_SEALS {
            return Err(SysError::InvalidArgument(format!(
                "memfd seal mismatch: got {active:#x}, expected {ALL_IMMUTABLE_SEALS:#x}"
            )));
        }
        Ok(sys_fd)
    }

    /// Opens an `O_PATH | O_CLOEXEC` directory handle for race-free `openat2` operations.
    pub fn open_dir_path(path: &Path) -> SysResult<Self> {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SysError::InvalidArgument("path contains NUL".to_string()))?;
        let raw = eintr_retry("open(O_PATH|O_DIRECTORY)", || {
            // SAFETY: `c_path` is a valid C string; `O_CLOEXEC | O_DIRECTORY` opens directory safely.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(raw_errno())
            } else {
                Ok(fd)
            }
        })?;
        // SAFETY: `raw >= 0` is newly opened with `O_CLOEXEC`.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(raw) }))
    }

    pub fn write_all_bytes(&mut self, mut data: &[u8]) -> SysResult<()> {
        while !data.is_empty() {
            let chunk = eintr_retry("write", || {
                // SAFETY: `data.as_ptr()` is valid for `data.len()` bytes.
                let n = unsafe {
                    libc::write(
                        self.0.as_raw_fd(),
                        data.as_ptr().cast::<libc::c_void>(),
                        data.len(),
                    )
                };
                if n < 0 {
                    Err(raw_errno())
                } else {
                    Ok(n as usize)
                }
            })?;
            data = &data[chunk..];
        }
        Ok(())
    }

    pub fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> SysResult<usize> {
        let mut total = 0usize;
        while total < buf.len() {
            let n = eintr_retry("read", || {
                // SAFETY: `buf[total..]` is writable valid memory.
                let r = unsafe {
                    libc::read(
                        self.0.as_raw_fd(),
                        buf[total..].as_mut_ptr().cast::<libc::c_void>(),
                        buf.len() - total,
                    )
                };
                if r < 0 {
                    Err(raw_errno())
                } else {
                    Ok(r as usize)
                }
            })?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    /// Reads up to `max_bytes` from the descriptor while draining and discarding any excess
    /// bytes until EOF so stdout/stderr floods (`yes` 500 MB/s DoS) can never stall or OOM the host.
    pub fn read_bounded_to_end(&mut self, max_bytes: usize) -> SysResult<(Vec<u8>, u64, bool)> {
        let mut captured = Vec::with_capacity(max_bytes.min(8192));
        let mut total_bytes: u64 = 0;
        let mut truncated = false;
        let mut scratch = [0u8; 8192];

        loop {
            let n = eintr_retry("read", || {
                // SAFETY: `scratch` is an 8 KiB stack buffer.
                let r = unsafe {
                    libc::read(
                        self.0.as_raw_fd(),
                        scratch.as_mut_ptr().cast::<libc::c_void>(),
                        scratch.len(),
                    )
                };
                if r < 0 {
                    Err(raw_errno())
                } else {
                    Ok(r as usize)
                }
            })?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            let remaining = max_bytes.saturating_sub(captured.len());
            if remaining > 0 {
                let to_keep = remaining.min(n);
                captured.extend_from_slice(&scratch[..to_keep]);
                if to_keep < n {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
        Ok((captured, total_bytes, truncated))
    }

    pub fn into_owned(self) -> OwnedFd {
        self.0
    }
}

impl AsRawFd for SysFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for SysFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl IntoRawFd for SysFd {
    fn into_raw_fd(self) -> RawFd {
        self.0.into_raw_fd()
    }
}

impl Read for SysFd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut f = fs::File::from(self.0.try_clone()?);
        f.read(buf)
    }
}

impl Write for SysFd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut f = fs::File::from(self.0.try_clone()?);
        f.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Captures currently open file descriptors in `/proc/self/fd` mapped to their symlink targets,
/// excluding the transient `read_dir` descriptor itself.
pub fn snapshot_open_fds() -> BTreeMap<RawFd, String> {
    let mut map = BTreeMap::new();
    let Ok(rd) = fs::read_dir("/proc/self/fd") else {
        return map;
    };
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(fd_num) = name.parse::<RawFd>() else {
            continue;
        };
        let link_path = PathBuf::from("/proc/self/fd").join(&name);
        // The `read_dir` FD itself points to `/proc/<pid>/fd` and closes as soon as `rd` drops.
        let Ok(target) = fs::read_link(&link_path) else {
            continue;
        };
        let target_str = target.to_string_lossy().into_owned();
        if target_str.ends_with("/fd") && target_str.starts_with("/proc/") {
            continue;
        }
        map.insert(fd_num, target_str);
    }
    map
}

/// Counts active mount table entries in `/proc/self/mountinfo` matching `aegis-` sandbox paths.
pub fn count_aegis_mounts() -> Vec<String> {
    let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    content
        .lines()
        .filter(|line| line.contains("aegis-sbx-") || line.contains("aegis-mnt-"))
        .map(str::to_owned)
        .collect()
}

/// Checks whether the current process has any un-reaped zombie or stray direct child processes.
pub fn reap_stray_children_audit() -> Vec<(i32, i32)> {
    let mut stray = Vec::new();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, WNOHANG)` safely probes direct children without blocking.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid > 0 {
            stray.push((pid, status));
        } else {
            break;
        }
    }
    stray
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakReport {
    pub baseline_fd_count: usize,
    pub final_fd_count: usize,
    pub leaked_fds: Vec<(RawFd, String)>,
    pub leaked_mounts: Vec<String>,
    pub stray_children: Vec<(i32, i32)>,
    pub leftover_paths: Vec<PathBuf>,
}

impl LeakReport {
    pub fn is_clean(&self) -> bool {
        self.leaked_fds.is_empty()
            && self.leaked_mounts.is_empty()
            && self.stray_children.is_empty()
            && self.leftover_paths.is_empty()
    }
}

/// Strict RAII kernel leak guard verifying 0 leaked FDs, 0 leaked sandbox mounts,
/// 0 zombie/stray child processes, and 0 leftover tracked temporary/cgroup directories.
pub struct KernelLeakGuard {
    _lock: Option<MutexGuard<'static, ()>>,
    baseline_fds: BTreeMap<RawFd, String>,
    baseline_mounts: Vec<String>,
    tracked_ephemeral_paths: Vec<PathBuf>,
    verified: bool,
}

impl KernelLeakGuard {
    /// Creates a serialized `KernelLeakGuard` suitable for `#[test]` suites so sibling
    /// test threads do not pollute `/proc/self/fd` snapshots.
    pub fn new() -> Self {
        let lock = match LEAK_AUDIT_SERIALIZER.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let _ = reap_stray_children_audit();
        Self {
            _lock: Some(lock),
            baseline_fds: snapshot_open_fds(),
            baseline_mounts: count_aegis_mounts(),
            tracked_ephemeral_paths: Vec::new(),
            verified: false,
        }
    }

    /// Creates an unserialized guard for single-owner processes (`aegis-bench` / `aegis-redteam`).
    pub fn new_unserialized() -> Self {
        let _ = reap_stray_children_audit();
        Self {
            _lock: None,
            baseline_fds: snapshot_open_fds(),
            baseline_mounts: count_aegis_mounts(),
            tracked_ephemeral_paths: Vec::new(),
            verified: false,
        }
    }

    /// Registers a temporary directory or cgroup path that MUST not exist when the guard completes.
    pub fn track_ephemeral_path(&mut self, path: impl Into<PathBuf>) {
        self.tracked_ephemeral_paths.push(path.into());
    }

    pub fn inspect(&self) -> LeakReport {
        let stray_children = reap_stray_children_audit();
        let current_fds = snapshot_open_fds();
        let leaked_fds: Vec<(RawFd, String)> = current_fds
            .iter()
            .filter(|(fd, target)| match self.baseline_fds.get(fd) {
                None => true,
                Some(prev) => prev != *target,
            })
            .map(|(&fd, target)| (fd, target.clone()))
            .collect();

        let current_mounts = count_aegis_mounts();
        let leaked_mounts: Vec<String> = current_mounts
            .into_iter()
            .filter(|m| !self.baseline_mounts.contains(m))
            .collect();

        let leftover_paths: Vec<PathBuf> = self
            .tracked_ephemeral_paths
            .iter()
            .filter(|p| p.exists())
            .cloned()
            .collect();

        LeakReport {
            baseline_fd_count: self.baseline_fds.len(),
            final_fd_count: current_fds.len(),
            leaked_fds,
            leaked_mounts,
            stray_children,
            leftover_paths,
        }
    }

    /// Explicitly verifies zero kernel leaks and consumes the guard cleanly.
    pub fn verify(mut self) -> SysResult<LeakReport> {
        self.verified = true;
        let rep = self.inspect();
        if rep.is_clean() {
            Ok(rep)
        } else {
            Err(SysError::ResourceLeak(format!(
                "leaked_fds={:?}, leaked_mounts={:?}, stray_children={:?}, leftover_paths={:?}",
                rep.leaked_fds, rep.leaked_mounts, rep.stray_children, rep.leftover_paths
            )))
        }
    }
}

impl Default for KernelLeakGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for KernelLeakGuard {
    fn drop(&mut self) {
        if self.verified || std::thread::panicking() {
            return;
        }
        let rep = self.inspect();
        assert!(
            rep.is_clean(),
            "KernelLeakGuard violation! leaked_fds={:?}, leaked_mounts={:?}, stray_children={:?}, leftover_paths={:?}",
            rep.leaked_fds,
            rep.leaked_mounts,
            rep.stray_children,
            rep.leftover_paths
        );
    }
}
