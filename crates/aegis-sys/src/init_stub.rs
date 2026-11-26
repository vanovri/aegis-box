//! `aegis-init`: Sealed-`memfd` in-sandbox PID 1 init & orphan reaper.
//!
//! Compiled at build time by `crates/aegis-sys/build.rs` into an embedded ELF
//! image executed exclusively via sealed `memfd_create` + `execveat(AT_EMPTY_PATH)`
//! (`CVE-2019-5736` defense).

#[path = "wire.rs"]
mod wire;

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::path::Path;
use std::ptr;
use std::time::Instant;

use wire::{InitExitReport, InitStartAck, InitWireConfig, FD_CTRL_RX, FD_INIT_CFG, FD_STATUS_TX};

#[cfg(target_arch = "x86_64")]
const SYS_CAPSET: c_long = 126;
#[cfg(target_arch = "aarch64")]
const SYS_CAPSET: c_long = 91;

#[cfg(target_arch = "x86_64")]
const SYS_PIVOT_ROOT: c_long = 155;
#[cfg(target_arch = "aarch64")]
const SYS_PIVOT_ROOT: c_long = 41;

#[cfg(target_arch = "x86_64")]
const SYS_SECCOMP: c_long = 317;
#[cfg(target_arch = "aarch64")]
const SYS_SECCOMP: c_long = 277;

const MS_RDONLY: c_ulong = 1;
const MS_NOSUID: c_ulong = 2;
const MS_NODEV: c_ulong = 4;
const MS_NOEXEC: c_ulong = 8;
const MS_REMOUNT: c_ulong = 32;
const MS_BIND: c_ulong = 4096;
const MS_REC: c_ulong = 16384;
const MS_PRIVATE: c_ulong = 1 << 18;
const MNT_DETACH: c_int = 2;

const O_CLOEXEC: c_int = 0o2000000;
const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
const SEEK_SET: c_int = 0;

const PR_CAPBSET_DROP: c_int = 24;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_CAP_AMBIENT: c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: c_ulong = 4;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const SECCOMP_SET_MODE_FILTER: c_ulong = 1;

const SIGCHLD: c_int = 17;
const SIGKILL: c_int = 9;
const SIG_BLOCK: c_int = 0;
const SIG_SETMASK: c_int = 2;
const SFD_NONBLOCK: c_int = 0o4000;
const SFD_CLOEXEC: c_int = 0o2000000;
const WNOHANG: c_int = 1;
const POLLIN: i16 = 0x0001;
const POLLHUP: i16 = 0x0010;
const EINTR: c_int = 4;
const ECHILD: c_int = 10;
const EINVAL: c_int = 22;

const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2000000;
const NETLINK_ROUTE: c_int = 0;
const RTM_NEWLINK: u16 = 16;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLMSG_ERROR: u16 = 2;
const IFF_UP: u32 = 0x1;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const [u8; 8],
}

#[repr(C)]
struct Rlimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct SigSet {
    val: [c_ulong; 16],
}

#[repr(C)]
struct NlLoopbackReq {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
    ifi_family: u8,
    ifi_pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

extern "C" {
    fn __errno_location() -> *mut c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    fn sethostname(name: *const c_char, len: usize) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn setsid() -> c_int;
    fn fork() -> c_int;
    fn execve(prog: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
        -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn setrlimit64(resource: c_uint, rlim: *const Rlimit64) -> c_int;
    fn setresgid(rgid: u32, egid: u32, sgid: u32) -> c_int;
    fn setresuid(ruid: u32, euid: u32, suid: u32) -> c_int;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn _exit(status: c_int) -> !;
}

fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno` in glibc.
    unsafe { *__errno_location() }
}

fn cstr(s: &str) -> Result<CString, i32> {
    CString::new(s).map_err(|_| EINVAL)
}

fn write_all_fd(fd: c_int, mut buf: &[u8]) {
    while !buf.is_empty() {
        // SAFETY: `buf.as_ptr()` is valid for `buf.len()` bytes; `write` does not retain the pointer.
        let n = unsafe { write(fd, buf.as_ptr().cast(), buf.len()) };
        if n > 0 {
            buf = &buf[n as usize..];
        } else if n < 0 && last_errno() == EINTR {
            continue;
        } else {
            break;
        }
    }
}

fn fail_setup(stage_code: u16, errno_val: i32) -> ! {
    let ack = InitStartAck {
        ok: false,
        stage_code,
        errno_val,
        mount_setup_ns: 0,
        seccomp_exec_ns: 0,
    };
    let exit_rep = InitExitReport {
        exit_code: 126,
        term_signal: 0,
        reaped_orphans: 0,
        setup_errno: errno_val,
    };
    write_all_fd(FD_STATUS_TX, &ack.to_bytes());
    write_all_fd(FD_STATUS_TX, &exit_rep.to_bytes());
    // SAFETY: Closing owned status/control descriptors prior to immediate process termination.
    unsafe {
        let _ = close(FD_STATUS_TX);
        let _ = close(FD_CTRL_RX);
        _exit(126);
    }
}

fn do_mount(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: c_ulong,
    data: Option<&str>,
) -> Result<(), i32> {
    let src_c = match source {
        Some(s) => Some(cstr(s)?),
        None => None,
    };
    let tgt_c = cstr(target)?;
    let fs_c = match fstype {
        Some(s) => Some(cstr(s)?),
        None => None,
    };
    let data_c = match data {
        Some(s) => Some(cstr(s)?),
        None => None,
    };

    // SAFETY: All CStrings live through the synchronous `mount` syscall; null pointers are valid for omitted parameters.
    let rc = unsafe {
        mount(
            src_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            tgt_c.as_ptr(),
            fs_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            flags,
            data_c
                .as_ref()
                .map_or(ptr::null(), |c| c.as_ptr().cast::<c_void>()),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn ensure_dir(p: &Path) -> Result<(), i32> {
    fs::create_dir_all(p).map_err(|e| e.raw_os_error().unwrap_or(EINVAL))
}

fn ensure_file(p: &Path) -> Result<(), i32> {
    if let Some(parent) = p.parent() {
        ensure_dir(parent)?;
    }
    if !p.exists() {
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(p)
            .map_err(|e| e.raw_os_error().unwrap_or(EINVAL))?;
    }
    Ok(())
}

fn force_symlink(original: &str, link: &Path) {
    let _ = fs::remove_file(link);
    let _ = std::os::unix::fs::symlink(original, link);
}

fn populate_dev_tree(new_root: &Path) -> Result<(), i32> {
    let dev_dir = new_root.join("dev");
    ensure_dir(&dev_dir)?;
    ensure_dir(&dev_dir.join("pts"))?;
    ensure_dir(&dev_dir.join("shm"))?;

    for node in ["null", "zero", "full", "random", "urandom"] {
        let src = format!("/dev/{node}");
        if Path::new(&src).exists() {
            let dst = dev_dir.join(node);
            ensure_file(&dst)?;
            if let Some(dst_str) = dst.to_str() {
                let _ = do_mount(Some(&src), dst_str, None, MS_BIND, None);
            }
        }
    }

    if let Some(shm_str) = dev_dir.join("shm").to_str() {
        let _ = do_mount(
            Some("tmpfs"),
            shm_str,
            Some("tmpfs"),
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            Some("size=16777216,nr_inodes=4096,mode=1777"),
        );
    }

    if let Some(pts_str) = dev_dir.join("pts").to_str() {
        if do_mount(
            Some("devpts"),
            pts_str,
            Some("devpts"),
            MS_NOSUID | MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )
        .is_ok()
        {
            force_symlink("pts/ptmx", &dev_dir.join("ptmx"));
        }
    }

    force_symlink("/proc/self/fd", &dev_dir.join("fd"));
    force_symlink("/proc/self/fd/0", &dev_dir.join("stdin"));
    force_symlink("/proc/self/fd/1", &dev_dir.join("stdout"));
    force_symlink("/proc/self/fd/2", &dev_dir.join("stderr"));
    Ok(())
}

fn apply_proc_sys_masks() {
    let file_masks = [
        "/proc/kcore",
        "/proc/keys",
        "/proc/timer_list",
        "/proc/sched_debug",
        "/proc/kallsyms",
    ];
    if Path::new("/dev/null").exists() {
        for p in file_masks {
            let path = Path::new(p);
            if path.exists() && !path.is_dir() {
                let _ = do_mount(Some("/dev/null"), p, None, MS_BIND, None);
            }
        }
    }

    let dir_masks = ["/proc/acpi", "/proc/scsi", "/sys/firmware"];
    for d in dir_masks {
        let path = Path::new(d);
        if path.is_dir() {
            let _ = do_mount(
                Some("tmpfs"),
                d,
                Some("tmpfs"),
                MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                Some("size=4096,nr_inodes=16,mode=0555"),
            );
        }
    }
}

fn bring_up_loopback_netlink() -> Result<(), i32> {
    let lo_c = cstr("lo")?;
    // SAFETY: `lo_c` is a valid NUL-terminated interface name.
    let ifindex = unsafe { if_nametoindex(lo_c.as_ptr()) };
    if ifindex == 0 {
        return Err(last_errno());
    }

    // SAFETY: Creating a raw AF_NETLINK socket with SOCK_CLOEXEC.
    let sock = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if sock < 0 {
        return Err(last_errno());
    }

    let req = NlLoopbackReq {
        nlmsg_len: std::mem::size_of::<NlLoopbackReq>() as u32,
        nlmsg_type: RTM_NEWLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
        ifi_family: 0,
        ifi_pad: 0,
        ifi_type: 0,
        ifi_index: ifindex as i32,
        ifi_flags: IFF_UP,
        ifi_change: IFF_UP,
    };

    // SAFETY: `req` is repr(C) initialized for its full size; `sock` is a valid netlink descriptor.
    let sent = unsafe {
        send(
            sock,
            (&raw const req).cast::<c_void>(),
            std::mem::size_of::<NlLoopbackReq>(),
            0,
        )
    };
    if sent < 0 {
        let e = last_errno();
        // SAFETY: `sock` is owned locally and closed once.
        unsafe { close(sock) };
        return Err(e);
    }

    let mut resp = [0u8; 128];
    // SAFETY: `resp` is valid writable stack storage of 128 bytes.
    let n = unsafe { recv(sock, resp.as_mut_ptr().cast::<c_void>(), resp.len(), 0) };
    // SAFETY: `sock` is owned locally and closed immediately after reading ACK.
    unsafe { close(sock) };

    if n < 20 {
        return Err(if n < 0 { last_errno() } else { EINVAL });
    }
    let msg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if msg_type == NLMSG_ERROR {
        let err_code = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        if err_code != 0 {
            return Err(-err_code);
        }
    }
    Ok(())
}

fn drop_all_capabilities() -> Result<(), i32> {
    for cap in 0..=63u64 {
        // SAFETY: `PR_CAPBSET_DROP` drops capability `cap` from bounding set; `EINVAL` indicates `cap > CAP_LAST_CAP`.
        let rc = unsafe { prctl(PR_CAPBSET_DROP, cap as c_ulong, 0, 0, 0) };
        if rc != 0 && last_errno() != EINVAL {
            // Non-fatal if capability already absent, continue clearing effective/permitted below.
        }
    }

    // SAFETY: Clears all Linux ambient capabilities for the calling thread.
    unsafe {
        let _ = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    }

    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];

    // SAFETY: `hdr` and `data` match the 2-word kernel `_LINUX_CAPABILITY_VERSION_3` ABI layout.
    let rc = unsafe { syscall(SYS_CAPSET, &raw const hdr, data.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn sanitize_guest_fds(keep_fds: &[i32], exec_err_tx: c_int) {
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        let mut open_fds = Vec::new();
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                if let Ok(fd) = s.parse::<i32>() {
                    open_fds.push(fd);
                }
            }
        }
        for fd in open_fds {
            if fd <= 2 || fd == exec_err_tx {
                continue;
            }
            if keep_fds.contains(&fd) {
                // Clear FD_CLOEXEC on explicitly inherited descriptors.
                // SAFETY: `fd` is a verified open descriptor intended to survive `execve`.
                unsafe {
                    let flags = fcntl(fd, F_GETFD);
                    if flags >= 0 {
                        let _ = fcntl(fd, F_SETFD, flags & !FD_CLOEXEC);
                    }
                }
            } else {
                // SAFETY: Closing internal init file descriptors so they cannot leak into guest workload.
                unsafe {
                    let _ = close(fd);
                }
            }
        }
    } else {
        for fd in 3..128 {
            if fd == exec_err_tx {
                continue;
            }
            if keep_fds.contains(&fd) {
                // SAFETY: Clearing FD_CLOEXEC on explicitly retained descriptor.
                unsafe {
                    let flags = fcntl(fd, F_GETFD);
                    if flags >= 0 {
                        let _ = fcntl(fd, F_SETFD, flags & !FD_CLOEXEC);
                    }
                }
            } else {
                // SAFETY: Best-effort close when `/proc/self/fd` is unavailable.
                unsafe {
                    let _ = close(fd);
                }
            }
        }
    }
}

fn setup_sandbox_environment(cfg: &InitWireConfig) -> Result<(), (u16, i32)> {
    if cfg.make_root_rprivate {
        do_mount(None, "/", None, MS_REC | MS_PRIVATE, None).map_err(|e| (1, e))?;
    }

    if let Some(ov) = &cfg.overlay {
        ensure_dir(Path::new(&ov.upper_dir)).map_err(|e| (2, e))?;
        ensure_dir(Path::new(&ov.work_dir)).map_err(|e| (2, e))?;
        ensure_dir(Path::new(&ov.merged_dir)).map_err(|e| (2, e))?;

        let lower = ov.lower_dirs.join(":");
        let base_opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lower, ov.upper_dir, ov.work_dir
        );
        let primary_opts = if ov.userxattr {
            format!("{base_opts},userxattr")
        } else {
            base_opts.clone()
        };

        if let Err(e1) = do_mount(
            Some("overlay"),
            &ov.merged_dir,
            Some("overlay"),
            0,
            Some(&primary_opts),
        ) {
            if ov.userxattr {
                do_mount(
                    Some("overlay"),
                    &ov.merged_dir,
                    Some("overlay"),
                    0,
                    Some(&base_opts),
                )
                .map_err(|_| (2, e1))?;
            } else {
                return Err((2, e1));
            }
        }
    }

    for bm in &cfg.bind_mounts {
        let tgt_path = Path::new(&bm.target);
        if bm.is_file {
            ensure_file(tgt_path).map_err(|e| (3, e))?;
        } else {
            ensure_dir(tgt_path).map_err(|e| (3, e))?;
        }
        let bind_flags = if bm.recursive {
            MS_BIND | MS_REC
        } else {
            MS_BIND
        };
        do_mount(Some(&bm.source), &bm.target, None, bind_flags, None).map_err(|e| (3, e))?;
        if bm.read_only {
            do_mount(
                None,
                &bm.target,
                None,
                bind_flags | MS_REMOUNT | MS_RDONLY | MS_NOSUID,
                None,
            )
            .map_err(|e| (3, e))?;
        }
    }

    for tm in &cfg.tmpfs_mounts {
        ensure_dir(Path::new(&tm.target)).map_err(|e| (4, e))?;
        let opts = format!(
            "size={},nr_inodes={},mode={:o}",
            tm.size_bytes, tm.nr_inodes, tm.mode
        );
        let mut flags = MS_NOSUID | MS_NODEV;
        if tm.read_only {
            flags |= MS_RDONLY | MS_NOEXEC;
        }
        do_mount(Some("tmpfs"), &tm.target, Some("tmpfs"), flags, Some(&opts))
            .map_err(|e| (4, e))?;
    }

    if let Some(new_root) = &cfg.pivot_root_dir {
        let root_path = Path::new(new_root);
        ensure_dir(root_path).map_err(|e| (5, e))?;
        do_mount(Some(new_root), new_root, None, MS_BIND | MS_REC, None).map_err(|e| (5, e))?;

        if cfg.populate_minimal_dev {
            populate_dev_tree(root_path).map_err(|e| (5, e))?;
        }
        if cfg.mount_proc {
            let proc_target = root_path.join("proc");
            ensure_dir(&proc_target).map_err(|e| (5, e))?;
            // Mount fresh PID-namespace `/proc` BEFORE `pivot_root` + `umount2(".", MNT_DETACH)`
            // so Linux kernel `mnt_already_visible()` still sees a mounted procfs inside `CLONE_NEWUSER`.
            let proc_str = proc_target.to_string_lossy();
            do_mount(
                Some("proc"),
                &proc_str,
                Some("proc"),
                MS_NOSUID | MS_NODEV | MS_NOEXEC,
                None,
            )
            .map_err(|e| (6, e))?;
        }

        let root_c = cstr(new_root).map_err(|e| (5, e))?;
        let dot_c = cstr(".").map_err(|e| (5, e))?;
        let slash_c = cstr("/").map_err(|e| (5, e))?;

        // SAFETY: `root_c`, `dot_c`, and `slash_c` are valid NUL-terminated C strings;
        // `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` atomically detaches the host rootfs.
        unsafe {
            if chdir(root_c.as_ptr()) != 0 {
                return Err((5, last_errno()));
            }
            if syscall(SYS_PIVOT_ROOT, dot_c.as_ptr(), dot_c.as_ptr()) != 0 {
                return Err((5, last_errno()));
            }
            if umount2(dot_c.as_ptr(), MNT_DETACH) != 0 {
                return Err((5, last_errno()));
            }
            if chdir(slash_c.as_ptr()) != 0 {
                return Err((5, last_errno()));
            }
        }
    }

    if cfg.mount_proc && cfg.pivot_root_dir.is_none() {
        let _ = ensure_dir(Path::new("/proc"));
        do_mount(
            Some("proc"),
            "/proc",
            Some("proc"),
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            None,
        )
        .map_err(|e| (6, e))?;
    }

    if cfg.mask_proc_sys {
        apply_proc_sys_masks();
    }

    for ro in &cfg.readonly_remounts {
        if Path::new(ro).exists() {
            do_mount(Some(ro), ro, None, MS_BIND | MS_REC, None).map_err(|e| (7, e))?;
            do_mount(
                None,
                ro,
                None,
                MS_BIND | MS_REC | MS_REMOUNT | MS_RDONLY | MS_NOSUID,
                None,
            )
            .map_err(|e| (7, e))?;
        }
    }

    if cfg.bring_up_loopback {
        bring_up_loopback_netlink().map_err(|e| (8, e))?;
    }

    if !cfg.hostname.is_empty() {
        // SAFETY: `cfg.hostname.as_ptr()` is valid for `cfg.hostname.len()` bytes inside `CLONE_NEWUTS`.
        let rc = unsafe { sethostname(cfg.hostname.as_ptr().cast::<c_char>(), cfg.hostname.len()) };
        if rc != 0 {
            return Err((9, last_errno()));
        }
    }

    let cwd_c = cstr(&cfg.cwd).map_err(|e| (9, e))?;
    // SAFETY: `cwd_c` is a valid NUL-terminated path inside the mounted sandbox rootfs.
    if unsafe { chdir(cwd_c.as_ptr()) } != 0 {
        return Err((9, last_errno()));
    }

    Ok(())
}

fn decode_wait_status(wstatus: c_int) -> (i32, i32) {
    let sig = wstatus & 0x7f;
    if sig == 0 {
        ((wstatus >> 8) & 0xff, 0)
    } else {
        (128 + sig, sig)
    }
}

fn main() {
    let boot_t0 = Instant::now();

    // SAFETY: `FD_INIT_CFG` (fd 3) was exclusively mapped via `dup2` before `execveat` into `aegis-init`.
    let cfg = unsafe {
        let _ = lseek(FD_INIT_CFG, 0, SEEK_SET);
        let mut cfg_file = fs::File::from_raw_fd(FD_INIT_CFG);
        let mut raw = Vec::new();
        if let Err(e) = cfg_file.read_to_end(&mut raw) {
            drop(cfg_file);
            fail_setup(0, e.raw_os_error().unwrap_or(EINVAL));
        }
        drop(cfg_file); // Closes FD_INIT_CFG cleanly before spawning guest.
        match InitWireConfig::decode(&raw) {
            Ok(c) => c,
            Err(e) => fail_setup(0, e.raw_os_error().unwrap_or(EINVAL)),
        }
    };

    if let Err((stage, err)) = setup_sandbox_environment(&cfg) {
        fail_setup(stage, err);
    }
    let mount_setup_ns = boot_t0.elapsed().as_nanos() as u64;
    let exec_t0 = Instant::now();

    // Pre-build CStrings for guest execve before fork so child does zero allocations if desired.
    let prog_c = match cstr(&cfg.program) {
        Ok(c) => c,
        Err(e) => fail_setup(10, e),
    };
    let args_c: Vec<CString> = if cfg.args.is_empty() {
        vec![prog_c.clone()]
    } else {
        match cfg.args.iter().map(|s| cstr(s)).collect() {
            Ok(v) => v,
            Err(e) => fail_setup(10, e),
        }
    };
    let mut argv_ptrs: Vec<*const c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let mut merged_env: Vec<(String, String)> = if cfg.clear_env {
        Vec::new()
    } else {
        std::env::vars().collect()
    };
    for (k, v) in &cfg.env {
        if let Some(existing) = merged_env.iter_mut().find(|(ek, _)| ek == k) {
            existing.1.clone_from(v);
        } else {
            merged_env.push((k.clone(), v.clone()));
        }
    }
    let mut env_c = Vec::with_capacity(merged_env.len());
    for (k, v) in &merged_env {
        match cstr(&format!("{k}={v}")) {
            Ok(c) => env_c.push(c),
            Err(e) => fail_setup(10, e),
        }
    }
    let mut envp_ptrs: Vec<*const c_char> = env_c.iter().map(|c| c.as_ptr()).collect();
    envp_ptrs.push(ptr::null());

    // Block SIGCHLD and create signalfd prior to fork so zero child exit events race waitpid.
    let mut chld_mask = SigSet { val: [0; 16] };
    let mut orig_mask = SigSet { val: [0; 16] };
    // SAFETY: Stack-allocated `SigSet` structs initialized via `sigemptyset`/`sigaddset`.
    let sfd = unsafe {
        sigemptyset(&raw mut chld_mask);
        sigaddset(&raw mut chld_mask, SIGCHLD);
        if sigprocmask(SIG_BLOCK, &raw const chld_mask, &raw mut orig_mask) != 0 {
            fail_setup(11, last_errno());
        }
        signalfd(-1, &raw const chld_mask, SFD_CLOEXEC | SFD_NONBLOCK)
    };
    if sfd < 0 {
        fail_setup(11, last_errno());
    }

    let mut exec_pipe = [-1, -1];
    // SAFETY: `exec_pipe` is a 2-element stack array; `O_CLOEXEC` closes write end automatically upon `execve`.
    if unsafe { pipe2(exec_pipe.as_mut_ptr(), O_CLOEXEC) } != 0 {
        fail_setup(12, last_errno());
    }

    // SAFETY: `aegis-init` is single-threaded here; `fork()` safely creates PID 2 inside `CLONE_NEWPID`.
    let workload_pid = unsafe { fork() };
    if workload_pid < 0 {
        fail_setup(13, last_errno());
    }

    if workload_pid == 0 {
        // === WORKLOAD CHILD (PID 2) ===
        let report_child_err = |stage: u16, err: i32| -> ! {
            let mut pkt = [0u8; 6];
            pkt[0..2].copy_from_slice(&stage.to_le_bytes());
            pkt[2..6].copy_from_slice(&err.to_le_bytes());
            write_all_fd(exec_pipe[1], &pkt);
            // SAFETY: Child terminates immediately via async-signal-safe `_exit`.
            unsafe { _exit(127) }
        };

        // SAFETY: Restore unblocked signal mask for the guest process and close PID-1 internal FDs.
        unsafe {
            let _ = sigprocmask(SIG_SETMASK, &raw const orig_mask, ptr::null_mut());
            let _ = close(exec_pipe[0]);
            let _ = close(sfd);
            let _ = close(FD_STATUS_TX);
            let _ = close(FD_CTRL_RX);
        }

        sanitize_guest_fds(&cfg.keep_fds, exec_pipe[1]);

        if cfg.use_setsid {
            // SAFETY: Detaches guest from any controlling TTY (`TIOCSTI` defense).
            if unsafe { setsid() } < 0 {
                report_child_err(14, last_errno());
            }
        }

        for rl in &cfg.rlimits {
            let lim = Rlimit64 {
                rlim_cur: rl.soft,
                rlim_max: rl.hard,
            };
            // SAFETY: `lim` is a valid stack `rlimit64` struct.
            if unsafe { setrlimit64(rl.resource, &raw const lim) } != 0 {
                report_child_err(15, last_errno());
            }
        }

        if let Some(gid) = cfg.gid {
            // SAFETY: Sets real, effective, and saved GID inside user namespace.
            if unsafe { setresgid(gid, gid, gid) } != 0 {
                report_child_err(16, last_errno());
            }
        }
        if let Some(uid) = cfg.uid {
            // SAFETY: Sets real, effective, and saved UID inside user namespace.
            if unsafe { setresuid(uid, uid, uid) } != 0 {
                report_child_err(16, last_errno());
            }
        }

        if cfg.drop_all_caps {
            if let Err(e) = drop_all_capabilities() {
                report_child_err(17, e);
            }
        }

        if cfg.no_new_privs || !cfg.seccomp_bpf.is_empty() {
            // SAFETY: `PR_SET_NO_NEW_PRIVS` prevents setuid/file-cap privilege gain and enables unprivileged seccomp.
            if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                report_child_err(18, last_errno());
            }
        }

        if !cfg.seccomp_bpf.is_empty() {
            let prog = SockFprog {
                len: cfg.seccomp_bpf.len() as u16,
                filter: cfg.seccomp_bpf.as_ptr(),
            };
            // SAFETY: `prog.filter` points to `prog.len` contiguous 8-byte `sock_filter` instructions.
            let rc = unsafe {
                syscall(
                    SYS_SECCOMP,
                    SECCOMP_SET_MODE_FILTER,
                    0 as c_ulong,
                    &raw const prog,
                )
            };
            if rc != 0 {
                report_child_err(19, last_errno());
            }
        }

        // SAFETY: `prog_c`, `argv_ptrs`, and `envp_ptrs` are valid NUL-terminated pointer arrays.
        unsafe {
            execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        report_child_err(20, last_errno());
    }

    // === PID 1 REAPER (`aegis-init`) ===
    // SAFETY: Close child write-end of `exec_pipe` and any guest-only inherited FDs in PID 1.
    unsafe {
        let _ = close(exec_pipe[1]);
        for &kfd in &cfg.keep_fds {
            if kfd > 2 && kfd != FD_STATUS_TX && kfd != FD_CTRL_RX && kfd != sfd {
                let _ = close(kfd);
            }
        }
    }

    let mut err_pkt = [0u8; 6];
    let mut read_len = 0usize;
    while read_len < err_pkt.len() {
        // SAFETY: Reading up to 6 bytes from `exec_pipe[0]` until EOF (`execve` succeeded) or error packet.
        let n = unsafe {
            read(
                exec_pipe[0],
                err_pkt[read_len..].as_mut_ptr().cast::<c_void>(),
                err_pkt.len() - read_len,
            )
        };
        if n == 0 {
            break;
        } else if n > 0 {
            read_len += n as usize;
        } else if last_errno() == EINTR {
            continue;
        } else {
            break;
        }
    }
    // SAFETY: Done reading `exec_pipe[0]`.
    unsafe {
        let _ = close(exec_pipe[0]);
    }

    let seccomp_exec_ns = exec_t0.elapsed().as_nanos() as u64;

    if read_len == 6 {
        let stage = u16::from_le_bytes([err_pkt[0], err_pkt[1]]);
        let err = i32::from_le_bytes([err_pkt[2], err_pkt[3], err_pkt[4], err_pkt[5]]);
        // Reap the exited child before reporting setup failure.
        let mut st = 0;
        // SAFETY: Reaping `workload_pid` synchronously.
        unsafe {
            let _ = waitpid(workload_pid, &raw mut st, 0);
            let _ = close(sfd);
        }
        fail_setup(stage, err);
    }

    // Drop capabilities in PID 1 as well so `/proc/1/status` reports `CapEff == 0`.
    if cfg.drop_all_caps {
        let _ = drop_all_capabilities();
    }
    if cfg.no_new_privs {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` on PID 1.
        unsafe {
            let _ = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
    }

    let start_ack = InitStartAck {
        ok: true,
        stage_code: 0,
        errno_val: 0,
        mount_setup_ns,
        seccomp_exec_ns,
    };
    write_all_fd(FD_STATUS_TX, &start_ack.to_bytes());

    let mut main_status: Option<c_int> = None;
    let mut reaped_orphans: u32 = 0;
    let mut ctrl_open = true;

    loop {
        // Drain any already-exited children first.
        loop {
            let mut wstatus: c_int = 0;
            // SAFETY: Non-blocking `waitpid(-1, WNOHANG)` reaps any terminated child/orphan in this PID namespace.
            let pid = unsafe { waitpid(-1, &raw mut wstatus, WNOHANG) };
            if pid > 0 {
                if pid == workload_pid {
                    main_status = Some(wstatus);
                } else {
                    reaped_orphans = reaped_orphans.saturating_add(1);
                }
            } else {
                break;
            }
        }

        if main_status.is_some() {
            break;
        }

        let mut pfds = [
            PollFd {
                fd: sfd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: if ctrl_open { FD_CTRL_RX } else { -1 },
                events: POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: `pfds` is a valid 2-element stack array; blocks cleanly with 0% CPU until signal or host command.
        let prc = unsafe { poll(pfds.as_mut_ptr(), 2, -1) };
        if prc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            break;
        }

        if (pfds[0].revents & POLLIN) != 0 {
            let mut sbuf = [0u8; 128];
            // SAFETY: Draining `signalfd_siginfo` 128-byte records from `sfd`.
            while unsafe { read(sfd, sbuf.as_mut_ptr().cast::<c_void>(), sbuf.len()) } > 0 {}
        }

        if ctrl_open && (pfds[1].revents & (POLLIN | POLLHUP)) != 0 {
            let mut sig_byte = [0u8; 1];
            // SAFETY: Reading 1-byte signal command from `FD_CTRL_RX`.
            let n = unsafe { read(FD_CTRL_RX, sig_byte.as_mut_ptr().cast::<c_void>(), 1) };
            if n == 1 {
                let sig = i32::from(sig_byte[0]);
                if sig > 0 {
                    // Forward signal to both the workload process group (`setsid` leader) and PID.
                    // SAFETY: Negative `workload_pid` targets the workload's isolated session process group.
                    unsafe {
                        let _ = kill(-workload_pid, sig);
                        let _ = kill(workload_pid, sig);
                    }
                }
            } else if n == 0 {
                ctrl_open = false;
            }
        }
    }

    // Terminate and reap any leftover orphaned grandchildren in our isolated PID namespace!
    // SAFETY: Inside `CLONE_NEWPID`, `kill(-1, SIGKILL)` from PID 1 signals all remaining processes in this PID ns except PID 1.
    unsafe {
        let _ = kill(-1, SIGKILL);
    }
    loop {
        let mut wstatus: c_int = 0;
        // SAFETY: Blocking `waitpid(-1, 0)` until `ECHILD` guarantees zero surviving or zombie descendants.
        let pid = unsafe { waitpid(-1, &raw mut wstatus, 0) };
        if pid > 0 {
            reaped_orphans = reaped_orphans.saturating_add(1);
        } else if pid < 0 && last_errno() == EINTR {
            continue;
        } else {
            break;
        }
    }

    let (exit_code, term_signal) = decode_wait_status(main_status.unwrap_or(0));
    let report = InitExitReport {
        exit_code,
        term_signal,
        reaped_orphans,
        setup_errno: 0,
    };
    write_all_fd(FD_STATUS_TX, &report.to_bytes());

    // SAFETY: Cleanly close remaining descriptors and exit PID 1.
    unsafe {
        let _ = close(sfd);
        let _ = close(FD_STATUS_TX);
        let _ = close(FD_CTRL_RX);
        _exit(exit_code & 0xff);
    }
}
