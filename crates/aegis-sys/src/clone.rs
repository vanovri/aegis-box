//! Zero-allocation async-signal-safe `SYS_clone3` + `PidFd` + sealed `memfd` sandbox spawner.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use bitflags::bitflags;

use crate::error::{SysError, SysResult};
use crate::fd::SysFd;
use crate::idmap::{write_default_rootless_id_map, write_userns_id_maps, IdRange};
use crate::init_bin::{create_sealed_config_memfd, create_sealed_init_memfd};
use crate::seccomp::SockFilter;
use crate::syscall::{
    pidfd_send_signal, raw_errno, waitid_pidfd, CloneArgs, CLONE_INTO_CGROUP_FLAG,
    CLONE_NEWCGROUP_FLAG, CLONE_NEWIPC_FLAG, CLONE_NEWNET_FLAG, CLONE_NEWNS_FLAG,
    CLONE_NEWPID_FLAG, CLONE_NEWUSER_FLAG, CLONE_NEWUTS_FLAG, CLONE_PIDFD_FLAG, SYS_CLONE3,
    SYS_EXECVEAT_NR,
};
use crate::wire::{
    InitExitReport, InitStartAck, InitWireConfig, WireBindSpec, WireOverlaySpec, WireRlimitSpec,
    WireTmpfsSpec, FD_CTRL_RX, FD_INIT_CFG, FD_STATUS_TX, PRE_EXEC_ERR_MAGIC,
};

bitflags! {
    /// Linux isolation namespace bitflags for `SandboxSpawnConfig`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NamespaceFlags: u64 {
        const USER   = CLONE_NEWUSER_FLAG;
        const PID    = CLONE_NEWPID_FLAG;
        const MOUNT  = CLONE_NEWNS_FLAG;
        const IPC    = CLONE_NEWIPC_FLAG;
        const UTS    = CLONE_NEWUTS_FLAG;
        const NET    = CLONE_NEWNET_FLAG;
        const CGROUP = CLONE_NEWCGROUP_FLAG;
    }
}

impl Default for NamespaceFlags {
    fn default() -> Self {
        Self::USER | Self::PID | Self::MOUNT | Self::IPC | Self::UTS | Self::NET
    }
}

#[derive(Debug, Clone, Default)]
pub struct CustomIdMaps {
    pub uid_ranges: Vec<IdRange>,
    pub gid_ranges: Vec<IdRange>,
    pub deny_setgroups: bool,
}

#[derive(Debug, Clone)]
pub struct InheritedFdSpec {
    pub host_fd: RawFd,
    pub guest_fd: i32,
}

#[derive(Debug, Clone)]
pub struct SandboxSpawnConfig {
    pub namespaces: NamespaceFlags,
    pub cgroup_fd: Option<RawFd>,
    pub custom_id_maps: Option<CustomIdMaps>,
    pub hostname: String,
    pub cwd: String,
    pub make_root_rprivate: bool,
    pub overlay: Option<WireOverlaySpec>,
    pub bind_mounts: Vec<WireBindSpec>,
    pub tmpfs_mounts: Vec<WireTmpfsSpec>,
    pub pivot_root_dir: Option<String>,
    pub populate_minimal_dev: bool,
    pub mount_proc: bool,
    pub mask_proc_sys: bool,
    pub readonly_remounts: Vec<String>,
    pub bring_up_loopback: bool,
    pub rlimits: Vec<WireRlimitSpec>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub drop_all_caps: bool,
    pub no_new_privs: bool,
    pub use_setsid: bool,
    pub seccomp_filters: Vec<SockFilter>,
    pub inherited_fds: Vec<InheritedFdSpec>,
    pub clear_env: bool,
    pub env: Vec<(String, String)>,
    pub program: String,
    pub args: Vec<String>,
    pub stdin_bytes: Option<Vec<u8>>,
    pub max_output_bytes: usize,
}

impl Default for SandboxSpawnConfig {
    fn default() -> Self {
        Self {
            namespaces: NamespaceFlags::default(),
            cgroup_fd: None,
            custom_id_maps: None,
            hostname: "aegis-box".to_string(),
            cwd: "/".to_string(),
            make_root_rprivate: true,
            overlay: None,
            bind_mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            pivot_root_dir: None,
            populate_minimal_dev: false,
            mount_proc: true,
            mask_proc_sys: true,
            readonly_remounts: Vec::new(),
            bring_up_loopback: true,
            rlimits: Vec::new(),
            uid: None,
            gid: None,
            drop_all_caps: true,
            no_new_privs: true,
            use_setsid: true,
            seccomp_filters: Vec::new(),
            inherited_fds: Vec::new(),
            clear_env: true,
            env: vec![(
                "PATH".to_string(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            )],
            program: "/bin/sh".to_string(),
            args: vec!["sh".to_string(), "-c".to_string(), "true".to_string()],
            stdin_bytes: None,
            max_output_bytes: 1024 * 1024,
        }
    }
}

/// Hardware-measured stage timings recorded across a single sandbox cold boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StageTimings {
    pub clone3_and_idmap_ns: u64,
    pub mount_and_pivot_ns: u64,
    pub seccomp_and_exec_ns: u64,
    pub total_spawn_to_exec_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxExitStatus {
    pub exit_code: i32,
    pub term_signal: i32,
    pub reaped_orphans: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timings: StageTimings,
    pub wall_time: Duration,
}

type PipeDrainHandle = thread::JoinHandle<SysResult<(Vec<u8>, u64, bool)>>;

/// Handle to a live isolated `AegisBox` sandbox backed by a race-free `PidFd`.
pub struct SandboxHandle {
    child_pid: i32,
    pidfd: SysFd,
    status_rx: SysFd,
    ctrl_tx: Option<SysFd>,
    stdout_join: Option<PipeDrainHandle>,
    stderr_join: Option<PipeDrainHandle>,
    timings: StageTimings,
    started_at: Instant,
    reaped: bool,
}

impl SandboxHandle {
    pub fn pid(&self) -> i32 {
        self.child_pid
    }

    pub fn pidfd(&self) -> &SysFd {
        &self.pidfd
    }

    pub fn timings(&self) -> StageTimings {
        self.timings
    }

    /// Forwards signal `sig` through `aegis-init` to the guest workload session group.
    pub fn forward_signal(&mut self, sig: i32) -> SysResult<()> {
        if !(1..=64).contains(&sig) {
            return Err(SysError::InvalidArgument(format!("invalid signal {sig}")));
        }
        if let Some(ctrl) = &mut self.ctrl_tx {
            let b = [sig as u8];
            ctrl.write_all_bytes(&b)?;
        }
        Ok(())
    }

    /// Immediately terminates the entire sandbox PID namespace by sending `SIGKILL` to PID 1 via `PidFd`.
    pub fn kill_immediate(&self) -> SysResult<()> {
        match pidfd_send_signal(&self.pidfd, libc::SIGKILL) {
            Ok(()) => Ok(()),
            Err(e) if e.errno() == Some(libc::ESRCH) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Polls whether the sandbox has terminated without blocking.
    pub fn try_wait_finished(&self) -> SysResult<bool> {
        Ok(waitid_pidfd(&self.pidfd, true)?.is_some())
    }

    /// Waits for sandbox completion with an optional hard wall-clock timeout.
    pub fn wait_with_timeout(
        mut self,
        timeout: Option<Duration>,
    ) -> SysResult<(SandboxExitStatus, bool)> {
        let mut timed_out = false;
        if let Some(limit) = timeout {
            let deadline = self.started_at + limit;
            loop {
                if self.try_wait_finished()? {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
                    let _ = self.kill_immediate();
                    break;
                }
                let sleep_dur = (deadline - now).min(Duration::from_millis(2));
                thread::sleep(sleep_dur);
            }
        }
        let status = self.wait_inner()?;
        Ok((status, timed_out))
    }

    /// Blocks until the sandbox exits, reaps PID 1 via `waitid(P_PIDFD)`, drains bounded I/O, and closes all FDs.
    pub fn wait(mut self) -> SysResult<SandboxExitStatus> {
        self.wait_inner()
    }

    fn wait_inner(&mut self) -> SysResult<SandboxExitStatus> {
        // Close control pipe so `aegis-init` knows no further signals will arrive once workload finishes.
        self.ctrl_tx.take();

        let mut exit_buf = [0u8; 20];
        let n_exit = self.status_rx.read_exact_or_eof(&mut exit_buf)?;
        let init_rep = if n_exit == 20 {
            InitExitReport::from_bytes(&exit_buf)
        } else {
            None
        };

        let waited = waitid_pidfd(&self.pidfd, false)?;
        self.reaped = true;
        let wall_time = self.started_at.elapsed();

        let (stdout, stdout_total_bytes, stdout_truncated) = match self.stdout_join.take() {
            Some(jh) => jh.join().unwrap_or(Ok((Vec::new(), 0, false)))?,
            None => (Vec::new(), 0, false),
        };
        let (stderr, stderr_total_bytes, stderr_truncated) = match self.stderr_join.take() {
            Some(jh) => jh.join().unwrap_or(Ok((Vec::new(), 0, false)))?,
            None => (Vec::new(), 0, false),
        };

        let (exit_code, term_signal, reaped_orphans) = if let Some(rep) = init_rep {
            (rep.exit_code, rep.term_signal, rep.reaped_orphans)
        } else if let Some((ec, sig)) = waited {
            (ec, sig, 0)
        } else {
            (137, libc::SIGKILL, 0)
        };

        Ok(SandboxExitStatus {
            exit_code,
            term_signal,
            reaped_orphans,
            stdout,
            stderr,
            stdout_total_bytes,
            stderr_total_bytes,
            stdout_truncated,
            stderr_truncated,
            timings: self.timings,
            wall_time,
        })
    }
}

impl Drop for SandboxHandle {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.kill_immediate();
            let _ = waitid_pidfd(&self.pidfd, false);
            self.reaped = true;
        }
        if let Some(jh) = self.stdout_join.take() {
            let _ = jh.join();
        }
        if let Some(jh) = self.stderr_join.take() {
            let _ = jh.join();
        }
    }
}

/// Spawns a new isolated `AegisBox` sandbox using `SYS_clone3` + sealed `memfd` `aegis-init`.
pub fn spawn_sandbox(cfg: &SandboxSpawnConfig) -> SysResult<SandboxHandle> {
    spawn_sandbox_with_hook(cfg, |_pid| Ok(()))
}

/// Spawns a new isolated `AegisBox` sandbox, invoking `parent_pre_sync_hook(child_pid)` while
/// the child is suspended prior to executing `aegis-init` (used for `veth` netns attachment / cgroup setup).
pub fn spawn_sandbox_with_hook<F>(
    cfg: &SandboxSpawnConfig,
    parent_pre_sync_hook: F,
) -> SysResult<SandboxHandle>
where
    F: FnOnce(i32) -> SysResult<()>,
{
    const MAX_INHERITED_FDS: usize = 8;
    if cfg.inherited_fds.len() > MAX_INHERITED_FDS {
        return Err(SysError::InvalidArgument(
            "inherited_fds exceeds max 8 descriptors".to_string(),
        ));
    }
    for spec in &cfg.inherited_fds {
        if spec.guest_fd < 6 || spec.guest_fd >= 64 {
            return Err(SysError::InvalidArgument(format!(
                "guest_fd {} must be in range 6..63",
                spec.guest_fd
            )));
        }
    }

    let total_t0 = Instant::now();

    // 1. Pre-build sealed memfd for `aegis-init` and `InitWireConfig` BEFORE `clone3`
    //    so zero heap allocations occur inside the child post-clone!
    let init_memfd = create_sealed_init_memfd()?;

    let seccomp_bpf: Vec<[u8; 8]> = cfg
        .seccomp_filters
        .iter()
        .map(SockFilter::to_ne_bytes)
        .collect();
    let keep_fds: Vec<i32> = cfg.inherited_fds.iter().map(|s| s.guest_fd).collect();

    let wire_cfg = InitWireConfig {
        hostname: cfg.hostname.clone(),
        cwd: cfg.cwd.clone(),
        make_root_rprivate: cfg.make_root_rprivate,
        overlay: cfg.overlay.clone(),
        bind_mounts: cfg.bind_mounts.clone(),
        tmpfs_mounts: cfg.tmpfs_mounts.clone(),
        pivot_root_dir: cfg.pivot_root_dir.clone(),
        populate_minimal_dev: cfg.populate_minimal_dev,
        mount_proc: cfg.mount_proc,
        mask_proc_sys: cfg.mask_proc_sys,
        readonly_remounts: cfg.readonly_remounts.clone(),
        bring_up_loopback: cfg.bring_up_loopback && cfg.namespaces.contains(NamespaceFlags::NET),
        rlimits: cfg.rlimits.clone(),
        uid: cfg.uid,
        gid: cfg.gid,
        drop_all_caps: cfg.drop_all_caps,
        no_new_privs: cfg.no_new_privs,
        use_setsid: cfg.use_setsid,
        seccomp_bpf,
        keep_fds,
        clear_env: cfg.clear_env,
        env: cfg.env.clone(),
        program: cfg.program.clone(),
        args: cfg.args.clone(),
    };
    let cfg_memfd = create_sealed_config_memfd(&wire_cfg)?;

    // 2. Create synchronization, status, control, and stdio pipes (`O_CLOEXEC`).
    let (sync_rx, mut sync_tx) = SysFd::pipe2_cloexec()?;
    let (mut status_rx, status_tx) = SysFd::pipe2_cloexec()?;
    let (ctrl_rx, ctrl_tx) = SysFd::pipe2_cloexec()?;
    let (stdin_rx, mut stdin_tx) = SysFd::pipe2_cloexec()?;
    let (mut stdout_rx, stdout_tx) = SysFd::pipe2_cloexec()?;
    let (mut stderr_rx, stderr_tx) = SysFd::pipe2_cloexec()?;

    // Pre-stack-pack inherited FD pairs so child performs zero Vec access if desired.
    let mut inherit_pairs = [(-1i32, -1i32); MAX_INHERITED_FDS];
    let inherit_count = cfg.inherited_fds.len();
    for (idx, item) in cfg.inherited_fds.iter().enumerate() {
        inherit_pairs[idx] = (item.host_fd, item.guest_fd);
    }

    let raw_init_fd = init_memfd.as_raw_fd();
    let raw_cfg_fd = cfg_memfd.as_raw_fd();
    let raw_sync_rx = sync_rx.as_raw_fd();
    let raw_sync_tx = sync_tx.as_raw_fd();
    let raw_status_rx = status_rx.as_raw_fd();
    let raw_status_tx = status_tx.as_raw_fd();
    let raw_ctrl_rx = ctrl_rx.as_raw_fd();
    let raw_ctrl_tx = ctrl_tx.as_raw_fd();
    let raw_stdin_rx = stdin_rx.as_raw_fd();
    let raw_stdin_tx = stdin_tx.as_raw_fd();
    let raw_stdout_rx = stdout_rx.as_raw_fd();
    let raw_stdout_tx = stdout_tx.as_raw_fd();
    let raw_stderr_rx = stderr_rx.as_raw_fd();
    let raw_stderr_tx = stderr_tx.as_raw_fd();

    let mut raw_pidfd: RawFd = -1;
    let mut clone_flags = CLONE_PIDFD_FLAG | cfg.namespaces.bits();
    let cgroup_raw = if let Some(cg_fd) = cfg.cgroup_fd {
        clone_flags |= CLONE_INTO_CGROUP_FLAG;
        cg_fd as u64
    } else {
        0
    };

    let clone_args = CloneArgs {
        flags: clone_flags,
        pidfd: (&raw mut raw_pidfd) as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_raw,
    };

    // Static C argv/envp for `execveat(init_memfd, "", argv, envp, AT_EMPTY_PATH)`.
    let init_arg0: [libc::c_char; 11] = [
        b'a' as libc::c_char,
        b'e' as libc::c_char,
        b'g' as libc::c_char,
        b'i' as libc::c_char,
        b's' as libc::c_char,
        b'-' as libc::c_char,
        b'i' as libc::c_char,
        b'n' as libc::c_char,
        b'i' as libc::c_char,
        b't' as libc::c_char,
        0,
    ];
    let init_argv: [*const libc::c_char; 2] = [init_arg0.as_ptr(), ptr::null()];
    let init_envp: [*const libc::c_char; 1] = [ptr::null()];
    let empty_path: [libc::c_char; 1] = [0];

    let clone_t0 = Instant::now();

    // SAFETY: `clone_args` is an 88-byte, 8-byte-aligned repr(C) struct.
    // CRITICAL ASYNC-SIGNAL-SAFETY INVARIANT:
    // Between `SYS_clone3` returning `0` in the child and `SYS_execveat` replacing the address space,
    // the child executes ONLY raw async-signal-safe syscalls (`close`, `read`, `fcntl`, `dup2`,
    // `execveat`, `write`, `_exit`). ZERO heap allocations, ZERO mutex locks, and ZERO panics occur!
    let child_pid_long = unsafe {
        libc::syscall(
            SYS_CLONE3,
            &raw const clone_args,
            std::mem::size_of::<CloneArgs>(),
        )
    };

    if child_pid_long < 0 {
        return Err(SysError::from_errno("clone3", raw_errno()));
    }

    if child_pid_long == 0 {
        // ==================== CHILD PRE-EXEC TRAMPOLINE (ZERO ALLOC) ====================
        // SAFETY: Strictly async-signal-safe syscalls on stack-only state.
        unsafe {
            let pre_exec_die = |stage: u16, err: i32, status_fd: RawFd| -> ! {
                let mut pkt = [0u8; 16];
                pkt[0..4].copy_from_slice(&PRE_EXEC_ERR_MAGIC);
                pkt[4..6].copy_from_slice(&stage.to_le_bytes());
                pkt[8..12].copy_from_slice(&err.to_le_bytes());
                let _ = libc::write(status_fd, pkt.as_ptr().cast::<libc::c_void>(), pkt.len());
                libc::_exit(127);
            };

            // Close parent-side pipe ends immediately.
            let _ = libc::close(raw_sync_tx);
            let _ = libc::close(raw_status_rx);
            let _ = libc::close(raw_ctrl_tx);
            let _ = libc::close(raw_stdin_tx);
            let _ = libc::close(raw_stdout_rx);
            let _ = libc::close(raw_stderr_rx);

            // Wait for parent to write `/proc/<pid>/uid_map` + `gid_map` + pre-sync hooks.
            let mut go = [0u8; 1];
            loop {
                let n = libc::read(raw_sync_rx, go.as_mut_ptr().cast::<libc::c_void>(), 1);
                if n == 1 && go[0] == b'G' {
                    break;
                } else if n < 0 && *libc::__errno_location() == libc::EINTR {
                    continue;
                } else {
                    libc::_exit(125);
                }
            }
            let _ = libc::close(raw_sync_rx);

            // Duplicate all needed descriptors above 64 (`F_DUPFD_CLOEXEC`) first so `dup2` into
            // low slots `0..=5` and `6..63` can NEVER clobber another source descriptor!
            let bump = |fd: RawFd| -> Result<RawFd, i32> {
                let r = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 64);
                if r < 0 {
                    Err(*libc::__errno_location())
                } else {
                    Ok(r)
                }
            };

            let hi_init = match bump(raw_init_fd) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(1, e, raw_status_tx),
            };
            let hi_cfg = match bump(raw_cfg_fd) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(2, e, raw_status_tx),
            };
            let hi_status = match bump(raw_status_tx) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(3, e, raw_status_tx),
            };
            let hi_ctrl = match bump(raw_ctrl_rx) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(4, e, raw_status_tx),
            };
            let hi_in = match bump(raw_stdin_rx) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(5, e, raw_status_tx),
            };
            let hi_out = match bump(raw_stdout_tx) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(6, e, raw_status_tx),
            };
            let hi_err = match bump(raw_stderr_tx) {
                Ok(fd) => fd,
                Err(e) => pre_exec_die(7, e, raw_status_tx),
            };

            let mut hi_extra = [(-1i32, -1i32); MAX_INHERITED_FDS];
            let mut idx = 0usize;
            while idx < inherit_count {
                let (h_fd, g_fd) = inherit_pairs[idx];
                match bump(h_fd) {
                    Ok(dup_fd) => hi_extra[idx] = (dup_fd, g_fd),
                    Err(e) => pre_exec_die(8, e, hi_status),
                }
                idx += 1;
            }

            // Map canonical low descriptors (`dup2` clears FD_CLOEXEC on target slots 0..=5).
            if libc::dup2(hi_in, 0) < 0
                || libc::dup2(hi_out, 1) < 0
                || libc::dup2(hi_err, 2) < 0
                || libc::dup2(hi_cfg, FD_INIT_CFG) < 0
                || libc::dup2(hi_status, FD_STATUS_TX) < 0
                || libc::dup2(hi_ctrl, FD_CTRL_RX) < 0
            {
                pre_exec_die(9, *libc::__errno_location(), hi_status);
            }

            let mut k = 0usize;
            while k < inherit_count {
                let (src_hi, dst_guest) = hi_extra[k];
                if libc::dup2(src_hi, dst_guest) < 0 {
                    pre_exec_die(10, *libc::__errno_location(), FD_STATUS_TX);
                }
                let _ = libc::close(src_hi);
                k += 1;
            }

            // Close bumped scratch FDs (except `hi_init` which has `FD_CLOEXEC` and closes atomically on `execveat`).
            let _ = libc::close(hi_in);
            let _ = libc::close(hi_out);
            let _ = libc::close(hi_err);
            let _ = libc::close(hi_cfg);
            let _ = libc::close(hi_status);
            let _ = libc::close(hi_ctrl);

            // Execute sealed `aegis-init` directly from anonymous memfd (`AT_EMPTY_PATH`).
            libc::syscall(
                SYS_EXECVEAT_NR,
                hi_init,
                empty_path.as_ptr(),
                init_argv.as_ptr(),
                init_envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            pre_exec_die(11, *libc::__errno_location(), FD_STATUS_TX);
        }
    }

    // ==================== PARENT CONTROL PATH ====================
    let child_pid = child_pid_long as i32;
    // SAFETY: `raw_pidfd` was atomically allocated by `SYS_clone3(CLONE_PIDFD)` with `O_CLOEXEC`.
    let pidfd = SysFd::new(unsafe { OwnedFd::from_raw_fd(raw_pidfd) })?;

    // Drop child-only descriptors in parent immediately so pipe EOFs behave deterministically.
    drop(init_memfd);
    drop(cfg_memfd);
    drop(sync_rx);
    drop(status_tx);
    drop(ctrl_rx);
    drop(stdin_rx);
    drop(stdout_tx);
    drop(stderr_tx);

    // Configure user namespace UID/GID maps while child waits on `sync_rx`.
    let setup_res = (|| -> SysResult<()> {
        if cfg.namespaces.contains(NamespaceFlags::USER) {
            if let Some(custom) = &cfg.custom_id_maps {
                write_userns_id_maps(
                    child_pid,
                    &custom.uid_ranges,
                    &custom.gid_ranges,
                    custom.deny_setgroups,
                )?;
            } else {
                write_default_rootless_id_map(child_pid)?;
            }
        }
        parent_pre_sync_hook(child_pid)?;
        Ok(())
    })();

    if let Err(err) = setup_res {
        // Abort and reap suspended child cleanly on setup failure so zero zombies/FDs leak.
        drop(sync_tx);
        let _ = pidfd_send_signal(&pidfd, libc::SIGKILL);
        let _ = waitid_pidfd(&pidfd, false);
        return Err(err);
    }

    let clone3_and_idmap_ns = clone_t0.elapsed().as_nanos() as u64;

    // Release child into `execveat(aegis-init)`!
    sync_tx.write_all_bytes(b"G")?;
    drop(sync_tx);

    // Write optional stdin payload and close `stdin_tx` so guest sees EOF on stdin.
    if let Some(input) = &cfg.stdin_bytes {
        let _ = stdin_tx.write_all_bytes(input);
    }
    drop(stdin_tx);

    // Spawn bounded background pipe drainers so large guest output never deadlocks pipe buffers.
    let max_out = cfg.max_output_bytes;
    let stdout_join = thread::spawn(move || stdout_rx.read_bounded_to_end(max_out));
    let stderr_join = thread::spawn(move || stderr_rx.read_bounded_to_end(max_out));

    // Read `InitStartAck` (28 bytes) or `PRE_EXEC_ERR_MAGIC` (16 bytes) from `status_rx`.
    let mut header = [0u8; 28];
    let n = status_rx.read_exact_or_eof(&mut header)?;
    if n >= 16 && header[0..4] == PRE_EXEC_ERR_MAGIC {
        let stage = u16::from_le_bytes([header[4], header[5]]);
        let err = i32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let _ = pidfd_send_signal(&pidfd, libc::SIGKILL);
        let _ = waitid_pidfd(&pidfd, false);
        let _ = stdout_join.join();
        let _ = stderr_join.join();
        return Err(SysError::InitSetup {
            stage,
            errno: err,
            message: std::io::Error::from_raw_os_error(err).to_string(),
        });
    }

    if n != 28 {
        let _ = pidfd_send_signal(&pidfd, libc::SIGKILL);
        let _ = waitid_pidfd(&pidfd, false);
        let _ = stdout_join.join();
        let _ = stderr_join.join();
        return Err(SysError::InitSetup {
            stage: 99,
            errno: libc::EPIPE,
            message: format!("unexpected status pipe startup length {n}"),
        });
    }

    let Some(ack) = InitStartAck::from_bytes(&header) else {
        let _ = pidfd_send_signal(&pidfd, libc::SIGKILL);
        let _ = waitid_pidfd(&pidfd, false);
        let _ = stdout_join.join();
        let _ = stderr_join.join();
        return Err(SysError::InitSetup {
            stage: 98,
            errno: libc::EINVAL,
            message: "corrupt InitStartAck header".to_string(),
        });
    };

    if !ack.ok {
        // Read trailing exit frame and reap PID 1 cleanly before returning error.
        let mut exit_dummy = [0u8; 20];
        let _ = status_rx.read_exact_or_eof(&mut exit_dummy);
        let _ = waitid_pidfd(&pidfd, false);
        let _ = stdout_join.join();
        let _ = stderr_join.join();
        return Err(SysError::InitSetup {
            stage: ack.stage_code,
            errno: ack.errno_val,
            message: std::io::Error::from_raw_os_error(ack.errno_val).to_string(),
        });
    }

    let timings = StageTimings {
        clone3_and_idmap_ns,
        mount_and_pivot_ns: ack.mount_setup_ns,
        seccomp_and_exec_ns: ack.seccomp_exec_ns,
        total_spawn_to_exec_ns: total_t0.elapsed().as_nanos() as u64,
    };

    Ok(SandboxHandle {
        child_pid,
        pidfd,
        status_rx,
        ctrl_tx: Some(ctrl_tx),
        stdout_join: Some(stdout_join),
        stderr_join: Some(stderr_join),
        timings,
        started_at: total_t0,
        reaped: false,
    })
}
