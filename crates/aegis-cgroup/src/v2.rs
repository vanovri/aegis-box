//! Hierarchical `cgroups v2` manager (`/sys/fs/cgroup/aegis.slice/sbx-<id>/`),
//! `CLONE_INTO_CGROUP` descriptor provider, `inotify` event watcher, and `cgroup.kill` reaper.

use std::ffi::CString;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use aegis_sys::syscall::{inotify_init_nonblock, inotify_watch};
use aegis_sys::{SysError, SysFd, SysResult};

use crate::psi::{
    parse_memory_events, parse_memory_stat, parse_pids_events, parse_psi_metrics, MemoryEvents,
    MemoryStat, PidsEvents, PsiMetrics, SandboxLimits, SandboxResourceTelemetry,
};

pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const AEGIS_SLICE_NAME: &str = "aegis.slice";

/// Active leaf `cgroups v2` slice (`/sys/fs/cgroup/aegis.slice/sbx-<id>`) with `inotify` watches.
pub struct CgroupV2Leaf {
    path: PathBuf,
    dir_fd: SysFd,
    inotify_fd: Option<SysFd>,
    removed: bool,
}

impl CgroupV2Leaf {
    pub fn create(sandbox_id: &str, limits: &SandboxLimits) -> SysResult<Self> {
        Self::create_at_root(Path::new(DEFAULT_CGROUP_ROOT), sandbox_id, limits)
    }

    pub fn create_at_root(
        cg_root: &Path,
        sandbox_id: &str,
        limits: &SandboxLimits,
    ) -> SysResult<Self> {
        let slice_dir = cg_root.join(AEGIS_SLICE_NAME);
        fs::create_dir_all(&slice_dir).map_err(|e| {
            SysError::from_errno(
                "mkdir(aegis.slice)",
                e.raw_os_error().unwrap_or(libc::EACCES),
            )
        })?;

        // Enable available controllers on root -> `aegis.slice` subtree_control.
        enable_subtree_controllers(cg_root)?;
        enable_subtree_controllers(&slice_dir)?;

        let leaf_path = slice_dir.join(format!("sbx-{sandbox_id}"));
        if leaf_path.exists() {
            let _ = kill_and_rmdir_leaf(&leaf_path);
        }
        fs::create_dir(&leaf_path).map_err(|e| {
            SysError::from_errno("mkdir(sbx-leaf)", e.raw_os_error().unwrap_or(libc::EACCES))
        })?;

        let dir_fd = SysFd::open_dir_path(&leaf_path)?;
        let inotify_fd = setup_events_inotify(&leaf_path).ok();

        let leaf = Self {
            path: leaf_path,
            dir_fd,
            inotify_fd,
            removed: false,
        };
        leaf.apply_limits(limits)?;
        Ok(leaf)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Raw file descriptor passed to `SandboxSpawnConfig.cgroup_fd` (`CLONE_INTO_CGROUP`).
    pub fn cgroup_raw_fd(&self) -> i32 {
        self.dir_fd.as_raw_fd()
    }

    pub fn apply_limits(&self, limits: &SandboxLimits) -> SysResult<()> {
        if let Some(mem_max) = limits.memory_max_bytes {
            write_cg_optional(&self.path, "memory.swap.max", "0\n");
            write_cg_optional(&self.path, "memory.oom.group", "1\n");
            write_cg_required(&self.path, "memory.max", &format!("{mem_max}\n"))?;
        }
        if let Some(pids_max) = limits.pids_max {
            write_cg_required(&self.path, "pids.max", &format!("{pids_max}\n"))?;
        }
        if let Some(quota_us) = limits.cpu_quota_us_per_100ms {
            write_cg_optional(&self.path, "cpu.max", &format!("{quota_us} 100000\n"));
        }
        if let Some(weight) = limits.cpu_weight {
            let clamped = weight.clamp(1, 10_000);
            write_cg_optional(&self.path, "cpu.weight", &format!("{clamped}\n"));
        }
        if !limits.io_limits.is_empty() {
            let mut body = String::new();
            for io in &limits.io_limits {
                let mut line = format!("{}:{}", io.major, io.minor);
                if let Some(v) = io.rbps {
                    line.push_str(&format!(" rbps={v}"));
                }
                if let Some(v) = io.wbps {
                    line.push_str(&format!(" wbps={v}"));
                }
                if let Some(v) = io.riops {
                    line.push_str(&format!(" riops={v}"));
                }
                if let Some(v) = io.wiops {
                    line.push_str(&format!(" wiops={v}"));
                }
                line.push('\n');
                body.push_str(&line);
            }
            write_cg_optional(&self.path, "io.max", &body);
        }
        Ok(())
    }

    /// Drains pending `inotify` events on `memory.events` / `pids.events` / `cgroup.events`, returning `true` if modified.
    pub fn poll_inotify_modified(&mut self) -> bool {
        let Some(ifd) = &mut self.inotify_fd else {
            return false;
        };
        let mut scratch = [0u8; 512];
        // Non-blocking read via `libc::read` encapsulated in `SysFd`? Note `inotify_init1(IN_NONBLOCK)` returns `EAGAIN` when empty.
        match ifd.read_exact_or_eof(&mut scratch[..64]) {
            Ok(n) => n > 0,
            Err(_) => false,
        }
    }

    pub fn freeze(&self) -> SysResult<()> {
        write_cg_required(&self.path, "cgroup.freeze", "1\n")
    }

    pub fn thaw(&self) -> SysResult<()> {
        write_cg_required(&self.path, "cgroup.freeze", "0\n")
    }

    pub fn current_memory_bytes(&self) -> u64 {
        read_u64_file(&self.path.join("memory.current"))
    }

    pub fn peak_memory_bytes(&self) -> u64 {
        let peak = read_u64_file(&self.path.join("memory.peak"));
        if peak > 0 {
            peak
        } else {
            self.current_memory_bytes()
        }
    }

    pub fn current_pids(&self) -> u64 {
        read_u64_file(&self.path.join("pids.current"))
    }

    pub fn peak_pids(&self) -> u64 {
        let peak = read_u64_file(&self.path.join("pids.peak"));
        if peak > 0 {
            peak
        } else {
            self.current_pids()
        }
    }

    pub fn read_memory_events(&self) -> MemoryEvents {
        fs::read_to_string(self.path.join("memory.events"))
            .map(|s| parse_memory_events(&s))
            .unwrap_or_default()
    }

    pub fn read_pids_events(&self) -> PidsEvents {
        fs::read_to_string(self.path.join("pids.events"))
            .map(|s| parse_pids_events(&s))
            .unwrap_or_default()
    }

    pub fn read_memory_stat(&self) -> MemoryStat {
        fs::read_to_string(self.path.join("memory.stat"))
            .map(|s| parse_memory_stat(&s))
            .unwrap_or_default()
    }

    pub fn read_memory_pressure(&self) -> PsiMetrics {
        fs::read_to_string(self.path.join("memory.pressure"))
            .map(|s| parse_psi_metrics(&s))
            .unwrap_or_default()
    }

    pub fn read_cpu_pressure(&self) -> PsiMetrics {
        fs::read_to_string(self.path.join("cpu.pressure"))
            .map(|s| parse_psi_metrics(&s))
            .unwrap_or_default()
    }

    pub fn sample_telemetry(
        &self,
        prev_peak_rss: u64,
        prev_peak_pids: u64,
    ) -> SandboxResourceTelemetry {
        SandboxResourceTelemetry {
            backend: "cgroups_v2".to_string(),
            peak_rss_bytes: prev_peak_rss.max(self.peak_memory_bytes()),
            peak_pids: prev_peak_pids.max(self.peak_pids()),
            memory_events: self.read_memory_events(),
            pids_events: self.read_pids_events(),
            memory_stat: self.read_memory_stat(),
            memory_pressure: self.read_memory_pressure(),
            cpu_pressure: self.read_cpu_pressure(),
        }
    }

    /// Atomically kills every process in the cgroup (`cgroup.kill = 1`), waits for `populated 0`,
    /// closes `inotify`/`dir_fd`, and removes the leaf cgroup directory.
    pub fn kill_and_destroy(mut self) -> SysResult<()> {
        self.inotify_fd.take();
        kill_and_rmdir_leaf(&self.path)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for CgroupV2Leaf {
    fn drop(&mut self) {
        self.inotify_fd.take();
        if !self.removed && self.path.exists() {
            let _ = kill_and_rmdir_leaf(&self.path);
            self.removed = true;
        }
    }
}

fn enable_subtree_controllers(dir: &Path) -> SysResult<()> {
    let available = fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    let mut tokens = Vec::new();
    for want in ["memory", "pids", "cpu", "io"] {
        if available.split_whitespace().any(|c| c == want) {
            tokens.push(format!("+{want}"));
        }
    }
    if !tokens.is_empty() {
        let payload = format!("{}\n", tokens.join(" "));
        let _ = fs::write(dir.join("cgroup.subtree_control"), payload.as_bytes());
    }
    Ok(())
}

fn setup_events_inotify(leaf: &Path) -> SysResult<SysFd> {
    let ifd = SysFd::new(inotify_init_nonblock()?)?;
    for fname in ["cgroup.events", "memory.events", "pids.events"] {
        let fpath = leaf.join(fname);
        if fpath.exists() {
            if let Ok(c_path) = CString::new(fpath.to_string_lossy().as_bytes()) {
                let _ = inotify_watch(&ifd, &c_path, libc::IN_MODIFY);
            }
        }
    }
    Ok(ifd)
}

fn write_cg_required(leaf: &Path, file: &str, content: &str) -> SysResult<()> {
    let target = leaf.join(file);
    fs::write(&target, content.as_bytes())
        .map_err(|e| SysError::from_errno("write(cgroup)", e.raw_os_error().unwrap_or(libc::EIO)))
}

fn write_cg_optional(leaf: &Path, file: &str, content: &str) {
    let target = leaf.join(file);
    if target.exists() {
        let _ = fs::write(&target, content.as_bytes());
    }
}

fn read_u64_file(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn is_populated(leaf: &Path) -> bool {
    let Ok(events) = fs::read_to_string(leaf.join("cgroup.events")) else {
        return false;
    };
    for line in events.lines() {
        let mut it = line.split_whitespace();
        if let (Some("populated"), Some(v)) = (it.next(), it.next()) {
            return v != "0";
        }
    }
    false
}

fn kill_and_rmdir_leaf(leaf: &Path) -> SysResult<()> {
    if !leaf.exists() {
        return Ok(());
    }

    let kill_file = leaf.join("cgroup.kill");
    if kill_file.exists() {
        let _ = fs::write(&kill_file, b"1\n");
    } else {
        // Fallback on older <5.14 kernels: freeze cgroup + SIGKILL every listed PID in `cgroup.procs`.
        let _ = fs::write(leaf.join("cgroup.freeze"), b"1\n");
        if let Ok(procs) = fs::read_to_string(leaf.join("cgroup.procs")) {
            for line in procs.lines() {
                if let Ok(pid) = line.trim().parse::<i32>() {
                    if let Ok(pfd) = aegis_sys::syscall::pidfd_open(pid) {
                        let _ = aegis_sys::syscall::pidfd_send_signal(&pfd, libc::SIGKILL);
                    }
                }
            }
        }
        let _ = fs::write(leaf.join("cgroup.freeze"), b"0\n");
    }

    let deadline = Instant::now() + Duration::from_millis(500);
    while is_populated(leaf) && Instant::now() < deadline {
        let _ = fs::write(&kill_file, b"1\n");
        thread::sleep(Duration::from_micros(500));
    }

    // Retry `rmdir` briefly while kernel releases final task references.
    for _ in 0..20 {
        match fs::remove_dir(leaf) {
            Ok(()) => return Ok(()),
            Err(_) if !leaf.exists() => return Ok(()),
            Err(_) => thread::sleep(Duration::from_millis(1)),
        }
    }

    fs::remove_dir(leaf)
        .map_err(|e| SysError::from_errno("rmdir(cgroup)", e.raw_os_error().unwrap_or(libc::EBUSY)))
}
