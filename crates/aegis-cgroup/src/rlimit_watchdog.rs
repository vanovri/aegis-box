//! Unified resource governor combining `cgroups v2` (`CLONE_INTO_CGROUP`) with the
//! Rootless `rlimit` + 1ms `/proc/<init_pid>/root/proc` RSS & PID-tree Watchdog Supervisor.

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use aegis_sys::wire::WireRlimitSpec;
use aegis_sys::{
    spawn_sandbox, HostCapabilities, SandboxExitStatus, SandboxHandle, SandboxSpawnConfig,
    SysResult,
};

use crate::psi::{SandboxLimits, SandboxResourceTelemetry, TerminationReason};
use crate::v2::CgroupV2Leaf;

#[derive(Debug, Clone)]
pub struct GovernedResult {
    pub exit: SandboxExitStatus,
    pub reason: TerminationReason,
    pub telemetry: SandboxResourceTelemetry,
    /// Exact time from guest workload start (`InitStartAck`) until full bomb kill + reaper teardown.
    pub containment_latency: Duration,
}

/// Spawns and supervises a sandbox to completion under deterministic `SandboxLimits`,
/// automatically activating `cgroups v2` (`CLONE_INTO_CGROUP`) when writable or the
/// 1 ms Rootless `rlimit` + `procfs` Watchdog Supervisor when unprivileged!
pub fn run_governed_sandbox(
    sandbox_id: &str,
    mut cfg: SandboxSpawnConfig,
    limits: &SandboxLimits,
    caps: &HostCapabilities,
) -> SysResult<GovernedResult> {
    if caps.cgroup_v2_writable {
        if let Ok(leaf) = CgroupV2Leaf::create(sandbox_id, limits) {
            apply_rlimit_baseline(&mut cfg, limits, caps);
            return run_with_cgroup_v2_leaf(leaf, cfg, limits);
        }
    }

    let mut fallback_caps = caps.clone();
    fallback_caps.cgroup_v2_writable = false;
    apply_rlimit_baseline(&mut cfg, limits, &fallback_caps);
    run_with_rootless_watchdog(cfg, limits)
}

fn apply_rlimit_baseline(
    cfg: &mut SandboxSpawnConfig,
    limits: &SandboxLimits,
    caps: &HostCapabilities,
) {
    if let Some(pids_max) = limits.pids_max {
        // Inside `CLONE_NEWUSER` (Linux 5.14+ per-userns `UCOUNT_RLIMIT_NPROC`), task count starts at 0
        // inside the sandbox's fresh user namespace, so `RLIMIT_NPROC = pids_max` hard-caps `fork()` at
        // exact `pids_max` in-kernel! When privileged (`is_root` without `CLONE_NEWUSER`), `cgroups v2`
        // `pids.max` enforces exact per-sandbox PIDs.
        if !caps.is_root || !caps.cgroup_v2_writable {
            let nproc_hard = if caps.is_root {
                count_current_uid_tasks().saturating_add(pids_max)
            } else {
                pids_max
            };
            cfg.rlimits.push(WireRlimitSpec {
                resource: libc::RLIMIT_NPROC,
                soft: nproc_hard,
                hard: nproc_hard,
            });
        }
    }
    if let Some(fsize) = limits.max_file_size_bytes {
        cfg.rlimits.push(WireRlimitSpec {
            resource: libc::RLIMIT_FSIZE,
            soft: fsize,
            hard: fsize,
        });
    }
    if let Some(nofile) = limits.max_open_files {
        cfg.rlimits.push(WireRlimitSpec {
            resource: libc::RLIMIT_NOFILE,
            soft: nofile,
            hard: nofile,
        });
    }
    if let Some(mem_max) = limits.memory_max_bytes {
        // Reserve 128 MiB virtual-address headroom for dynamic loader (`libc.so` + `ld.so` + 8 MiB stack)
        // while hard-capping runaway `mmap` bombs inside kernel `sys_mmap`!
        let as_cap = mem_max.saturating_add(128 * 1024 * 1024);
        cfg.rlimits.push(WireRlimitSpec {
            resource: libc::RLIMIT_AS,
            soft: as_cap,
            hard: as_cap,
        });
    }
}

fn run_with_cgroup_v2_leaf(
    mut leaf: CgroupV2Leaf,
    mut cfg: SandboxSpawnConfig,
    limits: &SandboxLimits,
) -> SysResult<GovernedResult> {
    cfg.cgroup_fd = Some(leaf.cgroup_raw_fd());

    let handle = spawn_sandbox(&cfg)?;
    let started = Instant::now();
    let mut peak_rss: u64 = 0;
    let mut peak_pids: u64 = 0;
    let mut timed_out = false;
    let mut psi_aborted_us: Option<u64> = None;

    loop {
        let _ = leaf.poll_inotify_modified();
        peak_rss = peak_rss.max(leaf.peak_memory_bytes());
        peak_pids = peak_pids.max(leaf.peak_pids());

        // Instant fork-bomb / OOM containment: as soon as kernel `pids.max` or `memory.max` fires,
        // trigger atomic `cgroup.kill` immediately!
        let mem_ev = leaf.read_memory_events();
        if leaf.read_pids_events().max > 0 || mem_ev.oom_kill > 0 || mem_ev.oom > 0 {
            let _ = fs::write(leaf.path().join("cgroup.kill"), b"1\n");
            let _ = handle.kill_immediate();
            break;
        }

        if let Some(psi_limit) = limits.psi_full_stall_us_limit {
            let psi = leaf.read_memory_pressure();
            if psi.full.total_us > psi_limit {
                psi_aborted_us = Some(psi.full.total_us);
                let _ = handle.kill_immediate();
                break;
            }
        }

        if handle.try_wait_finished()? {
            break;
        }

        if let Some(timeout) = limits.wall_timeout {
            if started.elapsed() >= timeout {
                timed_out = true;
                let _ = handle.kill_immediate();
                break;
            }
        }

        thread::sleep(Duration::from_micros(300));
    }

    let containment_latency = started.elapsed();
    let telemetry = leaf.sample_telemetry(peak_rss, peak_pids);
    let exit = handle.wait()?;
    leaf.kill_and_destroy()?;

    let reason = classify_cgroup_termination(
        &exit,
        &telemetry,
        timed_out,
        psi_aborted_us,
        containment_latency,
    );
    Ok(GovernedResult {
        exit,
        reason,
        telemetry,
        containment_latency,
    })
}

fn classify_cgroup_termination(
    exit: &SandboxExitStatus,
    tel: &SandboxResourceTelemetry,
    timed_out: bool,
    psi_aborted_us: Option<u64>,
    elapsed: Duration,
) -> TerminationReason {
    if let Some(us) = psi_aborted_us {
        return TerminationReason::PsiThrashAborted { full_stall_us: us };
    }
    if tel.memory_events.oom_kill > 0 || tel.memory_events.oom > 0 {
        return TerminationReason::OomKilled {
            oom_kill_count: tel.memory_events.oom_kill.max(1),
            peak_rss_bytes: tel.peak_rss_bytes,
        };
    }
    if tel.pids_events.max > 0 && (timed_out || exit.exit_code != 0 || exit.term_signal != 0) {
        return TerminationReason::ForkBombContained {
            pids_max_rejections: tel.pids_events.max,
            peak_pids: tel.peak_pids,
        };
    }
    if timed_out {
        return TerminationReason::WallTimeout {
            elapsed_ms: elapsed.as_millis() as u64,
        };
    }
    if exit.term_signal == libc::SIGSYS {
        return TerminationReason::SeccompViolation;
    }
    if exit.term_signal != 0 {
        return TerminationReason::Signaled(exit.term_signal);
    }
    TerminationReason::NormalExit(exit.exit_code)
}

fn run_with_rootless_watchdog(
    cfg: SandboxSpawnConfig,
    limits: &SandboxLimits,
) -> SysResult<GovernedResult> {
    let handle = spawn_sandbox(&cfg)?;
    supervise_rootless_handle(handle, limits)
}

pub fn supervise_rootless_handle(
    handle: SandboxHandle,
    limits: &SandboxLimits,
) -> SysResult<GovernedResult> {
    let init_pid = handle.pid();
    let started = Instant::now();
    let mut peak_rss: u64 = 0;
    let mut peak_pids: u64 = 0;
    let mut killed_for_oom = false;
    let mut killed_for_pids = false;
    let mut timed_out = false;

    let stop_pids = limits.pids_max.map(|p| p.saturating_sub(4).max(2));

    loop {
        let (rss_bytes, pids_count) = scan_sandbox_proc_tree_bounded(init_pid, stop_pids);
        peak_rss = peak_rss.max(rss_bytes);
        peak_pids = peak_pids.max(pids_count);

        if let Some(pids_max) = limits.pids_max {
            let trigger = pids_max.saturating_sub(4).max(2);
            if pids_count >= trigger {
                killed_for_pids = true;
                let _ = handle.kill_immediate();
                break;
            }
        }

        if let Some(mem_max) = limits.memory_max_bytes {
            if rss_bytes > mem_max {
                killed_for_oom = true;
                let _ = handle.kill_immediate();
                break;
            }
        }

        if handle.try_wait_finished()? {
            break;
        }

        if let Some(timeout) = limits.wall_timeout {
            if started.elapsed() >= timeout {
                timed_out = true;
                let _ = handle.kill_immediate();
                break;
            }
        }

        thread::sleep(Duration::from_micros(300));
    }

    let containment_latency = started.elapsed();
    let exit = handle.wait()?;

    // Also detect immediate `RLIMIT_AS` allocation failure (`ENOMEM` -> abort/SIGABRT/SIGSEGV/exit!=0)
    // when a memory bomb requests > RLIMIT_AS virtual memory in a single syscall!
    let rlimit_as_oom = !killed_for_pids
        && !timed_out
        && exit.term_signal != libc::SIGSYS
        && limits.memory_max_bytes.is_some_and(|m| {
            peak_rss > m
                || matches!(exit.exit_code, 132 | 134 | 139)
                || matches!(
                    exit.term_signal,
                    libc::SIGABRT | libc::SIGILL | libc::SIGSEGV
                )
        });

    let reason = if killed_for_oom || rlimit_as_oom {
        TerminationReason::OomKilled {
            oom_kill_count: 1,
            peak_rss_bytes: peak_rss,
        }
    } else if killed_for_pids {
        TerminationReason::ForkBombContained {
            pids_max_rejections: 1,
            peak_pids,
        }
    } else if timed_out {
        TerminationReason::WallTimeout {
            elapsed_ms: containment_latency.as_millis() as u64,
        }
    } else if exit.term_signal == libc::SIGSYS {
        TerminationReason::SeccompViolation
    } else if exit.term_signal != 0 {
        TerminationReason::Signaled(exit.term_signal)
    } else {
        TerminationReason::NormalExit(exit.exit_code)
    };

    let mut telemetry = SandboxResourceTelemetry {
        backend: "rootless_rlimit_watchdog".to_string(),
        peak_rss_bytes: peak_rss,
        peak_pids,
        ..SandboxResourceTelemetry::default()
    };
    if matches!(reason, TerminationReason::OomKilled { .. }) {
        telemetry.memory_events.oom = 1;
        telemetry.memory_events.oom_kill = 1;
    }
    if matches!(reason, TerminationReason::ForkBombContained { .. }) {
        telemetry.pids_events.max = 1;
    }

    Ok(GovernedResult {
        exit,
        reason,
        telemetry,
        containment_latency,
    })
}

/// Scans `/proc/<init_pid>/root/proc/[0-9]*/statm` inside the sandbox's private `CLONE_NEWPID`
/// procfs (~25 µs overhead) to measure aggregate sandbox RSS and active task count.
pub fn scan_sandbox_proc_tree(init_pid: i32) -> (u64, u64) {
    scan_sandbox_proc_tree_bounded(init_pid, None)
}

fn scan_sandbox_proc_tree_bounded(init_pid: i32, stop_at_pids: Option<u64>) -> (u64, u64) {
    let sbx_proc = PathBuf::from(format!("/proc/{init_pid}/root/proc"));
    let Ok(rd) = fs::read_dir(&sbx_proc) else {
        // Fallback to single-process `/proc/<init_pid>/statm` if private `/proc` is not yet mounted.
        let single_rss = read_statm_rss_bytes(&PathBuf::from(format!("/proc/{init_pid}/statm")));
        return (single_rss, u64::from(single_rss > 0));
    };

    let mut total_rss_bytes: u64 = 0;
    let mut pid_count: u64 = 0;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        pid_count += 1;
        if stop_at_pids.is_some_and(|cap| pid_count >= cap) {
            break;
        }
        total_rss_bytes =
            total_rss_bytes.saturating_add(read_statm_rss_bytes(&entry.path().join("statm")));
        // Include thread count from `/proc/<pid>/task` so `pthread_create` thread bombs are counted identically to `cgroups v2` `pids.current`!
        if let Ok(tasks) = fs::read_dir(entry.path().join("task")) {
            let thread_cnt = tasks.count() as u64;
            if thread_cnt > 1 {
                pid_count = pid_count.saturating_add(thread_cnt - 1);
            }
        }
        if stop_at_pids.is_some_and(|cap| pid_count >= cap) {
            break;
        }
    }
    (total_rss_bytes, pid_count)
}

fn count_current_uid_tasks() -> u64 {
    let my_uid = aegis_sys::HostCapabilities::probe_fast_uid();
    let Ok(rd) = fs::read_dir("/proc") else {
        return 16;
    };
    let mut total: u64 = 0;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(meta) = fs::metadata(entry.path()) else {
            continue;
        };
        use std::os::unix::fs::MetadataExt;
        if meta.uid() == my_uid {
            let tcnt = fs::read_dir(entry.path().join("task"))
                .map(|it| it.count() as u64)
                .unwrap_or(1);
            total = total.saturating_add(tcnt.max(1));
        }
    }
    total
}

fn read_statm_rss_bytes(statm_path: &PathBuf) -> u64 {
    let Ok(s) = fs::read_to_string(statm_path) else {
        return 0;
    };
    // `/proc/<pid>/statm`: `size resident shared text lib data dt` (in 4 KiB pages).
    // Subtract `shared` (`libc.so` / read-only file mappings) so CoW-forked processes do not
    // multiply shared library pages across N children.
    let mut parts = s.split_whitespace();
    let _size = parts.next();
    let resident = parts
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let shared = parts
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    resident.saturating_sub(shared).saturating_mul(4096)
}
