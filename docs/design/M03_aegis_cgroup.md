# M03 Kernel Design & Threat Specification — `crates/aegis-cgroup`

## 1. Scope & Security Objectives
`aegis-cgroup` delivers deterministic hardware resource ceilings (`memory`, `pids`, `cpu`, `io`), Pressure Stall Information (`PSI`) thrash monitoring, `inotify`-driven `memory.events`/`pids.events` termination classification, and sub-50ms fork-bomb & dirty-RAM containment across both privileged `cgroups v2` and rootless (`CLONE_NEWUSER`) fallback environments.

`#![deny(unsafe_code)]` is enforced across `aegis-cgroup`; all syscall primitives (`CLONE_INTO_CGROUP`, `inotify_init1`, `prlimit64`, `pidfd_send_signal`) are invoked through `aegis-sys`.

## 2. Dual-Path Enforcement Architecture

### 2.1 Privileged Fast-Path: Unified `cgroups v2` + `CLONE_INTO_CGROUP` (`v2.rs`)
1. **Hierarchy:** `/sys/fs/cgroup/aegis.slice/sbx-<id>/` with `+memory +pids +cpu +io` enabled in `/sys/fs/cgroup/aegis.slice/cgroup.subtree_control`.
2. **Instruction-Zero Containment (`CLONE_INTO_CGROUP = 0x200000000`):**
   - Opens an `O_RDONLY | O_DIRECTORY | O_CLOEXEC` descriptor on the leaf cgroup directory and passes it via `CloneArgs.cgroup` during `SYS_clone3`.
   - Eliminates the classical post-fork `echo $PID > cgroup.procs` race window in which an adversarial child could fork before migration.
3. **Controllers Configured Prior to Spawn:**
   - `memory.max`: hard physical + page-cache byte ceiling.
   - `memory.swap.max = "0"`: disables swap spill so memory bombs cannot degrade host NVMe I/O.
   - `memory.oom.group = "1"`: atomic process-group OOM kill across all processes in the leaf cgroup.
   - `pids.max`: hard kernel task ceiling (`fork`/`clone` immediately returns `-EAGAIN` and increments `pids.events: max`).
   - `cpu.max` (`"<quota_us> <period_us>"`) & `cpu.weight` (`1..=10000`).
   - `io.max`: per-block-device `rbps`, `wbps`, `riops`, `wiops`.
4. **Event Attribution & Atomic Reaper (`watcher.rs`):**
   - Monitors `cgroup.events`, `memory.events`, and `pids.events` via `inotify_init1(IN_CLOEXEC | IN_NONBLOCK)` (`IN_MODIFY`).
   - Reads `memory.pressure` & `cpu.pressure` (`some`/`full` `avg10`, `avg60`, `avg300`, `total`) and aborts sandboxes exceeding `psi_full_stall_us_limit`.
   - Teardown writes `"1"` to `cgroup.kill` (falling back to `cgroup.freeze = "1"` + `SIGKILL`), waits for `populated 0` in `cgroup.events`, and calls `rmdir` so zero cgroup directories leak.

### 2.2 Rootless Non-Delegated Supervisor (`rlimit_watchdog.rs`)
When `/sys/fs/cgroup` is read-only to an unprivileged host UID:
1. Configures `RLIMIT_AS` (bounding runaway `mmap` reservations), `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, and `RLIMIT_CPU` via `SandboxSpawnConfig.rlimits`.
2. Runs a 1 ms supervisor loop inspecting `/proc/<init_pid>/root/proc/[0-9]*/statm` (scoped strictly to the sandbox's private `CLONE_NEWPID` `procfs`, costing ~25 µs per scan):
   - Aggregates resident pages (`RSS * 4096`) and live task count (`pids_current`).
   - Immediately dispatches `pidfd_send_signal(init_pidfd, SIGKILL)` upon exceeding `memory_max_bytes` -> `TerminationReason::OomKilled`, `pids_max` -> `TerminationReason::ForkBombContained`, or `wall_timeout` -> `TerminationReason::WallTimeout`.
