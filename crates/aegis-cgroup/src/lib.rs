//! `aegis-cgroup`: Hierarchical `cgroups v2` resource controller (`CLONE_INTO_CGROUP`),
//! PSI (`memory.pressure`) thrash monitor, `inotify` event classifier, and Rootless Watchdog.

#![deny(unsafe_code)]

pub mod psi;

#[cfg(target_os = "linux")]
pub mod rlimit_watchdog;
#[cfg(target_os = "linux")]
pub mod v2;

pub use psi::{
    parse_memory_events, parse_memory_stat, parse_pids_events, parse_psi_metrics, IoDeviceLimit,
    MemoryEvents, MemoryStat, PidsEvents, PsiMetrics, PsiWindow, SandboxLimits,
    SandboxResourceTelemetry, TerminationReason,
};

#[cfg(target_os = "linux")]
pub use rlimit_watchdog::{
    run_governed_sandbox, scan_sandbox_proc_tree, supervise_rootless_handle, GovernedResult,
};
#[cfg(target_os = "linux")]
pub use v2::{CgroupV2Leaf, AEGIS_SLICE_NAME, DEFAULT_CGROUP_ROOT};
