//! `aegis-sys`: Raw Linux kernel primitives, `CVE-2019-5736`-immune sealed `memfd` PID 1 init,
//! `KernelLeakGuard`, and balanced binary-search Classic BPF (`cBPF`) Seccomp compiler & VM.

pub mod error;
pub mod seccomp;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod caps;
#[cfg(target_os = "linux")]
pub mod clone;
#[cfg(target_os = "linux")]
pub mod fd;
#[cfg(target_os = "linux")]
pub mod idmap;
#[cfg(target_os = "linux")]
pub mod init_bin;
#[cfg(target_os = "linux")]
pub mod syscall;

pub use error::{SysError, SysResult};

#[cfg(target_os = "linux")]
pub use caps::{HostCapabilities, UffdAvailability};
#[cfg(target_os = "linux")]
pub use clone::{
    spawn_sandbox, spawn_sandbox_with_hook, CustomIdMaps, InheritedFdSpec, NamespaceFlags,
    SandboxExitStatus, SandboxHandle, SandboxSpawnConfig, StageTimings,
};
#[cfg(target_os = "linux")]
pub use fd::{
    count_aegis_mounts, reap_stray_children_audit, snapshot_open_fds, KernelLeakGuard, LeakReport,
    SysFd,
};
#[cfg(target_os = "linux")]
pub use idmap::{
    discover_host_subids, parse_subid_content, write_default_rootless_id_map, write_userns_id_maps,
    IdRange, SubordinateRange,
};
#[cfg(target_os = "linux")]
pub use init_bin::{create_sealed_config_memfd, create_sealed_init_memfd, AEGIS_INIT_ELF};
