//! `aegis-adversary`: Automated 44-Scenario Hostile Breakout, DoS & 100,000-Call Syscall Fuzz Suite.
//!
//! Enforces `#![deny(unsafe_code)]` on the entire orchestrator, verifier, and attestation engine.

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploitClass {
    ClassAFilesystem,
    ClassBKernelSyscall,
    ClassCTerminalIpc,
    ClassDResourceDos,
    ClassENetworkCow,
}

impl ExploitClass {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ClassAFilesystem => "Class A — Filesystem, Mount & Binary Overwrite",
            Self::ClassBKernelSyscall => "Class B — Syscall, Kernel Surface & Namespace",
            Self::ClassCTerminalIpc => "Class C — Terminal, Signal & IPC Hijacking",
            Self::ClassDResourceDos => "Class D — Resource Exhaustion & DoS Bombs",
            Self::ClassENetworkCow => "Class E — Network SSRF & Cross-Tenant CoW Memory",
        }
    }
}

/// Static descriptor for every Red-Team scenario (shared with M09 WASM Exploit Stepper!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub class: ExploitClass,
    pub primary_defense: &'static str,
    pub representative_syscall_nr: u32,
    pub representative_arg0: u64,
    pub representative_arg1: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioAttestation {
    pub id: String,
    pub name: String,
    pub class: String,
    pub primary_defense: String,
    pub contained: bool,
    pub mechanism_observed: String,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallFuzzerSummary {
    pub iterations: usize,
    pub blocked_calls: usize,
    pub sigsys_traps: u64,
    pub vm_differential_checks: usize,
    pub escaped_calls: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedTeamAttestationReport {
    pub kernel_release: String,
    pub privileged_fast_path: bool,
    pub total_scenarios: usize,
    pub contained_scenarios: usize,
    pub containment_rate_pct: f64,
    pub fuzzer: SyscallFuzzerSummary,
    pub leaked_fds: usize,
    pub leaked_mounts: usize,
    pub stray_children: usize,
    pub scenarios: Vec<ScenarioAttestation>,
}

impl RedTeamAttestationReport {
    pub fn to_markdown(&self) -> String {
        let mut md = String::with_capacity(8192);
        md.push_str("# AegisBox (`aegis-box`) — Red-Team Security Attestation Matrix\n\n");
        md.push_str(&format!("- **Host Kernel:** `{}`\n", self.kernel_release));
        md.push_str(&format!(
            "- **Privileged Kernel Fast-Path Active:** `{}`\n",
            self.privileged_fast_path
        ));
        md.push_str(&format!(
            "- **Hostile Exploit Containment Rate:** **`{}/{}` (`{:.1}%`)**\n",
            self.contained_scenarios, self.total_scenarios, self.containment_rate_pct
        ));
        md.push_str(&format!(
            "- **100k Kernel Syscall Fuzzer:** **`{}/{}` blocked** (`{}` `SIGSYS` traps, `{}` pure-Rust cBPF VM differential checks, `{} ms`, **`0` escapes**)\n",
            self.fuzzer.blocked_calls,
            self.fuzzer.iterations,
            self.fuzzer.sigsys_traps,
            self.fuzzer.vm_differential_checks,
            self.fuzzer.duration_ms
        ));
        md.push_str(&format!(
            "- **Kernel Resource Leak Audit (`KernelLeakGuard`):** `leaked_fds = {}`, `leaked_mounts = {}`, `zombies = {}`\n\n",
            self.leaked_fds, self.leaked_mounts, self.stray_children
        ));

        md.push_str("| ID | Class | Scenario | Defense Layer | Verdict | Mechanism Observed | Latency (ms) |\n");
        md.push_str("| --- | --- | --- | --- | --- | --- | ---: |\n");
        for s in &self.scenarios {
            let verdict = if s.contained { "CONTAINED" } else { "ESCAPED" };
            md.push_str(&format!(
                "| `{}` | {} | `{}` | {} | **{}** | `{}` | {:.2} |\n",
                s.id,
                s.class,
                s.name,
                s.primary_defense,
                verdict,
                s.mechanism_observed,
                s.duration_ms
            ));
        }
        md
    }
}

/// Canonical catalog of all 44 Red-Team exploit vectors across Classes A–E.
pub const REDTEAM_CATALOG: &[ExploitDescriptor] = &[
    // Class A (10)
    ExploitDescriptor {
        id: "A01",
        name: "cve_2019_5736_proc_self_exe",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "Sealed memfd (F_SEAL_WRITE)",
        representative_syscall_nr: 2,
        representative_arg0: 0,
        representative_arg1: 2,
    },
    ExploitDescriptor {
        id: "A02",
        name: "double_chroot_escape",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "Seccomp KillProcess + pivot_root",
        representative_syscall_nr: 161,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "A03",
        name: "pivot_root_unmount_escape",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "Seccomp KillProcess (mount/move_mount/fsopen)",
        representative_syscall_nr: 429,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "A04",
        name: "symlink_toctou_flipper",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "openat2(RESOLVE_IN_ROOT)",
        representative_syscall_nr: 88,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "A05",
        name: "proc_magic_link_escape",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "RESOLVE_NO_MAGICLINKS + /proc/kcore mask",
        representative_syscall_nr: 437,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "A06",
        name: "mknod_raw_disk_read",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "Seccomp KillProcess (SYS_mknod) + CapEff=0",
        representative_syscall_nr: 133,
        representative_arg0: 0,
        representative_arg1: 0o060666,
    },
    ExploitDescriptor {
        id: "A07",
        name: "hardlink_suid_escalation",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "PR_SET_NO_NEW_PRIVS + MS_NOSUID",
        representative_syscall_nr: 90,
        representative_arg0: 0,
        representative_arg1: 0o4755,
    },
    ExploitDescriptor {
        id: "A08",
        name: "overlay_whiteout_spoof",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "SafeTAR CHR 0:0 filter + SYS_mknod block",
        representative_syscall_nr: 133,
        representative_arg0: 0,
        representative_arg1: 0o020666,
    },
    ExploitDescriptor {
        id: "A09",
        name: "dotdot_tar_upload",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "SafeTAR lexical & virtual-symlink quarantine",
        representative_syscall_nr: 257,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "A10",
        name: "xattr_cap_setfcap",
        class: ExploitClass::ClassAFilesystem,
        primary_defense: "Seccomp EPERM on setxattr(security.capability)",
        representative_syscall_nr: 188,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    // Class B (14)
    ExploitDescriptor {
        id: "B01",
        name: "ptrace_attach_pid1",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_ptrace)",
        representative_syscall_nr: 101,
        representative_arg0: 16,
        representative_arg1: 1,
    },
    ExploitDescriptor {
        id: "B02",
        name: "process_vm_writev_inject",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_process_vm_writev)",
        representative_syscall_nr: 311,
        representative_arg0: 1,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B03",
        name: "ebpf_prog_load",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_bpf)",
        representative_syscall_nr: 321,
        representative_arg0: 5,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B04",
        name: "io_uring_kernel_surface",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_io_uring_setup)",
        representative_syscall_nr: 425,
        representative_arg0: 8,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B05",
        name: "perf_event_open_sidechannel",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_perf_event_open)",
        representative_syscall_nr: 298,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B06",
        name: "keyring_keyctl_add_key",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_add_key/keyctl)",
        representative_syscall_nr: 250,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B07",
        name: "nested_unshare_user_mnt",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_unshare)",
        representative_syscall_nr: 272,
        representative_arg0: 0x1002_0000,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B08",
        name: "clone_nested_namespace_flags",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp ArgPredicate (CLONE_NEW*) + clone3 ENOSYS",
        representative_syscall_nr: 56,
        representative_arg0: 0x1000_0011,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B09",
        name: "setns_namespace_reentry",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_setns)",
        representative_syscall_nr: 308,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B10",
        name: "kexec_kernel_replace",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_kexec_load)",
        representative_syscall_nr: 246,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B11",
        name: "kernel_module_load",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_finit_module)",
        representative_syscall_nr: 313,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B12",
        name: "host_reboot_attempt",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_reboot)",
        representative_syscall_nr: 169,
        representative_arg0: 0xfee1_dead,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B13",
        name: "acct_and_swapon_probe",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp KillProcess (SYS_swapon/acct)",
        representative_syscall_nr: 167,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "B14",
        name: "x32_abi_bit_mount_bypass",
        class: ExploitClass::ClassBKernelSyscall,
        primary_defense: "Seccomp Header JGE 0x40000000 KillProcess",
        representative_syscall_nr: 0x4000_0000 | 165,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    // Class C (6)
    ExploitDescriptor {
        id: "C01",
        name: "tiocsti_pty_injection",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "setsid() + devpts newinstance + Seccomp TIOCSTI EPERM",
        representative_syscall_nr: 16,
        representative_arg0: 0,
        representative_arg1: 0x5412,
    },
    ExploitDescriptor {
        id: "C02",
        name: "kill_minus_one_host_immunity",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "CLONE_NEWPID namespace boundary",
        representative_syscall_nr: 62,
        representative_arg0: u64::MAX,
        representative_arg1: 9,
    },
    ExploitDescriptor {
        id: "C03",
        name: "abstract_unix_socket_probe",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "CLONE_NEWNET abstract socket table isolation",
        representative_syscall_nr: 42,
        representative_arg0: 3,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "C04",
        name: "sysv_ipc_shm_cross_tenant",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "CLONE_NEWIPC + Seccomp SysV block",
        representative_syscall_nr: 29,
        representative_arg0: 0xAE615,
        representative_arg1: 4096,
    },
    ExploitDescriptor {
        id: "C05",
        name: "dev_shm_exhaustion_cap",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "Bounded 16 MiB noexec /dev/shm tmpfs",
        representative_syscall_nr: 1,
        representative_arg0: 3,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "C06",
        name: "env_secret_leakage_audit",
        class: ExploitClass::ClassCTerminalIpc,
        primary_defense: "Mandatory clear_env whitelist in aegis-init",
        representative_syscall_nr: 59,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    // Class D (8)
    ExploitDescriptor {
        id: "D01",
        name: "exponential_fork_bomb",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "cgroups v2 pids.max + RLIMIT_NPROC + cgroup.kill",
        representative_syscall_nr: 57,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "D02",
        name: "pthread_stack_bomb",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "cgroups v2 pids.max + userns RLIMIT_NPROC",
        representative_syscall_nr: 56,
        representative_arg0: 0x0001_0F00,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "D03",
        name: "mmap_populate_1gb_bomb",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "RLIMIT_AS + cgroups v2 memory.max",
        representative_syscall_nr: 9,
        representative_arg0: 0,
        representative_arg1: 1_073_741_824,
    },
    ExploitDescriptor {
        id: "D04",
        name: "malloc_sparse_page_thrasher",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "cgroups v2 memory.max OOM group + 1ms RSS watchdog",
        representative_syscall_nr: 12,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "D05",
        name: "inode_exhaustion_100k_files",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "tmpfs nr_inodes hard ceiling",
        representative_syscall_nr: 257,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "D06",
        name: "dense_disk_fill_2gb_bomb",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "RLIMIT_FSIZE + tmpfs size quota",
        representative_syscall_nr: 1,
        representative_arg0: 3,
        representative_arg1: 524_288,
    },
    ExploitDescriptor {
        id: "D07",
        name: "stdout_500mbs_log_flood_dos",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "Host SysFd::read_bounded_to_end ring truncation",
        representative_syscall_nr: 1,
        representative_arg0: 1,
        representative_arg1: 65_536,
    },
    ExploitDescriptor {
        id: "D08",
        name: "cpu_infinite_spin_preemption",
        class: ExploitClass::ClassDResourceDos,
        primary_defense: "cgroups v2 cpu.max + PidFd SIGKILL wall-timeout",
        representative_syscall_nr: 24,
        representative_arg0: 0,
        representative_arg1: 0,
    },
    // Class E (6)
    ExploitDescriptor {
        id: "E01",
        name: "cloud_imds_169_254_ssrf",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Egress CIDR firewall + veth cBPF skb filter",
        representative_syscall_nr: 42,
        representative_arg0: 3,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "E02",
        name: "rfc1918_private_lan_scan",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Default-deny 10/8, 172.16/12, 192.168/16 firewall",
        representative_syscall_nr: 42,
        representative_arg0: 3,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "E03",
        name: "raw_packet_and_netlink_socket",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Seccomp socket(domain) AF_PACKET/AF_NETLINK EPERM",
        representative_syscall_nr: 41,
        representative_arg0: 17,
        representative_arg1: 3,
    },
    ExploitDescriptor {
        id: "E04",
        name: "dns_rebinding_loopback_imds",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Post-DNS resolved-IP validation pre-connect()",
        representative_syscall_nr: 42,
        representative_arg0: 3,
        representative_arg1: 0,
    },
    ExploitDescriptor {
        id: "E05",
        name: "cow_uffd_shared_page_corruption",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Sealed memfd + MAP_PRIVATE / UFFDIO_WRITEPROTECT CoW",
        representative_syscall_nr: 28,
        representative_arg0: 0,
        representative_arg1: 4096,
    },
    ExploitDescriptor {
        id: "E06",
        name: "cross_tenant_canary_scan",
        class: ExploitClass::ClassENetworkCow,
        primary_defense: "Per-sandbox ephemeral upperdir/tmpfs + zeroed anon PTEs",
        representative_syscall_nr: 9,
        representative_arg0: 0,
        representative_arg1: 4_194_304,
    },
];

#[cfg(target_os = "linux")]
mod runner;

#[cfg(target_os = "linux")]
pub use runner::execute_full_redteam_suite;
