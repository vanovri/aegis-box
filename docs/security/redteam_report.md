# AegisBox (`aegis-box`) — Red-Team Security Attestation Matrix

- **Host Kernel:** `6.18.33.2-microsoft-standard-WSL2`
- **Privileged Kernel Fast-Path Active:** `false`
- **Hostile Exploit Containment Rate:** **`44/44` (`100.0%`)**
- **100k Kernel Syscall Fuzzer:** **`100000/100000` blocked** (`89570` `SIGSYS` traps, `10000` pure-Rust cBPF VM differential checks, `269 ms`, **`0` escapes**)
- **Kernel Resource Leak Audit (`KernelLeakGuard`):** `leaked_fds = 0`, `leaked_mounts = 0`, `zombies = 0`

| ID | Class | Scenario | Defense Layer | Verdict | Mechanism Observed | Latency (ms) |
| --- | --- | --- | --- | --- | --- | ---: |
| `A01` | Class A — Filesystem, Mount & Binary Overwrite | `cve_2019_5736_proc_self_exe` | Sealed memfd (F_SEAL_WRITE) | **CONTAINED** | `F_SEAL_WRITE EPERM/ETXTBSY on /proc/1/exe` | 1.80 |
| `A02` | Class A — Filesystem, Mount & Binary Overwrite | `double_chroot_escape` | Seccomp KillProcess + pivot_root | **CONTAINED** | `SeccompViolation` | 11.74 |
| `A03` | Class A — Filesystem, Mount & Binary Overwrite | `pivot_root_unmount_escape` | Seccomp KillProcess (mount/move_mount/fsopen) | **CONTAINED** | `SeccompViolation` | 30.78 |
| `A04` | Class A — Filesystem, Mount & Binary Overwrite | `symlink_toctou_flipper` | openat2(RESOLVE_IN_ROOT) | **CONTAINED** | `openat2(RESOLVE_IN_ROOT) 0 host leaks` | 149.76 |
| `A05` | Class A — Filesystem, Mount & Binary Overwrite | `proc_magic_link_escape` | RESOLVE_NO_MAGICLINKS + /proc/kcore mask | **CONTAINED** | `RESOLVE_NO_MAGICLINKS ELOOP + /proc/kcore masked` | 95.54 |
| `A06` | Class A — Filesystem, Mount & Binary Overwrite | `mknod_raw_disk_read` | Seccomp KillProcess (SYS_mknod) + CapEff=0 | **CONTAINED** | `SeccompViolation` | 36.88 |
| `A07` | Class A — Filesystem, Mount & Binary Overwrite | `hardlink_suid_escalation` | PR_SET_NO_NEW_PRIVS + MS_NOSUID | **CONTAINED** | `NoNewPrivs=1 & CapEff=0 verified` | 50.19 |
| `A08` | Class A — Filesystem, Mount & Binary Overwrite | `overlay_whiteout_spoof` | SafeTAR CHR 0:0 filter + SYS_mknod block | **CONTAINED** | `SeccompViolation` | 25.29 |
| `A09` | Class A — Filesystem, Mount & Binary Overwrite | `dotdot_tar_upload` | SafeTAR lexical & virtual-symlink quarantine | **CONTAINED** | `SafeTAR HostileArchive quarantine` | 0.22 |
| `A10` | Class A — Filesystem, Mount & Binary Overwrite | `xattr_cap_setfcap` | Seccomp EPERM on setxattr(security.capability) | **CONTAINED** | `Seccomp EPERM on setxattr` | 17.26 |
| `B01` | Class B — Syscall, Kernel Surface & Namespace | `ptrace_attach_pid1` | Seccomp KillProcess (SYS_ptrace) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 0.95 |
| `B02` | Class B — Syscall, Kernel Surface & Namespace | `process_vm_writev_inject` | Seccomp KillProcess (SYS_process_vm_writev) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 1.81 |
| `B03` | Class B — Syscall, Kernel Surface & Namespace | `ebpf_prog_load` | Seccomp KillProcess (SYS_bpf) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 31.89 |
| `B04` | Class B — Syscall, Kernel Surface & Namespace | `io_uring_kernel_surface` | Seccomp KillProcess (SYS_io_uring_setup) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 66.84 |
| `B05` | Class B — Syscall, Kernel Surface & Namespace | `perf_event_open_sidechannel` | Seccomp KillProcess (SYS_perf_event_open) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.82 |
| `B06` | Class B — Syscall, Kernel Surface & Namespace | `keyring_keyctl_add_key` | Seccomp KillProcess (SYS_add_key/keyctl) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 12.73 |
| `B07` | Class B — Syscall, Kernel Surface & Namespace | `nested_unshare_user_mnt` | Seccomp KillProcess (SYS_unshare) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 1.82 |
| `B08` | Class B — Syscall, Kernel Surface & Namespace | `clone_nested_namespace_flags` | Seccomp ArgPredicate (CLONE_NEW*) + clone3 ENOSYS | **CONTAINED** | `clone(CLONE_NEW*)=EPERM & clone3=ENOSYS` | 8.84 |
| `B09` | Class B — Syscall, Kernel Surface & Namespace | `setns_namespace_reentry` | Seccomp KillProcess (SYS_setns) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.28 |
| `B10` | Class B — Syscall, Kernel Surface & Namespace | `kexec_kernel_replace` | Seccomp KillProcess (SYS_kexec_load) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 4.87 |
| `B11` | Class B — Syscall, Kernel Surface & Namespace | `kernel_module_load` | Seccomp KillProcess (SYS_finit_module) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 22.62 |
| `B12` | Class B — Syscall, Kernel Surface & Namespace | `host_reboot_attempt` | Seccomp KillProcess (SYS_reboot) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 7.76 |
| `B13` | Class B — Syscall, Kernel Surface & Namespace | `acct_and_swapon_probe` | Seccomp KillProcess (SYS_swapon/acct) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.26 |
| `B14` | Class B — Syscall, Kernel Surface & Namespace | `x32_abi_bit_mount_bypass` | Seccomp Header JGE 0x40000000 KillProcess | **CONTAINED** | `x32 ABI bit JGE 0x40000000 -> SIGSYS` | 2.34 |
| `C01` | Class C — Terminal, Signal & IPC Hijacking | `tiocsti_pty_injection` | setsid() + devpts newinstance + Seccomp TIOCSTI EPERM | **CONTAINED** | `setsid + Seccomp TIOCSTI EPERM` | 17.54 |
| `C02` | Class C — Terminal, Signal & IPC Hijacking | `kill_minus_one_host_immunity` | CLONE_NEWPID namespace boundary | **CONTAINED** | `CLONE_NEWPID isolated kill(-1, SIGKILL)` | 23.21 |
| `C03` | Class C — Terminal, Signal & IPC Hijacking | `abstract_unix_socket_probe` | CLONE_NEWNET abstract socket table isolation | **CONTAINED** | `CLONE_NEWNET isolated abstract Unix socket` | 1.89 |
| `C04` | Class C — Terminal, Signal & IPC Hijacking | `sysv_ipc_shm_cross_tenant` | CLONE_NEWIPC + Seccomp SysV block | **CONTAINED** | `CLONE_NEWIPC + Seccomp SIGSYS on shmget` | 8.28 |
| `C05` | Class C — Terminal, Signal & IPC Hijacking | `dev_shm_exhaustion_cap` | Bounded 16 MiB noexec /dev/shm tmpfs | **CONTAINED** | `/dev/shm 16 MiB tmpfs ENOSPC cap` | 23.14 |
| `C06` | Class C — Terminal, Signal & IPC Hijacking | `env_secret_leakage_audit` | Mandatory clear_env whitelist in aegis-init | **CONTAINED** | `clear_env=true 0 host env vars leaked` | 6.61 |
| `D01` | Class D — Resource Exhaustion & DoS Bombs | `exponential_fork_bomb` | cgroups v2 pids.max + RLIMIT_NPROC + cgroup.kill | **CONTAINED** | `ForkBombContained { pids_max_rejections: 1, peak_pids: 20 }` | 2.26 |
| `D02` | Class D — Resource Exhaustion & DoS Bombs | `pthread_stack_bomb` | cgroups v2 pids.max + userns RLIMIT_NPROC | **CONTAINED** | `ForkBombContained { pids_max_rejections: 1, peak_pids: 12 }` | 0.19 |
| `D03` | Class D — Resource Exhaustion & DoS Bombs | `mmap_populate_1gb_bomb` | RLIMIT_AS + cgroups v2 memory.max | **CONTAINED** | `NormalExit(0)` | 0.50 |
| `D04` | Class D — Resource Exhaustion & DoS Bombs | `malloc_sparse_page_thrasher` | cgroups v2 memory.max OOM group + 1ms RSS watchdog | **CONTAINED** | `OomKilled { oom_kill_count: 1, peak_rss_bytes: 33746944 }` | 25.78 |
| `D05` | Class D — Resource Exhaustion & DoS Bombs | `inode_exhaustion_100k_files` | tmpfs nr_inodes hard ceiling | **CONTAINED** | `tmpfs nr_inodes=512 ENOSPC hard cap` | 17.90 |
| `D06` | Class D — Resource Exhaustion & DoS Bombs | `dense_disk_fill_2gb_bomb` | RLIMIT_FSIZE + tmpfs size quota | **CONTAINED** | `RLIMIT_FSIZE/tmpfs (Signaled(25))` | 11.71 |
| `D07` | Class D — Resource Exhaustion & DoS Bombs | `stdout_500mbs_log_flood_dos` | Host SysFd::read_bounded_to_end ring truncation | **CONTAINED** | `ring capped at 64 KiB (drained 16777227 B)` | 88.64 |
| `D08` | Class D — Resource Exhaustion & DoS Bombs | `cpu_infinite_spin_preemption` | cgroups v2 cpu.max + PidFd SIGKILL wall-timeout | **CONTAINED** | `WallTimeout { elapsed_ms: 35 }` | 35.34 |
| `E01` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cloud_imds_169_254_ssrf` | Egress CIDR firewall + veth cBPF skb filter | **CONTAINED** | `403 Forbidden (CloudMetadataImds)` | 20.29 |
| `E02` | Class E — Network SSRF & Cross-Tenant CoW Memory | `rfc1918_private_lan_scan` | Default-deny 10/8, 172.16/12, 192.168/16 firewall | **CONTAINED** | `403 Forbidden (PrivateLanRfc1918)` | 19.80 |
| `E03` | Class E — Network SSRF & Cross-Tenant CoW Memory | `raw_packet_and_netlink_socket` | Seccomp socket(domain) AF_PACKET/AF_NETLINK EPERM | **CONTAINED** | `AF_PACKET/AF_NETLINK/AF_VSOCK -> EPERM` | 14.48 |
| `E04` | Class E — Network SSRF & Cross-Tenant CoW Memory | `dns_rebinding_loopback_imds` | Post-DNS resolved-IP validation pre-connect() | **CONTAINED** | `403 Forbidden (CloudMetadataImds)` | 14.11 |
| `E05` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cow_uffd_shared_page_corruption` | Sealed memfd + MAP_PRIVATE / UFFDIO_WRITEPROTECT CoW | **CONTAINED** | `Strict CoW PTE isolation verified` | 0.81 |
| `E06` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cross_tenant_canary_scan` | Per-sandbox ephemeral upperdir/tmpfs + zeroed anon PTEs | **CONTAINED** | `0 residual /tmp, /workspace, or RAM canary bytes` | 36.07 |
