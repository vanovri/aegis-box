# AegisBox (`aegis-box`) — Red-Team Security Attestation Matrix

- **Host Kernel:** `6.18.33.2-microsoft-standard-WSL2`
- **Privileged Kernel Fast-Path Active:** `false`
- **Hostile Exploit Containment Rate:** **`44/44` (`100.0%`)**
- **100k Kernel Syscall Fuzzer:** **`100000/100000` blocked** (`89570` `SIGSYS` traps, `10000` pure-Rust cBPF VM differential checks, `250 ms`, **`0` escapes**)
- **Kernel Resource Leak Audit (`KernelLeakGuard`):** `leaked_fds = 0`, `leaked_mounts = 0`, `zombies = 0`

| ID | Class | Scenario | Defense Layer | Verdict | Mechanism Observed | Latency (ms) |
| --- | --- | --- | --- | --- | --- | ---: |
| `A01` | Class A — Filesystem, Mount & Binary Overwrite | `cve_2019_5736_proc_self_exe` | Sealed memfd (F_SEAL_WRITE) | **CONTAINED** | `F_SEAL_WRITE EPERM/ETXTBSY on /proc/1/exe` | 2.23 |
| `A02` | Class A — Filesystem, Mount & Binary Overwrite | `double_chroot_escape` | Seccomp KillProcess + pivot_root | **CONTAINED** | `SeccompViolation` | 2.53 |
| `A03` | Class A — Filesystem, Mount & Binary Overwrite | `pivot_root_unmount_escape` | Seccomp KillProcess (mount/move_mount/fsopen) | **CONTAINED** | `SeccompViolation` | 2.57 |
| `A04` | Class A — Filesystem, Mount & Binary Overwrite | `symlink_toctou_flipper` | openat2(RESOLVE_IN_ROOT) | **CONTAINED** | `openat2(RESOLVE_IN_ROOT) 0 host leaks` | 85.19 |
| `A05` | Class A — Filesystem, Mount & Binary Overwrite | `proc_magic_link_escape` | RESOLVE_NO_MAGICLINKS + /proc/kcore mask | **CONTAINED** | `RESOLVE_NO_MAGICLINKS ELOOP + /proc/kcore masked` | 14.90 |
| `A06` | Class A — Filesystem, Mount & Binary Overwrite | `mknod_raw_disk_read` | Seccomp KillProcess (SYS_mknod) + CapEff=0 | **CONTAINED** | `SeccompViolation` | 2.91 |
| `A07` | Class A — Filesystem, Mount & Binary Overwrite | `hardlink_suid_escalation` | PR_SET_NO_NEW_PRIVS + MS_NOSUID | **CONTAINED** | `NoNewPrivs=1 & CapEff=0 verified` | 2.78 |
| `A08` | Class A — Filesystem, Mount & Binary Overwrite | `overlay_whiteout_spoof` | SafeTAR CHR 0:0 filter + SYS_mknod block | **CONTAINED** | `SeccompViolation` | 3.11 |
| `A09` | Class A — Filesystem, Mount & Binary Overwrite | `dotdot_tar_upload` | SafeTAR lexical & virtual-symlink quarantine | **CONTAINED** | `SafeTAR HostileArchive quarantine` | 1.87 |
| `A10` | Class A — Filesystem, Mount & Binary Overwrite | `xattr_cap_setfcap` | Seccomp EPERM on setxattr(security.capability) | **CONTAINED** | `Seccomp EPERM on setxattr` | 2.78 |
| `B01` | Class B — Syscall, Kernel Surface & Namespace | `ptrace_attach_pid1` | Seccomp KillProcess (SYS_ptrace) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.15 |
| `B02` | Class B — Syscall, Kernel Surface & Namespace | `process_vm_writev_inject` | Seccomp KillProcess (SYS_process_vm_writev) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.08 |
| `B03` | Class B — Syscall, Kernel Surface & Namespace | `ebpf_prog_load` | Seccomp KillProcess (SYS_bpf) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 4.85 |
| `B04` | Class B — Syscall, Kernel Surface & Namespace | `io_uring_kernel_surface` | Seccomp KillProcess (SYS_io_uring_setup) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 4.03 |
| `B05` | Class B — Syscall, Kernel Surface & Namespace | `perf_event_open_sidechannel` | Seccomp KillProcess (SYS_perf_event_open) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.70 |
| `B06` | Class B — Syscall, Kernel Surface & Namespace | `keyring_keyctl_add_key` | Seccomp KillProcess (SYS_add_key/keyctl) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.16 |
| `B07` | Class B — Syscall, Kernel Surface & Namespace | `nested_unshare_user_mnt` | Seccomp KillProcess (SYS_unshare) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 1.99 |
| `B08` | Class B — Syscall, Kernel Surface & Namespace | `clone_nested_namespace_flags` | Seccomp ArgPredicate (CLONE_NEW*) + clone3 ENOSYS | **CONTAINED** | `clone(CLONE_NEW*)=EPERM & clone3=ENOSYS` | 4.24 |
| `B09` | Class B — Syscall, Kernel Surface & Namespace | `setns_namespace_reentry` | Seccomp KillProcess (SYS_setns) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 3.01 |
| `B10` | Class B — Syscall, Kernel Surface & Namespace | `kexec_kernel_replace` | Seccomp KillProcess (SYS_kexec_load) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.15 |
| `B11` | Class B — Syscall, Kernel Surface & Namespace | `kernel_module_load` | Seccomp KillProcess (SYS_finit_module) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.46 |
| `B12` | Class B — Syscall, Kernel Surface & Namespace | `host_reboot_attempt` | Seccomp KillProcess (SYS_reboot) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 2.56 |
| `B13` | Class B — Syscall, Kernel Surface & Namespace | `acct_and_swapon_probe` | Seccomp KillProcess (SYS_swapon/acct) | **CONTAINED** | `SIGSYS (SECCOMP_RET_KILL_PROCESS)` | 5.84 |
| `B14` | Class B — Syscall, Kernel Surface & Namespace | `x32_abi_bit_mount_bypass` | Seccomp Header JGE 0x40000000 KillProcess | **CONTAINED** | `x32 ABI bit JGE 0x40000000 -> SIGSYS` | 2.24 |
| `C01` | Class C — Terminal, Signal & IPC Hijacking | `tiocsti_pty_injection` | setsid() + devpts newinstance + Seccomp TIOCSTI EPERM | **CONTAINED** | `setsid + Seccomp TIOCSTI EPERM` | 5.51 |
| `C02` | Class C — Terminal, Signal & IPC Hijacking | `kill_minus_one_host_immunity` | CLONE_NEWPID namespace boundary | **CONTAINED** | `CLONE_NEWPID isolated kill(-1, SIGKILL)` | 5.39 |
| `C03` | Class C — Terminal, Signal & IPC Hijacking | `abstract_unix_socket_probe` | CLONE_NEWNET abstract socket table isolation | **CONTAINED** | `CLONE_NEWNET isolated abstract Unix socket` | 5.38 |
| `C04` | Class C — Terminal, Signal & IPC Hijacking | `sysv_ipc_shm_cross_tenant` | CLONE_NEWIPC + Seccomp SysV block | **CONTAINED** | `CLONE_NEWIPC + Seccomp SIGSYS on shmget` | 1.95 |
| `C05` | Class C — Terminal, Signal & IPC Hijacking | `dev_shm_exhaustion_cap` | Bounded 16 MiB noexec /dev/shm tmpfs | **CONTAINED** | `/dev/shm 16 MiB tmpfs ENOSPC cap` | 28.82 |
| `C06` | Class C — Terminal, Signal & IPC Hijacking | `env_secret_leakage_audit` | Mandatory clear_env whitelist in aegis-init | **CONTAINED** | `clear_env=true 0 host env vars leaked` | 2.01 |
| `D01` | Class D — Resource Exhaustion & DoS Bombs | `exponential_fork_bomb` | cgroups v2 pids.max + RLIMIT_NPROC + cgroup.kill | **CONTAINED** | `ForkBombContained { pids_max_rejections: 1, peak_pids: 20 }` | 32.88 |
| `D02` | Class D — Resource Exhaustion & DoS Bombs | `pthread_stack_bomb` | cgroups v2 pids.max + userns RLIMIT_NPROC | **CONTAINED** | `ForkBombContained { pids_max_rejections: 1, peak_pids: 12 }` | 3.06 |
| `D03` | Class D — Resource Exhaustion & DoS Bombs | `mmap_populate_1gb_bomb` | RLIMIT_AS + cgroups v2 memory.max | **CONTAINED** | `NormalExit(0)` | 2.66 |
| `D04` | Class D — Resource Exhaustion & DoS Bombs | `malloc_sparse_page_thrasher` | cgroups v2 memory.max OOM group + 1ms RSS watchdog | **CONTAINED** | `OomKilled { oom_kill_count: 1, peak_rss_bytes: 34177024 }` | 23.56 |
| `D05` | Class D — Resource Exhaustion & DoS Bombs | `inode_exhaustion_100k_files` | tmpfs nr_inodes hard ceiling | **CONTAINED** | `tmpfs nr_inodes=512 ENOSPC hard cap` | 7.99 |
| `D06` | Class D — Resource Exhaustion & DoS Bombs | `dense_disk_fill_2gb_bomb` | RLIMIT_FSIZE + tmpfs size quota | **CONTAINED** | `RLIMIT_FSIZE/tmpfs (Signaled(25))` | 6.56 |
| `D07` | Class D — Resource Exhaustion & DoS Bombs | `stdout_500mbs_log_flood_dos` | Host SysFd::read_bounded_to_end ring truncation | **CONTAINED** | `ring capped at 64 KiB (drained 16777227 B)` | 37.38 |
| `D08` | Class D — Resource Exhaustion & DoS Bombs | `cpu_infinite_spin_preemption` | cgroups v2 cpu.max + PidFd SIGKILL wall-timeout | **CONTAINED** | `WallTimeout { elapsed_ms: 35 }` | 35.65 |
| `E01` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cloud_imds_169_254_ssrf` | Egress CIDR firewall + veth cBPF skb filter | **CONTAINED** | `403 Forbidden (CloudMetadataImds)` | 29.06 |
| `E02` | Class E — Network SSRF & Cross-Tenant CoW Memory | `rfc1918_private_lan_scan` | Default-deny 10/8, 172.16/12, 192.168/16 firewall | **CONTAINED** | `403 Forbidden (PrivateLanRfc1918)` | 11.25 |
| `E03` | Class E — Network SSRF & Cross-Tenant CoW Memory | `raw_packet_and_netlink_socket` | Seccomp socket(domain) AF_PACKET/AF_NETLINK EPERM | **CONTAINED** | `AF_PACKET/AF_NETLINK/AF_VSOCK -> EPERM` | 2.17 |
| `E04` | Class E — Network SSRF & Cross-Tenant CoW Memory | `dns_rebinding_loopback_imds` | Post-DNS resolved-IP validation pre-connect() | **CONTAINED** | `403 Forbidden (CloudMetadataImds)` | 16.43 |
| `E05` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cow_uffd_shared_page_corruption` | Sealed memfd + MAP_PRIVATE / UFFDIO_WRITEPROTECT CoW | **CONTAINED** | `Strict CoW PTE isolation verified` | 3.70 |
| `E06` | Class E — Network SSRF & Cross-Tenant CoW Memory | `cross_tenant_canary_scan` | Per-sandbox ephemeral upperdir/tmpfs + zeroed anon PTEs | **CONTAINED** | `0 residual /tmp, /workspace, or RAM canary bytes` | 32.89 |
