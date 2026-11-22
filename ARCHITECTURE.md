# AegisBox (`aegis-box`) — Kernel Architecture & Security Invariants

`AegisBox` is a multi-tenant micro-sandbox runtime, sub-10 ms Copy-on-Write (`userfaultfd` + shared `memfd`) memory snapshot & MCTS branching engine, balanced binary-search `cBPF` Seccomp compiler, hostile breakout verification suite, and WebAssembly trace studio implemented directly over Linux kernel syscalls in Rust.

---

## 1. End-to-End Defense-in-Depth Sandbox Execution Pipeline

Every sandbox spawned by `aegis-sys`, `aegis-fs`, `aegis-cgroup`, and `aegis-net` traverses seven concentric kernel isolation boundaries without invoking external CLI helpers (`ip`, `mount`, `tar`, `chroot`, `unshare`) or third-party container runtime wrappers:

```text
+--------------------------------------------------------------------------------------------------+
| HOST CONTROL PLANE (aegis-daemon / AegisOrchestrator)  [#![deny(unsafe_code)]]                   |
|                                                                                                  |
|  1. CAS Rootfs & Tiered CoW Mount (aegis-fs)                                                     |
|     SHA-256 tar.zst layers -> SafeTAR virtual-symlink & CHR 0:0 sanitizer                        |
|     -> overlayfs(userxattr) / FICLONE / hardlink-farm + bounded tmpfs(/tmp, /dev/shm)            |
|     -> MS_BIND /run/aegis (shared struct inode* for AF_UNIX guest-agent & egress proxy)          |
|                                                                                                  |
|  2. Sealed Anonymous memfd PID-1 Reaper (CVE-2019-5736 Immunity)                                 |
|     memfd_create("aegis-init", MFD_CLOEXEC | MFD_ALLOW_SEALING)                                  |
|     -> write(EMBEDDED_AEGIS_INIT_ELF)                                                            |
|     -> fcntl(F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)              |
|                                                                                                  |
|  3. Atomic SYS_clone3(435) + CLONE_PIDFD + CLONE_INTO_CGROUP                                     |
|     Namespaces: CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET                        |
|                 | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP                                  |
|     Parent writes /proc/<pid>/setgroups("deny"), uid_map, gid_map over O_CLOEXEC sync pipe       |
+-----------------------------------------------+--------------------------------------------------+
                                                |
                                    fexecve(sealed_memfd_fd)
                                                v
+--------------------------------------------------------------------------------------------------+
| IN-SANDBOX PID 1 (aegis-init)  [Async-Signal-Safe Pre-Exec -> Sealed /proc/1/exe]                |
|                                                                                                  |
|  4. Mount Jail & Procfs Hardening                                                                |
|     mount("/", "/", MS_REC | MS_PRIVATE)                                                         |
|     -> mount(rootfs, rootfs, MS_BIND | MS_REC)                                                   |
|     -> chdir(rootfs) -> SYS_pivot_root(".", ".") -> umount2(".", MNT_DETACH)                     |
|     -> mount("proc", "/proc", MS_NOSUID | MS_NOEXEC | MS_NODEV)                                  |
|     -> RO masks on /proc/{kcore,keys,sysrq-trigger,acpi,scsi} & /proc/sys                        |
|     -> setsid() + isolated devpts(newinstance,ptmxmode=0666) [TIOCSTI Immunity]                  |
|                                                                                                  |
|  5. Privilege Elimination & Seccomp-BPF Installation                                             |
|     setrlimit(RLIMIT_NOFILE, RLIMIT_FSIZE, RLIMIT_AS, RLIMIT_NPROC)                              |
|     -> capset(CapEff=0, CapPrm=0, CapInh=0) + prctl(PR_CAP_AMBIENT_CLEAR_ALL)                    |
|     -> prctl(PR_SET_NO_NEW_PRIVS, 1)                                                             |
|     -> SYS_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_flag_TSYNC, &sock_fprog)              |
+-----------------------------------------------+--------------------------------------------------+
                                                |
                                  fork() -> guest PID 2 execve()
                                                v
+--------------------------------------------------------------------------------------------------+
| UNTRUSTED AI AGENT / GUEST WORKLOAD (PID 2+)                                                     |
|  - Host <-> Guest file I/O gated by openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)             |
|  - Network gated by CLONE_NEWNET + cBPF SO_ATTACH_FILTER + DNS-pinned SSRF/IMDS Proxy            |
|  - Memory/CPU/PIDs gated by cgroups v2 (memory.max, pids.max, cgroup.kill) + PSI Watchdog        |
+--------------------------------------------------------------------------------------------------+
```

### Post-Fork Async-Signal-Safety Guarantee
Multi-threaded Rust runtimes (`tokio`) can hold glibc's `malloc` arena lock on sibling threads while `clone3` executes. Between `SYS_clone3` and `fexecve(sealed_memfd_fd)` inside `crates/aegis-sys/src/sandbox.rs`, the child process performs **zero heap allocations, zero mutex acquisitions, and zero panics**, communicating setup failures via fixed-size stack `[u8; 16]` `ChildExecFailure` frames over an `O_CLOEXEC` pipe. Rich mount/seccomp setup runs inside the freshly `fexecve`'d single-threaded `aegis-init` image.

---

## 2. Balanced $O(\log_2 N)$ Binary-Search Classic BPF (`cBPF`) Seccomp Compiler

Linear Seccomp rule chains degrade syscall latency to $O(N)$ across 300+ Linux syscalls. `crates/aegis-sys/src/seccomp/compiler.rs` coalesces contiguous unconditional syscall ranges into `DispatchItem` leaves and lowers them into a balanced binary search tree using `BPF_JMP | BPF_JGE | BPF_K` internal pivots:

```text
  [0000] LD  [4] (seccomp_data.arch)
  [0001] JEQ #0xc000003e (AUDIT_ARCH_X86_64) ? ->0003 : ->KILL
  [0003] LD  [0] (seccomp_data.nr)
  [0004] JGE #0x40000000 (__X32_SYSCALL_BIT) ? ->KILL : ->0005
                      |
             [0005] JGE #pivot_mid (Accumulator A STILL holds syscall_nr — zero reloads!)
                 /                          \
      [Left Subtree < mid]           [Right Subtree >= mid]
          /          \                   /             \
    Range [0..3]   Predicated       Predicated       Kill / Errno
    RET ALLOW      SYS_socket(41)   SYS_clone(56)    Default Leaf
                   LD [16] arg0.lo  LD [16] arg0.lo
                   JEQ AF_UNIX      JSET CLONE_NEW* -> EPERM
                   JEQ AF_INET
                   JEQ AF_INET6
                   RET EPERM
```

- **Worst-Case Depth:** Verified `< 18` instructions (`16` instructions max across all 360 `x86_64` syscall numbers).
- **64-Bit Argument Slicing:** Little-endian `args[i]` words at `16 + 8*i` (`lo32`) and `20 + 8*i` (`hi32`) prevent 32-bit truncation bypasses (`ioctl(TIOCSTI)` masked via `Eq32`, `clone(CLONE_NEW*)` blocked via 64-bit `AnyBitSet`).
- **Automatic Long-Jump Trampolines:** Whenever `jt`/`jf` exceeds `u8::MAX` (`255`), the backwards emitter inserts 32-bit `BPF_JMP | BPF_JA` trampolines automatically and validates DAG acyclicity via `validate_program()`.

---

## 3. `.asnap` Sparse Checkpoint Format & `userfaultfd` MCTS Branching Lifecycle

`crates/aegis-uffd` enables sub-10 ms Copy-on-Write sandbox restoration and multi-branch Monte-Carlo Tree Search (`ForkSandbox`) state exploration:

```text
+-----------------------------------------------------------------------------------+
| .asnap Binary Container ("AEGISSNP", 4 KiB-Aligned Page Payload)                  |
|                                                                                   |
|  [0x0000..0x0040] Fixed 64-Byte Header                                            |
|    magic="AEGISSNP\0" | version=1 | arch | page_size=4096 | flags                 |
|    parent_snapshot_id[32] (SHA-256 lineage link for O(dirty) incremental diffs)   |
|    header_crc32c (hardware-accelerated CRC32C)                                    |
|                                                                                   |
|  [0x0040..Index]  JSON Metadata + VMA Table + Sparse Page Descriptors             |
|    Each PageEntry: { vaddr, offset_4k_aligned, compressed_len, crc32c, flags }    |
|    Zero pages carry FLAG_ZERO_PAGE (0 physical bytes stored in payload!)          |
|                                                                                   |
|  [Aligned 4 KiB]  LZ4-Compressed Dirty Pages + Sealed Backing memfd Cache         |
+-----------------------------------------+-----------------------------------------+
                                          |
                     +--------------------+--------------------+
                     |                                         |
      Privileged / Permitted Fast-Path            Unprivileged Rootless Fast-Path
      SYS_userfaultfd(UFFD_USER_MODE_ONLY)        Sealed Snapshot memfd + MAP_PRIVATE
                     |                                         |
      +--------------+--------------+             +------------+------------+
      | UFFDIO_REGISTER (MISSING +  |             | Kernel VMA CoW shares   |
      |   MODE_WP)                  |             | clean 4 KiB page frames |
      | -> 8-Page Speculative       |             | across 50+ clones;      |
      |    Cluster Prefetcher       |             | hardware page-fault     |
      | -> UFFDIO_ZEROPAGE for      |             | allocates private frame |
      |    zero-flagged pages       |             | ONLY on write!          |
      | -> UFFDIO_COPY + CRC32C     |             +-------------------------+
      | -> UFFDIO_WRITEPROTECT      |
      |    tracks dirty CoW splits! |
      +-----------------------------+
```

### MCTS Branching & Idle Disk Hibernation (`aegis-daemon`)
1. **Pre-Warmed Template (`S0`):** `AegisOrchestrator` checkpoints a warm `4 MiB` arena + guest-agent state into `SnapshotCatalog` at startup.
2. **Branching (`POST /v1/sandboxes/{id}/fork`):** Quiesces parent (`SandboxState::Frozen`), exports live in-memory REPL state + incremental dirty pages (`parent_snapshot_id = parent`), and boots sibling branches (`B1..B4`) sharing clean pages via CoW.
3. **Zero-PID Hibernation (`POST /v1/sandboxes/{id}/hibernate`):** Serializes the sandbox's `.asnap` checkpoint to disk, reaps the guest process tree (`live_pid == None`, `0` host RSS), and transparently wakes the sandbox in `< 15 ms` on the next `POST /exec` request.

---

## 4. Module Map & Safety Boundary Matrix

| Module | Crate | `#![deny(unsafe_code)]` | Core Kernel Primitives |
| --- | --- | :---: | --- |
| **M01** | `crates/aegis-sys` | Encapsulated Syscall Layer | `SYS_clone3`, `pidfd_open`, `pidfd_send_signal`, `memfd_create` + `F_ADD_SEALS`, `pivot_root`, `capset`, `SYS_seccomp`, `KernelLeakGuard` |
| **M02** | `crates/aegis-fs` | **ENFORCED** | SHA-256 CAS, SafeTAR/Zstd sanitizer, `overlayfs(userxattr)` / `FICLONE`, `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)` |
| **M03** | `crates/aegis-cgroup` | **ENFORCED** | `cgroups v2` (`memory.max`, `pids.max`, `cpu.max`, `cgroup.kill`), `inotify`, PSI (`memory.pressure`), Rootless `RLIMIT` + `/proc` Reaper |
| **M04** | `crates/aegis-uffd` | Scoped `mmap`/`uffdio` Only | `.asnap` (`LZ4` + `CRC32C`), `SYS_userfaultfd` (`COPY`/`ZEROPAGE`/`WRITEPROTECT`), 8-page prefetcher, 4,096-page WASM CoW simulator |
| **M05** | `crates/aegis-net` | **ENFORCED** | Binary `NETLINK_ROUTE` (`veth`, `IFLA_NET_NS_FD`), `SO_ATTACH_FILTER` cBPF, DNS-pinned Cloud IMDS (`169.254.169.254`) & RFC1918 firewall |
| **M06** | `crates/aegis-adversary` | **ENFORCED** (Orchestrator) | 44 live breakout/DoS vectors (`Classes A–E`) + 100,000-call `SIGSYS` syscall fuzzer + differential cBPF VM audit |
| **M07** | `crates/aegis-daemon` | **ENFORCED** | `axum` REST + NDJSON + WebSocket PTY control plane (`aegisd`), `aegis-guest-agent`, warm pool, MCTS `fork`, idle hibernation |
| **M08** | `crates/aegis-bench` & `aegis-tui` | **ENFORCED** | 100-iter stage profiler, 50-sandbox `/proc/<pid>/smaps_rollup` `Pss` auditor, noisy-neighbor harness, 4-panel `ratatui` `aegis-top` |
| **M09** | `crates/aegis-wasm` & `studio/` | **ENFORCED** | `wasm32-unknown-unknown` `AegisWasmStudio` + Vite/TypeScript 60 FPS Canvas CoW Page-Grid & Seccomp Disassembler Workbench |
