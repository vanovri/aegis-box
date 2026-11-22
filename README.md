# AegisBox (`aegis-box`)

**Multi-Tenant Linux Micro-Sandbox Runtime • Sub-10ms `userfaultfd` Copy-on-Write Snapshot & MCTS Branching Engine • $O(\log_2 N)$ Binary-Search `cBPF` Seccomp Compiler • 44-Vector Red-Team Breakout Suite • WebAssembly Kernel Trace Studio**

Built from first principles in Rust directly over Linux kernel syscalls (`SYS_clone3`, `pidfd`, `memfd_create` + `F_ADD_SEALS`, `pivot_root(".", ".")`, `openat2(RESOLVE_IN_ROOT)`, `cgroups v2`, `SYS_userfaultfd`, binary `NETLINK_ROUTE`, and `SYS_seccomp`) with **zero** container-wrapper crates (`nix`, `libseccomp`, `rtnetlink`, `youki`, `oci-spec` banned) and **zero** shell-outs (`ip`, `mount`, `tar`, `chroot`, `unshare`, `iptables` banned).

---

## Hardware-Verified Kernel Telemetry (`Linux 6.18.33.2-WSL2 x86_64`)

Measured across `N = 100` release iterations (`lto = "thin"`, `opt-level = 3`) under `KernelLeakGuard` (`leaked_fds = 0`, `leaked_mounts = 0`, `zombies = 0`). Full machine-generated artifacts: [`docs/benchmarks/sandbox_perf.md`](docs/benchmarks/sandbox_perf.md) and [`docs/security/redteam_report.md`](docs/security/redteam_report.md).

| Subsystem Benchmark | `p50` | `p95` | `p99` | Verified Invariant / Ratio |
| --- | ---: | ---: | ---: | --- |
| **Cold Sandbox `clone3 + uid_map/gid_map`** | `1.650 ms` | `4.000 ms` | `16.291 ms` | Unprivileged 7-namespace creation + sync pipe |
| **Cold Sandbox `cow_rootfs + pivot_root`** | `2.377 ms` | `12.967 ms` | `26.067 ms` | `overlayfs(userxattr)` + `pivot_root(".", ".")` + `/proc` masks |
| **Cold Sandbox `seccomp_bpf + execve`** | `1.322 ms` | `2.299 ms` | `6.780 ms` | `CapEff=0`, `NO_NEW_PRIVS`, BST `cBPF` (`< 16` insns max) |
| **Cold Total Spawn-to-Exec** | **`7.717 ms`** | `23.603 ms` | `33.665 ms` | Sealed `memfd` PID-1 reaper (`CVE-2019-5736` immune) |
| **`userfaultfd` / `memfd` CoW Restore** | **`0.009 ms`** | `0.273 ms` | `0.353 ms` | **`867.09x` faster than cold boot** (`KernelUserfaultfd`) |
| **50-Sandbox `64 MiB` Herd Density** | **`71.20 MiB` `Pss`** | — | — | **`97.77%` physical RAM savings** vs `3,200.0 MiB` logical (`/proc/<pid>/smaps_rollup`) |
| **Red-Team Containment + 100k Syscall Fuzz** | **`44 / 44`** | — | — | **`100.0%` exploits contained** + **`100,000 / 100,000` fuzzed syscalls blocked (`269 ms`)** |

---

## Defense-in-Depth Architecture

```text
  Untrusted AI Agent / Code Workload (PID 2, CapEff = 0, PR_SET_NO_NEW_PRIVS = 1)
   |-- Syscalls  --> O(log2 N) Binary-Search cBPF Seccomp Tree (< 18 insns, x32 ABI blocked)
   |-- File I/O  --> openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS) + SafeTAR CAS + CoW overlayfs
   |-- PID 1     --> Anonymous memfd_create("aegis-init") sealed F_SEAL_WRITE (CVE-2019-5736 immune)
   |-- Terminal  --> setsid() + isolated devpts(newinstance) + TIOCSTI Seccomp block
   |-- Resources --> cgroups v2 (CLONE_INTO_CGROUP, memory.max, pids.max, cgroup.kill) + PSI Monitor
   |-- Snapshots --> .asnap (LZ4 + CRC32C) + userfaultfd (COPY / ZEROPAGE / WRITEPROTECT + 8-page Prefetch)
   +-- Network   --> CLONE_NEWNET + Binary NETLINK_ROUTE veth + DNS-Pinned Cloud IMDS/RFC1918 Firewall
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for deep-dive kernel dataflows, async-signal-safe post-`clone3` rules, binary-search `cBPF` lowering, and `.asnap` MCTS branching internals.

---

## Workspace Crate Map (`M01`–`M09`)

| Module | Path | Description |
| --- | --- | --- |
| **M01** | `crates/aegis-sys` | Raw `SYS_clone3` + `PidFd`, rootless `uid_map`/`gid_map`, sealed `memfd` `aegis-init`, `KernelLeakGuard`, $O(\log_2 N)$ `cBPF` Seccomp compiler & VM |
| **M02** | `crates/aegis-fs` | Content-addressable SHA-256 layer store, 500-case hostile TAR/ZST sanitizer, CoW `overlayfs`/`FICLONE`, `pivot_root(".", ".")`, `openat2` host-guest file I/O |
| **M03** | `crates/aegis-cgroup` | Hierarchical `cgroups v2` (`memory`, `pids`, `cpu`, `io`, `cgroup.kill`), `inotify` watcher, PSI (`memory.pressure`) monitor, rootless sub-50ms reaper |
| **M04** | `crates/aegis-uffd` | `.asnap` sparse LZ4/CRC32C checkpoint engine, `userfaultfd` demand pager + 8-page speculative prefetcher, incremental CoW snapshots, 4,096-page simulator |
| **M05** | `crates/aegis-net` | Pure-Rust `NETLINK_ROUTE` (`veth` + `IFLA_NET_NS_FD`), `SO_ATTACH_FILTER` packet filter, rootless `AF_UNIX` proxy, Cloud IMDS (`169.254.169.254`) & DNS-rebinding firewall |
| **M06** | `crates/aegis-adversary` | 44 live hostile breakout/DoS scenarios (`CVE-2019-5736`, TOCTOU symlinks, `io_uring`, `TIOCSTI`, fork/RAM/inode bombs, SSRF) + 100k raw assembly `syscall` fuzzer |
| **M07** | `crates/aegis-daemon` | Multi-tenant control plane (`aegisd`), `aegis-guest-agent`, warm snapshot pool, MCTS `ForkSandbox` tree, `0`-PID disk hibernation + `< 15 ms` auto-wake |
| **M08** | `crates/aegis-bench` & `crates/aegis-tui` | 100-iteration stage profiler, 50-sandbox `/proc/<pid>/smaps_rollup` `Pss` auditor, noisy-neighbor harness, and 4-panel `ratatui` `aegis-top` cockpit |
| **M09** | `crates/aegis-wasm` & `studio/` | `wasm32-unknown-unknown` kernel engine + Vite/TypeScript 60 FPS CoW Page-Grid, Seccomp-BPF Disassembler, and Red-Team/Benchmark Workbench |

---

## Quickstart & Reproducible Verification

### 1. Native Linux / WSL2
```bash
# Run full lint, release test suite, 44-exploit Red-Team storm, 100-iter benchmarks, and WASM Studio build:
make verify-all

# Launch the live 4-panel terminal sandbox & Red-Team cockpit:
cargo run --release -p aegis-tui --bin aegis-top -- --demo-workload

# Start the multi-tenant control plane daemon:
cargo run --release -p aegis-daemon --bin aegisd -- --bind 127.0.0.1:9080

# Launch the interactive WebAssembly Kernel Studio locally:
cd studio && npm run dev
```

### 2. Universal Docker Kernel Harness (macOS / Windows / Linux CI)
Exercises both rootless (`CLONE_NEWUSER`) and privileged (`cgroups v2`, `overlayfs`, `userfaultfd`, `NETLINK_ROUTE` `veth`) fast-paths deterministically:
```bash
make docker-verify
```
