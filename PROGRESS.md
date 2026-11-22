# AegisBox (`aegis-box`) — Autonomous Engineering Progression Ledger

## Environment & Execution Harness
- **Repository Root:** `C:\Users\ardhy\.gemini\antigravity\scratch\aegis-box`
- **Target Kernel:** Linux (`WSL2 Linux 6.18.33.2-microsoft-standard-WSL2 x86_64` + `Dockerfile.linux-verify`)
- **Constitutional Guardrails:** Zero shell-outs (`ip`, `mount`, `tar`, `unshare`, `chroot`, etc.), zero container-wrapper crates (`nix`, `libseccomp`, `rtnetlink`, `youki`), mandatory `KernelLeakGuard` (0 leaked FDs, mounts, cgroups, zombies), `#![deny(unsafe_code)]` outside `aegis-sys` / `aegis-uffd` / hostile C-ABI payload binaries.

## Module Status Matrix

| Module | Crate / Target | Status | Tests Passed | Key Verified Kernel Metrics |
| --- | --- | --- | --- | --- |
| **M01** | `crates/aegis-sys` | **PASSED** | `7/7` (`0.28s`) | BST Seccomp `< 16` insns/syscall (360 rules), `CapEff == 0`, sealed `memfd` `CVE-2019-5736` immune, 66 sandboxes (`50` seq + `16` par) `~4.2 ms` avg, `0` FD/zombie leaks |
| **M02** | `crates/aegis-fs` | **PASSED** | `4/4` (`0.47s`) | `500/500` hostile TAR/ZST slips quarantined, `overlayfs userxattr` + `FICLONE` tiers verified, `5,000` `openat2(RESOLVE_IN_ROOT)` symlink-race ops (`0` escapes, `0` leaks) |
| **M03** | `crates/aegis-cgroup` | **PASSED** | `2/2` (`0.03s` rootless / `0.08s` cgroup v2) | Fork-bomb (`pids.max=32`) & 256 MiB dirty-RAM OOM (`memory.max=32 MiB`) contained in `~10–25 ms` (`< 50 ms`), `CLONE_INTO_CGROUP` + `cgroup.kill` + `RLIMIT_NPROC`, `0` leaks |
| **M04** | `crates/aegis-uffd` | **PASSED** | `3/3` (`0.09s` uffd / `0.10s` rootless) | 64 MiB checkpoint + 16 CoW clones (`p50 < 2 ms`, `< 10 ms` gate), 1 MiB diff child `.asnap` `< 2 MiB`, `UFFDIO_COPY`/`ZEROPAGE`/`WRITEPROTECT` + `CRC32C` verified, `0` leaks |
| **M05** | `crates/aegis-net` | **PASSED** | `2/2` (`0.24s` rootless / `0.34s` netlink veth) | Pure-Rust `NETLINK_ROUTE` (`veth`/`RTM_NEWADDR`/`DELLINK`), `SO_ATTACH_FILTER` cBPF, `0` packets leaked to `169.254.169.254`/RFC1918/DNS-rebinding, `0` leaks |
| **M06** | `crates/aegis-adversary` | **PASSED** | `2/2` (`1.72s`) | **`44/44` (`100.0%`)** hostile breakout/DoS vectors CONTAINED + **`100,000/100,000`** kernel syscall fuzzer blocked (`269 ms`), `0` escapes, `0` leaks |
| **M07** | `crates/aegis-daemon` | **PASSED** | `2/2` (`1.07s`) | 64-client chaos across 8 tenants (128+ sandboxes), 4-way MCTS `ForkSandbox`, `0`-PID disk hibernation + `< 15 ms` auto-wake, `0` leaks |
| **M08** | `crates/aegis-bench` & `crates/aegis-tui` | **PASSED** | `3/3` (`0.06s`) + `N=100` bench | Cold boot `p50=4.092 ms`, CoW `userfaultfd` restore `p50=0.008 ms` (`p99=0.264 ms`), 50-sandbox `Pss=71.23 MiB` vs `3200 MiB` (**`97.77%` savings**), `aegis-top` `120x40` verified |
| **M09** | `crates/aegis-wasm` & `studio/` | **PASSED** | `1/1` Rust + `3/3` Vitest | `wasm32` `aegis_wasm.wasm` (`117.7 kB` gzip), 60 FPS 4,096-page CoW Studio + 44-exploit Seccomp stepper + `make verify-all` 100% GREEN |
