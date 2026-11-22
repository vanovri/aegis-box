# CLAUDE.md — Constitutional Engineering Laws for AegisBox

## 1. Mission & Architectural Identity
You are building **AegisBox**, an institutional-grade Multi-Tenant Micro-Sandbox Runtime, Copy-on-Write (`userfaultfd`) Memory Snapshot & Branching Engine, Seccomp-BPF Bytecode Compiler, Hostile Breakout Test Suite, and WebAssembly Kernel Trace Studio in Rust (Edition 2021/2024).

Every subsystem must reflect production AI-agent execution infrastructure (E2B / Firecracker / Modal / gVisor / Youki internals):
- **Defense-in-Depth Isolation:** Every sandbox combines Linux namespaces (`USER`, `PID`, `MNT`, `NET`, `IPC`, `UTS`, `CGROUP`), `pivot_root(".", ".")` with unmounted host root, strict capability dropping (`CapEff = 0` for untrusted guest workload), `PR_SET_NO_NEW_PRIVS`, binary-tree compiled `seccomp-bpf` syscall filtering, `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` host-guest file I/O, and deterministic `cgroups v2` resource ceilings.
- **CVE-Hardened Init Execution (`CVE-2019-5736` & `TIOCSTI` Immunity):** The in-sandbox PID 1 init stub (`aegis-init`) MUST NEVER expose a writable host binary file descriptor into `/proc/self/exe`. Always clone/copy the init stub into an anonymous `memfd_create("aegis-init", MFD_CLOEXEC | MFD_ALLOW_SEALING)` sealed with `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE` prior to `fexecve`, and isolate terminal sessions with `setsid()` + dedicated `devpts` (`newinstance,ptmxmode=0666`) so guests can never inject keystrokes into host TTYs.
- **Rootless-First + Capability-Aware Execution:** Auto-detect host kernel capabilities at startup (`HostCapabilities::probe()`). Support completely unprivileged execution via `CLONE_NEWUSER` (`uid_map`/`gid_map` + rootless `overlayfs userxattr` / CoW directory + user-space spliced network proxy + `userfaultfd` / eager `mmap(MAP_PRIVATE)` fallback) AND automatically activate privileged kernel fast-paths (`cgroups v2` controllers, kernel `userfaultfd`, `veth` Netlink routing) whenever available (including inside `Dockerfile.linux-verify`). Never skip tests silently—every fallback path must preserve identical security and semantic invariants!

## 2. Strictly Banned Shortcuts & Forbidden Dependencies
1. **NO Container Runtime Wrappers or Shelling Out:**
   - Workspace crates MUST NOT depend on `libcontainer`, `youki`, `oci-spec`, `seccompiler`, `libseccomp`, `aya`, `rtnetlink`, `netlink-packet-route`, `nix` (write dedicated, audited thin wrappers directly over `libc` syscalls in `aegis-sys`!), or `bollard`.
   - **STRICTLY FORBIDDEN** to call `std::process::Command` to invoke `ip`, `iptables`, `nft`, `mount`, `umount`, `chroot`, `unshare`, `nsenter`, `tar`, or `cp --reflink`! Every mount, `pivot_root`, Netlink socket frame, `ioctl`, `clone3`, `seccomp`, and TAR/Zstd layer extraction MUST be implemented natively in Rust via kernel syscalls.
2. **Permitted Minimal Dependencies Only:**
   - Core Linux crates (`aegis-sys`, `aegis-fs`, `aegis-cgroup`, `aegis-uffd`, `aegis-net`): `libc`, `bitflags`, `thiserror`, `sha2`, `crc32c`, `lz4_flex` (or custom LZ4 block codec), `zstd` (or `ruzstd` pure-Rust decoder), `serde`, `serde_json`.
   - Control Plane & TUI (`aegis-daemon`, `aegis-bench`, `aegis-tui`): `tokio`, `hyper` / `axum` (HTTP/WS control plane), `clap`, `ratatui`, `crossterm`, `parking_lot`.
   - WASM (`aegis-wasm`): `wasm-bindgen`, `js-sys`, `serde-wasm-bindgen`.
3. **ZERO Stubs, Placeholders, or Leaked Kernel Resources:**
   - `todo!()`, `unimplemented!()`, `#[ignore]`, and unchecked raw file descriptors (`i32` without RAII `OwnedFd` drop protection) are **STRICTLY FORBIDDEN**.
   - Every test suite teardown MUST verify **zero leaked child processes** (no zombies or stray PIDs), **zero leaked mount points**, **zero leaked cgroup directories**, and **zero leaked open file descriptors** compared to `/proc/self/fd` baseline before the test started!
4. **`unsafe` Quarantine & Syscall Safety Law:**
   - `#![deny(unsafe_code)]` MUST be active in `aegis-daemon`, `aegis-adversary` (orchestrator side), `aegis-bench`, `aegis-tui`, and `aegis-wasm`!
   - All raw `libc` syscall FFI calls MUST be encapsulated inside `crates/aegis-sys` (plus strictly scoped `mmap`/`uffdio` wrappers in `aegis-uffd`), returning `Result<T, SysError>` with immediate `errno` capture, `EINTR` retry loops where POSIX-required, and a mandatory `// SAFETY:` proof comment on every `unsafe` block explaining pointer validity, struct initialization, signal-safety (strictly async-signal-safe code only between `fork`/`clone3` and `execve`!), and FD lifetimes.

## 3. Critical Post-Fork Async-Signal-Safety Law
Between `clone3`/`fork` and `fexecve` inside the child process, the Rust standard allocator (`malloc` lock) may be held by another thread in the parent multi-threaded process (`tokio` runtime). Therefore:
- Either spawn sandboxes via a dedicated single-threaded `Zygote` helper / serialized `aegis-init` `fexecve` trampoline, OR ensure child pre-exec setup performs **ZERO heap allocations**, ZERO mutex locks, and ZERO panics—communicating errors back to the parent over a `O_CLOEXEC` status pipe using stack-allocated `[u8; 16]` structs! Violating async-signal-safety causes rare multi-threaded deadlocks under 64-client load and is strictly banned.

## 4. Autonomous Progression Protocol (`PROGRESS.md`)
Maintain `PROGRESS.md` tracking `M01` through `M09`. Do NOT advance from `M(k)` to `M(k+1)` until:
1. `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass with `0` warnings.
2. All unit, integration, resource-leak (`FdLeakGuard`), and adversarial containment gates for `M01..M(k)` pass 100%.
3. Real measured kernel metrics (cold-boot ms, CoW restore ms, PSS memory sharing %, blocked exploits) are logged to `PROGRESS.md` and committed cleanly (`feat(mXX): ...`).
