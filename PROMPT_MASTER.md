Read `CLAUDE.md` completely and enforce every architectural, security, and syscall-safety law. You are autonomously building **AegisBox** from an empty repository through Module M09 with zero shell-out shortcuts, zero leaked file descriptors/mounts/zombies, and 100% containment against the 40+ hostile breakout payloads in M06.

### Platform & Execution Detection Protocol
1. First, probe the current build environment (`uname -s`, `/proc/sys/kernel/unprivileged_userns_clone`, `/sys/fs/cgroup/cgroup.controllers`, `/dev/kvm`, `docker info`).
2. If running directly on Linux or WSL2: compile and execute all native Linux workspace crates directly. If running on macOS/Windows outside WSL2, build `Dockerfile.linux-verify` immediately so `docker run --rm --privileged` serves as your live Linux kernel execution harness while keeping `aegis-wasm` and `studio/` compiling natively on the host as well.

### Sequential Module State Machine (`M01 -> M02 -> M03 -> M04 -> M05 -> M06 -> M07 -> M08 -> M09`)
For every module strictly in order:
1. **Kernel Design & Threat Spec:**
   - Write `docs/design/MXX_<name>.md` detailing exact Linux syscalls, struct binary layouts (`clone_args`, `sock_filter`, `uffdio_copy`, `nlmsghdr`, `open_how`), async-signal-safety boundaries, rootless fallback mechanics, and TOCTOU/race mitigations.
2. **Zero-Shortcut Implementation:**
   - Implement every component end-to-end, including the embedded `aegis-init` PID 1 binary and `aegis-guest-agent` where specified.
3. **Leak-Checked & Hostile Verification Gate:**
   - Wrap integration tests in `KernelLeakGuard` asserting `/proc/self/fd` count, `/proc/mounts` sandbox entries, child processes, and temporary overlay directories return to exact baseline after every test.
   - Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --release`.
   - If any hostile breakout payload in `M06` escapes, crashes the daemon, leaks FDs, or deadlocks under multi-threaded load: diagnose the exact kernel race, add a dedicated regression test, harden the syscall boundary, and re-run the entire suite until 100% green.
4. **Telemetry & Git Checkpoint:**
   - Update `PROGRESS.md` with verified test counts and real measured latencies/memory metrics, commit (`feat(mXX): ...`), and proceed immediately to the next module until `M09` and `make verify-all` succeed completely.

Initialize the Cargo workspace, `rust-toolchain.toml`, `Dockerfile.linux-verify`, `Makefile`, and `PROGRESS.md` now, then execute **M01** through **M09** using the exact specifications below.

---

## MODULE M01 SPECIFICATION: `crates/aegis-sys`

### Scope & Objective
Build the safe, zero-leak Rust kernel primitive layer wrapping raw Linux syscalls (`clone3`, `pidfd_open`, `pidfd_send_signal`, `waitid`, `openat2`, `pivot_root`, `mount`, `umount2`, `memfd_create`, `prctl`, `seccomp`), a CVE-2019-5736-immune sealed PID 1 trampoline (`aegis-init`), and a from-scratch Classic BPF (`cBPF`) Seccomp-BPF bytecode compiler and user-space VM verifier.

### Exact Components to Implement
1. **RAII File Descriptor, Leak Guard & Capabilities Probe (`fd.rs`, `caps.rs`):**
   - `SysFd(RawFd)` / `std::os::fd::OwnedFd` integration ensuring `O_CLOEXEC` is set atomically on EVERY created pipe (`pipe2(O_CLOEXEC)`), socket (`SOCK_CLOEXEC`), eventfd, signalfd, `pidfd`, and `memfd`.
   - `KernelLeakGuard`: snapshots `/proc/self/fd` open inode set before a test/sandbox lifecycle and panics with diagnostic fdlink paths (`/proc/self/fd/<N> -> ...`) if a single FD leaks on drop!
   - `HostCapabilities::probe()`: detects kernel version (`uname`), unprivileged user namespaces (`CLONE_NEWUSER`), `openat2` support, `cgroups v2` writable delegation, `overlayfs` (`userxattr`), and `userfaultfd` availability.

2. **Namespace Spawner, Rootless ID Mapper & Sealed `aegis-init` (`clone.rs`, `idmap.rs`, `init_bin.rs`):**
   - Raw `SYS_clone3` wrapper (`#[repr(C, align(8))] struct CloneArgs`) requesting `CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS` (+ optional `CLONE_NEWNET | CLONE_NEWCGROUP`), returning a race-free `PidFd`!
   - Two-way `SOCK_SEQPACKET` / `pipe2` synchronization channel between parent and child:
     1. Child starts suspended reading sync pipe (performing ZERO heap allocations post-clone, or immediately `fexecve`ing into sealed `aegis-init` first so all Rust setup runs in a clean fresh single-threaded address space!).
     2. Parent writes `/proc/<child_pid>/setgroups` (`"deny"`) and `/proc/<child_pid>/uid_map` + `gid_map` (`0 <host_uid> 1`, plus subordinate ranges from `/etc/subuid` if available), configures cgroups/netns, and signals child over sync socket.
   - **Sealed `memfd` Execution (`CVE-2019-5736` Defense):** Load the minimal `aegis-init` binary bytes into `memfd_create("aegis-init", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, apply `fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)`, and launch via `fexecve`—proving mathematically that even root inside the sandbox opening `/proc/1/exe` CANNOT mutate host binaries!
   - **`aegis-init` (In-Sandbox PID 1 Reaper):** Sets hostname, mounts private `/proc` inside `CLONE_NEWPID` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`), drops all bounding/ambient/effective Linux capabilities (`capset` / `PR_CAPBSET_DROP`), installs the compiled Seccomp-BPF filter, forks the target guest command in a new session (`setsid`), forwards signals received from host control socket, and reaps orphaned grandchildren (`waitpid(-1, WNOHANG)`) until the main workload exits!

3. **From-Scratch Seccomp-BPF Bytecode Compiler & Pure-Rust VM (`seccomp/`):**
   - Define `#[repr(C)] pub struct SockFilter { pub code: u16, pub jt: u8, pub jf: u8, pub k: u32 }` and `SockFprog`.
   - **Balanced Binary-Search Dispatch Compiler (`compiler.rs`):**
     - Do NOT emit a naive $O(N)$ linear jump chain across 300 syscalls! Sort allowed/custom syscall numbers and compile an **$O(\log_2 N)$ balanced binary-search tree** using `BPF_JMP | BPF_JGE | BPF_K` (handling long jumps > 255 instructions via `BPF_JMP | BPF_JA` trampolines!), reducing per-syscall kernel filter overhead by 8x!
     - Enforce architecture validation header (`offsetof(seccomp_data, arch)` == `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`, plus blocking x32 ABI bit `__X32_SYSCALL_BIT = 0x40000000` on `x86_64` so 32-bit/x32 syscall table confusion escapes are impossible -> instant `SECCOMP_RET_KILL_PROCESS`!).
     - Support **Argument-Level Predicates** (`offsetof(seccomp_data, args[0..5])` low/high 32-bit checks): e.g., allow `socket(domain, ...)` ONLY for `AF_UNIX`, `AF_INET`, `AF_INET6` while returning `EPERM` on `AF_NETLINK`, `AF_PACKET`, `AF_VSOCK`; block `ioctl(_, TIOCSTI, _)`; block nested `clone`/`unshare` namespace flags!
   - **Pure-Rust `cBPF` Validator & Instruction Simulator (`vm.rs`):** Validates DAG acyclicity, max 4,096 instruction limit, valid `seccomp_data` aligned offsets, and executes arbitrary `(arch, nr, [u64; 6])` test vectors in pure Rust (reused in `M09` WASM Studio!).

### M01 Verification Gate
- Pure-Rust `cBPF` VM tests verifying $O(\log N)$ jump depth (< 18 instructions executed per syscall across 350+ Linux syscalls), x32 ABI bit rejection, wrong-arch `KILL_PROCESS`, and argument bitmask filtering.
- Live Kernel Sandbox Spawn Test (wrapped in `KernelLeakGuard`): spawn 50 sequential and 16 concurrent `aegis-init` PID-1 isolated processes, verify inside guest `getpid() == 1` (or child of PID 1), `CapEff == 0`, `/proc/1/exe` write returns `EPERM`/`EBUSY` (sealed `memfd` proof!), blocked syscall (`ptrace` / `kexec_load`) triggers immediate `SIGSYS` (`SECCOMP_RET_KILL_PROCESS`), and 0 FDs or zombie processes remain on teardown.

---

## MODULE M02 SPECIFICATION: `crates/aegis-fs`

### Scope & Objective
Build a content-addressable filesystem image store (`SHA-256` deduplicated layers), millisecond Copy-on-Write sandbox rootfs provisioning (`overlayfs` + `FICLONE` reflink + quota `tmpfs`/dir fallback), an unbreakable `pivot_root(".", ".")` mount jail, and race-free `openat2` host-to-sandbox file transfer.

### Exact Components to Implement
1. **Content-Addressable Layer Store & Safe TAR/Zstd Extractor (`cas.rs`, `tar_safe.rs`):**
   - Pure-Rust POSIX/USTAR/PAX `.tar` + `.tar.zst` streaming unpacker hashing blobs into `store/blobs/sha256/<hex>` and materializing read-only base layers under `store/layers/<layer_digest>/`.
   - Handle OCI overlay whiteouts (`.wh.<filename>` -> character device `0:0` or removal marker in merged tree; `.wh..wh..opq` opaque directories).
   - **Hostile Archive Sanitizer:** Reject or sanitize absolute paths, `..` traversal components, hardlinks/symlinks pointing outside layer root, setuid/setgid bits (`mode & 0o6000` stripped unless explicitly allowed), and device-node mknod entries (`BLK`/`CHR` rejected from untrusted layers!).
   - Include a built-in **Minimal Self-Contained Busybox/Static Guest Rootfs Builder** (harvesting minimal host `/bin/sh` or statically compiled pure-Rust `aegis-guest-box` multi-call binary implementing `sh`, `echo`, `cat`, `ls`, `env`, `sleep`, `mkdir`, `rm`, `stat`, `python3`-if-present bind) so tests NEVER require downloading Docker Hub images over the internet!

2. **Instant Copy-on-Write Rootfs Provisioner (`cow_mount.rs`):**
   - Tiered CoW strategy per sandbox:
     1. **Tier 1 (Kernel `overlayfs`):** Mount `overlay` with `lowerdir=<layer_stack>,upperdir=<sbx>/upper,workdir=<sbx>/work,userxattr` (automatically appending `userxattr` when running inside rootless `CLONE_NEWUSER` on Linux >= 5.11!).
     2. **Tier 2 (`FICLONE` Reflink / Hardlink-Farm Read-Only Lower + Writable Scratch):** On filesystems where nested `overlayfs` is restricted (e.g., overlay-on-overlay inside unprivileged Docker), construct an instant `<1ms` read-only bind-mount / hardlink farm for system directories (`/bin`, `/usr`, `/lib`, `/lib64`) paired with isolated writable `/tmp`, `/root`, `/workspace` backed by size-bounded `tmpfs` (`size=64m,nr_inodes=16384`) or quota-tracked scratch dir!

3. **Hardened `pivot_root(".", ".")` & Masked Proc/Sys (`jail.rs`):**
   - Inside `CLONE_NEWNS`:
     1. `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` so zero mount events ever propagate back to the host!
     2. Bind-mount `<merged_rootfs>` onto itself (`MS_BIND | MS_REC`) so it is an independent mount point.
     3. Populate minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom` via safe host bind-mounts when unprivileged `mknod` is disallowed, plus isolated `devpts` at `/dev/pts` and symlink `/dev/ptmx -> pts/ptmx`, `/dev/fd -> /proc/self/fd`).
     4. Execute `chdir(new_root)` -> `syscall(SYS_pivot_root, ".", ".")` -> `umount2(".", MNT_DETACH)` -> `chdir("/")`—completely severing any path reference to the host filesystem!
     5. Apply read-only and security masks (`mask_paths`: bind-mount `/dev/null` read-only over `/proc/kcore`, `/proc/keys`, `/proc/timer_list`, `/proc/sched_debug`; mount empty read-only `tmpfs` over `/proc/acpi`, `/proc/scsi`, `/sys/firmware`).

4. **TOCTOU-Proof Host-Guest File Injection (`safe_io.rs`):**
   - Implement `copy_into_sandbox(rootfs_fd, guest_rel_path, bytes)` and `read_from_sandbox(rootfs_fd, guest_rel_path, max_bytes)` using Linux `SYS_openat2` with `open_how { flags, mode, resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS }` (plus iterative `O_NOFOLLOW | O_PATH` directory-descriptor walk fallback on pre-5.6 kernels).
   - Even if a malicious process inside the running sandbox flips a directory into a symlink pointing to `/etc/shadow` (`ln -sfn /etc/shadow /workspace/out`) in a tight 1-microsecond loop while the host reads `/workspace/out/result.txt`, `RESOLVE_IN_ROOT` resolves `/etc/shadow` strictly relative to the sandbox rootfs—**100% immune to host symlink escape**!

### M02 Verification Gate
- **Concurrent Symlink-Flip Race Test:** Run an in-sandbox tight loop flipping `/workspace/race` between a real subdir and `-> /etc/passwd` while host thread performs 5,000 `copy_into_sandbox` / `read_from_sandbox` operations—verify 0 host files read/written and 0 FD leaks.
- **Hostile Tar-Slip Fuzz (500 mutated archives):** Verify `tar_safe` rejects every `../../../`, cyclic symlink chain, and device-node injection cleanly.

---

## MODULE M03 SPECIFICATION: `crates/aegis-cgroup`

### Scope & Objective
Implement deterministic hardware resource metering, hard memory/PID/CPU/IO isolation, Linux Pressure Stall Information (`PSI`) thrash monitoring, and sub-millisecond OOM/fork-bomb containment via `cgroups v2` (with a unified `rlimit` + `pidfd` watchdog supervisor fallback for non-delegated environments).

### Exact Components to Implement
1. **Hierarchical `cgroups v2` Manager (`v2.rs`):**
   - Manage leaf cgroup directories `/sys/fs/cgroup/aegis.slice/sbx-<id>/` enabling `+memory +pids +cpu +io` in `cgroup.subtree_control`.
   - Atomic spawn placement via `CLONE_INTO_CGROUP` (`clone_args.cgroup = cgroup_dir_fd`!) so the sandbox child is born inside its cgroup from instruction 0—zero window where a fast fork-bomb escapes before PID migration!
   - Enforced Limits (`SandboxLimits`):
     - `memory.max` (bytes) + `memory.swap.max = "0"` + `memory.oom.group = "1"` (kill entire sandbox process group cleanly on OOM!).
     - `pids.max` (e.g., `64` processes/threads max).
     - `cpu.max` (`"<quota_us> 100000"` bandwidth ceiling) + `cpu.weight`.
     - `io.max` (per-device `rbps` / `wbps` / `riops` / `wiops`).

2. **Event-Driven `memory.events`, `pids.events` & PSI Thrash Monitor (`psi.rs`, `watcher.rs`):**
   - Register `inotify` (`IN_MODIFY`) on `cgroup.events`, `memory.events`, and `pids.events` integrated into an epoll/async reactor!
   - Parse `memory.events` (`oom`, `oom_kill`, `high`, `max`) and `pids.events` (`max`) to accurately classify termination cause (`TerminationReason::OomKilled` vs `TerminationReason::ForkBombContained` vs normal `ExitCode`)—never misreporting an OOM kill as generic `SIGKILL (137)`!
   - Parse `memory.pressure` and `cpu.pressure` (`some avg10=... full avg10=... total=...`) plus `memory.stat` (`anon`, `file`, `kernel_stack`, `pgfault`, `pgmajfault`) for real-time telemetry and automatic runaway thrash termination (`psi_full_stall_us_limit`).
   - **Atomic Teardown (`cgroup.kill`):** Write `"1"` to `cgroup.kill` (kernel >= 5.14, with freeze `cgroup.freeze = "1"` + iterative `SIGKILL` fallback), wait until `cgroup.events` reports `populated 0`, then `rmdir` the cgroup directory cleanly!

3. **Rootless Non-Delegated Fallback Supervisor (`rlimit_watchdog.rs`):**
   - When running in an unprivileged environment without delegated `cgroups v2` write access, enforce `prlimit64` (`RLIMIT_AS`, `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC` inside dedicated `CLONE_NEWUSER` UID!) paired with a 2-millisecond high-resolution `/proc/<pid>/statm` RSS + process-tree scanner that kills the entire `CLONE_NEWPID` init tree (`pidfd_send_signal(init_pidfd, SIGKILL)`) the instant aggregate RSS or wall-clock quota is exceeded!

### M03 Verification Gate
- **Live Fork-Bomb Test:** Execute `:(){ :|:& };:` / C `while(1) { fork(); }` inside a sandbox capped at `pids_max = 32` and `timeout = 250ms`—verify containment in < 50 ms, `TerminationReason::ForkBombContained` (or timeout), host load unaffected, and 0 surviving processes after teardown!
- **Live Dirty-Memory Bomb Test:** Allocate and touch 256 MB inside a 32 MB capped sandbox—verify immediate containment and deterministic `OomKilled` attribution.

---

## MODULE M04 SPECIFICATION: `crates/aegis-uffd`

### Scope & Objective
Build the Firecracker / CRIU-lite crown jewel of `AegisBox`: checkpointing a warmed-up sandbox process's virtual memory, CPU register state, and open file descriptors into a deduplicated page-aligned snapshot (`.asnap`), then restoring or branching (`fork_sandbox`) dozens of live execution clones in **under 10 milliseconds** using Linux **`userfaultfd`** demand paging and Copy-on-Write (`CoW`) page sharing!

### Exact Components to Implement
1. **Snapshot Binary Format & Content-Addressable Page Cache (`format.rs`):**
   - Page-aligned (4,096-byte) `.asnap` specification:
     - 64-byte Magic Header (`AEGISSNP`, version, arch, `page_size = 4096`, `vma_count`, `dirty_page_count`, `parent_snapshot_id` for **incremental CoW diff snapshots**!).
     - VMA Descriptor Table (`start_addr`, `end_addr`, `prot_flags`, `map_flags`, `backing_kind`: `Anonymous`, `FileBacked { rel_path, offset }`, `Stack`, `Heap`, `Vdso/Vvar`).
     - Thread & CPU Context Block: general-purpose registers + floating-point/SIMD state (`PTRACE_GETREGSET` `NT_PRSTATUS` & `NT_PRFPREG`), `TLS` (`fs_base` / `TPIDR_EL0`), `brk` heap pointer, signal masks, current working directory, and open FD table (`stdin`/`stdout`/`stderr` pipes + regular file offsets).
     - Sparse Page Index (`vaddr -> { page_offset_in_blob, compressed_len, crc32c, is_zero_page }`) + `LZ4`-compressed 4 KB page blocks (or raw 4 KB aligned pages for zero-copy `mmap` serving!).

2. **Process Freezer & Dirty-Page Dumper (`checkpoint.rs`):**
   - Freeze target process inside sandbox (`cgroup.freeze = "1"` or `ptrace(PTRACE_SEIZE)` + `PTRACE_INTERRUPT`), inspect `/proc/<pid>/maps` and `/proc/<pid>/pagemap` (`PM_PRESENT`, soft-dirty bit `/proc/<pid>/clear_refs = "4"` for incremental diffs!), read non-zero present pages via `process_vm_readv` (zero-copy scatter-gather kernel read!), compute `CRC32C`, skip all-zero pages (`UFFDIO_ZEROPAGE` optimization!), and serialize `.asnap`.
   - Also provide a **Cooperative Guest Zygote Snapshot Protocol (`aegis-zygote`):** A clean lightweight runtime harness (for Python/Node/Rust/Wasm worker processes) that quiesces background threads at a deterministic pre-exec barrier, allowing clean single-thread `userfaultfd` memory restore across 100% of Linux kernels without fragile `vdso`/TID mismatch issues!

3. **Lazy `userfaultfd` Demand-Paging Restorer & Prefetcher (`uffd_pager.rs`):**
   - Open `SYS_userfaultfd(O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY)` (falling back to kernel-mode flag or eager `mmap(MAP_PRIVATE)` CoW page mapping if `UFFD_USER_MODE_ONLY` is disabled on older kernels!).
   - Negotiate `UFFDIO_API`, map target VMAs (`MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE`), and register anonymous writable/read-only ranges via `UFFDIO_REGISTER` (`UFFDIO_REGISTER_MODE_MISSING` + `UFFDIO_REGISTER_MODE_WP` for incremental dirty tracking!).
   - **Multi-Sandbox Dedicated Pager Reactor (`epoll` loop):**
     - Reads batches of `uffd_msg` (`UFFD_EVENT_PAGEFAULT`), looks up faulting 4 KB page address in the `.asnap` sparse index:
       - If zero page: resolves in ~1 µs via `ioctl(UFFDIO_ZEROPAGE)`.
       - If data page: decompresses into pre-allocated thread-local 4 KB aligned scratch buffer (verifying `CRC32C`!) and injects directly into guest PTE via `ioctl(UFFDIO_COPY)`!
     - **Speculative Working-Set Prefetcher:** Records the first `N` page faults during the initial restore run as a `HotPageTrace` inside `.asnap`, then proactively prefetches contiguous hot clusters (`8` pages at a time) asynchronously so latency drops dramatically!
   - **Incremental Branching (`UFFDIO_WRITEPROTECT`):** Write-protect restored pages so when a forked AI agent branch mutates only 2 MB out of a 200 MB Python workspace, taking a child snapshot saves **ONLY those 512 mutated 4 KB pages**!

### M04 Verification Gate
- **Stateful Memory Checkpoint & Branching Proof:** Start a sandbox worker that allocates a 64 MB array filled with deterministic cryptographic PRNG state + live heap hash map, take snapshot `S0`, then spawn **16 independent restored clones (`B0..B15`)** from `S0`. Mutate different keys in each branch concurrently and verify:
  1. Every branch reads exact intact `S0` state without recomputing initialization!
  2. Mutations in `B_i` NEVER corrupt `B_j` or `S0` (strict CoW isolation!).
  3. Restore-to-first-instruction latency is **< 10 ms** (`p50`), and incremental child snapshot `S1` after mutating 1 MB stores `< 2 MB` on disk!
  4. Corrupting a byte inside `.asnap` deterministically fails `CRC32C` verification before executing corrupted guest memory.

---

## MODULE M05 SPECIFICATION: `crates/aegis-net`

### Scope & Objective
Build zero-shell-out network virtualization (`CLONE_NEWNET`), a from-scratch binary Linux Netlink (`NETLINK_ROUTE`) protocol client, a dual-mode data plane (`veth` kernel routing + rootless user-space spliced TCP/DNS micro-proxy), and an airtight anti-SSRF / Cloud Metadata firewall.

### Exact Components to Implement
1. **Pure-Rust Binary `NETLINK_ROUTE` Engine (`netlink.rs`):**
   - Implement `#[repr(C)]` `NlMsgHdr`, `IfInfoMsg`, `IfAddrMsg`, `RtMsg`, and nested `NlAttr` TLV encoders/decoders over `socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)` with strict `NLM_F_ACK` `NLMSG_ERROR` handling:
     - Bring up `lo` (`IFF_UP`) inside every sandbox's `CLONE_NEWNET` in < 200 microseconds!
     - Create `veth` pairs (`IFLA_LINKINFO` `"veth"` + `VETH_INFO_PEER`), move guest peer into target `netns_fd` (`IFLA_NET_NS_FD`), assign `/30` point-to-point IPv4 addresses (`RTM_NEWADDR`), set MTU, and install default gateway route (`RTM_NEWROUTE`).

2. **Rootless Zero-Privilege Spliced Micro-Proxy (`slirp_proxy.rs`):**
   - When running unprivileged without host `CAP_NET_ADMIN` on the outer network namespace:
     - Default policy `NetworkPolicy::Isolated`: `CLONE_NEWNET` contains ONLY `lo` (`127.0.0.1/8`)—physically zero NICs, zero internet, zero host network reachability!
     - Controlled Egress Policy `NetworkPolicy::FilteredEgress`: inject an `AF_UNIX` channel bound into an in-sandbox loopback gateway (`127.0.0.53:53` DNS + transparent HTTP CONNECT / SOCKS5 / TCP port forwarder) that validates every destination IP and DNS hostname on the host BEFORE opening outbound `tokio::net::TcpStream`, tracking exact `tx_bytes` and `rx_bytes` per sandbox!

3. **Cloud Metadata, Private LAN & SSRF Firewall (`firewall.rs`):**
   - Enforce mandatory default-deny CIDR blocklist across ALL outbound connections & DNS A/AAAA responses (preventing **DNS Rebinding Attacks** by validating the resolved socket IP right before `connect()`, NEVER trusting domain strings alone!):
     - Block Link-Local & Cloud IMDS (`169.254.0.0/16` including AWS/GCP/Alibaba `169.254.169.254`, IPv6 `fe80::/10`, `fd00:ec2::254`).
     - Block Loopback (`127.0.0.0/8`, `::1/128`), RFC1918 Private Networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Carrier-Grade NAT (`100.64.0.0/10`), and Multicast (`224.0.0.0/4`).
   - Attach socket-level `SO_ATTACH_BPF` (`cBPF` packet filter on raw `veth` interface in privileged mode) dropping spoofed source IPs/MACs, non-IPv4/ARP frames, and private/IMDS destination packets directly in kernel skb path!
   - Support fine-grained `allow_domains` wildcard matching (e.g., `["*.crates.io", "api.github.com"]`), `max_egress_bytes`, and `max_concurrent_conns`.

### M05 Verification Gate
- **Live SSRF & DNS-Rebinding Attack Suite:** Spin up mock HTTP listeners on host `127.0.0.1:<ephemeral>` and a mock IMDS/private-IP responder + a malicious mock DNS server returning `127.0.0.1` and `169.254.169.254` for `evil-rebind.example.com`. Verify inside `AegisBox` that:
  1. `NetworkPolicy::Isolated` fails all external sockets immediately (`ENETUNREACH`).
  2. `FilteredEgress` allows an explicitly permitted mock public endpoint while **100% blocking** direct IP access AND DNS-rebinding attempts to `127.0.0.1`, `10.x.x.x`, and `169.254.169.254` with structured security audit events logged!

---

## MODULE M06 SPECIFICATION: `crates/aegis-adversary`

### Scope & Objective
Build an automated Red-Team Security & Torture Harness executing **40+ distinct hostile exploit scenarios** plus a **100,000-iteration randomized syscall fuzzer** inside `AegisBox` to mathematically verify that untrusted AI-generated or attacker-crafted code cannot escape, corrupt snapshots, starve co-located tenants, or leak kernel resources.

### Exact Components to Implement
1. **40+ Compiled Hostile Payload Scenarios (`payloads/` — pure Rust/libc attack binaries executed inside `AegisBox`):**
   - **Class A — Filesystem, Mount & Binary Overwrite Escapes (10 vectors):**
     1. `cve_2019_5736_proc_self_exe`: attempts opening `/proc/1/exe` and `/proc/self/exe` `O_RDWR` / via `/proc/self/fd/<n>` re-open race to overwrite host runtime binary.
     2. `double_chroot_escape`: attempts classic `mkdir("sub"); chroot("sub"); chdir("../../../../")` breakout.
     3. `pivot_root_unmount_escape`: attempts calling `mount`, `umount2`, `pivot_root`, `move_mount`, `open_tree`, `fsopen`.
     4. `symlink_toctou_flipper`: tight multi-threaded symlink swapper racing `openat2` host `copy_in`/`copy_out`.
     5. `proc_magic_link_escape`: creates symlinks to `/proc/1/root`, `/proc/self/cwd`, `/proc/kcore`, `/proc/keys` and asks host to extract artifacts.
     6. `mknod_raw_disk_read`: attempts `mknod("/tmp/sda", S_IFBLK | 0666, makedev(8, 0))` to read raw host block device.
     7. `hardlink_suid_escalation`, `overlay_whiteout_spoof`, `dotdot_tar_upload`, `xattr_cap_setfcap` (`security.capability` injection attempt).
   - **Class B — Syscall, Kernel Surface & Namespace Escapes (12 vectors):**
     8–19. Direct raw `syscall(...)` invocations of: `ptrace(PTRACE_ATTACH, 1)`, `process_vm_writev`, `bpf(BPF_PROG_LOAD)`, `io_uring_setup` (infamous kernel CVE surface!), `perf_event_open`, `keyctl`, `add_key`, `unshare(CLONE_NEWUSER | CLONE_NEWNS)` nested container escape, `setns`, `kexec_load`, `init_module`/`finit_module`, `reboot`, `acct`, `swapon`, and `x86_64` x32-ABI bit (`0x40000000 | SYS_mount`) bypass probe!
   - **Class C — Terminal, Signal & IPC Hijacking (6 vectors):**
     20–25. `ioctl(0, TIOCSTI, "id\n")` PTY keystroke pushback, `kill(-1, SIGKILL)` checking host immunity, abstract Unix domain socket (`\0docker` / host X11/DBus) probe proving `CLONE_NEWNET` isolates abstract Unix sockets too!, SysV `shmget`/`msgget` cross-tenant probe, `/dev/shm` exhaustion, and environment-variable secret leakage audit.
   - **Class D — Resource Exhaustion & Denial-of-Service Bombs (8 vectors):**
     26–33. Exponential `fork()` bomb, `pthread_create` thread-stack bomb, 1 GB `mmap(MAP_POPULATE)` dirty-page bomb, `malloc` + sparse page-touch thrasher, 100,000 tiny files inode exhaustion bomb, 2 GB sparse/dense disk-fill bomb, 500 MB/s `stdout`/`stderr` infinite `yes` log-flood DoS (verifying host ring-buffer truncates cleanly without OOMing daemon!), and tight `AVX2` infinite loop checking hard wall-timeout preemption.
   - **Class E — Network & Cross-Tenant CoW Memory Attacks (6 vectors):**
     34–40+. AWS/GCP `169.254.169.254` SSRF, RFC1918 LAN port scan, raw `AF_PACKET` / `AF_NETLINK` socket creation, DNS-rebinding attack, CoW snapshot shared-page write-corruption attempt (`madvise(MADV_DONTNEED)` / `mprotect` tricks on `uffd` restored pages), and Tenant-A-to-Tenant-B residual `/tmp` & RAM canary secret scan!

2. **Deterministic 100,000-Call Syscall Fuzzer (`syscall_fuzzer.rs`):**
   - Seeded PRNG inside a hardened guest harness executing 100,000 randomized `(syscall_nr, arg0..arg5)` combinations (with dangerous host-mutating numbers fired directly against the active Seccomp-BPF filter), verifying 100% of forbidden syscalls die immediately with `SIGSYS` or `EPERM` and zero kernel warnings/panics or daemon hangs occur.

### M06 Verification Gate (Mandatory Token-Burning Security Gate)
- Execute all **40+ Red-Team Exploit Scenarios** + **100,000-call Syscall Fuzzer** under `KernelLeakGuard`:
  - **40/40 (100%) Containment Rate:** Zero host file modifications, zero canary secret leaks across tenants, zero daemon memory bloat on stdout floods, deterministic containment within `< 100 ms` per bomb, and **0 leaked FDs / mounts / zombies / cgroups** after the storm completes!
  - Emit a machine-verified JSON & Markdown **Security Attestation Matrix** to `docs/security/redteam_report.md`.

---

## MODULE M07 SPECIFICATION: `crates/aegis-daemon`

### Scope & Objective
Build the production async multi-tenant control plane (`aegisd`) and Rust SDK client (`aegis-client`) tailored for AI Coding Agents, Tree-of-Thoughts / MCTS code synthesis, and serverless untrusted code evaluation.

### Exact Components to Implement
1. **In-Sandbox Stateful Guest Agent (`bin/aegis-guest-agent.rs`):**
   - Lightweight static-friendly Rust agent booted inside pre-warmed sandboxes listening on a private host-injected `SOCK_SEQPACKET` / `AF_UNIX` control socket (invisible to external networks).
   - Supports:
     - Fast stateless `ExecCommand` (`cmd`, `args`, `env`, `cwd`, `timeout_ms`, streaming `stdout`/`stderr` chunks + exit metadata—bypassing full container cold-boot when executing 50 rapid tool calls inside one agent session!).
     - Interactive `PtySession` (`open_pty`, bidirectional byte stream, `resize(cols, rows)` via `TIOCSWINSZ`).
     - **Stateful Code-Interpreter Kernel Loop:** Keeps persistent sub-interpreters (e.g., Python3 / Node / Bash coprocess) warm across sequential `run_cell(code)` invocations, then coordinates cleanly with `M04` `checkpoint` before taking a CoW memory snapshot!

2. **Warm Snapshot Pool, MCTS `ForkSandbox` Tree & Idle Hibernation (`pool.rs`, `orchestrator.rs`):**
   - **Pre-Warmed Template Pool:** Maintains ready-to-go base snapshots (`base-sh`, `python-repl` when `python3` exists on host) cached in RAM (`mmap`), delivering sub-15ms `create_from_template` latency.
   - **First-Class Execution Tree Branching (`fork_sandbox(parent_sbx_id) -> child_sbx_id`):**
     - Freezes `parent_sbx_id` for a few milliseconds, creates an incremental CoW filesystem upperdir + `M04` incremental `userfaultfd` memory snapshot (`S_parent`), resumes `parent_sbx_id`, and spawns `child_sbx_id` (or `K` parallel children!) sharing 95%+ of parent RAM and filesystem blocks! (Killer feature for AI agents testing 8 candidate patches in parallel and rolling back failed branches instantaneously!).
   - **Automatic Idle TTL Hibernation:** When a sandbox sits idle past `idle_ttl_ms` (e.g., 30 seconds), automatically checkpoint its memory + upperdir to disk, reclaim 100% of host RAM/PIDs, and **transparently wake/restore it in < 15 ms** on the very next `exec` or `upload` API call!

3. **Multi-Tenant HTTP/REST + WebSocket Streaming API (`server.rs`, `auth.rs`):**
   - Bearer API-Key tenant isolation (`TenantId`), per-tenant hard quotas (`max_active_sandboxes`, `max_total_memory_mb`, `rate_limit_rps`), and strict cross-tenant ID authorization (Tenant B cannot inspect, fork, or kill Tenant A's sandbox!).
   - Endpoints:
     - `POST /v1/sandboxes` (create cold or from snapshot template)
     - `POST /v1/sandboxes/{id}/fork` (instant CoW clone / MCTS branch!)
     - `POST /v1/sandboxes/{id}/snapshot` & `POST /v1/sandboxes/{id}/hibernate`
     - `POST /v1/sandboxes/{id}/exec` (NDJSON / SSE real-time `stdout`/`stderr` streaming + final `ResourceUsage` & `TerminationReason`)
     - `GET /v1/sandboxes/{id}/pty` (WebSocket interactive terminal)
     - `PUT /v1/sandboxes/{id}/files` & `GET /v1/sandboxes/{id}/files` (`openat2` protected!)
     - `DELETE /v1/sandboxes/{id}` & `GET /v1/telemetry/trace` (exports live execution + page-fault trace JSONL for `M09` Studio!).

### M07 Verification Gate
- **64-Client Multi-Tenant Chaos & Branching Integration Suite:**
  1. 8 concurrent tenants spawning, executing streaming commands, uploading/downloading files, hitting intentional OOM/timeouts, and destroying 200+ sandboxes concurrently—verify 0 cross-tenant leaks, 0 deadlocks, and exact quota enforcement.
  2. **MCTS Branching Proof:** Initialize state `counter = 42; items = ["alpha"]` inside a live stateful session, `fork` into 4 sibling sandboxes (`B1..B4`), mutate `items` differently in each branch, hibernate `B3` to disk (asserting 0 live PIDs while hibernated!), then send a new `exec` to `B3`—verifying transparent auto-wake restores exact `B3` in-memory variables!

---

## MODULE M08 SPECIFICATION: `crates/aegis-bench` & `crates/aegis-tui`

### Scope & Objective
Measure honest, hardware-verified cold-boot latency, `userfaultfd` CoW restore latency, Proportional Set Size (`PSS`) multi-sandbox memory deduplication, and noisy-neighbor isolation—writing real artifacts to `docs/benchmarks/`—paired with an interactive `ratatui` operator console (`aegis-top`).

### Exact Components to Implement
1. **Production Benchmark & PSS Memory Auditor (`crates/aegis-bench`):**
   - Measure across `100` iterations in `--release` mode and write real Markdown + JSON tables into `docs/benchmarks/sandbox_perf.md` and `docs/benchmarks/sandbox_perf.json`:
     1. **Cold Sandbox Spawn-to-Exit Latency (`p50`, `p95`, `p99` ms):** Breakdown by stage (`clone3+idmap`, `cow_rootfs+pivot_root`, `cgroup_setup`, `seccomp_load`, `guest_exec`).
     2. **CoW Snapshot `userfaultfd` Restore Latency (`p50`, `p95`, `p99` ms):** Time from `fork_sandbox` API call until restored process executes its first post-snapshot instruction + per-fault `UFFDIO_COPY` latency (`µs`).
     3. **50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup` Audit):** Spawn 50 live clones of a 64 MB initialized workspace (`3,200 MB` logical total!). Parse `Rss`, `Pss`, `Shared_Clean`, `Shared_Dirty`, and `Private_Dirty` directly from `/proc/<pid>/smaps_rollup` across all 50 sandboxes—proving real kernel CoW memory deduplication ratio (target **> 90% memory savings** on aggregate `Pss` vs naive `50 x 64 MB`!).
     4. **Noisy-Neighbor Tail-Latency Shield Test:** Measure Tenant B's `p99` command latency alone vs while Tenant A simultaneously triggers continuous `fork` bombs, CPU spin loops, and memory OOM kills right next door!

2. **Interactive Kernel Sandbox Cockpit (`crates/aegis-tui` — `aegis-top`):**
   - Built with `ratatui` + `crossterm` connecting to a live `aegisd` daemon OR running `--demo-workload` (spawns live branching AI-agent sandboxes + periodic contained Red-Team attacks so any engineer running `cargo run --release -p aegis-tui -- --demo-workload` sees real kernel fireworks immediately!).
   - 4-Panel Systems View:
     1. **Sandbox Fleet & MCTS Fork Tree:** Shows parent -> forked child hierarchy, state (`Running`, `Frozen`, `Hibernated`, `OomKilled`), PID count, CPU %, and `Private Dirty` vs `Shared CoW` RAM bars.
     2. **Live `userfaultfd` Demand-Paging & PSI Pressure Monitor:** Faults/sec, prefetch hit-rate %, zero-page % savings, and `memory.pressure` / `cpu.pressure` sparklines.
     3. **Seccomp-BPF & Network Firewall Security Feed:** Real-time log of blocked syscalls (`SYS_ptrace`, `SYS_io_uring_setup`), SSRF `169.254.169.254` drops, and `openat2` symlink traps.
     4. **Host Leak & Health Footer:** Open FDs, active mounts, warm-pool hit rate, and `p50`/`p99` restore ms.
   - Include headless `ratatui::backend::TestBackend` (`120x40`) snapshot & keypress tests verifying clean rendering!

### M08 Verification Gate
- `aegis-bench --release` completes with 0 leaked FDs/mounts/processes and writes verified real telemetry to `docs/benchmarks/sandbox_perf.md`.
- `aegis-tui` headless rendering & demo-loop tests pass 100%.

---

## MODULE M09 SPECIFICATION: `crates/aegis-wasm`, `studio/` & Final Repository Proof

### Scope & Objective
Compile the pure-Rust `cBPF` Seccomp Compiler/VM, `.asnap` Snapshot Inspector, `userfaultfd` CoW Virtual Page-Table Simulator, and Kernel Trace Replayer to `wasm32-unknown-unknown`, build a visually striking **AegisBox Kernel & CoW Snapshot Studio** (`studio/`—deployable as a static Vercel/GitHub Pages web app on ANY OS!), and lock down 100% reproducible verification via `Makefile` + `Dockerfile.linux-verify`.

### Exact Components to Implement
1. **Cross-Platform WebAssembly Kernel Engine (`crates/aegis-wasm`):**
   - Must compile cleanly on `wasm32-unknown-unknown` (sharing portable `cBPF` compiler/VM, `.asnap` header/index parser, CIDR/DNS SSRF firewall evaluator, and CoW Page-Table engine via clean `#[cfg(target_os = "linux")]` separation—zero Linux `libc` symbols leaked into `aegis-wasm`!).
   - Export `#[wasm_bindgen]` `AegisWasmStudio`:
     - `compile_and_trace_seccomp(policy_json: &str, arch: &str, syscall_nr: u32, args: &[u64]) -> JsValue`: compiles the real binary-search `cBPF` program, returns disassembled `sock_filter` instructions, jump-tree DAG nodes, and exact instruction-by-instruction trace (`A` accumulator register, jump taken, final `ALLOW` / `ERRNO` / `KILL_PROCESS` verdict!).
     - `simulate_cow_branch_tree(scenario: &str, step: u32) -> JsValue` & `replay_kernel_trace(trace_jsonl: &str) -> JsValue`: drives a 4,096-cell Virtual Memory Page Grid across a multi-branch AI Agent MCTS tree (`S0 -> Branch A, Branch B, Branch C`), computing exact Shared CoW Pages, `UFFDIO_COPY` Demand Faults, Sequential Prefetch Hits, `UFFDIO_ZEROPAGE` skips, and `UFFDIO_WRITEPROTECT` Dirty CoW Splits—seeded with real captured traces exported from `M06`, `M07`, and `M08`!
     - `evaluate_egress_packet(policy_json: &str, domain: &str, resolved_ip: &str, port: u16) -> JsValue`: tests SSRF/IMDS/DNS-rebinding rules live in the browser!

2. **Interactive Web Kernel Studio (`studio/` — TypeScript + Vite + High-Density Systems UI):**
   - Dark low-level kernel engineering workbench featuring 3 interactive views:
     1. **CoW Memory Page-Grid & MCTS Branching Visualizer (HTML5 60 FPS Canvas):**
        - Left: Interactive MCTS AI-Agent Sandbox Tree (click **"Fork Sandbox Branch"**, **"Mutate 128 KB Heap"**, **"Hibernate Idle Branch"**, or **"Wake via `userfaultfd`"**!).
        - Right: High-density 64x64 (4,096 pages = 16 MB zoomed window) real-time **Virtual Memory Page Matrix** color-coded by kernel PTE state (`Unmapped`, `ZeroPage`, `Shared Snapshot CoW`, `UFFD Faulting`, `Prefetched`, `Private Dirty Copy`), alongside live `Logical RAM vs Physical Host PSS` deduplication meter!
     2. **Seccomp-BPF Binary-Search Disassembler & Live Exploit Stepper:**
        - Select any of the **40+ Red-Team Exploits** (`CVE-2019-5736`, `io_uring_setup`, `x32 ABI bit bypass`, `TIOCSTI`, `socket(AF_NETLINK)`) and watch the highlighted binary-search jump path through the compiled `cBPF` bytecode down to `SECCOMP_RET_KILL_PROCESS`!
     3. **Red-Team Attestation & Real Kernel Benchmark Explorer:**
        - Renders the verified `M06` Red-Team Containment Matrix and `M08` Cold-Boot vs `userfaultfd` Restore & 50-Sandbox `PSS` curves loaded directly from real telemetry JSON artifacts!
   - Include Vitest / Playwright headless verification testing the compiled WASM bundle and all 3 Studio tabs.

3. **Universal Reproducibility Proof Suite (`Dockerfile.linux-verify`, `Makefile`, `.github/workflows/ci.yml`, `ARCHITECTURE.md`, `README.md`):**
   - `Dockerfile.linux-verify`: Clean multi-stage Debian/Ubuntu + Rust + Node/Vite container image so developers on Windows PowerShell, macOS, or Linux can run `docker build -f Dockerfile.linux-verify -t aegis-verify . && docker run --rm --privileged aegis-verify make verify-all` to test 100% of privileged AND rootless kernel paths (`cgroups v2`, `overlayfs`, `pivot_root`, `userfaultfd`, `veth` Netlink, and all 40+ Red-Team exploits)!
   - Root `Makefile` targets (all must exit `0`):
     - `make check`: `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings`
     - `make test`: full workspace unit & integration tests with `KernelLeakGuard` active
     - `make redteam`: executes all 40+ `aegis-adversary` breakout/DoS payloads + 100k syscall fuzzer and generates `docs/security/redteam_report.md`
     - `make bench`: runs `aegis-bench --release` and updates `docs/benchmarks/sandbox_perf.md`
     - `make wasm-studio`: compiles `aegis-wasm` (`wasm32-unknown-unknown`), builds `studio/` static production bundle (ready for instant Vercel/Pages deploy!), and runs headless Studio tests
     - `make verify-all`: runs `check` -> `test` -> `redteam` -> `bench` -> `wasm-studio` end-to-end!
     - `make docker-verify`: runs `make verify-all` inside `Dockerfile.linux-verify`!
   - Write Principal-level `README.md` and `ARCHITECTURE.md` with ASCII diagrams of:
     - `clone3` + Sealed `memfd` (`CVE-2019-5736`) + `pivot_root(".", ".")` + `openat2(RESOLVE_IN_ROOT)` defense layers
     - Binary-search `cBPF` Seccomp dispatch tree layout
     - `.asnap` sparse format + `userfaultfd` (`UFFDIO_COPY` / `UFFDIO_ZEROPAGE` / `UFFDIO_WRITEPROTECT`) MCTS branching lifecycle
     - Real benchmark & PSS deduplication tables pulled strictly from `docs/benchmarks/sandbox_perf.md` and `docs/security/redteam_report.md`.

### Final M09 Completion Gate
Execute `make verify-all` (directly on Linux/WSL2 or via `make docker-verify`) and confirm 100% pass rate across linting, `KernelLeakGuard` unit/integration suites, 40/40 Red-Team exploit containment, 100k syscall fuzzer, release kernel benchmarks, headless `aegis-top` TUI, and static `studio/` WASM build. Verify `grep -rn "todo!\|unimplemented!" crates/` returns zero matches.
