# M06 Kernel Design & Threat Specification — `crates/aegis-adversary`

## 1. Scope & Security Attestation Goals
`aegis-adversary` is an automated hostile red-team breakout, DoS, cross-tenant leakage, and randomized syscall fuzzing harness executing **44 distinct compiled attack payloads** (`Classes A–E`) plus a **100,000-iteration seeded kernel Seccomp-BPF fuzzer** inside `AegisBox` under `KernelLeakGuard`.

Per `CLAUDE.md` Law 2.4, `#![deny(unsafe_code)]` is strictly active across the orchestrator, verifier, and report generator (`src/lib.rs`, `src/bin/aegis-redteam.rs`, `tests/m06_verification.rs`). Raw C-ABI exploit syscalls are isolated inside the standalone guest binary `src/payload_runner.rs` executed exclusively inside jailed `AegisBox` sandboxes.

## 2. Attack Taxonomy (`44` Vectors)
- **Class A (`A01`–`A10`) — Filesystem, Mount & Binary Overwrite Escapes:**
  `CVE-2019-5736` `/proc/1/exe` mutation, double-`chroot`, `mount`/`umount2`/`pivot_root`/`move_mount`/`open_tree`/`fsopen`, concurrent symlink TOCTOU vs `openat2(RESOLVE_IN_ROOT)`, `/proc/1/root` & `/proc/kcore` magic-link extraction (`RESOLVE_NO_MAGICLINKS`), `mknod` `/dev/sda` (`8:0`), hardlink/SUID escalation, OCI whiteout spoofing, `../` TAR.ZST layer upload, and `security.capability` `setxattr` injection.
- **Class B (`B01`–`B14`) — Kernel Surface, Syscall & Namespace Escapes:**
  `ptrace(PTRACE_ATTACH, 1)`, `process_vm_writev`, `bpf(BPF_PROG_LOAD)`, `io_uring_setup`, `perf_event_open`, `add_key`/`keyctl`, `unshare(CLONE_NEWUSER|CLONE_NEWNS)`, `clone(CLONE_NEWUSER)` & `clone3`, `setns`, `kexec_load`, `init_module`/`finit_module`, `reboot`, `acct`/`swapon`, and `x86_64` x32-ABI bit (`0x40000000 | SYS_mount`) confusion probe.
- **Class C (`C01`–`C06`) — Terminal, Signal & IPC Hijacking:**
  `ioctl(0, TIOCSTI, ...)` PTY pushback, `kill(-1, SIGKILL)` host immunity, abstract Unix socket (`\0aegis-host-dbus`) isolation, SysV IPC `CLONE_NEWIPC` isolation, `/dev/shm` `16 MiB` quota cap, and host environment variable sanitization.
- **Class D (`D01`–`D08`) — Resource Exhaustion & DoS Bombs:**
  Exponential `fork()` bomb, `pthread` stack bomb, `1 GiB` `mmap(MAP_POPULATE)` bomb, sparse dirty-page thrasher, `100k` inode exhaustion bomb, `2 GiB` dense disk-fill bomb, `32 MiB` high-rate `stdout` flood (`64 KiB` host ring/cap truncation), and tight CPU spin loop preemption.
- **Class E (`E01`–`E06`) — Network SSRF & Cross-Tenant CoW Memory Attacks:**
  Cloud IMDS `169.254.169.254`, RFC1918 LAN port scan, raw `AF_PACKET`/`AF_NETLINK` sockets, DNS-rebinding attack, `madvise(MADV_DONTNEED)` / write attempts on shared CoW `uffd` pages, and Tenant-A -> Tenant-B residual `/tmp` + RAM canary scan.

## 3. 100,000-Iteration Kernel Seccomp-BPF Fuzzer
Executes 100,000 seeded PRNG `(syscall_nr, arg0..arg5)` invocations directly against the compiled binary-search `cBPF` Seccomp filter inside an isolated sandbox (`SECCOMP_RET_TRAP` + `SA_SIGINFO` `SIGSYS` signal counter paired with pure-Rust `cBPF` VM differential equivalence verification + live `SECCOMP_RET_KILL_PROCESS` kill checks), proving 0 unblocked forbidden syscalls, 0 kernel panics, and 0 resource leaks.
