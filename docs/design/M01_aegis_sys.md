# M01 Kernel Design & Threat Specification — `crates/aegis-sys`

## 1. Scope & Security Objectives
`aegis-sys` provides the foundational syscall, namespace, sealed `memfd` PID-1 init execution, file-descriptor lifetime enforcement, and Classic BPF (`cBPF`) Seccomp bytecode compilation layer for `AegisBox`.

All higher-level crates (`aegis-daemon`, `aegis-adversary`, `aegis-bench`, `aegis-tui`, `aegis-wasm`) enforce `#![deny(unsafe_code)]`; raw kernel FFI boundaries are quarantined inside `aegis-sys` (and `mmap`/`uffdio` memory operations in `aegis-uffd`).

## 2. Exact Kernel Syscalls & Binary Struct Layouts

### 2.1 `SYS_clone3` (x86_64: `435`, aarch64: `435`)
```rust
#[repr(C, align(8))]
pub struct CloneArgs {
    pub flags: u64,        // CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | [CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_INTO_CGROUP]
    pub pidfd: u64,        // &mut RawFd as u64 — atomic race-free PidFd creation
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,  // SIGCHLD (17)
    pub stack: u64,        // 0 (copy-on-write parent stack until immediate execveat)
    pub stack_size: u64,   // 0
    pub tls: u64,          // 0
    pub set_tid: u64,      // 0
    pub set_tid_size: u64, // 0
    pub cgroup: u64,       // RawFd of target cgroup v2 directory when CLONE_INTO_CGROUP (0x200000000) is set
}
// sizeof(CloneArgs) == 88 bytes (CLONE_ARGS_SIZE_VER2)
```

### 2.2 `SYS_openat2` (x86_64: `437`, aarch64: `437`)
```rust
#[repr(C)]
pub struct OpenHow {
    pub flags: u64,   // O_RDONLY | O_WRONLY | O_CREAT | O_CLOEXEC | ...
    pub mode: u64,    // 0o600 / 0o755 only when O_CREAT / O_TMPFILE set; 0 otherwise
    pub resolve: u64, // RESOLVE_IN_ROOT (0x10) | RESOLVE_NO_MAGICLINKS (0x02)
}
// sizeof(OpenHow) == 24 bytes
```

### 2.3 Seccomp Classic BPF (`cBPF`) Binary Layout
```rust
#[repr(C)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
} // 8 bytes

#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

#[repr(C)]
pub struct SeccompData {
    pub nr: i32,                  // offset 0
    pub arch: u32,                // offset 4 (AUDIT_ARCH_X86_64 = 0xC000003E, AUDIT_ARCH_AARCH64 = 0xC00000B7)
    pub instruction_pointer: u64, // offset 8
    pub args: [u64; 6],           // offset 16..64 (lo32 @ 16 + 8*i, hi32 @ 20 + 8*i on little-endian)
} // 64 bytes
```

## 3. Async-Signal-Safety & `CVE-2019-5736` Sealed `memfd` Protocol

### 3.1 Threat: `CVE-2019-5736` (`/proc/self/exe` Host Binary Overwrite)
If an init trampoline executes directly from an on-disk host binary, a compromised process inside the container can open `/proc/1/exe` or `/proc/self/fd/<N>` and attempt to overwrite the host executable once the descriptor closes.

**Defense:**
1. `crates/aegis-sys/build.rs` compiles `src/init_stub.rs` into a stripped, self-contained ELF executable embedded via `include_bytes!`.
2. Before `clone3`, the parent creates an anonymous file via `memfd_create("aegis-init", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, writes the ELF image, and seals the inode permanently via:
   `fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)`.
3. Even root inside the sandbox opening `/proc/1/exe` with `O_WRONLY` or `O_RDWR` is deterministically rejected by the Linux VFS (`EPERM` / `ETXTBSY`) at the inode seal layer.

### 3.2 Threat: Multi-Threaded Post-`clone3` `malloc` Deadlock
In a multi-threaded `tokio` daemon (`64` concurrent clients), another thread may hold glibc's arena mutex at the instant `SYS_clone3` clones the calling thread. Calling `Box::new`, `Vec::push`, `format!`, or `Mutex::lock` in the child prior to `execveat` would deadlock permanently.

**Defense:**
1. The parent serializes `InitWireConfig` into a second sealed `memfd` (`aegis-init-cfg`) and prepares static `argv`/`envp` C-arrays **prior** to `SYS_clone3`.
2. Between `SYS_clone3` and `SYS_execveat(init_memfd, "", argv, envp, AT_EMPTY_PATH)`, the child executes **strictly async-signal-safe raw syscalls only**:
   - Closes parent pipe ends.
   - Blocks on a 1-byte `read()` from `sync_pipe_rx` while the parent writes `/proc/<pid>/setgroups` (`"deny"`), `/proc/<pid>/uid_map`, `/proc/<pid>/gid_map`, and optional network/cgroup setup.
   - Maps `cfg_memfd`, `status_pipe_tx`, and `ctrl_pipe_rx` to deterministic low descriptors (`dup2`) and invokes `SYS_execveat` with `AT_EMPTY_PATH`.
   - Any pre-exec failure writes a stack-allocated `[u8; 16]` error frame to `status_pipe_tx` and calls `libc::_exit(127)`.
3. Once inside `aegis-init` (PID 1 in a fresh single-threaded address space), full mount namespace setup, `pivot_root`, `/proc` mount, capability zeroing (`CapEff = 0`), `setsid()`, Seccomp-BPF installation, signal forwarding, and `waitpid(-1, ...)` orphan reaping execute safely with zero allocator contention.

## 4. Balanced $O(\log_2 N)$ Binary-Search `cBPF` Seccomp Compiler
Instead of a linear $O(N)$ `JEQ` chain (~300 instructions per syscall), `seccomp::compiler` emits:
1. **Header (4–6 insns):** Validates `seccomp_data.arch == expected_arch` (`KILL_PROCESS` on mismatch) and rejects `nr >= 0x40000000` (`__X32_SYSCALL_BIT`) on `x86_64` (`KILL_PROCESS`), preventing 32-bit `int 0x80` and x32 ABI syscall-number confusion.
2. **Contiguous Range Coalescing + Balanced Binary Search DAG:** Unconditional rules with identical actions are merged into sorted disjoint intervals `[lo..=hi]`, while rules carrying `ArgPredicate` chains form dedicated leaves. Internal nodes split at the median via `BPF_JMP | BPF_JGE | BPF_K`, keeping `syscall_nr` in accumulator `A` without reloading `seccomp_data.nr`.
3. **Bottom-Up Emission & Long-Jump Trampolines:** Instructions are emitted from sinks (`RET`) toward the root; whenever a branch offset exceeds `u8::MAX` (`255`), an adjacent `BPF_JMP | BPF_JA` 32-bit relative jump trampoline is inserted automatically.
4. **Worst-Case Complexity:** Across 350+ syscalls, every evaluation completes in **$\le 16$ instructions** (`< 18` gate).
