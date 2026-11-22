//! Syscall tables (`x86_64` & `aarch64`) and the hardened default `AegisBox` Seccomp policy.

use crate::seccomp::bpf::{SeccompAction, SeccompArch};
use crate::seccomp::compiler::{ArgClause, ArgCmpOp, SeccompPolicy, SyscallRule};

pub const EPERM_U16: u16 = 1;
pub const ENOSYS_U16: u16 = 38;

pub const AF_UNIX_U32: u32 = 1;
pub const AF_INET_U32: u32 = 2;
pub const AF_INET6_U32: u32 = 10;
pub const TIOCSTI_CMD: u32 = 0x5412;

/// Bitmask of all Linux namespace creation flags forbidden inside untrusted guests:
/// `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`.
pub const FORBIDDEN_CLONE_NS_MASK: u64 = 0x7E02_0000;

/// Canonical `x86_64` syscall name table used by policy builders, Red-Team harnesses, and WASM Studio.
pub const X86_64_SYSCALL_TABLE: &[(u32, &str)] = &[
    (0, "read"),
    (1, "write"),
    (2, "open"),
    (3, "close"),
    (4, "stat"),
    (5, "fstat"),
    (6, "lstat"),
    (7, "poll"),
    (8, "lseek"),
    (9, "mmap"),
    (10, "mprotect"),
    (11, "munmap"),
    (12, "brk"),
    (13, "rt_sigaction"),
    (14, "rt_sigprocmask"),
    (15, "rt_sigreturn"),
    (16, "ioctl"),
    (17, "pread64"),
    (18, "pwrite64"),
    (19, "readv"),
    (20, "writev"),
    (21, "access"),
    (22, "pipe"),
    (23, "select"),
    (24, "sched_yield"),
    (25, "mremap"),
    (26, "msync"),
    (27, "mincore"),
    (28, "madvise"),
    (29, "shmget"),
    (30, "shmat"),
    (31, "shmctl"),
    (32, "dup"),
    (33, "dup2"),
    (35, "nanosleep"),
    (39, "getpid"),
    (40, "sendfile"),
    (41, "socket"),
    (42, "connect"),
    (43, "accept"),
    (44, "sendto"),
    (45, "recvfrom"),
    (46, "sendmsg"),
    (47, "recvmsg"),
    (48, "shutdown"),
    (49, "bind"),
    (50, "listen"),
    (51, "getsockname"),
    (52, "getpeername"),
    (53, "socketpair"),
    (54, "setsockopt"),
    (55, "getsockopt"),
    (56, "clone"),
    (57, "fork"),
    (58, "vfork"),
    (59, "execve"),
    (60, "exit"),
    (61, "wait4"),
    (62, "kill"),
    (63, "uname"),
    (64, "semget"),
    (68, "msgget"),
    (72, "fcntl"),
    (79, "getcwd"),
    (80, "chdir"),
    (82, "rename"),
    (83, "mkdir"),
    (84, "rmdir"),
    (87, "unlink"),
    (88, "symlink"),
    (89, "readlink"),
    (90, "chmod"),
    (96, "gettimeofday"),
    (97, "getrlimit"),
    (99, "sysinfo"),
    (101, "ptrace"),
    (102, "getuid"),
    (104, "getgid"),
    (107, "geteuid"),
    (108, "getegid"),
    (110, "getppid"),
    (112, "setsid"),
    (125, "capget"),
    (126, "capset"),
    (131, "sigaltstack"),
    (133, "mknod"),
    (155, "pivot_root"),
    (157, "prctl"),
    (158, "arch_prctl"),
    (161, "chroot"),
    (163, "acct"),
    (165, "mount"),
    (166, "umount2"),
    (167, "swapon"),
    (168, "swapoff"),
    (169, "reboot"),
    (175, "init_module"),
    (176, "delete_module"),
    (186, "gettid"),
    (188, "setxattr"),
    (189, "lsetxattr"),
    (190, "fsetxattr"),
    (202, "futex"),
    (217, "getdents64"),
    (218, "set_tid_address"),
    (228, "clock_gettime"),
    (230, "clock_nanosleep"),
    (231, "exit_group"),
    (232, "epoll_wait"),
    (233, "epoll_ctl"),
    (234, "tgkill"),
    (246, "kexec_load"),
    (247, "waitid"),
    (248, "add_key"),
    (249, "request_key"),
    (250, "keyctl"),
    (257, "openat"),
    (258, "mkdirat"),
    (259, "mknodat"),
    (262, "newfstatat"),
    (263, "unlinkat"),
    (267, "readlinkat"),
    (272, "unshare"),
    (273, "set_robust_list"),
    (281, "epoll_pwait"),
    (288, "accept4"),
    (290, "eventfd2"),
    (291, "epoll_create1"),
    (292, "dup3"),
    (293, "pipe2"),
    (298, "perf_event_open"),
    (302, "prlimit64"),
    (308, "setns"),
    (310, "process_vm_readv"),
    (311, "process_vm_writev"),
    (313, "finit_module"),
    (317, "seccomp"),
    (318, "getrandom"),
    (319, "memfd_create"),
    (320, "kexec_file_load"),
    (321, "bpf"),
    (322, "execveat"),
    (323, "userfaultfd"),
    (332, "statx"),
    (334, "rseq"),
    (425, "io_uring_setup"),
    (426, "io_uring_enter"),
    (427, "io_uring_register"),
    (428, "open_tree"),
    (429, "move_mount"),
    (430, "fsopen"),
    (431, "fsconfig"),
    (432, "fsmount"),
    (433, "fspick"),
    (434, "pidfd_open"),
    (435, "clone3"),
    (436, "close_range"),
    (437, "openat2"),
    (439, "faccessat2"),
    (441, "epoll_pwait2"),
];

pub fn syscall_name(arch: SeccompArch, nr: u32) -> &'static str {
    if arch == SeccompArch::X86_64 {
        for &(table_nr, name) in X86_64_SYSCALL_TABLE {
            if table_nr == nr {
                return name;
            }
        }
    }
    "unknown_syscall"
}

pub fn syscall_number_by_name(arch: SeccompArch, name: &str) -> Option<u32> {
    if arch == SeccompArch::X86_64 {
        for &(nr, entry_name) in X86_64_SYSCALL_TABLE {
            if entry_name == name {
                return Some(nr);
            }
        }
    }
    None
}

/// Constructs the production `AegisBox` default-deny (`SECCOMP_RET_KILL_PROCESS`) Seccomp policy.
pub fn default_sandbox_policy(arch: SeccompArch) -> SeccompPolicy {
    match arch {
        SeccompArch::X86_64 => build_x86_64_sandbox_policy(),
        SeccompArch::Aarch64 => build_aarch64_sandbox_policy(),
    }
}

fn build_x86_64_sandbox_policy() -> SeccompPolicy {
    let mut p = SeccompPolicy::new(SeccompArch::X86_64, SeccompAction::KillProcess);

    // Safe compute, file-system (within pivot_root), memory, futex, signal, and process primitives.
    let allowed: &[u32] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, // read..rt_sigreturn
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, // pread64..madvise
        32, 33, 34, 35, 36, 37, 38, 39, 40, // dup..sendfile
        42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 54,
        55, // connect..getsockopt (41=socket & 53=socketpair predicated below!)
        57, 58, 59, 60, 61, 62, 63, // fork..uname (56=clone predicated below!)
        72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94,
        95, 96, 97, 98, 99, 100, // fcntl..times
        102, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 117, 118, 119, 120, 121,
        124, 125, 127, 128, 129, 130, 131, 132, 137, 138, 140, 141, 142, 143, 144, 145, 146, 147,
        157, 158, // prctl, arch_prctl
        186, // gettid
        191, 192, 193, 194, 195, 196, // getxattr..flistxattr (read-only xattr queries)
        200, 201, 202, 203, 204, 213, 217, 218, 221, 222, 223, 224, 225, 226, 228, 229, 230, 231,
        232, 233, 234, 235, 247, // tkill..waitid
        257, 258, 260, 261, 262, 263, 264, 265, 266, 267, 268, 269, 270, 271, 273, 274, 275, 276,
        277, 280, 281, 282, 283, 284, 285, 286, 287, 288, 289, 290, 291, 292, 293, 295, 296, 297,
        299, 302, 307, 316, 318, 319, 322, 326, 327, 328, 332, 334, // openat..rseq
        436, 437, 439, 441, 449, 451, 452, // close_range..fchmodat2
    ];
    p.allow_many(allowed);

    // Argument Predicate 1: `ioctl(fd, cmd, ...)` — block `TIOCSTI (0x5412)` PTY keystroke injection!
    p.add_rule(SyscallRule::conditional(
        16,
        vec![ArgClause::single(
            1,
            ArgCmpOp::Eq32(TIOCSTI_CMD),
            SeccompAction::Errno(EPERM_U16),
        )],
        SeccompAction::Allow,
    ));

    // Argument Predicate 2: `socket(domain, ...)` — allow ONLY `AF_UNIX`, `AF_INET`, `AF_INET6`;
    // reject `AF_NETLINK (16)`, `AF_PACKET (17)`, `AF_VSOCK (40)`, etc. with `EPERM`!
    p.add_rule(SyscallRule::conditional(
        41,
        vec![
            ArgClause::single(0, ArgCmpOp::Eq32(AF_UNIX_U32), SeccompAction::Allow),
            ArgClause::single(0, ArgCmpOp::Eq32(AF_INET_U32), SeccompAction::Allow),
            ArgClause::single(0, ArgCmpOp::Eq32(AF_INET6_U32), SeccompAction::Allow),
        ],
        SeccompAction::Errno(EPERM_U16),
    ));

    // Argument Predicate 3: `socketpair(domain, ...)` — allow `AF_UNIX` only.
    p.add_rule(SyscallRule::conditional(
        53,
        vec![ArgClause::single(
            0,
            ArgCmpOp::Eq32(AF_UNIX_U32),
            SeccompAction::Allow,
        )],
        SeccompAction::Errno(EPERM_U16),
    ));

    // Argument Predicate 4: `clone(flags, ...)` — block any nested namespace creation (`CLONE_NEW*`)!
    p.add_rule(SyscallRule::conditional(
        56,
        vec![ArgClause::single(
            0,
            ArgCmpOp::AnyBitSet(FORBIDDEN_CLONE_NS_MASK),
            SeccompAction::Errno(EPERM_U16),
        )],
        SeccompAction::Allow,
    ));

    // `clone3` -> return `ENOSYS (38)` so glibc `pthread_create` transparently falls back to `clone()`,
    // preventing pointer-indirection namespace bypasses via `struct clone_args*`!
    p.add_rule(SyscallRule::action(435, SeccompAction::Errno(ENOSYS_U16)));

    // Explicitly return `EPERM` for `setxattr`/`lsetxattr`/`fsetxattr` (`security.capability` block)
    // and `unshare` (while all other dangerous syscalls like `ptrace`, `kexec_load`, `bpf`, `io_uring_setup`,
    // `mount`, `chroot`, `mknod`, `setns`, `perf_event_open`, `keyctl` hit `KillProcess`!).
    for nr in [188, 189, 190] {
        p.add_rule(SyscallRule::action(nr, SeccompAction::Errno(EPERM_U16)));
    }

    p
}

fn build_aarch64_sandbox_policy() -> SeccompPolicy {
    let mut p = SeccompPolicy::new(SeccompArch::Aarch64, SeccompAction::KillProcess);
    let allowed: &[u32] = &[
        17, 19, 20, 21, 22, 23, 24, 25, 29, 34, 35, 43, 44, 46, 47, 48, 49, 50, 51, 52, 53, 56, 57,
        59, 61, 62, 63, 64, 65, 66, 67, 68, 71, 72, 73, 78, 79, 80, 93, 94, 95, 96, 98, 99, 101,
        113, 114, 115, 124, 129, 130, 131, 132, 134, 135, 139, 144, 146, 153, 155, 157, 160, 165,
        167, 169, 172, 173, 174, 175, 176, 177, 178, 179, 200, 201, 202, 203, 204, 205, 206, 207,
        208, 209, 210, 211, 214, 215, 221, 222, 226, 233, 242, 260, 261, 276, 278, 279, 281, 291,
        293, 436, 437, 439, 441,
    ];
    p.allow_many(allowed);
    // `ioctl` (29 on aarch64)
    p.add_rule(SyscallRule::conditional(
        29,
        vec![ArgClause::single(
            1,
            ArgCmpOp::Eq32(TIOCSTI_CMD),
            SeccompAction::Errno(EPERM_U16),
        )],
        SeccompAction::Allow,
    ));
    // `socket` (198 on aarch64)
    p.add_rule(SyscallRule::conditional(
        198,
        vec![
            ArgClause::single(0, ArgCmpOp::Eq32(AF_UNIX_U32), SeccompAction::Allow),
            ArgClause::single(0, ArgCmpOp::Eq32(AF_INET_U32), SeccompAction::Allow),
            ArgClause::single(0, ArgCmpOp::Eq32(AF_INET6_U32), SeccompAction::Allow),
        ],
        SeccompAction::Errno(EPERM_U16),
    ));
    // `socketpair` (199 on aarch64)
    p.add_rule(SyscallRule::conditional(
        199,
        vec![ArgClause::single(
            0,
            ArgCmpOp::Eq32(AF_UNIX_U32),
            SeccompAction::Allow,
        )],
        SeccompAction::Errno(EPERM_U16),
    ));
    // `clone` (220 on aarch64)
    p.add_rule(SyscallRule::conditional(
        220,
        vec![ArgClause::single(
            0,
            ArgCmpOp::AnyBitSet(FORBIDDEN_CLONE_NS_MASK),
            SeccompAction::Errno(EPERM_U16),
        )],
        SeccompAction::Allow,
    ));
    p.add_rule(SyscallRule::action(435, SeccompAction::Errno(ENOSYS_U16)));
    p
}
