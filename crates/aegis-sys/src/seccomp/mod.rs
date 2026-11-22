//! From-scratch Classic BPF (`cBPF`) Seccomp bytecode compiler, syscall registry, and pure-Rust VM.

pub mod bpf;
pub mod compiler;
pub mod syscalls;
pub mod vm;

pub use bpf::{
    SeccompAction, SeccompArch, SeccompData, SockFilter, SockFprog, AUDIT_ARCH_AARCH64,
    AUDIT_ARCH_X86_64, BPF_MAXINSNS, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRAP,
    X32_SYSCALL_BIT,
};
pub use compiler::{
    compile_seccomp_policy, ArgClause, ArgCmpOp, BpfTreeNodeMeta, CompiledSeccompProgram,
    SeccompPolicy, SyscallRule,
};
pub use syscalls::{
    default_sandbox_policy, syscall_name, syscall_number_by_name, AF_INET6_U32, AF_INET_U32,
    AF_UNIX_U32, ENOSYS_U16, EPERM_U16, FORBIDDEN_CLONE_NS_MASK, TIOCSTI_CMD, X86_64_SYSCALL_TABLE,
};
pub use vm::{
    evaluate_program, execute_and_trace, validate_program, TraceStep, ValidationSummary,
    VmExecutionTrace,
};
