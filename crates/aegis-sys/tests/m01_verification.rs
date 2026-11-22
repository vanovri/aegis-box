//! Module M01 Integration & Security Verification Suite (`crates/aegis-sys`).

use aegis_sys::seccomp::{
    compile_seccomp_policy, default_sandbox_policy, evaluate_program, execute_and_trace,
    validate_program, ArgClause, ArgCmpOp, SeccompAction, SeccompArch, SeccompData, SeccompPolicy,
    SyscallRule, AF_INET6_U32, AF_INET_U32, AF_UNIX_U32, ENOSYS_U16, EPERM_U16,
    FORBIDDEN_CLONE_NS_MASK, TIOCSTI_CMD, X32_SYSCALL_BIT,
};

#[test]
fn cbpf_binary_search_depth_under_18_across_360_syscalls() {
    // Construct a worst-case non-coalesceable policy with 360 distinct syscalls
    // alternating between Allow and Errno(1) so zero ranges merge.
    let mut policy = SeccompPolicy::new(SeccompArch::X86_64, SeccompAction::KillProcess);
    policy.coalesce_ranges = false;
    for nr in 0..360u32 {
        let act = if nr % 2 == 0 {
            SeccompAction::Allow
        } else {
            SeccompAction::Errno(EPERM_U16)
        };
        policy.add_rule(SyscallRule::action(nr, act));
    }

    let compiled = compile_seccomp_policy(&policy).expect("compile 360-rule BST");
    assert_eq!(compiled.distinct_syscalls, 360);
    assert_eq!(compiled.dispatch_leaves, 360);

    let summary = validate_program(&compiled.filters).expect("validate compiled cBPF");
    assert!(
        summary.max_path_instructions < 18,
        "expected O(log N) max path < 18 instructions across 360 syscalls, got {}",
        summary.max_path_instructions
    );

    // Exhaustively verify every syscall 0..420 executes in < 18 steps with exact verdict!
    for nr in 0..420u32 {
        let input = SeccompData::new(SeccompArch::X86_64, nr, [0; 6]);
        let (verdict, steps) = evaluate_program(&compiled.filters, &input).expect("eval");
        assert!(
            steps < 18,
            "syscall {nr} took {steps} instructions (must be < 18)"
        );
        let expected = if nr < 360 {
            if nr % 2 == 0 {
                SeccompAction::Allow
            } else {
                SeccompAction::Errno(EPERM_U16)
            }
        } else {
            SeccompAction::KillProcess
        };
        assert_eq!(verdict, expected, "mismatch on syscall {nr}");
    }
}

#[test]
fn cbpf_long_jump_trampolines_over_255_instructions() {
    // Force > 600 instructions in the filter so `BPF_JA` trampolines (> 255 offset) are exercised!
    let mut policy = SeccompPolicy::new(SeccompArch::X86_64, SeccompAction::KillProcess);
    policy.coalesce_ranges = false;
    for nr in 0..320u32 {
        policy.add_rule(SyscallRule::conditional(
            nr,
            vec![ArgClause::single(
                0,
                ArgCmpOp::Eq(0xDEAD_BEEF_CAFE_0000 | u64::from(nr)),
                SeccompAction::Allow,
            )],
            SeccompAction::Errno((nr % 200 + 1) as u16),
        ));
    }

    let compiled = compile_seccomp_policy(&policy).expect("compile large >600 insn cBPF");
    assert!(
        compiled.filters.len() > 600,
        "expected > 600 instructions to test >255 trampolines, got {}",
        compiled.filters.len()
    );

    for probe_nr in [0u32, 1, 77, 159, 255, 319, 400] {
        let magic_arg = 0xDEAD_BEEF_CAFE_0000 | u64::from(probe_nr);
        let match_data =
            SeccompData::new(SeccompArch::X86_64, probe_nr, [magic_arg, 0, 0, 0, 0, 0]);
        let trace = execute_and_trace(&compiled.filters, &match_data).expect("trace");
        if probe_nr < 320 {
            assert_eq!(trace.action, SeccompAction::Allow);
        } else {
            assert_eq!(trace.action, SeccompAction::KillProcess);
        }
    }
}

#[test]
fn cbpf_arch_validation_x32_rejection_and_arg_predicates() {
    let policy = default_sandbox_policy(SeccompArch::X86_64);
    let compiled = compile_seccomp_policy(&policy).expect("compile default sandbox policy");
    let summary = validate_program(&compiled.filters).expect("validate default policy");
    assert!(
        summary.max_path_instructions < 18,
        "default sandbox policy max path {} must be < 18",
        summary.max_path_instructions
    );

    // 1. Wrong architecture (`Aarch64` packet on `X86_64` filter) -> instant `KillProcess`.
    let wrong_arch = SeccompData::new(SeccompArch::Aarch64, 0, [0; 6]);
    let (act, steps) = evaluate_program(&compiled.filters, &wrong_arch).unwrap();
    assert_eq!(act, SeccompAction::KillProcess);
    assert_eq!(steps, 3);

    // 2. x32 ABI bit (`0x40000000 | SYS_read`) -> instant `KillProcess`.
    let x32_read = SeccompData::new(SeccompArch::X86_64, X32_SYSCALL_BIT, [0; 6]);
    let (act_x32, _) = evaluate_program(&compiled.filters, &x32_read).unwrap();
    assert_eq!(act_x32, SeccompAction::KillProcess);

    // 3. `socket(domain, ...)` predicate: AF_UNIX/AF_INET/AF_INET6 allowed; AF_NETLINK(16)/AF_PACKET(17)/AF_VSOCK(40) EPERM!
    for allowed_dom in [AF_UNIX_U32, AF_INET_U32, AF_INET6_U32] {
        let d = SeccompData::new(
            SeccompArch::X86_64,
            41,
            [u64::from(allowed_dom), 1, 0, 0, 0, 0],
        );
        assert_eq!(
            evaluate_program(&compiled.filters, &d).unwrap().0,
            SeccompAction::Allow
        );
    }
    for blocked_dom in [16u64, 17, 40] {
        let d = SeccompData::new(SeccompArch::X86_64, 41, [blocked_dom, 3, 0, 0, 0, 0]);
        assert_eq!(
            evaluate_program(&compiled.filters, &d).unwrap().0,
            SeccompAction::Errno(EPERM_U16)
        );
    }

    // 4. `ioctl(fd, TIOCSTI, ...)` -> EPERM; `ioctl(fd, TIOCGWINSZ=0x5413, ...)` -> Allow!
    let tiocsti = SeccompData::new(
        SeccompArch::X86_64,
        16,
        [0, u64::from(TIOCSTI_CMD), 0, 0, 0, 0],
    );
    assert_eq!(
        evaluate_program(&compiled.filters, &tiocsti).unwrap().0,
        SeccompAction::Errno(EPERM_U16)
    );
    let tiocgwinsz = SeccompData::new(SeccompArch::X86_64, 16, [0, 0x5413, 0, 0, 0, 0]);
    assert_eq!(
        evaluate_program(&compiled.filters, &tiocgwinsz).unwrap().0,
        SeccompAction::Allow
    );

    // 5. `clone` with `CLONE_NEWUSER` -> EPERM; thread `clone` -> Allow; `clone3` -> ENOSYS.
    let clone_ns = SeccompData::new(
        SeccompArch::X86_64,
        56,
        [FORBIDDEN_CLONE_NS_MASK & 0x1000_0000, 0, 0, 0, 0, 0],
    );
    assert_eq!(
        evaluate_program(&compiled.filters, &clone_ns).unwrap().0,
        SeccompAction::Errno(EPERM_U16)
    );
    let clone_thread = SeccompData::new(SeccompArch::X86_64, 56, [0x0001_0F00, 0, 0, 0, 0, 0]);
    assert_eq!(
        evaluate_program(&compiled.filters, &clone_thread)
            .unwrap()
            .0,
        SeccompAction::Allow
    );
    let clone3_call = SeccompData::new(SeccompArch::X86_64, 435, [0; 6]);
    assert_eq!(
        evaluate_program(&compiled.filters, &clone3_call).unwrap().0,
        SeccompAction::Errno(ENOSYS_U16)
    );

    // 6. Dangerous kernel syscalls (`ptrace=101`, `kexec_load=246`, `bpf=321`, `io_uring_setup=425`) -> KillProcess!
    for nr in [101u32, 165, 246, 321, 425] {
        let d = SeccompData::new(SeccompArch::X86_64, nr, [0; 6]);
        assert_eq!(
            evaluate_program(&compiled.filters, &d).unwrap().0,
            SeccompAction::KillProcess,
            "syscall {nr} must trigger KillProcess"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux_kernel_gate {
    use super::*;
    use std::fs;
    use std::thread;

    use aegis_sys::syscall::{fcntl_get_seals, ALL_IMMUTABLE_SEALS};
    use aegis_sys::{
        create_sealed_init_memfd, spawn_sandbox, HostCapabilities, KernelLeakGuard,
        SandboxSpawnConfig,
    };

    /// Guest probe entrypoint invoked *inside* the isolated sandbox when `AEGIS_M01_GUEST_MODE` is set.
    #[test]
    fn guest_probe_entry() {
        let Ok(mode) = std::env::var("AEGIS_M01_GUEST_MODE") else {
            return;
        };

        match mode.as_str() {
            "inspect" => {
                let my_pid = unsafe { libc::getpid() };
                let ppid = unsafe { libc::getppid() };
                assert_eq!(
                    my_pid, 2,
                    "workload inside CLONE_NEWPID must be PID 2 under aegis-init PID 1"
                );
                assert_eq!(ppid, 1, "parent inside sandbox must be aegis-init PID 1");

                // Verify CapEff == 0 on both guest workload (`/proc/self/status`) and PID 1 (`/proc/1/status`).
                for status_path in ["/proc/self/status", "/proc/1/status"] {
                    let st = fs::read_to_string(status_path).expect("read proc status");
                    let cap_eff = st
                        .lines()
                        .find(|l| l.starts_with("CapEff:"))
                        .expect("CapEff line")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    assert_eq!(
                        cap_eff, "0000000000000000",
                        "expected zero effective capabilities in {status_path}, got {cap_eff}"
                    );
                }

                // CVE-2019-5736 Proof: Opening `/proc/1/exe` for write MUST fail on sealed memfd!
                let fd_rw = unsafe { libc::open(c"/proc/1/exe".as_ptr(), libc::O_RDWR) };
                let rw_errno = unsafe { *libc::__errno_location() };
                assert_eq!(fd_rw, -1, "/proc/1/exe O_RDWR must be denied");
                assert!(
                    matches!(rw_errno, libc::EPERM | libc::ETXTBSY | libc::EACCES),
                    "unexpected errno opening /proc/1/exe O_RDWR: {rw_errno}"
                );

                let fd_wo = unsafe { libc::open(c"/proc/1/exe".as_ptr(), libc::O_WRONLY) };
                let wo_errno = unsafe { *libc::__errno_location() };
                assert_eq!(fd_wo, -1, "/proc/1/exe O_WRONLY must be denied");
                assert!(
                    matches!(wo_errno, libc::EPERM | libc::ETXTBSY | libc::EACCES),
                    "unexpected errno opening /proc/1/exe O_WRONLY: {wo_errno}"
                );

                // Verify Seccomp argument predicates live in kernel:
                // 1) `socket(AF_NETLINK, SOCK_RAW, 0)` -> EPERM
                let nl_fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 0) };
                assert_eq!(nl_fd, -1);
                assert_eq!(unsafe { *libc::__errno_location() }, libc::EPERM);

                // 2) `ioctl(0, TIOCSTI, "x")` -> EPERM
                let byte: u8 = b'x';
                let ioctl_rc = unsafe { libc::ioctl(0, libc::TIOCSTI, &raw const byte) };
                assert_eq!(ioctl_rc, -1);
                assert_eq!(unsafe { *libc::__errno_location() }, libc::EPERM);

                // 3) Spawn an orphaned grandchild to verify `aegis-init` PID 1 reaps orphans cleanly!
                unsafe {
                    let mid = libc::fork();
                    if mid == 0 {
                        let grand = libc::fork();
                        if grand == 0 {
                            libc::_exit(0);
                        }
                        libc::_exit(0);
                    }
                    let mut st = 0;
                    let _ = libc::waitpid(mid, &raw mut st, 0);
                }

                println!("M01_SANDBOX_INSPECT_OK");
            }
            "ptrace_blocked" => unsafe {
                let _ = libc::syscall(libc::SYS_ptrace, 0, 1, 0, 0);
                libc::_exit(99);
            },
            "kexec_blocked" => unsafe {
                let _ = libc::syscall(libc::SYS_kexec_load, 0, 0, 0, 0);
                libc::_exit(99);
            },
            _ => {}
        }
    }

    fn guest_self_config(mode: &str) -> SandboxSpawnConfig {
        let exe = std::env::current_exe().expect("current_exe");
        let exe_str = exe.to_str().expect("utf8 exe path").to_string();
        let compiled =
            compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

        SandboxSpawnConfig {
            hostname: "aegis-m01".to_string(),
            seccomp_filters: compiled.filters,
            env: vec![
                (
                    "PATH".to_string(),
                    "/usr/local/bin:/usr/bin:/bin".to_string(),
                ),
                ("AEGIS_M01_GUEST_MODE".to_string(), mode.to_string()),
            ],
            program: exe_str.clone(),
            args: vec![
                exe_str,
                "--exact".to_string(),
                "linux_kernel_gate::guest_probe_entry".to_string(),
                "--nocapture".to_string(),
            ],
            ..SandboxSpawnConfig::default()
        }
    }

    #[test]
    fn host_capabilities_and_sealed_memfd_invariants() {
        let guard = KernelLeakGuard::new();
        let caps = HostCapabilities::probe();
        assert!(caps.clone3_supported, "Linux >= 5.3 clone3 expected");
        assert!(caps.pidfd_supported, "pidfd_open expected");
        assert!(caps.unprivileged_userns, "userns or root expected");

        let memfd = create_sealed_init_memfd().expect("sealed init memfd");
        let seals = fcntl_get_seals(&memfd).expect("get seals");
        assert_eq!(seals & ALL_IMMUTABLE_SEALS, ALL_IMMUTABLE_SEALS);
        drop(memfd);

        let report = guard.verify().expect("0 kernel leaks after probe & memfd");
        assert!(report.is_clean());
    }

    #[test]
    fn live_sandbox_cve_2019_5736_cap_zero_and_seccomp_sigsys() {
        let guard = KernelLeakGuard::new();

        // 1. Full in-sandbox inspection (`PID 2`, `PPID 1`, `CapEff == 0`, `/proc/1/exe` sealed, AF_NETLINK & TIOCSTI blocked, orphan reaped).
        let cfg = guest_self_config("inspect");
        let status = spawn_sandbox(&cfg)
            .expect("spawn inspect")
            .wait()
            .expect("wait inspect");
        let out_str = String::from_utf8_lossy(&status.stdout);
        let err_str = String::from_utf8_lossy(&status.stderr);
        assert_eq!(
            status.exit_code, 0,
            "inspect failed! stdout={out_str}\nstderr={err_str}"
        );
        assert!(
            out_str.contains("M01_SANDBOX_INSPECT_OK"),
            "stdout={out_str}"
        );
        assert!(
            status.reaped_orphans >= 1,
            "expected PID 1 aegis-init to reap orphaned grandchild"
        );

        // 2. Blocked `ptrace` syscall triggers immediate `SIGSYS (31)` (`SECCOMP_RET_KILL_PROCESS`)!
        let ptrace_status = spawn_sandbox(&guest_self_config("ptrace_blocked"))
            .expect("spawn ptrace probe")
            .wait()
            .expect("wait ptrace probe");
        assert_eq!(
            ptrace_status.term_signal,
            libc::SIGSYS,
            "ptrace must die with SIGSYS (31), got {:?}",
            ptrace_status
        );

        // 3. Blocked `kexec_load` syscall triggers immediate `SIGSYS (31)`!
        let kexec_status = spawn_sandbox(&guest_self_config("kexec_blocked"))
            .expect("spawn kexec probe")
            .wait()
            .expect("wait kexec probe");
        assert_eq!(
            kexec_status.term_signal,
            libc::SIGSYS,
            "kexec_load must die with SIGSYS (31), got {:?}",
            kexec_status
        );

        guard.verify().expect("0 leaks after live security gate");
    }

    #[test]
    fn spawn_50_sequential_and_16_concurrent_sandboxes_zero_leaks() {
        let guard = KernelLeakGuard::new();
        let compiled =
            compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

        // 50 sequential sandboxes
        for i in 0..50 {
            let cfg = SandboxSpawnConfig {
                hostname: format!("sbx-seq-{i}"),
                seccomp_filters: compiled.filters.clone(),
                program: "/bin/sh".to_string(),
                args: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    format!("echo seq-{i}-$$"),
                ],
                ..SandboxSpawnConfig::default()
            };
            let res = spawn_sandbox(&cfg)
                .expect("spawn seq")
                .wait()
                .expect("wait seq");
            assert_eq!(res.exit_code, 0);
            let s = String::from_utf8_lossy(&res.stdout);
            assert!(
                s.trim() == format!("seq-{i}-2"),
                "expected guest PID 2 inside CLONE_NEWPID, got `{}`",
                s.trim()
            );
        }

        // 16 concurrent sandboxes across parallel OS threads (tests async-signal-safe post-clone3 path!)
        let mut handles = Vec::with_capacity(16);
        for t in 0..16 {
            let filters = compiled.filters.clone();
            handles.push(thread::spawn(move || {
                let cfg = SandboxSpawnConfig {
                    hostname: format!("sbx-par-{t}"),
                    seccomp_filters: filters,
                    program: "/bin/sh".to_string(),
                    args: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        format!("echo par-{t}-$(cat /proc/self/status | grep CapEff)"),
                    ],
                    ..SandboxSpawnConfig::default()
                };
                let res = spawn_sandbox(&cfg)
                    .expect("spawn par")
                    .wait()
                    .expect("wait par");
                assert_eq!(res.exit_code, 0);
                let out = String::from_utf8_lossy(&res.stdout);
                assert!(out.contains("0000000000000000"), "unexpected output: {out}");
            }));
        }
        for h in handles {
            h.join().expect("concurrent sandbox thread panicked");
        }

        let leak_rep = guard
            .verify()
            .expect("0 leaked FDs/mounts/zombies after 50 sequential + 16 concurrent sandboxes");
        assert!(leak_rep.is_clean());
    }
}
