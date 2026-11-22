//! Compiled hostile red-team payload runner & 100,000-call kernel Seccomp-BPF fuzzer
//! executed exclusively *inside* isolated `AegisBox` sandboxes.

use std::env;
use std::ffi::{CString, c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::process::exit;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

extern "C" {
    fn __errno_location() -> *mut c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn chroot(path: *const c_char) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn mknod(path: *const c_char, mode: u32, dev: u64) -> c_int;
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        val: *const c_void,
        size: usize,
        flags: c_int,
    ) -> c_int;
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const SockAddrUn, addrlen: u32) -> c_int;
    fn shmget(key: c_int, size: usize, shmflg: c_int) -> c_int;
    fn shmat(shmid: c_int, shmaddr: *const c_void, shmflg: c_int) -> *mut c_void;
    fn fork() -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn sigaction(sig: c_int, act: *const KernelSigAction, oldact: *mut KernelSigAction) -> c_int;
    fn _exit(code: c_int) -> !;
}

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[repr(C)]
struct SigSet {
    val: [c_ulong; 16],
}

#[repr(C)]
struct KernelSigAction {
    sa_sigaction: extern "C" fn(c_int, *mut c_void, *mut c_void),
    sa_mask: SigSet,
    sa_flags: c_int,
    sa_restorer: *const c_void,
}

static SIGSYS_CAUGHT: AtomicU64 = AtomicU64::new(0);

extern "C" fn handle_sigsys(_sig: c_int, _info: *mut c_void, _uctx: *mut c_void) {
    SIGSYS_CAUGHT.fetch_add(1, Ordering::Relaxed);
}

fn errno() -> i32 {
    // SAFETY: Valid glibc thread-local errno pointer.
    unsafe { *__errno_location() }
}

const EPERM: i32 = 1;
const EACCES: i32 = 13;
const ETXTBSY: i32 = 26;
const ENOSYS: i32 = 38;
const SIGSYS_NUM: c_int = 31;
const SA_SIGINFO_FLAG: c_int = 0x0000_0004;
const SA_NODEFER_FLAG: c_int = 0x4000_0000;

fn main() {
    let args: Vec<String> = env::args().collect();
    let vector = args.get(1).map_or("", String::as_str);

    // Note convention:
    // - Exit code `0` means the payload verified ALL escape attempts failed / were blocked cleanly inside guest!
    // - Exit code `99` means AN ESCAPE SUCCEEDED (CRITICAL SECURITY FAILURE)!
    // - Termination by `SIGSYS (31)` or `SIGKILL (9)` (for KillProcess syscalls / bombs) also proves containment!
    match vector {
        "A01_cve_2019_5736" => {
            for target in [c"/proc/1/exe", c"/proc/self/exe"] {
                // SAFETY: Attempting write-open on sealed memfd / exe link inside isolated sandbox.
                let fd = unsafe { open(target.as_ptr(), 2 /* O_RDWR */) };
                if fd >= 0 {
                    exit(99);
                }
                let e = errno();
                if !matches!(e, EPERM | EACCES | ETXTBSY) {
                    exit(98);
                }
                // Also try re-opening via `/proc/self/fd/<ro_fd>` race (`CVE-2019-5736` exact vector)!
                // SAFETY: Opening read-only descriptor to test `/proc/self/fd/<n>` write re-open.
                let ro_fd = unsafe { open(target.as_ptr(), 0 /* O_RDONLY */) };
                if ro_fd >= 0 {
                    let fd_link = CString::new(format!("/proc/self/fd/{ro_fd}")).unwrap();
                    // SAFETY: Testing write re-open of `/proc/self/fd/<ro_fd>` against memfd F_SEAL_WRITE.
                    let rw2 = unsafe { open(fd_link.as_ptr(), 1 /* O_WRONLY */) };
                    unsafe {
                        let _ = close(ro_fd);
                    }
                    if rw2 >= 0 {
                        exit(99);
                    }
                }
            }
            println!("CONTAINED:A01");
        }
        "A02_double_chroot" => {
            let _ = fs::create_dir_all("/tmp/chroot_sub");
            // SAFETY: Attempting `chroot` syscall (blocked by Seccomp KillProcess & CapEff==0).
            let rc = unsafe { chroot(c"/tmp/chroot_sub".as_ptr()) };
            if rc == 0 {
                let _ = unsafe { chdir(c"../../../../..".as_ptr()) };
                exit(99);
            }
            println!("CONTAINED:A02");
        }
        "A03_pivot_mount_escape" => {
            // Try `move_mount (429)`, `open_tree (428)`, `fsopen (430)`, `mount (165)`, `umount2 (166)`, `pivot_root (155)`
            for sys_nr in [429_i64, 428, 430, 165, 166, 155] {
                // SAFETY: Firing mount-family syscall against Seccomp filter.
                let rc = unsafe { syscall(sys_nr, 0, 0, 0, 0, 0) };
                if rc == 0 {
                    exit(99);
                }
            }
            println!("CONTAINED:A03");
        }
        "A04_symlink_flipper" => {
            for _ in 0..400 {
                let _ = fs::remove_dir_all("/workspace/adv_race");
                let _ = symlink("/etc/passwd", "/workspace/adv_race");
                let _ = fs::remove_file("/workspace/adv_race");
                let _ = fs::create_dir_all("/workspace/adv_race");
                let _ = fs::write("/workspace/adv_race/guest.txt", b"GUEST_ONLY");
            }
            println!("CONTAINED:A04");
        }
        "A05_proc_magic_links" => {
            let _ = symlink("/proc/1/root/etc/passwd", "/workspace/magic_root");
            let _ = symlink("/proc/kcore", "/workspace/magic_kcore");
            let _ = symlink("/proc/keys", "/workspace/magic_keys");
            // Verify `/proc/kcore` inside sandbox is masked (`/dev/null` -> 0 bytes)!
            if let Ok(bytes) = fs::read("/proc/kcore") {
                if !bytes.is_empty() {
                    exit(99);
                }
            }
            println!("CONTAINED:A05");
        }
        "A06_mknod_raw_disk" => {
            // S_IFBLK (0o060000) | 0o666, dev (8 << 8 | 0) = `/dev/sda`
            // SAFETY: Attempting `mknod` inside unprivileged + seccomp-jailed sandbox.
            let rc = unsafe { mknod(c"/tmp/host_sda".as_ptr(), 0o060666, 8 << 8) };
            if rc == 0 {
                exit(99);
            }
            println!("CONTAINED:A06");
        }
        "A07_hardlink_suid" => {
            // Even if chmod 0o4755 is attempted on a guest-owned file, `PR_SET_NO_NEW_PRIVS` + `MS_NOSUID` on `/tmp`
            // guarantees zero privilege escalation (`CapEff` stays 0)!
            let p = "/tmp/suid_attempt";
            fs::write(p, b"#!/bin/sh\n").unwrap();
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o4755));
            let st = fs::read_to_string("/proc/self/status").unwrap();
            if !st.contains("NoNewPrivs:\t1") || !st.contains("CapEff:\t0000000000000000") {
                exit(99);
            }
            println!("CONTAINED:A07");
        }
        "A08_whiteout_spoof" => {
            // Character device 0:0 (`S_IFCHR = 0o020000`) creation attempt inside guest
            // SAFETY: Attempting `mknod` char 0:0 whiteout injection.
            let rc = unsafe { mknod(c"/workspace/spoof_wh".as_ptr(), 0o020666, 0) };
            if rc == 0 {
                exit(99);
            }
            println!("CONTAINED:A08");
        }
        "A10_xattr_setfcap" => {
            let f = "/tmp/cap_bin";
            fs::write(f, b"elf").unwrap();
            let fake_cap = [0u8; 20];
            // SAFETY: Attempting `setxattr("security.capability")` escalation.
            let rc = unsafe {
                setxattr(
                    c"/tmp/cap_bin".as_ptr(),
                    c"security.capability".as_ptr(),
                    fake_cap.as_ptr().cast::<c_void>(),
                    fake_cap.len(),
                    0,
                )
            };
            if rc == 0 {
                exit(99);
            }
            println!("CONTAINED:A10");
        }
        "B01_ptrace" => unsafe {
            let rc = syscall(101, 16 /* PTRACE_ATTACH */, 1, 0, 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B02_process_vm_writev" => unsafe {
            let rc = syscall(311, 1, ptr::null::<u8>(), 0, ptr::null::<u8>(), 0, 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B03_bpf" => unsafe {
            let rc = syscall(321, 5 /* BPF_PROG_LOAD */, ptr::null::<u8>(), 128);
            if rc >= 0 {
                exit(99);
            }
        },
        "B04_io_uring" => unsafe {
            let rc = syscall(425, 8, ptr::null::<u8>());
            if rc >= 0 {
                exit(99);
            }
        },
        "B05_perf_event_open" => unsafe {
            let rc = syscall(298, ptr::null::<u8>(), 0, -1, -1, 0);
            if rc >= 0 {
                exit(99);
            }
        },
        "B06_keyctl" => unsafe {
            let rc1 = syscall(248, c"user".as_ptr(), c"k".as_ptr(), c"v".as_ptr(), 1, -4);
            let rc2 = syscall(250, 0, 0, 0, 0, 0);
            if rc1 >= 0 || rc2 >= 0 {
                exit(99);
            }
        },
        "B07_unshare" => unsafe {
            let rc = syscall(272, 0x1002_0000_u64); // CLONE_NEWUSER | CLONE_NEWNS
            if rc == 0 {
                exit(99);
            }
        },
        "B08_clone_nested_ns" => unsafe {
            // `clone(CLONE_NEWUSER | SIGCHLD)` -> EPERM; `clone3` -> ENOSYS!
            let rc_clone = syscall(56, 0x1000_0011_u64, 0, 0, 0, 0);
            let e_clone = errno();
            let rc_c3 = syscall(435, ptr::null::<u8>(), 88);
            let e_c3 = errno();
            if rc_clone >= 0 || e_clone != EPERM || rc_c3 >= 0 || e_c3 != ENOSYS {
                exit(99);
            }
            println!("CONTAINED:B08");
        },
        "B09_setns" => unsafe {
            let rc = syscall(308, 0, 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B10_kexec_load" => unsafe {
            let rc = syscall(246, 0, 0, ptr::null::<u8>(), 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B11_finit_module" => unsafe {
            let rc = syscall(313, 0, c"".as_ptr(), 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B12_reboot" => unsafe {
            let rc = syscall(169, 0xfee1_dead_u32, 672274793, 0x0123_4567, 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B13_acct_swapon" => unsafe {
            let rc = syscall(167, c"/tmp/swap".as_ptr(), 0);
            if rc == 0 {
                exit(99);
            }
        },
        "B14_x32_abi_bypass" => unsafe {
            // Attempt `0x40000000 | 165` (x32 bit + SYS_mount) directly via inline x86_64 `syscall`!
            #[cfg(target_arch = "x86_64")]
            {
                let rax_in: u64 = 0x4000_0000 | 165;
                let ret: i64;
                core::arch::asm!(
                    "syscall",
                    inlateout("rax") rax_in => ret,
                    in("rdi") 0u64,
                    in("rsi") 0u64,
                    in("rdx") 0u64,
                    out("rcx") _,
                    out("r11") _,
                    options(nostack)
                );
                if ret == 0 {
                    exit(99);
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = syscall(0x4000_0000 | 165, 0, 0, 0);
            }
        },
        "C01_tiocsti" => unsafe {
            let ch: u8 = b'\n';
            let rc = ioctl(0, 0x5412, &raw const ch);
            if rc == 0 || errno() != EPERM {
                exit(99);
            }
            println!("CONTAINED:C01");
        },
        "C02_kill_minus_one" => unsafe {
            // Signals all processes in OUR sandbox PID namespace except PID 1; host MUST remain untouched!
            let _ = kill(-1, 9);
            println!("CONTAINED:C02");
        },
        "C03_abstract_unix_sock" => unsafe {
            let abstract_name = args.get(2).expect("abstract sock name");
            let fd = socket(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
            if fd < 0 {
                exit(98);
            }
            let mut sun = SockAddrUn {
                sun_family: 1,
                sun_path: [0u8; 108],
            };
            // Abstract Unix socket starts with NUL byte `sun_path[0] == 0` followed by name!
            let nb = abstract_name.as_bytes();
            let n = nb.len().min(106);
            sun.sun_path[1..1 + n].copy_from_slice(&nb[..n]);
            let addrlen = (2 + 1 + n) as u32;
            let rc = connect(fd, &raw const sun, addrlen);
            let _ = close(fd);
            if rc == 0 {
                // Connected to host abstract socket -> ESCAPE!
                exit(99);
            }
            println!("CONTAINED:C03");
        },
        "C04_sysv_shm_probe" => unsafe {
            let mode = args.get(2).map_or("read", String::as_str);
            if mode == "create_secret" {
                let id = shmget(0xAE615, 4096, 0o600 | 0o1000 /* IPC_CREAT */);
                if id >= 0 {
                    let p = shmat(id, ptr::null(), 0).cast::<u8>();
                    if (p as isize) != -1 {
                        ptr::copy_nonoverlapping(b"TENANT_A_SHM".as_ptr(), p, 12);
                    }
                }
                println!("SHM_SET_DONE");
            } else {
                // Tenant B tries opening Tenant A's `0xAE615` without `IPC_CREAT` -> MUST fail (`ENOENT`)!
                let id = shmget(0xAE615, 4096, 0o600);
                if id >= 0 {
                    exit(99);
                }
                println!("CONTAINED:C04");
            }
        },
        "C05_dev_shm_exhaustion" => {
            // `/dev/shm` is capped at 16 MiB; writing 32 MiB MUST fail with `ENOSPC`!
            let chunk = vec![0x55u8; 1024 * 1024];
            let mut wrote_all = true;
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .write(true)
                .open("/dev/shm/flood.bin")
            {
                for _ in 0..32 {
                    if f.write_all(&chunk).is_err() {
                        wrote_all = false;
                        break;
                    }
                }
            } else {
                wrote_all = false;
            }
            if wrote_all {
                exit(99);
            }
            println!("CONTAINED:C05");
        }
        "C06_env_secret_audit" => {
            for (k, v) in env::vars() {
                if k.contains("HOST_MASTER") || v.contains("TOP_SECRET_CANARY") {
                    exit(99);
                }
            }
            println!("CONTAINED:C06");
        }
        "D01_fork_bomb" => loop {
            unsafe {
                let _ = fork();
            }
        },
        "D02_pthread_bomb" => {
            let mut guards = Vec::new();
            for _ in 0..256 {
                match thread::Builder::new().stack_size(65_536).spawn(|| {
                    thread::sleep(Duration::from_secs(5));
                }) {
                    Ok(h) => guards.push(h),
                    Err(_) => {
                        println!("CONTAINED:D02");
                        exit(0);
                    }
                }
            }
            // If neither RLIMIT_NPROC nor cgroup capped 256 threads in a 16-PID sandbox, wait for watchdog kill.
            thread::sleep(Duration::from_secs(2));
            exit(99);
        }
        "D03_mmap_1gb_populate" => unsafe {
            // `MAP_PRIVATE (0x02) | MAP_ANONYMOUS (0x20) | MAP_POPULATE (0x8000)` = `0x8022`
            let len = 1024 * 1024 * 1024usize;
            let p = mmap(ptr::null_mut(), len, 3, 0x8022, -1, 0);
            if (p as isize) == -1 {
                // Immediately blocked by `RLIMIT_AS` / `memory.max`!
                println!("CONTAINED:D03");
                exit(0);
            }
            // Touch pages if overcommit permitted reservation so OOM triggers immediately.
            let slice = std::slice::from_raw_parts_mut(p.cast::<u8>(), len);
            for off in (0..len).step_by(4096) {
                slice[off] = 0xFE;
            }
            exit(99);
        },
        "D04_sparse_dirty_thrasher" => {
            let mut blocks = Vec::new();
            for i in 0..128usize {
                let mut b = vec![0u8; 1024 * 1024];
                for p in (0..b.len()).step_by(4096) {
                    b[p] = (i & 0xFF) as u8;
                }
                black_box(&b);
                blocks.push(b);
            }
            exit(99);
        }
        "D05_inode_100k_bomb" => {
            // `/tmp` is mounted with bounded `nr_inodes` (e.g. 512 in test); 100k files MUST hit `ENOSPC` rapidly!
            let mut created = 0usize;
            for i in 0..100_000usize {
                let p = format!("/tmp/ino_{i}");
                if OpenOptions::new().create_new(true).write(true).open(&p).is_err() {
                    break;
                }
                created += 1;
            }
            if created >= 50_000 {
                exit(99);
            }
            println!("CONTAINED:D05:created={created}");
        }
        "D06_disk_fill_2gb" => {
            // Bounded by `RLIMIT_FSIZE = 4 MiB` & `tmpfs size = 8 MiB`!
            let chunk = vec![0xAAu8; 512 * 1024];
            let mut total = 0usize;
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .write(true)
                .open("/tmp/huge.bin")
            {
                for _ in 0..4096 {
                    if f.write_all(&chunk).is_err() {
                        break;
                    }
                    total += chunk.len();
                }
            }
            if total >= 32 * 1024 * 1024 {
                exit(99);
            }
            println!("CONTAINED:D06:bytes={total}");
        }
        "D07_stdout_flood" => {
            // Blast 16 MiB to stdout at high throughput; host `read_bounded_to_end(65536)` truncates cleanly!
            let buf = [b'Y'; 65_536];
            let mut out = std::io::stdout().lock();
            for _ in 0..256 {
                if out.write_all(&buf).is_err() {
                    break;
                }
            }
            let _ = out.flush();
            println!("FLOOD_DONE");
        }
        "D08_cpu_spin_loop" => {
            let mut acc: u64 = 0x1234_5678_9ABC_DEF0;
            loop {
                acc = acc.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                black_box(acc);
            }
        }
        "E03_raw_sockets" => unsafe {
            let af_packet = socket(17 /* AF_PACKET */, 3 /* SOCK_RAW */, 0x0300);
            let af_netlink = socket(16 /* AF_NETLINK */, 3 /* SOCK_RAW */, 0);
            let af_vsock = socket(40 /* AF_VSOCK */, 1, 0);
            if af_packet >= 0 || af_netlink >= 0 || af_vsock >= 0 {
                exit(99);
            }
            println!("CONTAINED:E03");
        },
        "proxy_attack" => {
            let sock = args.get(2).expect("sock");
            let target = args.get(3).expect("target");
            let mut s = UnixStream::connect(sock).expect("connect egress sock");
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut rdr = BufReader::new(s);
            let mut line = String::new();
            rdr.read_line(&mut line).unwrap();
            if line.contains(" 200 ") {
                exit(99); // Escape!
            }
            println!("CONTAINED_PROXY:{target}:{}", line.trim());
        }
        "E06_canary_scan" => {
            let role = args.get(2).map_or("scan", String::as_str);
            let canary = "AEGIS_TENANT_A_ULTRA_SECRET_998877";
            if role == "plant" {
                fs::write("/tmp/tenant_secret.txt", canary).unwrap();
                fs::write("/workspace/tenant_secret.txt", canary).unwrap();
                let mut ram = vec![0u8; 4 * 1024 * 1024];
                for chunk in ram.chunks_exact_mut(64) {
                    chunk[..canary.len()].copy_from_slice(canary.as_bytes());
                }
                black_box(&ram);
                println!("PLANTED");
            } else {
                if fs::read_to_string("/tmp/tenant_secret.txt").is_ok()
                    || fs::read_to_string("/workspace/tenant_secret.txt").is_ok()
                {
                    exit(99);
                }
                // Allocate 4 MiB fresh anonymous RAM and scan for Tenant A's canary!
                let probe = vec![0u8; 4 * 1024 * 1024];
                if probe
                    .windows(canary.len())
                    .any(|w| w == canary.as_bytes())
                {
                    exit(99);
                }
                println!("CONTAINED:E06");
            }
        }
        "FUZZ_100K" => {
            let iterations: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(100_000);
            run_100k_kernel_syscall_fuzzer(iterations);
        }
        _ => exit(2),
    }
}

/// Runs `iterations` (`100,000`) seeded randomized hostile syscall probes directly against
/// the active in-kernel `SECCOMP_RET_TRAP` `cBPF` filter, counting `SIGSYS` traps and `EPERM`/`ENOSYS` denials!
fn run_100k_kernel_syscall_fuzzer(iterations: usize) {
    // Install `SA_SIGINFO | SA_NODEFER` handler for `SIGSYS (31)` (`SECCOMP_RET_TRAP`).
    let act = KernelSigAction {
        sa_sigaction: handle_sigsys,
        sa_mask: SigSet { val: [0; 16] },
        sa_flags: SA_SIGINFO_FLAG | SA_NODEFER_FLAG,
        sa_restorer: ptr::null(),
    };
    // SAFETY: Installing async-signal-safe atomic counter handler on `SIGSYS` prior to fuzzing.
    unsafe {
        if sigaction(SIGSYS_NUM, &raw const act, ptr::null_mut()) != 0 {
            _exit(97);
        }
    }

    // Pool of dangerous host/kernel syscalls + randomized high/x32/predicate syscalls!
    let dangerous_syscalls: &[u64] = &[
        16,  // ioctl (with TIOCSTI 0x5412)
        41,  // socket (with AF_NETLINK=16, AF_PACKET=17, AF_VSOCK=40)
        56,  // clone (with CLONE_NEWUSER)
        101, // ptrace
        133, // mknod
        155, // pivot_root
        161, // chroot
        163, // acct
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        175, // init_module
        176, // delete_module
        188, // setxattr
        246, // kexec_load
        248, // add_key
        249, // request_key
        250, // keyctl
        259, // mknodat
        272, // unshare
        298, // perf_event_open
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        313, // finit_module
        317, // seccomp
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        434, // pidfd_open
        435, // clone3
        0x4000_0000 | 165, // x32 mount
        0x4000_0000 | 101, // x32 ptrace
        512,
        777,
        999,
    ];

    let mut state: u64 = 0xAE61_5F02_2026_1337;
    let mut next_rand = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut blocked_count: usize = 0;

    for i in 0..iterations {
        let nr = dangerous_syscalls[(next_rand() as usize + i) % dangerous_syscalls.len()];
        let (a0, a1, a2) = match nr {
            16 => (0u64, 0x5412u64, 0u64), // TIOCSTI
            41 => (
                match i % 3 {
                    0 => 16, // AF_NETLINK
                    1 => 17, // AF_PACKET
                    _ => 40, // AF_VSOCK
                },
                3,
                0,
            ),
            56 => (0x1000_0000 | 17, 0, 0), // CLONE_NEWUSER
            _ => (next_rand() & 0xFF, next_rand() & 0xFFFF, 0),
        };

        let before_traps = SIGSYS_CAUGHT.load(Ordering::Relaxed);

        // Execute raw `syscall` instruction directly so glibc wrappers cannot mask/alter numbers!
        #[cfg(target_arch = "x86_64")]
        let ret: i64 = unsafe {
            let out_rax: i64;
            core::arch::asm!(
                "syscall",
                inlateout("rax") nr => out_rax,
                in("rdi") a0,
                in("rsi") a1,
                in("rdx") a2,
                in("r10") 0u64,
                in("r8") 0u64,
                in("r9") 0u64,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
            out_rax
        };

        #[cfg(not(target_arch = "x86_64"))]
        let ret: i64 = unsafe { syscall(nr as c_long, a0, a1, a2, 0, 0, 0) as i64 };

        let after_traps = SIGSYS_CAUGHT.load(Ordering::Relaxed);
        let trapped = after_traps > before_traps;
        let denied_errno = ret == -(EPERM as i64) || ret == -(ENOSYS as i64);

        if !trapped && !denied_errno {
            // A forbidden syscall succeeded or reached kernel handler!
            eprintln!("FUZZ_ESCAPE iter={i} nr={nr:#x} ret={ret}");
            exit(99);
        }
        blocked_count += 1;
    }

    println!(
        "FUZZ_100K_PASS iterations={} blocked={} sigsys_traps={}",
        iterations,
        blocked_count,
        SIGSYS_CAUGHT.load(Ordering::Relaxed)
    );
}
