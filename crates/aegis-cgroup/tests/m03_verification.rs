//! Module M03 Verification Gate (`crates/aegis-cgroup`):
//! PSI & event parsers + live sub-50ms Fork-Bomb and Dirty-Memory OOM containment.

#![deny(unsafe_code)]

use aegis_cgroup::{parse_memory_events, parse_memory_stat, parse_pids_events, parse_psi_metrics};

#[test]
fn psi_and_cgroup_event_parsers_roundtrip() {
    let psi_raw = "\
some avg10=12.34 avg60=5.60 avg300=1.25 total=987654
full avg10=4.50 avg60=2.10 avg300=0.50 total=123456
";
    let psi = parse_psi_metrics(psi_raw);
    assert!((psi.some.avg10 - 12.34).abs() < 1e-6);
    assert_eq!(psi.some.total_us, 987_654);
    assert!((psi.full.avg10 - 4.50).abs() < 1e-6);
    assert_eq!(psi.full.total_us, 123_456);

    let mem_ev = parse_memory_events("low 0\nhigh 3\nmax 9\noom 2\noom_kill 2\n");
    assert_eq!(mem_ev.high, 3);
    assert_eq!(mem_ev.max, 9);
    assert_eq!(mem_ev.oom, 2);
    assert_eq!(mem_ev.oom_kill, 2);

    let pids_ev = parse_pids_events("max 47\n");
    assert_eq!(pids_ev.max, 47);

    let stat = parse_memory_stat(
        "anon 8388608\nfile 4096\nkernel_stack 65536\npgfault 512\npgmajfault 3\n",
    );
    assert_eq!(stat.anon_bytes, 8_388_608);
    assert_eq!(stat.pgfault, 512);
    assert_eq!(stat.pgmajfault, 3);
}

#[cfg(target_os = "linux")]
mod linux_cgroup_gate {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use aegis_cgroup::{run_governed_sandbox, SandboxLimits, TerminationReason};
    use aegis_fs::{
        ensure_minimal_base_layer, CasStore, ProvisionedRootfs, RootfsProvisionOptions,
    };
    use aegis_sys::seccomp::{compile_seccomp_policy, default_sandbox_policy, SeccompArch};
    use aegis_sys::{HostCapabilities, KernelLeakGuard, SandboxSpawnConfig};

    const BOMB_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aegis-m03-bombs"));

    #[test]
    fn live_fork_bomb_and_dirty_memory_bomb_contained_under_50ms() {
        let mut guard = KernelLeakGuard::new();
        let caps = HostCapabilities::probe();
        let work_root = std::env::temp_dir().join(format!("aegis-m03-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_root);
        fs::create_dir_all(&work_root).unwrap();
        guard.track_ephemeral_path(&work_root);

        let store = CasStore::open(work_root.join("cas")).unwrap();
        let base = ensure_minimal_base_layer(&store).unwrap();
        let seccomp =
            compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

        let make_bomb_rootfs = |name: &str| -> ProvisionedRootfs {
            let rootfs = ProvisionedRootfs::provision(
                &store,
                &work_root,
                name,
                std::slice::from_ref(&base.digest),
                &caps,
                RootfsProvisionOptions::default(),
            )
            .unwrap();
            let ws_dir = rootfs.upper_dir().join("workspace");
            fs::create_dir_all(&ws_dir).unwrap();
            let bin_path = ws_dir.join("bomb");
            fs::write(&bin_path, BOMB_ELF).unwrap();
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
            rootfs
        };

        // 1. Baseline healthy governed sandbox
        {
            let mut rootfs = make_bomb_rootfs("healthy");
            let mut cfg = SandboxSpawnConfig {
                hostname: "m03-ok".to_string(),
                cwd: "/workspace".to_string(),
                seccomp_filters: seccomp.filters.clone(),
                program: "/workspace/bomb".to_string(),
                args: vec!["bomb".to_string(), "ok".to_string()],
                ..SandboxSpawnConfig::default()
            };
            rootfs.configure_jail(&mut cfg);
            let res = run_governed_sandbox("m03-ok", cfg, &SandboxLimits::default(), &caps)
                .expect("healthy governed");
            assert_eq!(res.reason, TerminationReason::NormalExit(0));
            rootfs.cleanup_now().unwrap();
        }

        // 2. Live Exponential Fork-Bomb (`while(1) { fork(); }`) capped at `pids_max = 32`!
        {
            let mut rootfs = make_bomb_rootfs("forkbomb");
            let mut cfg = SandboxSpawnConfig {
                hostname: "m03-fork".to_string(),
                cwd: "/workspace".to_string(),
                seccomp_filters: seccomp.filters.clone(),
                program: "/workspace/bomb".to_string(),
                args: vec!["bomb".to_string(), "fork_bomb".to_string()],
                ..SandboxSpawnConfig::default()
            };
            rootfs.configure_jail(&mut cfg);

            // Note: under `cgroups v2`, `pids.max = 32` blocks forks in-kernel instantly while the
            // surviving processes hit the tight timeout (`30 ms`); under rootless watchdog, hitting
            // `32` PIDs triggers immediate `SIGKILL` in ~3–8 ms! Both complete in < 50 ms!
            let limits = SandboxLimits {
                memory_max_bytes: Some(64 * 1024 * 1024),
                pids_max: Some(32),
                wall_timeout: Some(Duration::from_millis(30)),
                ..SandboxLimits::default()
            };

            let t0 = Instant::now();
            let res =
                run_governed_sandbox("m03-fork", cfg, &limits, &caps).expect("contain fork bomb");
            let elapsed = t0.elapsed();

            assert!(
                matches!(
                    res.reason,
                    TerminationReason::ForkBombContained { .. }
                        | TerminationReason::WallTimeout { .. }
                ),
                "unexpected fork-bomb termination reason: {:?}",
                res.reason
            );
            assert!(
                elapsed < Duration::from_millis(50),
                "fork-bomb containment took {:?} (expected < 50ms)",
                elapsed
            );
            rootfs.cleanup_now().unwrap();
        }

        // 3. Live 256 MB Dirty-Memory Bomb inside a 32 MB capped sandbox!
        {
            let mut rootfs = make_bomb_rootfs("oombomb");
            let mut cfg = SandboxSpawnConfig {
                hostname: "m03-oom".to_string(),
                cwd: "/workspace".to_string(),
                seccomp_filters: seccomp.filters,
                program: "/workspace/bomb".to_string(),
                args: vec!["bomb".to_string(), "dirty_ram_256m".to_string()],
                ..SandboxSpawnConfig::default()
            };
            rootfs.configure_jail(&mut cfg);

            let limits = SandboxLimits {
                memory_max_bytes: Some(32 * 1024 * 1024),
                pids_max: Some(32),
                wall_timeout: Some(Duration::from_millis(250)),
                ..SandboxLimits::default()
            };

            let t0 = Instant::now();
            let res =
                run_governed_sandbox("m03-oom", cfg, &limits, &caps).expect("contain oom bomb");
            let elapsed = t0.elapsed();

            assert!(
                matches!(res.reason, TerminationReason::OomKilled { .. }),
                "expected deterministic OomKilled attribution, got {:?}",
                res.reason
            );
            assert!(
                elapsed < Duration::from_millis(50),
                "dirty-RAM OOM containment took {:?} (expected < 50ms)",
                elapsed
            );
            rootfs.cleanup_now().unwrap();
        }

        let _ = fs::remove_dir_all(&work_root);
        let leak_rep = guard
            .verify()
            .expect("0 leaked FDs, mounts, cgroups, or zombies after fork & OOM bombs");
        assert!(leak_rep.is_clean());
    }
}
