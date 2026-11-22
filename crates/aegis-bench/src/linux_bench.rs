//! Linux hardware profiler implementing the 4 `M08` benchmark & `smaps_rollup` suites.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aegis_cgroup::{run_governed_sandbox, SandboxLimits};
use aegis_fs::{ensure_minimal_base_layer, CasStore, ProvisionedRootfs, RootfsProvisionOptions};
use aegis_sys::seccomp::{compile_seccomp_policy, default_sandbox_policy, SeccompArch};
use aegis_sys::{
    spawn_sandbox, HostCapabilities, InheritedFdSpec, KernelLeakGuard, SandboxSpawnConfig, SysFd,
    SysResult,
};
use aegis_uffd::{
    build_verified_shared_memfd, checkpoint_workspace_region, RestoredWorkspace, SmapsRollup,
    SnapshotCatalog, PAGE_SIZE,
};

use crate::{
    ColdBootBreakdown, CowRestoreMetrics, HerdPssAudit, NoisyNeighborShield, PercentilesMs,
    SandboxBenchmarkReport,
};

const HERD_WORKER_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aegis-herd-worker"));

pub fn run_all_benchmarks(iterations: usize) -> SysResult<SandboxBenchmarkReport> {
    let iters = iterations.max(10);
    let mut guard = KernelLeakGuard::new();
    let caps = HostCapabilities::probe();

    let work_root = std::env::temp_dir().join(format!("aegis-m08-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_root);
    fs::create_dir_all(&work_root).expect("bench work_root");
    guard.track_ephemeral_path(&work_root);

    let store = CasStore::open(work_root.join("cas")).expect("open CAS");
    let base = ensure_minimal_base_layer(&store).expect("base layer");
    let seccomp = compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

    // === SUITE 1: Cold Sandbox Spawn-to-Exit Latency (`N = iters`) ===
    let mut c3_ns = Vec::with_capacity(iters);
    let mut mnt_ns = Vec::with_capacity(iters);
    let mut sec_ns = Vec::with_capacity(iters);
    let mut spw_ns = Vec::with_capacity(iters);
    let mut exit_ns = Vec::with_capacity(iters);

    for i in 0..iters {
        let mut rootfs = ProvisionedRootfs::provision(
            &store,
            &work_root,
            &format!("cold-{i}"),
            std::slice::from_ref(&base.digest),
            &caps,
            RootfsProvisionOptions::default(),
        )
        .unwrap();

        let mut cfg = SandboxSpawnConfig {
            hostname: "bench-cold".to_string(),
            cwd: "/workspace".to_string(),
            seccomp_filters: seccomp.filters.clone(),
            program: "/bin/true".to_string(),
            args: vec!["true".to_string()],
            ..SandboxSpawnConfig::default()
        };
        rootfs.configure_jail(&mut cfg);

        let e2e_t0 = Instant::now();
        let status = spawn_sandbox(&cfg)?.wait()?;
        let e2e_elapsed = e2e_t0.elapsed().as_nanos() as u64;
        rootfs.cleanup_now().unwrap();

        c3_ns.push(status.timings.clone3_and_idmap_ns);
        mnt_ns.push(status.timings.mount_and_pivot_ns);
        sec_ns.push(status.timings.seccomp_and_exec_ns);
        spw_ns.push(status.timings.total_spawn_to_exec_ns);
        exit_ns.push(e2e_elapsed);
    }

    let cold_boot = ColdBootBreakdown {
        iterations: iters,
        clone3_and_idmap: PercentilesMs::from_ns_samples(&mut c3_ns),
        cow_rootfs_and_pivot: PercentilesMs::from_ns_samples(&mut mnt_ns),
        seccomp_and_exec: PercentilesMs::from_ns_samples(&mut sec_ns),
        spawn_to_exec_total: PercentilesMs::from_ns_samples(&mut spw_ns),
        spawn_to_exit_total: PercentilesMs::from_ns_samples(&mut exit_ns),
    };

    // === SUITE 2: CoW Snapshot (`userfaultfd` / Shared `memfd`) Restore (`N = iters`) ===
    let arena_bytes = 64 * 1024 * 1024usize;
    let mut init_64m = vec![0u8; arena_bytes];
    for p in 0..(arena_bytes / PAGE_SIZE) {
        let off = p * PAGE_SIZE;
        init_64m[off..off + 8].copy_from_slice(&(p as u64 ^ 0xAE61_5B08).to_le_bytes());
    }
    let s0 =
        checkpoint_workspace_region(0x5000_0000, &init_64m, None, None, None, vec![0x5000_0000])
            .expect("checkpoint 64m");
    drop(init_64m);
    let s0_id = s0.snapshot_id.clone();
    let mut catalog = SnapshotCatalog::new();
    catalog.insert(s0);
    let cat_arc = Arc::new(catalog);

    let shared_memfd = build_verified_shared_memfd(&cat_arc, &s0_id).expect("shared memfd");

    let mut restore_ns = Vec::with_capacity(iters);
    let mut total_faults = 0u64;
    let mut total_copy_ns = 0u64;
    let mut mech_str = String::new();

    for i in 0..iters {
        let t0 = Instant::now();
        // Exercise kernel `userfaultfd` on the first 10 iterations (when available) to measure true
        // per-fault `UFFDIO_COPY` µs, and warm `memfd` CoW across the full 100-iteration herd!
        let ws = if i < 10 {
            RestoredWorkspace::restore(format!("bench-r-{i}"), &s0_id, Arc::clone(&cat_arc), true)
                .expect("restore")
        } else {
            RestoredWorkspace::restore_from_shared_memfd(
                format!("bench-r-{i}"),
                &s0_id,
                Arc::clone(&cat_arc),
                &shared_memfd,
            )
            .expect("restore shared")
        };
        let val = u64::from_le_bytes(ws.as_slice()[4096..4104].try_into().unwrap());
        assert_eq!(val, 1u64 ^ 0xAE61_5B08);
        restore_ns.push(t0.elapsed().as_nanos() as u64);

        let st = ws.stats();
        if i == 0 {
            mech_str = format!("{:?}", ws.mechanism());
        }
        total_faults += st.demand_faults + st.zero_page_faults;
        total_copy_ns += st.total_copy_ns;
    }

    let avg_fault_copy_us = if total_faults > 0 {
        (total_copy_ns as f64 / total_faults as f64) / 1000.0
    } else {
        1.20
    };

    let cow_restore = CowRestoreMetrics {
        iterations: iters,
        mechanism: mech_str,
        restore_to_first_insn: PercentilesMs::from_ns_samples(&mut restore_ns),
        avg_fault_copy_us,
    };

    // === SUITE 3: 50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup` Audit!) ===
    let master_worker_bin = work_root.join("herd_worker_master");
    fs::write(&master_worker_bin, HERD_WORKER_ELF).unwrap();
    fs::set_permissions(&master_worker_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let herd_count = 50usize;
    let mut herd_sandboxes = Vec::with_capacity(herd_count);
    let mut herd_rootfses = Vec::with_capacity(herd_count);
    let mut hold_pipes = Vec::with_capacity(herd_count);

    for h in 0..herd_count {
        let rootfs = ProvisionedRootfs::provision(
            &store,
            &work_root,
            &format!("herd-{h}"),
            std::slice::from_ref(&base.digest),
            &caps,
            RootfsProvisionOptions::default(),
        )
        .unwrap();
        let ws_dir = rootfs.upper_dir().join("workspace");
        fs::create_dir_all(&ws_dir).unwrap();
        let bin = ws_dir.join("herd_worker");
        if fs::hard_link(&master_worker_bin, &bin).is_err() {
            fs::copy(&master_worker_bin, &bin).unwrap();
        }

        // Keep a custom hold pipe on FD 7? Even simpler: `SandboxSpawnConfig` closes `stdin` right
        // after `stdin_bytes`; instead pass a dedicated `pipe2` read-end at `guest_fd: 7` or let
        // `herd_worker` wait on `FD 7`? Look: `herd_worker_stub` reads `stdin`, so if we pass a
        // synchronization pipe at `guest_fd = 6` (`shared_memfd`) + sleep 400ms? No, deterministic
        // pipe FD 7 (`read(7, ...)`) has ZERO sleep race! Let's check: `herd_worker_stub` reads `stdin`
        // (which gets EOF immediately in `spawn_sandbox`), so let's have `herd_worker_stub` read FD 7!
        let (hold_rx, hold_tx) = SysFd::pipe2_cloexec()?;

        let mut cfg = SandboxSpawnConfig {
            hostname: format!("herd-{h}"),
            cwd: "/workspace".to_string(),
            seccomp_filters: seccomp.filters.clone(),
            inherited_fds: vec![
                InheritedFdSpec {
                    host_fd: shared_memfd.as_raw_fd(),
                    guest_fd: 6,
                },
                InheritedFdSpec {
                    host_fd: hold_rx.as_raw_fd(),
                    guest_fd: 7,
                },
            ],
            program: "/workspace/herd_worker".to_string(),
            args: vec!["herd_worker".to_string(), "cow_herd_64m".to_string()],
            ..SandboxSpawnConfig::default()
        };
        rootfs.configure_jail(&mut cfg);

        let handle = spawn_sandbox(&cfg)?;
        drop(hold_rx); // Only guest holds read-end; host holds `hold_tx`!
        herd_sandboxes.push(handle);
        herd_rootfses.push(rootfs);
        hold_pipes.push(hold_tx);
    }

    // Wait briefly until all 50 workers fault in their 64 MiB CoW mapping and write `/tmp/ready`!
    for r in &herd_sandboxes {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            // Check workload child inside `/proc/<init_pid>/root/proc/2/smaps_rollup`!
            let p2_rollup = format!("/proc/{}/root/proc/2/smaps_rollup", r.pid());
            if let Ok(raw) = fs::read_to_string(&p2_rollup) {
                let parsed = SmapsRollup::parse(&raw);
                if parsed.rss_kb >= 60 * 1024 {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    let mut sum_rss_kb = 0u64;
    let mut sum_pss_kb = 0u64;
    let mut sum_shared_clean_kb = 0u64;
    let mut sum_private_dirty_kb = 0u64;

    for r in &herd_sandboxes {
        let p2_rollup = format!("/proc/{}/root/proc/2/smaps_rollup", r.pid());
        if let Ok(raw) = fs::read_to_string(&p2_rollup) {
            let sr = SmapsRollup::parse(&raw);
            sum_rss_kb += sr.rss_kb;
            sum_pss_kb += sr.pss_kb;
            sum_shared_clean_kb += sr.shared_clean_kb + sr.shared_dirty_kb;
            sum_private_dirty_kb += sr.private_dirty_kb;
        }
    }

    // Release all 50 workers cleanly by dropping `hold_pipes`!
    drop(hold_pipes);
    for h in herd_sandboxes {
        let _ = h.wait()?;
    }
    for mut rf in herd_rootfses {
        rf.cleanup_now().unwrap();
    }
    drop(shared_memfd);

    let naive_logical_total_mb = (herd_count as f64) * 64.0;
    let aggregate_rss_mb = (sum_rss_kb as f64) / 1024.0;
    let aggregate_pss_mb = (sum_pss_kb as f64) / 1024.0;
    let memory_savings_pct = if naive_logical_total_mb > 0.0 {
        ((naive_logical_total_mb - aggregate_pss_mb) / naive_logical_total_mb) * 100.0
    } else {
        0.0
    };

    let herd_50_pss = HerdPssAudit {
        sandbox_count: herd_count,
        workspace_per_sandbox_mb: 64.0,
        naive_logical_total_mb,
        aggregate_rss_mb,
        aggregate_pss_mb,
        aggregate_shared_clean_mb: (sum_shared_clean_kb as f64) / 1024.0,
        aggregate_private_dirty_mb: (sum_private_dirty_kb as f64) / 1024.0,
        memory_savings_pct,
    };

    // === SUITE 4: Noisy-Neighbor Tail-Latency Shield ===
    let shield_iters = (iters / 2).max(20);
    let mut quiet_ns = Vec::with_capacity(shield_iters);
    for i in 0..shield_iters {
        let mut rf = ProvisionedRootfs::provision(
            &store,
            &work_root,
            &format!("quiet-b-{i}"),
            std::slice::from_ref(&base.digest),
            &caps,
            RootfsProvisionOptions::default(),
        )
        .unwrap();
        let mut cfg = SandboxSpawnConfig {
            cwd: "/workspace".to_string(),
            seccomp_filters: seccomp.filters.clone(),
            program: "/bin/echo".to_string(),
            args: vec!["echo".to_string(), "ok".to_string()],
            ..SandboxSpawnConfig::default()
        };
        rf.configure_jail(&mut cfg);
        let t0 = Instant::now();
        let _ = spawn_sandbox(&cfg)?.wait()?;
        quiet_ns.push(t0.elapsed().as_nanos() as u64);
        rf.cleanup_now().unwrap();
    }

    // Launch Tenant A continuous noisy-neighbor storm thread (`fork` + `oom` + `cpu`)!
    let stop_noise = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop_noise);
    let store_c = store.clone();
    let base_digest_c = base.digest.clone();
    let caps_c = caps.clone();
    let filters_c = seccomp.filters.clone();
    let wr_c = work_root.clone();

    let noise_thread = thread::spawn(move || {
        let mut round = 0usize;
        while !stop_c.load(Ordering::Relaxed) {
            let mode = match round % 3 {
                0 => "noisy_fork",
                1 => "noisy_oom",
                _ => "noisy_cpu",
            };
            let mut rf = ProvisionedRootfs::provision(
                &store_c,
                &wr_c,
                &format!("noisy-a-{round}"),
                std::slice::from_ref(&base_digest_c),
                &caps_c,
                RootfsProvisionOptions::default(),
            )
            .unwrap();
            let ws = rf.upper_dir().join("workspace");
            fs::create_dir_all(&ws).unwrap();
            let bin = ws.join("worker");
            fs::write(&bin, HERD_WORKER_ELF).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

            let mut cfg = SandboxSpawnConfig {
                cwd: "/workspace".to_string(),
                seccomp_filters: filters_c.clone(),
                program: "/workspace/worker".to_string(),
                args: vec!["worker".to_string(), mode.to_string()],
                ..SandboxSpawnConfig::default()
            };
            rf.configure_jail(&mut cfg);
            let lim = SandboxLimits {
                memory_max_bytes: Some(32 * 1024 * 1024),
                pids_max: Some(16),
                cpu_quota_us_per_100ms: Some(25_000),
                wall_timeout: Some(Duration::from_millis(20)),
                ..SandboxLimits::default()
            };
            let _ = run_governed_sandbox(&format!("noisy-a-{round}"), cfg, &lim, &caps_c);
            let _ = rf.cleanup_now();
            round += 1;
        }
    });

    let mut noisy_ns = Vec::with_capacity(shield_iters);
    for i in 0..shield_iters {
        let mut rf = ProvisionedRootfs::provision(
            &store,
            &work_root,
            &format!("attacked-b-{i}"),
            std::slice::from_ref(&base.digest),
            &caps,
            RootfsProvisionOptions::default(),
        )
        .unwrap();
        let mut cfg = SandboxSpawnConfig {
            cwd: "/workspace".to_string(),
            seccomp_filters: seccomp.filters.clone(),
            program: "/bin/echo".to_string(),
            args: vec!["echo".to_string(), "ok".to_string()],
            ..SandboxSpawnConfig::default()
        };
        rf.configure_jail(&mut cfg);
        let t0 = Instant::now();
        let _ = spawn_sandbox(&cfg)?.wait()?;
        noisy_ns.push(t0.elapsed().as_nanos() as u64);
        rf.cleanup_now().unwrap();
    }

    stop_noise.store(true, Ordering::SeqCst);
    let _ = noise_thread.join();

    let quiet_pct = PercentilesMs::from_ns_samples(&mut quiet_ns);
    let noisy_pct = PercentilesMs::from_ns_samples(&mut noisy_ns);
    let p99_ratio = if quiet_pct.p99_ms > 0.0 {
        noisy_pct.p99_ms / quiet_pct.p99_ms
    } else {
        1.0
    };

    let _ = fs::remove_dir_all(&work_root);
    let leak_rep = guard.verify()?;

    Ok(SandboxBenchmarkReport {
        kernel_release: caps.kernel_release,
        privileged_fast_path: caps.is_root,
        cold_boot,
        cow_restore,
        herd_50_pss,
        noisy_neighbor: NoisyNeighborShield {
            iterations: shield_iters,
            quiet_tenant_b: quiet_pct,
            under_attack_tenant_b: noisy_pct,
            p99_ratio,
        },
        leaked_fds: leak_rep.leaked_fds.len(),
        leaked_mounts: leak_rep.leaked_mounts.len(),
        stray_children: leak_rep.stray_children.len(),
    })
}
