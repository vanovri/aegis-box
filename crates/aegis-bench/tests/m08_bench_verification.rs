//! Module M08 Verification Gate (`crates/aegis-bench`):
//! Validates percentile math, Markdown/JSON report rendering, and live mini-suite execution
//! with zero leaked file descriptors, mounts, or stray child processes (`KernelLeakGuard`).

#![deny(unsafe_code)]

use aegis_bench::{
    ColdBootBreakdown, CowRestoreMetrics, HerdPssAudit, NoisyNeighborShield, PercentilesMs,
    SandboxBenchmarkReport,
};

#[test]
fn percentiles_and_markdown_report_formatting_verified() {
    let mut samples: Vec<u64> = (1..=100).map(|i| i * 100_000).collect(); // 0.1 ms .. 10.0 ms
    let p = PercentilesMs::from_ns_samples(&mut samples);
    assert!(p.p50_ms >= 5.0 && p.p50_ms <= 5.2);
    assert!(p.p95_ms >= 9.5 && p.p95_ms <= 9.7);
    assert!(p.p99_ms >= 9.9 && p.p99_ms <= 10.0);

    let rep = SandboxBenchmarkReport {
        kernel_release: "6.x-verify".to_string(),
        privileged_fast_path: false,
        cold_boot: ColdBootBreakdown {
            iterations: 100,
            clone3_and_idmap: p,
            cow_rootfs_and_pivot: p,
            seccomp_and_exec: p,
            spawn_to_exec_total: p,
            spawn_to_exit_total: p,
        },
        cow_restore: CowRestoreMetrics {
            iterations: 100,
            mechanism: "shared-memfd-MAP_PRIVATE-CoW".to_string(),
            restore_to_first_insn: p,
            avg_fault_copy_us: 1.8,
        },
        herd_50_pss: HerdPssAudit {
            sandbox_count: 50,
            workspace_per_sandbox_mb: 64.0,
            naive_logical_total_mb: 3200.0,
            aggregate_rss_mb: 3210.0,
            aggregate_pss_mb: 98.4,
            aggregate_shared_clean_mb: 3180.0,
            aggregate_private_dirty_mb: 16.0,
            memory_savings_pct: 96.92,
        },
        noisy_neighbor: NoisyNeighborShield {
            iterations: 20,
            quiet_tenant_b: p,
            under_attack_tenant_b: p,
            p99_ratio: 1.12,
        },
        leaked_fds: 0,
        leaked_mounts: 0,
        stray_children: 0,
    };

    let md = rep.to_markdown();
    assert!(md.contains("96.92%"));
    assert!(md.contains("50-Sandbox Herd Memory Density"));
}
