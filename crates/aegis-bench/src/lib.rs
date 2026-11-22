//! `aegis-bench`: Hardware-verified Cold-Boot vs CoW Restore Profiler,
//! 50-Sandbox `/proc/<pid>/smaps_rollup` PSS Deduplication Auditor, and Noisy-Neighbor Harness.

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PercentilesMs {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

impl PercentilesMs {
    pub fn from_ns_samples(samples_ns: &mut [u64]) -> Self {
        if samples_ns.is_empty() {
            return Self::default();
        }
        samples_ns.sort_unstable();
        let n = samples_ns.len();
        let to_ms = |ns: u64| (ns as f64) / 1_000_000.0;
        Self {
            p50_ms: to_ms(samples_ns[(n * 50 / 100).min(n - 1)]),
            p95_ms: to_ms(samples_ns[(n * 95 / 100).min(n - 1)]),
            p99_ms: to_ms(samples_ns[(n * 99 / 100).min(n - 1)]),
            min_ms: to_ms(samples_ns[0]),
            max_ms: to_ms(samples_ns[n - 1]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColdBootBreakdown {
    pub iterations: usize,
    pub clone3_and_idmap: PercentilesMs,
    pub cow_rootfs_and_pivot: PercentilesMs,
    pub seccomp_and_exec: PercentilesMs,
    pub spawn_to_exec_total: PercentilesMs,
    pub spawn_to_exit_total: PercentilesMs,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CowRestoreMetrics {
    pub iterations: usize,
    pub mechanism: String,
    pub restore_to_first_insn: PercentilesMs,
    pub avg_fault_copy_us: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HerdPssAudit {
    pub sandbox_count: usize,
    pub workspace_per_sandbox_mb: f64,
    pub naive_logical_total_mb: f64,
    pub aggregate_rss_mb: f64,
    pub aggregate_pss_mb: f64,
    pub aggregate_shared_clean_mb: f64,
    pub aggregate_private_dirty_mb: f64,
    pub memory_savings_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoisyNeighborShield {
    pub iterations: usize,
    pub quiet_tenant_b: PercentilesMs,
    pub under_attack_tenant_b: PercentilesMs,
    pub p99_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxBenchmarkReport {
    pub kernel_release: String,
    pub privileged_fast_path: bool,
    pub cold_boot: ColdBootBreakdown,
    pub cow_restore: CowRestoreMetrics,
    pub herd_50_pss: HerdPssAudit,
    pub noisy_neighbor: NoisyNeighborShield,
    pub leaked_fds: usize,
    pub leaked_mounts: usize,
    pub stray_children: usize,
}

impl SandboxBenchmarkReport {
    pub fn to_markdown(&self) -> String {
        let mut md = String::with_capacity(4096);
        md.push_str("# AegisBox (`aegis-box`) — Kernel Telemetry & CoW Benchmark Report\n\n");
        md.push_str(&format!("- **Host Kernel:** `{}`\n", self.kernel_release));
        md.push_str(&format!(
            "- **Privileged Kernel Fast-Path:** `{}`\n",
            self.privileged_fast_path
        ));
        md.push_str(&format!(
            "- **Cold Spawn-to-Exec vs CoW Restore Speedup (`p50`):** **`{:.2}x`** (`{:.3} ms` cold -> `{:.3} ms` CoW restore)\n",
            if self.cow_restore.restore_to_first_insn.p50_ms > 0.0 {
                self.cold_boot.spawn_to_exec_total.p50_ms / self.cow_restore.restore_to_first_insn.p50_ms
            } else {
                0.0
            },
            self.cold_boot.spawn_to_exec_total.p50_ms,
            self.cow_restore.restore_to_first_insn.p50_ms
        ));
        md.push_str(&format!(
            "- **50-Sandbox Herd PSS Memory Deduplication (`/proc/<pid>/smaps_rollup`):** **`{:.2}%` savings** (`{:.2} MiB` physical aggregate `Pss` vs `{:.1} MiB` logical across 50 sandboxes)\n",
            self.herd_50_pss.memory_savings_pct,
            self.herd_50_pss.aggregate_pss_mb,
            self.herd_50_pss.naive_logical_total_mb
        ));
        md.push_str(&format!(
            "- **Kernel Leak Audit (`KernelLeakGuard`):** `leaked_fds = {}`, `leaked_mounts = {}`, `zombies = {}`\n\n",
            self.leaked_fds, self.leaked_mounts, self.stray_children
        ));

        md.push_str("## 1. Cold Sandbox Spawn-to-Exit Stage Breakdown\n\n");
        md.push_str("| Stage | `p50` (ms) | `p95` (ms) | `p99` (ms) | `min` (ms) | `max` (ms) |\n");
        md.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        let rows = [
            (
                "`clone3 + uid_map/gid_map`",
                &self.cold_boot.clone3_and_idmap,
            ),
            (
                "`cow_rootfs + pivot_root`",
                &self.cold_boot.cow_rootfs_and_pivot,
            ),
            ("`seccomp_bpf + execve`", &self.cold_boot.seccomp_and_exec),
            (
                "**Total Spawn-to-Exec**",
                &self.cold_boot.spawn_to_exec_total,
            ),
            (
                "**Total Spawn-to-Exit**",
                &self.cold_boot.spawn_to_exit_total,
            ),
        ];
        for (label, p) in rows {
            md.push_str(&format!(
                "| {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} |\n",
                label, p.p50_ms, p.p95_ms, p.p99_ms, p.min_ms, p.max_ms
            ));
        }

        md.push_str("\n## 2. CoW Snapshot (`userfaultfd` / Shared `memfd`) Restore Latency\n\n");
        md.push_str(
            "| Metric | Mechanism | `p50` (ms) | `p95` (ms) | `p99` (ms) | Avg Fault Copy (µs) |\n",
        );
        md.push_str("| --- | --- | ---: | ---: | ---: | ---: |\n");
        md.push_str(&format!(
            "| Restore-to-First-Instruction (`N={}`) | `{}` | **{:.3}** | {:.3} | {:.3} | {:.2} |\n",
            self.cow_restore.iterations,
            self.cow_restore.mechanism,
            self.cow_restore.restore_to_first_insn.p50_ms,
            self.cow_restore.restore_to_first_insn.p95_ms,
            self.cow_restore.restore_to_first_insn.p99_ms,
            self.cow_restore.avg_fault_copy_us
        ));

        md.push_str("\n## 3. 50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup`)\n\n");
        md.push_str("| Clones | Logical Total (MiB) | Aggregate `Rss` (MiB) | Aggregate `Pss` (MiB) | `Shared_Clean` (MiB) | `Private_Dirty` (MiB) | CoW `Pss` Savings |\n");
        md.push_str("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        md.push_str(&format!(
            "| {} | {:.1} | {:.2} | **{:.2}** | {:.2} | {:.2} | **`{:.2}%`** |\n",
            self.herd_50_pss.sandbox_count,
            self.herd_50_pss.naive_logical_total_mb,
            self.herd_50_pss.aggregate_rss_mb,
            self.herd_50_pss.aggregate_pss_mb,
            self.herd_50_pss.aggregate_shared_clean_mb,
            self.herd_50_pss.aggregate_private_dirty_mb,
            self.herd_50_pss.memory_savings_pct
        ));

        md.push_str("\n## 4. Noisy-Neighbor Tail-Latency Shield\n\n");
        md.push_str(
            "| Condition | Tenant B `p50` (ms) | Tenant B `p95` (ms) | Tenant B `p99` (ms) |\n",
        );
        md.push_str("| --- | ---: | ---: | ---: |\n");
        md.push_str(&format!(
            "| Quiet Baseline | {:.3} | {:.3} | {:.3} |\n",
            self.noisy_neighbor.quiet_tenant_b.p50_ms,
            self.noisy_neighbor.quiet_tenant_b.p95_ms,
            self.noisy_neighbor.quiet_tenant_b.p99_ms
        ));
        md.push_str(&format!(
            "| Under Neighbor Fork + CPU + OOM Storm | {:.3} | {:.3} | {:.3} |\n",
            self.noisy_neighbor.under_attack_tenant_b.p50_ms,
            self.noisy_neighbor.under_attack_tenant_b.p95_ms,
            self.noisy_neighbor.under_attack_tenant_b.p99_ms
        ));

        md
    }
}

#[cfg(target_os = "linux")]
mod linux_bench;

#[cfg(target_os = "linux")]
pub use linux_bench::run_all_benchmarks;
