# AegisBox (`aegis-box`) — Kernel Telemetry & CoW Benchmark Report

- **Host Kernel:** `6.18.33.2-microsoft-standard-WSL2`
- **Privileged Kernel Fast-Path:** `false`
- **Cold Spawn-to-Exec vs CoW Restore Speedup (`p50`):** **`524.59x`** (`4.092 ms` cold -> `0.008 ms` CoW restore)
- **50-Sandbox Herd PSS Memory Deduplication (`/proc/<pid>/smaps_rollup`):** **`97.77%` savings** (`71.23 MiB` physical aggregate `Pss` vs `3200.0 MiB` logical across 50 sandboxes)
- **Kernel Leak Audit (`KernelLeakGuard`):** `leaked_fds = 0`, `leaked_mounts = 0`, `zombies = 0`

## 1. Cold Sandbox Spawn-to-Exit Stage Breakdown

| Stage | `p50` (ms) | `p95` (ms) | `p99` (ms) | `min` (ms) | `max` (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `clone3 + uid_map/gid_map` | 0.855 | 1.262 | 1.364 | 0.690 | 1.364 |
| `cow_rootfs + pivot_root` | 1.149 | 2.056 | 4.351 | 0.806 | 4.351 |
| `seccomp_bpf + execve` | 0.776 | 1.032 | 1.135 | 0.538 | 1.135 |
| **Total Spawn-to-Exec** | 4.092 | 5.096 | 7.993 | 3.079 | 7.993 |
| **Total Spawn-to-Exit** | 5.340 | 6.286 | 9.338 | 4.265 | 9.338 |

## 2. CoW Snapshot (`userfaultfd` / Shared `memfd`) Restore Latency

| Metric | Mechanism | `p50` (ms) | `p95` (ms) | `p99` (ms) | Avg Fault Copy (µs) |
| --- | --- | ---: | ---: | ---: | ---: |
| Restore-to-First-Instruction (`N=100`) | `KernelUserfaultfd { wp_enabled: true }` | **0.008** | 0.180 | 0.264 | 41.30 |

## 3. 50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup`)

| Clones | Logical Total (MiB) | Aggregate `Rss` (MiB) | Aggregate `Pss` (MiB) | `Shared_Clean` (MiB) | `Private_Dirty` (MiB) | CoW `Pss` Savings |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 3200.0 | 3311.70 | **71.23** | 3305.41 | 6.29 | **`97.77%`** |

## 4. Noisy-Neighbor Tail-Latency Shield

| Condition | Tenant B `p50` (ms) | Tenant B `p95` (ms) | Tenant B `p99` (ms) |
| --- | ---: | ---: | ---: |
| Quiet Baseline | 6.900 | 7.598 | 7.772 |
| Under Neighbor Fork + CPU + OOM Storm | 8.527 | 12.840 | 24.171 |
