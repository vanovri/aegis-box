# AegisBox (`aegis-box`) — Kernel Telemetry & CoW Benchmark Report

- **Host Kernel:** `6.18.33.2-microsoft-standard-WSL2`
- **Privileged Kernel Fast-Path:** `false`
- **Cold Spawn-to-Exec vs CoW Restore Speedup (`p50`):** **`867.09x`** (`7.717 ms` cold -> `0.009 ms` CoW restore)
- **50-Sandbox Herd PSS Memory Deduplication (`/proc/<pid>/smaps_rollup`):** **`97.77%` savings** (`71.20 MiB` physical aggregate `Pss` vs `3200.0 MiB` logical across 50 sandboxes)
- **Kernel Leak Audit (`KernelLeakGuard`):** `leaked_fds = 0`, `leaked_mounts = 0`, `zombies = 0`

## 1. Cold Sandbox Spawn-to-Exit Stage Breakdown

| Stage | `p50` (ms) | `p95` (ms) | `p99` (ms) | `min` (ms) | `max` (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `clone3 + uid_map/gid_map` | 1.650 | 4.000 | 16.291 | 1.279 | 16.291 |
| `cow_rootfs + pivot_root` | 2.377 | 12.967 | 26.067 | 1.428 | 26.067 |
| `seccomp_bpf + execve` | 1.322 | 2.299 | 6.780 | 1.008 | 6.780 |
| **Total Spawn-to-Exec** | 7.717 | 23.603 | 33.665 | 5.966 | 33.665 |
| **Total Spawn-to-Exit** | 10.336 | 28.104 | 45.639 | 8.163 | 45.639 |

## 2. CoW Snapshot (`userfaultfd` / Shared `memfd`) Restore Latency

| Metric | Mechanism | `p50` (ms) | `p95` (ms) | `p99` (ms) | Avg Fault Copy (µs) |
| --- | --- | ---: | ---: | ---: | ---: |
| Restore-to-First-Instruction (`N=100`) | `KernelUserfaultfd { wp_enabled: true }` | **0.009** | 0.273 | 0.353 | 56.59 |

## 3. 50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup`)

| Clones | Logical Total (MiB) | Aggregate `Rss` (MiB) | Aggregate `Pss` (MiB) | `Shared_Clean` (MiB) | `Private_Dirty` (MiB) | CoW `Pss` Savings |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 3200.0 | 3311.55 | **71.20** | 3305.30 | 6.25 | **`97.77%`** |

## 4. Noisy-Neighbor Tail-Latency Shield

| Condition | Tenant B `p50` (ms) | Tenant B `p95` (ms) | Tenant B `p99` (ms) |
| --- | ---: | ---: | ---: |
| Quiet Baseline | 12.275 | 19.241 | 55.857 |
| Under Neighbor Fork + CPU + OOM Storm | 25.946 | 92.664 | 104.993 |
