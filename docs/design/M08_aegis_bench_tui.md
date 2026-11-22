# M08 Kernel Design & Telemetry Specification — `crates/aegis-bench` & `crates/aegis-tui`

## 1. Scope & Measurement Integrity
`aegis-bench` and `aegis-tui` provide hardware-verified latency profiling, kernel `/proc/<pid>/smaps_rollup` Proportional Set Size (`PSS`) CoW memory deduplication auditing, noisy-neighbor tail-latency shielding benchmarks, and the `aegis-top` 4-panel terminal operator cockpit.

Both crates enforce `#![deny(unsafe_code)]` and execute under `KernelLeakGuard`.

## 2. Four-Suite Release Kernel Benchmark (`aegis-bench`)
1. **Cold Sandbox Spawn-to-Exit (`N = 100`):**
   Captures `p50`, `p95`, and `p99` latencies across `clone3 + uid_map`, `overlayfs/CoW + pivot_root`, `seccomp + execve`, and total end-to-end exit.
2. **CoW Snapshot Restore-to-First-Instruction (`N = 100`):**
   Measures `RestoredWorkspace` restore latency (`µs` / `ms`) until the first post-snapshot memory read completes, plus per-fault `UFFDIO_COPY` / CoW latency.
3. **50-Sandbox Herd Memory Density (`/proc/<pid>/smaps_rollup`):**
   Spawns 50 live isolated `AegisBox` sandboxes simultaneously mapping and touching a 64 MiB initialized snapshot (`3,200 MiB` logical memory), sums `Rss`, `Pss`, `Shared_Clean`, and `Private_Dirty` across all 50 `/proc/<pid>/smaps_rollup` kernel reports, and verifies **> 90% aggregate `Pss` memory deduplication**.
4. **Noisy-Neighbor Tail-Latency Shield:**
   Compares Tenant B's `p50`/`p95`/`p99` execution latency in quiet isolation versus under continuous concurrent Tenant A fork-bombs, CPU spin loops, and 256 MiB dirty-memory OOM storms.

## 3. `aegis-top` 4-Panel Cockpit (`aegis-tui`)
Built on `ratatui` + `crossterm` with both live `aegisd` polling and self-contained `--demo-workload` execution, verified headlessly on a `120x40` `TestBackend` grid.
