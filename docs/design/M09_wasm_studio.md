# Module M09 Design Document — `crates/aegis-wasm` & `studio/`

## 1. Architectural Purpose
Module M09 compiles AegisBox's portable kernel subsystems (`aegis-sys::seccomp`, `aegis-uffd::{format, sim}`, `aegis-net::firewall`, `aegis-adversary::REDTEAM_CATALOG`) directly to `wasm32-unknown-unknown` with `#![deny(unsafe_code)]` and zero `libc` symbols leaked, powering **AegisBox Kernel & CoW Snapshot Studio** (`studio/`): a static TypeScript + Vite workbench deployable on any OS.

## 2. WASM Kernel Engine (`AegisWasmStudio`)
- `compile_and_trace_seccomp(policy_json, arch, syscall_nr, args) -> JsValue`:
  Compiles either the built-in 360-rule `default_sandbox_policy` or custom JSON policy into balanced binary-search `cBPF` `SockFilter` instructions, disassembles every instruction, exports BST `tree_nodes`, and runs `execute_and_trace` returning register `A` state and taken/not-taken jump paths down to `SECCOMP_RET_ALLOW` / `ERRNO` / `KILL_PROCESS`.
- `simulate_cow_branch_tree(scenario, step) -> JsValue` & interactive stateful mutators (`fork_branch`, `mutate_branch_128kb`, `hibernate_branch`, `wake_branch`, `select_branch`):
  Drives the 4,096-page (`64x64` = `16 MiB` zoomed window) `CowBranchSimulator` modeling `Unmapped`, `ZeroPage`, `SharedCow`, `UffdFaulting`, `Prefetched`, and `PrivateDirty` PTE transitions alongside real-time Logical RAM vs Physical Host PSS savings.
- `replay_kernel_trace(trace_jsonl) -> JsValue`:
  Replays live `JSONL` `FaultTraceEvent` streams captured from `aegis-uffd` / `aegis-daemon`.
- `evaluate_egress_packet(policy_json, domain, resolved_ip, port) -> JsValue`:
  Evaluates live SSRF / Cloud IMDS (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`) / RFC1918 / DNS-rebinding rules in the browser.

## 3. Studio Workbench (`studio/`)
1. **CoW Memory Page-Grid & MCTS Branching Visualizer:** 60 FPS HTML5 `<canvas>` rendering all 4,096 `4 KiB` PTE cells + interactive MCTS Sandbox Tree (`Fork Sandbox Branch`, `Mutate 128 KB Heap`, `Hibernate Idle Branch`, `Wake via userfaultfd`) + live Logical vs Host PSS deduplication meter.
2. **Seccomp-BPF Binary-Search Disassembler & Live Exploit Stepper:** Interactive selector across all 44 Red-Team exploits highlighting the exact `O(log2 N)` jump path through compiled `cBPF` instructions.
3. **Red-Team Attestation & Real Kernel Benchmark Explorer:** Directly loads and renders real machine-verified JSON artifacts from `docs/security/redteam_report.json` (`M06`) and `docs/benchmarks/sandbox_perf.json` (`M08`).
