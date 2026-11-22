export interface BranchNodeSummary {
  branch_id: string;
  parent_id: string | null;
  state: string;
  logical_pages: number;
  shared_cow_pages: number;
  zero_pages: number;
  prefetched_pages: number;
  private_dirty_pages: number;
  demand_faults: number;
  prefetch_hits: number;
}

export interface CowSimulationSnapshot {
  active_branch: string;
  step: number;
  branches: BranchNodeSummary[];
  grid_states: number[];
  logical_total_kb: number;
  physical_host_pss_kb: number;
  deduplication_savings_pct: number;
  total_demand_faults: number;
  total_prefetch_pages: number;
  total_zero_skips: number;
  total_wp_splits: number;
}

export interface DisassembledBpfInsn {
  pc: number;
  code: number;
  jt: number;
  jf: number;
  k: number;
  asm: string;
}

export interface BpfTreeNodeMeta {
  node_id: number;
  pc: number;
  kind: string;
  pivot_or_start: number;
  range_end: number;
  left_child: number | null;
  right_child: number | null;
}

export interface TraceStep {
  pc: number;
  asm: string;
  acc_before: number;
  acc_after: number;
  branch_taken: boolean | null;
  next_pc: number | null;
}

export interface SeccompTraceBundle {
  arch: string;
  syscall_nr: number;
  syscall_name: string;
  instruction_count: number;
  max_path_instructions: number;
  dispatch_leaves: number;
  verdict_label: string;
  instructions: DisassembledBpfInsn[];
  tree_nodes: BpfTreeNodeMeta[];
  trace: {
    raw_return: number;
    steps_executed: number;
    steps: TraceStep[];
  };
}

export interface StudioExploitEntry {
  id: string;
  name: string;
  class_label: string;
  primary_defense: string;
  syscall_nr: number;
  syscall_name: string;
  arg0_hex: string;
  arg1_hex: string;
}

export interface EgressDecision {
  allowed: boolean;
  category: string | null;
  reason: string;
}

export interface ScenarioAttestation {
  id: string;
  name: string;
  class: string;
  primary_defense: string;
  contained: boolean;
  mechanism_observed: string;
  duration_ms: number;
}

export interface RedTeamReportJson {
  kernel_release: string;
  privileged_fast_path: boolean;
  total_scenarios: number;
  contained_scenarios: number;
  containment_rate_pct: number;
  fuzzer: {
    iterations: number;
    blocked_calls: number;
    sigsys_traps: number;
    vm_differential_checks: number;
    escaped_calls: number;
    duration_ms: number;
  };
  leaked_fds: number;
  leaked_mounts: number;
  stray_children: number;
  scenarios: ScenarioAttestation[];
}

export interface PercentilesMs {
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  min_ms: number;
  max_ms: number;
}

export interface SandboxBenchmarkJson {
  kernel_release: string;
  privileged_fast_path: boolean;
  cold_boot: {
    iterations: number;
    clone3_and_idmap: PercentilesMs;
    cow_rootfs_and_pivot: PercentilesMs;
    seccomp_and_exec: PercentilesMs;
    spawn_to_exec_total: PercentilesMs;
    spawn_to_exit_total: PercentilesMs;
  };
  cow_restore: {
    iterations: number;
    mechanism: string;
    restore_to_first_insn: PercentilesMs;
    avg_fault_copy_us: number;
  };
  herd_50_pss: {
    sandbox_count: number;
    workspace_per_sandbox_mb: number;
    naive_logical_total_mb: number;
    aggregate_rss_mb: number;
    aggregate_pss_mb: number;
    aggregate_shared_clean_mb: number;
    aggregate_private_dirty_mb: number;
    memory_savings_pct: number;
  };
  noisy_neighbor: {
    iterations: number;
    quiet_tenant_b: PercentilesMs;
    under_attack_tenant_b: PercentilesMs;
    p99_ratio: number;
  };
  leaked_fds: number;
  leaked_mounts: number;
  stray_children: number;
}
