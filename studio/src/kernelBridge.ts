import initWasm, { AegisWasmStudio, initSync } from './wasm/aegis_wasm.js';
import type {
  CowSimulationSnapshot,
  EgressDecision,
  SeccompTraceBundle,
  StudioExploitEntry,
} from './types';

let initialized = false;

export async function ensureKernelWasmLoaded(wasmBytes?: BufferSource): Promise<void> {
  if (initialized) {
    return;
  }
  if (wasmBytes) {
    initSync({ module: wasmBytes });
    initialized = true;
    return;
  }
  await initWasm();
  initialized = true;
}

export class StudioKernelEngine {
  private readonly inner: AegisWasmStudio;

  constructor() {
    this.inner = new AegisWasmStudio();
  }

  compileAndTraceSeccomp(
    policyJson: string,
    arch: string,
    syscallNr: number,
    args: readonly bigint[],
  ): SeccompTraceBundle {
    const u64Arr = new BigUint64Array(args);
    return this.inner.compile_and_trace_seccomp(
      policyJson,
      arch,
      syscallNr >>> 0,
      u64Arr,
    ) as SeccompTraceBundle;
  }

  simulatePresetScenario(scenario: string, step: number): CowSimulationSnapshot {
    return this.inner.simulate_cow_branch_tree(scenario, step >>> 0) as CowSimulationSnapshot;
  }

  interactiveSnapshot(): CowSimulationSnapshot {
    return this.inner.simulate_cow_branch_tree('interactive', 0) as CowSimulationSnapshot;
  }

  selectBranch(branchId: string): CowSimulationSnapshot {
    return this.inner.select_branch(branchId) as CowSimulationSnapshot;
  }

  forkActiveBranch(label = 'mcts'): CowSimulationSnapshot {
    return this.inner.fork_active_branch(label) as CowSimulationSnapshot;
  }

  mutateActive128Kb(): CowSimulationSnapshot {
    return this.inner.mutate_active_128kb() as CowSimulationSnapshot;
  }

  hibernateActiveBranch(): CowSimulationSnapshot {
    return this.inner.hibernate_active_branch() as CowSimulationSnapshot;
  }

  wakeActiveBranchUffd(): CowSimulationSnapshot {
    return this.inner.wake_active_branch_uffd() as CowSimulationSnapshot;
  }

  replayKernelTrace(traceJsonl: string): CowSimulationSnapshot {
    return this.inner.replay_kernel_trace(traceJsonl) as CowSimulationSnapshot;
  }

  evaluateEgressPacket(
    policyJson: string,
    domain: string,
    resolvedIp: string,
    port: number,
  ): EgressDecision {
    return this.inner.evaluate_egress_packet(
      policyJson,
      domain,
      resolvedIp,
      port,
    ) as EgressDecision;
  }

  listRedTeamExploits(): StudioExploitEntry[] {
    return this.inner.list_redteam_exploits() as StudioExploitEntry[];
  }
}
