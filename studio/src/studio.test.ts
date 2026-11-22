import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import redteamJson from '../../docs/security/redteam_report.json';
import benchJson from '../../docs/benchmarks/sandbox_perf.json';
import { StudioApp } from './app';
import { ensureKernelWasmLoaded, StudioKernelEngine } from './kernelBridge';
import type { RedTeamReportJson, SandboxBenchmarkJson } from './types';

const here = dirname(fileURLToPath(import.meta.url));

beforeAll(async () => {
  Object.defineProperty(HTMLCanvasElement.prototype, 'getContext', {
    configurable: true,
    value: () => ({
      fillStyle: '#000',
      fillRect: () => {},
    }),
  });
  const wasmPath = resolve(here, 'wasm', 'aegis_wasm_bg.wasm');
  const bytes = readFileSync(wasmPath);
  await ensureKernelWasmLoaded(bytes);
});

describe('AegisBox WASM Kernel Studio (M09)', () => {
  it('compiles and traces balanced binary-search cBPF Seccomp bytecode in WASM', () => {
    const engine = new StudioKernelEngine();
    const ptrace = engine.compileAndTraceSeccomp('default', 'x86_64', 101, [0n, 1n]);
    expect(ptrace.verdict_label).toBe('SECCOMP_RET_KILL_PROCESS');
    expect(ptrace.max_path_instructions).toBeLessThan(18);
    expect(ptrace.trace.steps.length).toBeGreaterThan(2);

    const readOk = engine.compileAndTraceSeccomp('default', 'x86_64', 0, [0n, 0n, 64n]);
    expect(readOk.verdict_label).toBe('SECCOMP_RET_ALLOW');
  });

  it('drives the 4,096-page CoW MCTS branching matrix and SSRF firewall in WASM', () => {
    const engine = new StudioKernelEngine();
    const s0 = engine.interactiveSnapshot();
    expect(s0.grid_states).toHaveLength(4096);

    const forked = engine.forkActiveBranch('candidate');
    expect(forked.branches.length).toBeGreaterThan(s0.branches.length);

    const mutated = engine.mutateActive128Kb();
    expect(mutated.total_wp_splits).toBeGreaterThanOrEqual(s0.total_wp_splits + 32);

    const blockedImds = engine.evaluateEgressPacket(
      'default',
      'static.crates.io',
      '169.254.169.254',
      80,
    );
    expect(blockedImds.allowed).toBe(false);
  });

  it('renders all 3 Studio views cleanly against real M06 & M08 JSON artifacts', () => {
    document.body.innerHTML = '<div id="app"></div>';
    const root = document.getElementById('app')!;
    const engine = new StudioKernelEngine();
    const app = new StudioApp(
      root,
      engine,
      redteamJson as unknown as RedTeamReportJson,
      benchJson as unknown as SandboxBenchmarkJson,
    );
    app.mount();

    // View 1: CoW Page-Grid & MCTS Tree
    expect(root.textContent).toContain('Virtual Memory Page Matrix');
    expect(root.querySelector('#cow-page-canvas')).not.toBeNull();
    (root.querySelector('#btn-fork-branch') as HTMLButtonElement).click();
    expect(root.textContent).toContain('mcts');

    // View 2: Seccomp-BPF Disassembler & Live Exploit Stepper
    app.switchTab('seccomp');
    expect(root.textContent).toContain('Binary-Search cBPF Seccomp Bytecode');
    expect(root.textContent).toContain('SECCOMP_RET_');

    // View 3: Red-Team Attestation & Real Kernel Benchmark Explorer
    app.switchTab('attestation');
    expect(root.textContent).toContain('Red-Team Containment Matrix');
    expect(root.textContent).toContain('Hardware-Verified Kernel Benchmarks');
  });
});
