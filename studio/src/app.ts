import type { StudioKernelEngine } from './kernelBridge';
import type {
  CowSimulationSnapshot,
  RedTeamReportJson,
  SandboxBenchmarkJson,
  SeccompTraceBundle,
  StudioExploitEntry,
} from './types';

export type StudioTab = 'cow' | 'seccomp' | 'attestation';

const PTE_COLORS: readonly string[] = [
  '#11161f', // 0 Unmapped
  '#1e3a5f', // 1 ZeroPage (UFFDIO_ZEROPAGE)
  '#0d9488', // 2 Shared Snapshot CoW
  '#f59e0b', // 3 UFFD Faulting (UFFDIO_COPY)
  '#38bdf8', // 4 Speculative Prefetch (+8 cluster)
  '#f43f5e', // 5 Private Dirty Copy (UFFDIO_WRITEPROTECT)
];

const PTE_NAMES: readonly string[] = [
  'Unmapped PTE',
  'ZeroPage (UFFDIO_ZEROPAGE)',
  'Shared Snapshot CoW (memfd)',
  'UFFD Demand Faulting (UFFDIO_COPY)',
  'Speculative Prefetch (+8 pages)',
  'Private Dirty Copy (UFFDIO_WRITEPROTECT)',
];

const SAMPLE_TRACE_JSONL = [
  '{"seq":1,"timestamp_us":120,"branch_id":"B1-agent","parent_branch_id":"S0-root","kind":"BranchForked","page_index":0,"cluster_len":1,"latency_ns":420}',
  '{"seq":2,"timestamp_us":185,"branch_id":"B1-agent","parent_branch_id":"S0-root","kind":"SpeculativePrefetch","page_index":64,"cluster_len":8,"latency_ns":1900}',
  '{"seq":3,"timestamp_us":240,"branch_id":"B1-agent","parent_branch_id":"S0-root","kind":"WriteProtectCowSplit","page_index":96,"cluster_len":24,"latency_ns":3100}',
  '{"seq":4,"timestamp_us":410,"branch_id":"B2-agent","parent_branch_id":"S0-root","kind":"BranchForked","page_index":0,"cluster_len":1,"latency_ns":390}',
  '{"seq":5,"timestamp_us":520,"branch_id":"B2-agent","parent_branch_id":"S0-root","kind":"WriteProtectCowSplit","page_index":256,"cluster_len":16,"latency_ns":2600}',
].join('\n');

function esc(raw: string | number): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export class StudioApp {
  private readonly root: HTMLElement;
  private readonly engine: StudioKernelEngine;
  private readonly redteamReport: RedTeamReportJson;
  private readonly benchReport: SandboxBenchmarkJson;
  private readonly exploits: StudioExploitEntry[];

  private activeTab: StudioTab = 'cow';
  private cowSnap: CowSimulationSnapshot;
  private selectedExploitIdx = 0;
  private currentTrace: SeccompTraceBundle;
  private egressStatusText = '';
  private hoveredPageInfo = 'Hover any 4 KiB cell in the 64x64 matrix (16 MiB window @ 0x7000_0000)';
  private rafHandle: number | null = null;

  constructor(
    root: HTMLElement,
    engine: StudioKernelEngine,
    redteamReport: RedTeamReportJson,
    benchReport: SandboxBenchmarkJson,
  ) {
    this.root = root;
    this.engine = engine;
    this.redteamReport = redteamReport;
    this.benchReport = benchReport;
    this.exploits = engine.listRedTeamExploits();
    this.cowSnap = engine.interactiveSnapshot();

    const first = this.exploits[0];
    this.currentTrace = engine.compileAndTraceSeccomp(
      'default',
      'x86_64',
      first ? first.syscall_nr : 101,
      first ? [BigInt(first.arg0_hex), BigInt(first.arg1_hex)] : [0n, 0n],
    );
    const initEg = engine.evaluateEgressPacket(
      'default',
      'static.crates.io',
      '169.254.169.254',
      80,
    );
    this.egressStatusText = `allowed=${initEg.allowed} | category=${initEg.category ?? 'NONE'} | ${initEg.reason}`;
  }

  mount(): void {
    this.render();
  }

  switchTab(tab: StudioTab): void {
    this.activeTab = tab;
    this.render();
  }

  private render(): void {
    if (this.rafHandle !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this.rafHandle);
      this.rafHandle = null;
    }

    this.root.innerHTML = `
      <div class="studio-shell">
        <header class="topbar">
          <div class="brand">
            <span class="brand-mark">AEGIS-WASM</span>
            <div>
              <div class="brand-title">AegisBox Kernel &amp; CoW Snapshot Studio</div>
              <div class="brand-sub">userfaultfd MCTS Pager • O(log2 N) cBPF Seccomp VM • 44-Vector Red-Team Attestation</div>
            </div>
          </div>
          <nav class="nav-tabs" role="tablist">
            <button class="nav-tab ${this.activeTab === 'cow' ? 'active' : ''}" data-tab="cow">
              1. CoW Page-Grid &amp; MCTS Tree
            </button>
            <button class="nav-tab ${this.activeTab === 'seccomp' ? 'active' : ''}" data-tab="seccomp">
              2. Seccomp-BPF Disassembler (${this.exploits.length} Exploits)
            </button>
            <button class="nav-tab ${this.activeTab === 'attestation' ? 'active' : ''}" data-tab="attestation">
              3. Red-Team &amp; Kernel Benchmarks
            </button>
          </nav>
        </header>
        <main class="workspace">
          ${this.renderActiveView()}
        </main>
      </div>
    `;

    this.bindEvents();
    if (this.activeTab === 'cow') {
      this.paintPageGridCanvas();
    }
  }

  private renderActiveView(): string {
    if (this.activeTab === 'cow') {
      return this.renderCowView();
    }
    if (this.activeTab === 'seccomp') {
      return this.renderSeccompView();
    }
    return this.renderAttestationView();
  }

  private renderCowView(): string {
    const s = this.cowSnap;
    const branchItems = s.branches
      .map((b) => {
        const badgeCls =
          b.state === 'Running'
            ? 'badge-running'
            : b.state === 'Hibernated'
              ? 'badge-hibernated'
              : 'badge-frozen';
        const indent = b.parent_id ? '└─ ' : '';
        return `
          <div class="mcts-node ${b.branch_id === s.active_branch ? 'selected' : ''}" data-branch="${esc(b.branch_id)}">
            <div>
              <strong>${indent}${esc(b.branch_id)}</strong>
              <div style="color:var(--fg-muted);font-size:10.5px">
                shared=${b.shared_cow_pages}p • dirty=${b.private_dirty_pages}p • prefetch=${b.prefetched_pages}p
              </div>
            </div>
            <span class="badge ${badgeCls}">${esc(b.state)}</span>
          </div>
        `;
      })
      .join('');

    const legendHtml = PTE_NAMES.map(
      (label, idx) => `
        <div class="legend-item">
          <span class="swatch" style="background:${PTE_COLORS[idx]}"></span>
          <span>[${idx}] ${esc(label)}</span>
        </div>
      `,
    ).join('');

    return `
      <div class="grid-2col">
        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">MCTS AI-Agent Sandbox Tree</span>
            <span class="badge badge-frozen">step #${s.step}</span>
          </div>
          <div class="panel-body">
            <div class="btn-row">
              <button class="btn btn-primary" id="btn-fork-branch">+ Fork Sandbox Branch</button>
              <button class="btn btn-crimson" id="btn-mutate-128k">Mutate 128 KB Heap</button>
              <button class="btn" id="btn-hibernate-branch">Hibernate Idle Branch</button>
              <button class="btn" id="btn-wake-branch">Wake via userfaultfd</button>
            </div>
            <div class="mcts-list">${branchItems}</div>

            <div style="border-top:1px solid var(--border-subtle);padding-top:10px;margin-top:8px">
              <div class="panel-title" style="margin-bottom:6px">Preset Scenario &amp; JSONL Fault Trace Replayer</div>
              <div class="btn-row">
                <button class="btn" id="btn-preset-mcts">Run 8-Way MCTS Preset</button>
                <button class="btn" id="btn-replay-jsonl">Replay JSONL Trace</button>
              </div>
              <textarea id="trace-jsonl-input" class="textarea-field" rows="4">${esc(SAMPLE_TRACE_JSONL)}</textarea>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Virtual Memory Page Matrix (64x64 = 4,096 Pages / 16 MiB Window)</span>
            <span class="badge badge-running">Active: ${esc(s.active_branch)}</span>
          </div>
          <div class="panel-body">
            <div class="kpi-strip">
              <div class="kpi-card">
                <div class="kpi-label">Logical Fleet RAM</div>
                <div class="kpi-value">${(s.logical_total_kb / 1024).toFixed(2)} MiB</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Physical Host PSS</div>
                <div class="kpi-value" style="color:var(--accent-teal)">${(s.physical_host_pss_kb / 1024).toFixed(2)} MiB</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">CoW PSS Savings</div>
                <div class="kpi-value" style="color:var(--accent-cyan)">${s.deduplication_savings_pct.toFixed(1)}%</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">WP Splits / Prefetch</div>
                <div class="kpi-value">${s.total_wp_splits} / ${s.total_prefetch_pages}</div>
              </div>
            </div>

            <div class="canvas-stage">
              <canvas id="cow-page-canvas" class="page-canvas" width="576" height="576"></canvas>
              <div class="legend-box">
                <div class="panel-title">Kernel PTE State Legend</div>
                ${legendHtml}
                <div class="dedup-meter">
                  <div style="display:flex;justify-content:space-between;font-family:var(--font-mono);font-size:11px">
                    <span>CoW Deduplication Ratio</span>
                    <strong>${s.deduplication_savings_pct.toFixed(1)}%</strong>
                  </div>
                  <div class="meter-track">
                    <div class="meter-fill" style="width:${Math.min(100, Math.max(4, s.deduplication_savings_pct))}%"></div>
                  </div>
                  <div style="font-family:var(--font-mono);font-size:11px;color:var(--fg-muted)">
                    UFFDIO_ZEROPAGE skips: ${s.total_zero_skips} • Demand faults: ${s.total_demand_faults}
                  </div>
                </div>
                <div id="pte-hover-readout" class="dedup-meter" style="font-family:var(--font-mono);font-size:11px;color:var(--accent-cyan)">
                  ${esc(this.hoveredPageInfo)}
                </div>
              </div>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  private renderSeccompView(): string {
    const t = this.currentTrace;
    const visitedMap = new Map<number, number>();
    t.trace.steps.forEach((st, idx) => visitedMap.set(st.pc, idx + 1));

    const exploitListHtml = this.exploits
      .map(
        (ex, idx) => `
        <div class="exploit-item ${idx === this.selectedExploitIdx ? 'selected' : ''}" data-exploit-idx="${idx}">
          <div style="display:flex;justify-content:space-between">
            <strong>${esc(ex.id)} — ${esc(ex.name)}</strong>
            <span style="color:var(--accent-cyan)">nr=${ex.syscall_nr}</span>
          </div>
          <div style="color:var(--fg-muted);font-size:10.5px">${esc(ex.primary_defense)}</div>
        </div>
      `,
      )
      .join('');

    const insnRows = t.instructions
      .map((insn) => {
        const stepOrd = visitedMap.get(insn.pc);
        let rowCls = stepOrd !== undefined ? 'visited-insn' : '';
        if (stepOrd === t.trace.steps.length) {
          rowCls = t.verdict_label.includes('ALLOW') ? 'terminal-allow' : 'terminal-kill';
        }
        return `
          <tr class="${rowCls}">
            <td>${stepOrd !== undefined ? `#${stepOrd}` : ''}</td>
            <td>${String(insn.pc).padStart(4, '0')}</td>
            <td>0x${insn.code.toString(16).padStart(4, '0')}</td>
            <td>0x${insn.k.toString(16).padStart(8, '0')}</td>
            <td>${esc(insn.asm)}</td>
          </tr>
        `;
      })
      .join('');

    const stepRows = t.trace.steps
      .map(
        (st, idx) => `
        <tr>
          <td>${idx + 1}</td>
          <td>${String(st.pc).padStart(4, '0')}</td>
          <td>0x${st.acc_before.toString(16)} -&gt; 0x${st.acc_after.toString(16)}</td>
          <td>${st.branch_taken === null ? 'RET' : st.branch_taken ? 'TRUE (jt)' : 'FALSE (jf)'}</td>
          <td>${esc(st.asm)}</td>
        </tr>
      `,
      )
      .join('');

    return `
      <div class="grid-2col">
        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Hostile Exploit Vector &amp; Egress SSRF Probe</span>
            <span class="badge badge-kill">${this.exploits.length} Vectors</span>
          </div>
          <div class="panel-body">
            <div class="exploit-list">${exploitListHtml}</div>

            <div style="border-top:1px solid var(--border-subtle);padding-top:10px;margin-top:10px">
              <div class="panel-title">Live SSRF / IMDS / DNS-Rebinding Firewall Evaluator</div>
              <div class="form-grid">
                <input id="egress-domain" class="input-field" value="static.crates.io" placeholder="Domain" />
                <input id="egress-ip" class="input-field" value="169.254.169.254" placeholder="Resolved IP" />
              </div>
              <button id="btn-eval-egress" class="btn btn-primary" style="width:100%;margin-top:7px">
                Evaluate Egress Packet (Port 80)
              </button>
              <div id="egress-result" class="dedup-meter" style="font-family:var(--font-mono);font-size:11px">
                ${esc(this.egressStatusText)}
              </div>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Binary-Search cBPF Seccomp Bytecode &amp; Register Trace</span>
            <span class="badge ${t.verdict_label.includes('ALLOW') ? 'badge-running' : 'badge-kill'}">
              ${esc(t.verdict_label)}
            </span>
          </div>
          <div class="panel-body">
            <div class="kpi-strip">
              <div class="kpi-card">
                <div class="kpi-label">Target Syscall</div>
                <div class="kpi-value">${esc(t.syscall_name)} (${t.syscall_nr})</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Steps Executed</div>
                <div class="kpi-value" style="color:var(--accent-cyan)">${t.trace.steps_executed} insns</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Worst-Case DAG Depth</div>
                <div class="kpi-value">${t.max_path_instructions} (&lt; 18)</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Program Size / Leaves</div>
                <div class="kpi-value">${t.instruction_count} / ${t.dispatch_leaves}</div>
              </div>
            </div>

            <div class="panel-title" style="margin-bottom:6px">Executed Jump Path (Register A Trace)</div>
            <div class="data-table-wrap" style="max-height:200px;margin-bottom:12px">
              <table class="data-table">
                <thead>
                  <tr><th>#</th><th>PC</th><th>Accumulator A</th><th>Branch</th><th>Instruction</th></tr>
                </thead>
                <tbody>${stepRows}</tbody>
              </table>
            </div>

            <div class="panel-title" style="margin-bottom:6px">Full Compiled sock_filter[] Program (${t.instruction_count} Instructions)</div>
            <div class="data-table-wrap" style="max-height:310px">
              <table class="data-table">
                <thead>
                  <tr><th>Hit</th><th>PC</th><th>Opcode</th><th>Immediate k</th><th>Disassembly</th></tr>
                </thead>
                <tbody>${insnRows}</tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  private renderAttestationView(): string {
    const rt = this.redteamReport;
    const bm = this.benchReport;
    const speedup =
      bm.cow_restore.restore_to_first_insn.p50_ms > 0
        ? bm.cold_boot.spawn_to_exec_total.p50_ms / bm.cow_restore.restore_to_first_insn.p50_ms
        : 0;

    const rtRows = rt.scenarios
      .map(
        (s) => `
        <tr>
          <td>${esc(s.id)}</td>
          <td>${esc(s.name)}</td>
          <td>${esc(s.primary_defense)}</td>
          <td><span class="badge ${s.contained ? 'badge-running' : 'badge-kill'}">${s.contained ? 'CONTAINED' : 'ESCAPED'}</span></td>
          <td>${esc(s.mechanism_observed)}</td>
          <td>${s.duration_ms.toFixed(2)} ms</td>
        </tr>
      `,
      )
      .join('');

    return `
      <div style="display:flex;flex-direction:column;gap:14px">
        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Hardware-Verified Kernel Benchmarks (${esc(bm.kernel_release)})</span>
            <span class="badge badge-running">Leaks: FDs=${bm.leaked_fds} Mounts=${bm.leaked_mounts} Zombies=${bm.stray_children}</span>
          </div>
          <div class="panel-body">
            <div class="kpi-strip">
              <div class="kpi-card">
                <div class="kpi-label">Cold Spawn-to-Exec (p50)</div>
                <div class="kpi-value">${bm.cold_boot.spawn_to_exec_total.p50_ms.toFixed(3)} ms</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">CoW Snapshot Restore (p50)</div>
                <div class="kpi-value" style="color:var(--accent-teal)">${bm.cow_restore.restore_to_first_insn.p50_ms.toFixed(3)} ms (${speedup.toFixed(2)}x)</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">50-Sandbox Herd PSS Savings</div>
                <div class="kpi-value" style="color:var(--accent-cyan)">${bm.herd_50_pss.memory_savings_pct.toFixed(2)}%</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Aggregate Physical PSS vs Logical</div>
                <div class="kpi-value">${bm.herd_50_pss.aggregate_pss_mb.toFixed(1)} / ${bm.herd_50_pss.naive_logical_total_mb.toFixed(0)} MiB</div>
              </div>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Red-Team Containment Matrix (${rt.contained_scenarios}/${rt.total_scenarios} Contained • Fuzzer ${rt.fuzzer.blocked_calls}/${rt.fuzzer.iterations})</span>
            <span class="badge badge-running">${rt.containment_rate_pct.toFixed(1)}% CONTAINED</span>
          </div>
          <div class="panel-body">
            <div class="data-table-wrap" style="max-height:480px">
              <table class="data-table">
                <thead>
                  <tr><th>ID</th><th>Scenario</th><th>Primary Defense</th><th>Verdict</th><th>Observed Kernel Telemetry</th><th>Latency</th></tr>
                </thead>
                <tbody>${rtRows}</tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  private bindEvents(): void {
    this.root.querySelectorAll<HTMLButtonElement>('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tab = btn.dataset.tab as StudioTab | undefined;
        if (tab) {
          this.switchTab(tab);
        }
      });
    });

    if (this.activeTab === 'cow') {
      this.root.querySelector('#btn-fork-branch')?.addEventListener('click', () => {
        this.cowSnap = this.engine.forkActiveBranch('mcts');
        this.render();
      });
      this.root.querySelector('#btn-mutate-128k')?.addEventListener('click', () => {
        this.cowSnap = this.engine.mutateActive128Kb();
        this.render();
      });
      this.root.querySelector('#btn-hibernate-branch')?.addEventListener('click', () => {
        this.cowSnap = this.engine.hibernateActiveBranch();
        this.render();
      });
      this.root.querySelector('#btn-wake-branch')?.addEventListener('click', () => {
        this.cowSnap = this.engine.wakeActiveBranchUffd();
        this.render();
      });
      this.root.querySelector('#btn-preset-mcts')?.addEventListener('click', () => {
        this.cowSnap = this.engine.simulatePresetScenario('mcts-8-way', 10);
        this.render();
      });
      this.root.querySelector('#btn-replay-jsonl')?.addEventListener('click', () => {
        const ta = this.root.querySelector<HTMLTextAreaElement>('#trace-jsonl-input');
        if (ta) {
          this.cowSnap = this.engine.replayKernelTrace(ta.value);
          this.render();
        }
      });

      this.root.querySelectorAll<HTMLElement>('.mcts-node').forEach((el) => {
        el.addEventListener('click', () => {
          const id = el.dataset.branch;
          if (id) {
            this.cowSnap = this.engine.selectBranch(id);
            this.render();
          }
        });
      });

      const canvas = this.root.querySelector<HTMLCanvasElement>('#cow-page-canvas');
      const readout = this.root.querySelector<HTMLElement>('#pte-hover-readout');
      canvas?.addEventListener('mousemove', (ev) => {
        const rect = canvas.getBoundingClientRect();
        const col = Math.min(63, Math.max(0, Math.floor(((ev.clientX - rect.left) / rect.width) * 64)));
        const row = Math.min(63, Math.max(0, Math.floor(((ev.clientY - rect.top) / rect.height) * 64)));
        const pageIdx = row * 64 + col;
        const st = this.cowSnap.grid_states[pageIdx] ?? 0;
        const vaddr = (0x7000_0000 + pageIdx * 4096).toString(16);
        const info = `Page #${pageIdx} [row=${row}, col=${col}] • vaddr=0x${vaddr} • ${PTE_NAMES[st] ?? 'Unknown'}`;
        this.hoveredPageInfo = info;
        if (readout) {
          readout.textContent = info;
        }
      });
    }

    if (this.activeTab === 'seccomp') {
      this.root.querySelectorAll<HTMLElement>('.exploit-item').forEach((el) => {
        el.addEventListener('click', () => {
          const idx = Number(el.dataset.exploitIdx ?? '0');
          const ex = this.exploits[idx];
          if (ex) {
            this.selectedExploitIdx = idx;
            this.currentTrace = this.engine.compileAndTraceSeccomp(
              'default',
              'x86_64',
              ex.syscall_nr,
              [BigInt(ex.arg0_hex), BigInt(ex.arg1_hex)],
            );
            this.render();
          }
        });
      });

      this.root.querySelector('#btn-eval-egress')?.addEventListener('click', () => {
        const dom =
          this.root.querySelector<HTMLInputElement>('#egress-domain')?.value ?? 'static.crates.io';
        const ip =
          this.root.querySelector<HTMLInputElement>('#egress-ip')?.value ?? '169.254.169.254';
        const dec = this.engine.evaluateEgressPacket('default', dom, ip, 80);
        this.egressStatusText = `allowed=${dec.allowed} | category=${dec.category ?? 'NONE'} | ${dec.reason}`;
        const outEl = this.root.querySelector<HTMLElement>('#egress-result');
        if (outEl) {
          outEl.textContent = this.egressStatusText;
        }
      });
    }
  }

  private paintPageGridCanvas(): void {
    const canvas = this.root.querySelector<HTMLCanvasElement>('#cow-page-canvas');
    if (!canvas) {
      return;
    }
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext('2d');
    } catch {
      ctx = null;
    }
    if (!ctx) {
      return;
    }

    const cell = 9; // 64 * 9 = 576 px
    const states = this.cowSnap.grid_states;
    ctx.fillStyle = '#07090c';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    for (let i = 0; i < 4096; i++) {
      const col = i & 63;
      const row = i >> 6;
      const st = states[i] ?? 0;
      ctx.fillStyle = PTE_COLORS[st] ?? PTE_COLORS[0];
      ctx.fillRect(col * cell, row * cell, cell - 1, cell - 1);
    }
  }
}
