import './styles.css';
import redteamJson from '../../docs/security/redteam_report.json';
import benchJson from '../../docs/benchmarks/sandbox_perf.json';
import { StudioApp } from './app';
import { ensureKernelWasmLoaded, StudioKernelEngine } from './kernelBridge';
import type { RedTeamReportJson, SandboxBenchmarkJson } from './types';

async function bootstrap(): Promise<void> {
  const root = document.getElementById('app');
  if (!root) {
    return;
  }
  root.innerHTML =
    '<div style="padding:32px;font-family:monospace;color:#9fb0c3">Loading aegis_wasm.wasm kernel engine...</div>';

  await ensureKernelWasmLoaded();
  const engine = new StudioKernelEngine();
  const app = new StudioApp(
    root,
    engine,
    redteamJson as unknown as RedTeamReportJson,
    benchJson as unknown as SandboxBenchmarkJson,
  );
  app.mount();
}

void bootstrap();
