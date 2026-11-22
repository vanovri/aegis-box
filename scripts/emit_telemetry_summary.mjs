#!/usr/bin/env node
/**
 * AegisBox Strict Live Telemetry Emitter (Wave 0/1 Canonical Contract)
 *
 * Single source of truth (zero hardcoded metrics):
 *   1. docs/benchmarks/sandbox_perf.md   (--report / --perf)
 *   2. docs/security/redteam_report.md   (--redteam)
 *   3. Cargo.toml / crates/*             (cratesCount)
 *   4. studio/src/wasm/aegis_wasm_bg.wasm (raw & gzip / 1024 + magic bytes + SHA-256)
 *
 * Default output:
 *   studio/public/telemetry/summary.json
 *
 * Negative contract test:
 *   node scripts/emit_telemetry_summary.mjs --report Cargo.toml --out .telemetry-logs/neg.json --strict
 *   -> EXIT 1, no output file created.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const WASM_MAGIC_HEX = '0061736d';

function parseArgs(argv) {
  const opts = {
    reportPath:
      process.env.AEGIS_PERF_MD ?? path.join(ROOT, 'docs/benchmarks/sandbox_perf.md'),
    redteamPath:
      process.env.AEGIS_REDTEAM_MD ?? path.join(ROOT, 'docs/security/redteam_report.md'),
    wasmPath: process.env.AEGIS_WASM_PATH ?? null,
    outPath:
      process.env.AEGIS_SUMMARY_OUT ??
      path.join(ROOT, 'studio/public/telemetry/summary.json'),
    strict: false,
    verifyOnly: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--report' || arg === '--perf') {
      const next = argv[++i];
      if (!next) throw new Error(`Flag ${arg} requires a file path`);
      opts.reportPath = path.resolve(next);
    } else if (arg === '--redteam') {
      const next = argv[++i];
      if (!next) throw new Error('Flag --redteam requires a file path');
      opts.redteamPath = path.resolve(next);
    } else if (arg === '--wasm') {
      const next = argv[++i];
      if (!next) throw new Error('Flag --wasm requires a file path');
      opts.wasmPath = path.resolve(next);
    } else if (arg === '--out') {
      const next = argv[++i];
      if (!next) throw new Error('Flag --out requires a file path');
      opts.outPath = path.resolve(next);
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--verify') {
      opts.verifyOnly = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function roundTo(value, decimals) {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function toPosixRel(absPath) {
  return path.relative(ROOT, absPath).replace(/\\/g, '/');
}

function stripDecorators(text) {
  return text.replace(/\x1B\[[0-9;]*[A-Za-z]/g, '').replace(/[`*_]/g, '');
}

function parseFloatStrict(raw, label) {
  const s = String(raw).trim().replace(/[\s_]/g, '');
  if (!s) throw new Error(`[PARSE_FAIL] Empty numeric token for "${label}"`);
  let normalized = s;
  if (s.includes('.') && s.includes(',')) {
    normalized =
      s.lastIndexOf(',') > s.lastIndexOf('.')
        ? s.replace(/\./g, '').replace(',', '.')
        : s.replace(/,/g, '');
  } else if (s.includes(',')) {
    normalized = /^\d{1,3}(,\d{3})+$/.test(s) ? s.replace(/,/g, '') : s.replace(',', '.');
  } else if (/^\d{1,3}(\.\d{3}){2,}$/.test(s)) {
    // Only treat dots as thousands separators when 2+ dot-groups exist (e.g. 1.000.000),
    // never on 3-decimal floats like 0.009 or 7.717.
    normalized = s.replace(/\./g, '');
  }
  const num = Number(normalized);
  if (!Number.isFinite(num)) {
    throw new Error(`[PARSE_FAIL] Non-finite number for "${label}": "${raw}"`);
  }
  return num;
}

function parseIntStrict(raw, label) {
  const cleaned = String(raw).trim().replace(/[.,_\s]/g, '');
  if (!/^\d+$/.test(cleaned)) {
    throw new Error(`[PARSE_FAIL] Invalid integer for "${label}": "${raw}"`);
  }
  const num = Number.parseInt(cleaned, 10);
  if (!Number.isSafeInteger(num)) {
    throw new Error(`[PARSE_FAIL] Integer overflow for "${label}": "${raw}"`);
  }
  return num;
}

function formatInt(n) {
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(n);
}

function matchOptional(text, patterns) {
  for (const regex of patterns) {
    const match = text.match(regex);
    if (match) return match;
  }
  return null;
}

function extractRequired(text, patterns, label, sourceFile, errors) {
  const match = matchOptional(text, patterns);
  if (!match) {
    errors.push(`Missing required metric [${label}] in ${toPosixRel(sourceFile)}`);
    return null;
  }
  return match;
}

function countWorkspaceCrates() {
  const cratesDir = path.join(ROOT, 'crates');
  if (!fs.existsSync(cratesDir)) return 0;
  return fs
    .readdirSync(cratesDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(cratesDir, d.name, 'Cargo.toml')))
    .length;
}

function discoverWasmBinary(explicitPath) {
  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new Error(`[WASM_MISSING] Explicit WASM file not found: ${explicitPath}`);
    }
    return explicitPath;
  }

  const candidates = [
    path.join(ROOT, 'studio/src/wasm/aegis_wasm_bg.wasm'),
    path.join(ROOT, 'studio/src/wasm-pkg/aegis_wasm_bg.wasm'),
    path.join(ROOT, 'crates/aegis-wasm/pkg/aegis_wasm_bg.wasm'),
    path.join(ROOT, 'studio/public/wasm/aegis_wasm_bg.wasm'),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).size > 0) {
      return candidate;
    }
  }

  const distAssets = path.join(ROOT, 'studio/dist/assets');
  if (fs.existsSync(distAssets)) {
    const found = fs
      .readdirSync(distAssets)
      .filter((name) => /^aegis_wasm_bg.*\.wasm$/i.test(name))
      .sort();
    if (found.length > 0) {
      return path.join(distAssets, found[0]);
    }
  }

  throw new Error(
    '[WASM_MISSING] Compiled aegis_wasm_bg.wasm not found. Run "make wasm-studio" or pass --wasm <path>.'
  );
}

function measureWasmBinary(wasmPath) {
  const rawBuf = fs.readFileSync(wasmPath);
  const magicHex = rawBuf.subarray(0, 4).toString('hex');
  if (magicHex !== WASM_MAGIC_HEX) {
    throw new Error(
      `[WASM_INVALID] Invalid WASM magic bytes (${magicHex}, expected ${WASM_MAGIC_HEX}) in ${wasmPath}`
    );
  }
  const gzipBuf = zlib.gzipSync(rawBuf, { level: 9 });
  return {
    relPath: toPosixRel(wasmPath),
    sha256: sha256Hex(rawBuf),
    bytes: rawBuf.byteLength,
    kb: roundTo(rawBuf.byteLength / 1024, 2),
    siKb: roundTo(rawBuf.byteLength / 1000, 2),
    gzipBytes: gzipBuf.byteLength,
    gzipKb: roundTo(gzipBuf.byteLength / 1024, 2),
    gzipSiKb: roundTo(gzipBuf.byteLength / 1000, 2),
  };
}

function getGitMeta() {
  const runGit = (args) => {
    try {
      return execFileSync('git', args, { cwd: ROOT, encoding: 'utf8' }).trim();
    } catch {
      return null;
    }
  };
  const statusOut = runGit(['status', '--porcelain']);
  return {
    commitSha: runGit(['rev-parse', '--short', 'HEAD']),
    workingTreeClean: statusOut !== null ? statusOut.length === 0 : false,
  };
}

function parseSandboxPerf(mdRaw, filePath, errors) {
  const clean = stripDecorators(mdRaw);

  const kernelMatch = matchOptional(mdRaw, [/Host Kernel:\*\*\s*`([^`]+)`/i, /Host Kernel:\s*([^\r\n]+)/i]);
  const kernelRelease = kernelMatch ? kernelMatch[1].trim() : null;
  if (!kernelRelease) errors.push(`Missing required metric [kernelRelease] in ${toPosixRel(filePath)}`);

  const privMatch = matchOptional(mdRaw, [/Privileged Kernel Fast-Path:\*\*\s*`(true|false)`/i]);
  const privilegedFastPath = privMatch ? privMatch[1].toLowerCase() === 'true' : null;

  const speedupMatch = extractRequired(
    clean,
    [/Speedup\s*\(p50\):\s*([\d.,]+)x/i],
    'uffdSpeedupVsColdP50',
    filePath,
    errors
  );
  const reportedSpeedup = speedupMatch ? parseFloatStrict(speedupMatch[1], 'uffdSpeedupVsColdP50') : null;

  // Table 1: Total Spawn-to-Exec | p50 | p95 | p99 | min | max
  const coldExecRow = extractRequired(
    clean,
    [/\|\s*Total Spawn-to-Exec\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|/i],
    'coldSpawnExecRow',
    filePath,
    errors
  );
  const coldSpawnP50Ms = coldExecRow ? parseFloatStrict(coldExecRow[1], 'coldSpawnP50Ms') : null;
  const coldSpawnP95Ms = coldExecRow ? parseFloatStrict(coldExecRow[2], 'coldSpawnP95Ms') : null;
  const coldSpawnP99Ms = coldExecRow ? parseFloatStrict(coldExecRow[3], 'coldSpawnP99Ms') : null;

  const coldExitRow = matchOptional(clean, [
    /\|\s*Total Spawn-to-Exit\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|/i,
  ]);
  const coldSpawnExitP50Ms = coldExitRow ? parseFloatStrict(coldExitRow[1], 'coldSpawnExitP50Ms') : null;

  // Table 2: Restore-to-First-Instruction | Mechanism | p50 | p95 | p99 | Avg Fault Copy (us)
  const restoreRow = extractRequired(
    clean,
    [/\|\s*Restore-to-First-Instruction[^|]*\|\s*([^|]+)\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|/i],
    'uffdRestoreRow',
    filePath,
    errors
  );
  const restoreMechanism = restoreRow ? restoreRow[1].trim() : null;
  const uffdRestoreP50Ms = restoreRow ? parseFloatStrict(restoreRow[2], 'uffdRestoreP50Ms') : null;
  const uffdRestoreP95Ms = restoreRow ? parseFloatStrict(restoreRow[3], 'uffdRestoreP95Ms') : null;
  const uffdRestoreP99Ms = restoreRow ? parseFloatStrict(restoreRow[4], 'uffdRestoreP99Ms') : null;
  const uffdAvgFaultCopyUs = restoreRow ? parseFloatStrict(restoreRow[5], 'uffdAvgFaultCopyUs') : null;

  const wpMatch = matchOptional(mdRaw, [/wp_enabled:\s*(true|false)/i]);
  const uffdWpEnabled = wpMatch ? wpMatch[1].toLowerCase() === 'true' : null;

  // Table 3: Clones | Logical Total (MiB) | Aggregate Rss (MiB) | Aggregate Pss (MiB) | Shared_Clean | Private_Dirty | CoW Pss Savings
  const herdRow = extractRequired(
    clean,
    [/\|\s*(\d+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)\s*\|\s*([\d.,]+)%\s*\|/i],
    'herdDensityRow',
    filePath,
    errors
  );
  const herdClones = herdRow ? parseIntStrict(herdRow[1], 'herdClones') : null;
  const herdLogicalMib = herdRow ? parseFloatStrict(herdRow[2], 'herdLogicalMib') : null;
  const herdAggregateRssMib = herdRow ? parseFloatStrict(herdRow[3], 'herdAggregateRssMib') : null;
  const herdAggregatePssMib = herdRow ? parseFloatStrict(herdRow[4], 'herdAggregatePssMib') : null;
  const herdSharedCleanMib = herdRow ? parseFloatStrict(herdRow[5], 'herdSharedCleanMib') : null;
  const herdPrivateDirtyMib = herdRow ? parseFloatStrict(herdRow[6], 'herdPrivateDirtyMib') : null;
  const cowPssSavingsPct = herdRow ? parseFloatStrict(herdRow[7], 'cowPssSavingsPct') : null;
  const computedPssSavingsPct =
    herdAggregatePssMib !== null && herdLogicalMib !== null && herdLogicalMib > 0
      ? roundTo((1 - herdAggregatePssMib / herdLogicalMib) * 100, 2)
      : null;

  // KernelLeakGuard in sandbox_perf.md
  const perfLeakFds = extractRequired(mdRaw, [/leaked_fds\s*=\s*(\d+)/i], 'perf.leakedFds', filePath, errors);
  const perfLeakMounts = extractRequired(mdRaw, [/leaked_mounts\s*=\s*(\d+)/i], 'perf.leakedMounts', filePath, errors);
  const perfZombies = extractRequired(mdRaw, [/zombies\s*=\s*(\d+)/i], 'perf.zombies', filePath, errors);

  const uffdSpeedupVsColdP50 =
    reportedSpeedup !== null
      ? reportedSpeedup
      : coldSpawnP50Ms !== null && uffdRestoreP50Ms !== null && uffdRestoreP50Ms > 0
        ? roundTo(coldSpawnP50Ms / uffdRestoreP50Ms, 2)
        : null;

  return {
    kernelRelease,
    privilegedFastPath,
    restoreMechanism,
    coldSpawnP50Ms,
    coldSpawnP95Ms,
    coldSpawnP99Ms,
    coldSpawnExitP50Ms,
    uffdRestoreP50Ms,
    uffdRestoreP95Ms,
    uffdRestoreP99Ms,
    uffdAvgFaultCopyUs,
    uffdWpEnabled,
    uffdSpeedupVsColdP50,
    herdClones,
    herdLogicalMib,
    herdAggregateRssMib,
    herdAggregatePssMib,
    herdSharedCleanMib,
    herdPrivateDirtyMib,
    cowPssSavingsPct,
    computedPssSavingsPct,
    perfLeakedFds: perfLeakFds ? parseIntStrict(perfLeakFds[1], 'perf.leakedFds') : null,
    perfLeakedMounts: perfLeakMounts ? parseIntStrict(perfLeakMounts[1], 'perf.leakedMounts') : null,
    perfZombies: perfZombies ? parseIntStrict(perfZombies[1], 'perf.zombies') : null,
  };
}

function parseRedteamReport(mdRaw, filePath, errors) {
  const clean = stripDecorators(mdRaw);

  const exploitsMatch = extractRequired(
    clean,
    [/Hostile Exploit Containment Rate:\s*(\d+)\s*\/\s*(\d+)/i],
    'exploitsBlockedRatio',
    filePath,
    errors
  );
  const exploitsBlocked = exploitsMatch ? parseIntStrict(exploitsMatch[1], 'exploitsBlocked') : null;
  const exploitsTotal = exploitsMatch ? parseIntStrict(exploitsMatch[2], 'exploitsTotal') : null;

  const fuzzerMatch = extractRequired(
    clean,
    [/100k Kernel Syscall Fuzzer:\s*([\d.,]+)\s*\/\s*([\d.,]+)\s*blocked/i],
    'fuzzerBlockedRatio',
    filePath,
    errors
  );
  const fuzzerBlocked = fuzzerMatch ? parseIntStrict(fuzzerMatch[1], 'fuzzerBlocked') : null;
  const fuzzerTotal = fuzzerMatch ? parseIntStrict(fuzzerMatch[2], 'fuzzerTotal') : null;

  const sigsysMatch = matchOptional(clean, [/([\d.,]+)\s*SIGSYS\s*traps/i]);
  const diffMatch = matchOptional(clean, [/([\d.,]+)\s*pure-Rust\s*cBPF\s*VM\s*differential\s*checks/i]);
  const durMatch = matchOptional(clean, [/differential\s*checks,\s*([\d.,]+)\s*ms/i]);
  const escapesMatch = extractRequired(clean, [/(\d+)\s*escapes/i], 'fuzzerEscapes', filePath, errors);

  const leakFds = extractRequired(mdRaw, [/leaked_fds\s*=\s*(\d+)/i], 'redteam.leakedFds', filePath, errors);
  const leakMounts = extractRequired(mdRaw, [/leaked_mounts\s*=\s*(\d+)/i], 'redteam.leakedMounts', filePath, errors);
  const leakZombies = extractRequired(mdRaw, [/zombies\s*=\s*(\d+)/i], 'redteam.zombies', filePath, errors);

  return {
    exploitsBlocked,
    exploitsTotal,
    fuzzerBlocked,
    fuzzerTotal,
    fuzzerSigsysTraps: sigsysMatch ? parseIntStrict(sigsysMatch[1], 'fuzzerSigsysTraps') : null,
    fuzzerDifferentialChecks: diffMatch ? parseIntStrict(diffMatch[1], 'fuzzerDifferentialChecks') : null,
    fuzzerDurationMs: durMatch ? parseFloatStrict(durMatch[1], 'fuzzerDurationMs') : null,
    fuzzerEscapes: escapesMatch ? parseIntStrict(escapesMatch[1], 'fuzzerEscapes') : null,
    leakedFds: leakFds ? parseIntStrict(leakFds[1], 'redteam.leakedFds') : null,
    leakedMounts: leakMounts ? parseIntStrict(leakMounts[1], 'redteam.leakedMounts') : null,
    zombies: leakZombies ? parseIntStrict(leakZombies[1], 'redteam.zombies') : null,
  };
}

function buildSummary(opts) {
  const errors = [];

  if (!fs.existsSync(opts.reportPath)) {
    throw new Error(`[INPUT_MISSING] Benchmark report not found: ${opts.reportPath}`);
  }
  if (!fs.existsSync(opts.redteamPath)) {
    throw new Error(`[INPUT_MISSING] Red-team report not found: ${opts.redteamPath}`);
  }

  const reportBuf = fs.readFileSync(opts.reportPath);
  const redteamBuf = fs.readFileSync(opts.redteamPath);
  const reportText = reportBuf.toString('utf8');
  const redteamText = redteamBuf.toString('utf8');

  const wasmPath = discoverWasmBinary(opts.wasmPath);
  const wasmInfo = measureWasmBinary(wasmPath);
  const git = getGitMeta();
  const cratesCount = countWorkspaceCrates();
  if (cratesCount <= 0) {
    errors.push('No crates/*/Cargo.toml found in workspace');
  }
  if (!git.commitSha) {
    errors.push('Unable to resolve git commitSha');
  }

  const perf = parseSandboxPerf(reportText, opts.reportPath, errors);
  const sec = parseRedteamReport(redteamText, opts.redteamPath, errors);

  // Hard security, consistency & leak-guard invariants
  if (perf.coldSpawnP50Ms !== null && !(perf.coldSpawnP50Ms > 0)) {
    errors.push(`coldSpawnP50Ms must be > 0 (got ${perf.coldSpawnP50Ms})`);
  }
  if (perf.uffdRestoreP50Ms !== null && !(perf.uffdRestoreP50Ms > 0)) {
    errors.push(`uffdRestoreP50Ms must be > 0 (got ${perf.uffdRestoreP50Ms})`);
  }
  if (
    perf.uffdRestoreP50Ms !== null &&
    perf.uffdRestoreP99Ms !== null &&
    perf.uffdRestoreP99Ms < perf.uffdRestoreP50Ms
  ) {
    errors.push(`uffdRestoreP99Ms (${perf.uffdRestoreP99Ms}) < uffdRestoreP50Ms (${perf.uffdRestoreP50Ms})`);
  }
  if (perf.cowPssSavingsPct !== null && perf.computedPssSavingsPct !== null) {
    const delta = Math.abs(perf.cowPssSavingsPct - perf.computedPssSavingsPct);
    if (delta > 0.2) {
      errors.push(
        `CoW PSS savings drift: reported ${perf.cowPssSavingsPct}% vs computed ${perf.computedPssSavingsPct}%`
      );
    }
  }
  if (sec.exploitsTotal !== null && (sec.exploitsTotal < 44 || sec.exploitsBlocked !== sec.exploitsTotal)) {
    errors.push(`Red-team containment below 100%: ${sec.exploitsBlocked}/${sec.exploitsTotal}`);
  }
  if (sec.fuzzerTotal !== null && (sec.fuzzerTotal < 100000 || sec.fuzzerBlocked !== sec.fuzzerTotal)) {
    errors.push(`Syscall fuzzer below 100%: ${sec.fuzzerBlocked}/${sec.fuzzerTotal}`);
  }
  if (sec.fuzzerEscapes !== null && sec.fuzzerEscapes !== 0) {
    errors.push(`Syscall fuzzer escapes != 0 (${sec.fuzzerEscapes})`);
  }
  for (const [label, val] of [
    ['perf.leakedFds', perf.perfLeakedFds],
    ['perf.leakedMounts', perf.perfLeakedMounts],
    ['perf.zombies', perf.perfZombies],
    ['redteam.leakedFds', sec.leakedFds],
    ['redteam.leakedMounts', sec.leakedMounts],
    ['redteam.zombies', sec.zombies],
  ]) {
    if (val !== null && val !== 0) {
      errors.push(`KernelLeakGuard violation: ${label}=${val} (must be 0)`);
    }
  }

  if (errors.length > 0 && opts.strict) {
    throw new Error(`[STRICT_GATE_FAILED] Refusing to write summary.json:\n - ${errors.join('\n - ')}`);
  }

  const status = errors.length === 0 ? 'VERIFIED_LIVE' : 'PARTIAL_VERIFY';

  return {
    schemaVersion: '1.0.0',
    slug: 'aegis',
    status,
    commitSha: git.commitSha,
    workingTreeClean: git.workingTreeClean,
    verifiedAt: new Date().toISOString(),
    wasmAssetPath: '/labs/aegis/assets/aegis_wasm_bg.wasm',
    wasmSizeKb: wasmInfo.kb,
    wasmSizeBytes: wasmInfo.bytes,
    wasmGzipKb: wasmInfo.gzipKb,
    cratesCount,
    headlineMetrics: [
      {
        id: 'uffd_cow_restore',
        label: 'userfaultfd CoW Restore',
        value:
          perf.uffdRestoreP50Ms !== null && perf.uffdSpeedupVsColdP50 !== null
            ? `${perf.uffdRestoreP50Ms.toFixed(3)} ms p50 (${perf.uffdSpeedupVsColdP50.toFixed(2)}x)`
            : null,
      },
      {
        id: 'herd_pss_savings',
        label: '50-Sandbox Herd PSS',
        value:
          perf.cowPssSavingsPct !== null && perf.herdAggregatePssMib !== null
            ? `${perf.cowPssSavingsPct.toFixed(2)}% (${perf.herdAggregatePssMib.toFixed(2)} MiB)`
            : null,
      },
      {
        id: 'redteam_containment',
        label: 'Red-Team & Syscall Fuzz',
        value:
          sec.exploitsBlocked !== null &&
          sec.exploitsTotal !== null &&
          sec.fuzzerBlocked !== null
            ? `${sec.exploitsBlocked}/${sec.exploitsTotal} + ${formatInt(sec.fuzzerBlocked)} fuzz`
            : null,
      },
    ],
    extendedProof: {
      kernelRelease: perf.kernelRelease,
      privilegedFastPath: perf.privilegedFastPath,
      coldSpawnP50Ms: perf.coldSpawnP50Ms,
      coldSpawnP95Ms: perf.coldSpawnP95Ms,
      coldSpawnP99Ms: perf.coldSpawnP99Ms,
      coldSpawnExitP50Ms: perf.coldSpawnExitP50Ms,
      uffdRestoreP50Ms: perf.uffdRestoreP50Ms,
      uffdRestoreP95Ms: perf.uffdRestoreP95Ms,
      uffdRestoreP99Ms: perf.uffdRestoreP99Ms,
      uffdAvgFaultCopyUs: perf.uffdAvgFaultCopyUs,
      uffdWpEnabled: perf.uffdWpEnabled,
      uffdSpeedupVsColdP50: perf.uffdSpeedupVsColdP50,
      herdClones: perf.herdClones,
      herdLogicalMib: perf.herdLogicalMib,
      herdAggregateRssMib: perf.herdAggregateRssMib,
      herdAggregatePssMib: perf.herdAggregatePssMib,
      herdSharedCleanMib: perf.herdSharedCleanMib,
      herdPrivateDirtyMib: perf.herdPrivateDirtyMib,
      cowPssSavingsPct: perf.cowPssSavingsPct,
      computedPssSavingsPct: perf.computedPssSavingsPct,
      exploitsBlocked: sec.exploitsBlocked,
      exploitsTotal: sec.exploitsTotal,
      fuzzerBlocked: sec.fuzzerBlocked,
      fuzzerTotal: sec.fuzzerTotal,
      fuzzerSigsysTraps: sec.fuzzerSigsysTraps,
      fuzzerDifferentialChecks: sec.fuzzerDifferentialChecks,
      fuzzerDurationMs: sec.fuzzerDurationMs,
      fuzzerEscapes: sec.fuzzerEscapes,
      leakedFds: sec.leakedFds,
      leakedMounts: sec.leakedMounts,
      zombies: sec.zombies,
      wasmGzipBytes: wasmInfo.gzipBytes,
      wasmSiKb: wasmInfo.siKb,
      wasmGzipSiKb: wasmInfo.gzipSiKb,
    },
    provenance: {
      reportSha256: sha256Hex(reportBuf),
      redteamSha256: sha256Hex(redteamBuf),
      sourceFiles: [toPosixRel(opts.reportPath), toPosixRel(opts.redteamPath)],
      wasmSourcePath: wasmInfo.relPath,
      wasmSha256: wasmInfo.sha256,
      missingOrWarnings: errors,
    },
  };
}

function stripVolatile(obj) {
  return {
    schemaVersion: obj.schemaVersion,
    slug: obj.slug,
    status: obj.status,
    wasmAssetPath: obj.wasmAssetPath,
    wasmSizeKb: obj.wasmSizeKb,
    wasmSizeBytes: obj.wasmSizeBytes,
    wasmGzipKb: obj.wasmGzipKb,
    cratesCount: obj.cratesCount,
    headlineMetrics: obj.headlineMetrics,
    extendedProof: obj.extendedProof,
    provenance: obj.provenance,
  };
}

function verifyExistingSummary(opts, freshSummary) {
  if (!fs.existsSync(opts.outPath)) {
    throw new Error(`[VERIFY_FAIL] Summary file not found: ${opts.outPath}`);
  }
  const existing = JSON.parse(fs.readFileSync(opts.outPath, 'utf8'));
  if (existing.status !== 'VERIFIED_LIVE') {
    throw new Error(`[VERIFY_FAIL] Existing summary status is ${existing.status}, expected VERIFIED_LIVE`);
  }
  if (JSON.stringify(stripVolatile(existing)) !== JSON.stringify(stripVolatile(freshSummary))) {
    throw new Error(
      `[DRIFT_DETECTED] ${toPosixRel(opts.outPath)} is out of sync with benchmark/redteam/wasm artifacts. Run "make telemetry-summary".`
    );
  }
}

function writeAtomicJson(outPath, payload) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const tmpPath = `${outPath}.tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    fs.renameSync(tmpPath, outPath);
  } catch (err) {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    throw err;
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const summary = buildSummary(opts);

  if (opts.verifyOnly) {
    verifyExistingSummary(opts, summary);
    console.log(
      `[OK] verify-live (slug=${summary.slug}, commit=${summary.commitSha}, crates=${summary.cratesCount}, ` +
        `restore=${summary.extendedProof.uffdRestoreP50Ms}ms/${summary.extendedProof.uffdRestoreP99Ms}ms, ` +
        `CoW=${summary.extendedProof.cowPssSavingsPct}%, redteam=${summary.extendedProof.exploitsBlocked}/${summary.extendedProof.exploitsTotal}, ` +
        `wasm=${summary.wasmSizeKb} KB / ${summary.wasmGzipKb} KB gzip).`
    );
    return;
  }

  writeAtomicJson(opts.outPath, summary);
  console.log(
    `[telemetry] Wrote ${toPosixRel(opts.outPath)} (slug=${summary.slug}, status=${summary.status}, ` +
      `commit=${summary.commitSha}, crates=${summary.cratesCount}, ` +
      `wasm=${summary.wasmSizeKb} KB / ${summary.wasmGzipKb} KB gzip, sha256=${summary.provenance.reportSha256.slice(0, 12)})`
  );
}

try {
  main();
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
