#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const has = (flag) => args.includes(flag);
const getArg = (name, fallback) => {
  const eq = args.find((arg) => arg.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const loops = String(getArg('--loops', process.env.STRESS_LOOPS || '2'));
const includeSlow = has('--include-slow') || process.env.STRESS_INCLUDE_SLOW === '1';
const skipUi = has('--skip-ui');
const skipModules = has('--skip-modules');
const skipEngines = has('--skip-engines');
const outDir = path.resolve(String(getArg('--out', process.env.STRESS_OUT || '/tmp/yokan_full_stress')));
mkdirSync(outDir, { recursive: true });

const allRoutes = [
  '/', '/login', '/dashboard', '/ai', '/ai-pentest', '/assets', '/file-leak', '/fingerprints', '/info-gathering',
  '/misc-tools', '/misc-tools/app-collector', '/misc-tools/brute-force', '/misc-tools/file-leak', '/misc-tools/github-leak',
  '/misc-tools/host-collision', '/misc-tools/icp-query', '/misc-tools/port-scan', '/misc-tools/regex-extract',
  '/misc-tools/single-target', '/misc-tools/subdomain-query', '/misc-tools/subsidiary-query', '/misc-tools/swagger',
  '/misc-tools/text-compare', '/misc-tools/text-dedup', '/projects', '/search-engines', '/tools', '/tools/debug',
  '/vulnerabilities', '/worker-logs',
];
const routes = String(getArg('--routes', process.env.ROUTES || allRoutes.join(',')));

function run(label, cmd, cmdArgs, opts = {}) {
  console.log(`\n## ${label}\n$ ${cmd} ${cmdArgs.join(' ')}`);
  const started = Date.now();
  const result = spawnSync(cmd, cmdArgs, {
    cwd: opts.cwd || root,
    stdio: 'inherit',
    env: { ...process.env, ...(opts.env || {}) },
  });
  const durationMs = Date.now() - started;
  console.log(`## ${label} ${result.status === 0 ? 'PASS' : 'FAIL'} ${(durationMs / 1000).toFixed(2)}s`);
  return { label, ok: result.status === 0, status: result.status, durationMs };
}

const results = [];
if (!skipModules) {
  results.push(run('module stress', 'node', ['scripts/module-stress.mjs', '--loops', loops, ...(includeSlow ? ['--include-slow'] : [])]));
}
if (!skipEngines) {
  results.push(run('project/fingerprint/vulnerability engine stress', 'node', ['scripts/engine-stress.mjs', '--loops', loops]));
}
if (!skipUi) {
  const auditOut = path.join(outDir, 'frontend-audit');
  results.push(run('frontend route/click/freeze audit', 'node', ['yokantest/scripts/frontend-button-audit.mjs'], {
    env: {
      AUDIT_OUT: auditOut,
      ROUTES: routes,
      MAX_PER_ROUTE: process.env.MAX_PER_ROUTE || '48',
      ROUTE_TIMEOUT_MS: process.env.ROUTE_TIMEOUT_MS || '60000',
      CLICK_SETTLE_MS: process.env.CLICK_SETTLE_MS || '400',
      LONG_TASK_THRESHOLD_MS: process.env.LONG_TASK_THRESHOLD_MS || '500',
      RAF_DELAY_THRESHOLD_MS: process.env.RAF_DELAY_THRESHOLD_MS || '500',
      AUDIT_FAIL_ON_BAD: process.env.AUDIT_FAIL_ON_BAD || '1',
    },
  }));
  const summaryPath = path.join(auditOut, 'summary.json');
  if (existsSync(summaryPath)) {
    const summary = JSON.parse(readFileSync(summaryPath, 'utf8'));
    const worstLongTask = Math.max(...summary.map((item) => item.maxLongTask || 0), 0);
    const worstRafDelay = Math.max(...summary.map((item) => item.maxRafDelay || 0), 0);
    const frozenRoutes = summary.filter((item) => item.frozen).map((item) => item.route);
    console.log(`UI freeze summary: routes=${summary.length}, worstLongTask=${worstLongTask}ms, worstRafDelay=${worstRafDelay}ms, frozenRoutes=${frozenRoutes.join(',') || '-'}`);
  }
}

const failed = results.filter((item) => !item.ok);
console.log('\n# Full stress summary');
for (const item of results) console.log(`${item.ok ? 'PASS' : 'FAIL'} ${item.label} ${(item.durationMs / 1000).toFixed(2)}s`);
process.exit(failed.length ? 1 : 0);
