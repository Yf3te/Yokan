#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const frontendRoot = path.join(root, 'yokantest');
const backendRoot = path.join(root, 'yokantest2');
const frontendSrc = path.join(frontendRoot, 'src');

const args = process.argv.slice(2);
const has = (flag) => args.includes(flag);
const getArg = (name, fallback) => {
  const eq = args.find((arg) => arg.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const i = args.indexOf(name);
  if (i >= 0 && args[i + 1]) return args[i + 1];
  return fallback;
};

const loops = Math.max(1, Number(getArg('--loops', process.env.STRESS_LOOPS || 2)) || 2);
const selectedModules = String(getArg('--module', process.env.STRESS_MODULES || ''))
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean);
const frontendOnly = has('--frontend-only');
const backendOnly = has('--backend-only');
const includeSlow = has('--include-slow') || process.env.STRESS_INCLUDE_SLOW === '1';

function walk(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (name === 'node_modules' || name === '.next') continue;
      walk(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

const allFrontendTests = walk(frontendSrc, (file) => /test.*\.mjs$/.test(path.basename(file))).sort();
const relFrontend = (file) => path.relative(frontendRoot, file);
const matchAny = (file, patterns) => patterns.some((pattern) => pattern.test(relFrontend(file)));

const modules = [
  {
    name: 'frontend:assets',
    summary: '资产管理页面与删除/导入契约',
    frontend: [/src\/app\/assets\//],
  },
  {
    name: 'frontend:fingerprints',
    summary: '指纹识别、自动 POC 与进度恢复',
    frontend: [/src\/app\/fingerprints\//],
  },
  {
    name: 'frontend:misc-tools',
    summary: '杂项工具、Swagger、GitHub 泄露、子域名查询等工具页',
    frontend: [/src\/app\/misc-tools\//],
  },
  {
    name: 'frontend:projects',
    summary: '项目、进度页、结算页、资产血缘视图',
    frontend: [/src\/app\/projects\//, /src\/components\/AssetLineageView\./, /src\/components\/ProgressPage\./, /src\/components\/SettlementPage/],
  },
  {
    name: 'frontend:tools',
    summary: '自定义工具管理、工具响应归一化',
    frontend: [/src\/app\/tools\//],
  },
  {
    name: 'frontend:vulnerabilities',
    summary: 'POC 生成器、漏洞执行、Repeater 与去重',
    frontend: [/src\/app\/vulnerabilities\//],
  },
  {
    name: 'frontend:shared-ui',
    summary: '共享布局、虚拟表格、密度与滚动契约',
    frontend: [/src\/components\//],
  },
  {
    name: 'frontend:utils',
    summary: '攻击链解析、全局异步/轮询工具、全局任务状态',
    frontend: [/src\/utils\//, /src\/contexts\//],
  },
  {
    name: 'backend:api',
    summary: 'Gin API handlers、项目/AI/POC/文件泄露等路由处理器（慢）',
    backend: ['./internal/api'],
    slow: true,
  },
  {
    name: 'backend:aipentest',
    summary: 'AI 自动化渗透协议、调度与提示词',
    backend: ['./internal/aipentest/...'],
  },
  {
    name: 'backend:services',
    summary: '扫描服务、攻击链执行、文件泄露、HTTP replay',
    backend: ['./internal/services'],
  },
  {
    name: 'backend:fingerprint',
    summary: '指纹解析、批量识别、HTTP 指纹探测引擎',
    backend: ['./internal/fingerprint', './internal/scanner/fingerprint'],
  },
  {
    name: 'backend:vulnerability',
    summary: '漏洞扫描器、POC 匹配与 Nuclei 模板解析',
    backend: ['./internal/scanner/vuln', './pkg/nuclei'],
  },
  {
    name: 'backend:taskqueue',
    summary: '异步任务队列 worker handlers',
    backend: ['./internal/taskqueue/handlers'],
  },
  {
    name: 'backend:utils',
    summary: 'HTTP client/proxy/transport utilities',
    backend: ['./internal/utils'],
  },
  {
    name: 'backend:server',
    summary: '服务启动与性能索引守护测试',
    backend: ['./cmd/server'],
  },
];

function moduleFrontendTests(mod) {
  if (!mod.frontend) return [];
  return allFrontendTests.filter((file) => matchAny(file, mod.frontend));
}

function printInventory() {
  console.log(`# Yokan 模块压测清单 (loops=${loops})`);
  for (const mod of modules) {
    const tests = moduleFrontendTests(mod);
    const backendPkgs = mod.backend || [];
    const tags = [mod.slow ? 'slow' : '', tests.length ? `${tests.length} frontend tests` : '', backendPkgs.length ? `${backendPkgs.length} backend pkgs` : '']
      .filter(Boolean)
      .join(', ');
    console.log(`- ${mod.name}: ${mod.summary}${tags ? ` [${tags}]` : ''}`);
  }
}

if (has('--list')) {
  printInventory();
  process.exit(0);
}

const targets = selectedModules.length
  ? modules.filter((mod) => selectedModules.includes(mod.name) || selectedModules.includes(mod.name.split(':').pop()))
  : modules;

if (selectedModules.length && targets.length === 0) {
  console.error(`No module matched: ${selectedModules.join(', ')}`);
  printInventory();
  process.exit(2);
}

function run(cmd, args, cwd, env = {}) {
  const started = Date.now();
  console.log(`\n$ (cd ${path.relative(root, cwd) || '.'} && ${cmd} ${args.join(' ')})`);
  const res = spawnSync(cmd, args, {
    cwd,
    stdio: 'inherit',
    env: { ...process.env, ...env },
  });
  return {
    ok: res.status === 0,
    status: res.status,
    durationMs: Date.now() - started,
  };
}

const results = [];
console.log(`Yokan module stress run: loops=${loops}, includeSlow=${includeSlow}, frontendOnly=${frontendOnly}, backendOnly=${backendOnly}`);

for (const mod of targets) {
  console.log(`\n## ${mod.name}\n${mod.summary}`);
  if (mod.slow && !includeSlow) {
    console.log('skip slow module (use --include-slow to include)');
    results.push({ module: mod.name, lane: 'slow-skip', ok: true, durationMs: 0 });
    continue;
  }

  if (!backendOnly) {
    const files = moduleFrontendTests(mod);
    if (files.length > 0) {
      for (let i = 1; i <= loops; i += 1) {
        console.log(`frontend loop ${i}/${loops}: ${files.length} files`);
        const res = run('node', ['--test', ...files.map(relFrontend)], frontendRoot, {
          NODE_NO_WARNINGS: '1',
          NODE_OPTIONS: '--no-deprecation',
        });
        results.push({ module: mod.name, lane: `frontend#${i}`, ...res });
        if (!res.ok) break;
      }
    }
  }

  if (!frontendOnly && mod.backend?.length) {
    const count = Math.max(1, loops);
    for (let i = 1; i <= count; i += 1) {
      console.log(`backend loop ${i}/${count}: ${mod.backend.join(', ')}`);
      const res = run('go', ['test', '-count=1', ...mod.backend], backendRoot);
      results.push({ module: mod.name, lane: `backend#${i}`, ...res });
      if (!res.ok) break;
    }
  }
}

const failed = results.filter((item) => !item.ok);
const totalMs = results.reduce((sum, item) => sum + item.durationMs, 0);
console.log('\n# Stress summary');
for (const item of results) {
  const seconds = (item.durationMs / 1000).toFixed(2);
  console.log(`${item.ok ? 'PASS' : 'FAIL'} ${item.module} ${item.lane} ${seconds}s`);
}
console.log(`Total active command time: ${(totalMs / 1000).toFixed(2)}s`);
if (failed.length) {
  process.exit(1);
}
