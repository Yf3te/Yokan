#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const frontendRoot = path.join(root, 'yokantest');
const backendRoot = path.join(root, 'yokantest2');

const args = process.argv.slice(2);
const has = (flag) => args.includes(flag);
const getArg = (name, fallback) => {
  const eq = args.find((arg) => arg.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const loops = Math.max(1, Number(getArg('--loops', process.env.ENGINE_STRESS_LOOPS || '2')) || 2);
const selectedEngines = String(getArg('--engine', process.env.ENGINE_STRESS_ENGINES || ''))
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean);

const frontendFiles = {
  projectRuntime: [
    'src/app/projects/[id]/progress/progressPageUtils.test.mjs',
    'src/app/projects/[id]/settlement/hooks/useAssetLineage.test.mjs',
    'src/app/projects/[id]/settlement/hooks/useSettlementDataBootstrap.test.mjs',
    'src/app/projects/[id]/settlement/settlementViewAvailability.test.mjs',
    'src/app/projects/[id]/settlement/utils.test.mjs',
    'src/utils/attackChainParser.test.mjs',
  ],
  fingerprint: [
    'src/app/fingerprints/components/AutoPOCScanResults.repeater.test.mjs',
    'src/app/fingerprints/components/FingerprintEngine.progress.test.mjs',
    'src/app/fingerprints/components/POCAsyncScanModal.persistence.test.mjs',
  ],
  vulnerability: [
    'src/app/vulnerabilities/components/POCGenerator.multiRequest.test.mjs',
    'src/app/vulnerabilities/components/POCGenerator.persistence.test.mjs',
    'src/app/vulnerabilities/components/VulnerabilityEngine.persistence.test.mjs',
    'src/app/vulnerabilities/components/VulnerabilityEngine.repeater.test.mjs',
    'src/app/vulnerabilities/components/pocDuplicateDetectorModel.test.mjs',
  ],
};

const engineLanes = [
  {
    engine: 'project-runtime',
    summary: '项目运行/攻击链执行、增量结果、项目结算与运行状态恢复',
    commands: [
      {
        label: 'frontend project runtime contracts',
        cmd: 'node',
        args: ['--test', ...frontendFiles.projectRuntime.filter((file) => existsSync(path.join(frontendRoot, file)))],
        cwd: frontendRoot,
        env: { NODE_NO_WARNINGS: '1', NODE_OPTIONS: '--no-deprecation' },
      },
      {
        label: 'backend attack-chain service runtime',
        cmd: 'go',
        args: ['test', '-count=1', './internal/services', '-run', 'Test(NormalizeToolExecutionOutput|EffectiveAcceptedTypes|SelectDataForDomainResolve|NormalizePartialToolPayload|BuildDisplayDataPool|ExecutionContextLiveDataPool|ResolveToolExecutionAPIURL)'],
        cwd: backendRoot,
      },
      {
        label: 'backend project/attack-chain API runtime',
        cmd: 'go',
        args: ['test', '-count=1', './internal/api', '-run', 'Test(GetExecution|GetExecutionIncremental|ExecutionResults|CreateExecutionResultsExport|NewAttackChainHandler|ListProjects|ShouldCollectSettlement)'],
        cwd: backendRoot,
      },
    ],
  },
  {
    engine: 'fingerprint',
    summary: '指纹识别核心引擎、批量 URL 识别、端口 Banner 指纹与前端自动 POC 联动',
    commands: [
      {
        label: 'frontend fingerprint contracts',
        cmd: 'node',
        args: ['--test', ...frontendFiles.fingerprint.filter((file) => existsSync(path.join(frontendRoot, file)))],
        cwd: frontendRoot,
        env: { NODE_NO_WARNINGS: '1', NODE_OPTIONS: '--no-deprecation' },
      },
      {
        label: 'backend fingerprint engines',
        cmd: 'go',
        args: ['test', '-count=1', './internal/fingerprint', './internal/scanner/fingerprint'],
        cwd: backendRoot,
      },
      {
        label: 'backend port/banner fingerprint API helpers',
        cmd: 'go',
        args: ['test', '-count=1', './internal/api', '-run', 'Test(GetDefaultServiceExpandedPorts|AnalyzeBannerBytes|IdentifyService|ProtocolAwareResponseDetectors|TLSHelpers|InferDetectionSource)'],
        cwd: backendRoot,
      },
    ],
  },
  {
    engine: 'vulnerability',
    summary: '漏洞扫描器、Nuclei/POC 校验、指纹到 POC 匹配、Repeater 与前端漏洞执行状态',
    commands: [
      {
        label: 'frontend vulnerability contracts',
        cmd: 'node',
        args: ['--test', ...frontendFiles.vulnerability.filter((file) => existsSync(path.join(frontendRoot, file)))],
        cwd: frontendRoot,
        env: { NODE_NO_WARNINGS: '1', NODE_OPTIONS: '--no-deprecation' },
      },
      {
        label: 'backend vulnerability scanners',
        cmd: 'go',
        args: ['test', '-count=1', './internal/scanner/vuln', './pkg/nuclei'],
        cwd: backendRoot,
      },
      {
        label: 'backend POC API and matching engine',
        cmd: 'go',
        args: ['test', '-count=1', './internal/api', '-run', 'Test(ValidateNucleiTemplateShape|DetectPOCDuplicate|IsSafePOCDuplicateType|ClassifyPOCImportError|SortedPOCMatchTerms|GetPOCsByFingerprint|POCReplay)'],
        cwd: backendRoot,
      },
    ],
  },
];

function printInventory() {
  console.log(`# Yokan 引擎压测清单 (loops=${loops})`);
  for (const lane of engineLanes) {
    console.log(`- ${lane.engine}: ${lane.summary}`);
    for (const command of lane.commands) {
      console.log(`  - ${command.label}`);
    }
  }
}

if (has('--list')) {
  printInventory();
  process.exit(0);
}

const targets = selectedEngines.length
  ? engineLanes.filter((lane) => selectedEngines.includes(lane.engine) || selectedEngines.includes(lane.engine.replace('-', '')))
  : engineLanes;

if (selectedEngines.length && targets.length === 0) {
  console.error(`No engine matched: ${selectedEngines.join(', ')}`);
  printInventory();
  process.exit(2);
}

function run(command) {
  const started = Date.now();
  console.log(`\n$ (cd ${path.relative(root, command.cwd) || '.'} && ${command.cmd} ${command.args.join(' ')})`);
  const result = spawnSync(command.cmd, command.args, {
    cwd: command.cwd,
    stdio: 'inherit',
    env: { ...process.env, ...(command.env || {}) },
  });
  return {
    ok: result.status === 0,
    status: result.status,
    durationMs: Date.now() - started,
  };
}

const results = [];
console.log(`Yokan engine stress run: loops=${loops}`);

for (const lane of targets) {
  console.log(`\n## ${lane.engine}\n${lane.summary}`);
  for (let i = 1; i <= loops; i += 1) {
    console.log(`engine loop ${i}/${loops}`);
    for (const command of lane.commands) {
      const res = run(command);
      results.push({ engine: lane.engine, lane: command.label, loop: i, ...res });
      if (!res.ok) break;
    }
    if (results.some((item) => item.engine === lane.engine && item.loop === i && !item.ok)) break;
  }
}

const failed = results.filter((item) => !item.ok);
const totalMs = results.reduce((sum, item) => sum + item.durationMs, 0);
console.log('\n# Engine stress summary');
for (const item of results) {
  console.log(`${item.ok ? 'PASS' : 'FAIL'} ${item.engine} loop=${item.loop} ${item.lane} ${(item.durationMs / 1000).toFixed(2)}s`);
}
console.log(`Total active command time: ${(totalMs / 1000).toFixed(2)}s`);
process.exit(failed.length ? 1 : 0);
