import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'progressPageUtils.ts')).href;

async function loadUtils() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('pickPreferredProgressNodeId prefers the running node over the first pending node', async () => {
  const { pickPreferredProgressNodeId } = await loadUtils();

  const preferred = pickPreferredProgressNodeId(
    [
      { id: 'node-1', name: '智能目标处理器' },
      { id: 'node-2', name: '子域名收集' },
      { id: 'node-3', name: '域名解析' },
    ],
    [
      { id: 'node-1', name: '智能目标处理器', status: 'completed', output_data: [{ value: 'example.com' }] },
      { id: 'node-2', name: '子域名收集', status: 'running', progress: 45 },
      { id: 'node-3', name: '域名解析', status: 'pending' },
    ],
    {},
  );

  assert.equal(preferred, 'node-2');
});

test('getProgressNodeStatus infers the active running node from current_step when node statuses lag behind', async () => {
  const { getProgressNodeStatus, getProgressNodeProgress, pickPreferredProgressNodeId } = await loadUtils();

  const chainNodes = [
    { id: 'node-1', name: '智能目标处理器' },
    { id: 'node-2', name: '子域名收集' },
    { id: 'node-3', name: '域名解析' },
    { id: 'node-4', name: '端口扫描' },
  ];
  const executionNodes = [
    { id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 100 },
    { id: 'node-2', name: '子域名收集', status: 'completed', progress: 100 },
    { id: 'node-3', name: '域名解析', status: 'completed', progress: 100 },
    { id: 'node-4', name: '端口扫描', status: 'pending', progress: 0 },
  ];

  const inferredStatus = getProgressNodeStatus(
    'node-4',
    chainNodes,
    executionNodes,
    {},
    { status: 'running', current_step: 3, progress: 37.5 },
  );
  assert.equal(inferredStatus, 'running');

  const inferredProgress = getProgressNodeProgress(
    'node-4',
    chainNodes,
    executionNodes,
    {},
    { status: 'running', current_step: 3, progress: 37.5 },
  );
  assert.equal(inferredProgress, 0);

  const preferred = pickPreferredProgressNodeId(
    chainNodes,
    executionNodes,
    {},
    { status: 'running', current_step: 3, progress: 37.5 },
  );
  assert.equal(preferred, 'node-4');
});

test('getProgressNodeStatus infers the active node from descriptive current_step text emitted by live incremental updates', async () => {
  const { getProgressNodeStatus, getProgressNodeProgress, pickPreferredProgressNodeId } = await loadUtils();

  const chainNodes = [
    { id: 'node-1', name: '智能目标处理器' },
    { id: 'node-2', name: '子域名收集' },
    { id: 'node-3', name: '域名解析' },
  ];
  const executionNodes = [
    { id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 100 },
    { id: 'node-2', name: '子域名收集', status: 'pending', progress: 0 },
    { id: 'node-3', name: '域名解析', status: 'pending', progress: 0 },
  ];
  const executionState = {
    status: 'running',
    current_step: '执行 子域名收集 中...',
    progress: 22,
  };

  assert.equal(
    getProgressNodeStatus('node-2', chainNodes, executionNodes, {}, executionState),
    'running',
  );
  assert.equal(
    getProgressNodeProgress('node-2', chainNodes, executionNodes, {}, executionState),
    0,
  );
  assert.equal(
    pickPreferredProgressNodeId(chainNodes, executionNodes, {}, executionState),
    'node-2',
  );
});

test('getProgressNodeProgress prefers explicit node progress over coarse execution progress', async () => {
  const { getProgressNodeProgress } = await loadUtils();

  const progress = getProgressNodeProgress(
    'node-2',
    [
      { id: 'node-1', name: '智能目标处理器' },
      { id: 'node-2', name: '子域名收集' },
    ],
    [
      { id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 100 },
      { id: 'node-2', name: '子域名收集', status: 'running', progress: 18 },
    ],
    {},
    { status: 'running', current_step: 1, progress: 62 },
  );

  assert.equal(progress, 18);
});

test('getProgressNodeProgress derives percent from completed-target counts when progress_detail exists', async () => {
  const { getProgressNodeProgress, getProgressNodeCountSummary } = await loadUtils();

  const progress = getProgressNodeProgress(
    'node-2',
    [
      { id: 'node-1', name: '智能目标处理器' },
      { id: 'node-2', name: '子域名收集' },
    ],
    [
      { id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 100 },
      { id: 'node-2', name: '子域名收集', status: 'running', progress: 0, progress_detail: { completed: 6, total: 54 } },
    ],
    {},
  );

  const summary = getProgressNodeCountSummary(
    'node-2',
    [
      { id: 'node-1', name: '智能目标处理器' },
      { id: 'node-2', name: '子域名收集' },
    ],
    [
      { id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 100 },
      { id: 'node-2', name: '子域名收集', status: 'running', progress: 0, progress_detail: { completed: 6, total: 54 } },
    ],
    {},
  );

  assert.equal(progress, 11.11111111111111);
  assert.equal(summary?.completed, 6);
  assert.equal(summary?.total, 54);
});

test('getProgressNodeProgress returns 100 for completed nodes even when upstream snapshot omitted progress', async () => {
  const { getProgressNodeProgress } = await loadUtils();

  const progress = getProgressNodeProgress(
    'node-1',
    [{ id: 'node-1', name: '智能目标处理器' }],
    [{ id: 'node-1', name: '智能目标处理器', status: 'completed', progress: 0 }],
    {},
    { status: 'running', current_step: 0, progress: 10 },
  );

  assert.equal(progress, 100);
});

test('resolveExecutionNodeByChainNode falls back to name matching when ids drift', async () => {
  const { resolveExecutionNodeByChainNode, getProgressNodeStatus } = await loadUtils();

  const chainNodes = [{ id: 'ui-node-1', name: '智能目标处理器' }];
  const executionNodes = [
    {
      id: 'worker-node-a',
      name: '智能目标处理器',
      status: 'completed',
      output_data: [{ type: 'domain', value: 'example.com' }],
    },
  ];

  const resolved = resolveExecutionNodeByChainNode('ui-node-1', chainNodes, executionNodes);
  assert.equal(resolved?.id, 'worker-node-a');
  assert.equal(getProgressNodeStatus('ui-node-1', chainNodes, executionNodes, {}), 'completed');
});

test('progress terminal detail blocks use dedicated class names instead of utility collisions', async () => {
  const { PROGRESS_TERMINAL_BLOCK_CLASS_NAMES } = await loadUtils();

  assert.equal(PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.input.includes(' fixed'), false);
  assert.equal(PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.output.includes(' flex'), false);
  assert.match(PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.input, /app-terminal-block-input/);
  assert.match(PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.output, /app-terminal-block-output/);
});

test('evaluateProgressIncrementalSync forces a full resync after 3 empty polls on a stuck active execution', async () => {
  const { evaluateProgressIncrementalSync } = await loadUtils();

  const first = evaluateProgressIncrementalSync({
    executionStatus: 'queued',
    progress: 0,
    updatesLength: 0,
    consecutiveEmptyPolls: 0,
    lastSince: 1200,
    now: 1000,
    lastFullResyncAt: 0,
  });
  assert.equal(first.shouldForceFullResync, false);
  assert.equal(first.nextConsecutiveEmptyPolls, 1);
  assert.equal(first.nextSince, 1200);

  const second = evaluateProgressIncrementalSync({
    executionStatus: 'queued',
    progress: 0,
    updatesLength: 0,
    consecutiveEmptyPolls: 1,
    lastSince: 1200,
    now: 2000,
    lastFullResyncAt: 0,
  });
  assert.equal(second.shouldForceFullResync, false);
  assert.equal(second.nextConsecutiveEmptyPolls, 2);

  const third = evaluateProgressIncrementalSync({
    executionStatus: 'queued',
    progress: 0,
    updatesLength: 0,
    consecutiveEmptyPolls: 2,
    lastSince: 1200,
    now: 20000,
    lastFullResyncAt: 0,
  });
  assert.equal(third.shouldForceFullResync, true);
  assert.equal(third.nextConsecutiveEmptyPolls, 0);
  assert.equal(third.nextSince, 0);
  assert.equal(third.nextLastFullResyncAt, 20000);
});

test('evaluateProgressIncrementalSync resets empty-poll count when updates arrive', async () => {
  const { evaluateProgressIncrementalSync } = await loadUtils();

  const result = evaluateProgressIncrementalSync({
    executionStatus: 'running',
    progress: 42,
    updatesLength: 3,
    consecutiveEmptyPolls: 2,
    lastSince: 5000,
    now: 8000,
    lastFullResyncAt: 1000,
  });

  assert.equal(result.shouldForceFullResync, false);
  assert.equal(result.nextConsecutiveEmptyPolls, 0);
  assert.equal(result.nextSince, 5000);
  assert.equal(result.nextLastFullResyncAt, 1000);
});

test('preferProgressExecutionSnapshot keeps the richer cached running snapshot over a stale queued detail response', async () => {
  const { preferProgressExecutionSnapshot } = await loadUtils();

  const cached = {
    id: 'exec_6_x',
    status: 'running',
    progress: 37.5,
    current_step: 3,
    nodes: [
      { id: 'node-1', status: 'completed', progress: 100 },
      { id: 'node-2', status: 'completed', progress: 100 },
      { id: 'node-3', status: 'completed', progress: 100 },
      { id: 'node-4', status: 'running', progress: 18 },
    ],
  };
  const stale = {
    id: 'exec_6_x',
    status: 'queued',
    progress: 0,
    current_step: 0,
    nodes: [
      { id: 'node-1', status: 'pending', progress: 0 },
      { id: 'node-2', status: 'pending', progress: 0 },
      { id: 'node-3', status: 'pending', progress: 0 },
      { id: 'node-4', status: 'pending', progress: 0 },
    ],
  };

  const preferred = preferProgressExecutionSnapshot(cached, stale);

  assert.equal(preferred.status, 'running');
  assert.equal(preferred.progress, 37.5);
  assert.equal(preferred.current_step, 3);
  assert.equal(preferred.nodes[3].status, 'running');
});

test('mergeProgressExecutionState keeps progress monotonic when stale incremental execution updates arrive', async () => {
  const { mergeProgressExecutionState } = await loadUtils();

  const merged = mergeProgressExecutionState(
    { status: 'running', progress: 37.5, current_step: 3 },
    { status: 'queued', progress: 0, current_step: '执行 子域名收集 中...' },
  );

  assert.equal(merged.status, 'running');
  assert.equal(merged.progress, 37.5);
  assert.equal(merged.current_step, 3);
});

test('mergeProgressExecutionNodeRecord keeps node status/progress monotonic across stale updates', async () => {
  const { mergeProgressExecutionNodeRecord } = await loadUtils();

  const merged = mergeProgressExecutionNodeRecord(
    { id: 'node-2', name: '子域名收集', status: 'running', progress: 18 },
    { status: 'pending', progress: 0, output_data: [{ value: 'a.example.com' }] },
  );

  assert.equal(merged.status, 'running');
  assert.equal(merged.progress, 18);
  assert.deepEqual(merged.output_data, [{ value: 'a.example.com' }]);
});

test('mergeProgressExecutionNodeRecord does not wipe existing input/output payloads with empty snapshot patches', async () => {
  const { mergeProgressExecutionNodeRecord } = await loadUtils();

  const merged = mergeProgressExecutionNodeRecord(
    {
      id: 'node-2',
      name: '子域名收集',
      status: 'running',
      progress: 18,
      input_data: [{ type: 'domain', value: 'example.com' }],
      output_data: [{ type: 'subdomain_result', subdomain: 'a.example.com' }],
    },
    {
      status: 'running',
      progress: 0,
      input_data: undefined,
      output_data: [],
    },
  );

  assert.deepEqual(merged.input_data, [{ type: 'domain', value: 'example.com' }]);
  assert.deepEqual(merged.output_data, [{ type: 'subdomain_result', subdomain: 'a.example.com' }]);
});

test('progress cache helpers build stable keys and safely parse cached snapshots', async () => {
  const { getProgressExecutionCacheKey, readProgressExecutionCache } = await loadUtils();

  const key = getProgressExecutionCacheKey('6', 'exec_6_1775957623');
  assert.equal(key, 'progress-execution-snapshot:6:exec_6_1775957623');

  const storage = {
    getItem(requestedKey) {
      if (requestedKey !== key) return null;
      return JSON.stringify({ status: 'running', progress: 37.5, current_step: 3 });
    },
  };
  const parsed = readProgressExecutionCache(storage, key);
  assert.equal(parsed?.status, 'running');
  assert.equal(parsed?.progress, 37.5);
  assert.equal(parsed?.current_step, 3);

  const brokenStorage = {
    getItem() {
      return '{not-json';
    },
  };
  assert.equal(readProgressExecutionCache(brokenStorage, key), null);
});

test('formatProgressPercent formats raw floats to integer percent strings', async () => {
  const { formatProgressPercent } = await loadUtils();

  assert.equal(formatProgressPercent(11.111111111111111), '11');
  assert.equal(formatProgressPercent(33.333333333333336), '33');
  assert.equal(formatProgressPercent(66.66666666666667), '67');
  assert.equal(formatProgressPercent(0), '0');
  assert.equal(formatProgressPercent(100), '100');
  assert.equal(formatProgressPercent(37.5), '38');
  assert.equal(formatProgressPercent(42), '42');
  assert.equal(formatProgressPercent(50.10), '50');
  assert.equal(formatProgressPercent(undefined), '0');
  assert.equal(formatProgressPercent(NaN), '0');
  assert.equal(formatProgressPercent(-5), '0');
  assert.equal(formatProgressPercent(150), '100');
});

test('progress node helper hides waiting-copy and sync-note once a node is completed', async () => {
  const { getProgressNodeWaitingText, getProgressNodeStatusText, shouldShowProgressNodeWaitNote } = await loadUtils();

  const syncNode = {
    id: 'node-5',
    name: 'URL资产构造器',
    inputs: ['node-2', 'node-4'],
    waitFor: ['node-2', 'node-4'],
    isSyncPoint: true,
  };

  assert.equal(getProgressNodeWaitingText(syncNode, 'completed'), '已完成');
  assert.equal(getProgressNodeWaitingText(syncNode, 'running'), '执行中');
  assert.equal(getProgressNodeStatusText(syncNode, 'running', 37.4), '执行中 37%');
  assert.equal(getProgressNodeStatusText(syncNode, 'completed', 82), '已完成 100%');
  assert.equal(getProgressNodeStatusText(syncNode, 'failed', 42), '失败于 42%');
  assert.equal(
    getProgressNodeStatusText(syncNode, 'running', 0, { completed: 6, total: 152 }),
    '已完成 6/152',
  );
  assert.equal(
    getProgressNodeStatusText(syncNode, 'completed', 100, { completed: 152, total: 152 }),
    '已完成 152/152',
  );
  assert.equal(shouldShowProgressNodeWaitNote(syncNode, 'completed'), false);
  assert.equal(shouldShowProgressNodeWaitNote(syncNode, 'running'), false);
  assert.equal(shouldShowProgressNodeWaitNote(syncNode, 'pending'), true);
});
