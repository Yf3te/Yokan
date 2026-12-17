import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const apiSource = readFileSync(path.join(currentDir, '..', 'api', 'apiService.ts'), 'utf8');
const progressSource = readFileSync(path.join(currentDir, '[id]', 'progress', 'page.tsx'), 'utf8');
const settlementSource = readFileSync(path.join(currentDir, '[id]', 'settlement', 'page.tsx'), 'utf8');
const progressUtilsUrl = pathToFileURL(path.join(currentDir, '[id]', 'progress', 'progressPageUtils.ts')).href;

async function loadProgressUtils() {
  return import(`${progressUtilsUrl}?t=${Date.now()}-${Math.random()}`);
}

test('execution API exposes graceful and force stop endpoints', () => {
  assert.match(apiSource, /post\(`\/executions\/\$\{executionId\}\/stop`\)/);
  assert.match(apiSource, /forceStop:\s*\(executionId: string\)[\s\S]*?post\(`\/executions\/\$\{executionId\}\/force-stop`\)/);
});

test('progress keeps transitional stop states active and only cancels on final stopped', () => {
  const stopHandlerSource = progressSource.slice(
    progressSource.indexOf('const requestStopExecution'),
    progressSource.indexOf('const applyIncrementalUpdatesToExecution'),
  );

  assert.match(progressSource, /normalized === 'stopping'/);
  assert.match(progressSource, /normalized === 'force_stopping'/);
  assert.match(stopHandlerSource, /setAutoRefresh\(true\)/);
  assert.doesNotMatch(stopHandlerSource, /setAutoRefresh\(false\)/);
  assert.doesNotMatch(stopHandlerSource, /TaskStatus\.CANCELLED/);
  assert.match(progressSource, /status === 'stopped'[\s\S]*?TaskStatus\.CANCELLED/);
  assert.match(progressSource, /case 'execution_stopped':[\s\S]*?TaskStatus\.CANCELLED/);
  assert.match(progressSource, /\['pending', 'queued', 'running'\]\.includes\(normalizedExecutionStatus\)/);
  assert.match(progressSource, /normalizedExecutionStatus === 'stopping'/);
  assert.match(progressSource, /disabled=\{isForceStoppingExecution\}/);
});

test('worker execution_stopped envelope immediately reduces a stopping execution to stopped', async () => {
  const {
    extractProgressIncrementalUpdates,
    reduceProgressExecutionIncrementalUpdates,
  } = await loadProgressUtils();
  const envelope = {
    success: true,
    data: {
      updates: [{
        execution_id: 'exec-stop-1',
        data_type: 'execution_stopped',
        payload: { status: 'stopped', mode: 'force' },
        timestamp: 1720000000000,
      }],
    },
  };

  const updates = extractProgressIncrementalUpdates(envelope);
  const next = reduceProgressExecutionIncrementalUpdates(
    { status: 'force_stopping', progress: 64, current_step: 3 },
    updates,
  );

  assert.equal(updates.length, 1);
  assert.equal(next.status, 'stopped');
  assert.equal(next.progress, 64);
  assert.equal(next.current_step, 3);
});

test('incremental stop transitions do not regress while polling awaits the terminal worker event', async () => {
  const { reduceProgressExecutionIncrementalUpdates } = await loadProgressUtils();

  const stopping = reduceProgressExecutionIncrementalUpdates(
    { status: 'running', progress: 41 },
    [{ data_type: 'execution_status', payload: { status: 'stopping', progress: 41 } }],
  );
  const staleRunning = reduceProgressExecutionIncrementalUpdates(
    stopping,
    [{ data_type: 'execution_status', payload: { status: 'running', progress: 38 } }],
  );
  const forceStopping = reduceProgressExecutionIncrementalUpdates(
    staleRunning,
    [{ data_type: 'execution_status', payload: { status: 'force_stopping', progress: 41 } }],
  );

  assert.equal(stopping.status, 'stopping');
  assert.equal(staleRunning.status, 'stopping');
  assert.equal(staleRunning.progress, 41);
  assert.equal(forceStopping.status, 'force_stopping');
});

test('settlement polls transitional stop states and exposes the second-level action', () => {
  assert.match(settlementSource, /effectiveProjectStatus !== 'stopping' && effectiveProjectStatus !== 'force_stopping'/);
  assert.match(settlementSource, /SETTLEMENT_STOP_POLL_INTERVAL_MS/);
  assert.match(settlementSource, /apiService\.executions\.forceStop\(latestExecutionId\)/);
  assert.match(settlementSource, /effectiveProjectStatus === 'running'/);
  assert.match(settlementSource, /effectiveProjectStatus === 'stopping' \|\| effectiveProjectStatus === 'force_stopping'/);
  assert.match(settlementSource, /disabled=\{effectiveProjectStatus === 'force_stopping'\}/);
  assert.doesNotMatch(settlementSource, /result\?\.status === 'stopped'[\s\S]{0,120}message\.success\('执行已停止'\)/);
});
