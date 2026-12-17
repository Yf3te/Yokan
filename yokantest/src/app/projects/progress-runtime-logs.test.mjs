import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const progressPagePath = path.join(currentDir, '[id]', 'progress', 'page.tsx');
const apiServicePath = path.join(currentDir, '..', 'api', 'apiService.ts');

test('project progress page renders task runtime logs from async task runtime API', () => {
  const pageSource = readFileSync(progressPagePath, 'utf8');
  const apiSource = readFileSync(apiServicePath, 'utf8');

  assert.match(apiSource, /getRuntime\s*:\s*async\s*\([\s\S]*?taskId\s*:\s*string/);
  assert.match(pageSource, /apiService\.asyncTask\.getRuntime\(targetExecutionId/);
  assert.match(pageSource, /PROJECT_RUNTIME_EVENT_LIMIT/);
  assert.match(pageSource, /eventTotal\s*-\s*PROJECT_RUNTIME_EVENT_LIMIT/);
  assert.match(pageSource, /events_since:\s*tailOffset/);
  assert.match(pageSource, /运行日志/);
  assert.match(pageSource, /progress-runtime-log-row/);
});

test('project progress page exposes the selected node failure reason', () => {
  const pageSource = readFileSync(progressPagePath, 'utf8');

  assert.match(pageSource, /selectedNodeData\?\.error/);
  assert.match(pageSource, /执行失败：/);
});
