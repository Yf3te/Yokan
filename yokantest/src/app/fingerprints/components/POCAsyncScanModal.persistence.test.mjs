import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, 'POCAsyncScanModal.tsx');

test('POC async scan modal scopes persisted runtime snapshots by task id', () => {
  const source = readFileSync(sourcePath, 'utf8');

  assert.match(source, /const currentTaskKey = taskId != null \? String\(taskId\) : 'none'/);
  assert.match(source, /'poc-async-scan:tasks'/);
  assert.match(source, /\[currentTaskKey\]: \{/);
  assert.match(source, /progress: nextProgress/);
  assert.match(source, /result: nextResult/);
  assert.match(source, /loading: nextLoading/);
});

test('POC async scan modal ignores stale async callbacks from previous task ids', () => {
  const source = readFileSync(sourcePath, 'utf8');

  const staleGuardCount = (source.match(/activeTaskIdRef\.current !== taskId/g) || []).length;
  assert.ok(staleGuardCount >= 4);
});

test('POC async scan modal uses token-aware SSE progress helper', () => {
  const source = readFileSync(sourcePath, 'utf8');

  assert.match(source, /apiService\.poc\.tasks\.getProgress\(taskId\)/);
  assert.doesNotMatch(source, /new EventSource\(`\$\{getApiBaseUrl\(\)\}\/poc\/tasks/);
});
