import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, '..', 'github-leak', 'page.tsx');

test('github leak waits for selected task hydration before initial auto-select', () => {
  const source = readFileSync(sourcePath, 'utf8');

  assert.match(source, /selectedTaskMeta\.hydrated/);
  assert.match(source, /initialLoadDoneRef/);
  assert.match(source, /loadTasks\(!selectedTask\)/);
  assert.equal(source.includes('loadTasks(true); // 初始加载时自动选中第一个任务'), false);
});
