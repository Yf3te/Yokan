import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(currentDir, 'page.tsx'), 'utf8');
const miscRouteSource = readFileSync(
  path.join(currentDir, '../misc-tools/file-leak/page.tsx'),
  'utf8',
);

test('misc file leak route reuses the implemented file leak output page', () => {
  assert.match(miscRouteSource, /export \{ default \} from '@\/app\/file-leak\/page'/);
  assert.match(source, /\/file-leak\/tasks\/\$\{tid\}\/results/);
  assert.match(source, /data\.data\.results/);
  assert.match(source, /setResults\(next\)/);
});

test('file leak output empty state does not render a fake FUZZ result row', () => {
  assert.match(source, /暂无验证通过的文件泄露结果/);
  assert.match(source, /候选路由\/端点会进入“路由”输出面板/);
  assert.match(source, /查看路由输出/);
  assert.match(source, /<span>路由 \{discoveredRoutes\.length\}<\/span>/);
  assert.doesNotMatch(source, /title="\/FUZZ">\/FUZZ/);
});

test('file leak page polls compact realtime runtime output', () => {
  assert.match(source, /interface RuntimeEvent/);
  assert.match(source, /FILE_LEAK_RUNTIME_EVENT_LIMIT = 160/);
  assert.match(source, /FILE_LEAK_RUNTIME_RENDER_LIMIT = 10/);
  assert.match(source, /\/tasks\/\$\{tid\}\/runtime\?\$\{params\.toString\(\)\}/);
  assert.match(source, /events_since/);
  assert.match(source, /runtimeEventOffsetRef/);
  assert.match(source, /setRuntimeEvents\(\(prev\) => \[\.\.\.prev, \.\.\.normalizedEvents\]\.slice\(-FILE_LEAK_RUNTIME_EVENT_LIMIT\)\)/);
  assert.match(source, /实时输出/);
  assert.match(source, /file-leak-runtime-panel/);
});

test('file leak page surfaces stale missing task runtime errors instead of endless polling', () => {
  assert.match(source, /response\.status === 404/);
  assert.match(source, /结果任务 #\$\{tid\} 不存在或已过期/);
  assert.match(source, /setTaskStatus\("failed"\)/);
});

test('file leak page treats terminal runtime status as a hard polling stop', () => {
  assert.match(source, /isTerminalTaskStatus\(nextStatus\)/);
  assert.match(source, /activeTaskIdRef\.current = null/);
  assert.match(source, /persistentSet\('yokan:file-leak:taskStatus', nextStatus\)/);
  assert.match(source, /resultPersistence\.saveFinal\(resultsRef\.current, tid\)/);
});
