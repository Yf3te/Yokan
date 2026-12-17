import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(currentDir, 'page.tsx'), 'utf8');

test('worker logs page defaults to cross-worker tool runtime logs', () => {
  assert.match(source, /useState<LogMode>\('runtime'\)/);
  assert.match(source, /logs\/\$\{endpoint\}\?since=\$\{sinceRef\.current\}&limit=300/);
  assert.match(source, /工具运行日志/);
  assert.match(source, /后端 stdout\/Gin/);
  assert.match(source, /task:\{log\.task_id\}/);
});
