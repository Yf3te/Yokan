import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(currentDir, 'page.tsx'), 'utf8');

test('ICP query table renders every submitted target, not only successful records', () => {
  assert.match(source, /const tableRows = useMemo/);
  assert.match(source, /const coveredTargets = new Set/);
  assert.match(source, /resultTargets\.forEach/);
  assert.match(source, /status: errorMessage \? 'failed' : 'not_found'/);
  assert.match(source, /dataSource=\{tableRows\}/);
  assert.match(source, /title: '查询目标'/);
  assert.match(source, /title: '状态'/);
  assert.doesNotMatch(source, /title: '网站名称'/);
  assert.doesNotMatch(source, /title: '来源\/备注'/);
});
