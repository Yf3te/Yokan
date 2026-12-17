import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(currentDir, '..', '..');
const pagePath = path.join(projectRoot, 'app', 'misc-tools', 'subdomain-query', 'page.tsx');

function readSource() {
  return readFileSync(pagePath, 'utf8');
}

test('subdomain query recomputes merged total from rendered rows instead of trusting stale totals', () => {
  const source = readSource();

  assert.match(
    source,
    /merged\.total = Object\.values\(merged\.results\)\.reduce\(\(sum, arr\) => sum \+ arr\.length, 0\);/,
  );
});

test('subdomain query uses the same tableData length for left meta stats and table totals', () => {
  const source = readSource();

  assert.match(source, /<span>结果 \{displayedCount\}<\/span>/);
  assert.match(source, /dataSource=\{tableData\}/);
  assert.match(source, /showTotal:\s*t => `共 \$\{t\} 条`/);
});
