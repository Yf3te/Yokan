import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pagePath = path.join(currentDir, 'subdomain-query', 'page.tsx');

function readPageSource() {
  return readFileSync(pagePath, 'utf8');
}

test('subdomain query keeps left summary and right table counts on the same filtered row source', () => {
  const source = readPageSource();

  assert.match(source, /<span>结果 \{displayedCount\}<\/span>/);
  assert.match(source, /showTotal:\s*t => `共 \$\{t\} 条`/);
  assert.match(source, /getSubdomainQuerySummary\(deferredResult, filterDomain\)/);
  assert.match(source, /dataSource=\{tableData\}/);
});
