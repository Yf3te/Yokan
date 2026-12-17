import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const appRoot = path.join(repoRoot, 'app');
const componentsRoot = path.join(repoRoot, 'components');
const globalsPath = path.join(appRoot, 'globals.css');
const appLayoutPath = path.join(componentsRoot, 'layout', 'AppLayout.tsx');
const scrollUtilPath = path.join(componentsRoot, 'resultTableScroll.ts');

async function collectSourceFiles(root) {
  const entries = await fs.readdir(root, { withFileTypes: true });
  const files = await Promise.all(entries.map(async (entry) => {
    const fullPath = path.join(root, entry.name);
    if (entry.isDirectory()) {
      return collectSourceFiles(fullPath);
    }
    return /\.(tsx|ts|css)$/.test(entry.name) ? [fullPath] : [];
  }));
  return files.flat();
}

test('tables do not declare internal horizontal scroll owners', async () => {
  const files = await collectSourceFiles(repoRoot);
  const sources = await Promise.all(files.map(async (filePath) => ({
    filePath,
    source: await fs.readFile(filePath, 'utf8'),
  })));

  for (const { filePath, source } of sources) {
    assert.doesNotMatch(source, /scroll=\{\{[^}\n]*\bx\s*:/, `${filePath} should not use Table scroll.x`);
    assert.doesNotMatch(
      source,
      /resolveResultTableScroll\([^)\n]*\{[^}\n]*\bx\s*:/,
      `${filePath} should not pass horizontal scroll into result table helper`
    );
  }
});

test('shared table styles force horizontal overflow ownership to the app shell', async () => {
  const [globalsSource, appLayoutSource, scrollUtilSource] = await Promise.all([
    fs.readFile(globalsPath, 'utf8'),
    fs.readFile(appLayoutPath, 'utf8'),
    fs.readFile(scrollUtilPath, 'utf8'),
  ]);

  assert.match(scrollUtilSource, /const \{ x: _horizontalScroll, \.\.\.verticalOnlyScroll \} = scroll/);
  assert.doesNotMatch(scrollUtilSource, /TABLE_WIDTH_BUFFER|estimateColumnWidth|x:\s*width/);

  assert.match(appLayoutSource, /minWidth:\s*['"]var\(--app-shell-min-width\)['"]/);
  assert.match(appLayoutSource, /overflowX:\s*['"]auto['"]/);
  assert.doesNotMatch(appLayoutSource, /position:\s*['"]fixed['"]/);

  assert.match(globalsSource, /--app-shell-min-width:\s*1180px/);
  assert.match(globalsSource, /body\s*\{[\s\S]*overflow-x:\s*auto/);
  assert.match(globalsSource, /body\s*\{[\s\S]*overflow-y:\s*hidden/);
  assert.match(globalsSource, /\.app-shell[\s\S]*overflow-x:\s*auto !important/);
  assert.match(globalsSource, /\.yokan-flex-table \.ant-table-body[\s\S]*overflow-x:\s*hidden !important/);
  assert.match(globalsSource, /\.yokan-flex-table \.ant-table-content[\s\S]*overflow-x:\s*hidden !important/);
  assert.match(globalsSource, /\.flex-table-container \.ant-table-body[\s\S]*overflow-x:\s*hidden !important/);
});

test('shared vertical table scrollers keep column headers sticky', async () => {
  const globalsSource = await fs.readFile(globalsPath, 'utf8');

  assert.match(
    globalsSource,
    /\.yokan-flex-table \.ant-table-content \.ant-table-thead > tr > th,[\s\S]*\.flex-table-container \.ant-table-content \.ant-table-thead > tr > th\s*\{[\s\S]*position:\s*sticky !important[\s\S]*top:\s*0[\s\S]*z-index:\s*3/
  );
  assert.match(
    globalsSource,
    /\.yokan-flex-table \.ant-table-header,[\s\S]*\.flex-table-container \.ant-table-header\s*\{[\s\S]*position:\s*sticky !important[\s\S]*top:\s*0[\s\S]*z-index:\s*4/
  );
});

test('shared tables use flat management-console grid styling', async () => {
  const globalsSource = await fs.readFile(globalsPath, 'utf8');

  assert.match(globalsSource, /html:not\(\[data-theme="dark"\]\) \.ant-table-thead > tr > th\s*\{[\s\S]*background:\s*#f2f5fa !important/);
  assert.match(globalsSource, /\.ant-table-thead > tr > th\s*\{[\s\S]*border-right:\s*1px solid var\(--border-light\) !important/);
  assert.match(globalsSource, /\.ant-table-tbody > tr > td\s*\{[\s\S]*border-right:\s*1px solid var\(--border-light\) !important/);
  assert.doesNotMatch(globalsSource, /html:not\(\[data-theme="dark"\]\) \.ant-table-thead > tr > th\s*\{[\s\S]{0,220}linear-gradient/);
});
