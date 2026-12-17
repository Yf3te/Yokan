import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');
const sharedPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'views',
  'shared.tsx'
);

const resultViewPaths = [
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'AssetLineageView.tsx'
  ),
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'BruteForceView.tsx'
  ),
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'FileLeakView.tsx'
  ),
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'FingerprintView.tsx'
  ),
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'LegacyViews.tsx'
  ),
  path.join(
    currentDir,
    '..',
    'app',
    'projects',
    '[id]',
    'settlement',
    'views',
    'VulnerabilityView.tsx'
  ),
  path.join(currentDir, '..', 'app', 'misc-tools', 'github-leak', 'page.tsx'),
];

test('shared result-table containers keep page-owned horizontal width contracts', async () => {
  const [globalsSource, sharedSource, ...viewSources] = await Promise.all([
    fs.readFile(globalsPath, 'utf8'),
    fs.readFile(sharedPath, 'utf8'),
    ...resultViewPaths.map((filePath) => fs.readFile(filePath, 'utf8')),
  ]);

  assert.match(sharedSource, /minWidth:\s*['"]100%['"]/);
  assert.match(sharedSource, /overflowX:\s*['"]visible['"]/);
  assert.match(globalsSource, /\.flex-table-container[\s\S]*min-width:\s*100%/);
  assert.match(globalsSource, /\.yokan-flex-table[\s\S]*min-width:\s*100%/);
  assert.match(globalsSource, /\.app-table-pane-body[\s\S]*min-width:\s*100%/);

  for (const [index, source] of viewSources.entries()) {
    const filePath = resultViewPaths[index];
    if (filePath.endsWith('page.tsx')) {
      assert.match(source, /style=\{tableContainerStyle\}/);
      assert.match(source, /app-table-pane-body/);
      continue;
    }

    assert.match(source, /style=\{tableContainerStyle\}/);
  }
});
