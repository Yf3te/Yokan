import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const viewPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'views',
  'AssetLineageView.tsx'
);
const utilsPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'utils.ts'
);

test('asset-lineage view uses asset-centric labels and a table-first layout', async () => {
  const [viewSource, utilsSource] = await Promise.all([
    fs.readFile(viewPath, 'utf8'),
    fs.readFile(utilsPath, 'utf8'),
  ]);

  assert.match(viewSource, /title:\s*'主域名'/);
  assert.match(viewSource, /title:\s*'子域名 \/ 关联资产'/);
  assert.doesNotMatch(viewSource, /title:\s*'来源'/);
  assert.doesNotMatch(viewSource, /主域 \/ 根节点/);
  assert.doesNotMatch(viewSource, /title:\s*'关联节点'/);
  assert.doesNotMatch(viewSource, /gridTemplateColumns:\s*'minmax\(0,\s*1\.45fr\)\s+minmax\(0,\s*0\.95fr\)'/);
  assert.match(viewSource, /补充信息/);

  assert.match(utilsSource, /主域名,子域名\/关联资产,IP,端口,URL,测活状态/);
  assert.doesNotMatch(utilsSource, /主域名,子域名\/关联资产,IP,端口,URL,测活状态,来源/);
});
