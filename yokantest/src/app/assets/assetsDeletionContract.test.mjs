import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pageSource = readFileSync(path.join(currentDir, 'page.tsx'), 'utf8');

test('asset table uses numeric ids as row keys for delete APIs', () => {
  assert.match(pageSource, /const parseAssetId = \(value: unknown\): number \| null =>/);
  assert.match(pageSource, /const rawId = parseAssetId\(item\.id\) \?\? fallbackIndex \+ 1;/);
  assert.match(pageSource, /rowKey=\{\(record\) => record\.id\}/);
  assert.doesNotMatch(pageSource, /rowKey=\{\(record\) => `\$\{record\.id\}-\$\{record\.value\}`\}/);
});

test('asset batch delete sends sanitized numeric ids instead of table row keys', () => {
  assert.match(pageSource, /const assetIds = Array\.from\(/);
  assert.match(pageSource, /\.map\(\(key\) => parseAssetId\(key\)\)/);
  assert.match(pageSource, /await apiService\.assets\.batchDelete\(assetIds\);/);
  assert.doesNotMatch(pageSource, /batchDelete\(selectedRowKeys as number\[\]\)/);
});

test('asset delete updates local rows and selected keys after successful deletion', () => {
  assert.match(pageSource, /setAllAssets\(\(prev\) => prev\.filter\(\(asset\) => asset\.id !== id\)\);/);
  assert.match(pageSource, /setSelectedRowKeys\(\(prev\) => prev\.filter\(\(key\) => parseAssetId\(key\) !== id\)\);/);
  assert.match(pageSource, /setAllAssets\(\(prev\) => prev\.filter\(\(asset\) => !assetIds\.includes\(asset\.id\)\)\);/);
});
