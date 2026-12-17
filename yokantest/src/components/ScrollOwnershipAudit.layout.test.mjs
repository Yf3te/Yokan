import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pocGeneratorPath = path.join(
  currentDir,
  '..',
  'app',
  'vulnerabilities',
  'components',
  'POCGenerator.tsx'
);
const fileLeakPath = path.join(currentDir, '..', 'app', 'file-leak', 'page.tsx');
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');

test('vulnerability POC generator and file-leak page declare internal scroll owners', async () => {
  const [pocSource, fileLeakSource, globalsSource] = await Promise.all([
    fs.readFile(pocGeneratorPath, 'utf8'),
    fs.readFile(fileLeakPath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(pocSource, /poc-generator-shell/);
  assert.match(pocSource, /poc-generator-column/);
  assert.match(pocSource, /poc-generator-pane-body/);
  assert.match(pocSource, /poc-generator-preview-scroll/);

  assert.match(fileLeakSource, /file-leak-results-pane/);
  assert.match(fileLeakSource, /file-leak-results-body/);
  assert.match(fileLeakSource, /file-leak-table-region/);
  assert.match(fileLeakSource, /file-leak-table-scroll/);

  assert.match(globalsSource, /\.poc-generator-shell[\s\S]*min-height:\s*0/);
  assert.match(globalsSource, /\.poc-generator-panel[\s\S]*display:\s*flex/);
  assert.match(globalsSource, /\.poc-generator-panel \.ant-card-body[\s\S]*min-height:\s*0/);
  assert.match(globalsSource, /\.poc-generator-pane-body[\s\S]*min-height:\s*0/);
  assert.match(globalsSource, /\.poc-generator-preview-scroll[\s\S]*overflow:\s*auto/);
  assert.match(globalsSource, /\.file-leak-results-body[\s\S]*overflow:\s*hidden/);
  assert.match(globalsSource, /\.file-leak-table-scroll[\s\S]*overflow-y:\s*auto/);
  assert.match(globalsSource, /\.file-leak-table-scroll[\s\S]*overflow-x:\s*hidden/);
});
