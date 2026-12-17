import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const componentPath = path.join(currentDir, 'YokanVirtualTable.tsx');
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');

test('YokanVirtualTable shell has a dedicated page-owned width and flex-height contract', async () => {
  const [componentSource, globalsSource] = await Promise.all([
    fs.readFile(componentPath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(componentSource, /yokan-virtual-table-shell/);
  assert.match(componentSource, /minWidth:\s*['"]100%['"]/);
  assert.match(componentSource, /overflow:\s*['"]visible['"]/);
  assert.match(globalsSource, /\.yokan-virtual-table-shell/);
  assert.match(globalsSource, /\.yokan-virtual-table-shell[\s\S]*min-width:\s*100%/);
  assert.match(globalsSource, /\.yokan-virtual-table-shell[\s\S]*min-height:\s*0/);
  assert.match(globalsSource, /\.yokan-virtual-table-shell[\s\S]*overflow-x:\s*visible/);
});
