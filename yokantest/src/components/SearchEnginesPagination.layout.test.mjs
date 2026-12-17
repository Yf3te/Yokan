import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');
const searchEnginesPath = path.join(currentDir, '..', 'app', 'search-engines', 'page.tsx');

function cssBlock(source, selector) {
  const match = source.match(new RegExp(`${selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\{([\\s\\S]*?)\\}`));
  assert.ok(match, `missing CSS block: ${selector}`);
  return match[1];
}

test('search engine remote-page jump keeps label and input on one compact line', async () => {
  const [globalsSource, searchEnginesSource] = await Promise.all([
    fs.readFile(globalsPath, 'utf8'),
    fs.readFile(searchEnginesPath, 'utf8'),
  ]);

  assert.match(searchEnginesSource, /search-engine-pagination-jump/);
  assert.match(searchEnginesSource, /search-engine-jump-input/);

  const mainBlock = cssBlock(globalsSource, '.search-engine-pagination-main');
  assert.match(mainBlock, /display:\s*inline-flex/);
  assert.match(mainBlock, /white-space:\s*nowrap/);

  const jumpBlock = cssBlock(globalsSource, '.search-engine-pagination-jump');
  assert.match(jumpBlock, /display:\s*inline-flex/);
  assert.match(jumpBlock, /flex-wrap:\s*nowrap/);
  assert.match(jumpBlock, /white-space:\s*nowrap/);

  const inputBlock = cssBlock(globalsSource, '.search-engine-jump-input');
  assert.match(inputBlock, /flex:\s*0\s+0\s+72px/);
  assert.match(inputBlock, /min-width:\s*72px/);
  assert.match(inputBlock, /max-width:\s*72px/);
});
