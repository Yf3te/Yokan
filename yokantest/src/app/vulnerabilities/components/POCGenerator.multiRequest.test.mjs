import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, 'POCGenerator.tsx');

test('POC generator supports multi request chains and extractor variables', () => {
  const source = readFileSync(sourcePath, 'utf8');

  assert.match(source, /interface RequestStep/);
  assert.match(source, /steps\.forEach/);
  assert.match(source, /extractors:/);
  assert.match(source, /generatedVariables/);
  assert.match(source, /\{\{token\}\}/);
  assert.match(source, /添加请求/);
});
