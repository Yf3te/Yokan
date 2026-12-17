import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, 'POCGenerator.tsx');
const source = readFileSync(sourcePath, 'utf8');

test('POC generator persists form, yaml and request chain drafts', () => {
  assert.match(source, /usePersistentStateEx<POCFormData>/);
  assert.match(source, /POC_GENERATOR_STORAGE_PREFIX\s*=\s*"vulnerabilities:poc-generator"/);
  assert.match(source, /\$\{POC_GENERATOR_STORAGE_PREFIX\}:form/);
  assert.match(source, /\$\{POC_GENERATOR_STORAGE_PREFIX\}:yaml-content/);
  assert.match(source, /\$\{POC_GENERATOR_STORAGE_PREFIX\}:request-steps/);
  assert.match(source, /driver:\s*"indexeddb"/);
  assert.match(source, /清空缓存/);
});

test('POC generator auto-fills Hostname header and renders aligned matcher header', () => {
  assert.match(source, /function normalizeRawRequest/);
  assert.match(source, /Host: \{\{Hostname\}\}/);
  assert.match(source, /poc-generator-request-help/);
  assert.match(source, /poc-generator-matcher-head/);
  assert.match(source, /匹配位置/);
  assert.match(source, /匹配方式/);
  assert.match(source, /匹配内容/);
});
