import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const source = readFileSync(new URL('./page.tsx', import.meta.url), 'utf8');

test('ICP query clears stale persisted results before submitting a new request', () => {
  const clearIndex = source.indexOf('clearResult();', source.indexOf('const handleQuery'));
  const submitIndex = source.indexOf('submitTask(', source.indexOf('const handleQuery'));

  assert.ok(clearIndex >= 0, 'handleQuery must clear the previous persisted result');
  assert.ok(submitIndex >= 0, 'handleQuery must submit the new request');
  assert.ok(clearIndex < submitIndex, 'stale results must be cleared before the new request starts');
});

test('ICP query UI exposes only limits supported by the backend', () => {
  assert.match(source, /type="range" min=\{1\} max=\{5\}/);
  assert.match(source, /type="range" min=\{30\} max=\{180\}/);
  assert.doesNotMatch(source, /自动串行|域名接口并发/);
});

test('ICP query table hides low-value website name and source columns', () => {
  assert.doesNotMatch(source, /title: '网站名称'/);
  assert.doesNotMatch(source, /title: '来源\/备注'/);
});
