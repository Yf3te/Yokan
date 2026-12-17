import test from 'node:test';
import assert from 'node:assert/strict';
import { createJiti } from 'jiti';

const jiti = createJiti(import.meta.url);
const { parseSSEJsonEvents } = jiti('./sseStream.ts');

test('parseSSEJsonEvents parses JSON events split across chunks', () => {
  const first = parseSSEJsonEvents('', 'data: {"type":"start"}\n\ndata: {"type"');
  assert.deepEqual(first.events, [{ type: 'start' }]);
  assert.equal(first.remainder, 'data: {"type"');

  const second = parseSSEJsonEvents(first.remainder, ':"result","duplicates":[]}\n\n');
  assert.deepEqual(second.events, [{ type: 'result', duplicates: [] }]);
  assert.equal(second.remainder, '');
});

test('parseSSEJsonEvents supports multi-line data and reports malformed frames', () => {
  const parsed = parseSSEJsonEvents('', 'event: message\ndata: {"a":\ndata: 1}\n\ndata: not-json\n\n');

  assert.deepEqual(parsed.events, [{ a: 1 }]);
  assert.equal(parsed.errors.length, 1);
  assert.match(parsed.errors[0].message, /无法解析SSE数据/);
});
