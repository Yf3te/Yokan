import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

function readSource(relativePath) {
  return readFileSync(path.join(currentDir, relativePath), 'utf8');
}

test('/tools/debug uses the async external fast-output API instead of the generic tool executor', () => {
  const pageSource = readSource('debug/page.tsx');
  const apiSource = readSource('../api/apiService.ts');

  assert.match(pageSource, /useAsyncTask<TestResult>\('tools-debug:execute'/);
  assert.match(pageSource, /apiService\.tools\.executeExternalDebugAsync\(currentTool, parameters\)/);
  assert.doesNotMatch(pageSource, /apiService\.tools\.executeByName\(currentTool\.name, parameters\)/);
  assert.match(apiSource, /\/tools\/execute-external\/async/);
  assert.match(apiSource, /\/tools\/execute-external/);
  assert.match(apiSource, /fast_output:\s*true/);
  assert.match(apiSource, /output_limit:\s*parameters\.output_limit/);
});

test('/tools/debug keeps large command output out of persistent storage and caps preview work', () => {
  const pageSource = readSource('debug/page.tsx');

  assert.match(pageSource, /DEBUG_OUTPUT_LIMIT_BYTES = 200 \* 1024/);
  assert.match(pageSource, /useState<TestResult \| null>\(null\)/);
  assert.doesNotMatch(pageSource, /tools-debug:last-test-result/);
  assert.match(pageSource, /stripAnsi\(testResult\?\.output \|\| ''\)/);
  assert.match(pageSource, /MAX_EXTRACTED_PREVIEW_ROWS/);
  assert.match(pageSource, /matches\.length >= MAX_EXTRACTED_PREVIEW_ROWS/);
});

test('/tools/debug exposes compact inline progress and cancellation', () => {
  const pageSource = readSource('debug/page.tsx');

  assert.match(pageSource, /tool-debug-inline-running/);
  assert.match(pageSource, /cancelToolDebug/);
  assert.doesNotMatch(pageSource, /percent=\{100\}/);
});
