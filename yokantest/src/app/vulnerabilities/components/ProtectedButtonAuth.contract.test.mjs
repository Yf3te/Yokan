import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const read = (relativePath) => readFileSync(path.join(repoRoot, relativePath), 'utf8');

test('POC task progress consumers use token-aware progress helper and named SSE events', () => {
  const asyncModal = read('src/app/fingerprints/components/POCAsyncScanModal.tsx');
  const autoResults = read('src/app/fingerprints/components/AutoPOCScanResults.tsx');

  assert.doesNotMatch(asyncModal, /new EventSource\(`\$\{getApiBaseUrl\(\)\}\/poc\/tasks/);
  assert.match(asyncModal, /apiService\.poc\.tasks\.getProgress\(taskId\)/);
  assert.match(autoResults, /apiService\.poc\.tasks\.getProgress\(taskId\)/);
  assert.match(autoResults, /addEventListener\('progress'/);
  assert.match(autoResults, /addEventListener\('done'/);
});

test('protected export and helper actions avoid unauthenticated window.open or hardcoded localhost API calls', () => {
  const bruteForce = read('src/app/misc-tools/brute-force/page.tsx');
  const apiService = read('src/app/api/apiService.ts');
  const notificationHelper = read('src/utils/notificationHelper.ts');

  assert.doesNotMatch(bruteForce, /window\.open\(apiService\.bruteForce\.exportUrl/);
  assert.match(bruteForce, /apiService\.bruteForce\.exportResults\(lastTaskId\)/);
  assert.match(apiService, /exportResults:\s*\(taskId: string\) =>\s*\n\s*apiClient\.get\(`\/brute-force\/tasks\/\$\{taskId\}\/export`\)/);
  assert.doesNotMatch(notificationHelper, /localhost:8692/);
  assert.match(notificationHelper, /authFetch\(`\$\{getApiBaseUrl\(\)\}\/assets\/import`/);
});
