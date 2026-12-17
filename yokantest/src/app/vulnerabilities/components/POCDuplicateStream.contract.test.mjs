import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const managementSource = readFileSync(path.join(currentDir, 'VulnerabilityPOCManagement.tsx'), 'utf8');
const detectorSource = readFileSync(path.join(currentDir, 'POCDuplicateDetector.tsx'), 'utf8');
const apiSource = readFileSync(path.join(currentDir, '../../api/apiService.ts'), 'utf8');

test('POC duplicate detection uses authenticated fetch stream instead of bare EventSource', () => {
  assert.doesNotMatch(managementSource, /new EventSource/);
  assert.doesNotMatch(detectorSource, /new EventSource/);
  assert.match(managementSource, /checkDuplicatesStream/);
  assert.match(detectorSource, /checkDuplicatesStream/);
  assert.match(apiSource, /authFetch\(`\$\{API_BASE_URL\}\/poc\/duplicates\/check`/);
  assert.match(apiSource, /Accept:\s*"text\/event-stream"/);
});

test('POC duplicate detection keeps visible error state instead of flashing back to idle', () => {
  assert.match(managementSource, /duplicateError/);
  assert.match(managementSource, /去重检测启动失败/);
  assert.match(managementSource, /shouldRetryDuplicateDetection/);
});
