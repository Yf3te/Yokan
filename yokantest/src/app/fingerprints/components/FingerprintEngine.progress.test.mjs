import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sourcePath = path.join(currentDir, 'FingerprintEngine.tsx');
const fingerprintsPagePath = path.join(currentDir, '..', 'page.tsx');
const indexedDbPath = path.join(currentDir, '..', '..', '..', 'utils', 'indexedDB.ts');

test('fingerprint engine keeps scan progress inline instead of showing persistent top loading toast', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');

  assert.doesNotMatch(source, /message\.loading\(\{\s*content:[\s\S]*key:\s*['"]batch-scan['"]/);
  assert.match(source, /message\.destroy\(\)/);
  assert.match(source, /message\.destroy\(['"]batch-scan['"]\)/);
});

test('fingerprint batch tasks are silent so global task notifications do not spam per batch', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');

  assert.match(source, /silent:\s*true/);
  assert.match(source, /suppressNotification:\s*true/);
  assert.match(source, /type:\s*FINGERPRINT_TASK_MANAGER_TYPE/);
  assert.doesNotMatch(source, /message\.success\(\{\s*content:\s*`指纹识别完成/);
  assert.doesNotMatch(source, /message\.warning\(\{\s*content:\s*`指纹识别结束/);
});

test('fingerprint engine batch progress uses started batches, not only completed batches', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');

  assert.match(source, /activeJobBatchStats/);
  assert.match(source, /started = batches\.filter\(batch => batch\.status !== 'pending'\)\.length/);
  assert.match(source, /visibleBatchIndex/);
  assert.match(source, /已启动 \{activeJobBatchStats\.started\}\/\{activeJobBatchStats\.total\} 批/);
  assert.match(source, /FINGERPRINT_CONCURRENT_BATCHES = 2/);
  assert.match(source, /并发上限 \{FINGERPRINT_CONCURRENT_BATCHES\} 批/);
  assert.match(source, /shouldDriveFingerprintBatch/);
  assert.doesNotMatch(source, /并发中 \{activeJobBatchStats\.running\} 批/);
  assert.doesNotMatch(source, /batch\.status === 'pending' \|\| !!batch\.serverTaskId/);
  assert.doesNotMatch(source, /批次 \$\{activeJob\?\.completedBatches \|\| 0\}\/\$\{activeJob\?\.totalBatches \|\| 0\}/);
});

test('fingerprint engine has a lightweight pause/resume control that does not start new batches while paused', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');

  assert.match(source, /status:\s*'idle' \| 'running' \| 'paused' \| 'completed' \| 'failed' \| 'cancelled'/);
  assert.match(source, /isControllableFingerprintJob/);
  assert.match(source, /const scanPaused = activeJob\?\.status === 'paused'/);
  assert.match(source, /handlePauseResumeScan/);
  assert.match(source, /status:\s*'paused'/);
  assert.match(source, /scanPaused \? '继续' : '暂停'/);
  assert.match(source, /status=\{scanPaused \? 'normal' : 'active'\}/);
  assert.match(source, /if \(!isActiveFingerprintJob\(job\)\)/);
  assert.match(source, /disabled=\{scanLocked\}/);
});

test('fingerprint engine keeps runtime snapshots compact to avoid renderer crashes during scans', async () => {
  const source = await fs.readFile(sourcePath, 'utf8');
  const pageSource = await fs.readFile(fingerprintsPagePath, 'utf8');
  const indexedDbSource = await fs.readFile(indexedDbPath, 'utf8');

  assert.match(source, /compactFingerprintResult/);
  assert.match(source, /shouldCompactFingerprintResults/);
  assert.match(source, /const compactResults = compactFingerprintResults\(nextResults\)/);
  assert.match(source, /sameFingerprintNames/);
  assert.doesNotMatch(source, /JSON\.stringify\(merged\)/);
  assert.doesNotMatch(source, /persistSessionState\(['"]fp_engine_results['"]/);
  assert.doesNotMatch(source, /persistSessionState\(['"]fp_engine_cached_results['"]/);
  assert.doesNotMatch(source, /fingerprints_raw:\s/);
  assert.doesNotMatch(pageSource, /console\.log\(['"]🔄 更新指纹引擎结果缓存:['"],\s*results\)/);
  assert.match(indexedDbSource, /const DB_VERSION = 6/);
  assert.match(indexedDbSource, /uiStore\.delete\(['"]fp_engine_results['"]\)/);
  assert.match(indexedDbSource, /uiStore\.delete\(['"]fp_engine_cached_results['"]\)/);
  assert.match(indexedDbSource, /uiStore\.delete\(['"]fp_engine_active_job['"]\)/);
});
