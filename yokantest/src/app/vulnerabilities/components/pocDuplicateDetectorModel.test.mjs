import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'pocDuplicateDetectorModel.ts')).href;

async function loadModel() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('duplicate detector treats persisted running progress as resumable', async () => {
  const model = await loadModel();

  assert.equal(model.isDuplicateDetectionActive(true, { status: 'running' }), true);
  assert.equal(model.isDuplicateDetectionActive(true, { status: 'starting' }), true);
  assert.equal(model.isDuplicateDetectionActive(true, { status: 'completed' }), false);
  assert.equal(model.isDuplicateDetectionActive(false, { status: 'running' }), false);
});

test('duplicate detector retries lock errors without converting them to terminal failures', async () => {
  const model = await loadModel();

  assert.equal(model.shouldRetryDuplicateDetection('已有检测任务在进行中，请稍后再试'), true);
  assert.equal(model.shouldRetryDuplicateDetection('task already running'), true);
  assert.equal(model.shouldRetryDuplicateDetection('查询POC失败'), false);
});

test('duplicate detector normalizes progress and terminal result snapshots', async () => {
  const model = await loadModel();

  const progress = model.normalizeDuplicateDetectionProgress({
    progress: 50,
    total: 200,
    message: 'halfway',
    found_duplicates: 3,
  });
  assert.deepEqual(progress, {
    current: 100,
    total: 200,
    status: 'running',
    message: 'halfway',
    found_duplicates: 3,
  });

  const completed = model.buildDuplicateDetectionResultProgress({
    message: 'done',
    duplicates: [{ id: 'a' }, { id: 'b' }],
    stats: { total_pocs: 200 },
  }, progress);
  assert.deepEqual(completed, {
    current: 200,
    total: 200,
    status: 'completed',
    message: 'done',
    found_duplicates: 2,
  });
});
