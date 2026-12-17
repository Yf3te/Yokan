import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'toolResponse.js')).href;

async function loadToolResponseModule() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('normalizeToolsResponse supports raw backend payloads', async () => {
  const { normalizeToolsResponse } = await loadToolResponseModule();
  const tools = normalizeToolsResponse({
    success: true,
    data: [{ id: 1, name: '子域名收集' }],
  });

  assert.deepEqual(tools, [{ id: 1, name: '子域名收集' }]);
});

test('normalizeToolsResponse supports axios-wrapped payloads', async () => {
  const { normalizeToolsResponse } = await loadToolResponseModule();
  const tools = normalizeToolsResponse({
    data: {
      success: true,
      data: [{ id: 2, name: '智能目标处理器' }],
    },
  });

  assert.deepEqual(tools, [{ id: 2, name: '智能目标处理器' }]);
});

test('normalizeToolsResponse supports items payloads', async () => {
  const { normalizeToolsResponse } = await loadToolResponseModule();
  const tools = normalizeToolsResponse({
    success: true,
    data: {
      items: [{ id: 3, name: 'URL测活' }],
    },
  });

  assert.deepEqual(tools, [{ id: 3, name: 'URL测活' }]);
});
