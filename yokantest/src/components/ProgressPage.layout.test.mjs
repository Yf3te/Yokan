import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pagePath = path.join(currentDir, '..', 'app', 'projects', '[id]', 'progress', 'page.tsx');
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');

test('progress page declares page-scoped pane classes for internal-only scrolling', async () => {
  const [pageSource, globalsSource] = await Promise.all([
    fs.readFile(pagePath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(pageSource, /progress-page-shell/);
  assert.match(pageSource, /progress-pane-body progress-pane-body-flow/);
  assert.match(pageSource, /progress-pane-body progress-pane-body-detail/);

  assert.match(globalsSource, /\.progress-page-shell/);
  assert.match(globalsSource, /\.progress-pane-body-flow/);
  assert.match(globalsSource, /\.progress-pane-body-detail/);
});

test('progress page derives node status from parsed execution flow instead of raw tool_nodes order', async () => {
  const pageSource = await fs.readFile(pagePath, 'utf8');

  assert.match(pageSource, /const orderedChainNodes = parsedChain\?\.executionFlow \|\| attackChain\?\.tool_nodes/);
  assert.match(pageSource, /getProgressNodeStatus\(\s*nodeId,\s*orderedChainNodes,/s);
});

test('progress page applies status-aware classes to progress values and wait copy', async () => {
  const [pageSource, globalsSource] = await Promise.all([
    fs.readFile(pagePath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(pageSource, /progress-node-progress-value', `status-\$\{nodeStatus\}`/);
  assert.match(pageSource, /progress-node-wait', `status-\$\{nodeStatus\}`/);

  assert.match(globalsSource, /\.progress-node-progress-value\.status-running/);
  assert.match(globalsSource, /\.progress-node-progress-value\.status-completed/);
  assert.match(globalsSource, /\.progress-node-progress-value\.status-failed/);
  assert.match(globalsSource, /\.progress-node-wait\.status-running/);
  assert.match(globalsSource, /\.progress-node-wait\.status-completed/);
  assert.match(globalsSource, /\.progress-node-wait\.status-failed/);
});
