import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const swaggerPath = path.join(currentDir, '..', 'app', 'misc-tools', 'swagger', 'page.tsx');
const githubLeakPath = path.join(currentDir, '..', 'app', 'misc-tools', 'github-leak', 'page.tsx');
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');
const workspacePath = path.join(currentDir, 'layout', 'MiscResultsWorkspace.tsx');

test('swagger and github leak keep dense filters in compact top/main layouts without forcing max-content tables', async () => {
  const [swaggerSource, githubLeakSource, globalsSource, workspaceSource] = await Promise.all([
    fs.readFile(swaggerPath, 'utf8'),
    fs.readFile(githubLeakPath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
    fs.readFile(workspacePath, 'utf8'),
  ]);

  assert.match(workspaceSource, /<AppPageShell/);
  assert.match(swaggerSource, /<MiscResultsWorkspace/);
  assert.match(swaggerSource, /swagger-minimal-toolbar/);
  assert.match(swaggerSource, /swagger-minimal-search/);
  assert.match(swaggerSource, /swagger-minimal-actions/);
  assert.match(swaggerSource, /swagger-minimal-param/);
  assert.match(swaggerSource, /<Popover/);
  assert.match(swaggerSource, /swagger-param-trigger/);
  assert.match(swaggerSource, /swagger-method-toggle-bar/);
  assert.match(swaggerSource, /swagger-param-popover-pool/);
  assert.doesNotMatch(swaggerSource, /ToolWorkspaceShell/);
  assert.doesNotMatch(swaggerSource, /<Dropdown/);
  assert.doesNotMatch(swaggerSource, /actions=\{/);
  assert.doesNotMatch(swaggerSource, /swagger-top-grid/);
  assert.doesNotMatch(swaggerSource, /scroll=\{\{ x: 'max-content' \}\}/);

  assert.match(githubLeakSource, /<MiscResultsWorkspace/);
  assert.match(githubLeakSource, /misc-editorial-main/);
  assert.doesNotMatch(githubLeakSource, /ToolWorkspaceShell/);
  assert.doesNotMatch(githubLeakSource, /scroll=\{\{ x: 'max-content' \}\}/);

  assert.match(globalsSource, /\.swagger-results-toolbar/);
  assert.match(globalsSource, /\.swagger-minimal-toolbar/);
  assert.match(globalsSource, /\.swagger-minimal-row/);
  assert.match(globalsSource, /\.swagger-minimal-actions/);
  assert.match(globalsSource, /\.swagger-minimal-param/);
  assert.match(globalsSource, /\.swagger-param-popover/);
  assert.match(globalsSource, /\.swagger-param-popover-pool/);
  assert.match(globalsSource, /\.swagger-method-toggle-bar/);
  assert.match(globalsSource, /\.misc-editorial-shell/);
  assert.match(globalsSource, /\.misc-editorial-split/);
  assert.match(globalsSource, /\.misc-editorial-main/);
});
