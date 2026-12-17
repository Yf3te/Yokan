import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const dashboardPath = path.join(currentDir, '..', 'app', 'dashboard', 'page.tsx');
const loginPath = path.join(currentDir, '..', 'app', 'login', 'page.tsx');
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');

test('dashboard and login declare the enhanced visual-shell contracts', async () => {
  const [dashboardSource, loginSource, globalsSource] = await Promise.all([
    fs.readFile(dashboardPath, 'utf8'),
    fs.readFile(loginPath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(dashboardSource, /app-dashboard-shell/);
  assert.match(dashboardSource, /app-dashboard-layout/);
  assert.match(dashboardSource, /app-dashboard-word-stage/);
  assert.match(dashboardSource, /app-dashboard-word-row/);
  assert.match(dashboardSource, /app-dashboard-glyph/);

  assert.match(loginSource, /app-login-hero-panel/);
  assert.match(loginSource, /app-login-signal-grid/);
  assert.match(loginSource, /app-login-access-panel/);

  assert.match(globalsSource, /\.app-dashboard-shell/);
  assert.match(globalsSource, /\.app-dashboard-layout/);
  assert.match(globalsSource, /\.app-dashboard-word-stage/);
  assert.match(globalsSource, /\.app-dashboard-glyph/);
  assert.match(globalsSource, /\.app-login-hero-panel/);
  assert.match(globalsSource, /\.app-login-signal-grid/);
  assert.match(globalsSource, /\.app-login-access-panel/);
  assert.match(globalsSource, /html:not\(\[data-theme="dark"\]\) \.ant-modal-header\s*\{[\s\S]*background:\s*#f7f9fc !important/);
  assert.doesNotMatch(globalsSource, /html:not\(\[data-theme="dark"\]\) \.ant-modal-header\s*\{[\s\S]{0,180}linear-gradient/);
});
