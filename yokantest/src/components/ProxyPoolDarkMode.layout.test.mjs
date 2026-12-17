import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const globalsPath = path.join(currentDir, '..', 'app', 'globals.css');
const proxyPoolCssPath = path.join(currentDir, '..', 'app', 'ai', 'ProxyPoolPage.module.css');
const proxyPoolPagePath = path.join(currentDir, '..', 'app', 'ai', 'page.tsx');

function cssBlock(source, selector) {
  const match = source.match(new RegExp(`${selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\{([\\s\\S]*?)\\}`));
  assert.ok(match, `missing CSS block: ${selector}`);
  return match[1];
}

test('proxy pool page uses theme variables instead of light-only backgrounds', async () => {
  const [globalsSource, cssSource, pageSource] = await Promise.all([
    fs.readFile(globalsPath, 'utf8'),
    fs.readFile(proxyPoolCssPath, 'utf8'),
    fs.readFile(proxyPoolPagePath, 'utf8'),
  ]);

  assert.match(pageSource, /ProxyPoolPage\.module\.css/);
  assert.match(globalsSource, /:root\s*\{[\s\S]*--app-bg:\s*#eff4f9/);
  assert.match(globalsSource, /\[data-theme="dark"\]\s*\{[\s\S]*--app-bg:\s*#07111b/);

  const pageBlock = cssBlock(cssSource, '.page');
  assert.match(pageBlock, /background:\s*var\(--app-bg\)/);
  assert.match(pageBlock, /color:\s*var\(--text-primary\)/);

  const panelMatch = cssSource.match(/\.metric,\s*\.panel,\s*\.tablePanel\s*\{([\s\S]*?)\}/);
  assert.ok(panelMatch, 'missing proxy pool panel surface block');
  const panelBlock = panelMatch[1];
  assert.match(panelBlock, /background:\s*var\(--card-bg\)/);
  assert.match(panelBlock, /border:\s*1px\s+solid\s+var\(--border\)/);

  assert.doesNotMatch(cssSource, /background(?:-color)?:\s*(?:#fff|#ffffff|#f4f6f9|#f8fafc)/i);
  assert.doesNotMatch(cssSource, /var\(--(?:app-bg|card-bg|table-header-bg|border|primary|text-secondary),/);
});
