import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const proxyPoolCssPath = path.join(currentDir, '..', 'app', 'ai', 'ProxyPoolPage.module.css');
const proxyPoolPagePath = path.join(currentDir, '..', 'app', 'ai', 'page.tsx');

function cssBlock(source, selector) {
  const match = source.match(new RegExp(`${selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\{([\\s\\S]*?)\\}`));
  assert.ok(match, `missing CSS block: ${selector}`);
  return match[1];
}

test('proxy pool table owns vertical scrolling without horizontal table scroll', async () => {
  const [cssSource, pageSource] = await Promise.all([
    fs.readFile(proxyPoolCssPath, 'utf8'),
    fs.readFile(proxyPoolPagePath, 'utf8'),
  ]);

  assert.match(pageSource, /dataSource=\{filteredProxies\}/);
  assert.match(pageSource, /pageSize:\s*50/);
  assert.match(pageSource, /showSizeChanger:\s*true/);
  assert.match(pageSource, /useState\('usable'\)/);
  assert.match(pageSource, /statusFilter === 'usable' && status === 'dead'/);
  assert.match(pageSource, /setStatusFilter\('usable'\)/);
  assert.match(pageSource, /批量检测完成：成功/);
  assert.match(pageSource, /默认隐藏失败/);
  assert.match(pageSource, /隐藏失败/);
  assert.match(pageSource, /全部结果/);
  assert.match(pageSource, /country\?: string/);
  assert.match(pageSource, /region\?: string/);
  assert.match(pageSource, /city\?: string/);
  assert.match(pageSource, /title:\s*'地区'/);
  assert.match(pageSource, /locationText/);
  assert.match(pageSource, /Quake 拉取/);
  assert.match(pageSource, /fetchProxies\(\['quake'\]\)/);
  assert.match(pageSource, /启用当前/);
  assert.match(pageSource, /停用当前/);
  assert.match(pageSource, /清理失效/);
  assert.match(pageSource, /apiService\.proxyPool\.saveConfig\(next\)/);
  assert.doesNotMatch(pageSource, /scroll=\{\{[^}]*x\s*:/);

  const pageBlock = cssBlock(cssSource, '.page');
  assert.match(pageBlock, /flex:\s*1/);
  assert.match(pageBlock, /overflow:\s*hidden/);

  const tablePanelBlocks = Array.from(cssSource.matchAll(/^\.tablePanel\s*\{([\s\S]*?)\}/gm));
  const tablePanelBlock = tablePanelBlocks.map(match => match[1]).find(block => /flex:\s*1\s+1\s+0/.test(block));
  assert.ok(tablePanelBlock, 'missing dedicated tablePanel scroll block');
  assert.match(tablePanelBlock, /flex:\s*1\s+1\s+0/);
  assert.match(tablePanelBlock, /display:\s*flex/);
  assert.match(tablePanelBlock, /overflow:\s*hidden/);

  assert.match(cssSource, /\.tablePanel :global\(\.ant-table-content\)\s*\{[\s\S]*overflow-y:\s*auto !important/);
  assert.match(cssSource, /\.tablePanel :global\(\.ant-table-content\)\s*\{[\s\S]*overflow-x:\s*hidden !important/);
  assert.match(cssSource, /\.tablePanel :global\(\.ant-table-thead > tr > th\)\s*\{[\s\S]*position:\s*sticky/);
});
