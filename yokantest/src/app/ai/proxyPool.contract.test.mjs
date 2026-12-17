import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('./page.tsx', import.meta.url), 'utf8');

test('proxy pool UI exposes the browser screenshot traffic class', () => {
  assert.match(source, /site_screenshot:\s*true/);
  assert.match(source, /label:\s*'截图\/浏览器',\s*value:\s*'site_screenshot'/);
});

test('proxy pool UI exposes option A gateway instructions', () => {
  assert.match(source, /方案A网关/);
  assert.match(source, /apiService\.proxyPool\.getGateway/);
  assert.match(source, /fail-closed/);
  assert.match(source, /SOCKS5/);
  assert.match(source, /HTTP\/CONNECT/);
});
