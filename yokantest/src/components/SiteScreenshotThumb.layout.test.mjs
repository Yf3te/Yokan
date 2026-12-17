import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../');
const componentPath = path.join(repoRoot, 'src/components/SiteScreenshotThumb.tsx');
const utilPath = path.join(repoRoot, 'src/utils/siteScreenshot.ts');
const globalsPath = path.join(repoRoot, 'src/app/globals.css');
const fingerprintEnginePath = path.join(repoRoot, 'src/app/fingerprints/components/FingerprintEngine.tsx');
const attackChainPath = path.join(repoRoot, 'src/app/info-gathering/components/AttackChainResultsPage.tsx');
const settlementFingerprintPath = path.join(repoRoot, 'src/app/projects/[id]/settlement/views/FingerprintView.tsx');
const apiServicePath = path.join(repoRoot, 'src/app/api/apiService.ts');

test('site screenshot thumbnail is a compact fixed-size square without extra link text', async () => {
  const [component, css] = await Promise.all([
    fs.readFile(componentPath, 'utf8'),
    fs.readFile(globalsPath, 'utf8'),
  ]);

  assert.match(component, /SITE_SCREENSHOT_THUMB_SIZE/);
  assert.match(component, /width:\s*size/);
  assert.match(component, /height:\s*size/);
  assert.match(component, /loading=['"]lazy['"]|loading="lazy"/);
  assert.match(component, /decoding=['"]async['"]|decoding="async"/);
  assert.doesNotMatch(component, /from 'antd';[\s\S]*Image/);
  assert.doesNotMatch(component, /查看截图|查看<\/a>/);
  assert.match(css, /\.site-screenshot-fixed-table \.ant-table-tbody > tr:not\(\.ant-table-measure-row\)\s*\{[\s\S]*height:\s*40px !important/);
  assert.match(css, /\.site-screenshot-fixed-table \.ant-table-measure-row\s*\{[\s\S]*height:\s*0 !important/);
  assert.match(css, /\.site-screenshot-thumb-placeholder/);
});

test('site screenshot url resolver accepts persisted JSON/string/path variants', async () => {
  const source = await fs.readFile(utilPath, 'utf8');

  assert.match(source, /SITE_SCREENSHOT_THUMB_SIZE = 32/);
  assert.match(source, /JSON\.parse\(trimmed\)/);
  assert.ok(source.includes(".replace(/\\/api(?:\\/v\\d+)?$/i, '')"));
  assert.match(source, /record\?\.screenshot_url[\s\S]*record\?\.screenshotUrl[\s\S]*record\?\.ScreenshotURL[\s\S]*screenshotObject\?\.url/);
  assert.match(source, /publicUploadsPath/);
  assert.match(source, /site-screenshots\//);
  assert.match(source, /record\?\.site_screenshot[\s\S]*record\?\.screenshot_meta/);
  assert.match(source, /if \(screenshotObject\) return ''/);
  assert.match(source, /raw\.startsWith\('data:'\)/);
  assert.match(source, /raw\.startsWith\('blob:'\)/);
});

test('fingerprint scans can request screenshots without making every tool screenshot-on by default', async () => {
  const [fingerprintEngine, apiService] = await Promise.all([
    fs.readFile(fingerprintEnginePath, 'utf8'),
    fs.readFile(apiServicePath, 'utf8'),
  ]);

  assert.match(apiService, /interface FingerprintScanOptions/);
  assert.match(apiService, /capture_screenshot:\s*shouldCaptureFingerprintScreenshot\(options\)/);
  assert.doesNotMatch(apiService, /capture_screenshot:\s*false/);

  assert.match(fingerprintEngine, /FINGERPRINT_CAPTURE_SCREENSHOT_KEY/);
  assert.match(fingerprintEngine, /fp_engine_capture_screenshots/);
  assert.match(fingerprintEngine, /captureScreenshot:\s*shouldCaptureScreenshots/);
  assert.match(fingerprintEngine, /aria-label="抓取站点截图"/);
  assert.match(fingerprintEngine, /后端按低并发抓取 32px 缩略图/);
});

test('fingerprint and attack-chain screenshot columns use the compact thumbnail and fixed rows', async () => {
  const [fingerprintEngine, attackChain] = await Promise.all([
    fs.readFile(fingerprintEnginePath, 'utf8'),
    fs.readFile(attackChainPath, 'utf8'),
  ]);

  for (const source of [fingerprintEngine, attackChain]) {
    assert.match(source, /SiteScreenshotThumb/);
    assert.match(source, /width:\s*48/);
    assert.doesNotMatch(source, /width:\s*64/);
    assert.match(source, /align:\s*['"]center['"]|align:\s*'center' as const/);
    assert.match(source, /site-screenshot-fixed-table/);
    assert.doesNotMatch(source, /<Space\s+direction=['"]vertical['"][\s\S]*站点截图/);
  }

  assert.match(fingerprintEngine, /fingerprint-inline-tags/);
  assert.match(fingerprintEngine, /width:\s*200/);
  assert.match(fingerprintEngine, /const maxDisplay = 2/);
  assert.doesNotMatch(fingerprintEngine, /主动\s*<\/Tag>/);
  assert.doesNotMatch(fingerprintEngine, /faad14/);
  assert.doesNotMatch(fingerprintEngine, /record\.is_active_probe && \(/);
  assert.doesNotMatch(attackChain, /<Space\s+wrap>[\s\S]*record\.fingerprints\.map/);
});

test('settlement fingerprint table uses real compact fingerprint columns', async () => {
  const source = await fs.readFile(settlementFingerprintPath, 'utf8');

  assert.match(source, /key:\s*['"]fingerprint['"][\s\S]*width:\s*150/);
  assert.match(source, /tags\.slice\(0,\s*2\)/);
  assert.match(source, /tags\.length > 2/);
  assert.doesNotMatch(source, /tags\.slice\(0,\s*3\)/);
  assert.doesNotMatch(source, /tags\.length > 3/);
});
