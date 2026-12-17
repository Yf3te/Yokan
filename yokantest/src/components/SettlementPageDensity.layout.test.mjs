import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pagePath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'page.tsx'
);
const cssPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'page.module.css'
);
const settlementDataHookPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'hooks',
  'useSettlementData.ts'
);
const fileLeakViewPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'views',
  'FileLeakView.tsx'
);
const assetLineageViewPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'views',
  'AssetLineageView.tsx'
);
const metricResultTableViewPath = path.join(
  currentDir,
  '..',
  'app',
  'projects',
  '[id]',
  'settlement',
  'views',
  'MetricResultTableView.tsx'
);

test('settlement page uses lightweight project table layout without a persistent side rail', async () => {
  const [pageSource, cssSource] = await Promise.all([
    fs.readFile(pagePath, 'utf8'),
    fs.readFile(cssPath, 'utf8'),
  ]);

  assert.match(pageSource, /styles\.projectBar/);
  assert.match(pageSource, /className=\{styles\.consoleShell\}/);
  assert.match(pageSource, /styles\.metricStrip/);
  assert.match(pageSource, /MetricResultTableView/);
  assert.match(pageSource, /renderMetricResultTable/);
  assert.doesNotMatch(pageSource, /activeViewSummary/);
  assert.doesNotMatch(pageSource, /styles\.viewBadgeStrip/);
  assert.doesNotMatch(pageSource, /styles\.sideRail/);
  assert.doesNotMatch(pageSource, /styles\.navButton/);
  assert.doesNotMatch(pageSource, /styles\.viewTabs/);
  assert.doesNotMatch(pageSource, /activeViewBadges/);
  assert.match(cssSource, /\.consoleShell[\s\S]*border:\s*0/);
  assert.match(cssSource, /\.consoleShell[\s\S]*border-radius:\s*0/);
  assert.match(cssSource, /\.pageShell[\s\S]*--settlement-surface:\s*#ffffff/);
  assert.match(cssSource, /\.pageShell[\s\S]*min-width:\s*1080px/);
  assert.match(cssSource, /\.metricCard[\s\S]*border:\s*1px solid var\(--settlement-metric-border\)/);
  assert.match(cssSource, /\.metricCard[\s\S]*cursor:\s*pointer/);
  assert.match(cssSource, /\.metricTableShell[\s\S]*overflow:\s*visible/);
  assert.match(cssSource, /\.viewBody[\s\S]*padding:\s*0/);
  assert.match(cssSource, /grid-template-columns:\s*minmax\(0,\s*1fr\)/);
  assert.doesNotMatch(cssSource, /grid-template-columns:\s*168px minmax\(0,\s*1fr\)/);
  assert.doesNotMatch(cssSource, /\.sideRail/);
  assert.doesNotMatch(cssSource, /transition:\s*[^;]+/);
});

test('settlement metric cards are clickable data-type shortcuts', async () => {
  const pageSource = await fs.readFile(pagePath, 'utf8');

  assert.match(pageSource, /interface SettlementMetricCard/);
  assert.match(pageSource, /key:\s*SettlementMetricKey/);
  assert.match(pageSource, /targetView:\s*SettlementViewKey/);
  assert.match(pageSource, /const \[activeMetricKey,\s*setActiveMetricKey\]/);
  assert.match(pageSource, /const \[activeView,\s*setActiveView\]/);
  assert.match(pageSource, /METRIC_HYDRATION_DATA_TYPES/);
  assert.match(pageSource, /key:\s*'fingerprints'[\s\S]*targetView:\s*'fingerprint_result'/);
  assert.match(pageSource, /key:\s*'vulnerabilities'[\s\S]*targetView:\s*'vulnerability_result'/);
  assert.match(pageSource, /key:\s*'leaks'[\s\S]*targetView:\s*'file_leak_result'/);
  assert.match(pageSource, /key:\s*'brute_force'[\s\S]*targetView:\s*'brute_force_result'/);
  assert.match(pageSource, /key:\s*'tools'[\s\S]*targetView:\s*'url_derived'/);
  assert.match(pageSource, /<button[\s\S]*className=\{`\$\{styles\.metricCard\}/);
  assert.match(pageSource, /onClick=\{\(\) => handleMetricCardClick\(item\)\}/);
  assert.match(pageSource, /aria-current=\{activeMetricKey === item\.key \? 'page' : undefined\}/);
  assert.match(pageSource, /buildSettlementMetricRows\(\{ metricKey:\s*activeMetricKey,\s*allDataPools \}\)/);
});

test('settlement lower table is driven by metric cards and labels every row source', async () => {
  const [pageSource, metricSource, cssSource] = await Promise.all([
    fs.readFile(pagePath, 'utf8'),
    fs.readFile(metricResultTableViewPath, 'utf8'),
    fs.readFile(cssPath, 'utf8'),
  ]);

  assert.match(pageSource, /<MetricResultTableView[\s\S]*metricLabel=\{activeMetricCard\.label\}[\s\S]*rows=\{activeMetricRows\}/);
  assert.match(pageSource, /handleMetricCardClick\s*=\s*\(item:\s*SettlementMetricCard\)[\s\S]*setActiveMetricKey\(item\.key\)[\s\S]*handleViewChange\(item\.targetView\)/);
  assert.doesNotMatch(pageSource, /<OverviewView/);
  assert.doesNotMatch(pageSource, /<AssetLineageView/);
  assert.doesNotMatch(pageSource, /<FingerprintView/);
  assert.doesNotMatch(pageSource, /<FileLeakView/);
  assert.match(metricSource, /export type SettlementMetricKey/);
  assert.match(metricSource, /export const buildSettlementMetricRows/);
  assert.match(metricSource, /title:\s*'获取来源'/);
  assert.match(metricSource, /dataIndex:\s*'source'/);
  assert.match(metricSource, /sourceDetail/);
  assert.match(metricSource, /exportSettlementMetricRowsCSV/);
  assert.match(metricSource, /'类型,结果值,关联目标,获取来源,来源详情,状态\/风险,证据\/备注,时间'/);
  assert.match(cssSource, /\.metricSourceCell[\s\S]*grid-template-rows:\s*20px 14px/);
  assert.match(cssSource, /\.metricSourceDetail[\s\S]*text-overflow:\s*ellipsis/);
});

test('settlement page colors are theme-aware instead of fixed light-only text', async () => {
  const [cssSource, fileLeakSource, assetLineageSource] = await Promise.all([
    fs.readFile(cssPath, 'utf8'),
    fs.readFile(fileLeakViewPath, 'utf8'),
    fs.readFile(assetLineageViewPath, 'utf8'),
  ]);

  assert.match(cssSource, /:global\(\[data-theme="dark"\]\) \.pageShell[\s\S]*--settlement-text:\s*#e6eef8/);
  assert.match(cssSource, /:global\(\[data-theme="dark"\]\) \.pageShell[\s\S]*--settlement-muted:\s*#9fb0c3/);
  assert.match(cssSource, /--settlement-tab-bg/);
  assert.match(cssSource, /--settlement-header-bg/);
  assert.match(fileLeakSource, /var\(--settlement-muted\)/);
  assert.doesNotMatch(fileLeakSource, /#8b949e|#6e7681/);
  assert.match(assetLineageSource, /background:\s*'var\(--settlement-subtle\)'/);
  assert.match(assetLineageSource, /color:\s*'var\(--settlement-text\)'/);
});

test('settlement result count requests are batched to avoid backend bursts', async () => {
  const source = await fs.readFile(settlementDataHookPath, 'utf8');

  assert.match(source, /SETTLEMENT_COUNT_CONCURRENCY\s*=\s*3/);
  assert.match(source, /index \+= SETTLEMENT_COUNT_CONCURRENCY/);
  assert.match(source, /uniqueDataTypes\.slice\(index,\s*index \+ SETTLEMENT_COUNT_CONCURRENCY\)/);
  assert.doesNotMatch(source, /Promise\.all\(\s*Array\.from\(new Set\(dataTypes\)\)\.map/);
});
