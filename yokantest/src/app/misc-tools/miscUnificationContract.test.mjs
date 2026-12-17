import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(currentDir, '..', '..');

function readSource(relativePath) {
  return readFileSync(path.join(projectRoot, relativePath), 'utf8');
}

function getRegisteredMiscDetailFiles() {
  const registrySource = readSource('components/layout/miscToolRegistry.ts');
  return [...registrySource.matchAll(/path:\s*'\/misc-tools\/([^']+)'/g)].map((match) =>
    `app/misc-tools/${match[1]}/page.tsx`,
  );
}

test('misc navigator no longer applies per-tool inline accent styles', () => {
  const registrySource = readSource('components/layout/miscToolRegistry.ts');
  const navigatorSource = readSource('components/layout/MiscToolNavigator.tsx');
  const shellSource = readSource('components/layout/AppPageShell.tsx');

  assert.match(registrySource, /const MISC_TOOL_ACCENT = '#0f62fe';/);
  assert.match(registrySource, /export type MiscRouteKind = 'misc-overview' \| 'misc-detail' \| 'misc-detail-alias';/);
  assert.match(registrySource, /export function getMiscRouteKind/);
  assert.doesNotMatch(navigatorSource, /entry\.color/);
  assert.match(shellSource, /const showMiscToolNav = isMiscRoute;/);
  assert.match(shellSource, /const hideDetailHeading =/);
});

test('remaining misc workbench pages use shared misc action classes', () => {
  const files = [
    'app/misc-tools/page.tsx',
    'app/misc-tools/app-collector/page.tsx',
    'app/misc-tools/host-collision/page.tsx',
    'app/misc-tools/port-scan/page.tsx',
    'app/misc-tools/single-target/page.tsx',
    'app/misc-tools/text-processing-workbench.tsx',
    'app/misc-tools/swagger/repeater/[id]/page.tsx',
  ];

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /misc-action-button|swagger-flat-btn|swagger-primary-btn/, `${file} still uses route-local buttons`);
  }
});

test('remaining misc input-heavy pages use shared misc input classes', () => {
  const files = [
    'app/misc-tools/page.tsx',
    'app/misc-tools/app-collector/page.tsx',
    'app/misc-tools/host-collision/page.tsx',
    'app/misc-tools/port-scan/page.tsx',
    'app/misc-tools/single-target/page.tsx',
    'app/misc-tools/text-processing-workbench.tsx',
    'app/misc-tools/swagger/repeater/[id]/page.tsx',
  ];

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /misc-plain-input|misc-plain-textarea|misc-plain-select|misc-editorial-field|misc-editorial-textarea/, `${file} still uses route-local inputs`);
  }
});

test('host collision and swagger repeater keep Chinese-first misc labels', () => {
  const hostCollisionSource = readSource('app/misc-tools/host-collision/page.tsx');
  const repeaterSource = readSource('app/misc-tools/swagger/repeater/[id]/page.tsx');

  assert.doesNotMatch(hostCollisionSource, /title: 'Status'|title: 'Length'|title: 'Title'/);
  assert.match(repeaterSource, /swagger-flat-btn|swagger-primary-btn/);
  assert.match(repeaterSource, /placeholder="添加备注\.\.\."/);
  assert.doesNotMatch(repeaterSource, /placeholder="Add remark/);
});

test('results-first misc pages use the shared config-drawer workspace', () => {
  const files = [
    'app/file-leak/page.tsx',
    'app/misc-tools/app-collector/page.tsx',
    'app/misc-tools/brute-force/page.tsx',
    'app/misc-tools/github-leak/page.tsx',
    'app/misc-tools/host-collision/page.tsx',
    'app/misc-tools/icp-query/page.tsx',
    'app/misc-tools/port-scan/page.tsx',
    'app/misc-tools/subsidiary-query/page.tsx',
    'app/misc-tools/subdomain-query/page.tsx',
    'app/misc-tools/swagger/page.tsx',
  ];

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /<MiscResultsWorkspace/);
    assert.match(source, /configTitle=/);
    assert.match(source, /config=\{/);
    assert.doesNotMatch(source, /misc-editorial-split/);
    assert.doesNotMatch(source, /<ToolWorkspaceShell/);
  }
});

test('core target and run actions remain visible on main misc workspaces', () => {
  const files = [
    'app/misc-tools/app-collector/page.tsx',
    'app/misc-tools/host-collision/page.tsx',
    'app/misc-tools/icp-query/page.tsx',
    'app/misc-tools/single-target/page.tsx',
    'app/misc-tools/subsidiary-query/page.tsx',
    'app/misc-tools/subdomain-query/page.tsx',
    'app/misc-tools/port-scan/page.tsx',
    'app/misc-tools/brute-force/page.tsx',
    'app/misc-tools/github-leak/page.tsx',
    'app/misc-tools/swagger/page.tsx',
    'app/misc-tools/swagger/repeater/[id]/page.tsx',
    'app/file-leak/page.tsx',
  ];

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /misc-primary-toolbar/, `${file} must keep target/run controls visible`);
    assert.match(source, /开始|导入|查询|扫描|爆破|枚举|收集|发送|分拣/, `${file} must expose primary actions`);
  }
});

test('config drawer buttons are embedded in the main operation panels instead of the shell bar', () => {
  const workspaceSource = readSource('components/layout/MiscResultsWorkspace.tsx');
  const files = [
    'app/file-leak/page.tsx',
    'app/misc-tools/app-collector/page.tsx',
    'app/misc-tools/brute-force/page.tsx',
    'app/misc-tools/github-leak/page.tsx',
    'app/misc-tools/host-collision/page.tsx',
    'app/misc-tools/icp-query/page.tsx',
    'app/misc-tools/port-scan/page.tsx',
    'app/misc-tools/subdomain-query/page.tsx',
    'app/misc-tools/subsidiary-query/page.tsx',
    'app/misc-tools/swagger/page.tsx',
  ];

  assert.match(workspaceSource, /export function MiscConfigButton/);
  assert.match(workspaceSource, /actions=\{actions \|\| undefined\}/);
  assert.doesNotMatch(workspaceSource, /hasShellActions|shellActions/);

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /configTitle=/, `${file} should still own a config drawer`);
    assert.match(source, /<MiscConfigButton/, `${file} must render the config button inside its page controls`);
    assert.match(
      source,
      /className="misc-primary-actions"[\s\S]{0,4200}<MiscConfigButton/,
      `${file} must place config beside the visible run/history/export controls`,
    );
  }
});

test('small text utilities keep controls visible instead of forcing a config drawer', () => {
  const files = ['app/misc-tools/text-processing-workbench.tsx'];

  for (const file of files) {
    const source = readSource(file);
    assert.match(source, /<MiscResultsWorkspace/);
    assert.match(source, /results-first-controls/);
    assert.doesNotMatch(source, /configTitle=/);
    assert.doesNotMatch(source, /config=\{/);
  }
});

test('text utilities are consolidated behind one misc nav item with old route entrypoints', () => {
  const registrySource = readSource('components/layout/miscToolRegistry.ts');
  const sharedSource = readSource('app/misc-tools/text-processing-workbench.tsx');
  const compareSource = readSource('app/misc-tools/text-compare/page.tsx');
  const dedupSource = readSource('app/misc-tools/text-dedup/page.tsx');
  const regexSource = readSource('app/misc-tools/regex-extract/page.tsx');

  assert.match(registrySource, /key:\s*'text-processing'/);
  assert.match(registrySource, /name:\s*'文本处理'/);
  assert.match(registrySource, /aliases:\s*\['\/misc-tools\/text-dedup', '\/misc-tools\/regex-extract', '\/text-compare'\]/);
  assert.doesNotMatch(registrySource, /key:\s*'text-dedup'/);
  assert.doesNotMatch(registrySource, /key:\s*'regex-extract'/);
  assert.match(sharedSource, /initialMode\?: TextProcessingMode/);
  assert.match(sharedSource, /role="tablist"/);
  assert.match(sharedSource, /对比[\s\S]+去重[\s\S]+正则/);
  assert.match(compareSource, /<TextProcessingWorkbench initialMode="compare" \/>/);
  assert.match(dedupSource, /<TextProcessingWorkbench initialMode="dedup" \/>/);
  assert.match(regexSource, /<TextProcessingWorkbench initialMode="regex" \/>/);
});

test('all registered misc detail pages are covered by the shared workspace contract', () => {
  const registeredFiles = getRegisteredMiscDetailFiles();
  assert.deepEqual(
    registeredFiles.sort(),
    [
      'app/misc-tools/app-collector/page.tsx',
      'app/misc-tools/brute-force/page.tsx',
      'app/misc-tools/file-leak/page.tsx',
      'app/misc-tools/github-leak/page.tsx',
      'app/misc-tools/host-collision/page.tsx',
      'app/misc-tools/icp-query/page.tsx',
      'app/misc-tools/port-scan/page.tsx',
      'app/misc-tools/single-target/page.tsx',
      'app/misc-tools/subdomain-query/page.tsx',
      'app/misc-tools/subsidiary-query/page.tsx',
      'app/misc-tools/swagger/page.tsx',
      'app/misc-tools/text-compare/page.tsx',
    ].sort(),
  );

  for (const file of registeredFiles) {
    const source = readSource(file);
    if (file === 'app/misc-tools/file-leak/page.tsx') {
      assert.match(source, /export \{ default \} from '@\/app\/file-leak\/page';/);
      assert.match(readSource('app/file-leak/page.tsx'), /<MiscResultsWorkspace/);
      continue;
    }
    if (file === 'app/misc-tools/text-compare/page.tsx') {
      assert.match(source, /<TextProcessingWorkbench initialMode="compare" \/>/);
      assert.match(readSource('app/misc-tools/text-processing-workbench.tsx'), /<MiscResultsWorkspace/);
      continue;
    }
    assert.match(source, /<MiscResultsWorkspace/, `${file} must use the shared misc workspace shell`);
  }
});

test('misc overview and nested swagger repeater are included in layout coverage', () => {
  const overviewSource = readSource('app/misc-tools/page.tsx');
  const repeaterSource = readSource('app/misc-tools/swagger/repeater/[id]/page.tsx');

  assert.match(overviewSource, /<MiscResultsWorkspace/);
  assert.match(overviewSource, /一键分拣/);
  assert.match(overviewSource, /misc-plain-textarea/);
  assert.match(repeaterSource, /<MiscResultsWorkspace/);
  assert.match(repeaterSource, /misc-primary-toolbar/);
  assert.match(repeaterSource, /发送/);
  assert.match(repeaterSource, /参数历史/);
});

test('shared misc config drawer owns configuration scrolling instead of page controls', () => {
  const workspaceSource = readSource('components/layout/MiscResultsWorkspace.tsx');
  const globalsSource = readSource('app/globals.css');
  const swaggerSource = readSource('app/misc-tools/swagger/page.tsx');

  assert.match(workspaceSource, /<Drawer/);
  assert.match(workspaceSource, /misc-config-open-button/);
  assert.match(workspaceSource, /misc-config-drawer-body/);
  assert.match(swaggerSource, /<MiscResultsWorkspace/);
  assert.match(swaggerSource, /configTitle="Swagger 配置"/);
  assert.doesNotMatch(swaggerSource, /<div className="app-page-fill swagger-workbench swagger-minimal-shell">/);
  assert.match(globalsSource, /\.misc-results-workspace\s*\{/);
  assert.match(globalsSource, /\.misc-config-drawer-body\s*\{[\s\S]*overflow:\s*auto/s);
  assert.match(globalsSource, /\.misc-page-shell \.results-first-controls\s*\{[\s\S]*overflow:\s*hidden !important/s);
});

test('misc config drawers use spacious fields instead of cramped compact controls', () => {
  const workspaceSource = readSource('components/layout/MiscResultsWorkspace.tsx');
  const globalsSource = readSource('app/globals.css');

  assert.match(workspaceSource, /configWidth = 420/);
  assert.match(workspaceSource, /padding: 16/);
  assert.match(globalsSource, /\.misc-config-drawer[\s\S]*min-height:\s*36px/s);
  assert.match(globalsSource, /\.misc-config-drawer-body[\s\S]*input:not\(\[type="checkbox"\]\):not\(\[type="radio"\]\):not\(\[type="range"\]\)[\s\S]*min-height:\s*36px/s);
  assert.match(globalsSource, /\.misc-config-drawer-body[\s\S]*textarea\s*\{[\s\S]*min-height:\s*104px/s);
  assert.match(globalsSource, /\.misc-config-drawer-body[\s\S]*\.ant-btn[\s\S]*min-height:\s*36px/s);
  assert.match(globalsSource, /\.misc-config-drawer-body \.tool-sidebar-field \.misc-action-button[\s\S]*width:\s*100%/s);
  assert.match(globalsSource, /\.misc-config-drawer-body \.ant-switch-small\s*\{[\s\S]*height:\s*24px/s);
  assert.match(globalsSource, /\.misc-config-drawer \.misc-compact-check-item\s*\{[\s\S]*min-height:\s*34px/s);
  assert.match(globalsSource, /\.misc-config-drawer \.misc-compact-check-list\s*\{[\s\S]*gap:\s*8px/s);
  assert.match(globalsSource, /\.misc-config-drawer \.brute-service-row \.ant-input-number\s*\{[\s\S]*width:\s*74px !important/s);
  assert.match(globalsSource, /\.misc-config-drawer \.swagger-method-toggle\s*\{[\s\S]*min-height:\s*32px/s);
});

test('subdomain and icp pages drop repeated card headers and result count chips in first-screen results-first mode', () => {
  const subdomainSource = readSource('app/misc-tools/subdomain-query/page.tsx');
  const icpSource = readSource('app/misc-tools/icp-query/page.tsx');

  assert.doesNotMatch(subdomainSource, /tool-sidebar-card-header/);
  assert.doesNotMatch(subdomainSource, /app-stat-chip/);
  assert.doesNotMatch(icpSource, /tool-sidebar-card-header/);
  assert.doesNotMatch(icpSource, /app-stat-chip/);
});

test('shared misc select contract avoids double-framed Ant Select boxes', () => {
  const globalsSource = readSource('app/globals.css');

  assert.match(
    globalsSource,
    /\.misc-page-shell \.misc-plain-select\.ant-select\s*\{[\s\S]*padding:\s*0[\s\S]*border:\s*none[\s\S]*background:\s*transparent/s,
  );
});

test('port scan mode row uses explicit layout hooks for mode select and liveness toggle', () => {
  const portScanSource = readSource('app/misc-tools/port-scan/page.tsx');

  assert.match(portScanSource, /className="port-scan-mode-row"/);
  assert.match(portScanSource, /className="port-scan-toggle-control"/);
});

test('text utility editors use stretch textarea helpers to fill the main workspace', () => {
  const sharedSource = readSource('app/misc-tools/text-processing-workbench.tsx');
  const textCompareSource = readSource('app/misc-tools/text-compare/page.tsx');
  const textDedupSource = readSource('app/misc-tools/text-dedup/page.tsx');
  const regexExtractSource = readSource('app/misc-tools/regex-extract/page.tsx');

  assert.match(sharedSource, /results-first-text-grid/);
  assert.match(sharedSource, /tool-stretch-textarea/);
  assert.match(textCompareSource, /<TextProcessingWorkbench initialMode="compare" \/>/);
  assert.match(textDedupSource, /<TextProcessingWorkbench initialMode="dedup" \/>/);
  assert.match(regexExtractSource, /<TextProcessingWorkbench initialMode="regex" \/>/);
});

test('host collision input panes stretch in dense editor mode without oversized fixed heights', () => {
  const hostCollisionSource = readSource('app/misc-tools/host-collision/page.tsx');

  assert.match(hostCollisionSource, /<MiscResultsWorkspace/);
  assert.match(hostCollisionSource, /misc-editorial-textarea/);
  assert.doesNotMatch(hostCollisionSource, /minHeight:\s*220/);
});
