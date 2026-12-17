import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

function readSource(relativePath) {
  return readFileSync(path.join(currentDir, relativePath), 'utf8');
}

test('tools manager tabs opt into the shared full-height tab layout', () => {
  const managerSource = readSource('components/SimpleToolsManager.tsx');

  assert.match(
    managerSource,
    /className="tool-management-tabs[^"]*full-height-tabs[^"]*app-full-tabs"/,
  );
});

test('tools manager timeout copy distinguishes internal single-target timeout from external total timeout', () => {
  const managerSource = readSource('components/SimpleToolsManager.tsx');

  assert.match(managerSource, /单目标超时时间\(秒\)/);
  assert.match(managerSource, /内部工具的单目标\/单请求超时时间/);
  assert.match(managerSource, /外部工具的总体执行超时时间/);
});

test('imported tool drafts never update /tools/0', () => {
  const managerSource = readSource('components/SimpleToolsManager.tsx');

  assert.match(managerSource, /const editingToolId = getPositiveToolId\(editingTool\)/);
  assert.match(managerSource, /if \(editingToolId\) \{/);
  assert.match(managerSource, /apiService\.tools\.update\(editingToolId, processedValues\)/);
  assert.match(managerSource, /导入工具缺少有效数据库ID，改为创建新工具/);
});

test('external tool tests use async lightweight execution and inline progress', () => {
  const managerSource = readSource('components/SimpleToolsManager.tsx');
  const cssSource = readFileSync(path.join(currentDir, '../globals.css'), 'utf8');

  assert.match(managerSource, /useAsyncTask<any>\('tools:external-test'/);
  assert.match(managerSource, /apiService\.tools\.executeExternalDebugAsync\(latestTool, parameters\)/);
  assert.match(managerSource, /tool-manager-inline-progress/);
  assert.match(cssSource, /tool-management-table \.ant-table-tbody > tr > td[\s\S]*height:\s*40px/);
  assert.doesNotMatch(managerSource, /scroll=\{\{\s*x:/);
});
