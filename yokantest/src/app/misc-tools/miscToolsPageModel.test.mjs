import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildMiscToolGroups,
  getMiscToolSummary,
} from './miscToolsPageModel.js';

test('buildMiscToolGroups keeps configured group order and buckets unknown keys last', () => {
  const groups = buildMiscToolGroups([
    { key: 'swagger', name: 'Swagger', color: '#000', path: '/misc-tools/swagger' },
    { key: 'text-processing', name: '文本处理', color: '#111', path: '/misc-tools/text-compare' },
    { key: 'port-scan', name: '端口扫描', color: '#222', path: '/misc-tools/port-scan' },
    { key: 'unknown-tool', name: '未知工具', color: '#333', path: '/misc-tools/unknown-tool' },
  ]);

  assert.deepEqual(
    groups.map((group) => [group.key, group.items.map((item) => item.key)]),
    [
      ['asset-recon', ['port-scan']],
      ['interface-validation', ['swagger']],
      ['text-utility', ['text-processing']],
      ['other-tools', ['unknown-tool']],
    ],
  );
});

test('getMiscToolSummary reports tool and group totals', () => {
  const groups = buildMiscToolGroups([
    { key: 'swagger', name: 'Swagger', color: '#000', path: '/misc-tools/swagger' },
    { key: 'text-processing', name: '文本处理', color: '#111', path: '/misc-tools/text-compare' },
    { key: 'host-collision', name: 'Host 碰撞', color: '#222', path: '/misc-tools/host-collision' },
  ]);

  assert.deepEqual(getMiscToolSummary(groups), {
    totalGroups: 3,
    totalTools: 3,
  });
});
