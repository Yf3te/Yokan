import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'attackChainParser.ts')).href;

async function loadParser() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('parseAttackChainStructure exposes executionFlow in topological execution order, not raw tool_nodes order', async () => {
  const { parseAttackChainStructure } = await loadParser();

  const parsed = parseAttackChainStructure({
    tool_nodes: [
      { id: 'url', name: 'URL测活', children: ['fingerprint', 'file-leak'] },
      { id: 'fingerprint', name: '指纹识别', parent_id: 'url' },
      { id: 'subdomain', name: '子域名收集', parent_id: 'smart', children: ['dns', 'url-builder'] },
      { id: 'smart', name: '智能目标处理器', children: ['subdomain'] },
      { id: 'url-builder', name: 'URL资产构造器', children: ['url'] },
      { id: 'dns', name: '域名解析', parent_id: 'subdomain', children: ['port-scan'] },
      { id: 'port-scan', name: '端口扫描', parent_id: 'dns', children: ['url-builder'] },
      { id: 'file-leak', name: '智能文件泄露扫描', parent_id: 'url' },
    ],
  });

  assert.deepEqual(
    parsed.executionFlow.map((node) => node.name),
    ['智能目标处理器', '子域名收集', '域名解析', '端口扫描', 'URL资产构造器', 'URL测活', '指纹识别', '智能文件泄露扫描'],
  );
});
