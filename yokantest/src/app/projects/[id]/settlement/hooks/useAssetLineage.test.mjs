import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

async function loadAssetLineageModule() {
  const sourcePath = path.join(currentDir, 'useAssetLineage.ts');
  const tempPath = path.join(
    currentDir,
    `__useAssetLineage.testable.${Date.now()}-${Math.random().toString(16).slice(2)}.ts`
  );
  const source = await fs.readFile(sourcePath, 'utf8');
  const patchedSource = source
    .replace("from '../types';", "from '../types.ts';")
    .replace("from '../utils';", "from '../utils.ts';");

  await fs.writeFile(tempPath, patchedSource, 'utf8');

  try {
    return await import(`${pathToFileURL(tempPath).href}?t=${Date.now()}-${Math.random()}`);
  } finally {
    await fs.unlink(tempPath).catch(() => {});
  }
}

test('buildAssetLineageViewData synthesizes a fallback row for domain-only settlement data', async () => {
  const { buildAssetLineageViewData } = await loadAssetLineageModule();

  const result = buildAssetLineageViewData({
    domain: [{ domain: 'aedu.cn' }],
  });

  assert.equal(result.rows.length, 1);
  assert.deepEqual(result.rows[0], {
    key: 'aedu.cn|aedu.cn|-|-|-',
    root_domain: 'aedu.cn',
    asset_node: 'aedu.cn',
    ip: '-',
    port: '-',
    url: '-',
    alive_status: '-',
    source: '主域名种子 · 前端补全',
  });
});

test('buildAssetLineageViewData keeps real DNS-derived rows instead of adding a duplicate fallback row', async () => {
  const { buildAssetLineageViewData } = await loadAssetLineageModule();

  const result = buildAssetLineageViewData({
    domain: [{ domain: 'aedu.cn' }],
    ip: [{ domain: 'aedu.cn', ip: '127.0.0.1' }],
  });

  assert.equal(result.rows.length, 1);
  assert.equal(result.rows[0].root_domain, 'aedu.cn');
  assert.equal(result.rows[0].asset_node, 'aedu.cn');
  assert.equal(result.rows[0].ip, '127.0.0.1');
  assert.equal(result.rows[0].source, 'DNS直连');
});

test('buildAssetLineageViewData expands multi-domain DNS rows and summarizes open port counts per IP', async () => {
  const { buildAssetLineageViewData } = await loadAssetLineageModule();

  const result = buildAssetLineageViewData({
    domain: [{ domain: 'example.com' }],
    subdomain_result: [
      { domain: 'example.com', subdomain: 'a.example.com' },
      { domain: 'example.com', subdomain: 'b.example.com' },
    ],
    ip: [
      {
        domain: 'a.example.com',
        domains: ['a.example.com', 'b.example.com'],
        ip: '1.1.1.1',
      },
    ],
    port_scan_result: [
      { ip: '1.1.1.1', port: 80, service: 'HTTP' },
      { ip: '1.1.1.1', port: 443, service: 'HTTPS' },
    ],
  });

  const aRow = result.rows.find((row) => row.asset_node === 'a.example.com');
  const bRow = result.rows.find((row) => row.asset_node === 'b.example.com');

  assert.equal(aRow?.ip, '1.1.1.1');
  assert.equal(bRow?.ip, '1.1.1.1');
  assert.equal(aRow?.port, '2个开放端口');
  assert.equal(bRow?.port, '2个开放端口');
});

test('buildAssetLineageViewData keeps incomplete DNS rows as evidence instead of dropping them silently', async () => {
  const { buildAssetLineageViewData } = await loadAssetLineageModule();

  const result = buildAssetLineageViewData({
    domain: [{ domain: 'example.com' }],
    subdomain_result: [{ domain: 'example.com', subdomain: 'mail.example.com' }],
    ip: [{ domain: 'mail.example.com', ip: '', error: '域名不可访问' }],
  });

  const cluster = result.clusters.find((item) => item.title === 'example.com');
  const hostRow = result.rows.find((row) => row.asset_node === 'mail.example.com');

  assert.equal(hostRow?.ip, '-');
  assert.equal(result.rows.filter((row) => row.asset_node === 'mail.example.com').length, 1);
  assert.ok(cluster?.evidence.some((item) => item.includes('DNS失败:域名不可访问')));
});
