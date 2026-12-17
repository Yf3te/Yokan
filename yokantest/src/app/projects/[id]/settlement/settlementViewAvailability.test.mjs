import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'utils.ts')).href;

async function loadSettlementUtils() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('asset-lineage availability treats cluster-only results as populated', async () => {
  const { getAssetLineageDisplayCount, hasAssetLineageContent } =
    await loadSettlementUtils();

  const assetLineage = {
    stageCards: [],
    rows: [],
    clusters: [
      {
        key: 'root:aedu.cn',
        title: 'aedu.cn',
        clusterType: 'domain',
        domainCount: 1,
        subdomainCount: 0,
        ipCount: 0,
        portCount: 0,
        urlCount: 0,
        aliveCount: 0,
        domains: ['aedu.cn'],
        subdomains: [],
        ips: [],
        ports: [],
        urls: [],
        evidence: [],
      },
    ],
  };

  assert.equal(hasAssetLineageContent(assetLineage), true);
  assert.equal(getAssetLineageDisplayCount(assetLineage), 1);
});

test('asset-lineage display count prefers linked rows when present', async () => {
  const { getAssetLineageDisplayCount, hasAssetLineageContent } =
    await loadSettlementUtils();

  const assetLineage = {
    stageCards: [],
    rows: [
      {
        key: 'row-1',
        root_domain: 'aedu.cn',
        asset_node: 'mail.aedu.cn',
        ip: '127.0.0.1',
        port: '443',
        url: 'https://mail.aedu.cn/',
        alive_status: '200',
        source: 'URL',
      },
    ],
    clusters: [],
  };

  assert.equal(hasAssetLineageContent(assetLineage), true);
  assert.equal(getAssetLineageDisplayCount(assetLineage), 1);
});
