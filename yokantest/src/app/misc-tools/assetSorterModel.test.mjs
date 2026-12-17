import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'assetSorterModel.ts')).href;

async function loadModel() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('autoSortAssets keeps smart-target label output compatible while preserving clean transmission buckets', async () => {
  const { autoSortAssets } = await loadModel();

  const result = autoSortAssets([
    'example.com [主域名]',
    '192.168.1.1 [IP地址]',
    'https://api.example.com/login [URL]',
  ].join('\n'));

  assert.equal(result.mainDomains, 'example.com');
  assert.equal(result.ipAddresses, '192.168.1.1');
  assert.equal(result.cSegments, '192.168.1.0/24');
  assert.equal(result.urlAddresses, 'https://api.example.com/login');
  assert.equal(result.subdomains, 'api.example.com');
});

test('autoSortAssets builds compact subdomain-ip mapping and C segments from mixed lines', async () => {
  const { autoSortAssets } = await loadModel();

  const result = autoSortAssets([
    '203.0.113.200 <- jw.example.edu.cn',
    '203.0.113.201 <- xg.example.edu.cn',
  ].join('\n'));

  assert.equal(result.subdomainIpCompact, 'jw.example.edu.cn 203.0.113.200\nxg.example.edu.cn 203.0.113.201');
  assert.equal(result.subdomains, 'jw.example.edu.cn\nxg.example.edu.cn');
  assert.equal(result.mainDomains, 'example.edu.cn');
  assert.equal(result.ipAddresses, '203.0.113.200\n203.0.113.201');
  assert.equal(result.cSegments, '203.0.113.0/24');
});

test('getRootDomain handles edu.cn style multi-level suffixes', async () => {
  const { getRootDomain } = await loadModel();

  assert.equal(getRootDomain('xg.example.edu.cn'), 'example.edu.cn');
  assert.equal(getRootDomain('example.edu.cn'), 'example.edu.cn');
  assert.equal(getRootDomain('app.example.com'), 'example.com');
});
