import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'utils.ts')).href;

async function loadSettlementUtils() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('asset lineage visibility stays enabled when clustered domains exist without joined rows', async () => {
  const {
    getAssetLineageDisplayCount,
    hasAssetLineageContent,
  } = await loadSettlementUtils();

  const assetLineage = {
    rows: [],
    clusters: [
      {
        key: 'cluster-1',
        title: 'example.com',
        clusterType: 'domain',
        domainCount: 1,
        subdomainCount: 0,
        ipCount: 0,
        portCount: 0,
        urlCount: 0,
        aliveCount: 0,
        domains: ['example.com'],
        subdomains: [],
        ips: [],
        ports: [],
        urls: [],
        evidence: [],
      },
    ],
    stageCards: [
      {
        key: 'domain',
        label: '主域名',
        count: 1,
        samples: ['example.com'],
        accent: '#38bdf8',
        importKey: 'domain',
      },
    ],
  };

  assert.equal(hasAssetLineageContent(assetLineage), true);
  assert.equal(getAssetLineageDisplayCount(assetLineage), 1);
});

test('getDNSMappingData expands multi-domain records instead of keeping only the primary domain', async () => {
  const { getDNSMappingData } = await loadSettlementUtils();

  const result = getDNSMappingData({
    ip: [
      {
        domain: 'a.example.com',
        domains: ['a.example.com', 'b.example.com'],
        ip: '1.1.1.1',
      },
    ],
  });

  assert.equal(result.length, 2);
  assert.deepEqual(
    result.map((item) => item.domain).sort(),
    ['a.example.com', 'b.example.com']
  );
});

test('getSettlementHydrationDataTypesForView maps heavy asset lineage and derived output views to minimal required data types', async () => {
  const { getSettlementHydrationDataTypesForView } = await loadSettlementUtils();

  assert.deepEqual(getSettlementHydrationDataTypesForView('overview'), []);
  assert.deepEqual(
    getSettlementHydrationDataTypesForView('asset_lineage'),
    ['initial_input', 'domain', 'subdomain_result', 'dns_result', 'ip', 'port_scan_result', 'url', 'alive_url']
  );
  assert.deepEqual(
    getSettlementHydrationDataTypesForView('url_derived'),
    ['url_derived', 'url_derived_result']
  );
});

test('getDNSMappingData does not use IP-only value as a fake domain and uses dns_result mappings', async () => {
  const { DNS_UNLINKED_DOMAIN_LABEL, getDNSMappingData } = await loadSettlementUtils();

  const result = getDNSMappingData({
    dns_result: [
      {
        domain: 'api.example.com',
        ip: '1.1.1.1',
        value: '1.1.1.1',
      },
    ],
    ip: [
      {
        ip: '1.1.1.1',
        value: '1.1.1.1',
        node_name: '域名解析',
      },
      {
        ip: '2.2.2.2',
        value: '2.2.2.2',
        node_name: '域名解析',
      },
    ],
  });

  assert.equal(result.some((item) => item.domain === '1.1.1.1'), false);
  assert.equal(result.some((item) => item.domain === 'api.example.com' && item.ip === '1.1.1.1'), true);
  assert.equal(result.some((item) => item.domain === DNS_UNLINKED_DOMAIN_LABEL && item.ip === '2.2.2.2'), true);
});

test('getIPAssetData keeps only real IP addresses and drops DNS-failed domain rows', async () => {
  const { getIPAssetData } = await loadSettlementUtils();

  const result = getIPAssetData({
    ip: [
      {
        value: 'cscsit.example.com',
        target: 'cscsit.example.com',
        node_name: '域名解析',
        status_code: 0,
        error: '域名不可访问',
      },
      {
        ip: '203.0.113.93',
        value: '203.0.113.93',
        domain: 'app1.example.com',
        node_name: '域名解析',
        status_code: 404,
      },
      {
        value: 'https://203.0.113.92:443',
        domain: 'csc.example.com',
      },
      {
        value: 'gaa.example.com',
        domain: 'gaa.example.com',
        status_code: 0,
      },
    ],
  });

  assert.deepEqual(
    result.map((item) => item.ip).sort(),
    ['203.0.113.92', '203.0.113.93']
  );
  assert.equal(result.some((item) => item.value === 'cscsit.example.com'), false);
  assert.equal(result.find((item) => item.ip === '203.0.113.93')?.domain, 'app1.example.com');
});

test('buildAssetImportItemsFromMetricRows maps DNS rows to domain and IP assets without importing placeholders', async () => {
  const {
    DNS_UNLINKED_DOMAIN_LABEL,
    buildAssetImportItemsFromMetricRows,
  } = await loadSettlementUtils();

  const assets = buildAssetImportItemsFromMetricRows('dns', [
    {
      type: 'DNS记录',
      value: 'www.example.com',
      target: '1.1.1.1',
    },
    {
      type: 'DNS记录',
      value: DNS_UNLINKED_DOMAIN_LABEL,
      target: '2.2.2.2',
    },
    {
      type: 'DNS记录',
      value: 'www.example.com',
      target: '1.1.1.1',
    },
  ]);

  assert.deepEqual(assets, [
    { type: 'domain', value: 'www.example.com', title: 'DNS记录' },
    { type: 'port', value: '1.1.1.1', title: 'DNS记录' },
    { type: 'port', value: '2.2.2.2', title: 'DNS记录' },
  ]);
});

test('buildAssetImportItemsFromMetricRows imports vulnerability targets but skips vulnerability names', async () => {
  const { buildAssetImportItemsFromMetricRows } = await loadSettlementUtils();

  const assets = buildAssetImportItemsFromMetricRows('vulnerabilities', [
    {
      type: '漏洞',
      value: 'Nacos 默认口令',
      target: 'https://nacos.example.com',
    },
    {
      type: '漏洞',
      value: 'CVE-2024-0000',
      target: '10.0.0.8:8080',
    },
  ]);

  assert.deepEqual(assets, [
    { type: 'url', value: 'https://nacos.example.com/', title: '漏洞' },
    { type: 'port', value: '10.0.0.8:8080', title: '漏洞' },
  ]);
});

test('normalizeBruteForceResults drops banner/progress lines and keeps real credentials only', async () => {
  const { normalizeBruteForceResults } = await loadSettlementUtils();

  const rows = normalizeBruteForceResults([
    { value: '═══════════════════════════════════════' },
    { value: '🔑 密码爆破结果' },
    { value: '目标数量: 1953' },
    { value: '服务列表: mysql, ssh' },
    { value: '存活目标: 36' },
    { value: '成功爆破: 0' },
    {
      ip: '127.0.0.1',
      port: 22,
      service: 'ssh',
      username: 'root',
      password: 'toor',
      success: true,
    },
  ]);

  assert.equal(rows.length, 1);
  assert.equal(rows[0].username, 'root');
});

test('normalizeFileLeakEntries drops scanner banner/config/progress log lines from leak results', async () => {
  const { normalizeFileLeakEntries } = await loadSettlementUtils();

  const rows = normalizeFileLeakEntries([
    { type: 'file_leak_result', value: '====================' },
    { type: 'file_leak_result', value: '🔍 智能文件泄露扫描工具' },
    { type: 'file_leak_result', value: '📊 批量扫描模式: 26 个目标' },
    { type: 'file_leak_result', value: '🔧 扫描模式: smart_dict, backup' },
    { type: 'file_leak_result', value: '🔧 最大深度: 3' },
    { type: 'file_leak_result', value: '🔧 单个请求超时: 5秒, 验证文件: true' },
    { type: 'file_leak_result', value: '🧹 过滤后缀: [.jpg .jpeg .png .css .gif]' },
    { type: 'file_leak_result', value: '🚫 过滤状态码: [404 403 500]' },
    { type: 'file_leak_result', value: '🎯 [1/26] 扫描目标: https://xg.example.edu.cn' },
    { type: 'file_leak_result', value: '✅ 扫描完成: 总结果=0' },
    { type: 'file_leak_result', url: 'https://xg.example.edu.cn' },
    { type: 'file_leak_result', value: 'https://example.com/.env', status_code: 200 },
    { type: 'file_leak_result', target: 'https://example.com', file_path: '/.git/config', status_code: 200 },
    { type: 'file_leak_result', url: 'https://example.com', value: '/backup.zip', status_code: 200 },
  ]);

  assert.equal(rows.length, 3);
  assert.deepEqual(
    rows.map((item) => item.full_url).sort(),
    [
      'https://example.com/.env',
      'https://example.com/.git/config',
      'https://example.com/backup.zip',
    ]
  );
});
