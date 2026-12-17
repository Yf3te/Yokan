import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'subdomainQueryModel.ts')).href;

async function loadModel() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('getSubdomainQueryDomainList unions declared domains and result keys without duplicates', async () => {
  const { getSubdomainQueryDomainList } = await loadModel();

  const domains = getSubdomainQueryDomainList({
    domains: ['example.com', 'staging.example.com'],
    results: {
      'example.com': ['a.example.com'],
      'target.org': ['api.target.org'],
    },
  });

  assert.deepEqual(domains, ['example.com', 'staging.example.com', 'target.org']);
});

test('getSubdomainQuerySummary keeps left-side counts aligned with the rendered table rows', async () => {
  const { getSubdomainQuerySummary } = await loadModel();

  const result = {
    domains: ['example.com', 'target.org'],
    results: {
      'example.com': ['a.example.com', 'b.example.com'],
      'target.org': ['api.target.org'],
    },
  };

  const fullSummary = getSubdomainQuerySummary(result, null);
  assert.equal(fullSummary.rootCount, 2);
  assert.equal(fullSummary.displayedCount, 3);
  assert.equal(fullSummary.tableData.length, 3);

  const filteredSummary = getSubdomainQuerySummary(result, 'target.org');
  assert.equal(filteredSummary.rootCount, 2);
  assert.equal(filteredSummary.displayedCount, 1);
  assert.deepEqual(
    filteredSummary.tableData.map((item) => item.subdomain),
    ['api.target.org'],
  );
});
