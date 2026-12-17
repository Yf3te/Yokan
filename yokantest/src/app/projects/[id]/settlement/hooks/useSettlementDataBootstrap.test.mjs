import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'useSettlementDataBootstrap.ts')).href;

async function loadBootstrapUtils() {
  return import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
}

test('buildSettlementBootstrapState reads nested project payloads and keeps running executions hydratable', async () => {
  const { buildSettlementBootstrapState } = await loadBootstrapUtils();

  const state = buildSettlementBootstrapState('3', {
    success: true,
    data: {
      id: 3,
      name: 'Acme Surface',
      status: 'running',
      latest_execution_id: 'exec_6_1775807633',
    },
  });

  assert.deepEqual(state, {
    projectName: 'Acme Surface',
    projectStatus: 'running',
    latestExecutionId: 'exec_6_1775807633',
    shouldUseSummaryRefresh: true,
    shouldHydrateStructuredResults: true,
  });
});

test('buildSettlementBootstrapState falls back to a readable project label when backend name is numeric', async () => {
  const { buildSettlementBootstrapState } = await loadBootstrapUtils();

  const state = buildSettlementBootstrapState('9', {
    success: true,
    data: {
      id: 9,
      name: '12',
      status: 'completed',
      latest_execution_id: 'exec_done',
    },
  });

  assert.equal(state.projectName, '项目9');
  assert.equal(state.projectStatus, 'completed');
  assert.equal(state.latestExecutionId, 'exec_done');
  assert.equal(state.shouldUseSummaryRefresh, false);
  assert.equal(state.shouldHydrateStructuredResults, true);
});

test('getSettlementHydrationDataTypes narrows running hydration to populated data types', async () => {
  const { getSettlementHydrationDataTypes } = await loadBootstrapUtils();

  const dataTypes = getSettlementHydrationDataTypes(
    {
      domain: 273,
      subdomain_result: 0,
      url: '2',
      alive_url: null,
      vulnerability_result: undefined,
    },
    ['domain', 'subdomain_result', 'url', 'alive_url', 'vulnerability_result']
  );

  assert.deepEqual(dataTypes, ['domain', 'url']);
});

test('settlement hydration scopes reject stale execution or generation updates', async () => {
  const {
    createSettlementHydrationScope,
    isSettlementHydrationScopeActive,
  } = await loadBootstrapUtils();

  const activeScope = createSettlementHydrationScope('3', 'exec-new', 4);

  assert.equal(
    isSettlementHydrationScopeActive(activeScope, createSettlementHydrationScope('3', 'exec-new', 4)),
    true
  );
  assert.equal(
    isSettlementHydrationScopeActive(activeScope, createSettlementHydrationScope('3', 'exec-old', 4)),
    false
  );
  assert.equal(
    isSettlementHydrationScopeActive(activeScope, createSettlementHydrationScope('3', 'exec-new', 3)),
    false
  );
});
