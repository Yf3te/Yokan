import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'globalPolling.ts')).href;
const STORAGE_KEY = 'yokan:global-polling-registry:v1';

class MemoryStorage {
  constructor(initial = {}) {
    this.store = new Map(Object.entries(initial));
  }

  getItem(key) {
    return this.store.has(key) ? this.store.get(key) : null;
  }

  setItem(key, value) {
    this.store.set(key, String(value));
  }

  removeItem(key) {
    this.store.delete(key);
  }

  clear() {
    this.store.clear();
  }
}

async function loadGlobalPolling(initialStorage) {
  const storage = new MemoryStorage(initialStorage);
  globalThis.window = { localStorage: storage };
  const mod = await import(`${moduleUrl}?t=${Date.now()}-${Math.random()}`);
  return { mod, storage };
}

test.afterEach(() => {
  delete globalThis.window;
});

test('stale polling entries are ignored during hydration', async () => {
  const staleUpdatedAt = Date.now() - 2 * 60 * 60 * 1000;
  const payload = {
    'port-scan': {
      taskId: 'stale-task',
      status: 'polling',
      updatedAt: staleUpdatedAt,
    },
  };

  const { mod, storage } = await loadGlobalPolling({
    [STORAGE_KEY]: JSON.stringify(payload),
  });

  assert.equal(mod.isPollingActive('port-scan'), false);
  assert.equal(mod.getPollingEntry('port-scan'), undefined);

  const persisted = JSON.parse(storage.getItem(STORAGE_KEY));
  assert.equal(persisted['port-scan'], undefined);
});

test('recent polling entries still resume from storage', async () => {
  const recentUpdatedAt = Date.now() - 60 * 1000;
  const payload = {
    'port-scan': {
      taskId: 'recent-task',
      status: 'polling',
      updatedAt: recentUpdatedAt,
    },
  };

  const { mod } = await loadGlobalPolling({
    [STORAGE_KEY]: JSON.stringify(payload),
  });

  assert.equal(mod.isPollingActive('port-scan'), true);
  assert.deepEqual(mod.getPollingEntry('port-scan'), {
    taskId: 'recent-task',
    status: 'polling',
    error: undefined,
  });
});

test('getPollingTaskId only returns actively polling tasks', async () => {
  const recentUpdatedAt = Date.now() - 60 * 1000;
  const { mod } = await loadGlobalPolling({
    [STORAGE_KEY]: JSON.stringify({
      'port-scan': { taskId: 'old-task', status: 'stopped', updatedAt: recentUpdatedAt },
      'app-collector': { taskId: 'new-task', status: 'polling', updatedAt: recentUpdatedAt },
    }),
  });

  assert.equal(mod.getPollingTaskId('port-scan'), undefined);
  assert.equal(mod.getPollingTaskId('app-collector'), 'new-task');
});
