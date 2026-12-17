import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const moduleUrl = pathToFileURL(path.join(currentDir, 'globalAsyncTask.ts')).href;
const STORAGE_KEY = 'yokan:async-task-registry:v1';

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

async function loadGlobalAsyncTask(initialStorage) {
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
    'subdomain-query': {
      taskId: 'stale-task',
      status: 'polling',
      progress: 0,
      statusMessage: '等待执行...',
      updatedAt: staleUpdatedAt,
    },
  };

  const { mod, storage } = await loadGlobalAsyncTask({
    [STORAGE_KEY]: JSON.stringify(payload),
  });

  assert.equal(mod.isAsyncTaskActive('subdomain-query'), false);
  assert.equal(mod.getAsyncTaskEntry('subdomain-query'), undefined);

  const persisted = JSON.parse(storage.getItem(STORAGE_KEY));
  assert.equal(persisted['subdomain-query'], undefined);
});

test('recent polling entries still resume from storage', async () => {
  const recentUpdatedAt = Date.now() - 60 * 1000;
  const payload = {
    'subdomain-query': {
      taskId: 'recent-task',
      status: 'polling',
      progress: 42,
      statusMessage: '恢复中...',
      updatedAt: recentUpdatedAt,
    },
  };

  const { mod } = await loadGlobalAsyncTask({
    [STORAGE_KEY]: JSON.stringify(payload),
  });

  assert.equal(mod.isAsyncTaskActive('subdomain-query'), true);
  assert.deepEqual(mod.getAsyncTaskEntry('subdomain-query'), {
    taskId: 'recent-task',
    status: 'polling',
    progress: 42,
    statusMessage: '恢复中...',
    cursor: 0,
    error: undefined,
  });
});

test('partial results replay inside the current browser session without bloating localStorage', async () => {
  const { mod, storage } = await loadGlobalAsyncTask();

  mod.startAsyncTask('host-collision', 'task-1');
  mod.appendAsyncTaskPartials('host-collision', [{ host: 'a.example' }, { host: 'b.example' }], 2);

  assert.deepEqual(mod.getAsyncTaskPartials('host-collision'), [
    { host: 'a.example' },
    { host: 'b.example' },
  ]);
  assert.equal(mod.getAsyncTaskEntry('host-collision').cursor, 2);

  const persisted = JSON.parse(storage.getItem(STORAGE_KEY));
  assert.equal(persisted['host-collision'].cursor, 2);
  assert.equal('partialResults' in persisted['host-collision'], false);
});

test('getAsyncTaskId only returns actively polling tasks', async () => {
  const recentUpdatedAt = Date.now() - 60 * 1000;
  const { mod } = await loadGlobalAsyncTask({
    [STORAGE_KEY]: JSON.stringify({
      'host-collision': { taskId: 'old-task', status: 'cancelled', updatedAt: recentUpdatedAt },
      'subdomain-query': { taskId: 'new-task', status: 'polling', updatedAt: recentUpdatedAt },
    }),
  });

  assert.equal(mod.getAsyncTaskId('host-collision'), undefined);
  assert.equal(mod.getAsyncTaskId('subdomain-query'), 'new-task');
});
