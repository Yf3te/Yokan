/**
 * 全局轮询注册表
 * 解决 Next.js 页面跳转导致轮询中断的问题。
 *
 * 与 globalRequest.ts 类似，但用于需要轮询的长任务：
 *   1. 启动任务 → 拿到 taskId → 开始轮询
 *   2. 页面跳走 → 轮询暂停（但 taskId 保留在注册表中）
 *   3. 页面回来 → 检测到 taskId → 恢复轮询
 */

interface PollingEntry {
  taskId: string | number;
  status: 'polling' | 'completed' | 'failed' | 'stopped';
  intervalId?: ReturnType<typeof setInterval>;
  lastResult?: any;
  error?: string;
}

const registry = new Map<string, PollingEntry>();
const STORAGE_KEY = 'yokan:global-polling-registry:v1';
const ENTRY_TTL_MS = 24 * 60 * 60 * 1000;
const ACTIVE_ENTRY_TTL_MS = 60 * 60 * 1000;

let hydratedFromStorage = false;

type PersistedPollingEntry = Omit<PollingEntry, 'intervalId' | 'lastResult'> & {
  updatedAt: number;
};

function canUseStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
}

function persistRegistry(): void {
  if (!canUseStorage()) {
    return;
  }

  const serialized: Record<string, PersistedPollingEntry> = {};
  for (const [key, entry] of registry.entries()) {
    serialized[key] = {
      taskId: entry.taskId,
      status: entry.status,
      error: entry.error,
      updatedAt: Date.now(),
    };
  }

  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(serialized));
  } catch {
    // ignore storage quota / privacy mode failures
  }
}

function isPersistedEntryExpired(entry: PersistedPollingEntry, now: number): boolean {
  const updatedAt = entry.updatedAt ?? now;
  const age = now - updatedAt;

  if (age > ENTRY_TTL_MS) {
    return true;
  }

  return entry.status === 'polling' && age > ACTIVE_ENTRY_TTL_MS;
}

function hydrateRegistryFromStorage(): void {
  if (hydratedFromStorage || !canUseStorage()) {
    return;
  }

  hydratedFromStorage = true;

  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return;
    }

    const parsed = JSON.parse(raw) as Record<string, PersistedPollingEntry>;
    const now = Date.now();

    for (const [key, entry] of Object.entries(parsed || {})) {
      if (entry?.taskId == null) {
        continue;
      }
      if (isPersistedEntryExpired(entry, now)) {
        continue;
      }

      registry.set(key, {
        taskId: entry.taskId,
        status: entry.status,
        error: entry.error,
      });
    }

    persistRegistry();
  } catch {
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  }
}

export function getPollingEntry(key: string): PollingEntry | undefined {
  hydrateRegistryFromStorage();
  return registry.get(key);
}

export function isPollingActive(key: string): boolean {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  return entry?.status === 'polling';
}

export function startPolling(
  key: string,
  taskId: string | number,
): void {
  hydrateRegistryFromStorage();
  // 清理旧的 interval
  const existing = registry.get(key);
  if (existing?.intervalId) clearInterval(existing.intervalId);
  registry.set(key, { taskId, status: 'polling' });
  persistRegistry();
}

export function updatePollingInterval(
  key: string,
  intervalId: ReturnType<typeof setInterval>,
): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry) entry.intervalId = intervalId;
}

export function completePolling(
  key: string,
  status: 'completed' | 'failed' | 'stopped',
  result?: any,
  error?: string,
): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry) {
    if (entry.intervalId) clearInterval(entry.intervalId);
    entry.status = status;
    entry.intervalId = undefined;
    entry.lastResult = result;
    entry.error = error;
    persistRegistry();
  }
}

export function clearPolling(key: string): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry?.intervalId) clearInterval(entry.intervalId);
  registry.delete(key);
  persistRegistry();
}

export function getPollingTaskId(key: string): string | number | undefined {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  return entry?.status === 'polling' ? entry.taskId : undefined;
}
