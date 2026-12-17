/**
 * 全局异步任务注册表
 * 解决 Next.js 页面跳转导致轮询中断的问题。
 *
 * 流程：
 *   1. 提交任务 → 拿到 task_id → 注册到全局 registry → 开始轮询
 *   2. 页面跳走 → 组件卸载 → interval 清除，但 registry 中 task_id + status 保留
 *   3. 页面回来 → 组件挂载 → 检测到 registry 中有活跃任务 → 恢复轮询
 */

interface AsyncTaskEntry {
  taskId: string;
  status: 'polling' | 'completed' | 'failed' | 'cancelled';
  progress: number;
  statusMessage: string;
  cursor?: number;
  intervalId?: ReturnType<typeof setInterval>;
  /**
   * 当前浏览器会话内已收到的增量结果。
   *
   * 不能只保存 cursor：页面 A 收到 0..N 的增量后如果卸载，页面 B 恢复时会从
   * cursor=N 继续拉取，之前 0..N 的 UI 状态若只在组件内存中就会丢失。
   * 这里保留原始 partial_results，重新挂载时由页面自己的 onPartial 合并器重放。
   *
   * 注意：该字段刻意不落 localStorage，避免大结果撑爆同步存储；真正的长期结果
   * 持久化仍由各页面的 usePersistentStateEx/useToolState 负责。
   */
  partialResults?: any[];
  lastResult?: any;
  error?: string;
}

const registry = new Map<string, AsyncTaskEntry>();
const STORAGE_KEY = 'yokan:async-task-registry:v1';
const ENTRY_TTL_MS = 24 * 60 * 60 * 1000;
const ACTIVE_ENTRY_TTL_MS = 60 * 60 * 1000;

let hydratedFromStorage = false;

type PersistedAsyncTaskEntry = Omit<AsyncTaskEntry, 'intervalId' | 'lastResult'> & {
  updatedAt: number;
};

function canUseStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
}

function persistRegistry(): void {
  if (!canUseStorage()) {
    return;
  }

  const serialized: Record<string, PersistedAsyncTaskEntry> = {};
  for (const [key, entry] of registry.entries()) {
    serialized[key] = {
      taskId: entry.taskId,
      status: entry.status,
      progress: entry.progress,
      statusMessage: entry.statusMessage,
      cursor: entry.cursor,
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

function isPersistedEntryExpired(entry: PersistedAsyncTaskEntry, now: number): boolean {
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

    const parsed = JSON.parse(raw) as Record<string, PersistedAsyncTaskEntry>;
    const now = Date.now();

    for (const [key, entry] of Object.entries(parsed || {})) {
      if (!entry?.taskId) {
        continue;
      }
      if (isPersistedEntryExpired(entry, now)) {
        continue;
      }

      registry.set(key, {
        taskId: entry.taskId,
        status: entry.status,
        progress: entry.progress ?? 0,
        statusMessage: entry.statusMessage ?? '',
        cursor: entry.cursor ?? 0,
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

export function getAsyncTaskEntry(key: string): AsyncTaskEntry | undefined {
  hydrateRegistryFromStorage();
  return registry.get(key);
}

export function isAsyncTaskActive(key: string): boolean {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  return entry?.status === 'polling';
}

export function getAsyncTaskId(key: string): string | undefined {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  return entry?.status === 'polling' ? entry.taskId : undefined;
}

export function startAsyncTask(key: string, taskId: string): void {
  hydrateRegistryFromStorage();
  const existing = registry.get(key);
  if (existing?.intervalId) clearInterval(existing.intervalId);
  registry.set(key, { taskId, status: 'polling', progress: 0, statusMessage: '等待执行...', cursor: 0 });
  persistRegistry();
}

export function updateAsyncTaskInterval(key: string, intervalId: ReturnType<typeof setInterval>): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry) entry.intervalId = intervalId;
}

export function updateAsyncTaskProgress(key: string, progress: number, statusMessage: string): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry) {
    entry.progress = progress;
    entry.statusMessage = statusMessage;
    persistRegistry();
  }
}

export function updateAsyncTaskCursor(key: string, cursor: number): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry) {
    entry.cursor = Math.max(0, cursor);
    persistRegistry();
  }
}

export function appendAsyncTaskPartials(
  key: string,
  items: any[],
  cursor?: number,
): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (!entry || !Array.isArray(items) || items.length === 0) {
    return;
  }

  entry.partialResults = [...(entry.partialResults || []), ...items];
  if (typeof cursor === 'number') {
    entry.cursor = Math.max(0, cursor);
  }
  // partialResults 不写入 localStorage；这里只持久化 cursor/progress。
  persistRegistry();
}

export function getAsyncTaskPartials(key: string): any[] {
  hydrateRegistryFromStorage();
  return registry.get(key)?.partialResults || [];
}

export function completeAsyncTask(
  key: string,
  status: 'completed' | 'failed' | 'cancelled',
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
    if (status === 'completed') entry.progress = 100;
    persistRegistry();
  }
}

export function clearAsyncTask(key: string): void {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  if (entry?.intervalId) clearInterval(entry.intervalId);
  registry.delete(key);
  persistRegistry();
}
