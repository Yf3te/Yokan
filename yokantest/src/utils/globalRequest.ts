/**
 * 全局请求注册表
 * 解决 Next.js 页面跳转导致组件卸载、进行中的请求 Promise 丢失的问题。
 *
 * 用法：
 *   const { loading, fire } = useGlobalRequest('subdomain-query');
 *   fire(async () => { ... return data; }, (data) => setResult(data));
 *
 * 页面离开再回来时，如果请求还在跑，loading 仍为 true；
 * 请求完成后会自动调用 onSuccess 回调（即使组件曾卸载再挂载）。
 */

type RequestEntry = {
  promise: Promise<any>;
  status: 'running' | 'done' | 'error';
  result?: any;
  error?: any;
  updatedAt: number;
};

type PersistedRequestEntry = Pick<RequestEntry, 'status' | 'result' | 'error' | 'updatedAt'>;

const registry = new Map<string, RequestEntry>();
const STORAGE_KEY = 'yokan:global-request-registry:v1';
const ENTRY_TTL_MS = 60 * 60 * 1000;
let hydratedFromStorage = false;

function canUseStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined';
}

function persistRegistry(): void {
  if (!canUseStorage()) {
    return;
  }

  const serialized: Record<string, PersistedRequestEntry> = {};
  for (const [key, entry] of registry.entries()) {
    if (entry.status === 'running') {
      // Promise 不能跨刷新恢复；持久化 running 会造成刷新后永久假运行。
      continue;
    }
    serialized[key] = {
      status: entry.status,
      result: entry.result,
      error: entry.error,
      updatedAt: entry.updatedAt,
    };
  }

  try {
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(serialized));
  } catch {
    // ignore storage quota / privacy mode failures
  }
}

function hydrateRegistryFromStorage(): void {
  if (hydratedFromStorage || !canUseStorage()) {
    return;
  }

  hydratedFromStorage = true;

  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return;
    }

    const parsed = JSON.parse(raw) as Record<string, PersistedRequestEntry>;
    const now = Date.now();
    for (const [key, entry] of Object.entries(parsed || {})) {
      if (!entry || now - (entry.updatedAt ?? now) > ENTRY_TTL_MS) {
        continue;
      }

      const promise = entry.status === 'error'
        ? Promise.reject(entry.error)
        : Promise.resolve(entry.result);
      // Stored error promises are state snapshots. The hook reads status synchronously; avoid unhandled rejections.
      promise.catch(() => {});
      registry.set(key, {
        promise,
        status: entry.status,
        result: entry.result,
        error: entry.error,
        updatedAt: entry.updatedAt ?? now,
      });
    }

    persistRegistry();
  } catch {
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  }
}

export function getGlobalRequest(key: string): RequestEntry | undefined {
  hydrateRegistryFromStorage();
  return registry.get(key);
}

export function isGlobalRequestRunning(key: string): boolean {
  hydrateRegistryFromStorage();
  const entry = registry.get(key);
  return entry?.status === 'running';
}

export function startGlobalRequest<T>(
  key: string,
  fn: () => Promise<T>,
): Promise<T> {
  hydrateRegistryFromStorage();
  // 如果已有同 key 的请求在跑，直接返回它
  const existing = registry.get(key);
  if (existing?.status === 'running') {
    return existing.promise as Promise<T>;
  }

  if (existing) {
    clearGlobalRequest(key);
  }

  const promise = fn().then(
    (result) => {
      const entry = registry.get(key);
      if (entry && entry.promise === promise) {
        entry.status = 'done';
        entry.result = result;
        entry.updatedAt = Date.now();
        persistRegistry();
      }
      return result;
    },
    (error) => {
      const entry = registry.get(key);
      if (entry && entry.promise === promise) {
        entry.status = 'error';
        entry.error = error;
        entry.updatedAt = Date.now();
        persistRegistry();
      }
      throw error;
    },
  );

  registry.set(key, { promise, status: 'running', updatedAt: Date.now() });
  persistRegistry();
  return promise;
}

export function clearGlobalRequest(key: string) {
  hydrateRegistryFromStorage();
  registry.delete(key);
  persistRegistry();
}
