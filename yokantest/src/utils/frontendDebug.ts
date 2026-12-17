type ConsoleLike = Pick<Console, 'debug' | 'log' | 'warn' | 'error'>;

const DEBUG_STORAGE_KEY = 'yokan_debug_frontend';
const DEBUG_QUERY_PARAM = 'debug_frontend';

const realConsole: ConsoleLike | undefined = typeof globalThis !== 'undefined'
  ? globalThis.console
  : undefined;

let cachedEnabled: boolean | null = null;
let cachedAt = 0;
const CACHE_MS = 1000;

export function isFrontendDebugEnabled(): boolean {
  const now = Date.now();
  if (cachedEnabled !== null && now - cachedAt < CACHE_MS) {
    return cachedEnabled;
  }

  let enabled = process.env.NEXT_PUBLIC_FRONTEND_DEBUG === '1';
  if (typeof window !== 'undefined') {
    try {
      enabled = enabled || window.localStorage.getItem(DEBUG_STORAGE_KEY) === '1';
      enabled = enabled || new URLSearchParams(window.location.search).get(DEBUG_QUERY_PARAM) === '1';
    } catch {
      // localStorage can be unavailable in privacy/SSR-like contexts.
    }
  }

  cachedEnabled = enabled;
  cachedAt = now;
  return enabled;
}

const runWhenEnabled = (method: keyof ConsoleLike, args: unknown[]) => {
  if (!isFrontendDebugEnabled()) return;
  const target = realConsole?.[method] as ((...values: unknown[]) => void) | undefined;
  target?.(...args);
};

export const frontendDebugLog = (...args: unknown[]) => runWhenEnabled('debug', args);
export const frontendDebugWarn = (...args: unknown[]) => runWhenEnabled('warn', args);
export const frontendDebugError = (...args: unknown[]) => runWhenEnabled('error', args);

export const frontendConsole: ConsoleLike = {
  debug: frontendDebugLog,
  log: frontendDebugLog,
  warn: frontendDebugWarn,
  error: frontendDebugError,
};

export function resetFrontendDebugCache() {
  cachedEnabled = null;
  cachedAt = 0;
}
