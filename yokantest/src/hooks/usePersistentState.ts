'use client';

import { useEffect, useRef, useState, useCallback } from 'react';
import { persistentDelete, persistentGet, persistentSet } from '@/utils/persistentCache';

export type PersistentDriver = 'localStorage' | 'indexeddb';

export type PersistentStateOptions = {
  driver?: PersistentDriver;     // 默认 localStorage（兼容旧行为）
  debounceMs?: number;           // 写入防抖，默认 0（不防抖）
  compress?: boolean;            // IndexedDB 是否压缩，默认 false
  version?: number;              // 版本号（预留）
  stripKeys?: string[];           // 写入/恢复时剥离的大字段（如 results），避免旧缓存把大数组带回工具配置
};

type PersistentSetter<T> = (value: T | ((prev: T) => T)) => void;

function stripObjectKeys<T>(value: T, stripKeys: string[]): T {
  if (!stripKeys.length || value === null || typeof value !== 'object' || Array.isArray(value)) {
    return value;
  }

  const next = { ...(value as Record<string, unknown>) };
  for (const key of stripKeys) {
    delete next[key];
  }
  return next as T;
}

/**
 * 持久化状态 Hook
 * 将状态保存到 localStorage，页面刷新后自动恢复
 * 
 * @param key - localStorage 的键名
 * @param initialValue - 初始值
 * @returns [value, setValue, clearValue] - 状态值、设置函数、清除函数
 */
export function usePersistentState<T>(
  key: string,
  initialValue: T
): [T, PersistentSetter<T>, () => void] {
  // 使用函数初始化，避免每次渲染都读取 localStorage
  const [state, setState] = useState<T>(() => {
    if (typeof window === 'undefined') {
      return initialValue;
    }
    try {
      const item = localStorage.getItem(key);
      return item ? JSON.parse(item) : initialValue;
    } catch (error) {
      console.warn(`Error reading localStorage key "${key}":`, error);
      return initialValue;
    }
  });

  // 保存到 localStorage
  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      localStorage.setItem(key, JSON.stringify(state));
    } catch (error) {
      console.warn(`Error saving to localStorage key "${key}":`, error);
    }
  }, [key, state]);

  // 清除函数
  const clearValue = useCallback(() => {
    if (typeof window === 'undefined') return;
    try {
      localStorage.removeItem(key);
      setState(initialValue);
    } catch (error) {
      console.warn(`Error clearing localStorage key "${key}":`, error);
    }
  }, [key, initialValue]);

  return [state, setState, clearValue];
}

/**
 * IndexedDB / localStorage 通用持久化 Hook（异步恢复 + 可防抖写入）
 * - driver=localStorage：保持同步读写（兼容旧行为）
 * - driver=indexeddb：启动后异步恢复，hydrated=true 后才会写回，避免默认值覆盖
 */
export function usePersistentStateEx<T>(
  key: string,
  initialValue: T,
  options: PersistentStateOptions = {}
): [T, PersistentSetter<T>, () => void, { hydrated: boolean }] {
  const driver: PersistentDriver = options.driver ?? 'localStorage';
  const debounceMs = options.debounceMs ?? 0;
  const compress = options.compress ?? false;
  const version = options.version ?? 1;
  const stripKeysSignature = (options.stripKeys ?? []).join('\u0000');

  const [state, setState] = useState<T>(() => initialValue);
  const [hydrated, setHydrated] = useState<boolean>(driver === 'localStorage');
  const writeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const skipFirstWriteRef = useRef<boolean>(true);
  const latestStateRef = useRef<T>(initialValue);

  useEffect(() => {
    latestStateRef.current = state;
  }, [state]);

  const sanitizeValue = useCallback((value: T) => {
    return stripObjectKeys(value, stripKeysSignature ? stripKeysSignature.split('\u0000') : []);
  }, [stripKeysSignature]);

  const writeValue = useCallback(async (value: T) => {
    try {
      const nextValue = sanitizeValue(value);
      if (driver === 'localStorage') {
        localStorage.setItem(key, JSON.stringify(nextValue));
        return;
      }
      await persistentSet(key, nextValue, { compress, version });
    } catch (error) {
      console.warn(`Error saving persistent key "${key}":`, error);
    }
  }, [compress, driver, key, sanitizeValue, version]);

  // 初始化恢复
  useEffect(() => {
    if (typeof window === 'undefined') return;
    let cancelled = false;

    const restore = async () => {
      try {
        if (driver === 'localStorage') {
          const item = localStorage.getItem(key);
          if (item) {
            const parsed = sanitizeValue(JSON.parse(item) as T);
            if (!cancelled) setState(parsed);
          }
          if (!cancelled) setHydrated(true);
          return;
        }

        const cached = await persistentGet<T>(key);
        const sanitized = cached !== null && cached !== undefined ? sanitizeValue(cached) : cached;
        if (!cancelled) {
          if (sanitized !== null && sanitized !== undefined) {
            // 对象类型合并默认值（防止旧缓存缺少新字段），其他类型直接赋值
            if (typeof sanitized === 'object' && !Array.isArray(sanitized)) {
              setState(prev => ({ ...prev, ...sanitized }));
            } else {
              setState(sanitized);
            }
          }
          setHydrated(true);
        }
      } catch (error) {
        console.warn(`Error restoring persistent key "${key}":`, error);
        if (!cancelled) setHydrated(true);
      }
    };

    restore();
    return () => {
      cancelled = true;
    };
  }, [driver, key, sanitizeValue]);

  // 持久化写入（localStorage：立即；indexeddb：hydrated 后；可防抖）
  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (driver === 'indexeddb' && !hydrated) return;

    // 避免首次渲染（默认值）立刻覆盖：indexeddb 场景下特别重要
    if (driver === 'indexeddb' && skipFirstWriteRef.current) {
      skipFirstWriteRef.current = false;
      return;
    }

    if (writeTimerRef.current) {
      clearTimeout(writeTimerRef.current);
      writeTimerRef.current = null;
    }

    if (debounceMs > 0) {
      writeTimerRef.current = setTimeout(() => {
        writeTimerRef.current = null;
        void writeValue(state);
      }, debounceMs);
    } else {
      void writeValue(state);
    }
  }, [debounceMs, driver, hydrated, state, writeValue]);

  // 页面跳转会卸载组件；如果此时防抖写入尚未落盘，必须立即 flush，
  // 否则增量任务结果刚显示出来但还没写入 IndexedDB，返回页面时会丢旧输出。
  useEffect(() => {
    return () => {
      if (writeTimerRef.current) {
        clearTimeout(writeTimerRef.current);
        writeTimerRef.current = null;
        void writeValue(latestStateRef.current);
      }
    };
  }, [writeValue]);

  const clearValue = useCallback(() => {
    if (typeof window === 'undefined') return;
    try {
      if (writeTimerRef.current) {
        clearTimeout(writeTimerRef.current);
        writeTimerRef.current = null;
      }
      if (driver === 'localStorage') {
        localStorage.removeItem(key);
      } else {
        void persistentDelete(key);
      }
      setState(initialValue);
    } catch (error) {
      console.warn(`Error clearing persistent key "${key}":`, error);
    }
  }, [driver, initialValue, key]);

  return [state, setState, clearValue, { hydrated }];
}

/**
 * 工具状态持久化 Hook
 * 专门用于杂工具集的工具状态保存
 * 
 * @param toolKey - 工具标识符
 * @returns 工具状态管理对象
 */
export function useToolState<T extends Record<string, any>>(
  toolKey: string,
  defaultState: T,
  options?: PersistentStateOptions
) {
  const storageKey = `misc-tool-state-${toolKey}`;
  const [state, setState, clearState, meta] = usePersistentStateEx<T>(storageKey, defaultState, {
    driver: options?.driver ?? 'localStorage',
    debounceMs: options?.debounceMs ?? 0,
    compress: options?.compress ?? false,
    version: options?.version ?? 1,
    stripKeys: options?.stripKeys,
  });

  // 更新单个字段
  const updateField = useCallback(<K extends keyof T>(field: K, value: T[K]) => {
    setState(prev => ({ ...prev, [field]: value }));
  }, [setState]);

  // 批量更新
  const updateFields = useCallback((updates: Partial<T>) => {
    setState(prev => ({ ...prev, ...updates }));
  }, [setState]);

  // 重置为默认值
  const reset = useCallback(() => {
    setState(defaultState);
  }, [setState, defaultState]);

  return {
    state,
    setState,
    updateField,
    updateFields,
    reset,
    clear: clearState,
    hydrated: meta.hydrated,
  };
}

/**
 * 获取所有工具的持久化状态键
 */
export function getAllToolStateKeys(): string[] {
  if (typeof window === 'undefined') return [];
  const keys: string[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (key?.startsWith('misc-tool-state-')) {
      keys.push(key);
    }
  }
  return keys;
}

/**
 * 清除所有工具的持久化状态
 */
export function clearAllToolStates(): void {
  if (typeof window === 'undefined') return;
  const keys = getAllToolStateKeys();
  keys.forEach(key => localStorage.removeItem(key));
}
