/**
 * 通用 IndexedDB 状态持久化 Hook
 * 页面切换后自动恢复状态，浏览器关闭后仍保留
 *
 * 设计：
 * - 初始化时同步使用内存缓存（避免异步加载闪烁）
 * - 异步从 IndexedDB 加载真实数据后更新状态
 * - setter 中同步更新内存缓存 + 异步写入 IndexedDB
 * - 提供 persistSessionState 直接写入缓存（组件卸载后仍可用）
 */
import { useState, useCallback, useRef, useEffect } from 'react';
import { indexedDBManager } from '@/utils/indexedDB';

// 内存缓存：组件卸载后仍保留，同一会话内即时恢复
const memoryCache = new Map<string, any>();

/**
 * 直接写入内存缓存 + IndexedDB（不依赖 React state）
 * 用于异步回调中组件可能已卸载的场景
 */
export function persistSessionState(key: string, value: any): void {
  memoryCache.set(key, value);
  indexedDBManager.setUIState(key, value).catch(() => {});
}

/**
 * 从内存缓存读取（同步）
 */
export function getSessionCache<T = any>(key: string): T | undefined {
  return memoryCache.get(key) as T | undefined;
}

export function useSessionState<T>(
  key: string,
  initialValue: T
): [T, (value: T | ((prev: T) => T)) => void] {
  const keyRef = useRef(key);
  keyRef.current = key;

  // 初始化：优先从内存缓存读取（同步），否则用 initialValue
  const [state, setState] = useState<T>(() => {
    if (memoryCache.has(key)) {
      return memoryCache.get(key) as T;
    }
    return initialValue;
  });

  // 标记是否已从 IndexedDB 加载
  const loadedRef = useRef(false);

  // 异步从 IndexedDB 加载（仅首次挂载且内存缓存无数据时）
  useEffect(() => {
    if (loadedRef.current || memoryCache.has(keyRef.current)) return;
    loadedRef.current = true;

    indexedDBManager.getUIState<T>(keyRef.current).then(saved => {
      if (saved !== null && saved !== undefined) {
        memoryCache.set(keyRef.current, saved);
        setState(saved);
      }
    }).catch(() => {
      // IndexedDB 不可用，静默降级
    });
  }, []);

  const setSessionState = useCallback((value: T | ((prev: T) => T)) => {
    setState(prev => {
      const nextValue = typeof value === 'function'
        ? (value as (prev: T) => T)(prev)
        : value;
      // 同步写入内存缓存
      memoryCache.set(keyRef.current, nextValue);
      // 异步写入 IndexedDB
      indexedDBManager.setUIState(keyRef.current, nextValue).catch(() => {});
      return nextValue;
    });
  }, []);

  return [state, setSessionState];
}
