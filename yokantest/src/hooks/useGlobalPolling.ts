'use client';

import { useEffect, useRef, useState, useCallback } from 'react';
import {
  isPollingActive,
  startPolling,
  updatePollingInterval,
  completePolling,
  clearPolling,
  getPollingEntry,
  getPollingTaskId,
} from '@/utils/globalPolling';

interface UseGlobalPollingOptions {
  /** 轮询间隔 ms，默认 2000 */
  interval?: number;
}

/**
 * Hook：全局轮询管理
 *
 * 页面离开再回来时，如果任务还在跑，自动恢复轮询。
 *
 * 用法：
 *   const { polling, taskId, start, stop } = useGlobalPolling('port-scan', {
 *     interval: 1000,
 *   });
 *
 *   // 启动轮询
 *   start(newTaskId, async (id) => {
 *     const res = await fetchStatus(id);
 *     if (res.done) return { done: true, result: res };
 *     return { done: false };
 *   });
 */
export function useGlobalPolling(key: string, opts?: UseGlobalPollingOptions) {
  const intervalMs = opts?.interval ?? 2000;
  const [polling, setPolling] = useState(() => isPollingActive(key));
  const [taskId, setTaskId] = useState<string | number | undefined>(
    () => getPollingTaskId(key),
  );
  const mountedRef = useRef(true);
  const activeTaskIdRef = useRef<string | number | undefined>(getPollingTaskId(key));
  const pollFnRef = useRef<
    (id: string | number) => Promise<{ done: boolean; result?: any; error?: string }>
  >(undefined);

  const isCurrentTask = useCallback((tid: string | number) => (
    activeTaskIdRef.current != null && String(activeTaskIdRef.current) === String(tid)
  ), []);

  const pollOnce = useCallback(async (tid: string | number) => {
    if (!pollFnRef.current || !isCurrentTask(tid)) return;

    try {
      const outcome = await pollFnRef.current(tid);
      if (!isCurrentTask(tid)) return;
      if (outcome.done) {
        completePolling(key, outcome.error ? 'failed' : 'completed', outcome.result, outcome.error);
        activeTaskIdRef.current = undefined;
        if (mountedRef.current) {
          setPolling(false);
          setTaskId(undefined);
        }
      }
    } catch (err: any) {
      if (!isCurrentTask(tid)) return;
      completePolling(key, 'failed', undefined, err?.message);
      activeTaskIdRef.current = undefined;
      if (mountedRef.current) {
        setPolling(false);
        setTaskId(undefined);
      }
    }
  }, [isCurrentTask, key]);

  // 内部：启动 setInterval 轮询。恢复场景中 pollFn 可能稍后才绑定，所以需要支持重复安全启动。
  const beginInterval = useCallback(
    (tid: string | number) => {
      const existing = getPollingEntry(key);
      if (existing?.intervalId) {
        clearInterval(existing.intervalId);
      }

      const id = setInterval(() => {
        void pollOnce(tid);
      }, intervalMs);
      updatePollingInterval(key, id);

      if (typeof window !== 'undefined') {
        window.setTimeout(() => {
          void pollOnce(tid);
        }, 0);
      } else {
        void pollOnce(tid);
      }
    },
    [key, intervalMs, pollOnce],
  );

  // 组件挂载时：检查是否有进行中的轮询
  useEffect(() => {
    mountedRef.current = true;
    const entry = getPollingEntry(key);
    if (entry?.status === 'polling' && entry.taskId != null) {
      activeTaskIdRef.current = entry.taskId;
      setPolling(true);
      setTaskId(entry.taskId);
      // 恢复轮询（pollFn 会在 start 或外部设置后生效）
      beginInterval(entry.taskId);
    } else if (entry) {
      activeTaskIdRef.current = undefined;
      setPolling(false);
      setTaskId(undefined);
      clearPolling(key);
    }
    return () => {
      mountedRef.current = false;
      // 组件卸载时清理 interval，但保留注册表条目
      const e = getPollingEntry(key);
      if (e?.intervalId) {
        clearInterval(e.intervalId);
        e.intervalId = undefined;
      }
    };
  }, [key, beginInterval]);

  /**
   * 启动轮询
   * @param tid 任务 ID
   * @param pollFn 轮询函数，返回 { done, result?, error? }
   */
  const start = useCallback(
    (
      tid: string | number,
      pollFn: (id: string | number) => Promise<{ done: boolean; result?: any; error?: string }>,
    ) => {
      pollFnRef.current = pollFn;
      activeTaskIdRef.current = tid;
      startPolling(key, tid);
      setPolling(true);
      setTaskId(tid);
      beginInterval(tid);
    },
    [key, beginInterval],
  );

  /** 手动停止轮询 */
  const stop = useCallback(() => {
    activeTaskIdRef.current = undefined;
    completePolling(key, 'stopped');
    setPolling(false);
    setTaskId(undefined);
  }, [key]);

  /**
   * 设置轮询函数（用于恢复场景：组件挂载时 pollFn 还没设置）
   */
  const setPollFn = useCallback(
    (fn: (id: string | number) => Promise<{ done: boolean; result?: any; error?: string }>) => {
      pollFnRef.current = fn;

      const entry = getPollingEntry(key);
      if (entry?.status === 'polling' && entry.taskId != null) {
        activeTaskIdRef.current = entry.taskId;
        setPolling(true);
        setTaskId(entry.taskId);
        beginInterval(entry.taskId);
      }
    },
    [key, beginInterval],
  );

  return { polling, taskId, start, stop, setPollFn };
}
