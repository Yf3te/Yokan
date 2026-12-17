import { useState, useRef, useCallback, useEffect } from 'react';
import apiService from '@/app/api/apiService';
import {
  isAsyncTaskActive, getAsyncTaskEntry, getAsyncTaskId,
  startAsyncTask, updateAsyncTaskInterval, updateAsyncTaskProgress,
  updateAsyncTaskCursor,
  appendAsyncTaskPartials,
  getAsyncTaskPartials,
  completeAsyncTask, clearAsyncTask,
} from '@/utils/globalAsyncTask';

interface AsyncTaskOptions {
  /** 轮询间隔（毫秒），默认 2000 */
  interval?: number;
}

/**
 * useAsyncTask — 异步任务 hook（跨页面导航持久化 + 增量结果）
 *
 * 组件卸载后 task_id 和轮询状态保留在全局 registry，
 * 重新挂载时自动恢复轮询。
 * 支持 onPartial 回调实时接收增量结果。
 */
export function useAsyncTask<T = any>(key: string, opts?: AsyncTaskOptions) {
  const intervalMs = opts?.interval ?? 2000;
  const initialEntry = getAsyncTaskEntry(key);

  const [loading, setLoading] = useState(() => isAsyncTaskActive(key));
  const [taskId, setTaskId] = useState<string | undefined>(() => getAsyncTaskId(key));
  const [progress, setProgress] = useState(() => initialEntry?.progress ?? 0);
  const [statusMessage, setStatusMessage] = useState(() => initialEntry?.statusMessage ?? '');
  const [error, setError] = useState<string | null>(() => initialEntry?.error ?? null);

  const mountedRef = useRef(true);
  const activeTaskIdRef = useRef<string | undefined>(getAsyncTaskId(key));
  const onResultRef = useRef<((data: T) => void) | null>(null);
  const onErrorRef = useRef<((err: string) => void) | null>(null);
  const onPartialRef = useRef<((items: any[]) => void) | null>(null);
  const sinceRef = useRef(initialEntry?.cursor ?? 0); // 增量偏移量
  const deliveredPartialCountRef = useRef(0);

  // 轮询函数
  const doPoll = useCallback(async (tid: string) => {
    if (!activeTaskIdRef.current || activeTaskIdRef.current !== tid) {
      return;
    }

    try {
      const res = await (apiService as any).asyncTask.getStatus(tid, sinceRef.current);
      if (activeTaskIdRef.current !== tid) {
        return;
      }

      const { status, progress: p, message: msg, partial_results, partial_total } = res;
      updateAsyncTaskProgress(key, p ?? 0, msg || '');

      if (mountedRef.current) {
        setProgress(p ?? 0);
        setStatusMessage(msg || '');
      }

      // 🔥 处理增量结果
      if (partial_results && partial_results.length > 0) {
        sinceRef.current = partial_total ?? (sinceRef.current + partial_results.length);
        updateAsyncTaskCursor(key, sinceRef.current);
        appendAsyncTaskPartials(key, partial_results, sinceRef.current);
        if (mountedRef.current) {
          onPartialRef.current?.(partial_results);
          deliveredPartialCountRef.current += partial_results.length;
        }
      }

      if (status === 'completed') {
        try {
          const resultRes = await (apiService as any).asyncTask.getResult(tid);
          if (activeTaskIdRef.current !== tid) {
            return;
          }
          completeAsyncTask(key, 'completed', resultRes);
          activeTaskIdRef.current = undefined;
          if (mountedRef.current) {
            setLoading(false);
            setTaskId(undefined);
            setProgress(100);
            onResultRef.current?.(resultRes);
          }
        } catch {
          if (activeTaskIdRef.current !== tid) {
            return;
          }
          completeAsyncTask(key, 'failed', undefined, '获取结果失败');
          activeTaskIdRef.current = undefined;
          if (mountedRef.current) { setLoading(false); setTaskId(undefined); setError('获取结果失败'); }
          if (mountedRef.current) {
            onErrorRef.current?.('获取结果失败');
          }
        }
      } else if (status === 'failed' || status === 'cancelled') {
        const errMsg = msg || '任务失败';
        completeAsyncTask(key, status, undefined, errMsg);
        activeTaskIdRef.current = undefined;
        if (mountedRef.current) { setLoading(false); setTaskId(undefined); setError(errMsg); }
        if (mountedRef.current) {
          onErrorRef.current?.(errMsg);
        }
      }
    } catch {
      // 网络错误不停止轮询
    }
  }, [key]);

  // 启动轮询 interval
  const beginInterval = useCallback((tid: string) => {
    const entry = getAsyncTaskEntry(key);
    if (entry?.intervalId) clearInterval(entry.intervalId);
    const id = setInterval(() => doPoll(tid), intervalMs);
    updateAsyncTaskInterval(key, id);
    if (typeof window !== 'undefined') {
      window.setTimeout(() => {
        void doPoll(tid);
      }, 0);
    } else {
      void doPoll(tid);
    }
  }, [key, intervalMs, doPoll]);

  // 挂载时：检查 registry 中是否有活跃任务，恢复轮询
  useEffect(() => {
    mountedRef.current = true;
    if (isAsyncTaskActive(key)) {
      const tid = getAsyncTaskId(key);
      if (tid) {
        activeTaskIdRef.current = tid;
        setLoading(true);
        setTaskId(tid);
        const entry = getAsyncTaskEntry(key);
        setProgress(entry?.progress ?? 0);
        setStatusMessage(entry?.statusMessage ?? '');
        setError(entry?.error ?? null);
        sinceRef.current = entry?.cursor ?? 0;
        beginInterval(tid);
      }
    }
    return () => {
      mountedRef.current = false;
      const entry = getAsyncTaskEntry(key);
      if (entry?.intervalId) {
        clearInterval(entry.intervalId);
        entry.intervalId = undefined;
      }
    };
  }, [key, beginInterval]);

  /** 提交异步任务 */
  const submit = useCallback((
    submitFn: () => Promise<any>,
    onResult: (data: T) => void,
    onError: (err: string) => void,
  ) => {
    onResultRef.current = onResult;
    onErrorRef.current = onError;
    sinceRef.current = 0;
    deliveredPartialCountRef.current = 0;
    activeTaskIdRef.current = undefined;

    clearAsyncTask(key);
    setLoading(true);
    setTaskId(undefined);
    setProgress(0);
    setStatusMessage('提交中...');
    setError(null);

    submitFn().then(response => {
      const tid = response?.task_id;
      if (!tid) {
        if (response?.success && response?.data) {
          if (mountedRef.current) {
            setLoading(false);
            setProgress(100);
            onResult(response.data);
          }
          return;
        }
        const msg = response?.message || '提交失败';
        if (mountedRef.current) {
          setLoading(false);
          setError(msg);
          onError(msg);
        }
        return;
      }

      activeTaskIdRef.current = tid;
      startAsyncTask(key, tid);
      beginInterval(tid);
      if (mountedRef.current) {
        setTaskId(tid);
      }
    }).catch((err: any) => {
      if (!mountedRef.current) return;
      setLoading(false);
      const msg = err?.message || '提交失败';
      setError(msg);
      onError(msg);
    });
  }, [key, beginInterval]);

  /** 设置回调（用于恢复轮询时重新绑定） */
  const setCallbacks = useCallback((
    onResult: (data: T) => void,
    onError: (err: string) => void,
    onPartial?: (items: any[]) => void,
  ) => {
    onResultRef.current = onResult;
    onErrorRef.current = onError;
    onPartialRef.current = onPartial ?? null;

    const entry = getAsyncTaskEntry(key);
    if (!entry) {
      return;
    }

    const replayPartials = getAsyncTaskPartials(key);
    if (replayPartials.length > deliveredPartialCountRef.current && onPartial) {
      const pendingPartials = replayPartials.slice(deliveredPartialCountRef.current);
      onPartial(pendingPartials);
      deliveredPartialCountRef.current = replayPartials.length;
    }

    if (entry.status === 'polling' && entry.taskId) {
      activeTaskIdRef.current = entry.taskId;
      setLoading(true);
      setTaskId(entry.taskId);
      setProgress(entry.progress ?? 0);
      setStatusMessage(entry.statusMessage ?? '');
      setError(entry.error ?? null);
      sinceRef.current = entry.cursor ?? 0;
      beginInterval(entry.taskId);
      return;
    }

    if (entry.status === 'completed' && entry.lastResult !== undefined) {
      activeTaskIdRef.current = undefined;
      setLoading(false);
      setTaskId(undefined);
      setProgress(100);
      onResult(entry.lastResult as T);
    } else if ((entry.status === 'failed' || entry.status === 'cancelled') && entry.error) {
      activeTaskIdRef.current = undefined;
      setLoading(false);
      setTaskId(undefined);
      setError(entry.error);
      onError(entry.error);
    }
  }, [beginInterval, key]);

  /** 取消任务 */
  const cancel = useCallback(async () => {
    const tid = getAsyncTaskId(key);
    if (tid) {
      try { await (apiService as any).asyncTask.cancel(tid); } catch { /* ignore */ }
    }
    completeAsyncTask(key, 'cancelled');
    activeTaskIdRef.current = undefined;
    setLoading(false);
    setTaskId(undefined);
    setStatusMessage('已取消');
  }, [key]);

  return { loading, taskId, progress, statusMessage, error, submit, cancel, setCallbacks };
}
