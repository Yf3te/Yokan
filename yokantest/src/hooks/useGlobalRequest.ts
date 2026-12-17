'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  isGlobalRequestRunning,
  startGlobalRequest,
  getGlobalRequest,
  clearGlobalRequest,
} from '@/utils/globalRequest';

/**
 * Hook：全局请求管理
 *
 * 页面离开再回来时，如果请求还在跑，loading 仍为 true；
 * 请求完成后自动调用 onDone 回调。
 */
export function useGlobalRequest(key: string) {
  const [loading, setLoading] = useState(() => isGlobalRequestRunning(key));
  const mountedRef = useRef(true);
  const callbackRef = useRef<{
    onSuccess?: (data: any) => void;
    onError?: (err: any) => void;
  }>({});
  const boundPromiseRef = useRef<Promise<any> | null>(null);

  const deliverTerminal = useCallback((entry: ReturnType<typeof getGlobalRequest>) => {
    if (!entry) return false;

    if (entry.status === 'done') {
      const onSuccess = callbackRef.current.onSuccess;
      if (!onSuccess) return false;
      setLoading(false);
      onSuccess(entry.result);
      clearGlobalRequest(key);
      boundPromiseRef.current = null;
      return true;
    }

    if (entry.status === 'error') {
      const onError = callbackRef.current.onError;
      if (!onError) return false;
      setLoading(false);
      onError(entry.error);
      clearGlobalRequest(key);
      boundPromiseRef.current = null;
      return true;
    }

    return false;
  }, [key]);

  const bindEntry = useCallback((entry: ReturnType<typeof getGlobalRequest>) => {
    if (!entry) return;

    if (entry.status === 'running') {
      setLoading(true);
      if (boundPromiseRef.current === entry.promise) {
        return;
      }
      boundPromiseRef.current = entry.promise;
      // 等待它完成
      entry.promise
        .then((result) => {
          if (mountedRef.current) {
            setLoading(false);
            const onSuccess = callbackRef.current.onSuccess;
            if (onSuccess) {
              onSuccess(result);
              clearGlobalRequest(key);
              boundPromiseRef.current = null;
            }
          }
        })
        .catch((err) => {
          if (mountedRef.current) {
            setLoading(false);
            const onError = callbackRef.current.onError;
            if (onError) {
              onError(err);
              clearGlobalRequest(key);
              boundPromiseRef.current = null;
            }
          }
        });
    } else if (entry.status === 'done') {
      // 请求在组件卸载期间完成了；若页面还没绑定回调，保留结果等待 setCallbacks。
      setLoading(false);
      deliverTerminal(entry);
    } else if (entry.status === 'error') {
      setLoading(false);
      deliverTerminal(entry);
    }
  }, [deliverTerminal, key]);

  // 组件挂载时检查是否有进行中/已完成的请求
  useEffect(() => {
    mountedRef.current = true;
    bindEntry(getGlobalRequest(key));

    return () => {
      mountedRef.current = false;
    };
  }, [bindEntry, key]);

  const fire = <T,>(
    fn: () => Promise<T>,
    onSuccess?: (data: T) => void,
    onError?: (err: any) => void,
  ) => {
    callbackRef.current = { onSuccess, onError };
    setLoading(true);

    const promise = startGlobalRequest(key, fn);
    boundPromiseRef.current = promise;

    promise
      .then((result) => {
        if (mountedRef.current) {
          setLoading(false);
          const successCallback = callbackRef.current.onSuccess ?? onSuccess;
          successCallback?.(result as T);
          if (successCallback) {
            clearGlobalRequest(key);
            boundPromiseRef.current = null;
          }
        }
      })
      .catch((err) => {
        if (mountedRef.current) {
          setLoading(false);
          const errorCallback = callbackRef.current.onError ?? onError;
          errorCallback?.(err);
          if (errorCallback) {
            clearGlobalRequest(key);
            boundPromiseRef.current = null;
          }
        }
      });
  };

  const setCallbacks = useCallback((
    onSuccess?: (data: any) => void,
    onError?: (err: any) => void,
  ) => {
    callbackRef.current = { onSuccess, onError };
    bindEntry(getGlobalRequest(key));
  }, [bindEntry, key]);

  return { loading, fire, setCallbacks };
}
