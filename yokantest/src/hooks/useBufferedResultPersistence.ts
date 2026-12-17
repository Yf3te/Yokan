'use client';

import { useCallback, useEffect, useRef } from 'react';
import {
  persistentAppendResultChunk,
  persistentDelete,
  persistentDeleteByPrefix,
  persistentDeleteResultChunks,
  persistentGet,
  persistentLoadResultChunks,
  persistentSet,
} from '@/utils/persistentCache';

type BufferedResultPersistenceOptions<T> = {
  storageKey: string;
  taskId?: string | number | null;
  chunkFlushCount?: number;
  chunkFlushMs?: number;
  compressFinal?: boolean;
  version?: number;
};

type RestoreMode = 'final' | 'chunks' | 'both';

const DEFAULT_CHUNK_FLUSH_COUNT = 100;
const DEFAULT_CHUNK_FLUSH_MS = 5000;

/**
 * 大结果集持久化：运行中仅把增量分片写入 IndexedDB，完成后再压缩一次最终快照。
 * 这样避免每轮轮询都 stringify/compress 全量 results，又保留刷新/回页后的恢复能力。
 */
export function useBufferedResultPersistence<T>({
  storageKey,
  taskId,
  chunkFlushCount = DEFAULT_CHUNK_FLUSH_COUNT,
  chunkFlushMs = DEFAULT_CHUNK_FLUSH_MS,
  compressFinal = true,
  version = 1,
}: BufferedResultPersistenceOptions<T>) {
  const pendingRef = useRef<T[]>([]);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const taskIdRef = useRef<string | number | null | undefined>(taskId);

  const legacyFinalKey = `${storageKey}:final`;
  const chunkKey = `${storageKey}:chunks`;

  useEffect(() => {
    taskIdRef.current = taskId;
  }, [taskId]);

  const clearTimer = useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const flushChunks = useCallback(async () => {
    const activeTaskId = taskIdRef.current;
    if (!activeTaskId || pendingRef.current.length === 0) return;
    const batch = pendingRef.current.splice(0, pendingRef.current.length);
    clearTimer();
    try {
      await persistentAppendResultChunk(chunkKey, activeTaskId, batch, version);
    } catch (error) {
      pendingRef.current = [...batch, ...pendingRef.current];
      throw error;
    }
  }, [chunkKey, clearTimer, version]);

  const getFinalKey = useCallback((explicitTaskId?: string | number | null) => {
    const activeTaskId = explicitTaskId ?? taskIdRef.current;
    return activeTaskId ? `${legacyFinalKey}:${String(activeTaskId)}` : legacyFinalKey;
  }, [legacyFinalKey]);

  const scheduleFlush = useCallback(() => {
    if (timerRef.current || !taskIdRef.current || pendingRef.current.length === 0) return;
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      void flushChunks().catch(() => {});
    }, chunkFlushMs);
  }, [chunkFlushMs, flushChunks]);

  const appendChunk = useCallback((items: T[], explicitTaskId?: string | number | null) => {
    if (explicitTaskId) taskIdRef.current = explicitTaskId;
    if (!Array.isArray(items) || items.length === 0 || !taskIdRef.current) return;
    pendingRef.current.push(...items);
    if (pendingRef.current.length >= chunkFlushCount) {
      void flushChunks().catch(() => {});
    } else {
      scheduleFlush();
    }
  }, [chunkFlushCount, flushChunks, scheduleFlush]);

  const loadFinal = useCallback(async (explicitTaskId?: string | number | null): Promise<T[]> => {
    const activeTaskId = explicitTaskId ?? taskIdRef.current;
    const scoped = await persistentGet<T[]>(getFinalKey(explicitTaskId));
    if (scoped) return scoped;
    if (activeTaskId) return [];
    return (await persistentGet<T[]>(legacyFinalKey)) ?? [];
  }, [getFinalKey, legacyFinalKey]);

  const loadChunks = useCallback(async (explicitTaskId?: string | number | null): Promise<T[]> => {
    const activeTaskId = explicitTaskId ?? taskIdRef.current;
    if (!activeTaskId) return [];
    return persistentLoadResultChunks<T>(chunkKey, activeTaskId);
  }, [chunkKey]);

  const restore = useCallback(async (mode: RestoreMode = 'both', explicitTaskId?: string | number | null): Promise<T[]> => {
    if (mode === 'final') return loadFinal(explicitTaskId);
    if (mode === 'chunks') return loadChunks(explicitTaskId);

    const chunks = await loadChunks(explicitTaskId);
    if (chunks.length > 0) return chunks;
    return loadFinal(explicitTaskId);
  }, [loadChunks, loadFinal]);

  const saveFinal = useCallback(async (items: T[], explicitTaskId?: string | number | null) => {
    await flushChunks();
    const activeTaskId = explicitTaskId ?? taskIdRef.current;
    await persistentSet(getFinalKey(activeTaskId), items, { compress: compressFinal, version });
    if (activeTaskId) {
      await persistentDeleteResultChunks(chunkKey, activeTaskId);
    }
  }, [chunkKey, compressFinal, flushChunks, getFinalKey, version]);

  const clearAll = useCallback(async () => {
    clearTimer();
    pendingRef.current = [];
    await persistentDelete(legacyFinalKey);
    await persistentDeleteByPrefix(`${legacyFinalKey}:`);
    await persistentDeleteResultChunks(chunkKey);
  }, [chunkKey, clearTimer, legacyFinalKey]);

  useEffect(() => {
    return () => {
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      // 卸载时尽量落盘当前增量，避免用户跳页后丢失已经显示的新输出。
      void flushChunks().catch(() => {});
    };
  }, [flushChunks]);

  return {
    appendChunk,
    clearAll,
    flushChunks,
    loadChunks,
    loadFinal,
    restore,
    saveFinal,
  };
}
