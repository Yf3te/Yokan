'use client';

import Dexie, { type Table } from 'dexie';
import { compressToUTF16, decompressFromUTF16 } from 'lz-string';

export type PersistentCacheRecord = {
  key: string;
  value: string;
  updatedAt: number;
  compressed: boolean;
  version: number;
};

export type PersistentResultChunkRecord = {
  id?: number;
  key: string;
  taskId: string;
  value: string;
  count: number;
  updatedAt: number;
  version: number;
};

class YokanPersistentCacheDB extends Dexie {
  kv!: Table<PersistentCacheRecord, string>;
  resultChunks!: Table<PersistentResultChunkRecord, number>;

  constructor() {
    super('yokan_persistent_cache');
    this.version(1).stores({
      kv: '&key, updatedAt',
    });
    this.version(2).stores({
      kv: '&key, updatedAt',
      resultChunks: '++id, key, taskId, [key+taskId], updatedAt',
    });
  }
}

const db = new YokanPersistentCacheDB();

function safeStringify(value: unknown): string {
  return JSON.stringify(value);
}

function safeParse<T>(value: string): T {
  return JSON.parse(value) as T;
}

export type PersistentCacheSetOptions = {
  compress?: boolean;
  version?: number;
};

export async function persistentSet(
  key: string,
  value: unknown,
  options: PersistentCacheSetOptions = {}
): Promise<void> {
  const raw = safeStringify(value);
  const compress = options.compress ?? false;
  const stored = compress ? compressToUTF16(raw) : raw;
  await db.kv.put({
    key,
    value: stored,
    updatedAt: Date.now(),
    compressed: compress,
    version: options.version ?? 1,
  });
}

export async function persistentGet<T>(key: string): Promise<T | null> {
  const rec = await db.kv.get(key);
  if (!rec) return null;
  try {
    const raw = rec.compressed ? (decompressFromUTF16(rec.value) ?? '') : rec.value;
    if (!raw) return null;
    return safeParse<T>(raw);
  } catch {
    return null;
  }
}

export async function persistentDelete(key: string): Promise<void> {
  await db.kv.delete(key);
}

export async function persistentDeleteByPrefix(prefix: string): Promise<void> {
  const rows = await db.kv
    .where('key')
    .startsWith(prefix)
    .primaryKeys();
  if (rows.length > 0) {
    await db.kv.bulkDelete(rows as string[]);
  }
}

export async function persistentClearAll(): Promise<void> {
  await db.kv.clear();
  await db.resultChunks.clear();
}

export async function persistentAppendResultChunk<T>(
  key: string,
  taskId: string | number,
  items: T[],
  version = 1
): Promise<void> {
  if (!Array.isArray(items) || items.length === 0) return;
  await db.resultChunks.add({
    key,
    taskId: String(taskId),
    value: safeStringify(items),
    count: items.length,
    updatedAt: Date.now(),
    version,
  });
}

export async function persistentLoadResultChunks<T>(
  key: string,
  taskId: string | number
): Promise<T[]> {
  const rows = await db.resultChunks
    .where('[key+taskId]')
    .equals([key, String(taskId)])
    .sortBy('id');

  const merged: T[] = [];
  for (const row of rows) {
    try {
      const parsed = safeParse<T[]>(row.value);
      if (Array.isArray(parsed)) merged.push(...parsed);
    } catch {
      // 忽略单个损坏分片，避免一个坏 chunk 导致整个页面恢复失败。
    }
  }
  return merged;
}

export async function persistentDeleteResultChunks(
  key: string,
  taskId?: string | number | null
): Promise<void> {
  if (taskId !== undefined && taskId !== null) {
    await db.resultChunks
      .where('[key+taskId]')
      .equals([key, String(taskId)])
      .delete();
    return;
  }
  await db.resultChunks.where('key').equals(key).delete();
}
