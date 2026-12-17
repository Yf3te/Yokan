'use client';

import React, { createContext, useContext, useRef, useCallback } from 'react';

interface CacheEntry<T> {
  data: T;
  timestamp: number;
  ttl: number;
}

type CacheStore = Record<string, CacheEntry<any>>;

interface DataCacheContextType {
  get: <T>(key: string) => T | null;
  set: <T>(key: string, data: T, ttl?: number) => void;
  isValid: (key: string) => boolean;
  clear: (key: string) => void;
  clearAll: () => void;
}

const DataCacheContext = createContext<DataCacheContextType | null>(null);

// 默认缓存5分钟
const DEFAULT_TTL = 5 * 60 * 1000;

// 全局缓存存储（在模块级别，跨组件共享）
const globalCache: CacheStore = {};

export function DataCacheProvider({ children }: { children: React.ReactNode }) {
  const get = useCallback(<T,>(key: string): T | null => {
    const entry = globalCache[key];
    if (!entry) return null;
    
    if (Date.now() - entry.timestamp > entry.ttl) {
      delete globalCache[key];
      return null;
    }
    
    return entry.data as T;
  }, []);

  const set = useCallback(<T,>(key: string, data: T, ttl: number = DEFAULT_TTL) => {
    globalCache[key] = {
      data,
      timestamp: Date.now(),
      ttl
    };
  }, []);

  const isValid = useCallback((key: string): boolean => {
    const entry = globalCache[key];
    if (!entry) return false;
    return Date.now() - entry.timestamp <= entry.ttl;
  }, []);

  const clear = useCallback((key: string) => {
    delete globalCache[key];
  }, []);

  const clearAll = useCallback(() => {
    Object.keys(globalCache).forEach(key => delete globalCache[key]);
  }, []);

  return React.createElement(
    DataCacheContext.Provider,
    { value: { get, set, isValid, clear, clearAll } },
    children
  );
}

export function useDataCache() {
  const context = useContext(DataCacheContext);
  if (!context) {
    throw new Error('useDataCache must be used within DataCacheProvider');
  }
  return context;
}

// 预定义的缓存 key
export const CACHE_KEYS = {
  DASHBOARD_STATS: 'dashboard_stats',
  TOOLS_LIST: 'tools_list',
  ATTACK_CHAINS: 'attack_chains',
  FINGERPRINT_RULES: 'fingerprint_rules',
  POC_LIST: 'poc_list',
  PROJECTS: 'projects',
  VULNERABILITIES: 'vulnerabilities',
  AVAILABLE_TOOLS: 'available_tools',
  FINGERPRINT_ENGINE_RESULTS: 'fingerprint_engine_results',
  POC_TEMPLATES: 'poc_templates',
};
