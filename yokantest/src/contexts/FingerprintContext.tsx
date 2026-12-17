'use client';

import React, { createContext, useContext, useState, useEffect, ReactNode } from 'react';

interface Fingerprint {
  id: number;
  name: string;
  category: string;
  version?: string;
  description?: string;
  author?: string;
  references?: string;
  rules: string; // JSON字符串，包含指纹识别规则
  priority: number;
  created_at: string;
  updated_at: string;
}

// 🔥 指纹管理页面状态
export interface FingerprintPageState {
  searchText: string;
  pagination: {
    current: number;
    pageSize: number;
    total: number;
  };
  selectedCategory: string;
  sortField: string;
  sortOrder: 'ascend' | 'descend' | null;
}

interface FingerprintContextType {
  allFingerprints: Fingerprint[];
  setAllFingerprints: React.Dispatch<React.SetStateAction<Fingerprint[]>>;
  isLoaded: boolean;
  setIsLoaded: (loaded: boolean) => void;
  // 🔥 页面状态
  pageState: FingerprintPageState;
  setPageState: React.Dispatch<React.SetStateAction<FingerprintPageState>>;
}

const FingerprintContext = createContext<FingerprintContextType | undefined>(undefined);

const STORAGE_KEY = 'yokan_fingerprints_cache';
const LOADED_FLAG_KEY = 'yokan_fingerprints_loaded';
const PAGE_STATE_KEY = 'yokan_fingerprints_page_state'; // 🔥 页面状态缓存key

// 🔧 安全的存储函数，处理配额超限错误
const safeSetStorage = (key: string, value: string, storage: Storage = sessionStorage): boolean => {
  try {
    storage.setItem(key, value);
    return true;
  } catch (error: any) {
    if (error?.name === 'QuotaExceededError' || error?.code === 22) {
      console.warn(`⚠️ 存储配额已满 (${key})，尝试清理...`);
      try {
        // 清理所有相关的缓存
        storage.removeItem(STORAGE_KEY);
        storage.removeItem(LOADED_FLAG_KEY);
        storage.removeItem(PAGE_STATE_KEY);
        // 如果是大数据，尝试压缩或限制大小
        if (key === STORAGE_KEY && value.length > 1000000) { // 大于1MB
          console.warn('⚠️ 数据过大，尝试限制大小...');
          // 这里可以添加数据压缩或限制逻辑
        }
        // 重试保存
        storage.setItem(key, value);
        console.log(`✅ 清理后成功保存 (${key})`);
        return true;
      } catch (retryError) {
        console.error(`❌ 清理后仍无法保存 (${key}):`, retryError);
        return false;
      }
    } else {
      console.error(`❌ 保存失败 (${key}):`, error);
      return false;
    }
  }
};

export const useFingerprintContext = () => {
  const context = useContext(FingerprintContext);
  if (!context) {
    throw new Error('useFingerprintContext must be used within a FingerprintProvider');
  }
  return context;
};

interface FingerprintProviderProps {
  children: ReactNode;
}

export const FingerprintProvider: React.FC<FingerprintProviderProps> = ({ children }) => {
  // 🔥 不再从 sessionStorage 恢复指纹数据（数据量太大会导致配额超限）
  // 指纹数据将在页面加载时从后端API获取
  const [allFingerprints, setAllFingerprints] = useState<Fingerprint[]>([]);

  // 不再使用 sessionStorage 存储加载状态
  const [isLoaded, setIsLoaded] = useState(false);

  // 🔥 从 sessionStorage 恢复页面状态
  const [pageState, setPageState] = useState<FingerprintPageState>(() => {
    if (typeof window !== 'undefined') {
      try {
        const cached = sessionStorage.getItem(PAGE_STATE_KEY);
        if (cached) {
          console.log('📦 从 sessionStorage 恢复指纹页面状态');
          return JSON.parse(cached);
        }
      } catch (error) {
        console.error('❌ 恢复指纹页面状态失败:', error);
      }
    }
    return {
      searchText: '',
      pagination: {
        current: 1,
        pageSize: 20,
        total: 0
      },
      selectedCategory: 'all',
      sortField: '',
      sortOrder: null
    };
  });

  // 🔥 移除指纹数据的 sessionStorage 缓存（数据量太大，14848条会导致配额超限）
  // 指纹数据将保留在内存中，页面刷新时重新从后端加载

  // 🔥 当页面状态变化时，自动保存到 sessionStorage
  useEffect(() => {
    if (typeof window !== 'undefined') {
      const stateStr = JSON.stringify(pageState);
      const saved = safeSetStorage(PAGE_STATE_KEY, stateStr);
      if (saved) {
        console.log('💾 指纹页面状态已保存');
      }
    }
  }, [pageState]);

  const value: FingerprintContextType = {
    allFingerprints,
    setAllFingerprints,
    isLoaded,
    setIsLoaded,
    pageState,
    setPageState,
  };

  return (
    <FingerprintContext.Provider value={value}>
      {children}
    </FingerprintContext.Provider>
  );
};
