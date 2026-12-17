/**
 * 通用结果持久化Hook
 * 用于保存和恢复工具执行结果到IndexedDB
 */

import { useState, useEffect, useCallback } from 'react';
import { indexedDBManager } from '@/utils/indexedDB';

interface PersistedResultsOptions<T> {
  storageKey: string;  // 存储键,用于区分不同工具
  toolType: string;    // 工具类型,如 'port_scan', 'file_leak' 等
  toolName: string;    // 工具名称,用于显示
}

export function usePersistedResults<T = any>(options: PersistedResultsOptions<T>) {
  const { storageKey, toolType, toolName } = options;
  const [results, setResults] = useState<T[]>([]);
  const [loading, setLoading] = useState(false);

  // 从IndexedDB加载历史结果
  useEffect(() => {
    const loadHistoryResults = async () => {
      try {
        await indexedDBManager.init();
        const savedTasks = await indexedDBManager.loadBackgroundTasks();
        const task = savedTasks.find(t => t.id === storageKey);
        
        if (task && task.result && task.result.data) {
          console.log(`📦 从IndexedDB加载${toolName}历史结果:`, task.result.data.length);
          setResults(task.result.data);
        }
      } catch (error) {
        console.error(`❌ 从IndexedDB加载${toolName}结果失败:`, error);
      }
    };
    
    loadHistoryResults();
  }, [storageKey, toolName]);

  // 保存结果到IndexedDB
  const saveResults = useCallback(async (data: T[], metadata?: Record<string, any>) => {
    try {
      await indexedDBManager.saveBackgroundTask({
        id: storageKey,
        type: toolType,
        name: toolName,
        status: 'completed',
        progress: 100,
        startTime: Date.now(),
        endTime: Date.now(),
        result: {
          data,
          ...metadata
        }
      });
      console.log(`💾 ${toolName}结果已保存到IndexedDB:`, data.length);
      setResults(data);
    } catch (error) {
      console.error(`❌ 保存${toolName}结果到IndexedDB失败:`, error);
    }
  }, [storageKey, toolType, toolName]);

  // 清空结果
  const clearResults = useCallback(async () => {
    try {
      await indexedDBManager.deleteBackgroundTask(storageKey);
      console.log(`🗑️ ${toolName}结果已清空`);
      setResults([]);
    } catch (error) {
      console.error(`❌ 清空${toolName}结果失败:`, error);
    }
  }, [storageKey, toolName]);

  return {
    results,
    setResults,
    saveResults,
    clearResults,
    loading
  };
}
