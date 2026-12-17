'use client';

import React, { createContext, useContext, useState, useCallback, useEffect, useRef } from 'react';
import { App } from 'antd';
import { indexedDBManager } from '@/utils/indexedDB';

// 任务状态枚举
export enum TaskStatus {
  PENDING = 'pending',
  RUNNING = 'running',
  COMPLETED = 'completed',
  FAILED = 'failed',
  CANCELLED = 'cancelled'
}

// 任务接口定义
export interface Task {
  id: string;
  name: string;
  type: string; // 'tool_execution' | 'scan' | 'misc_tool' 等
  status: TaskStatus;
  progress: number; // 0-100
  startTime: number;
  endTime?: number;
  result?: any;
  error?: string;
  metadata?: Record<string, any>; // 额外的任务元数据
}

const isSilentTask = (task?: Pick<Task, 'metadata'> | null) =>
  !!(task?.metadata?.silent || task?.metadata?.suppressNotification || task?.metadata?.suppressNotifications);

interface TaskManagerContextType {
  tasks: Task[];
  addTask: (task: Omit<Task, 'id' | 'startTime' | 'status' | 'progress'>) => string;
  updateTask: (id: string, updates: Partial<Task>) => void;
  removeTask: (id: string) => void;
  getTask: (id: string) => Task | undefined;
  getRunningTasks: () => Task[];
  clearCompletedTasks: () => void;
}

const TaskManagerContext = createContext<TaskManagerContextType | null>(null);

// 全局任务存储(跨页面持久化)
const globalTasks: Map<string, Task> = new Map();

export function TaskManagerProvider({ children }: { children: React.ReactNode }) {
  const { message } = App.useApp();
  const [tasks, setTasks] = useState<Task[]>([]);
  const taskUpdateListeners = useRef<Set<(tasks: Task[]) => void>>(new Set());

  // 初始化时从IndexedDB加载任务
  useEffect(() => {
    const loadTasks = async () => {
      try {
        await indexedDBManager.init();
        const savedTasks = await indexedDBManager.loadBackgroundTasks();
        if (savedTasks.length > 0) {
          savedTasks.forEach(task => globalTasks.set(task.id, task));
          setTasks(savedTasks);
          console.log('📦 从IndexedDB加载任务:', savedTasks.length);
        }
      } catch (error) {
        console.error('❌ 从IndexedDB加载任务失败:', error);
      }
    };
    
    loadTasks();
  }, []);

  // 防抖计时器
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // 同步任务到全局存储和IndexedDB（带防抖）
  const syncToGlobal = useCallback((updatedTasks: Task[]) => {
    globalTasks.clear();
    updatedTasks.forEach(task => globalTasks.set(task.id, task));
    
    // 防抖写入IndexedDB，避免高频操作
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      indexedDBManager.saveBackgroundTasks(updatedTasks).catch(() => {});
    }, 300);
    
    taskUpdateListeners.current.forEach(listener => listener(updatedTasks));
  }, []);

  // 添加任务
  const addTask = useCallback((taskData: Omit<Task, 'id' | 'startTime' | 'status' | 'progress'>) => {
    const id = `task_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
    const newTask: Task = {
      ...taskData,
      id,
      startTime: Date.now(),
      status: TaskStatus.PENDING,
      progress: 0
    };

    setTasks(prev => {
      const updated = [...prev, newTask];
      syncToGlobal(updated);
      return updated;
    });

    if (!isSilentTask(newTask)) {
      message.info(`任务 "${taskData.name}" 已添加到后台队列`);
    }
    return id;
  }, [message, syncToGlobal]);

  // 更新任务
  const updateTask = useCallback((id: string, updates: Partial<Task>) => {
    setTasks(prev => {
      const updated = prev.map(task => 
        task.id === id ? { ...task, ...updates } : task
      );
      syncToGlobal(updated);
      return updated;
    });

    // 如果任务完成或失败,显示通知
    if (updates.status === TaskStatus.COMPLETED) {
      const task = globalTasks.get(id);
      if (task && !isSilentTask(task)) {
        message.success(`任务 "${task.name}" 已完成`);
      }
    } else if (updates.status === TaskStatus.FAILED) {
      const task = globalTasks.get(id);
      if (task && !isSilentTask(task)) {
        message.error(`任务 "${task.name}" 执行失败: ${updates.error || '未知错误'}`);
      }
    }
  }, [message, syncToGlobal]);

  // 删除任务
  const removeTask = useCallback((id: string) => {
    setTasks(prev => {
      const updated = prev.filter(task => task.id !== id);
      syncToGlobal(updated);
      return updated;
    });
  }, [syncToGlobal]);

  // 获取单个任务
  const getTask = useCallback((id: string) => {
    return globalTasks.get(id);
  }, []);

  // 获取所有运行中的任务
  const getRunningTasks = useCallback(() => {
    return Array.from(globalTasks.values()).filter(
      task => task.status === TaskStatus.RUNNING || task.status === TaskStatus.PENDING
    );
  }, []);

  // 清理已完成的任务
  const clearCompletedTasks = useCallback(() => {
    setTasks(prev => {
      const updated = prev.filter(
        task => task.status !== TaskStatus.COMPLETED && task.status !== TaskStatus.FAILED
      );
      syncToGlobal(updated);
      return updated;
    });
    message.success('已清理完成的任务');
  }, [syncToGlobal]);

  // 监听跨页面任务更新
  useEffect(() => {
    const listener = (updatedTasks: Task[]) => {
      setTasks(updatedTasks);
    };
    taskUpdateListeners.current.add(listener);
    
    return () => {
      taskUpdateListeners.current.delete(listener);
    };
  }, []);

  return (
    <TaskManagerContext.Provider
      value={{
        tasks,
        addTask,
        updateTask,
        removeTask,
        getTask,
        getRunningTasks,
        clearCompletedTasks
      }}
    >
      {children}
    </TaskManagerContext.Provider>
  );
}

export function useTaskManager() {
  const context = useContext(TaskManagerContext);
  if (!context) {
    throw new Error('useTaskManager must be used within TaskManagerProvider');
  }
  return context;
}
