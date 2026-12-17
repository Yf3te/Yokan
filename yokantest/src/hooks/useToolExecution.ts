'use client';

import { useCallback, useRef, useEffect } from 'react';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import apiService from '@/app/api/apiService';

interface UseToolExecutionOptions {
  onProgress?: (progress: number, taskId: string) => void;
  onComplete?: (result: any, taskId: string) => void;
  onError?: (error: string, taskId: string) => void;
  pollInterval?: number; // 轮询间隔(毫秒)
}

export function useToolExecution(options: UseToolExecutionOptions = {}) {
  const { addTask, updateTask, getTask } = useTaskManager();
  const pollTimersRef = useRef<Map<string, NodeJS.Timeout>>(new Map());
  const {
    onProgress,
    onComplete,
    onError,
    pollInterval = 2000 // 默认2秒轮询一次
  } = options;

  // 清理定时器
  useEffect(() => {
    return () => {
      pollTimersRef.current.forEach(timer => clearInterval(timer));
      pollTimersRef.current.clear();
    };
  }, []);

  // 执行工具
  const executeTool = useCallback(async (
    toolName: string,
    parameters: any,
    taskType: string = 'tool_execution',
    extraMetadata?: Record<string, any>
  ): Promise<string> => {
    // 创建后台任务
    const taskId = addTask({
      name: toolName,
      type: taskType,
      metadata: { toolName, parameters, ...extraMetadata }
    });

    // 更新任务状态为运行中
    updateTask(taskId, {
      status: TaskStatus.RUNNING,
      progress: 10
    });

    try {
      // 调用API执行工具
      const result = await apiService.tools.executeByName(toolName, parameters);

      // 检查是否是异步任务(后端返回任务ID)
      if (result.task_id || result.data?.task_id) {
        const backendTaskId = result.task_id || result.data.task_id;
        
        // 开始轮询任务状态
        startPolling(taskId, backendTaskId, toolName);
        
        return taskId;
      }

      // 同步任务直接处理结果
      if (result.success !== false) {
        updateTask(taskId, {
          status: TaskStatus.COMPLETED,
          progress: 100,
          endTime: Date.now(),
          result: result.data || result
        });
        onComplete?.(result.data || result, taskId);
      } else {
        throw new Error(result.message || result.error || '工具执行失败');
      }

      return taskId;
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : '未知错误';
      updateTask(taskId, {
        status: TaskStatus.FAILED,
        progress: 0,
        endTime: Date.now(),
        error: errorMsg
      });
      onError?.(errorMsg, taskId);
      throw error;
    }
  }, [addTask, updateTask, onComplete, onError]);

  // 轮询后端任务状态(简化版 - 暂时不实现,等待后端支持)
  const startPolling = useCallback((
    taskId: string,
    backendTaskId: string,
    toolName: string
  ) => {
    // TODO: 等待后端实现任务状态查询API
    // 暂时标记为运行中,依赖前端组件自己更新状态
    console.log(`任务 ${taskId} 已提交到后端,任务ID: ${backendTaskId}`);
    
    updateTask(taskId, {
      status: TaskStatus.RUNNING,
      progress: 50,
      metadata: { backendTaskId }
    });
  }, [updateTask]);

  // 取消任务
  const cancelTask = useCallback((taskId: string) => {
    const timer = pollTimersRef.current.get(taskId);
    if (timer) {
      clearInterval(timer);
      pollTimersRef.current.delete(taskId);
    }

    updateTask(taskId, {
      status: TaskStatus.CANCELLED,
      endTime: Date.now()
    });
  }, [updateTask]);

  return {
    executeTool,
    cancelTask
  };
}
