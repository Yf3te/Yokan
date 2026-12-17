import { frontendConsole } from '@/utils/frontendDebug';

const console = frontendConsole;

// 全局进度管理器 - 支持后台执行和恢复查看
const MAX_TASK_LOGS = 1000;

interface ProgressTask {
  id: string;
  title: string;
  url: string;
  status: 'running' | 'completed' | 'error';
  progress: number;
  stage: string;
  message: string;
  data?: any;
  startTime: number;
  endTime?: number;
  logs: any[];
  duplicates: any[];
}

class ProgressManager {
  private tasks: Map<string, ProgressTask> = new Map();
  private eventSources: Map<string, EventSource> = new Map();
  private listeners: Map<string, Set<(task: ProgressTask) => void>> = new Map();

  // 开始新任务
  startTask(id: string, title: string, url: string): ProgressTask {
    // 如果任务已存在且正在运行，返回现有任务
    const existingTask = this.tasks.get(id);
    if (existingTask && existingTask.status === 'running') {
      console.log(`📋 任务已存在并在运行: ${id}`);
      return existingTask;
    }

    // 停止现有任务（如果有）
    if (existingTask) {
      this.stopTask(id);
      console.log(`🛑 停止现有任务: ${id}`);
    }

    // 创建新任务
    const task: ProgressTask = {
      id,
      title,
      url,
      status: 'running',
      progress: 0,
      stage: '',
      message: '初始化...',
      startTime: Date.now(),
      logs: [],
      duplicates: []
    };

    this.tasks.set(id, task);
    this.setupEventSource(task);
    
    console.log(`📋 创建新任务: ${id} - ${title}`);
    return task;
  }

  // 设置SSE连接 - 使用fetch + ReadableStream替代EventSource以支持自定义请求头
  private async setupEventSource(task: ProgressTask) {
    // 关闭现有连接
    const existingES = this.eventSources.get(task.id);
    if (existingES) {
      existingES.close();
    }

    console.log(`🔗 建立SSE连接（使用fetch + ReadableStream）: ${task.url}`);
    
    const abortController = new AbortController();

    try {
      // 获取token
      const token = localStorage.getItem('token');
      console.log(`🔑 使用token认证: ${token ? '已设置' : '未设置'}`);
      
      // 使用fetch建立SSE连接，支持自定义请求头
      const headers: HeadersInit = {
        'Accept': 'text/event-stream',
        'Cache-Control': 'no-cache',
      };
      
      // 只在有token时添加Authorization头
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      
      console.log(`🔗 发起SSE请求: ${task.url}`);
      console.log(`📋 请求头:`, headers);
      
      console.log(`⏳ 开始fetch请求...`);
      const response = await fetch(task.url, {
        method: 'GET',
        headers: headers,
        signal: abortController.signal,
        // 🔥 移除 credentials: 'include'，因为我们使用 Authorization header 进行认证
        // credentials: 'include' 会导致 CORS 预检失败
        mode: 'cors',
      }).catch(fetchError => {
        console.error(`❌ fetch请求失败:`, fetchError);
        console.error(`错误类型:`, fetchError.name);
        console.error(`错误消息:`, fetchError.message);
        console.error(`错误堆栈:`, fetchError.stack);
        throw fetchError;
      });

      console.log(`✅ fetch请求成功`);
      console.log(`📡 SSE响应状态: ${response.status} ${response.statusText}`);
      console.log(`📋 响应头:`, {
        'Content-Type': response.headers.get('Content-Type'),
        'Access-Control-Allow-Origin': response.headers.get('Access-Control-Allow-Origin'),
        'Access-Control-Allow-Credentials': response.headers.get('Access-Control-Allow-Credentials'),
        'Cache-Control': response.headers.get('Cache-Control'),
        'Connection': response.headers.get('Connection'),
      });
      
      // 🔥 打印所有响应头
      console.log(`📋 所有响应头:`);
      response.headers.forEach((value, key) => {
        console.log(`  ${key}: ${value}`);
      });

      if (!response.ok) {
        const errorText = await response.text().catch(() => '无法读取错误信息');
        throw new Error(`HTTP ${response.status}: ${response.statusText}\n${errorText}`);
      }

      if (!response.body) {
        throw new Error('Response body is null');
      }

      // 创建一个伪EventSource对象用于存储（用于close方法）
      const pseudoEventSource = {
        close: () => {
          console.log(`🔌 关闭SSE连接: ${task.id}`);
          abortController.abort();
        }
      };
      this.eventSources.set(task.id, pseudoEventSource as any);

      // 读取流数据
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      console.log(`📖 开始读取SSE流数据...`);

      const processStream = async () => {
        try {
          let chunkCount = 0;
          while (true) {
            console.log(`📥 等待读取数据块 #${chunkCount + 1}...`);
            const { done, value } = await reader.read();
            
            if (done) {
              console.log(`✅ SSE流结束: ${task.id}, 共接收 ${chunkCount} 个数据块`);
              break;
            }

            chunkCount++;
            console.log(`📦 接收到数据块 #${chunkCount}, 大小: ${value.byteLength} 字节`);

            // 解码数据并添加到缓冲区
            const decodedChunk = decoder.decode(value, { stream: true });
            console.log(`📝 解码后的数据:`, decodedChunk.substring(0, 200)); // 只打印前200字符
            buffer += decodedChunk;
            
            // 处理缓冲区中的完整消息
            const lines = buffer.split('\n');
            buffer = lines.pop() || ''; // 保留最后一个不完整的行

            for (const line of lines) {
              if (line.startsWith('data: ')) {
                const dataStr = line.substring(6).trim();
                if (!dataStr) continue;

                try {
                  const data = JSON.parse(dataStr);
                  console.log(`📡 任务 ${task.id} 收到数据:`, data);

                  // 更新任务状态
                  task.logs.push(data);
                  if (task.logs.length > MAX_TASK_LOGS) {
                    task.logs.splice(0, task.logs.length - MAX_TASK_LOGS);
                  }

                  // 统一处理 stage 和 type 字段
                  const eventType = data.type || data.stage;
                  
                  if (eventType === 'error') {
                    task.status = 'error';
                    task.message = data.message;
                    task.endTime = Date.now();
                    pseudoEventSource.close();
                    this.notifyListeners(task.id, task);
                    return; // 退出循环
                  } else if (eventType === 'completed') {
                    task.status = 'completed';
                    task.progress = 100;
                    task.stage = 'completed';
                    task.message = data.message;
                    task.endTime = Date.now();
                    
                    // 保存完整的数据
                    if (data.data) {
                      task.data = data.data;
                      if (data.data.duplicates) {
                        task.duplicates = data.data.duplicates;
                      }
                    }
                    pseudoEventSource.close();
                    this.notifyListeners(task.id, task);
                    return; // 退出循环
                  } else if (eventType === 'found_duplicate') {
                    // 发现重复时更新重复列表
                    if (data.data) {
                      task.duplicates.push(data.data);
                    }
                  } else {
                    // 解析进度百分比
                    let progressValue = task.progress;
                    if (data.progress) {
                      const progressStr = data.progress.toString().replace('%', '');
                      const progressNum = parseFloat(progressStr);
                      if (!isNaN(progressNum)) {
                        progressValue = progressNum;
                      }
                    }
                    
                    task.progress = progressValue;
                    task.stage = eventType || 'detecting';
                    task.message = data.message;
                  }

                  // 通知所有监听器
                  this.notifyListeners(task.id, task);
                } catch (parseError) {
                  console.error(`解析任务 ${task.id} 数据失败:`, parseError, 'data:', dataStr);
                }
              }
            }
          }
        } catch (streamError) {
          if (streamError instanceof Error && streamError.name === 'AbortError') {
            console.log(`🛑 SSE连接被中止: ${task.id}`);
          } else {
            console.error(`任务 ${task.id} 流读取错误:`, streamError);
            task.status = 'error';
            task.message = '连接服务器失败';
            task.endTime = Date.now();
            this.notifyListeners(task.id, task);
          }
        } finally {
          reader.releaseLock();
          if (this.eventSources.get(task.id) === pseudoEventSource) {
            this.eventSources.delete(task.id);
          }
        }
      };

      // 开始处理流
      void processStream();

    } catch (error) {
      console.error(`任务 ${task.id} SSE连接错误:`, error);
      task.status = 'error';
      task.message = error instanceof Error ? error.message : '连接服务器失败';
      task.endTime = Date.now();
      if (this.eventSources.get(task.id)) {
        this.eventSources.delete(task.id);
      }
      this.notifyListeners(task.id, task);
    }
  }

  // 获取任务
  getTask(id: string): ProgressTask | undefined {
    return this.tasks.get(id);
  }

  // 获取所有运行中的任务
  getRunningTasks(): ProgressTask[] {
    return Array.from(this.tasks.values()).filter(task => task.status === 'running');
  }

  // 添加监听器
  addListener(taskId: string, listener: (task: ProgressTask) => void) {
    if (!this.listeners.has(taskId)) {
      this.listeners.set(taskId, new Set());
    }
    this.listeners.get(taskId)!.add(listener);
  }

  // 移除监听器
  removeListener(taskId: string, listener: (task: ProgressTask) => void) {
    const listeners = this.listeners.get(taskId);
    if (listeners) {
      listeners.delete(listener);
      if (listeners.size === 0) {
        this.listeners.delete(taskId);
      }
    }
  }

  // 通知监听器
  private notifyListeners(taskId: string, task: ProgressTask) {
    const listeners = this.listeners.get(taskId);
    if (listeners) {
      listeners.forEach(listener => listener(task));
    }
  }

  // 停止任务
  stopTask(id: string) {
    const eventSource = this.eventSources.get(id);
    if (eventSource) {
      eventSource.close();
      this.eventSources.delete(id);
    }

    const task = this.tasks.get(id);
    if (task && task.status === 'running') {
      task.status = 'error';
      task.message = '用户取消';
      task.endTime = Date.now();
      this.notifyListeners(id, task);
    }
  }

  // 清理完成的任务
  cleanupCompletedTasks() {
    const completedTasks = Array.from(this.tasks.entries())
      .filter(([_, task]) => task.status !== 'running')
      .filter(([_, task]) => Date.now() - (task.endTime || 0) > 5 * 60 * 1000); // 5分钟后清理

    completedTasks.forEach(([id, _]) => {
      const eventSource = this.eventSources.get(id);
      if (eventSource) {
        eventSource.close();
        this.eventSources.delete(id);
      }
      this.tasks.delete(id);
      this.listeners.delete(id);
      console.log(`🗑️ 清理完成任务: ${id}`);
    });
  }
}

// 全局单例
export const progressManager = new ProgressManager();

// 定期清理完成的任务
const progressManagerGlobal = globalThis as typeof globalThis & {
  __yokanProgressCleanupTimer?: ReturnType<typeof setInterval>;
};

if (typeof window !== 'undefined' && !progressManagerGlobal.__yokanProgressCleanupTimer) {
  progressManagerGlobal.__yokanProgressCleanupTimer = setInterval(() => {
    progressManager.cleanupCompletedTasks();
  }, 60 * 1000); // 每分钟清理一次
}
