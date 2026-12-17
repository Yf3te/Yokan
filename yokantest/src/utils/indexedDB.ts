/**
 * IndexedDB 工具类 - 用于存储项目任务数据
 * 实现阶梯式加载和后台自动存储
 */

const DB_NAME = 'YokanProjectDB';
const DB_VERSION = 6; // 版本6: 清理历史过大的指纹引擎 UI 快照
const STORE_NAME = 'projectTasks';
const EXECUTION_STORE = 'executionContexts';
const BG_TASK_STORE = 'backgroundTasks'; // 🔥 后台任务存储
const UI_STATE_STORE = 'uiState'; // 🔥 UI状态存储（key-value）

export interface TaskData {
  projectId: string | number;
  executionId: string;
  taskId?: string;
  toolName?: string;
  dataType: string; // file_leak_result, fingerprint_result, vulnerability_result 等
  data: any[];
  timestamp: number;
  status: 'running' | 'completed' | 'pending';
  lastUpdated: number;
}

export interface ProjectTaskStatus {
  projectId: string | number;
  currentExecutionId?: string;
  currentTaskId?: string;
  lastTaskId?: string; // 上一个任务ID，用于完整加载
  tasks: Map<string, TaskData>; // taskId -> TaskData
  lastUpdated: number;
}

class IndexedDBManager {
  private db: IDBDatabase | null = null;
  private initPromise: Promise<void> | null = null;

  /**
   * 初始化数据库
   */
  async init(): Promise<void> {
    if (this.db) {
      return Promise.resolve();
    }

    if (this.initPromise) {
      return this.initPromise;
    }

    this.initPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onerror = () => {
        console.error('❌ IndexedDB 打开失败:', request.error);
        reject(request.error);
      };

      request.onsuccess = () => {
        this.db = request.result;
        console.log('✅ IndexedDB 初始化成功');
        resolve();
      };

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        const oldVersion = event.oldVersion;
        const upgradeTransaction = (event.target as IDBOpenDBRequest).transaction;

        // 版本1：创建任务数据存储
        if (oldVersion < 1) {
          if (!db.objectStoreNames.contains(STORE_NAME)) {
            const store = db.createObjectStore(STORE_NAME, { keyPath: 'id', autoIncrement: true });
            store.createIndex('projectId', 'projectId', { unique: false });
            store.createIndex('executionId', 'executionId', { unique: false });
            store.createIndex('taskId', 'taskId', { unique: false });
            store.createIndex('dataType', 'dataType', { unique: false });
            store.createIndex('timestamp', 'timestamp', { unique: false });
            store.createIndex('status', 'status', { unique: false });
          }
        }

        // 🔥 CACHE-P0-3: 版本2：创建执行上下文存储
        if (oldVersion < 2) {
          if (!db.objectStoreNames.contains(EXECUTION_STORE)) {
            const execStore = db.createObjectStore(EXECUTION_STORE, { keyPath: 'id', autoIncrement: true });
            execStore.createIndex('projectId', 'projectId', { unique: false });
            execStore.createIndex('executionId', 'executionId', { unique: true }); // 🔥 唯一索引
            execStore.createIndex('timestamp', 'timestamp', { unique: false });
            console.log('✅ [IndexedDB] 执行上下文存储已创建');
          }
        }

        // 🔥 CACHE-P0-2: 版本3：添加复合索引优化查询性能
        if (oldVersion < 3) {
          const transaction = (event.target as IDBOpenDBRequest).transaction;
          if (transaction) {
            const store = transaction.objectStore(STORE_NAME);
            
            if (!store.indexNames.contains('projectId_executionId')) {
              store.createIndex('projectId_executionId', ['projectId', 'executionId'], { unique: false });
            }
            
            if (!store.indexNames.contains('task_composite')) {
              store.createIndex('task_composite', ['projectId', 'executionId', 'taskId', 'dataType'], { unique: false });
            }
          }
        }

        // 🔥 版本4：新增后台任务持久化存储
        if (oldVersion < 4) {
          if (!db.objectStoreNames.contains(BG_TASK_STORE)) {
            const bgStore = db.createObjectStore(BG_TASK_STORE, { keyPath: 'id' });
            bgStore.createIndex('type', 'type', { unique: false });
            bgStore.createIndex('status', 'status', { unique: false });
            bgStore.createIndex('startTime', 'startTime', { unique: false });
          }
        }

        // 🔥 版本5：新增UI状态持久化存储（key-value）
        if (oldVersion < 5) {
          if (!db.objectStoreNames.contains(UI_STATE_STORE)) {
            db.createObjectStore(UI_STATE_STORE, { keyPath: 'key' });
          }
        }

        // 版本6：旧指纹引擎结果曾把完整 fingerprints_raw 和整批结果重复写入 UI 状态。
        // 这些是可恢复的页面缓存，不是业务数据；升级时清掉，避免浏览器恢复页面时直接加载巨型快照崩溃。
        if (oldVersion < 6 && db.objectStoreNames.contains(UI_STATE_STORE) && upgradeTransaction) {
          const uiStore = upgradeTransaction.objectStore(UI_STATE_STORE);
          uiStore.delete('fp_engine_results');
          uiStore.delete('fp_engine_cached_results');
          uiStore.delete('fp_engine_active_job');
          uiStore.delete('fp_engine_active_tasks');
        }
      };
    });

    return this.initPromise;
  }

  /**
   * 确保数据库已初始化
   */
  private async ensureInit(): Promise<void> {
    if (!this.db) {
      await this.init();
    }
  }

  /**
   * 🔥 CACHE-P0-2: 保存任务数据（使用复合索引优化查询）
   */
  async saveTaskData(taskData: Omit<TaskData, 'timestamp' | 'lastUpdated'>): Promise<void> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);

      const data: TaskData = {
        ...taskData,
        timestamp: Date.now(),
        lastUpdated: Date.now(),
      };

      // 🔥 使用复合索引 [projectId, executionId, taskId, dataType] 直接查询
      const index = store.index('task_composite');
      const getRequest = index.get([
        taskData.projectId,
        taskData.executionId,
        taskData.taskId || 'default',
        taskData.dataType
      ]);

      getRequest.onsuccess = () => {
        const existing = getRequest.result;

        if (existing) {
          // 更新现有数据（合并数据）
          const existingData = existing.data || [];
          const newData = taskData.data || [];
          const mergedData = this.mergeData(existingData, newData, taskData.dataType);
          
          const updateData: TaskData = {
            ...existing,
            data: mergedData,
            status: taskData.status,
            lastUpdated: Date.now(),
          };

          const updateRequest = store.put(updateData);
          updateRequest.onsuccess = () => {
            resolve();
          };
          updateRequest.onerror = () => {
            console.error('❌ 更新任务数据失败:', updateRequest.error);
            reject(updateRequest.error);
          };
        } else {
          // 添加新数据
          const addRequest = store.add(data);
          addRequest.onsuccess = () => {
            resolve();
          };
          addRequest.onerror = () => {
            console.error('❌ 保存任务数据失败:', addRequest.error);
            reject(addRequest.error);
          };
        }
      };

      getRequest.onerror = () => {
        console.error('❌ 查询任务数据失败:', getRequest.error);
        reject(getRequest.error);
      };
    });
  }

  /**
   * 合并数据（去重）
   */
  private mergeData(oldData: any[], newData: any[], dataType: string): any[] {
    const seen = new Set<string>();
    const result: any[] = [];

    // 定义去重键函数
    const getKey = (item: any): string => {
      switch (dataType) {
        case 'file_leak_result':
          return item.full_url || item.url || item.value || JSON.stringify(item);
        case 'fingerprint_result':
          const target = item.url || item.target || (item.ip && item.port ? `${item.ip}:${item.port}` : item.value);
          const fingerprint = item.fingerprints || item.fingerprint || item.service || '';
          return `${target}-${JSON.stringify(fingerprint)}`;
        case 'vulnerability_result':
          return `${item.url || item.target}-${item.name || item.vulnerability_name}`;
        default:
          return item.url || item.value || item.subdomain || `${item.ip}:${item.port}` || JSON.stringify(item);
      }
    };

    // 先添加新数据
    [...newData, ...oldData].forEach((item) => {
      const key = getKey(item);
      if (!seen.has(key)) {
        seen.add(key);
        result.push(item);
      }
    });

    return result;
  }

  /**
   * 获取项目的所有任务数据
   */
  async getProjectTasks(projectId: string | number): Promise<TaskData[]> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      const index = store.index('projectId');
      const request = index.getAll(projectId);

      request.onsuccess = () => {
        resolve(request.result || []);
      };

      request.onerror = () => {
        console.error('❌ 获取项目任务数据失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 🔥 CACHE-P0-2: 获取特定执行的任务数据（使用复合索引优化）
   */
  async getExecutionTasks(projectId: string | number, executionId: string): Promise<TaskData[]> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      
      // 🔥 使用复合索引 [projectId, executionId] 直接查询，避免cursor遍历
      const index = store.index('projectId_executionId');
      const request = index.getAll([projectId, executionId]);

      request.onsuccess = () => {
        resolve(request.result || []);
      };

      request.onerror = () => {
        console.error('❌ 获取执行任务数据失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 🔥 CACHE-P0-2: 获取特定任务的数据（使用复合索引优化）
   */
  async getTaskData(
    projectId: string | number,
    executionId: string,
    taskId: string,
    dataType: string
  ): Promise<TaskData | null> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      
      // 🔥 使用复合索引 [projectId, executionId, taskId, dataType] 直接查询
      const index = store.index('task_composite');
      const request = index.get([projectId, executionId, taskId, dataType]);

      request.onsuccess = () => {
        resolve(request.result || null);
      };

      request.onerror = () => {
        console.error('❌ 获取任务数据失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 删除项目的所有任务数据
   */
  async deleteProjectTasks(projectId: string | number): Promise<void> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const index = store.index('projectId');
      const request = index.openCursor(IDBKeyRange.only(projectId));

      request.onsuccess = (event) => {
        const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result;
        if (cursor) {
          cursor.delete();
          cursor.continue();
        } else {
          console.log('✅ 项目任务数据已删除:', projectId);
          resolve();
        }
      };

      request.onerror = () => {
        console.error('❌ 删除项目任务数据失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 更新任务状态
   */
  async updateTaskStatus(
    projectId: string | number,
    executionId: string,
    taskId: string,
    status: 'running' | 'completed' | 'pending'
  ): Promise<void> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const index = store.index('projectId');
      const request = index.openCursor(IDBKeyRange.only(projectId));

      request.onsuccess = (event) => {
        const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result;
        if (cursor) {
          const value = cursor.value;
          if (value.executionId === executionId && value.taskId === taskId) {
            value.status = status;
            value.lastUpdated = Date.now();
            cursor.update(value);
          }
          cursor.continue();
        } else {
          resolve();
        }
      };

      request.onerror = () => {
        console.error('❌ 更新任务状态失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 从 IndexedDB 加载数据到内存
   */
  async loadDataPool(projectId: string | number): Promise<Record<string, any[]>> {
    const tasks = await this.getProjectTasks(projectId);
    const dataPool: Record<string, any[]> = {};

    tasks.forEach((task) => {
      if (!dataPool[task.dataType]) {
        dataPool[task.dataType] = [];
      }
      // 合并数据（去重）
      const existing = dataPool[task.dataType];
      dataPool[task.dataType] = this.mergeData(existing, task.data, task.dataType);
    });

    return dataPool;
  }

  /**
   * 🔥 CACHE-P0-3: 保存执行上下文
   */
  async saveExecutionContext(
    projectId: string | number,
    executionId: string,
    context: any
  ): Promise<void> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([EXECUTION_STORE], 'readwrite');
      const store = transaction.objectStore(EXECUTION_STORE);
      const index = store.index('executionId');

      // 先查询是否存在
      const getRequest = index.get(executionId);

      getRequest.onsuccess = () => {
        const existing = getRequest.result;

        const data: any = {
          projectId,
          executionId,
          context,
          timestamp: Date.now(),
        };

        let saveRequest: IDBRequest;
        if (existing) {
          // 更新现有记录
          data.id = existing.id;
          saveRequest = store.put(data);
        } else {
          // 添加新记录
          saveRequest = store.add(data);
        }

        saveRequest.onsuccess = () => {
          resolve();
        };

        saveRequest.onerror = () => {
          console.error('❌ [IndexedDB] 保存执行上下文失败:', saveRequest.error);
          reject(saveRequest.error);
        };
      };

      getRequest.onerror = () => {
        console.error('❌ [IndexedDB] 查询执行上下文失败:', getRequest.error);
        reject(getRequest.error);
      };
    });
  }

  /**
   * 🔥 CACHE-P0-3: 加载执行上下文
   */
  async loadExecutionContext(
    projectId: string | number,
    executionId: string
  ): Promise<any | null> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([EXECUTION_STORE], 'readonly');
      const store = transaction.objectStore(EXECUTION_STORE);
      const index = store.index('executionId');

      // 🔥 使用唯一索引直接查询
      const request = index.get(executionId);

      request.onsuccess = () => {
        const result = request.result;
        if (result && result.projectId === projectId) {
          resolve(result.context);
        } else {
          resolve(null);
        }
      };

      request.onerror = () => {
        console.error('❌ [IndexedDB] 加载执行上下文失败:', request.error);
        reject(request.error);
      };
    });
  }

  /**
   * 🔥 CACHE-P0-3: 删除执行上下文
   */
  async deleteExecutionContext(executionId: string): Promise<void> {
    await this.ensureInit();

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([EXECUTION_STORE], 'readwrite');
      const store = transaction.objectStore(EXECUTION_STORE);
      const index = store.index('executionId');

      const getRequest = index.getKey(executionId);

      getRequest.onsuccess = () => {
        const key = getRequest.result;
        if (key) {
          const deleteRequest = store.delete(key);
          deleteRequest.onsuccess = () => {
            console.log('✅ [IndexedDB] 执行上下文已删除:', executionId);
            resolve();
          };
          deleteRequest.onerror = () => {
            console.error('❌ [IndexedDB] 删除执行上下文失败:', deleteRequest.error);
            reject(deleteRequest.error);
          };
        } else {
          resolve();
        }
      };

      getRequest.onerror = () => {
        console.error('❌ [IndexedDB] 查询执行上下文失败:', getRequest.error);
        reject(getRequest.error);
      };
    });
  }

  /**
   * 🔥 CACHE-P1-3: 清理过期数据（保留最近7天）
   */
  async cleanupOldData(daysToKeep: number = 7): Promise<void> {
    await this.ensureInit();

    const cutoffTime = Date.now() - (daysToKeep * 24 * 60 * 60 * 1000);

    return new Promise((resolve, reject) => {
      if (!this.db) {
        reject(new Error('数据库未初始化'));
        return;
      }

      const transaction = this.db.transaction([STORE_NAME, EXECUTION_STORE], 'readwrite');

      // 清理任务数据
      const taskStore = transaction.objectStore(STORE_NAME);
      const taskIndex = taskStore.index('timestamp');
      const taskRequest = taskIndex.openCursor(IDBKeyRange.upperBound(cutoffTime));

      let taskDeleteCount = 0;
      taskRequest.onsuccess = (event) => {
        const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result;
        if (cursor) {
          cursor.delete();
          taskDeleteCount++;
          cursor.continue();
        }
      };

      // 清理执行上下文
      const execStore = transaction.objectStore(EXECUTION_STORE);
      const execIndex = execStore.index('timestamp');
      const execRequest = execIndex.openCursor(IDBKeyRange.upperBound(cutoffTime));

      let execDeleteCount = 0;
      execRequest.onsuccess = (event) => {
        const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result;
        if (cursor) {
          cursor.delete();
          execDeleteCount++;
          cursor.continue();
        }
      };

      transaction.oncomplete = () => {
        console.log(`✅ [IndexedDB] 过期数据已清理: ${taskDeleteCount}个任务, ${execDeleteCount}个执行上下文`);
        resolve();
      };

      transaction.onerror = () => {
        console.error('❌ [IndexedDB] 清理过期数据失败:', transaction.error);
        reject(transaction.error);
      };
    });
  }

  /**
   * 🔥 保存后台任务列表（批量写入IndexedDB）
   */
  async saveBackgroundTasks(tasks: any[]): Promise<void> {
    await this.ensureInit();
    if (!this.db) return;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([BG_TASK_STORE], 'readwrite');
      const store = tx.objectStore(BG_TASK_STORE);
      // 先清空再批量写入
      store.clear();
      tasks.forEach(task => store.put(task));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /**
   * 🔥 加载后台任务列表（从IndexedDB读取）
   */
  async loadBackgroundTasks(): Promise<any[]> {
    await this.ensureInit();
    if (!this.db) return [];

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([BG_TASK_STORE], 'readonly');
      const req = tx.objectStore(BG_TASK_STORE).getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * 🔥 保存/更新单个后台任务（put覆盖写入）
   */
  async saveBackgroundTask(task: any): Promise<void> {
    await this.ensureInit();
    if (!this.db) return;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([BG_TASK_STORE], 'readwrite');
      const req = tx.objectStore(BG_TASK_STORE).put(task);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * 🔥 删除单个后台任务
   */
  async deleteBackgroundTask(taskId: string): Promise<void> {
    await this.ensureInit();
    if (!this.db) return;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([BG_TASK_STORE], 'readwrite');
      const req = tx.objectStore(BG_TASK_STORE).delete(taskId);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * 🔥 保存UI状态（key-value存储）
   */
  async setUIState(key: string, value: any): Promise<void> {
    await this.ensureInit();
    if (!this.db) return;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([UI_STATE_STORE], 'readwrite');
      const req = tx.objectStore(UI_STATE_STORE).put({ key, value, updatedAt: Date.now() });
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * 🔥 读取UI状态
   */
  async getUIState<T = any>(key: string): Promise<T | null> {
    await this.ensureInit();
    if (!this.db) return null;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([UI_STATE_STORE], 'readonly');
      const req = tx.objectStore(UI_STATE_STORE).get(key);
      req.onsuccess = () => {
        const result = req.result;
        resolve(result ? result.value : null);
      };
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * 🔥 删除UI状态
   */
  async deleteUIState(key: string): Promise<void> {
    await this.ensureInit();
    if (!this.db) return;

    return new Promise((resolve, reject) => {
      const tx = this.db!.transaction([UI_STATE_STORE], 'readwrite');
      const req = tx.objectStore(UI_STATE_STORE).delete(key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }
}

// 导出单例
export const indexedDBManager = new IndexedDBManager();
