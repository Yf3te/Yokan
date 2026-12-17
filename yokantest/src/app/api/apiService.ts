import axios from "axios";
import { getApiBaseUrl } from "@/utils/apiConfig";
import { frontendConsole } from "@/utils/frontendDebug";
import { consumeSSEJsonStream } from "@/utils/sseStream";

const console = frontendConsole;

const getBrowserStorage = () => {
  if (typeof window === "undefined") return undefined;
  const storage = window.localStorage;
  if (
    !storage ||
    typeof storage.getItem !== "function" ||
    typeof storage.setItem !== "function" ||
    typeof storage.removeItem !== "function"
  ) {
    return undefined;
  }
  return storage;
};

const getStoredToken = () => getBrowserStorage()?.getItem("token") || "";

const clearStoredAuth = () => {
  const storage = getBrowserStorage();
  storage?.removeItem("token");
  storage?.removeItem("yokan_user_info");
  if (typeof document !== "undefined") {
    document.cookie = "token=; path=/; max-age=0";
  }
};

interface FingerprintScanOptions {
  captureScreenshot?: boolean;
}

const shouldCaptureFingerprintScreenshot = (options?: FingerprintScanOptions) =>
  options?.captureScreenshot === true;

// 🔥 统一的401错误处理函数
const handle401Error = () => {
  console.error("[Auth] Token过期或无效，清除认证信息并跳转登录页");

  if (typeof window !== "undefined") {
    // 清除所有认证信息并跳转到登录页
    clearStoredAuth();
    window.location.href = "/login";
  }
};

// 🔥 统一的fetch包装器 - 自动处理401错误和token
export const authFetch = async (
  url: string,
  options: RequestInit = {},
): Promise<Response> => {
  const token = getStoredToken();

  // 合并headers
  const headers: HeadersInit = {
    ...options.headers,
  };

  // 添加Authorization头
  if (token) {
    (headers as Record<string, string>)["Authorization"] = `Bearer ${token}`;
  }

  // 如果没有Content-Type且不是FormData，添加默认的Content-Type
  if (
    !(options.body instanceof FormData) &&
    !(headers as Record<string, string>)["Content-Type"]
  ) {
    (headers as Record<string, string>)["Content-Type"] = "application/json";
  }

  const response = await fetch(url, {
    ...options,
    headers,
  });

  // 处理401错误
  if (response.status === 401) {
    handle401Error();
    throw new Error("Token过期，请重新登录");
  }

  return response;
};

// 🔥 带JSON解析的fetch包装器
export const authFetchJson = async <T = any>(
  url: string,
  options: RequestInit = {},
): Promise<T> => {
  const response = await authFetch(url, options);
  return response.json();
};

export interface SubsidiarySourceConfig {
  token?: string;
  cookie?: string;
  base_url?: string;
}

export interface SubsidiaryConfigPayload {
  tianyancha: {
    token?: string;
    base_url?: string;
  };
  aiqicha: {
    token?: string;
    base_url?: string;
  };
  fengbird: {
    token?: string;
    cookie?: string;
    base_url?: string;
  };
}

export interface SwaggerParam {
  name: string;
  in: string;
  type: string;
  required: boolean;
  example?: any;
}

export interface SwaggerEndpoint {
  id: number;
  collection_id: number;
  project_id?: number;
  path: string;
  method: string;
  summary: string;
  tested: boolean;
  remark: string;
  parameters: SwaggerParam[];
  last_status: number;
  last_latency_ms: number;
  last_response_length: number;
  full_url: string;
  updated_at?: string;
  last_request_payload?: string;
  last_response_preview?: string;
  leak_info?: string;
}

export interface SwaggerCollection {
  id: number;
  project_id?: number;
  title: string;
  source_url: string;
  base_url: string;
  version: string;
  total_endpoints: number;
  created_at?: string;
  updated_at?: string;
}

export interface SwaggerTestResult {
  endpoint_id: number;
  path: string;
  method: string;
  status: number;
  latency_ms: number;
  response_length: number;
  remark?: string;
  error?: string;
}

// 🔥 使用动态API配置工具获取API基础URL
const API_BASE_URL = getApiBaseUrl();

console.log("📡 API基础URL:", API_BASE_URL);
console.log(
  "🌐 当前访问方式:",
  typeof window !== "undefined" ? window.location.href : "Server Side",
);

// 创建axios实例
const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 60000, // 默认请求超时时间（60秒）
  withCredentials: false, // 跨域请求不携带Cookie
});

// 创建专门用于长时间操作的axios实例
const longTimeoutApiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  // 🔥 24 小时上限。原为 0（永不超时），与下方 executeTool 注释里的"24小时"本意一致，
  // 但 0 意味着一旦连接挂死（端口不通/网络中断）请求永远不会返回，页面会无限转圈。
  // 改为显式的 24h，既能覆盖指纹导入、子域名收集、文件泄露等长时间任务，又保证最终会失败。
  timeout: 24 * 60 * 60 * 1000,
  withCredentials: false,
});

// 🔥 创建专门用于指纹扫描的axios实例（带超时和重试）
const fingerprintScanClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 300000, // 🔥 5分钟超时（指纹扫描）
  withCredentials: false,
});

// 创建专门用于超长时间操作的axios实例（如全端口扫描）
const ultraLongTimeoutApiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 1800000, // 超长时间操作超时时间（1800秒/30分钟）适用于全端口扫描
  withCredentials: false,
});

// 🔥 为指纹扫描客户端添加请求拦截器
fingerprintScanClient.interceptors.request.use(
  (config) => {
    const token = getStoredToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  },
);

// 🔥 为指纹扫描客户端添加响应拦截器（带重试逻辑）
fingerprintScanClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config;

    // 处理401错误
    if (error.response && error.response.status === 401) {
      handle401Error();
      return Promise.reject(error);
    }

    // 🔥 如果是超时错误且未重试过，自动重试一次（延长超时时间）
    if (error.code === "ECONNABORTED" && !config._retry) {
      console.warn(
        "⚠️ [Fingerprint] 扫描超时，自动重试（延长超时时间到10分钟）",
      );
      config._retry = true;
      config.timeout = 600000; // 重试时延长到10分钟
      return fingerprintScanClient.request(config);
    }

    // 🔥 网络错误提示
    if (error.code === "ERR_NETWORK") {
      console.error("❌ [Fingerprint] 网络连接失败，请检查后端服务");
    }

    return Promise.reject(error);
  },
);

// 请求拦截器 - 添加认证令牌
apiClient.interceptors.request.use(
  (config) => {
    // 从localStorage获取令牌
    const token = getStoredToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  },
);

// 为长超时客户端添加相同的请求拦截器
longTimeoutApiClient.interceptors.request.use(
  (config) => {
    const token = getStoredToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  },
);

// 为超长超时客户端添加相同的请求拦截器
ultraLongTimeoutApiClient.interceptors.request.use(
  (config) => {
    const token = getStoredToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  },
);

// 响应拦截器 - 处理错误和401未授权
apiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  (error) => {
    // 处理401错误 - 未授权
    if (error.response && error.response.status === 401) {
      handle401Error();
    }

    // 处理403错误 - 禁止访问
    if (error.response && error.response.status === 403) {
      console.error("[API] 403禁止访问");
    }

    return Promise.reject(error);
  },
);

// 为长超时客户端添加相同的响应拦截器
longTimeoutApiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  (error) => {
    // 处理401错误
    if (error.response && error.response.status === 401) {
      handle401Error();
    }
    return Promise.reject(error);
  },
);

// 为超长超时客户端添加相同的响应拦截器
ultraLongTimeoutApiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  (error) => {
    // 处理401错误
    if (error.response && error.response.status === 401) {
      handle401Error();
    }
    return Promise.reject(error);
  },
);

// API服务
const apiService = {
  // 认证相关API
  auth: {
    login: async (data: { username: string; password: string }) => {
      try {
        console.log("用户登录请求数据:", data);
        const response = await apiClient.post("/auth/login", data);
        console.log("用户登录响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("用户登录失败:", error);
        throw error;
      }
    },
    register: async (data: {
      username: string;
      password: string;
      email?: string;
    }) => {
      try {
        console.log("用户注册请求数据:", data);
        const response = await apiClient.post("/auth/register", data);
        console.log("用户注册响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("用户注册失败:", error);
        throw error;
      }
    },
    logout: async () => {
      try {
        console.log("用户登出请求");
        // 清除本地存储的token
        getBrowserStorage()?.removeItem("token");
        return { data: { success: true, message: "登出成功" } };
      } catch (error) {
        console.error("用户登出失败:", error);
        throw error;
      }
    },
  },

  // 健康检查
  healthCheck: async () => {
    console.log("🏥 [HEALTH] 开始健康检查...");
    try {
      const response = await apiClient.get("/health");
      console.log("✅ [HEALTH] 健康检查成功:", response.data);
      return response.data;
    } catch (error: any) {
      console.error("❌ [HEALTH] 健康检查失败:", error);
      throw error;
    }
  },

  // 项目管理
  projects: {
    // 获取所有项目
    getAll: async () => {
      try {
        const response = await apiClient.get("/projects");
        console.log("获取项目列表响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目列表失败:", error);
        throw error;
      }
    },
    // 获取单个项目
    get: async (id: string) => {
      try {
        const response = await apiClient.get(`/projects/${id}`);
        console.log("获取单个项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取单个项目失败:", error);
        throw error;
      }
    },
    // 创建项目
    create: async (data: { name: string; description: string }) => {
      try {
        console.log("创建项目请求数据:", data);
        const response = await apiClient.post("/projects", data);
        console.log("创建项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("创建项目失败:", error);
        throw error;
      }
    },
    // 更新项目
    update: async (
      id: number,
      data: { name: string; description: string; status?: string },
    ) => {
      try {
        console.log("更新项目请求数据:", id, data);
        const response = await apiClient.put(`/projects/${id}`, data);
        console.log("更新项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("更新项目失败:", error);
        throw error;
      }
    },
    // 删除项目
    delete: async (id: number) => {
      try {
        console.log("删除项目请求:", id);
        const response = await apiClient.delete(`/projects/${id}`);
        console.log("删除项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("删除项目失败:", error);
        throw error;
      }
    },
    // 验证资产
    validateAssets: async (data: any) => {
      const response = await apiClient.post("/projects/validate-assets", data);
      return response.data;
    },
    // 导入资产
    importAssets: async (data: any) => {
      const response = await apiClient.post("/projects/import-assets", data);
      return response.data;
    },

    // 项目控制相关API - 使用真实后端API
    getTasks: async (projectId: string) => {
      try {
        console.log("获取项目任务列表:", projectId);
        const response = await apiClient.get(
          `/projects/${projectId}/info-gathering/tasks`,
        );
        console.log("获取项目任务响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目任务失败:", error);
        return {
          data: { success: false, message: "获取项目任务失败", data: [] },
        };
      }
    },
    getStats: async (projectId: string) => {
      try {
        console.log("获取项目统计数据:", projectId);
        // 使用项目汇总API
        const response = await apiClient.get(`/projects/${projectId}/summary`);
        console.log("项目统计响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目统计失败:", error);
        // 返回符合ProjectStats接口的模拟数据
        const mockStats = {
          total_tasks: 0,
          completed_tasks: 0,
          running_tasks: 0,
          failed_tasks: 0,
          total_assets: 0,
          success_rate: 0,
          average_task_time: 0,
        };
        return {
          data: {
            success: false,
            message: "获取项目统计失败",
            data: mockStats,
          },
        };
      }
    },
    getProgress: async (projectId: string) => {
      try {
        console.log("获取项目进度:", projectId);
        const response = await apiClient.get(`/projects/${projectId}/progress`);
        console.log("项目进度响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目进度失败:", error);
        return {
          data: { success: false, message: "获取项目进度失败", data: null },
        };
      }
    },
    pause: async (projectId: string) => {
      try {
        console.log("暂停项目:", projectId);
        const response = await apiClient.post(`/projects/${projectId}/pause`);
        console.log("暂停项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("暂停项目失败:", error);
        return { data: { success: false, message: "暂停项目失败" } };
      }
    },
    resume: async (projectId: string) => {
      try {
        console.log("恢复项目:", projectId);
        const response = await apiClient.post(`/projects/${projectId}/resume`);
        console.log("恢复项目响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("恢复项目失败:", error);
        return { data: { success: false, message: "恢复项目失败" } };
      }
    },
    getAssets: async (projectId: string) => {
      try {
        console.log("获取项目资产:", projectId);
        const response = await apiClient.get(`/projects/${projectId}/assets`);
        console.log("项目资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目资产失败:", error);
        return {
          data: { success: false, message: "获取项目资产失败", data: [] },
        };
      }
    },
    getVulnerabilities: async (projectId: string) => {
      try {
        console.log("获取项目漏洞:", projectId);
        const response = await apiClient.get(
          `/projects/${projectId}/vulnerabilities`,
        );
        console.log("项目漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目漏洞失败:", error);
        return {
          data: { success: false, message: "获取项目漏洞失败", data: [] },
        };
      }
    },
    getSettlement: async (
      projectId: string,
      options?: {
        executionId?: string;
        taskId?: string;
        dataType?: string;
        summaryOnly?: boolean;
      },
    ) => {
      try {
        console.log("获取项目结算:", projectId, options);
        // 🔥 使用 longTimeoutApiClient（无超时限制），因为结算数据可能很大
        const params: any = {};
        if (options?.executionId) params.execution_id = options.executionId;
        if (options?.taskId) params.task_id = options.taskId;
        if (options?.dataType) params.data_type = options.dataType;
        if (options?.summaryOnly) params.summary_only = 1;

        const response = await longTimeoutApiClient.get(
          `/projects/${projectId}/settlement`,
          {
            params,
            timeout: 300000, // 5分钟超时（结算数据可能很大）
          },
        );
        console.log("项目结算响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("获取项目结算失败:", error);
        // 🔥 统一返回结构：{ success, message, data }
        const isTimeout =
          error.code === "ECONNABORTED" || error.message?.includes("timeout");
        const status = error?.response?.status;
        const statusText = error?.response?.statusText;
        const detail = status
          ? ` (HTTP ${status}${statusText ? ` ${statusText}` : ""})`
          : "";

        if (isTimeout) {
          return {
            success: false,
            message: `获取项目结算超时，数据量较大，请稍后重试${detail}`,
            data: null,
          };
        }

        return {
          success: false,
          message: `获取项目结算失败${detail}`,
          data: null,
        };
      }
    },
    getSettlementAssetLineageSummary: async (
      projectId: string,
      options?: { executionId?: string },
    ) => {
      try {
        const params: any = {};
        if (options?.executionId) params.execution_id = options.executionId;
        const response = await longTimeoutApiClient.get(
          `/projects/${projectId}/settlement/asset-lineage/summary`,
          {
            params,
            timeout: 300000,
          },
        );
        return response.data;
      } catch (error: any) {
        console.error("获取资产链路概要失败:", error);
        return {
          success: false,
          message: error?.message || "获取资产链路概要失败",
          data: null,
        };
      }
    },
    getSettlementAssetLineageRows: async (
      projectId: string,
      options?: { executionId?: string; page?: number; pageSize?: number },
    ) => {
      try {
        const params: any = {};
        if (options?.executionId) params.execution_id = options.executionId;
        if (options?.page) params.page = options.page;
        if (options?.pageSize) params.page_size = options.pageSize;
        const response = await longTimeoutApiClient.get(
          `/projects/${projectId}/settlement/asset-lineage/rows`,
          {
            params,
            timeout: 300000,
          },
        );
        return response.data;
      } catch (error: any) {
        console.error("获取资产链路明细失败:", error);
        return {
          success: false,
          message: error?.message || "获取资产链路明细失败",
          data: null,
        };
      }
    },
    // 获取项目目标
    getTargets: async (projectId: string) => {
      try {
        console.log("获取项目目标:", projectId);
        const response = await apiClient.get(`/projects/${projectId}/targets`);
        console.log("项目目标响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目目标失败:", error);
        return {
          data: { success: false, message: "获取项目目标失败", data: [] },
        };
      }
    },

    // 这些API在后端可能未实现，保留模拟数据但标注状态
    startTask: async (projectId: string, taskId: string) => {
      console.warn("projects.startTask() 功能开发中，可能需要使用信息收集API");
      return { data: { success: false, message: "请使用信息收集相关API" } };
    },
    pauseTask: async (projectId: string, taskId: string) => {
      console.warn("projects.pauseTask() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    resumeTask: async (projectId: string, taskId: string) => {
      console.warn("projects.resumeTask() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    stopTask: async (projectId: string, taskId: string) => {
      console.warn("projects.stopTask() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    cancelTask: async (projectId: string, taskId: string) => {
      console.warn("projects.cancelTask() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    deleteTask: async (projectId: string, taskId: string) => {
      console.warn("projects.deleteTask() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    stopAllTasks: async (projectId: string) => {
      console.warn("projects.stopAllTasks() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    restartFailedTasks: async (projectId: string) => {
      console.warn("projects.restartFailedTasks() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    exportResults: async (projectId: string) => {
      console.warn("projects.exportResults() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    updateConfig: async (projectId: string, config: any) => {
      console.warn("projects.updateConfig() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
  },

  // 利用链管理相关
  exploitChains: {
    getAll: async () => {
      try {
        const response = await apiClient.get("/exploit-chains");
        return response.data;
      } catch (error) {
        console.error("获取利用链数据失败:", error);
        return { success: false, chains: [], message: "获取利用链数据失败" };
      }
    },
    create: async (data: any) => {
      try {
        console.log("API调用: 创建利用链", data);
        const response = await apiClient.post("/exploit-chains", data);
        console.log("API响应状态:", response.status);
        console.log("API响应数据:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("创建利用链失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        // 返回更详细的错误信息
        const errorMessage =
          error.response?.data?.message || error.message || "创建利用链失败";
        return { success: false, message: errorMessage };
      }
    },
    update: async (id: string, data: any) => {
      try {
        console.log(`🔄 API调用: 更新利用链 ID=${id}`, data);
        if (!id) {
          console.error("❌ 更新利用链失败: 缺少ID");
          return { success: false, message: "更新利用链失败: 缺少ID" };
        }

        // 🔧 数据验证和清理
        const updateData = {
          name: (data.name || "").trim(),
          description: (data.description || "").trim(),
          enabled: data.enabled !== undefined ? data.enabled : true,
        };

        // 📋 验证必填字段
        if (!updateData.name) {
          console.error("❌ 更新利用链失败: 名称不能为空", data);
          return { success: false, message: "利用链名称不能为空" };
        }

        console.log("📤 发送到后端的清理后数据:", updateData);
        console.log("📊 数据字段详情:", {
          name: `"${updateData.name}" (长度: ${updateData.name.length})`,
          description: `"${updateData.description}" (长度: ${updateData.description.length})`,
          enabled: updateData.enabled,
        });

        const response = await apiClient.put(
          `/exploit-chains/${id}`,
          updateData,
        );
        console.log("✅ API响应状态:", response.status);
        console.log("📝 API响应数据:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 更新利用链失败:", error);
        console.error("🔍 错误详情:", error.response?.data);
        console.error("🔢 错误状态:", error.response?.status);

        // 返回更详细的错误信息
        const errorMessage =
          error.response?.data?.message || error.message || "更新利用链失败";
        return { success: false, message: errorMessage };
      }
    },
    delete: async (id: string) => {
      try {
        console.log(`API调用: 删除利用链 ID=${id}`);
        const response = await apiClient.delete(`/exploit-chains/${id}`);
        console.log("API响应:", response);
        return response.data;
      } catch (error: any) {
        console.error("删除利用链失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        const errorMessage =
          error.response?.data?.message || error.message || "删除利用链失败";
        return { success: false, message: errorMessage };
      }
    },
    addStep: async (chainId: string, stepData: any) => {
      try {
        console.log(`API调用: 添加步骤到利用链 ID=${chainId}`, stepData);

        // 验证chainId
        if (!chainId) {
          console.error("添加步骤失败: chainId为空");
          return { success: false, message: "利用链ID不能为空" };
        }

        const response = await apiClient.post(
          `/exploit-chains/${chainId}/steps`,
          stepData,
        );
        console.log("API响应状态:", response.status);
        console.log("API响应数据:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("添加步骤失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        // 返回更详细的错误信息
        const errorMessage =
          error.response?.data?.message || error.message || "添加步骤失败";
        return { success: false, message: errorMessage };
      }
    },
    updateStep: async (chainId: string, stepId: string, stepData: any) => {
      try {
        console.log(
          `API调用: 更新步骤 chainId=${chainId}, stepId=${stepId}`,
          stepData,
        );
        const response = await apiClient.put(
          `/exploit-chains/${chainId}/steps/${stepId}`,
          stepData,
        );
        console.log("API响应:", response);
        return response.data;
      } catch (error: any) {
        console.error("更新步骤失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        const errorMessage =
          error.response?.data?.message || error.message || "更新步骤失败";
        return { success: false, message: errorMessage };
      }
    },
    deleteStep: async (chainId: string, stepId: string) => {
      try {
        console.log(`API调用: 删除步骤 chainId=${chainId}, stepId=${stepId}`);
        const response = await apiClient.delete(
          `/exploit-chains/${chainId}/steps/${stepId}`,
        );
        console.log("API响应:", response);
        return response.data;
      } catch (error: any) {
        console.error("删除步骤失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        const errorMessage =
          error.response?.data?.message || error.message || "删除步骤失败";
        return { success: false, message: errorMessage };
      }
    },

    execute: async (chainId: string, options: any = {}) => {
      try {
        console.log(`API调用: 执行利用链 ID=${chainId}`, options);
        const response = await apiClient.post(
          `/exploit-chains/${chainId}/execute`,
          options,
        );
        console.log("API响应:", response);
        return response.data;
      } catch (error) {
        console.error("执行利用链失败:", error);
        return { success: false, message: "执行利用链失败" };
      }
    },
    updateStepOrder: async (
      chainId: string,
      stepOrders: { id: string; order: number }[],
    ) => {
      try {
        console.log(`API调用: 更新步骤顺序 chainId=${chainId}`, stepOrders);
        const response = await apiClient.put(
          `/exploit-chains/${chainId}/steps/order`,
          { stepOrders },
        );
        console.log("API响应:", response);
        return response.data;
      } catch (error: any) {
        console.error("更新步骤顺序失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);

        // 返回更详细的错误信息
        const errorMessage =
          error.response?.data?.message || error.message || "更新步骤顺序失败";
        return { success: false, message: errorMessage };
      }
    },
    // 数据备份相关
    backup: {
      export: async () => {
        try {
          console.log("API调用: 导出备份数据");
          const response = await apiClient.get("/exploit-chains/backup");
          console.log("API响应:", response);
          return response.data;
        } catch (error: any) {
          console.error("导出备份数据失败:", error);
          const errorMessage =
            error.response?.data?.message ||
            error.message ||
            "导出备份数据失败";
          return { success: false, message: errorMessage };
        }
      },
      import: async (backupData: any, replace = false) => {
        try {
          console.log("API调用: 导入备份数据", {
            dataCount: backupData.data?.length,
            replace,
          });
          const response = await apiClient.post("/exploit-chains/backup", {
            backup: { data: backupData.data, replace },
          });
          console.log("API响应:", response);
          return response.data;
        } catch (error: any) {
          console.error("导入备份数据失败:", error);
          const errorMessage =
            error.response?.data?.message ||
            error.message ||
            "导入备份数据失败";
          return { success: false, message: errorMessage };
        }
      },
      clear: async () => {
        try {
          console.log("API调用: 清空所有数据");
          const response = await apiClient.delete("/exploit-chains/backup");
          console.log("API响应:", response);
          return response.data;
        } catch (error: any) {
          console.error("清空数据失败:", error);
          const errorMessage =
            error.response?.data?.message || error.message || "清空数据失败";
          return { success: false, message: errorMessage };
        }
      },
    },
  },

  // 攻击链管理相关 (新的模块化攻击链)
  attackChains: {
    getAll: async () => {
      try {
        const response = await apiClient.get("/attack-chains");
        return response.data;
      } catch (error) {
        console.error("获取攻击链数据失败:", error);
        return { success: false, chains: [], message: "获取攻击链数据失败" };
      }
    },
    get: async (id: string) => {
      try {
        const response = await apiClient.get(`/attack-chains/${id}`);
        return response.data;
      } catch (error) {
        console.error("获取攻击链失败:", error);
        return { success: false, message: "获取攻击链失败" };
      }
    },
    create: async (data: any) => {
      try {
        console.log(`🆕 API调用: 创建攻击链`, data);
        const response = await apiClient.post("/attack-chains", data);
        console.log("✅ API响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 创建攻击链失败:", error);
        const errorMessage =
          error.response?.data?.message || error.message || "创建攻击链失败";
        return { success: false, message: errorMessage };
      }
    },
    update: async (id: string, data: any) => {
      try {
        console.log(`🔄 API调用: 更新攻击链 ID=${id}`, data);
        const response = await apiClient.put(`/attack-chains/${id}`, data);
        console.log("✅ API响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 更新攻击链失败:", error);
        const errorMessage =
          error.response?.data?.message || error.message || "更新攻击链失败";
        return { success: false, message: errorMessage };
      }
    },
    delete: async (id: string) => {
      try {
        console.log(`🗑️ API调用: 删除攻击链 ID=${id}`);
        const response = await apiClient.delete(`/attack-chains/${id}`);
        console.log("✅ 删除攻击链响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 删除攻击链失败:", error);
        console.error("错误详情:", error.response?.data);
        console.error("错误状态:", error.response?.status);
        const errorMessage =
          error.response?.data?.message || error.message || "删除攻击链失败";
        return { success: false, message: errorMessage };
      }
    },
    execute: async (
      chainId: string,
      target: string,
      parameters: any = {},
      projectId?: number,
    ) => {
      try {
        console.log(`🚀 API调用: 执行攻击链 ID=${chainId}`, {
          target,
          parameters,
          projectId,
        });

        // 🔥 将 projectId 添加到 options 中，以便后端关联项目
        const options: any = {};
        if (projectId) {
          options.project_id = projectId;
        }

        // 🔥 攻击链执行使用长超时客户端（24小时），因为可能包含文件泄露等长时间任务
        const response = await longTimeoutApiClient.post(
          `/attack-chains/${chainId}/execute`,
          {
            target,
            parameters,
            options, // 🔥 传递 options 给后端
          },
        );
        console.log("✅ 攻击链执行响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 执行攻击链失败:", error);
        const errorMessage =
          error.response?.data?.message || error.message || "执行攻击链失败";
        return { success: false, message: errorMessage };
      }
    },
    getExecutionStatus: async (executionId: string) => {
      try {
        const response = await apiClient.get(`/executions/${executionId}`);
        return response.data;
      } catch (error: any) {
        console.error("获取执行状态失败:", error);
        return { success: false, message: "获取执行状态失败" };
      }
    },
    updateModuleStatus: async (
      chainId: string,
      moduleUpdates: Array<{ module_id: number; enabled: boolean }>,
    ) => {
      try {
        console.log(
          `🔄 API调用: 更新攻击链模块状态 ID=${chainId}`,
          moduleUpdates,
        );
        const response = await apiClient.put(
          `/attack-chains/${chainId}/modules/status`,
          {
            module_updates: moduleUpdates,
          },
        );
        console.log("✅ 模块状态更新响应:", response.data);
        return response.data;
      } catch (error: any) {
        console.error("❌ 更新模块状态失败:", error);
        const errorMessage =
          error.response?.data?.message || error.message || "更新模块状态失败";
        return { success: false, message: errorMessage };
      }
    },
  },

  // 工具管理相关
  tools: {
    getAll: async () => {
      const response = await apiClient.get("/tools");
      return response.data;
    },
    create: async (data: any) => {
      const response = await apiClient.post("/tools", data);
      return response.data;
    },

    // 导入外部工具
    importExternal: async (config: any) => {
      console.log("导入外部工具配置:", config);
      // 转换为后端API格式
      const toolData = {
        name: config.name,
        module: config.module,
        description: config.description,
        execution_type: config.execution_type,
        path: config.path,
        parameters: JSON.stringify(config.config), // 将配置序列化为JSON
        command: "", // 外部工具不需要command模板
        enabled: true,
      };

      const response = await apiClient.post("/tools", toolData);
      return response.data;
    },
    update: async (id: number, data: any) => {
      console.log(`调用更新工具API，ID: ${id}`, data);
      const response = await apiClient.put(`/tools/${id}`, data);
      return response.data;
    },
    delete: async (id: number) => {
      console.log(`🗑️ [API] 调用删除工具API，ID: ${id}`);
      try {
        const response = await apiClient.delete(`/tools/${id}`);
        console.log("✅ [API] 删除工具API响应成功:", response.data);
        console.log("✅ [API] 响应状态码:", response.status);
        return response.data;
      } catch (error: any) {
        console.error("❌ [API] 删除工具API调用失败:", error);
        console.error("❌ [API] 错误状态码:", error.response?.status);
        console.error("❌ [API] 错误响应数据:", error.response?.data);
        throw error;
      }
    },
    execute: async (id: number, options: any) => {
      console.log(`执行工具 ID: ${id}`, options);
      const response = await apiClient.post(`/tools/${id}/exec`, {
        tool_id: id,
        options: options,
      });
      return response.data;
    },

    // 新版工具执行API - 通过工具名称执行（支持多种环境）
    executeByName: async (toolName: string, parameters: any) => {
      console.log(`🔧 执行工具: ${toolName}`, parameters);
      // 检查是否需要使用超长超时客户端
      const isPortScan =
        toolName.includes("端口扫描") || toolName.includes("port");
      const isExternalTool =
        toolName.includes("subfinder") ||
        toolName.includes("nuclei") ||
        toolName.includes("nmap");
      const isICPQuery = toolName.includes("ICP") || toolName.includes("备案"); // ✅ ICP查询可能需要更长时间
      const isFileLeak =
        toolName.includes("文件泄露") ||
        toolName.includes("file leak") ||
        toolName.includes("FileLeak"); // ✅ 文件泄露扫描需要超长时间
      // 🔥 文件泄露使用 longTimeoutApiClient (24小时)，其他长时间任务使用 ultraLongTimeoutApiClient (30分钟)
      const needsLongTimeout =
        isPortScan || isExternalTool || isICPQuery || isFileLeak;
      const client = isFileLeak
        ? longTimeoutApiClient
        : needsLongTimeout
          ? ultraLongTimeoutApiClient
          : longTimeoutApiClient;

      console.log(
        `🔧 使用${isFileLeak ? "超长(24小时)" : needsLongTimeout ? "长(30分钟)" : "标准(24小时)"}超时客户端执行工具`,
      );
      const response = await client.post("/tools/execute", {
        tool_name: toolName,
        parameters: parameters,
      });
      console.log(`🔧 工具执行响应:`, response.data);
      return response.data;
    },

    // 外部工具调试专用：走后端轻量输出路径，避免 /tools/debug 大输出卡死页面
    executeExternalDebug: async (
      tool: { id?: number; name?: string },
      parameters: any,
    ) => {
      const response = await apiClient.post(
        "/tools/execute-external",
        {
          tool_id: tool.id,
          tool_name: tool.name,
          command: parameters.command,
          args: parameters.args,
          timeout: parameters.timeout,
          input: parameters.input,
          domains: parameters.domains,
          urls: parameters.urls,
          targets: parameters.targets,
          ips: parameters.ips,
          hosts: parameters.hosts,
          file_format: parameters.file_format,
          extract_column: parameters.extract_column,
          extract_regex: parameters.extract_regex,
          output_file_path: parameters.output_file_path,
          fast_output: true,
          output_limit: parameters.output_limit,
          _session_id: parameters._session_id,
        },
        {
          timeout: 300000,
        },
      );
      return response.data;
    },

    executeExternalDebugAsync: async (
      tool: { id?: number; name?: string },
      parameters: any,
    ) => {
      const response = await apiClient.post("/tools/execute-external/async", {
        tool_id: tool.id,
        tool_name: tool.name,
        command: parameters.command,
        args: parameters.args,
        timeout: parameters.timeout,
        input: parameters.input,
        domains: parameters.domains,
        urls: parameters.urls,
        targets: parameters.targets,
        ips: parameters.ips,
        hosts: parameters.hosts,
        file_format: parameters.file_format,
        extract_column: parameters.extract_column,
        extract_regex: parameters.extract_regex,
        output_file_path: parameters.output_file_path,
        fast_output: true,
        output_limit: parameters.output_limit,
        _session_id: parameters._session_id,
      });
      return response.data;
    },

    // 工具统计API - 使用真实后端API
    getStats: async () => {
      try {
        console.log("获取工具统计数据");
        const response = await apiClient.get("/tools/stats");
        console.log("工具统计响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取工具统计失败:", error);
        // 返回兼容的错误响应格式
        return {
          data: { success: false, message: "获取工具统计失败", data: null },
        };
      }
    },

    // 工具执行监控相关API（暂时返回模拟数据，因为后端可能未实现详细的执行监控）
    getExecutions: async () => {
      console.warn("tools.getExecutions() 功能开发中，返回模拟数据");
      return { data: { success: true, data: [] } };
    },
    getExecutionStats: async () => {
      console.warn("tools.getExecutionStats() 已重定向到真实API getStats()");
      return apiService.tools.getStats();
    },
    pauseExecution: async (taskId: string) => {
      console.warn("tools.pauseExecution() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    resumeExecution: async (taskId: string) => {
      console.warn("tools.resumeExecution() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    stopExecution: async (taskId: string) => {
      console.warn("tools.stopExecution() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    cancelExecution: async (taskId: string) => {
      console.warn("tools.cancelExecution() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    deleteExecution: async (taskId: string) => {
      console.warn("tools.deleteExecution() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    getExecutionDetails: async (taskId: string) => {
      console.warn("tools.getExecutionDetails() 功能开发中");
      return { data: { success: true, data: {} } };
    },
    exportExecutionResults: async (taskId: string) => {
      console.warn("tools.exportExecutionResults() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
  },

  // 指纹管理相关（旧版本）
  fingerprints: {
    getAll: async () => {
      const response = await apiClient.get("/fingerprints");
      return response.data;
    },
    delete: async (id: number) => {
      const response = await apiClient.delete(`/fingerprints/${id}`);
      return response.data;
    },
    batchDelete: async (ids: React.Key[]) => {
      const response = await apiClient.post("/fingerprints/batch-delete", {
        ids,
      });
      return response.data;
    },
  },

  // 新版指纹识别模块（ARL风格）
  fingerprintRecognition: {
    // 🔥 扫描相关（使用专用的指纹扫描客户端，带超时和重试）
    scanSingle: async (
      url: string,
      projectId?: number,
      taskId?: number,
      options?: FingerprintScanOptions,
    ) => {
      const response = await fingerprintScanClient.post(
        "/fingerprint/scan/single",
        {
          url,
          project_id: projectId,
          task_id: taskId,
          capture_screenshot: shouldCaptureFingerprintScreenshot(options),
        },
      );
      return response.data;
    },
    scanBatch: async (
      urls: string[],
      projectId?: number,
      taskId?: number,
      options?: FingerprintScanOptions,
    ) => {
      console.log(`🔍 [Fingerprint] 开始批量扫描，URL数量: ${urls.length}`);
      const startTime = Date.now();

      try {
        const response = await fingerprintScanClient.post(
          "/fingerprint/scan/batch",
          {
            urls,
            project_id: projectId,
            task_id: taskId,
            capture_screenshot: shouldCaptureFingerprintScreenshot(options),
          },
        );

        const duration = Date.now() - startTime;
        console.log(`✅ [Fingerprint] 扫描完成，耗时: ${duration}ms`);

        return response.data;
      } catch (error: any) {
        const duration = Date.now() - startTime;
        console.error(`❌ [Fingerprint] 扫描失败，耗时: ${duration}ms`, error);

        // 🔥 增强错误信息
        if (error.code === "ECONNABORTED") {
          throw new Error(`扫描超时（${duration}ms），请减少URL数量或稍后重试`);
        } else if (error.code === "ERR_NETWORK") {
          throw new Error("网络连接失败，请检查后端服务是否正常运行");
        } else if (error.response?.status === 500) {
          throw new Error("服务器内部错误，请联系管理员");
        }

        throw error;
      }
    },

    // 结果查询
    getResults: async (params?: any) => {
      const response = await apiClient.get("/fingerprint/results", { params });
      return response.data;
    },

    // 规则管理 - 🔥 使用长超时客户端，因为加载全部指纹可能需要较长时间
    getRules: async (params?: any) => {
      const response = await longTimeoutApiClient.get("/fingerprint/rules", {
        params,
      });
      return response.data;
    },
    getRule: async (id: number) => {
      const response = await apiClient.get(`/fingerprint/rules/${id}`);
      return response.data;
    },
    createRule: async (rule: any) => {
      const response = await apiClient.post("/fingerprint/rules", rule);
      return response.data;
    },
    updateRule: async (id: number, rule: any) => {
      const response = await apiClient.put(`/fingerprint/rules/${id}`, rule);
      return response.data;
    },
    deleteRule: async (id: number) => {
      const response = await apiClient.delete(`/fingerprint/rules/${id}`);
      return response.data;
    },

    // 批量操作
    batchDeleteRules: async (ids: number[]) => {
      const response = await apiClient.post("/fingerprint/rules/batch-delete", {
        ids,
      });
      return response.data;
    },
    batchUpdateRules: async (ids: number[], update: any) => {
      const response = await apiClient.post("/fingerprint/rules/batch-update", {
        ids,
        update,
      });
      return response.data;
    },
    clearAllRules: async () => {
      const response = await apiClient.delete("/fingerprint/rules/clear-all");
      return response.data;
    },

    // 导入相关API - 🔥 使用长超时客户端，因为处理大量指纹可能需要较长时间
    checkDuplicates: async (data: { rules: any[] }) => {
      const response = await longTimeoutApiClient.post(
        "/fingerprint/rules/check-duplicates",
        data,
      );
      return response.data;
    },
    smartMerge: async (data: { rules: any[]; duplicates: any[] }) => {
      const response = await longTimeoutApiClient.post(
        "/fingerprint/rules/smart-merge",
        data,
      );
      return response.data;
    },
    batchImport: async (data: { rules: any[] }) => {
      // 🔥 使用长超时客户端，因为批量导入可能需要较长时间
      const response = await longTimeoutApiClient.post(
        "/fingerprint/rules/batch-import",
        data,
      );
      return response.data;
    },
    // 已统一到 checkDuplicates，移除旧的 detectDuplicateRules
    // 已统一到 smartMerge，移除旧的 mergeDuplicateRules

    // 规则测试
    testRule: async (ruleData: any) => {
      const response = await apiClient.post(
        "/fingerprint/rules/test",
        ruleData,
      );
      return response.data;
    },

    // 分类统计
    getCategories: async () => {
      const response = await apiClient.get("/fingerprint/categories");
      return response.data;
    },

    // 指纹文件导入（异步）
    importFile: async (formData: FormData) => {
      const response = await ultraLongTimeoutApiClient.post(
        "/fingerprint/import",
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
        },
      );
      return response.data;
    },

    // 查询导入进度
    getImportProgress: async (taskId: string) => {
      const response = await apiClient.get(
        `/fingerprint/import/progress/${taskId}`,
      );
      return response.data;
    },
    validateFile: async (formData: FormData) => {
      const response = await ultraLongTimeoutApiClient.post(
        "/fingerprint/validate",
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
        },
      );
      return response.data;
    },
    getSupportedFormats: async () => {
      const response = await apiClient.get("/fingerprint/formats");
      return response.data;
    },
    getImportHistory: async (params?: any) => {
      const response = await apiClient.get("/fingerprint/import/history", {
        params,
      });
      return response.data;
    },

    // 导出指纹规则
    exportRules: async (mode: "clean" | "full" = "clean") => {
      const response = await apiClient.get(
        `/fingerprint/rules/export?mode=${mode}`,
      );
      return response.data;
    },
  },

  // 代理池管理（原 /ai 页面入口）
  proxyPool: {
    getConfig: async () => {
      const response = await apiClient.get("/proxy-pool/config");
      return response.data;
    },
    getGateway: async () => {
      const response = await apiClient.get("/proxy-pool/gateway");
      return response.data;
    },
    saveConfig: async (config: any) => {
      const response = await apiClient.put("/proxy-pool/config", config);
      return response.data;
    },
    addProxies: async (data: {
      url?: string;
      proxy_url?: string;
      proxies?: string[];
      source?: string;
      note?: string;
      enabled?: boolean;
    }) => {
      const response = await apiClient.post("/proxy-pool/proxies", data);
      return response.data;
    },
    updateProxy: async (id: string, data: any) => {
      const response = await apiClient.patch(`/proxy-pool/proxies/${id}`, data);
      return response.data;
    },
    deleteProxy: async (id: string) => {
      const response = await apiClient.delete(`/proxy-pool/proxies/${id}`);
      return response.data;
    },
    testProxy: async (data: {
      proxy_url: string;
      healthcheck_url?: string;
      timeout_ms?: number;
    }) => {
      const response = await apiClient.post("/proxy-pool/proxies/test", data);
      return response.data;
    },
    testAll: async () => {
      const response = await apiClient.post("/proxy-pool/test-all");
      return response.data;
    },
    testProgress: async (taskId?: string) => {
      const response = await apiClient.get("/proxy-pool/test-progress", {
        params: taskId ? { task_id: taskId } : undefined,
      });
      return response.data;
    },
    fetchProxies: async (data: {
      sources?: string[];
      limit?: number;
      test_alive?: boolean;
    }) => {
      const response = await apiClient.post("/proxy-pool/fetch", data);
      return response.data;
    },
  },

  // 信息收集管理 - 对应后端实际路由
  infoGathering: {
    // 基础扫描功能 - 对应 /info-gathering/scan
    startScan: async (scanData: any) => {
      try {
        console.log("开始信息收集扫描请求数据:", scanData);
        const response = await longTimeoutApiClient.post(
          "/info-gathering/scan",
          scanData,
        );
        console.log("开始信息收集扫描响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("开始信息收集扫描失败:", error);
        throw error;
      }
    },
    getScanStatus: async (taskId: string) => {
      try {
        const response = await apiClient.get(
          `/info-gathering/scan/${taskId}/status`,
        );
        console.log("获取扫描状态响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取扫描状态失败:", error);
        throw error;
      }
    },
    getScanResult: async (taskId: string) => {
      try {
        const response = await apiClient.get(
          `/info-gathering/scan/${taskId}/result`,
        );
        console.log("获取扫描结果响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取扫描结果失败:", error);
        throw error;
      }
    },
    stopScan: async (taskId: string) => {
      try {
        const response = await apiClient.post(
          `/info-gathering/scan/${taskId}/stop`,
        );
        console.log("停止扫描响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("停止扫描失败:", error);
        throw error;
      }
    },
    exportResult: async (taskId: string) => {
      try {
        const response = await apiClient.get(
          `/info-gathering/scan/${taskId}/export`,
        );
        console.log("导出扫描结果响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("导出扫描结果失败:", error);
        throw error;
      }
    },
    // 子域名爆破
    subdomainBrute: async (data: any) => {
      try {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/subdomain-brute",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("子域名爆破失败:", error);
        throw error;
      }
    },
    // 指纹识别
    fingerprint: async (data: any) => {
      try {
        const response = await apiClient.post(
          "/info-gathering/fingerprint",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("指纹识别失败:", error);
        throw error;
      }
    },
    // 端口扫描
    portScan: async (data: any) => {
      try {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/port-scan",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("端口扫描失败:", error);
        throw error;
      }
    },
    // URL存活检测
    urlCheck: async (data: any) => {
      try {
        const response = await apiClient.post(
          "/info-gathering/url-check",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("URL存活检测失败:", error);
        throw error;
      }
    },
    // Host碰撞检测
    hostCollision: async (data: any) => {
      try {
        const response = await apiClient.post(
          "/info-gathering/host-collision",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("Host碰撞检测失败:", error);
        throw error;
      }
    },
    // 目录扫描
    directoryScan: async (data: any) => {
      try {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/directory-scan",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("目录扫描失败:", error);
        throw error;
      }
    },
    // ICP备案查询
    icpQuery: async (params: any) => {
      try {
        const response = await apiClient.get("/info-gathering/icp", { params });
        return response.data;
      } catch (error) {
        console.error("ICP备案查询失败:", error);
        throw error;
      }
    },
    // 搜索引擎信息收集
    searchInfo: async (data: any) => {
      try {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/search-info",
          data,
        );
        return response.data;
      } catch (error) {
        console.error("搜索引擎信息收集失败:", error);
        throw error;
      }
    },

    // Swagger 自动测试
    swagger: {
      import: async (payload: {
        swagger_url: string;
        project_id?: number;
        base_url?: string;
        auto_test?: boolean;
        thread_count?: number;
        timeout?: number;
        enable_sensitive_detect?: boolean;
        project_name?: string;
        custom_headers?: string;
      }) => {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/swagger/import",
          payload,
        );
        return response.data;
      },
      listCollections: async (params?: { project_id?: string | number }) => {
        const response = await apiClient.get(
          "/info-gathering/swagger/collections",
          { params },
        );
        return response.data;
      },
      listEndpoints: async (params?: {
        collection_id?: string | number;
        project_id?: string | number;
      }) => {
        const response = await apiClient.get(
          "/info-gathering/swagger/endpoints",
          { params },
        );
        return response.data;
      },
      getEndpoint: async (id: number) => {
        const response = await apiClient.get(
          `/info-gathering/swagger/endpoints/${id}`,
        );
        return response.data;
      },
      updateEndpoint: async (id: number, data: { remark?: string }) => {
        const response = await apiClient.put(
          `/info-gathering/swagger/endpoints/${id}`,
          data,
        );
        return response.data;
      },
      autoTest: async (payload: {
        collection_id: number;
        endpoint_ids?: number[];
        base_url?: string;
        project_name?: string;
        thread_count?: number;
        timeout?: number;
        enable_sensitive_detect?: boolean;
        custom_headers?: string;
        remark?: string;
      }) => {
        const response = await longTimeoutApiClient.post(
          "/info-gathering/swagger/auto-test",
          payload,
        );
        return response.data;
      },
      replay: async (payload: {
        endpoint_id: number;
        url?: string;
        method?: string;
        headers?: Record<string, string>;
        query_params?: Record<string, any>;
        path_params?: Record<string, any>;
        body?: any;
        remark?: string;
        base_url?: string;
      }) => {
        const response = await apiClient.post(
          "/info-gathering/swagger/replay",
          payload,
        );
        return response.data;
      },
      deleteCollection: async (collectionId: number) => {
        const response = await apiClient.delete(
          `/info-gathering/swagger/collections/${collectionId}`,
        );
        return response.data;
      },
      // Parameter history API
      getParamHistory: async (
        collectionId: number,
        params?: { param_name?: string; limit?: number },
      ) => {
        const response = await apiClient.get(
          "/info-gathering/swagger/param-history",
          {
            params: { collection_id: collectionId, ...params },
          },
        );
        return response.data;
      },
      saveParamHistory: async (data: {
        collection_id: number;
        endpoint_id: number;
        param_name: string;
        param_value: string;
        param_type?: string;
        source?: string;
      }) => {
        const response = await apiClient.post(
          "/info-gathering/swagger/param-history",
          data,
        );
        return response.data;
      },
      saveParamHistoryBatch: async (data: {
        collection_id: number;
        endpoint_id: number;
        params: Array<{
          param_name: string;
          param_value: string;
          param_type?: string;
        }>;
        source?: string;
      }) => {
        const response = await apiClient.post(
          "/info-gathering/swagger/param-history/batch",
          data,
        );
        return response.data;
      },
      deleteParamHistory: async (id: number) => {
        const response = await apiClient.delete(
          `/info-gathering/swagger/param-history/${id}`,
        );
        return response.data;
      },
      clearParamHistory: async (collectionId: number) => {
        const response = await apiClient.delete(
          `/info-gathering/swagger/param-history/collection/${collectionId}`,
        );
        return response.data;
      },
    },

    // 项目相关的信息收集任务管理 - 对应 /projects/:id/info-gathering
    project: {
      createTask: async (projectId: string, taskData: any) => {
        try {
          console.log("创建项目信息收集任务请求数据:", projectId, taskData);
          const response = await apiClient.post(
            `/projects/${projectId}/info-gathering/tasks`,
            taskData,
          );
          console.log("创建项目信息收集任务响应:", response.data);
          return response.data;
        } catch (error) {
          console.error("创建项目信息收集任务失败:", error);
          throw error;
        }
      },
      getTasks: async (projectId: string) => {
        try {
          const response = await apiClient.get(
            `/projects/${projectId}/info-gathering/tasks`,
          );
          console.log("获取项目信息收集任务列表响应:", response.data);
          return response.data;
        } catch (error) {
          console.error("获取项目信息收集任务列表失败:", error);
          throw error;
        }
      },
      getTaskResult: async (projectId: string, taskId: string) => {
        try {
          const response = await apiClient.get(
            `/projects/${projectId}/info-gathering/tasks/${taskId}/result`,
          );
          console.log("获取项目信息收集任务结果响应:", response.data);
          return response.data;
        } catch (error) {
          console.error("获取项目信息收集任务结果失败:", error);
          throw error;
        }
      },
      getTaskStatus: async (projectId: string, taskId: string) => {
        try {
          const response = await apiClient.get(
            `/projects/${projectId}/info-gathering/tasks/${taskId}/status`,
          );
          console.log("获取项目信息收集任务状态响应:", response.data);
          return response.data;
        } catch (error) {
          console.error("获取项目信息收集任务状态失败:", error);
          throw error;
        }
      },
      getTaskResults: async (projectId: string, taskId: string) => {
        try {
          const response = await apiClient.get(
            `/projects/${projectId}/info-gathering/tasks/${taskId}/results`,
          );
          console.log("获取项目信息收集任务结果响应:", response.data);
          return response.data;
        } catch (error) {
          console.error("获取项目信息收集任务结果失败:", error);
          throw error;
        }
      },
    },

    // 为了向后兼容，保留原有的方法名但映射到正确的API
    getTasks: async () => {
      console.warn(
        "infoGathering.getTasks() 已废弃，请使用 infoGathering.project.getTasks(projectId)",
      );
      // 返回空的任务列表，保持数据结构一致
      return {
        data: {
          success: true,
          message: "请使用项目相关的API",
          data: [], // 保持向后兼容的数据结构
        },
      };
    },
    createTask: async (taskData: any) => {
      console.warn(
        "infoGathering.createTask() 已废弃，请使用 infoGathering.startScan() 或 infoGathering.project.createTask()",
      );
      // 尝试使用新的API创建扫描任务
      try {
        const scanResult = await apiService.infoGathering.startScan(taskData);
        return {
          data: {
            success: true,
            message: "任务已创建（使用新API）",
            data: scanResult.data,
          },
        };
      } catch (error) {
        return {
          data: {
            success: false,
            message: "请使用正确的API",
            data: null,
          },
        };
      }
    },
    startTask: async (taskId: string) => {
      console.warn("infoGathering.startTask() 已废弃，扫描会自动开始");
      return {
        data: { success: false, message: "请使用正确的API", data: null },
      };
    },
    pauseTask: async (taskId: string) => {
      console.warn("infoGathering.pauseTask() 暂不支持");
      return { data: { success: false, message: "功能暂不支持", data: null } };
    },
    resumeTask: async (taskId: string) => {
      console.warn("infoGathering.resumeTask() 暂不支持");
      return { data: { success: false, message: "功能暂不支持", data: null } };
    },
    stopTask: async (taskId: string) => {
      console.warn("infoGathering.stopTask() 已重定向到 stopScan()");
      try {
        const response = await apiClient.post(
          `/info-gathering/scan/${taskId}/stop`,
        );
        return { data: response.data };
      } catch (error) {
        console.error("停止扫描失败:", error);
        return {
          data: { success: false, message: "停止扫描失败", data: null },
        };
      }
    },
    deleteTask: async (taskId: string) => {
      console.warn("infoGathering.deleteTask() 暂不支持");
      return { data: { success: false, message: "功能暂不支持", data: null } };
    },
    getTaskResults: async (taskId: string) => {
      console.warn("infoGathering.getTaskResults() 已重定向到 getScanResult()");
      try {
        const response = await apiClient.get(
          `/info-gathering/scan/${taskId}/result`,
        );
        return { data: response.data };
      } catch (error) {
        console.error("获取扫描结果失败:", error);
        return {
          data: { success: false, message: "获取结果失败", data: null },
        };
      }
    },
    exportResults: async (taskId: string) => {
      console.warn("infoGathering.exportResults() 已重定向到 exportResult()");
      try {
        const response = await apiClient.get(
          `/info-gathering/scan/${taskId}/export`,
        );
        return { data: response.data };
      } catch (error) {
        console.error("导出扫描结果失败:", error);
        return {
          data: { success: false, message: "导出结果失败", data: null },
        };
      }
    },

    // 信息收集工具相关方法（向后兼容）
    getCollectionTasks: async () => {
      console.warn(
        "infoGathering.getCollectionTasks() 已废弃，请使用 getTasks()",
      );
      return apiService.infoGathering.getTasks();
    },
    stopCollectionTask: async (taskId: string) => {
      console.warn("infoGathering.stopCollectionTask() 已重定向到 stopTask()");
      return apiService.infoGathering.stopTask(taskId);
    },
    deleteCollectionTask: async (taskId: string) => {
      console.warn(
        "infoGathering.deleteCollectionTask() 已重定向到 deleteTask()",
      );
      return apiService.infoGathering.deleteTask(taskId);
    },
    getCollectionResults: async (taskId: string) => {
      console.warn(
        "infoGathering.getCollectionResults() 已重定向到 getTaskResults()",
      );
      return apiService.infoGathering.getTaskResults(taskId);
    },
    smartTargetProcessor: async (data: any) => {
      console.warn(
        "infoGathering.smartTargetProcessor() 已重定向到 startScan()",
      );
      return apiService.infoGathering.startScan(data);
    },
  },

  // 站点突破扫描API
  siteBreakthrough: {
    scan: async (params: any) => {
      const response = await ultraLongTimeoutApiClient.post(
        "/site-breakthrough/scan",
        params,
      );
      return response;
    },
    startTask: async (params: any) => {
      const response = await longTimeoutApiClient.post(
        "/site-breakthrough/tasks",
        params,
      );
      return response;
    },
    getTaskStatus: async (taskId: string) => {
      const response = await longTimeoutApiClient.get(
        `/site-breakthrough/tasks/${encodeURIComponent(taskId)}/status`,
      );
      return response;
    },
    getTaskResult: async (taskId: string) => {
      const response = await longTimeoutApiClient.get(
        `/site-breakthrough/tasks/${encodeURIComponent(taskId)}/result`,
      );
      return response;
    },
    cancelTask: async (taskId: string) => {
      const response = await longTimeoutApiClient.post(
        `/site-breakthrough/tasks/${encodeURIComponent(taskId)}/cancel`,
      );
      return response;
    },
  },

  // 搜索引擎API - 使用独立的搜索引擎路由
  searchEngines: {
    fofa: async (params: any) => {
      try {
        console.log("FOFA搜索请求数据:", params);
        const response = await longTimeoutApiClient.post(
          "/search-engines/fofa",
          params,
        );
        console.log("FOFA搜索响应:", response.data);
        return response;
      } catch (error) {
        console.error("FOFA搜索失败:", error);
        throw error;
      }
    },
    hunter: async (params: any) => {
      try {
        console.log("Hunter搜索请求数据:", params);
        const response = await longTimeoutApiClient.post(
          "/search-engines/hunter",
          params,
        );
        console.log("Hunter搜索响应:", response.data);
        return response;
      } catch (error) {
        console.error("Hunter搜索失败:", error);
        throw error;
      }
    },
    quark: async (params: any) => {
      try {
        console.log("Quark搜索请求数据:", params);
        const response = await longTimeoutApiClient.post(
          "/search-engines/quark",
          params,
        );
        console.log("Quark搜索响应:", response.data);
        return response;
      } catch (error) {
        console.error("Quark搜索失败:", error);
        throw error;
      }
    },
    shodan: async (params: any) => {
      try {
        console.log("Shodan搜索请求数据:", params);
        const response = await longTimeoutApiClient.post(
          "/search-engines/shodan",
          params,
        );
        console.log("Shodan搜索响应:", response.data);
        return response;
      } catch (error) {
        console.error("Shodan搜索失败:", error);
        throw error;
      }
    },
    zoomEye: async (params: any) => {
      try {
        console.log("ZoomEye搜索请求数据:", params);
        const response = await longTimeoutApiClient.post(
          "/search-engines/zoomeye",
          params,
        );
        console.log("ZoomEye搜索响应:", response.data);
        return response;
      } catch (error) {
        console.error("ZoomEye搜索失败:", error);
        throw error;
      }
    },
  },

  // 资产管理API - 对应后端 /assets 路由
  assets: {
    list: async (params?: any) => {
      try {
        console.log("获取资产列表请求参数:", params);
        const response = await apiClient.get("/assets", { params });
        console.log("获取资产列表响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取资产列表失败:", error);
        throw error;
      }
    },
    getDomains: async (params?: any) => {
      try {
        const response = await apiClient.get("/assets/domains", { params });
        console.log("获取域名资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取域名资产失败:", error);
        throw error;
      }
    },
    getIPs: async (params?: any) => {
      try {
        const response = await apiClient.get("/assets/ips", { params });
        console.log("获取IP资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取IP资产失败:", error);
        throw error;
      }
    },
    getURLs: async (params?: any) => {
      try {
        const response = await apiClient.get("/assets/urls", { params });
        console.log("获取URL资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取URL资产失败:", error);
        throw error;
      }
    },
    getFingerprints: async (params?: any) => {
      try {
        const response = await apiClient.get("/assets/fingerprints", {
          params,
        });
        console.log("获取指纹资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取指纹资产失败:", error);
        throw error;
      }
    },
    delete: async (id: string | number) => {
      try {
        console.log("删除资产请求ID:", id);
        const response = await apiClient.delete(`/assets/${id}`);
        console.log("删除资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("删除资产失败:", error);
        throw error;
      }
    },
    create: async (data: {
      type: string;
      value: string;
      title?: string;
      group?: string;
      notes?: string;
      test_status?: string;
    }) => {
      try {
        console.log("创建资产:", data);
        const response = await apiClient.post("/assets", data);
        console.log("创建资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("创建资产失败:", error);
        throw error;
      }
    },
    updateStatus: async (id: string | number, testStatus: string) => {
      try {
        console.log("更新资产测试状态:", id, testStatus);
        const response = await apiClient.put(`/assets/${id}/status`, { test_status: testStatus });
        console.log("更新资产测试状态响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("更新资产测试状态失败:", error);
        throw error;
      }
    },
    updateNotes: async (id: string | number, notes: string) => {
      try {
        console.log("更新资产备注:", id);
        const response = await apiClient.put(`/assets/${id}/notes`, { notes });
        console.log("更新资产备注响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("更新资产备注失败:", error);
        throw error;
      }
    },
    batchImport: async (data: {
      source?: string;
      group?: string;
      project_id?: number;
      assets: { type: string; value: string; title?: string }[];
    }) => {
      const response = await apiClient.post("/assets/import", data);
      return response.data;
    },
    batchDelete: async (ids: number[]) => {
      try {
        console.log("批量删除资产:", ids);
        const response = await apiClient.post("/assets/batch-delete", { ids });
        console.log("批量删除资产响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("批量删除资产失败:", error);
        throw error;
      }
    },
  },

  // 漏洞管理API - 使用真实后端 /vulnerabilities 路由
  vulnerabilities: {
    getAll: async () => {
      try {
        console.log("获取所有漏洞");
        const response = await apiClient.get("/vulnerabilities");
        console.log("获取漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取漏洞失败:", error);
        return { data: { success: false, message: "获取漏洞失败", data: [] } };
      }
    },
    getById: async (id: string) => {
      try {
        console.log("获取单个漏洞:", id);
        const response = await apiClient.get(`/vulnerabilities/${id}`);
        console.log("获取单个漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取单个漏洞失败:", error);
        return {
          data: { success: false, message: "获取漏洞失败", data: null },
        };
      }
    },
    getByProject: async (projectId: string) => {
      try {
        console.log("获取项目漏洞:", projectId);
        const response = await apiClient.get(
          `/vulnerabilities/project/${projectId}`,
        );
        console.log("获取项目漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取项目漏洞失败:", error);
        return {
          data: { success: false, message: "获取项目漏洞失败", data: [] },
        };
      }
    },
    delete: async (id: string) => {
      try {
        console.log("删除漏洞:", id);
        const response = await apiClient.delete(`/vulnerabilities/${id}`);
        console.log("删除漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("删除漏洞失败:", error);
        return { data: { success: false, message: "删除漏洞失败" } };
      }
    },
    batchDelete: async (ids: string[]) => {
      try {
        console.log("批量删除漏洞:", ids);
        const response = await apiClient.post("/vulnerabilities/batch-delete", {
          ids,
        });
        console.log("批量删除漏洞响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("批量删除漏洞失败:", error);
        return { data: { success: false, message: "批量删除漏洞失败" } };
      }
    },

    // POC相关方法暂时保持模拟数据状态，因为后端可能未完全实现
    listPOCs: async () => {
      console.warn(
        "vulnerabilities.listPOCs() 功能开发中，请使用 vulnerabilities.getAll()",
      );
      return apiService.vulnerabilities.getAll();
    },
    getGeneratedPOCs: async () => {
      console.warn("vulnerabilities.getGeneratedPOCs() 功能开发中");
      return { data: { success: true, data: [] } };
    },
    updatePOC: async (id: string, data: any) => {
      console.warn("vulnerabilities.updatePOC() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    createPOC: async (data: any) => {
      console.warn("vulnerabilities.createPOC() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    deletePOC: async (id: string) => {
      console.warn("vulnerabilities.deletePOC() 已重定向到 delete()");
      return apiService.vulnerabilities.delete(id);
    },
    generatePOC: async (data: any) => {
      console.warn("vulnerabilities.generatePOC() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
    testPOC: async (data: {
      poc_content: string;
      targets: string[];
      scan_params?: any;
      async?: boolean;
    }) => {
      try {
        const response = await longTimeoutApiClient.post("/poc/test", data);
        return response;
      } catch (error) {
        console.error("测试POC失败:", error);
        return { data: { success: false, message: "测试POC失败", data: [] } };
      }
    },
    exportPOCs: async () => {
      console.warn("vulnerabilities.exportPOCs() 功能开发中");
      return { data: { success: false, message: "功能开发中" } };
    },
  },

  // POC管理API
  poc: {
    getAll: async (): Promise<{ data: any }> => {
      // 分页拉取，避免单次请求被服务端/代理隐式截断
      const pageSize = 1000;
      let page = 1;
      let allPocs: any[] = [];
      let estimatedTotal = 0;

      while (true) {
        const response = await apiClient.get(
          `/poc/list?page=${page}&page_size=${pageSize}`,
        );
        const data = response?.data?.data;
        const batch = Array.isArray(data?.pocs) ? data.pocs : [];

        if (typeof data?.total === "number" && data.total > 0) {
          estimatedTotal = data.total;
        }

        allPocs = allPocs.concat(batch);

        if (batch.length < pageSize) {
          break;
        }

        // 防御性退出：如果后端返回了可靠total，达到后提前停止
        if (estimatedTotal > 0 && allPocs.length >= estimatedTotal) {
          break;
        }

        page++;
      }

      return {
        data: {
          success: true,
          data: {
            pocs: allPocs,
            total: allPocs.length,
            page: 1,
            page_size: allPocs.length,
          },
        },
      };
    },
    getById: async (id: number) => {
      // 🔥 获取单个POC的完整信息（包括代码）
      return apiClient.get(`/poc/${id}`);
    },
    create: async (data: any) => {
      return apiClient.post("/poc/create", data);
    },
    update: async (id: number, data: any) => {
      return apiClient.put(`/poc/${id}`, data);
    },
    delete: async (id: number) => {
      return apiClient.delete(`/poc/${id}`);
    },
    getResults: async () => {
      return apiClient.get("/poc/list");
    },
    test: async (data: any) => {
      return apiClient.post("/poc/execute-scan", data);
    },
    replay: async (data: {
      request_raw: string;
      default_url?: string;
      timeout_ms?: number;
    }) => {
      return apiClient.post("/poc/replay", data);
    },
    export: async (id: number) => {
      return apiClient.get(`/poc/${id}/export`);
    },
    importYAML: async (data: { yaml_content: string; name?: string }) => {
      return apiClient.post("/poc/import-yaml-content", data);
    },
    checkDuplicatesStream: async (options: {
      signal?: AbortSignal;
      onEvent: (event: any) => void;
      onMalformedEvent?: (error: Error) => void;
    }) => {
      const response = await authFetch(`${API_BASE_URL}/poc/duplicates/check`, {
        method: "GET",
        headers: {
          Accept: "text/event-stream",
        },
        signal: options.signal,
      });

      if (!response.ok) {
        const body = await response.text().catch(() => "");
        let message = body || `POC去重检测请求失败 (${response.status})`;
        try {
          const parsed = JSON.parse(body);
          message = parsed.message || parsed.error || message;
        } catch {
          // ignore non-json error body
        }
        throw new Error(message);
      }

      await consumeSSEJsonStream(response, options.onEvent, {
        signal: options.signal,
        onMalformedEvent: options.onMalformedEvent,
      });
    },
    removeDuplicates: async (data: { groups: any[]; strategy: string }) => {
      return apiClient.post("/poc/duplicates/remove", data);
    },
    importYAMLFile: async (data: { file: File; description?: string }) => {
      const formData = new FormData();
      formData.append("file", data.file);
      if (data.description) {
        formData.append("description", data.description);
      }

      return longTimeoutApiClient.post("/poc/import-yaml", formData, {
        headers: {
          "Content-Type": "multipart/form-data",
        },
      });
    },
    importZIP: async (data: { file: File; description?: string }) => {
      const formData = new FormData();
      formData.append("file", data.file);
      if (data.description) {
        formData.append("description", data.description);
      }

      return longTimeoutApiClient.post("/poc/import-zip", formData, {
        headers: {
          "Content-Type": "multipart/form-data",
        },
      });
    },
    getByFingerprint: async (fingerprint: string) => {
      return apiClient.get(
        `/poc/by-fingerprint?fingerprint=${encodeURIComponent(fingerprint)}`,
      );
    },
    getByProduct: async (product: string) => {
      return apiClient.get(
        `/poc/by-product?product=${encodeURIComponent(product)}`,
      );
    },
    tasks: {
      list: async (status?: string, page = 1, pageSize = 20) => {
        try {
          const params = new URLSearchParams({
            page: page.toString(),
            page_size: pageSize.toString(),
          });
          if (status) {
            params.append("status", status);
          }
          const response = await apiClient.get(`/poc/tasks/list?${params}`);
          return response;
        } catch (error) {
          console.error("获取任务列表失败:", error);
          throw error;
        }
      },
      getResult: async (taskId: number) => {
        try {
          const response = await apiClient.get(`/poc/tasks/${taskId}/result`);
          return response;
        } catch (error) {
          console.error("获取POC任务结果失败:", error);
          throw error;
        }
      },
      get: async (taskId: number) => {
        try {
          const response = await apiClient.get(`/poc/tasks/${taskId}`);
          return response;
        } catch (error) {
          console.error("获取POC任务详情失败:", error);
          throw error;
        }
      },
      submit: async (data: any) => {
        try {
          const response = await apiClient.post("/poc/tasks/submit", data);
          return response;
        } catch (error) {
          console.error("提交POC任务失败:", error);
          throw error;
        }
      },
      getProgress: (taskId: number) => {
        const url = new URL(`${API_BASE_URL}/poc/tasks/${taskId}/progress`);
        const token = getStoredToken();
        if (token) url.searchParams.set("token", token);
        return new EventSource(url.toString());
      },
      progressUrl: (taskId: number) =>
        `${API_BASE_URL}/poc/tasks/${taskId}/progress`,
      cancel: async (taskId: number) => {
        try {
          const response = await apiClient.post(`/poc/tasks/${taskId}/cancel`);
          return response;
        } catch (error) {
          console.error("取消POC任务失败:", error);
          throw error;
        }
      },
      delete: async (taskId: number) => {
        try {
          const response = await apiClient.delete(`/poc/tasks/${taskId}`);
          return response;
        } catch (error) {
          console.error("删除POC任务失败:", error);
          throw error;
        }
      },
    },
    getByFingerprintResult: async (fingerprintResultId: number) => {
      try {
        const response = await apiClient.get(
          `/poc/by-fingerprint-result?fingerprint_result_id=${fingerprintResultId}`,
        );
        return response;
      } catch (error) {
        console.error("根据指纹结果获取POC失败:", error);
        throw error;
      }
    },
    executeScan: async (data: any) => {
      try {
        const response = await apiClient.post("/poc/execute-scan", data);
        return response;
      } catch (error) {
        console.error("执行POC扫描失败:", error);
        throw error;
      }
    },
    getImportProgress: async (taskId: string) => {
      try {
        const response = await apiClient.get(
          `/poc/import-progress?task_id=${taskId}`,
        );
        return response;
      } catch (error) {
        console.error("获取导入进度失败:", error);
        throw error;
      }
    },
  },

  // 缓存管理相关
  cache: {
    getStats: async () => {
      try {
        const response = await apiClient.get("/cache/stats");
        return response;
      } catch (error) {
        console.error("获取缓存统计失败:", error);
        throw error;
      }
    },
    clear: async (cacheType: string) => {
      try {
        const response = await apiClient.delete(`/cache/${cacheType}`);
        return response;
      } catch (error) {
        console.error("清理缓存失败:", error);
        throw error;
      }
    },
    clearAll: async () => {
      try {
        const response = await apiClient.delete("/cache/all");
        return response;
      } catch (error) {
        console.error("清理所有缓存失败:", error);
        throw error;
      }
    },
  },

  // 设置管理相关
  settings: {
    getGlobalConfig: async () => {
      try {
        const response = await apiClient.get("/settings/global-config");
        console.log("获取全局配置响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取全局配置失败:", error);
        throw error;
      }
    },
    saveGlobalConfig: async (config: any) => {
      try {
        console.log("保存全局配置请求数据:", config);
        const response = await apiClient.post(
          "/settings/global-config",
          config,
        );
        console.log("保存全局配置响应:", response);
        console.log("保存全局配置响应数据:", response.data);
        return response; // 返回完整的response对象
      } catch (error) {
        console.error("保存全局配置失败:", error);
        throw error;
      }
    },
    // 🔥 测试 API Key 是否有效
    testAPIKey: async (
      type: "fofa" | "hunter" | "quark" | "deepseek" | "zhipu",
      apiKey: string,
      email?: string,
    ) => {
      try {
        const response = await apiClient.post("/settings/test-api-key", {
          type,
          api_key: apiKey,
          email: email || "",
        });
        return response.data;
      } catch (error) {
        console.error("测试 API Key 失败:", error);
        throw error;
      }
    },
    // 🔥 获取Nday指纹库
    getNdayFingerprints: async () => {
      try {
        const response = await apiClient.get("/settings/nday-fingerprints");
        return response.data;
      } catch (error) {
        console.error("获取Nday指纹库失败:", error);
        throw error;
      }
    },
    // 🔥 测试代理连接
    testProxy: async (proxyUrl: string) => {
      try {
        const response = await apiClient.post("/settings/test-proxy", {
          proxy_url: proxyUrl,
        });
        return response.data;
      } catch (error) {
        console.error("测试代理失败:", error);
        throw error;
      }
    },
  },

  // 工具链管理相关
  toolChains: {
    getAll: async () => {
      try {
        // 连接到主服务器
        const response = await apiClient.get("/tool-chains");
        console.log("获取工具链列表响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取工具链列表失败:", error);
        throw error;
      }
    },
    getById: async (id: number) => {
      try {
        const response = await apiClient.get(`/tool-chains/${id}`);
        console.log("获取工具链响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("获取工具链失败:", error);
        throw error;
      }
    },
    create: async (data: any) => {
      try {
        console.log("创建工具链请求数据:", data);
        const response = await apiClient.post("/tool-chains", data);
        console.log("创建工具链响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("创建工具链失败:", error);
        throw error;
      }
    },
    update: async (id: number, data: any) => {
      try {
        console.log("更新工具链请求数据:", data);
        const response = await apiClient.put(`/tool-chains/${id}`, data);
        console.log("更新工具链响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("更新工具链失败:", error);
        throw error;
      }
    },
    delete: async (id: number) => {
      try {
        const response = await apiClient.delete(`/tool-chains/${id}`);
        console.log("删除工具链响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("删除工具链失败:", error);
        throw error;
      }
    },
    execute: async (id: number) => {
      try {
        const response = await apiClient.post(`/tool-chains/${id}/execute`);
        console.log("执行工具链响应:", response.data);
        return response.data;
      } catch (error) {
        console.error("执行工具链失败:", error);
        throw error;
      }
    },
  },

  // 子公司/控股查询
  subsidiary: {
    query: async (payload: {
      company_name?: string;
      company_names?: string[];
      min_holding_ratio: number;
      include_holdings: boolean;
      include_domains: boolean;
      max_depth: number;
      domain_sample_size: number;
      sources: string[];
    }) => {
      try {
        const response = await longTimeoutApiClient.post(
          "/subsidiary/query",
          payload,
        );
        return response.data;
      } catch (error) {
        console.error("子公司查询失败:", error);
        throw error;
      }
    },
    getConfig: async () => {
      try {
        const response = await apiClient.get("/subsidiary/config");
        return response.data;
      } catch (error) {
        console.error("获取子公司配置失败:", error);
        throw error;
      }
    },
    updateConfig: async (config: SubsidiaryConfigPayload) => {
      try {
        const response = await apiClient.post("/subsidiary/config", config);
        return response.data;
      } catch (error) {
        console.error("更新子公司配置失败:", error);
        throw error;
      }
    },
  },

  // ICP备案查询
  icp: {
    query: async (payload: {
      query: string;
      query_type?: string;
      concurrency?: number;
      /** 单目标超时（秒），后端会按目标数扩展总请求预算。 */
      timeout?: number;
    }) => {
      const response = await longTimeoutApiClient.post("/icp/query", payload);
      return response.data;
    },
  },

  // 子域名查询
  subdomainQuery: {
    query: async (payload: {
      domains: string;
      timeout?: number;
      threads?: number;
      use_brute?: boolean;
      use_js_crawl?: boolean;
      use_zone_transfer?: boolean;
      use_permutation?: boolean;
      filter_wildcard?: boolean;
      use_header_mining?: boolean;
      use_search_dorking?: boolean;
    }) => {
      const response = await longTimeoutApiClient.post(
        "/subdomain-query/query",
        payload,
      );
      return response.data;
    },
  },

  // GitHub 泄露扫描 API
  githubLeak: {
    // 创建扫描任务
    createTask: async (data: {
      name: string;
      domain?: string;
      organization?: string;
      keywords?: string[];
      file_types?: string[];
      max_results?: number;
      include_private?: boolean;
      search_mode?: "custom" | "system";
    }) => {
      const response = await apiClient.post("/github-leak/scan", data);
      return response;
    },
    // 获取任务列表
    getTasks: async (params?: {
      project_id?: number;
      page?: number;
      page_size?: number;
    }) => {
      const response = await apiClient.get("/github-leak/tasks", { params });
      return response;
    },
    // 获取任务详情
    getTask: async (taskId: number) => {
      const response = await apiClient.get(`/github-leak/tasks/${taskId}`);
      return response;
    },
    // 获取任务结果
    getTaskResults: async (
      taskId: number,
      params?: {
        severity?: string;
        leak_type?: string;
        page?: number;
        page_size?: number;
      },
    ) => {
      const response = await apiClient.get(
        `/github-leak/tasks/${taskId}/results`,
        { params },
      );
      return response;
    },
    // 删除任务
    deleteTask: async (taskId: number) => {
      const response = await apiClient.delete(`/github-leak/tasks/${taskId}`);
      return response;
    },
    // 取消任务
    cancelTask: async (taskId: number) => {
      const response = await apiClient.post(`/github-leak/tasks/${taskId}/cancel`);
      return response;
    },
    // 获取统计信息
    getStatistics: async (taskId: number) => {
      const response = await apiClient.get(
        `/github-leak/tasks/${taskId}/statistics`,
      );
      return response;
    },
    // 更新结果状态
    updateResultStatus: async (
      resultId: number,
      data: { verified?: boolean; false_positive?: boolean; notes?: string },
    ) => {
      const response = await apiClient.put(
        `/github-leak/results/${resultId}/status`,
        data,
      );
      return response;
    },
    // 导出结果
    exportResults: async (taskId: number, format?: string) => {
      const response = await apiClient.get(
        `/github-leak/tasks/${taskId}/export`,
        { params: { format } },
      );
      return response;
    },
  },

  // AI 自动化渗透 API
  aiPentest: {
    listProjects: async (params?: {
      page?: number;
      page_size?: number;
      keyword?: string;
      status?: string;
    }) => {
      const response = await apiClient.get("/ai-pentest/projects", { params });
      return response.data;
    },
    createProject: async (data: any) => {
      const response = await apiClient.post("/ai-pentest/projects", data);
      return response.data;
    },
    getProject: async (projectId: number | string) => {
      const response = await apiClient.get(`/ai-pentest/projects/${projectId}`);
      return response.data;
    },
    getProtocolBlackboard: async (projectId: number | string) => {
      const response = await apiClient.get(`/ai-pentest/projects/${projectId}/protocol-blackboard`);
      return response.data;
    },
    createProtocolHint: async (projectId: number | string, data: { content: string; creator: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/hints`, data);
      return response.data;
    },
    createProtocolIntent: async (projectId: number | string, data: { from: string[]; description: string; creator: string; worker?: string | null }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/intents`, data);
      return response.data;
    },
    claimProtocolIntent: async (projectId: number | string, intentId: string, data: { worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/intents/${intentId}/claim`, data);
      return response.data;
    },
    heartbeatProtocolIntent: async (projectId: number | string, intentId: string, data: { worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/intents/${intentId}/heartbeat`, data);
      return response.data;
    },
    releaseProtocolIntent: async (projectId: number | string, intentId: string, data: { worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/intents/${intentId}/release`, data);
      return response.data;
    },
    claimProtocolReason: async (projectId: number | string, data: { worker: string; trigger: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/reason/claim`, data);
      return response.data;
    },
    heartbeatProtocolReason: async (projectId: number | string, data: { worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/reason/heartbeat`, data);
      return response.data;
    },
    releaseProtocolReason: async (projectId: number | string, data: { worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/reason/release`, data);
      return response.data;
    },
    concludeProtocolIntent: async (projectId: number | string, intentId: string, data: { worker: string; description: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/intents/${intentId}/conclude`, data);
      return response.data;
    },
    completeProtocolBlackboard: async (projectId: number | string, data: { from: string[]; description: string; worker: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/complete`, data);
      return response.data;
    },
    reopenProtocolBlackboard: async (projectId: number | string, data: { description: string; creator: string }) => {
      const response = await apiClient.post(`/ai-pentest/projects/${projectId}/protocol-blackboard/reopen`, data);
      return response.data;
    },
    getProtocolBlackboardSettings: async () => {
      const response = await apiClient.get("/ai-pentest/protocol-blackboard/settings");
      return response.data;
    },
    getProtocolDispatcherStatus: async () => {
      const response = await apiClient.get("/ai-pentest/protocol-blackboard/dispatcher/status");
      return response.data;
    },
    listProtocolRemoteProjects: async (server?: string) => {
      const response = await apiClient.get("/ai-pentest/protocol-blackboard/remote-projects", {
        params: server ? { server } : undefined,
      });
      return response.data;
    },
    runProtocolDispatcherHealthcheck: async () => {
      const response = await apiClient.post("/ai-pentest/protocol-blackboard/dispatcher/healthcheck");
      return response.data;
    },
    updateProtocolBlackboardSettings: async (data: {
      intent_timeout?: number;
      reason_timeout?: number;
      reason_call_timeout?: number;
      reason_conclude_timeout?: number;
      dispatcher_enabled?: boolean;
      dispatcher_interval?: number;
      max_workers?: number;
      max_running_projects?: number;
      max_project_workers?: number;
      server?: string;
      remote_enabled?: boolean;
      remote_project_id?: string;
      runtime?: {
        interval?: number;
        max_workers?: number;
        max_running_projects?: number;
        max_project_workers?: number;
        healthcheck_timeout?: number;
        prompt_group?: string;
      };
      container?: Record<string, any>;
      healthcheck_timeout?: number;
      prompt_group?: string;
      tasks?: Record<string, {
        timeout?: number;
        conclude_timeout?: number;
        max_intents?: number;
      }>;
      common_env?: Record<string, string>;
      workers?: Array<{
        name: string;
        type?: string;
        task_types: string[];
        max_running: number;
        priority: number;
        profiles?: string[];
        env?: Record<string, string>;
        prompt_group?: string;
        timeouts?: {
          timeout?: number;
          conclude_timeout?: number;
          max_intents?: number;
        };
        healthcheck?: string;
        enabled?: boolean;
      }>;
    }) => {
      const response = await apiClient.put("/ai-pentest/protocol-blackboard/settings", data);
      return response.data;
    },
    updateProtocolBlackboardSettingsYAML: async (yamlText: string) => {
      const response = await apiClient.put(
        "/ai-pentest/protocol-blackboard/settings",
        yamlText,
        { headers: { "Content-Type": "application/x-yaml" } },
      );
      return response.data;
    },
    exportProtocolBlackboard: async (projectId: number | string, format: "yaml" | "json" | "timeline" = "yaml") => {
      const response = await apiClient.get(`/ai-pentest/projects/${projectId}/protocol-blackboard/export`, {
        params: { format },
        responseType: format === "json" ? "json" : "text",
      });
      return response.data;
    },
    updateProject: async (projectId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/projects/${projectId}`,
        data,
      );
      return response.data;
    },
    deleteProject: async (projectId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/projects/${projectId}`,
      );
      return response.data;
    },
    listTargets: async (projectId: number | string) => {
      const response = await apiClient.get(
        `/ai-pentest/projects/${projectId}/targets`,
      );
      return response.data;
    },
    addTargets: async (projectId: number | string, data: any) => {
      const response = await apiClient.post(
        `/ai-pentest/projects/${projectId}/targets`,
        data,
      );
      return response.data;
    },
    updateTarget: async (targetId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/targets/${targetId}`,
        data,
      );
      return response.data;
    },
    deleteTarget: async (targetId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/targets/${targetId}`,
      );
      return response.data;
    },
    startExecution: async (projectId: number | string, data?: any) => {
      const response = await longTimeoutApiClient.post(
        `/ai-pentest/projects/${projectId}/executions`,
        data || {},
      );
      return response.data;
    },
    listExecutions: async (
      projectId: number | string,
      params?: { limit?: number },
    ) => {
      const response = await apiClient.get(
        `/ai-pentest/projects/${projectId}/executions`,
        { params },
      );
      return response.data;
    },
    getExecution: async (executionId: number | string) => {
      const response = await apiClient.get(
        `/ai-pentest/executions/${executionId}`,
      );
      return response.data;
    },
    pauseExecution: async (executionId: number | string) => {
      const response = await apiClient.post(
        `/ai-pentest/executions/${executionId}/pause`,
      );
      return response.data;
    },
    resumeExecution: async (executionId: number | string) => {
      const response = await apiClient.post(
        `/ai-pentest/executions/${executionId}/resume`,
      );
      return response.data;
    },
    stopExecution: async (executionId: number | string) => {
      const response = await apiClient.post(
        `/ai-pentest/executions/${executionId}/stop`,
      );
      return response.data;
    },
    forceStopExecution: async (executionId: number | string) => {
      const response = await apiClient.post(
        `/ai-pentest/executions/${executionId}/force-stop`,
      );
      return response.data;
    },
    humanReviewExecution: async (executionId: number | string, data: any) => {
      const response = await longTimeoutApiClient.post(
        `/ai-pentest/executions/${executionId}/human-review`,
        data || {},
      );
      return response.data;
    },
    getLogs: async (
      executionId: number | string,
      params?: { since_id?: number; limit?: number; meta?: "full" | "light" },
    ) => {
      const response = await apiClient.get(
        `/ai-pentest/executions/${executionId}/logs`,
        { params },
      );
      return response.data;
    },
    getExecutionSnapshot: async (
      executionId: number | string,
      params?: {
        since_log_id?: number;
        limit?: number;
        include_targets?: boolean;
      },
    ) => {
      const response = await apiClient.get(
        `/ai-pentest/executions/${executionId}/snapshot`,
        { params },
      );
      return response.data;
    },
    getGraph: async (
      executionId: number | string,
      params?: { scope?: string },
    ) => {
      const response = await apiClient.get(
        `/ai-pentest/executions/${executionId}/graph`,
        { params },
      );
      return response.data;
    },
    getBlackboard: async (executionId: number | string) => {
      const response = await apiClient.get(
        `/ai-pentest/executions/${executionId}/blackboard`,
      );
      return response.data;
    },
    streamExecutionUrl: (executionId: number | string, since = 0) =>
      `${API_BASE_URL}/ai-pentest/executions/${executionId}/stream?since=${since}`,
    listAIProviders: async () => {
      const response = await apiClient.get(`/ai-pentest/config/ai/providers`);
      return response.data;
    },
    listAIModels: async (data: {
      provider?: string;
      base_url: string;
      api_key: string;
      custom_model?: string;
    }) => {
      const response = await apiClient.post(
        `/ai-pentest/config/ai/models`,
        data,
      );
      return response.data;
    },
    testAIConfig: async (data: {
      provider?: string;
      base_url: string;
      api_key: string;
      model?: string;
      custom_model?: string;
      config?: Record<string, any>;
    }) => {
      const response = await apiClient.post(`/ai-pentest/config/ai/test`, data);
      return response.data;
    },
    listAgentConfigs: async (params?: {
      scope?: string;
      project_id?: number | string;
    }) => {
      const response = await apiClient.get(`/ai-pentest/config/agent`, {
        params,
      });
      return response.data;
    },
    createAgentConfig: async (data: any) => {
      const response = await apiClient.post(`/ai-pentest/config/agent`, data);
      return response.data;
    },
    updateAgentConfig: async (configId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/config/agent/${configId}`,
        data,
      );
      return response.data;
    },
    deleteAgentConfig: async (configId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/config/agent/${configId}`,
      );
      return response.data;
    },
    testAgentConfig: async (configId: number | string) => {
      const response = await longTimeoutApiClient.post(
        `/ai-pentest/config/agent/${configId}/test`,
      );
      return response.data;
    },
    listMCPServers: async (params?: {
      scope?: string;
      project_id?: number | string;
    }) => {
      const response = await apiClient.get(`/ai-pentest/config/mcp`, {
        params,
      });
      return response.data;
    },
    createMCPServer: async (data: any) => {
      const response = await apiClient.post(`/ai-pentest/config/mcp`, data);
      return response.data;
    },
    updateMCPServer: async (serverId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/config/mcp/${serverId}`,
        data,
      );
      return response.data;
    },
    deleteMCPServer: async (serverId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/config/mcp/${serverId}`,
      );
      return response.data;
    },
    testMCPServer: async (serverId: number | string) => {
      const response = await apiClient.post(
        `/ai-pentest/config/mcp/${serverId}/test`,
      );
      return response.data;
    },
    listSkills: async (params?: {
      scope?: string;
      project_id?: number | string;
      stage?: string;
    }) => {
      const response = await apiClient.get(`/ai-pentest/config/skills`, {
        params,
      });
      return response.data;
    },
    createSkill: async (data: any) => {
      const response = await apiClient.post(`/ai-pentest/config/skills`, data);
      return response.data;
    },
    updateSkill: async (skillId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/config/skills/${skillId}`,
        data,
      );
      return response.data;
    },
    deleteSkill: async (skillId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/config/skills/${skillId}`,
      );
      return response.data;
    },
    listPrompts: async (params?: {
      scope?: string;
      project_id?: number | string;
      agent_config_id?: number | string;
      stage?: string;
    }) => {
      const response = await apiClient.get(`/ai-pentest/config/prompts`, {
        params,
      });
      return response.data;
    },
    createPrompt: async (data: any) => {
      const response = await apiClient.post(`/ai-pentest/config/prompts`, data);
      return response.data;
    },
    updatePrompt: async (promptId: number | string, data: any) => {
      const response = await apiClient.put(
        `/ai-pentest/config/prompts/${promptId}`,
        data,
      );
      return response.data;
    },
    deletePrompt: async (promptId: number | string) => {
      const response = await apiClient.delete(
        `/ai-pentest/config/prompts/${promptId}`,
      );
      return response.data;
    },
  },

  // 攻击链执行相关API
  executions: {
    // 获取执行状态
    getStatus: (executionId: string) =>
      apiClient.get(`/executions/${executionId}`),
    // 停止执行
    stop: (executionId: string) =>
      apiClient.post(`/executions/${executionId}/stop`),
    // 强制停止执行
    forceStop: (executionId: string) =>
      apiClient.post(`/executions/${executionId}/force-stop`),
    // 删除执行记录
    delete: async (executionId: string | number) => {
      try {
        const response = await apiClient.delete(`/executions/${executionId}`);
        return response.data;
      } catch (error) {
        console.error("删除执行记录失败:", error);
        return { success: false, message: "删除失败" };
      }
    },
    // 获取执行历史
    getHistory: (chainId?: string) =>
      apiClient.get("/executions", { params: { chain_id: chainId } }),
    // 获取执行记录列表（支持source过滤）
    getList: async (params?: {
      page?: number;
      size?: number;
      source?: string;
      project_id?: number;
    }) => {
      try {
        const response = await apiClient.get("/executions", {
          params: {
            page: params?.page || 1,
            size: params?.size || 10,
            source: params?.source || "single_target", // 默认只获取水洞模块记录
            project_id: params?.project_id,
            order: "desc",
          },
        });
        return response.data;
      } catch (error) {
        console.error("获取执行记录列表失败:", error);
        return { success: false, data: [] };
      }
    },
    // 根据项目ID获取执行记录
    getByProject: async (
      projectId: number | string,
      params?: { page?: number; size?: number; order?: string },
    ) => {
      const response = await apiClient.get("/executions", {
        params: {
          project_id: projectId,
          source: "project", // 只获取项目记录
          page: params?.page || 1,
          size: params?.size || 1,
          order: params?.order || "desc",
        },
      });
      return response.data;
    },
    // 根据项目ID和执行ID获取详细信息
    getByProjectAndId: async (
      projectId: number | string,
      executionId: string,
    ) => {
      const response = await apiClient.get(`/executions/${executionId}`, {
        params: { project_id: projectId },
      });
      return response.data;
    },
    // 🔥 获取增量更新（用于实时同步结果）
    getIncremental: async (executionId: string, since: number = 0) => {
      const response = await apiClient.get(
        `/executions/${executionId}/incremental`,
        {
          params: { since },
        },
      );
      return response.data;
    },
    // 🔥 分页查询执行结果
    getResults: async (
      executionId: string,
      dataType: string,
      cursor: number = 0,
      limit: number = 100,
      options?: { countOnly?: boolean; signal?: AbortSignal },
    ) => {
      const response = await apiClient.get(
        `/executions/${executionId}/results`,
        {
          params: {
            data_type: dataType,
            cursor,
            limit,
            count_only: options?.countOnly ? 1 : undefined,
          },
          signal: options?.signal,
        },
      );
      return response.data;
    },
    createResultsExport: async (executionId: string, dataType: string) => {
      const response = await apiClient.post(
        `/executions/${executionId}/results/export`,
        null,
        { params: { data_type: dataType } },
      );
      return response.data;
    },
    getResultsExport: async (executionId: string, jobId: string) => {
      const response = await apiClient.get(
        `/executions/${executionId}/results/export/${jobId}`,
      );
      return response.data;
    },
    cancelResultsExport: async (executionId: string, jobId: string) => {
      const response = await apiClient.post(
        `/executions/${executionId}/results/export/${jobId}/cancel`,
      );
      return response.data;
    },
    downloadResultsExport: async (executionId: string, jobId: string) => {
      const response = await apiClient.get(
        `/executions/${executionId}/results/export/${jobId}/download`,
        { responseType: "blob" },
      );
      return response;
    },
  },

  bruteForce: {
    start: (data: any) => apiClient.post("/brute-force/scan", data),
    getTasks: () => apiClient.get("/brute-force/tasks"),
    getTaskStatus: (taskId: string, since?: number) =>
      apiClient.get(
        `/brute-force/tasks/${taskId}${since ? `?since=${since}` : ""}`,
      ),
    stopTask: (taskId: string) =>
      apiClient.post(`/brute-force/tasks/${taskId}/stop`),
    getServices: () => apiClient.get("/brute-force/services"),
    getDictConfig: () => apiClient.get("/brute-force/dict-config"),
    getServiceDict: (service: string) =>
      apiClient.get(`/brute-force/dict/${service}`),
    updateServiceDict: (
      service: string,
      data: { user_content: string; pass_content: string },
    ) => apiClient.put(`/brute-force/dict/${service}`, data),
    exportResults: (taskId: string) =>
      apiClient.get(`/brute-force/tasks/${taskId}/export`),
    exportUrl: (taskId: string) => `/brute-force/tasks/${taskId}/export`,
    exec: (data: {
      host: string;
      port: number;
      service: string;
      username: string;
      password: string;
      cmd: string;
    }) => apiClient.post("/brute-force/exec", data),
  },

  // 🔥 异步任务状态查询 API（asynq + Redis）
  asyncTask: {
    getStatus: async (taskId: string, since?: number) => {
      const params = since ? { since } : undefined;
      const response = await apiClient.get(`/tasks/${taskId}/status`, {
        params,
      });
      return response.data;
    },
    getRuntime: async (
      taskId: string,
      params?: { events_since?: number; limit?: number },
    ) => {
      const response = await apiClient.get(`/tasks/${taskId}/runtime`, {
        params,
      });
      return response.data;
    },
    getResult: async (taskId: string) => {
      const response = await apiClient.get(`/tasks/${taskId}/result`);
      return response.data;
    },
    cancel: async (taskId: string) => {
      const response = await apiClient.post(`/tasks/${taskId}/cancel`);
      return response.data;
    },
  },
};

export default apiService;
