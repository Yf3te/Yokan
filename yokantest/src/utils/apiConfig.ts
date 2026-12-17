import { frontendConsole } from '@/utils/frontendDebug';

/**
 * 动态API配置工具
 * 自动检测并使用正确的API地址
 *
 * 特性：
 * 1. 默认走「同源转发」：浏览器只访问页面自身所在的源（如 :3159），
 *    由 Next.js 的 rewrites 把 /api/v1/* 转发到后端，浏览器无需能直连后端端口
 * 2. 支持健康检查验证后端可用性
 * 3. 支持通过 NEXT_PUBLIC_API_BASE_URL 手动指定后端地址
 * 4. 无论IP如何变化都能自动适配
 *
 * 说明：早期版本把地址拼成 `http://<当前主机名>:8692/api/v1`，要求浏览器必须
 * 能直连后端的 8692 端口。一旦该端口不可达（安全组未放行、隧道只映射了前端端口、
 * VPN/代理劫持回环流量等），每个请求都会挂到 axios 超时才失败，表现为页面「一直加载」。
 * 改为同源转发后，只要页面能打开，接口就一定能通。
 */

const console = frontendConsole;

// 缓存的API地址（避免重复检测）
let cachedApiUrl: string | null = null;

/**
 * 检查后端健康状态
 * @param apiBase 形如 `http://host:port/api/v1`（或同源的 `/api/v1`）
 */
async function checkBackendHealth(apiBase: string): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000); // 3秒超时

    const response = await fetch(`${apiBase}/health`, {
      method: 'GET',
      signal: controller.signal,
      cache: 'no-cache',
    });

    clearTimeout(timeoutId);
    return response.ok;
  } catch (error) {
    return false;
  }
}

/**
 * 获取动态API基础URL
 * 优先级：环境变量（非auto） > 同源转发 > 默认值
 */
export function getApiBaseUrl(): string {
  // 如果已有缓存，直接返回
  if (cachedApiUrl) {
    return cachedApiUrl;
  }

  // 1. 检查环境变量
  const envUrl = process.env.NEXT_PUBLIC_API_BASE_URL;

  // 如果环境变量明确指定了URL（不是'auto'），直接使用
  if (envUrl && envUrl !== 'auto') {
    console.log('📡 使用环境变量配置的API地址:', envUrl);
    cachedApiUrl = envUrl;
    return envUrl;
  }

  // 2. 浏览器端：同源转发（关键修复）
  if (typeof window !== 'undefined') {
    // 用页面自身的 origin 拼 /api/v1，交给 Next.js rewrites 转发到后端。
    // 这样无论用户是 localhost、局域网 IP、域名还是隧道访问，都不需要
    // 浏览器能直连后端端口，彻底避免"接口一直转圈"。
    const apiUrl = `${window.location.origin}/api/v1`;

    console.log('🔍 自动检测模式（同源转发）');
    console.log('📍 当前访问地址:', window.location.href);
    console.log('📡 生成的API地址:', apiUrl);

    // 缓存结果
    cachedApiUrl = apiUrl;

    // 异步验证后端健康状态（同样走同源转发，不再直连后端端口）
    checkBackendHealth(apiUrl).then(isHealthy => {
      if (isHealthy) {
        console.log('✅ 后端健康检查通过');
      } else {
        console.warn('⚠️ 后端健康检查失败，请检查后端服务是否启动');
        console.warn('💡 提示：确认 Next.js 的 BACKEND_URL 指向后端，例如 http://yokan-backend:8692');
      }
    });

    return apiUrl;
  }

  // 3. 服务端渲染时的默认值（容器内应通过 BACKEND_URL 指向后端服务名）
  const serverBase = process.env.BACKEND_URL || 'http://localhost:8692';
  const defaultUrl = `${serverBase.replace(/\/+$/, '')}/api/v1`;
  console.log('📡 使用默认API地址（服务端）:', defaultUrl);
  cachedApiUrl = defaultUrl;
  return defaultUrl;
}

/**
 * 获取当前使用的API地址（用于调试）
 */
export function getCurrentApiUrl(): string {
  return getApiBaseUrl();
}

/**
 * 手动设置API地址（用于特殊情况）
 */
export function setApiBaseUrl(url: string): void {
  cachedApiUrl = url;
  console.log('✅ 手动设置API地址:', url);
}

/**
 * 清除缓存，强制重新检测
 */
export function resetApiConfig(): void {
  cachedApiUrl = null;
  console.log('🔄 API配置已重置');
}

/**
 * 验证当前API地址是否可用
 */
export async function validateCurrentApi(): Promise<boolean> {
  const apiUrl = getApiBaseUrl();
  const isHealthy = await checkBackendHealth(apiUrl);

  if (isHealthy) {
    console.log('✅ 当前API地址可用:', apiUrl);
  } else {
    console.error('❌ 当前API地址不可用:', apiUrl);
  }

  return isHealthy;
}
