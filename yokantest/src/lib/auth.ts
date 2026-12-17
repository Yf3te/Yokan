/**
 * 认证服务
 * 处理登录和令牌管理
 */

import { getApiBaseUrl } from '@/utils/apiConfig';

const USER_KEY = 'yokan_user_info';

// 获取 API 基础 URL（去掉 /api/v1 后缀，因为这里需要完整的路径）
function getApiBaseUrlWithoutPath(): string {
  const apiUrl = getApiBaseUrl();
  return apiUrl.replace('/api/v1', '');
}

export interface LoginCredentials {
  username: string;
  password: string;
}

export interface AuthResponse {
  success: boolean;
  user?: {
    id: string;
    username: string;
    role: string;
  };
  message?: string;
}

/**
 * 登录
 */
export async function login(credentials: LoginCredentials): Promise<AuthResponse> {
  try {
    const apiBaseUrl = getApiBaseUrlWithoutPath();
    console.log('[Auth] 开始登录请求...');
    console.log('[Auth] API地址:', `${apiBaseUrl}/api/v1/auth/login`);
    
    // 发送登录请求 - 不使用credentials:include，因为我们用localStorage存储token
    const response = await fetch(`${apiBaseUrl}/api/v1/auth/login`, {
      method: 'POST',
      mode: 'cors', // 明确指定CORS模式
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify({
        username: credentials.username,
        password: credentials.password,
      }),
    });
    
    const data = await response.json();
    console.log('[Auth] 登录响应:', data);
    
    if (response.ok && data.success) {
      // 保存token到localStorage（用于API请求）
      if (data.data && data.data.token) {
        localStorage.setItem('token', data.data.token);
        console.log('[Auth] Token已保存到localStorage');
        
        // 设置Cookie（用于前端路由鉴权）
        document.cookie = `token=${data.data.token}; path=/; max-age=86400; SameSite=Lax`;
        console.log('[Auth] Token已设置到Cookie');
      }
      
      // 保存用户信息
      if (data.user) {
        localStorage.setItem(USER_KEY, JSON.stringify(data.user));
        console.log('[Auth] 用户信息已保存');
      }
      
      return {
        success: true,
        user: data.user,
        message: data.message || '登录成功'
      };
    } else {
      console.error('[Auth] 登录失败:', data.message);
      return {
        success: false,
        message: data.message || '登录失败'
      };
    }
  } catch (error) {
    console.error('[Auth] 登录请求异常:', error);
    return {
      success: false,
      message: error instanceof Error ? error.message : '网络错误，请稍后重试'
    };
  }
}

/**
 * 登出
 */
export function logout(): void {
  console.log('[Auth] 开始登出...');
  
  // 清除localStorage中的token和用户信息
  localStorage.removeItem('token');
  localStorage.removeItem(USER_KEY);
  
  // 清除Cookie
  document.cookie = 'token=; path=/; max-age=0';
  
  // 调用后端登出API
  const apiBaseUrl = getApiBaseUrlWithoutPath();
  fetch(`${apiBaseUrl}/api/v1/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  }).finally(() => {
    console.log('[Auth] 登出完成，跳转到登录页');
    window.location.href = '/login';
  });
}

/**
 * 获取当前用户信息
 */
export function getCurrentUser(): any | null {
  if (typeof window === 'undefined') return null;
  const userStr = localStorage.getItem(USER_KEY);
  return userStr ? JSON.parse(userStr) : null;
}

/**
 * 检查是否已登录（简化版，检查用户信息）
 */
export function isAuthenticated(): boolean {
  return !!getCurrentUser();
}

/**
 * ✅ 简化的API请求（自动携带HttpOnly Cookie）
 */
export async function authenticatedFetch(
  path: string,
  options: RequestInit = {}
): Promise<Response> {
  const headers = new Headers(options.headers);
  headers.set('Content-Type', 'application/json');
  
  const apiBaseUrl = getApiBaseUrlWithoutPath();
  return fetch(`${apiBaseUrl}${path}`, {
    ...options,
    credentials: 'include', // ✅ 自动携带HttpOnly Cookie
    headers,
  });
}