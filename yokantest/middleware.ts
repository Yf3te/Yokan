import { NextRequest, NextResponse } from 'next/server';

/**
 * Next.js 中间件 - 前端路由鉴权
 * 功能：
 * 1. 检查用户是否已登录（通过Cookie中的token）
 * 2. 未登录用户重定向到登录页
 * 3. 已登录用户允许访问
 */
export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  
  // 从Cookie中获取token
  const token = request.cookies.get('token')?.value;
  
  // 公开路径列表（不需要登录即可访问）
  const publicPaths = [
    '/login',
    '/register',
    '/_next',
    '/api',
    '/favicon.ico',
    '/static',
    '/images',
  ];
  
  // 检查当前路径是否为公开路径
  const isPublicPath = publicPaths.some(path => pathname.startsWith(path));
  
  // 如果是公开路径，直接放行
  if (isPublicPath) {
    return NextResponse.next();
  }
  
  // 如果没有token，重定向到登录页
  if (!token) {
    console.log(`[Middleware] 未授权访问: ${pathname}, 重定向到登录页`);
    const loginUrl = request.nextUrl.clone();
    loginUrl.pathname = '/login';
    loginUrl.searchParams.set('redirect', pathname); // 保存原始路径，登录后跳转回来
    return NextResponse.redirect(loginUrl);
  }
  
  // 有token，允许访问
  console.log(`[Middleware] 已授权访问: ${pathname}`);
  return NextResponse.next();
}

export const config = {
  matcher: [
    /*
     * 匹配所有路径，除了：
     * - /api (API routes)
     * - /_next/static (static files)
     * - /_next/image (image optimization files)
     * - /favicon.ico (favicon file)
     * - /public (public files)
     */
    '/((?!api|_next/static|_next/image|favicon.ico|public).*)',
  ],
};