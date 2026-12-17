import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  reactStrictMode: true,
  // 恢复类型检查和ESLint检查
  typescript: {
    ignoreBuildErrors: false,
  },
  eslint: {
    ignoreDuringBuilds: false,
  },
  // 禁用CSS优化，避免使用critters
  experimental: {
    optimizeCss: false,
    proxyTimeout: 3600000, // 60分钟代理超时（支持大规模CIDR扫描）
  },
  async rewrites() {
    // Docker环境通过容器名访问后端，本地模式用localhost
    const backendUrl = process.env.BACKEND_URL || 'http://localhost:8692';
    
    return [
      {
        source: '/api/icp',
        destination: `${backendUrl}/api/icp`
      },
      {
        source: '/api/info-gathering/icp',
        destination: `${backendUrl}/api/icp`
      },
      {
        source: '/api/v1/:path*',
        destination: `${backendUrl}/api/v1/:path*`
      }
    ]
  },
  // 允许跨域请求
  async headers() {
    return [
      {
        source: '/api/:path*',
        headers: [
          { key: 'Access-Control-Allow-Credentials', value: 'true' },
          { key: 'Access-Control-Allow-Origin', value: '*' },
          { key: 'Access-Control-Allow-Methods', value: 'GET,OPTIONS,PATCH,DELETE,POST,PUT' },
          { key: 'Access-Control-Allow-Headers', value: 'X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version' },
        ],
      },
    ]
  }
};

export default nextConfig;
