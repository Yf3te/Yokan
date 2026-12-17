'use client';

import { useState } from 'react';
import { Layout } from 'antd';
import { Sidebar } from './Sidebar';
import { usePathname } from 'next/navigation';
import ParticleNetwork from '../ui/ParticleNetwork';

const { Content, Sider } = Layout;

export function AppLayout({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  const pathname = usePathname();

  // 认证前入口页面不显示导航，但显示粒子背景
  if (pathname === '/login' || pathname === '/') {
    return (
      <>
        <ParticleNetwork />
        {children}
      </>
    );
  }

  return (
    <Layout
      className="app-shell"
      style={{
        height: '100dvh',
        minWidth: 'var(--app-shell-min-width)',
        overflowX: 'auto',
        overflowY: 'hidden',
      }}
    >
      {/* 粒子网络背景 */}
      <ParticleNetwork />
      <Sider
        className="app-shell-sider"
        trigger={null}
        collapsible
        collapsed={collapsed}
        collapsedWidth={72}
        width={220}
        theme="light"
        style={{
          overflow: 'hidden', // Sidebar 内部处理滚动
          height: '100dvh',
          flexShrink: 0,
          zIndex: 100,
          backgroundColor: 'transparent',
          boxShadow: 'none',
        }}
      >
        <Sidebar collapsed={collapsed} toggle={() => setCollapsed(!collapsed)} />
      </Sider>
      
      <Layout
        className="app-shell-main"
        style={{
        minWidth: 0,
        flex: '1 0 auto',
        transition: 'all 0.2s ease',
        height: '100dvh',
        overflowX: 'visible',
        overflowY: 'hidden',
        backgroundColor: 'transparent', // 透出 body 背景
      }}>
        <Content
          className="app-shell-content"
          style={{
            margin: 0,
            padding: 0,
            backgroundColor: 'transparent',
            height: '100dvh',
            overflowX: 'visible',
            overflowY: 'hidden', // 纵向仍由内部组件控制
            borderRadius: 0,
            display: 'flex',
            flexDirection: 'column'
          }}
        >
          <div className="app-route-frame">{children}</div>
        </Content>
      </Layout>
    </Layout>
  );
}
