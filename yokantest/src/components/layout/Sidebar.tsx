'use client';

import { useState, useEffect, useRef } from 'react';
import { Menu, Typography, Divider, Avatar, Dropdown, Space, Button } from 'antd';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  DashboardOutlined,
  DatabaseOutlined,
  GlobalOutlined,
  BugOutlined,
  ToolOutlined,
  UserOutlined,
  SearchOutlined,
  ScanOutlined,
  FolderOutlined,
  CodeOutlined,
  SettingOutlined,
  AuditOutlined,
  ImportOutlined,
  FileTextOutlined,
  FileProtectOutlined,
  CloudOutlined,
  LogoutOutlined,
  BellOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  LinkOutlined,
  FileSearchOutlined,
  ConsoleSqlOutlined,
  DeploymentUnitOutlined
} from '@ant-design/icons';
import { ThemeToggle } from '../ThemeToggle';
import { useLanguage } from '../../contexts/LanguageContext';
import { useTaskManager, TaskStatus } from '../../contexts/TaskManagerContext';
import { TaskMonitorPanel } from './TaskMonitorPanel';

const { Title, Text } = Typography;

interface MenuItem {
  key: string;
  icon: React.ReactNode;
  label: string;
  path?: string;
}

interface SidebarProps {
  collapsed: boolean;
  toggle: () => void;
}

export function Sidebar({ collapsed, toggle }: SidebarProps) {
  const pathname = usePathname();
  const { t } = useLanguage();
  const { tasks } = useTaskManager();
  const [panelOpen, setPanelOpen] = useState(false);
  const bellRef = useRef<HTMLElement>(null);
  const [username, setUsername] = useState<string>('Admin');

  const activeTaskCount = tasks.filter(
    t => t.status === TaskStatus.RUNNING || t.status === TaskStatus.PENDING
  ).length;

  // 从localStorage读取用户信息
  useEffect(() => {
    if (typeof window !== 'undefined') {
      const userStr = localStorage.getItem('yokan_user_info');
      if (userStr) {
        try {
          const user = JSON.parse(userStr);
          setUsername(user.username || 'Admin');
        } catch (e) {
          console.error('解析用户信息失败:', e);
        }
      }
    }
  }, []);

  // 在组件内部定义菜单项，以便使用翻译函数
  const menuItems: MenuItem[] = [
    {
      key: 'dashboard',
      icon: <DashboardOutlined />,
      label: t('nav.dashboard'),
      path: '/dashboard',
    },
    {
      key: 'projects',
      icon: <FolderOutlined />,
      label: t('nav.projects'),
      path: '/projects',
    },
    {
      key: 'assets',
      icon: <DatabaseOutlined />,
      label: t('nav.assets'),
      path: '/assets',
    },
    {
      key: 'info-gathering',
      icon: <SearchOutlined />,
      label: t('nav.info-gathering'),
      path: '/info-gathering',
    },
    {
      key: 'search-engines',
      icon: <GlobalOutlined />,
      label: t('nav.search-engines'),
      path: '/search-engines',
    },
    {
      key: 'vulnerabilities',
      icon: <BugOutlined />,
      label: t('nav.vulnerabilities'),
      path: '/vulnerabilities',
    },
    {
      key: 'fingerprints',
      icon: <CloudOutlined />,
      label: t('nav.fingerprints'),
      path: '/fingerprints',
    },
    {
      key: 'ai-pentest',
      icon: <DeploymentUnitOutlined />,
      label: 'AI自动化渗透',
      path: '/ai-pentest',
    },
    // 🔥 杂工具集 - 独立侧边栏入口（单一入口，页面内用卡片展示）
    {
      key: 'misc-tools',
      icon: <FileSearchOutlined />,
      label: '杂工具集',
      path: '/misc-tools',
    },
    {
      key: 'tools-manage',
      icon: <ToolOutlined />,
      label: '工具管理',
      path: '/tools',
    },
    {
      key: 'tools-debug',
      icon: <SettingOutlined />,
      label: '外部工具调试',
      path: '/tools/debug',
    },
    {
      key: 'ai',
      icon: <GlobalOutlined />,
      label: '代理池管理',
      path: '/ai',
    },
    {
      key: 'worker-logs',
      icon: <ConsoleSqlOutlined />,
      label: 'Worker日志',
      path: '/worker-logs',
    },
  ];

  // 辅助函数移到组件内部
  function getSelectedKeys(pathname: string): string[] {
    const exact = menuItems.find(item => item.path === pathname);
    if (exact) return [exact.key];

    const prefix = menuItems
      .filter(item => item.path && pathname.startsWith(`${item.path}/`))
      .sort((a, b) => (b.path?.length || 0) - (a.path?.length || 0))[0];

    return prefix ? [prefix.key] : [];
  }

  const handleUserMenuClick = ({ key }: { key: string }) => {
    if (key === 'logout') {
      // 清除认证信息
      localStorage.removeItem('token');
      localStorage.removeItem('yokan_user_info');
      document.cookie = 'token=; path=/; max-age=0';
      // 跳转到登录页
      window.location.href = '/login';
    }
  };

  const userMenuItems = [
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      label: t('user.logout'),
    },
  ];

  // 递归转换MenuItem为Antd Menu items结构
  function toAntdItems(items: MenuItem[]): any[] {
    return items.map(item => {
      return {
        key: item.key,
        icon: item.icon,
        label: item.path ? <Link href={item.path}>{item.label}</Link> : item.label,
      };
    });
  }

  return (
    <div className="app-sidebar-root" style={{
      height: '100%',
      backgroundColor: 'var(--sidebar-bg)',
      borderRight: '1px solid var(--border)',
      display: 'flex',
      flexDirection: 'column',
      backdropFilter: 'blur(20px)',
      WebkitBackdropFilter: 'blur(20px)',
      width: collapsed ? '72px' : '220px',
      transition: 'width 0.2s ease',
    }}>
      {/* 顶部 Logo & Toggle */}
      <div className="app-sidebar-header" style={{
        height: '48px',
        padding: '0 14px',
        borderBottom: '1px solid var(--border)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: collapsed ? 'center' : 'space-between',
        flexShrink: 0,
      }}>
        {!collapsed && (
          <Text strong style={{
            color: 'var(--text-primary)',
            fontSize: '14px',
            whiteSpace: 'nowrap',
            letterSpacing: '0.04em'
          }}>
            Yokan
          </Text>
        )}
        <Button
          type="text"
          size="small"
          icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
          onClick={toggle}
          style={{
            color: 'var(--secondary)',
            fontSize: '14px',
          }}
        />
      </div>
      
      {/* 滚动菜单区域 */}
      <div style={{
        flex: 1,
        overflowY: 'auto',
        overflowX: 'hidden', // 防止横向滚动
        paddingTop: '4px'
      }} className="compact-sidebar">
        <Menu
          mode="inline"
          inlineIndent={12} // 进一步减小缩进
          style={{
            borderRight: 'none',
            backgroundColor: 'transparent',
          }}
          selectedKeys={getSelectedKeys(pathname)}
          items={toAntdItems(menuItems)}
        />
      </div>

      {/* 底部功能区域 - 极致紧凑 */}
      <div className="app-sidebar-footer" style={{
        padding: collapsed ? '12px 0' : '12px',
        borderTop: '1px solid var(--border)',
        backgroundColor: 'transparent',
        display: 'flex',
        flexDirection: 'column',
        gap: '8px',
        flexShrink: 0,
      }}>
        
        {/* 工具栏: 语言/主题/通知 */}
        <div style={{
          display: 'flex',
          justifyContent: collapsed ? 'center' : 'space-between',
          alignItems: 'center',
          flexWrap: 'nowrap',
          padding: collapsed ? '0' : '0 4px',
        }}>
          {!collapsed ? (
            <>
              <Space size={4}>
                <ThemeToggle />
              </Space>
              <Button
                ref={bellRef as React.Ref<HTMLButtonElement>}
                type="text"
                size="small"
                icon={<BellOutlined />}
                onClick={() => setPanelOpen(p => !p)}
                style={{ position: 'relative', color: 'var(--secondary)' }}
              >
                {activeTaskCount > 0 && (
                  <span style={{
                    position: 'absolute', top: 2, right: 2, width: 6, height: 6,
                    backgroundColor: 'var(--danger)', borderRadius: '50%'
                  }} />
                )}
              </Button>
            </>
          ) : (
             <Space direction="vertical" size={8} align="center">
                <ThemeToggle />
             </Space>
          )}
        </div>
        <TaskMonitorPanel open={panelOpen} onClose={() => setPanelOpen(false)} anchorRef={bellRef} />

        {/* 用户头像 - 极简模式 */}
        <Dropdown
          menu={{ items: userMenuItems, onClick: handleUserMenuClick }}
          placement={collapsed ? "bottomLeft" : "topRight"}
          arrow
          trigger={['click']}
        >
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: collapsed ? 'center' : 'flex-start',
            padding: collapsed ? '4px' : '6px 8px',
            borderRadius: '10px',
            cursor: 'pointer',
            transition: 'all 0.2s',
            border: '1px solid transparent',
          }}
          onMouseEnter={(e) => {
            e.currentTarget.style.backgroundColor = 'var(--hover-bg, rgba(255,255,255,0.05))';
            e.currentTarget.style.borderColor = 'var(--border)';
          }}
          onMouseLeave={(e) => {
            e.currentTarget.style.backgroundColor = 'transparent';
            e.currentTarget.style.borderColor = 'transparent';
          }}
          >
            <Avatar
              size={24}
              icon={<UserOutlined />}
              style={{ backgroundColor: 'var(--primary)', flexShrink: 0 }}
            />
            {!collapsed && (
              <span style={{
                marginLeft: '8px',
                color: 'var(--foreground)',
                fontSize: '13px',
                fontWeight: 500,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap'
              }}>
                {username}
              </span>
            )}
          </div>
        </Dropdown>
      </div>
    </div>
  );
}
