'use client';

import { Layout, Button } from 'antd';
import { MenuFoldOutlined, MenuUnfoldOutlined } from '@ant-design/icons';
import { useTheme } from 'next-themes';

const { Header } = Layout;

interface AppHeaderProps {
  collapsed: boolean;
  toggle: () => void;
}

export function AppHeader({ collapsed, toggle }: AppHeaderProps) {
  const { theme, setTheme } = useTheme();

  return (
    <Header
      style={{
        padding: '0 16px',
        background: 'var(--card-bg)',
        borderBottom: '1px solid var(--border)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
      }}
    >
      <Button
        type="text"
        icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
        onClick={toggle}
        style={{
          fontSize: '16px',
          width: 64,
          height: 64,
          color: 'var(--text)',
        }}
      />
      
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
        <Button
          type="text"
          onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          style={{
            color: 'var(--text)',
          }}
        >
          {theme === 'dark' ? '🌞' : '🌙'}
        </Button>
      </div>
    </Header>
  );
}


