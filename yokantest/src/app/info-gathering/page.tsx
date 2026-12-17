'use client';

import React, { useState } from 'react';
import { Tabs, Tag } from 'antd';
import {
  LinkOutlined,
  SettingOutlined
} from '@ant-design/icons';
import { AppPageShell } from '@/components/layout/AppPageShell';
import ExploitChainManagement from './components/ExploitChainManagement';
import GlobalConfiguration from './components/GlobalConfiguration';

export default function InfoGatheringPage() {
  const [activeKey, setActiveKey] = useState('exploit-chains');

  const tabItems = [
    {
      key: 'exploit-chains',
      label: (
        <span>
          <LinkOutlined />
          攻击链管理
        </span>
      ),
      children: <ExploitChainManagement />,
    },
    {
      key: 'global-config',
      label: (
        <span>
          <SettingOutlined />
          全局配置
        </span>
      ),
      children: <GlobalConfiguration />,
    },
  ];

  return (
    <AppPageShell
      title="信息收集"
      meta={<span>{tabItems.length} 项</span>}
      badges={<Tag color="blue">编排</Tag>}
    >
      <div className="app-page-fill">
        <Tabs
          className="yokan-flex-tabs cyber-tabs app-dense-tabs full-height-tabs app-full-tabs"
          activeKey={activeKey}
          onChange={setActiveKey}
          items={tabItems}
        />
      </div>
    </AppPageShell>
  );
}
