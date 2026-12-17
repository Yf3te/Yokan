'use client';

import React, { useState, useEffect } from 'react';
import { Tabs, Tag } from 'antd';
import {
  BugOutlined,
  ScanOutlined,
  FileAddOutlined
} from '@ant-design/icons';
import { AppPageShell } from '@/components/layout/AppPageShell';
import VulnerabilityPOCManagement from './components/VulnerabilityPOCManagement';
import VulnerabilityEngine from './components/VulnerabilityEngine';
import POCGenerator from './components/POCGenerator';

export default function VulnerabilitiesPage() {
  const [activeKey, setActiveKey] = useState('poc-management');

  // 监听标签页切换事件和URL参数
  useEffect(() => {
    // 检查URL参数
    const urlParams = new URLSearchParams(window.location.search);
    const tab = urlParams.get('tab');
    if (tab === 'engine') {
      setActiveKey('engine');
    }

    const handleTabSwitch = (event: any) => {
      if (event.detail === 'engine') {
        setActiveKey('engine');
      }
    };

    window.addEventListener('switchToTab', handleTabSwitch);

    return () => {
      window.removeEventListener('switchToTab', handleTabSwitch);
    };
  }, []);

  const tabItems = [
    {
      key: 'poc-management',
      label: (
        <span>
          <BugOutlined />
          漏洞POC
        </span>
      ),
      children: <VulnerabilityPOCManagement />,
    },
    {
      key: 'poc-generator',
      label: (
        <span>
          <FileAddOutlined />
          POC生成器
        </span>
      ),
      children: <POCGenerator />,
    },
    {
      key: 'engine',
      label: (
        <span>
          <ScanOutlined />
          POC测试
        </span>
      ),
      children: <VulnerabilityEngine />,
    },
  ];

  return (
    <AppPageShell
      title="漏洞工作台"
      meta={<span>{tabItems.length} 项</span>}
      badges={<Tag color="red">POC</Tag>}
    >
      <Tabs
        activeKey={activeKey}
        onChange={setActiveKey}
        items={tabItems}
        destroyOnHidden={false}
        style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}
        className="full-height-tabs cyber-tabs app-dense-tabs"
      />
    </AppPageShell>
  );
}
