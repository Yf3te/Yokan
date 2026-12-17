'use client';

import React, { useState } from 'react';
import { Tabs, Tag } from 'antd';
import {
  DatabaseOutlined,
  SettingOutlined,
  SearchOutlined,
  BugOutlined,
  LinkOutlined,
  SecurityScanOutlined
} from '@ant-design/icons';
import { AppPageShell } from '@/components/layout/AppPageShell';
import { useSessionState } from '@/hooks/useSessionState';
import FingerprintManagement from './components/FingerprintManagement';
import FingerprintEngineConfig from './components/FingerprintEngineConfig';
import FingerprintEngine from './components/FingerprintEngine';
import AutoPOCScanResults from './components/AutoPOCScanResults';
import FingerprintToPOC from './components/FingerprintToPOC';

export default function FingerprintsPage() {
  const [activeKey, setActiveKey] = useSessionState('fp_page_active_tab', 'management');
  const [fingerprintResults, setFingerprintResults] = useState<any[]>([]);

  // 🔥 使用useSessionState持久化指纹引擎结果，页面切换后不丢失
  const [fingerprintEngineResults, setFingerprintEngineResults] = useSessionState<any[]>('fp_engine_cached_results', []);

  // 🔥 POC扫描数据状态
  const [pocScanData, setPocScanData] = useState<{fingerprints: any[], url: string, timestamp: number} | null>(null);

  // 监听URL参数变化
  React.useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search);
    const tab = urlParams.get('tab');
    if (tab) {
      setActiveKey(tab);
    }
  }, []);

  // 🔥 简化：移除localStorage监听

  // 🔥 监听POC扫描按钮点击事件，切换到指纹到POC标签页
  React.useEffect(() => {
    const handleSwitchToPOCTab = (event: CustomEvent) => {
      console.log('🔄 主页面收到切换到POC标签页事件:', event.detail);
      console.log('🔄 当前activeKey:', activeKey);

      // 保存POC扫描数据到状态
      if (event.detail) {
        console.log('💾 原始POC扫描数据:', event.detail);
        console.log('💾 fingerprints类型:', typeof event.detail.fingerprints);
        console.log('💾 fingerprints是否为数组:', Array.isArray(event.detail.fingerprints));

        // 🔥 确保fingerprints是数组格式
        let fingerprintsArray = event.detail.fingerprints;

        // 如果不是数组，尝试转换
        if (!Array.isArray(fingerprintsArray)) {
          console.warn('⚠️ fingerprints不是数组，尝试转换:', fingerprintsArray);

          if (typeof fingerprintsArray === 'string') {
            // 如果是字符串，尝试JSON解析或按逗号分割
            try {
              const parsed = JSON.parse(fingerprintsArray);
              fingerprintsArray = Array.isArray(parsed) ? parsed : [parsed];
            } catch {
              fingerprintsArray = fingerprintsArray.split(',').map((s: string) => s.trim()).filter(Boolean);
            }
          } else if (fingerprintsArray && typeof fingerprintsArray === 'object') {
            // 如果是对象，转为数组
            fingerprintsArray = [fingerprintsArray];
          } else {
            fingerprintsArray = [];
          }

          console.log('✅ 转换后的fingerprints:', fingerprintsArray);
        }

        const validatedData = {
          ...event.detail,
          fingerprints: fingerprintsArray
        };

        console.log('💾 保存验证后的POC扫描数据到状态:', validatedData);
        setPocScanData(validatedData);
      }

      setActiveKey('fingerprint-to-poc');
      console.log('✅ 已设置activeKey为: fingerprint-to-poc');
    };

    window.addEventListener('switchToPOCTab', handleSwitchToPOCTab as EventListener);
    return () => {
      window.removeEventListener('switchToPOCTab', handleSwitchToPOCTab as EventListener);
    };
  }, []);

  // 🔥 监听切换到扫描结果标签页事件
  React.useEffect(() => {
    const handleSwitchToScanResults = (event: CustomEvent) => {
      console.log('🔄 主页面收到切换到扫描结果标签页事件:', event.detail);
      setActiveKey('scan-results');
      console.log('✅ 已设置activeKey为: scan-results');
    };

    window.addEventListener('switchToScanResults', handleSwitchToScanResults as EventListener);
    return () => {
      window.removeEventListener('switchToScanResults', handleSwitchToScanResults as EventListener);
    };
  }, []);

  // 🔥 处理指纹引擎结果更新
  const handleFingerprintEngineResults = (results: any[]) => {
    setFingerprintEngineResults(results);
  };

  const tabItems = [
    {
      key: 'management',
      label: (
        <span>
          <DatabaseOutlined />
          指纹管理
        </span>
      ),
      children: <FingerprintManagement />,
    },
    {
      key: 'engine-config',
      label: (
        <span>
          <SettingOutlined />
          指纹引擎配置
        </span>
      ),
      children: <FingerprintEngineConfig />,
    },
    {
      key: 'engine',
      label: (
        <span>
          <SearchOutlined />
          指纹引擎
        </span>
      ),
      children: <FingerprintEngine
        onResultsUpdate={handleFingerprintEngineResults}
        cachedResults={fingerprintEngineResults}
      />,
    },
    {
      key: 'fingerprint-to-poc',
      label: (
        <span>
          <LinkOutlined />
          指纹到POC映射
        </span>
      ),
      children: <FingerprintToPOC fingerprintResults={fingerprintEngineResults} pocScanData={pocScanData} />,
    },
    {
      key: 'scan-results',
      label: (
        <span>
          <SecurityScanOutlined />
          扫描结果
        </span>
      ),
      children: <AutoPOCScanResults fingerprintResults={fingerprintEngineResults} />,
    },
  ];

  return (
    <AppPageShell
      title="指纹"
      meta={<span>{tabItems.length} 项</span>}
      badges={<Tag color="cyan">规则</Tag>}
    >
      <div className="app-page-fill">
        <Tabs
          activeKey={activeKey}
          onChange={setActiveKey}
          items={tabItems}
          destroyOnHidden={false}
          className="full-height-tabs cyber-tabs app-dense-tabs app-full-tabs"
        />
      </div>
    </AppPageShell>
  );
}
