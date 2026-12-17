'use client';

import React from 'react';
import {
  ApiOutlined,
  ApartmentOutlined,
  BugOutlined,
  CodeOutlined,
  FileSearchOutlined,
  GithubOutlined,
  GlobalOutlined,
  ScanOutlined,
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';

const toolGroups = [
  {
    title: '采集与资产',
    items: [
      { name: '端口扫描', path: '/info-gathering/port-scan', color: '#00d4ff', code: 'PORT', icon: <ScanOutlined /> },
      { name: 'Host 碰撞', path: '/info-gathering/host-collision', color: '#13c2c2', code: 'HOST', icon: <GlobalOutlined /> },
      { name: '子公司查询', path: '/tools/subsidiary-query', color: '#52c41a', code: 'ORG', icon: <ApartmentOutlined /> },
      { name: '文件泄露', path: '/misc-tools/file-leak', color: '#fa8c16', code: 'LEAK', icon: <FileSearchOutlined /> },
    ],
  },
  {
    title: '文本与整理',
    items: [
      { name: '文本去重', path: '/info-gathering/text-dedup', color: '#722ed1', code: 'DEDUP', icon: <CodeOutlined /> },
      { name: '文本对比', path: '/info-gathering/text-compare', color: '#faad14', code: 'DIFF', icon: <CodeOutlined /> },
      { name: '正则提取', path: '/info-gathering/regex-extract', color: '#1890ff', code: 'REGEX', icon: <CodeOutlined /> },
    ],
  },
  {
    title: '接口与验证',
    items: [
      { name: 'Swagger', path: '/info-gathering/swagger', color: '#2f54eb', code: 'API', icon: <ApiOutlined /> },
      { name: 'GitHub 泄露', path: '/info-gathering/github-leak', color: '#24292e', code: 'GIT', icon: <GithubOutlined /> },
      { name: '水洞模块', path: '/info-gathering/single-target', color: '#eb2f96', code: 'WEB', icon: <BugOutlined /> },
    ],
  },
];

export default function ToolsGallery() {
  const router = useRouter();

  return (
    <div className="tool-pane-stack">
      {toolGroups.map((group) => (
        <div key={group.title} className="app-launch-section">
          <div className="app-launch-section-head">
            <span>{group.title}</span>
            <span>{group.items.length}</span>
          </div>
          <div className="app-launch-grid">
            {group.items.map((tool) => (
              <div
                key={tool.path}
                className="app-launch-card"
                onClick={() => router.push(tool.path)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    router.push(tool.path);
                  }
                }}
                role="button"
                tabIndex={0}
                style={{ borderLeft: `3px solid ${tool.color}` }}
              >
                <div className="app-launch-card-header">
                  <div className="app-launch-card-title">
                    <span className="icon" style={{ color: tool.color }}>
                      {tool.icon}
                    </span>
                    <span>{tool.name}</span>
                  </div>
                  <span className="app-launch-card-meta">{tool.code}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
