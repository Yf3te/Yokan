'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Badge, Card, Spin, Tag, Tooltip } from 'antd';
import {
  AimOutlined,
  ApiOutlined,
  ApartmentOutlined,
  BugOutlined,
  CloudServerOutlined,
  CodeOutlined,
  ExperimentOutlined,
  FileSearchOutlined,
  GithubOutlined,
  GlobalOutlined,
  LinkOutlined,
  NodeIndexOutlined,
  ProjectOutlined,
  RadarChartOutlined,
  RocketOutlined,
  SafetyOutlined,
  ScanOutlined,
  SearchOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';

import { AppPageShell } from '@/components/layout/AppPageShell';
import { useDataCache, CACHE_KEYS } from '@/store/dataCache';
import { getApiBaseUrl } from '@/utils/apiConfig';

interface DashboardStats {
  projects: { total: number; active: number };
  vulnerabilities: { critical: number; high: number; medium: number; low: number; total: number };
  tools: { total: number; external: number };
  attackChains: { total: number; running: number };
  fingerprints: { total: number };
  pocs: { total: number };
}

const EMPTY_STATS: DashboardStats = {
  projects: { total: 0, active: 0 },
  vulnerabilities: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
  tools: { total: 0, external: 0 },
  attackChains: { total: 0, running: 0 },
  fingerprints: { total: 0 },
  pocs: { total: 0 },
};

function DashboardGlyph({ char, small = false }: { char: string; small?: boolean }) {
  const glyphKey = char.toLowerCase();
  return (
    <span
      className={`app-dashboard-glyph app-dashboard-glyph-${glyphKey}${small ? ' app-dashboard-glyph-small' : ''}`}
      aria-label={char}
    >
      <span className="app-dashboard-glyph-body">{char}</span>
      {[1, 2, 3].map((slice) => (
        <span key={slice} className={`app-dashboard-glyph-slice app-dashboard-glyph-slice-${slice}`}>
          <span className="app-dashboard-glyph-slice-letter">{char}</span>
        </span>
      ))}
      <span className="app-dashboard-glyph-crack app-dashboard-glyph-crack-1" />
      <span className="app-dashboard-glyph-crack app-dashboard-glyph-crack-2" />
    </span>
  );
}

function GlitchLogo() {
  const topText = 'YOKAN';
  const bottomText = 'HACK';

  return (
    <div className="app-dashboard-word-stage" aria-label="YOKAN HACK">
      <div className="app-dashboard-word-stack">
        <div className="app-dashboard-word-row">
          {topText.split('').map((char) => (
            <DashboardGlyph key={`top-${char}`} char={char} />
          ))}
        </div>
        <div className="app-dashboard-word-row">
          {bottomText.split('').map((char) => (
            <DashboardGlyph key={`bottom-${char}`} char={char} small />
          ))}
        </div>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const router = useRouter();
  const cache = useDataCache();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [currentTime, setCurrentTime] = useState(new Date());

  const loadData = async (silent = false) => {
    if (!silent) {
      setLoading(true);
    }

    try {
      const token = localStorage.getItem('token');
      const headers = { Authorization: token ? `Bearer ${token}` : '' };

      const [projectsRes, vulnsRes, toolsRes, chainsRes, fingerprintRes, pocRes] = await Promise.all([
        fetch(`${getApiBaseUrl()}/projects`, { headers }).catch(() => null),
        fetch(`${getApiBaseUrl()}/vulnerabilities`, { headers }).catch(() => null),
        fetch(`${getApiBaseUrl()}/tools`, { headers }).catch(() => null),
        fetch(`${getApiBaseUrl()}/attack-chains`, { headers }).catch(() => null),
        fetch(`${getApiBaseUrl()}/fingerprint/rules?page=1&page_size=1`, { headers }).catch(() => null),
        fetch(`${getApiBaseUrl()}/poc/count`, { headers }).catch(() => null),
      ]);

      const projectsData = projectsRes?.ok ? await projectsRes.json() : {};
      const vulnsData = vulnsRes?.ok ? await vulnsRes.json() : {};
      const toolsData = toolsRes?.ok ? await toolsRes.json() : {};
      const chainsData = chainsRes?.ok ? await chainsRes.json() : {};
      const fingerprintData = fingerprintRes?.ok ? await fingerprintRes.json() : {};
      const pocData = pocRes?.ok ? await pocRes.json() : {};

      const projects = projectsData.projects || projectsData.data?.items || [];
      const vulns = vulnsData.vulnerabilities || vulnsData.data || [];
      const tools = toolsData.data?.tools || toolsData.tools || [];
      const chains = chainsData.data?.items || chainsData.items || [];

      const nextStats: DashboardStats = {
        projects: {
          total: projects.length,
          active: projects.filter((item: any) => item.status === 'active' || item.status === 'running').length,
        },
        vulnerabilities: {
          critical: vulns.filter((item: any) => item.severity === 'critical' || item.severity === '严重').length,
          high: vulns.filter((item: any) => item.severity === 'high' || item.severity === '高危').length,
          medium: vulns.filter((item: any) => item.severity === 'medium' || item.severity === '中危').length,
          low: vulns.filter((item: any) => item.severity === 'low' || item.severity === '低危').length,
          total: vulns.length,
        },
        tools: {
          total: tools.length,
          external: tools.filter((item: any) => item.execution_type === 'external_command').length,
        },
        attackChains: {
          total: chains.length,
          running: chains.filter((item: any) => item.status === 'running').length,
        },
        fingerprints: { total: fingerprintData.data?.total || fingerprintData.total || 0 },
        pocs: { total: pocData.data?.total || pocData.total || 0 },
      };

      setStats(nextStats);
      cache.set(CACHE_KEYS.DASHBOARD_STATS, nextStats, 5 * 60 * 1000);
    } catch {
      if (!silent) {
        setStats(EMPTY_STATS);
      }
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    const cachedStats = cache.get<DashboardStats>(CACHE_KEYS.DASHBOARD_STATS);
    if (cachedStats) {
      setStats(cachedStats);
      setLoading(false);
      void loadData(true);
    } else {
      void loadData(false);
    }

    const timer = window.setInterval(() => setCurrentTime(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const resolvedStats = stats ?? EMPTY_STATS;

  const coreModules = [
    { icon: <ScanOutlined />, name: '信息收集', path: '/info-gathering', color: '#38bdf8', desc: '端口 / 子域 / 目录' },
    { icon: <NodeIndexOutlined />, name: '攻击链', path: '/projects', color: '#60a5fa', desc: '项目链路 / 执行态' },
    { icon: <ThunderboltOutlined />, name: '指纹识别', path: '/fingerprints', color: '#7dd3fc', desc: '规则 / CMS / Web 指纹' },
    { icon: <BugOutlined />, name: 'POC 测试', path: '/vulnerabilities', color: '#93c5fd', desc: '漏洞验证 / 联动' },
  ];

  const extendModules = [
    { icon: <FileSearchOutlined />, name: '文件泄露', path: '/misc-tools/file-leak', color: '#93c5fd', desc: '敏感目录 / 备份文件' },
    { icon: <GithubOutlined />, name: 'GitHub 泄露', path: '/misc-tools/github-leak', color: '#cbd5e1', desc: '代码 / 密钥扫描' },
    { icon: <ApartmentOutlined />, name: '子公司查询', path: '/misc-tools/subsidiary-query', color: '#67e8f9', desc: '企业关联资产' },
    { icon: <GlobalOutlined />, name: 'Host 碰撞', path: '/misc-tools/host-collision', color: '#60a5fa', desc: '内网资产发现' },
  ];

  const quickTools = [
    { icon: <SearchOutlined />, name: '搜索引擎', path: '/search-engines', color: '#60a5fa', desc: '语法生成' },
    { icon: <AimOutlined />, name: '水洞模块', path: '/misc-tools/single-target', color: '#7dd3fc', desc: '单/多目标水洞测试' },
    { icon: <ExperimentOutlined />, name: 'Swagger', path: '/misc-tools/swagger', color: '#38bdf8', desc: 'API 调试' },
    { icon: <CodeOutlined />, name: '正则提取', path: '/misc-tools/regex-extract', color: '#93c5fd', desc: '文本提取' },
    { icon: <LinkOutlined />, name: '文本去重', path: '/misc-tools/text-dedup', color: '#67e8f9', desc: '去重转换' },
    { icon: <ApiOutlined />, name: '文本对比', path: '/misc-tools/text-compare', color: '#c4b5fd', desc: '差异对比' },
  ];

  const statItems = [
    { label: '攻击链', value: resolvedStats.attackChains.total, icon: <NodeIndexOutlined />, color: '#38bdf8' },
    { label: '指纹规则', value: resolvedStats.fingerprints.total, icon: <SafetyOutlined />, color: '#60a5fa' },
    { label: 'POC 模板', value: resolvedStats.pocs.total, icon: <BugOutlined />, color: '#7dd3fc' },
    { label: '漏洞发现', value: resolvedStats.vulnerabilities.total, icon: <RadarChartOutlined />, color: '#93c5fd' },
  ];

  const statusBadges = useMemo(() => {
    if (!stats) return null;
    return (
      <>
        <Tag color="error">严重 {resolvedStats.vulnerabilities.critical}</Tag>
        <Tag color="orange">高危 {resolvedStats.vulnerabilities.high}</Tag>
        <Tag color="gold">中危 {resolvedStats.vulnerabilities.medium}</Tag>
      </>
    );
  }, [stats, resolvedStats.vulnerabilities.critical, resolvedStats.vulnerabilities.high, resolvedStats.vulnerabilities.medium]);

  if (loading && !stats) {
    return (
      <AppPageShell title="总览" meta={<span>{currentTime.toLocaleString('zh-CN')}</span>}>
        <div className="app-shell-loader">
          <Spin size="large" />
          <span>同步平台统计中</span>
        </div>
      </AppPageShell>
    );
  }

  return (
    <AppPageShell
      title="总览"
      meta={
        <>
          <span>{currentTime.toLocaleString('zh-CN')}</span>
          <span>活跃项目 {resolvedStats.projects.active}</span>
          <span>运行链路 {resolvedStats.attackChains.running}</span>
        </>
      }
      badges={statusBadges}
    >
      <div className="app-dashboard-shell dashboard-page-shell" style={{ height: '100%', padding: 16, display: 'flex', flexDirection: 'column', gap: 16, overflow: 'hidden' }}>
        <Card size="small" className="dashboard-card" styles={{ body: { padding: '8px 16px' } }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <div
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    background: 'var(--primary)',
                    boxShadow: '0 0 8px var(--primary)',
                  }}
                />
                <span style={{ color: 'var(--primary)', fontSize: 12, fontFamily: 'monospace' }}>系统在线</span>
              </div>
              <span style={{ color: 'var(--border)' }}>|</span>
              <span style={{ color: 'var(--text-secondary)', fontSize: 12, fontFamily: 'monospace' }}>
                {currentTime.toLocaleString('zh-CN')}
              </span>
            </div>

            <div style={{ display: 'flex', gap: 16 }}>
              <Tooltip title="项目">
                <Badge count={resolvedStats.projects.total} size="small" style={{ background: '#1890ff' }}>
                  <ProjectOutlined style={{ color: 'var(--text-secondary)', fontSize: 14 }} />
                </Badge>
              </Tooltip>
              <Tooltip title="漏洞">
                <Badge count={resolvedStats.vulnerabilities.total} size="small" style={{ background: '#ff4d4f' }}>
                  <BugOutlined style={{ color: 'var(--text-secondary)', fontSize: 14 }} />
                </Badge>
              </Tooltip>
              <Tooltip title="工具">
                <Badge count={resolvedStats.tools.total} size="small" style={{ background: 'var(--primary)' }}>
                  <ApiOutlined style={{ color: 'var(--text-secondary)', fontSize: 14 }} />
                </Badge>
              </Tooltip>
            </div>
          </div>
        </Card>

        <div
          className="app-dashboard-layout dashboard-main-grid"
          style={{
            flex: 1,
            display: 'grid',
            gridTemplateColumns: '220px 1fr 220px',
            gap: 16,
            minHeight: 0,
            overflow: 'hidden',
          }}
        >
          <div className="dashboard-side-column dashboard-side-column-left" style={{ display: 'flex', flexDirection: 'column', gap: 16, minHeight: 0, overflow: 'auto', paddingRight: 2 }}>
            <Card
              size="small"
              title={<span style={{ color: '#7dd3fc', fontSize: 12 }}><RocketOutlined /> 核心功能</span>}
              className="dashboard-card"
              styles={{
                header: { borderBottom: '1px solid var(--border)', minHeight: 36 },
                body: { padding: 8 },
              }}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {coreModules.map((item) => (
                  <div
                    key={item.name}
                    onClick={() => router.push(item.path)}
                    className="dashboard-module-item"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                      padding: '10px 12px',
                      borderRadius: 4,
                      cursor: 'pointer',
                      transition: 'all 0.2s',
                    }}
                  >
                    <span style={{ fontSize: 16, color: item.color }}>{item.icon}</span>
                    <div style={{ flex: 1 }}>
                      <div style={{ fontSize: 13, color: 'var(--text-primary)' }}>{item.name}</div>
                      <div style={{ fontSize: 10, color: 'var(--text-secondary)' }}>{item.desc}</div>
                    </div>
                  </div>
                ))}
              </div>
            </Card>

            <Card
              size="small"
              title={<span style={{ color: '#7dd3fc', fontSize: 12 }}><ApiOutlined /> 快捷工具</span>}
              className="dashboard-card"
              styles={{
                header: { borderBottom: '1px solid var(--border)', minHeight: 36 },
                body: { padding: 8 },
              }}
            >
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 6 }}>
                {quickTools.map((item) => (
                  <Tooltip key={item.name} title={item.desc}>
                    <div
                      onClick={() => router.push(item.path)}
                      className="dashboard-module-item"
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 6,
                        padding: '8px 10px',
                        borderRadius: 4,
                        cursor: 'pointer',
                        transition: 'all 0.2s',
                      }}
                    >
                      <span style={{ fontSize: 12, color: item.color }}>{item.icon}</span>
                      <span style={{ fontSize: 11, color: 'var(--text-primary)' }}>{item.name}</span>
                    </div>
                  </Tooltip>
                ))}
              </div>
            </Card>
          </div>

          <div className="dashboard-center-stage" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: 0, overflow: 'hidden' }}>
            <GlitchLogo />
          </div>

          <div className="dashboard-side-column dashboard-side-column-right" style={{ display: 'flex', flexDirection: 'column', gap: 16, minHeight: 0, overflow: 'auto', paddingLeft: 2 }}>
            <Card
              size="small"
              title={<span style={{ color: '#93c5fd', fontSize: 12 }}><CloudServerOutlined /> 扩展功能</span>}
              className="dashboard-card"
              styles={{
                header: { borderBottom: '1px solid var(--border)', minHeight: 36 },
                body: { padding: 8 },
              }}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {extendModules.map((item) => (
                  <div
                    key={item.name}
                    onClick={() => router.push(item.path)}
                    className="dashboard-module-item"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'flex-end',
                      gap: 10,
                      padding: '10px 12px',
                      borderRadius: 4,
                      cursor: 'pointer',
                      transition: 'all 0.2s',
                    }}
                  >
                    <div style={{ flex: 1, textAlign: 'right' }}>
                      <div style={{ fontSize: 13, color: 'var(--text-primary)' }}>{item.name}</div>
                      <div style={{ fontSize: 10, color: 'var(--text-secondary)' }}>{item.desc}</div>
                    </div>
                    <span style={{ fontSize: 16, color: item.color }}>{item.icon}</span>
                  </div>
                ))}
              </div>
            </Card>

            <Card
              size="small"
              title={<span style={{ color: '#7dd3fc', fontSize: 12 }}><RadarChartOutlined /> 数据统计</span>}
              className="dashboard-card"
              styles={{
                header: { borderBottom: '1px solid var(--border)', minHeight: 36 },
                body: { padding: 8 },
              }}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {statItems.map((item) => (
                  <div
                    key={item.label}
                    className="dashboard-stat-item"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '8px 12px',
                      borderRadius: 4,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontSize: 12, color: item.color }}>{item.icon}</span>
                      <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{item.label}</span>
                    </div>
                    <span style={{ fontSize: 16, color: item.color, fontFamily: 'monospace', fontWeight: 600 }}>
                      {item.value.toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        </div>
      </div>
    </AppPageShell>
  );
}
