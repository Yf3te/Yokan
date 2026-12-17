'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  App,
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Modal,
  Progress,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ClearOutlined,
  CopyOutlined,
  DeleteOutlined,
  PlusOutlined,
  ReloadOutlined,
  SyncOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { AppPageShell } from '@/components/layout/AppPageShell';
import apiService from '@/app/api/apiService';
import styles from './ProxyPoolPage.module.css';

interface ProxyPoolProxy {
  id: string;
  url: string;
  source: string;
  note?: string;
  country?: string;
  region?: string;
  city?: string;
  enabled: boolean;
  status: 'unknown' | 'alive' | 'dead' | string;
  latency_ms?: number;
  last_checked_at?: string;
  last_error?: string;
  last_egress_ip?: string;
  last_direct_ip?: string;
  fail_count?: number;
  success_count?: number;
}

interface ProxyPoolConfig {
  enabled: boolean;
  strategy: 'round_robin' | 'random' | 'fastest' | string;
  rotation_interval_seconds: number;
  healthcheck_url: string;
  timeout_ms: number;
  apply_to: Record<string, boolean>;
  proxies: ProxyPoolProxy[];
  updated_at?: string;
}

interface ProxyPoolTestTask {
  task_id: string;
  status: 'running' | 'completed' | 'failed' | string;
  message?: string;
  total: number;
  enabled: number;
  processed: number;
  alive: number;
  dead: number;
  unknown: number;
  timeout_ms?: number;
  concurrency?: number;
  data?: ProxyPoolConfig;
}

interface ProxyGatewayInfo {
  enabled: boolean;
  socks_url: string;
  http_url: string;
  health_url: string;
  no_proxy: string;
  upstream_count: number;
  fail_closed: boolean;
  commands?: string[];
}

const defaultConfig: ProxyPoolConfig = {
  enabled: false,
  strategy: 'round_robin',
  rotation_interval_seconds: 60,
  healthcheck_url: 'https://www.baidu.com',
  timeout_ms: 5000,
  apply_to: {
    third_party_api: true,
    target_probe: true,
    fingerprint: true,
    site_screenshot: true,
    file_leak: true,
    subdomain: true,
    icp: true,
  },
  proxies: [],
};

const applyOptions = [
  { label: '第三方 API', value: 'third_party_api' },
  { label: '目标探测', value: 'target_probe' },
  { label: '指纹识别', value: 'fingerprint' },
  { label: '截图/浏览器', value: 'site_screenshot' },
  { label: '文件泄漏', value: 'file_leak' },
  { label: '子域名', value: 'subdomain' },
  { label: 'ICP', value: 'icp' },
];

const statusTag = (status?: string) => {
  switch (status) {
    case 'alive':
      return <Tag color="green">成功</Tag>;
    case 'dead':
      return <Tag color="red">失败</Tag>;
    default:
      return <Tag>未测</Tag>;
  }
};

// 代理拉取是逐源进行的，任何一个来源都可能因为「不可达 / 缺 API Key / 无结果」
// 而单独失败。只显示「新增 0 个代理」无法定位原因，这里把每源状态摆出来。
const sourceStatLabel = (status?: string) => {
  switch (status) {
    case 'ok':
      return '成功';
    case 'empty':
      return '无结果';
    case 'skipped':
      return '已跳过';
    default:
      return '失败';
  }
};

const sourceStatColor = (status?: string) => {
  switch (status) {
    case 'ok':
      return 'green';
    case 'empty':
      return 'orange';
    case 'skipped':
      return 'default';
    default:
      return 'red';
  }
};

const countProxyStatus = (proxies: ProxyPoolProxy[] = []) => ({
  total: proxies.length,
  enabled: proxies.filter(item => item.enabled).length,
  alive: proxies.filter(item => item.status === 'alive').length,
  dead: proxies.filter(item => item.status === 'dead').length,
  unknown: proxies.filter(item => !item.status || item.status === 'unknown').length,
});

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

const mergeRunningTestConfig = (current: ProxyPoolConfig, taskData: ProxyPoolConfig): ProxyPoolConfig => {
  const currentProxies = current.proxies?.length ? current.proxies : taskData.proxies || [];
  const taskByID = new Map((taskData.proxies || []).map(item => [item.id, item]));
  const taskByURL = new Map((taskData.proxies || []).map(item => [item.url, item]));
  return {
    ...current,
    proxies: currentProxies.map(item => {
      const tested = taskByID.get(item.id) || taskByURL.get(item.url);
      if (!tested) return item;
      return {
        ...item,
        status: tested.status,
        latency_ms: tested.latency_ms,
        last_checked_at: tested.last_checked_at,
        last_error: tested.last_error,
        last_egress_ip: tested.last_egress_ip,
        last_direct_ip: tested.last_direct_ip,
        fail_count: tested.fail_count,
        success_count: tested.success_count,
      };
    }),
  };
};

export default function ProxyPoolPage() {
  const { message } = App.useApp();
  const [config, setConfig] = useState<ProxyPoolConfig>(defaultConfig);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [manualText, setManualText] = useState('');
  const [manualSource, setManualSource] = useState('manual');
  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState('usable');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [testProgress, setTestProgress] = useState<ProxyPoolTestTask | null>(null);
  const [gatewayOpen, setGatewayOpen] = useState(false);
  const [gatewayLoading, setGatewayLoading] = useState(false);
  const [gatewayInfo, setGatewayInfo] = useState<ProxyGatewayInfo | null>(null);
  const mountedRef = useRef(true);
  const pollingTaskRef = useRef('');

  const summary = useMemo(() => countProxyStatus(config.proxies || []), [config.proxies]);
  const testPercent = useMemo(() => {
    if (!testProgress?.enabled) return 0;
    return Math.min(100, Math.round((testProgress.processed / testProgress.enabled) * 100));
  }, [testProgress]);

  const sourceOptions = useMemo(() => {
    const sources = Array.from(new Set((config.proxies || []).map(item => item.source || 'manual')));
    return sources.sort((a, b) => a.localeCompare(b));
  }, [config.proxies]);

  const filteredProxies = useMemo(() => {
    const word = keyword.trim().toLowerCase();
    return (config.proxies || []).filter(item => {
      const status = item.status || 'unknown';
      if (statusFilter === 'usable' && status === 'dead') return false;
      if (statusFilter !== 'all' && statusFilter !== 'usable' && status !== statusFilter) return false;
      if (sourceFilter !== 'all' && (item.source || 'manual') !== sourceFilter) return false;
      if (!word) return true;
      return [item.url, item.source, item.country, item.region, item.city, item.note, item.last_error]
        .filter(Boolean)
        .some(value => String(value).toLowerCase().includes(word));
    });
  }, [config.proxies, keyword, sourceFilter, statusFilter]);

  const updateProxyInConfig = (id: string, patch: Partial<ProxyPoolProxy>) => {
    const next = {
      ...config,
      proxies: (config.proxies || []).map(item => item.id === id ? { ...item, ...patch } : item),
    };
    setConfig(next);
    return next;
  };

  const replaceProxyList = (proxies: ProxyPoolProxy[], tip: string) => {
    persistConfig({ ...config, proxies }, tip);
  };

  const bulkSetEnabled = (enabled: boolean, onlyVisible = false) => {
    const ids = new Set((onlyVisible ? filteredProxies : config.proxies || []).map(item => item.id));
    const nextProxies = (config.proxies || []).map(item => ids.has(item.id) ? { ...item, enabled } : item);
    replaceProxyList(nextProxies, enabled ? '代理已批量启用' : '代理已批量停用');
  };

  const removeDeadProxies = () => {
    const nextProxies = (config.proxies || []).filter(item => item.status !== 'dead');
    const removed = (config.proxies || []).length - nextProxies.length;
    if (!removed) {
      message.info('没有失效代理需要清理');
      return;
    }
    replaceProxyList(nextProxies, `已清理 ${removed} 个失效代理`);
  };

  const resetFilters = () => {
    setKeyword('');
    setStatusFilter('usable');
    setSourceFilter('all');
  };

  const normalizeTestTask = (payload: any): ProxyPoolTestTask | null => {
    const task = payload?.task || payload;
    if (!task?.task_id) return null;
    return task as ProxyPoolTestTask;
  };

  const applyTestTaskSnapshot = (task: ProxyPoolTestTask) => {
    if (!mountedRef.current) return;
    setTestProgress(task);
    if (task.data) {
      setConfig(prev => {
        const taskConfig = { ...defaultConfig, ...task.data };
        return task.status === 'running'
          ? mergeRunningTestConfig({ ...defaultConfig, ...prev }, taskConfig)
          : taskConfig;
      });
    }
  };

  const pollTestProgress = async (taskId: string, showFinalMessage = true) => {
    pollingTaskRef.current = taskId;
    let transientFailures = 0;
    while (mountedRef.current && pollingTaskRef.current === taskId) {
      try {
        const res = await apiService.proxyPool.testProgress(taskId);
        const task = normalizeTestTask(res);
        if (!task) throw new Error('进度响应格式异常');
        transientFailures = 0;
        applyTestTaskSnapshot(task);
        if (task.status !== 'running') {
          pollingTaskRef.current = '';
          setTesting(false);
          if (task.data) setStatusFilter('usable');
          if (showFinalMessage) {
            if (task.status === 'completed') {
              message.success(
                `批量检测完成：已测 ${task.processed}/${task.enabled}，成功 ${task.alive}，失败 ${task.dead}；默认隐藏失败`
              );
            } else {
              message.error(task.message || '代理批量检测失败');
            }
          }
          return task;
        }
      } catch (error: any) {
        transientFailures++;
        if (transientFailures >= 3) {
          pollingTaskRef.current = '';
          setTesting(false);
          message.error(error?.message || '读取测活进度失败');
          return null;
        }
      }
      await sleep(1000);
    }
    return null;
  };

  const loadConfig = async () => {
    setLoading(true);
    try {
      const res = await apiService.proxyPool.getConfig();
      setConfig({ ...defaultConfig, ...(res?.data || {}) });
      const task = normalizeTestTask(res?.test_task);
      if (task?.status === 'running' && pollingTaskRef.current !== task.task_id) {
        setTesting(true);
        applyTestTaskSnapshot(task);
        pollTestProgress(task.task_id, false);
      }
    } catch (error: any) {
      message.error(error?.message || '读取代理池失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    loadConfig();
    apiService.proxyPool.testProgress()
      .then(res => {
        const task = normalizeTestTask(res);
        if (task?.status === 'running' && pollingTaskRef.current !== task.task_id) {
          setTesting(true);
          applyTestTaskSnapshot(task);
          pollTestProgress(task.task_id, false);
        }
      })
      .catch(() => undefined);
    return () => {
      mountedRef.current = false;
      pollingTaskRef.current = '';
    };
  }, []);

  const persistConfig = async (next: ProxyPoolConfig, tip = '配置已保存') => {
    setSaving(true);
    try {
      const res = await apiService.proxyPool.saveConfig(next);
      setConfig({ ...defaultConfig, ...(res?.data || next) });
      message.success(tip);
    } catch (error: any) {
      message.error(error?.message || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const patchConfig = (patch: Partial<ProxyPoolConfig>) => {
    const next = { ...config, ...patch };
    setConfig(next);
    persistConfig(next);
  };

  const updateApplyTo = (values: string[]) => {
    const apply_to = { ...config.apply_to };
    applyOptions.forEach(item => {
      apply_to[item.value] = values.includes(item.value);
    });
    patchConfig({ apply_to });
  };

  const addManualProxies = async () => {
    const proxies = manualText
      .split(/\r?\n|,|，|;|；/)
      .map(item => item.trim())
      .filter(Boolean);
    if (!proxies.length) {
      message.warning('请填写代理地址');
      return;
    }
    setSaving(true);
    try {
      const res = await apiService.proxyPool.addProxies({
        proxies,
        source: manualSource || 'manual',
        enabled: true,
      });
      setConfig({ ...defaultConfig, ...(res?.data || config) });
      setManualText('');
      message.success(res?.message || '代理已新增');
    } catch (error: any) {
      message.error(error?.message || '新增代理失败');
    } finally {
      setSaving(false);
    }
  };

  const fetchProxies = async (sources: string[]) => {
    setFetching(true);
    try {
      const res = await apiService.proxyPool.fetchProxies({
        sources,
        limit: 100,
        test_alive: false,
      });
      setConfig({ ...defaultConfig, ...(res?.data || config) });

      const added = Number(res?.stats?.added ?? 0);
      const sourceStats = Array.isArray(res?.stats?.source_stats) ? res.stats.source_stats : [];
      if (added > 0) {
        message.success(res?.message || '代理拉取完成');
      } else {
        message.warning(res?.message || '代理拉取完成，但未新增代理');
        if (sourceStats.length > 0) {
          Modal.info({
            title: '未新增代理，各来源结果如下',
            width: 640,
            content: (
              <div style={{ maxHeight: 380, overflowY: 'auto' }}>
                {sourceStats.map((item: any, index: number) => (
                  <div
                    key={`${item?.source || 'source'}-${item?.url || index}`}
                    style={{ marginBottom: 10 }}
                  >
                    <Space size={6} wrap>
                      <Tag color={sourceStatColor(item?.status)}>
                        {sourceStatLabel(item?.status)}
                      </Tag>
                      <span>{item?.source || '未知来源'}</span>
                      {item?.count > 0 ? (
                        <span style={{ color: '#666' }}>解析到 {item.count} 条</span>
                      ) : null}
                    </Space>
                    {item?.url ? (
                      <div style={{ fontSize: 12, color: '#888', wordBreak: 'break-all' }}>
                        {item.url}
                      </div>
                    ) : null}
                    {item?.message ? (
                      <div style={{ fontSize: 12, color: '#666' }}>{item.message}</div>
                    ) : null}
                  </div>
                ))}
              </div>
            ),
          });
        }
      }
    } catch (error: any) {
      message.error(error?.message || '代理拉取失败');
    } finally {
      setFetching(false);
    }
  };

  const testAll = async () => {
    setTesting(true);
    try {
      const res = await apiService.proxyPool.testAll();
      const task = normalizeTestTask(res);
      if (task?.task_id) {
        applyTestTaskSnapshot(task);
        if (task.status === 'running') {
          message.info(`批量检测已启动：共 ${task.enabled} 个启用代理，并发 ${task.concurrency || 16}，页面可离开后再回来查看进度`);
          await pollTestProgress(task.task_id);
          return;
        }
        setStatusFilter('usable');
        message.success(
          `批量检测完成：已测 ${task.processed}/${task.enabled}，成功 ${task.alive}，失败 ${task.dead}；默认隐藏失败`
        );
        return;
      }
      const nextConfig = { ...defaultConfig, ...(res?.data || config) };
      const nextSummary = countProxyStatus(nextConfig.proxies || []);
      setConfig(nextConfig);
      setStatusFilter('usable');
      message.success(
        `批量检测完成：成功 ${nextSummary.alive}，失败 ${nextSummary.dead}，未测 ${nextSummary.unknown}；默认隐藏失败`
      );
    } catch (error: any) {
      message.error(error?.message || '测活失败');
    } finally {
      if (!pollingTaskRef.current) {
        setTesting(false);
      }
    }
  };

  const updateProxy = async (id: string, patch: Partial<ProxyPoolProxy>) => {
    try {
      const res = await apiService.proxyPool.updateProxy(id, patch);
      setConfig({ ...defaultConfig, ...(res?.data || config) });
    } catch (error: any) {
      message.error(error?.message || '更新代理失败');
    }
  };

  const deleteProxy = async (id: string) => {
    try {
      const res = await apiService.proxyPool.deleteProxy(id);
      setConfig({ ...defaultConfig, ...(res?.data || config) });
      message.success('代理已删除');
    } catch (error: any) {
      message.error(error?.message || '删除代理失败');
    }
  };

  const quickTestProxy = async (record: ProxyPoolProxy) => {
    try {
      const res = await apiService.proxyPool.testProxy({
        proxy_url: record.url,
        healthcheck_url: config.healthcheck_url,
        timeout_ms: config.timeout_ms,
      });
      const result = res?.data || {};
      const patch: Partial<ProxyPoolProxy> = {
        status: res?.success ? 'alive' : 'dead',
        latency_ms: result.latency_ms || 0,
        last_checked_at: result.checked_at || new Date().toISOString(),
        last_error: result.error || '',
        last_egress_ip: result.observed_ip || '',
        last_direct_ip: result.direct_ip || '',
        success_count: res?.success ? (record.success_count || 0) + 1 : record.success_count || 0,
        fail_count: res?.success ? record.fail_count || 0 : (record.fail_count || 0) + 1,
      };
      const next = updateProxyInConfig(record.id, patch);
      apiService.proxyPool.saveConfig(next).catch(() => undefined);
      if (res?.success) {
        message.success(res?.message || '代理可用');
      } else {
        message.warning(res?.message || '代理不可用');
      }
    } catch (error: any) {
      message.error(error?.message || '代理检测失败');
    }
  };

  const columns: ColumnsType<ProxyPoolProxy> = [
    {
      title: '启用',
      dataIndex: 'enabled',
      width: 72,
      render: (_, record) => (
        <Switch
          size="small"
          checked={record.enabled}
          onChange={checked => updateProxy(record.id, { enabled: checked })}
        />
      ),
    },
    {
      title: '代理地址',
      dataIndex: 'url',
      ellipsis: true,
      render: value => <span className={styles.mono}>{value}</span>,
    },
    {
      title: '来源',
      dataIndex: 'source',
      width: 82,
      render: value => <Tag>{value || 'manual'}</Tag>,
    },
    {
      title: '地区',
      key: 'location',
      width: 118,
      render: (_, record) => {
        const location = [record.country, record.region, record.city].filter(Boolean).join(' / ');
        return <span className={styles.locationText}>{location || '未知'}</span>;
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 88,
      render: statusTag,
    },
    {
      title: '延迟',
      dataIndex: 'latency_ms',
      width: 82,
      render: value => (value ? `${value}ms` : '-'),
    },
    {
      title: '出口IP',
      dataIndex: 'last_egress_ip',
      width: 132,
      render: (_, record) => (
        <span className={styles.mono} title={record.last_error || undefined}>
          {record.last_egress_ip || '-'}
        </span>
      ),
    },
    {
      title: '最近检测',
      dataIndex: 'last_checked_at',
      width: 160,
      render: value => value ? new Date(value).toLocaleString() : '-',
    },
    {
      title: '操作',
      key: 'action',
      width: 132,
      render: (_, record) => (
        <Space size={4}>
          <Button size="small" onClick={() => quickTestProxy(record)}>
            检测
          </Button>
          <Button
            size="small"
            danger
            icon={<DeleteOutlined />}
            onClick={() => deleteProxy(record.id)}
          />
        </Space>
      ),
    },
  ];

  const activeApply = applyOptions
    .filter(item => config.apply_to?.[item.value] !== false)
    .map(item => item.value);

  const openGatewayModal = async () => {
    setGatewayOpen(true);
    setGatewayLoading(true);
    try {
      const res = await apiService.proxyPool.getGateway();
      setGatewayInfo(res?.data || null);
    } catch (error: any) {
      message.error(error?.message || '读取代理池网关失败');
    } finally {
      setGatewayLoading(false);
    }
  };

  const copyGatewayText = async () => {
    if (!gatewayInfo) return;
    const text = [
      `SOCKS5: ${gatewayInfo.socks_url}`,
      `HTTP: ${gatewayInfo.http_url}`,
      `Health: ${gatewayInfo.health_url}`,
      '',
      ...(gatewayInfo.commands || []),
    ].join('\n');
    await navigator.clipboard?.writeText(text);
    message.success('网关配置已复制');
  };

  return (
    <AppPageShell
      title="代理池管理"
      meta={<span>全局代理 / 测活测速 / 轮询规则</span>}
      badges={<Tag color={config.enabled ? 'green' : 'default'}>{config.enabled ? '已启用' : '未启用'}</Tag>}
    >
      <div className={styles.page}>
        <div className={styles.metricRow}>
          <div className={styles.metric}><b>{summary.total}</b><span>代理</span></div>
          <div className={styles.metric}><b>{summary.enabled}</b><span>启用</span></div>
          <div className={styles.metric}><b>{summary.alive}</b><span>成功</span></div>
          <div className={styles.metric}><b>{summary.dead}</b><span>失败</span></div>
          <div className={styles.metric}><b>{summary.unknown}</b><span>未测</span></div>
        </div>

        <div className={styles.panel}>
          <div className={styles.panelHeader}>
            <b>使用规则</b>
            <Space wrap size={6}>
              <span className={styles.inlineLabel}>全局启用</span>
              <Switch checked={config.enabled} onChange={enabled => patchConfig({ enabled })} />
              <Button onClick={openGatewayModal}>方案A网关</Button>
              <Button icon={<ReloadOutlined />} onClick={loadConfig} loading={loading}>刷新</Button>
            </Space>
          </div>
          <div className={styles.ruleGrid}>
            <Form.Item label="轮询策略">
              <Select
                value={config.strategy}
                onChange={strategy => patchConfig({ strategy })}
                options={[
                  { label: '轮询', value: 'round_robin' },
                  { label: '随机', value: 'random' },
                  { label: '优先最快', value: 'fastest' },
                ]}
              />
            </Form.Item>
            <Form.Item label="切换间隔(秒)">
              <InputNumber
                min={1}
                max={3600}
                value={config.rotation_interval_seconds}
                onChange={value => patchConfig({ rotation_interval_seconds: Number(value || 60) })}
              />
            </Form.Item>
            <Form.Item label="测速超时(ms)">
              <InputNumber
                min={1000}
                max={30000}
                step={500}
                value={config.timeout_ms}
                onChange={value => patchConfig({ timeout_ms: Number(value || 5000) })}
              />
            </Form.Item>
            <Form.Item label="测活地址">
              <Input
                value={config.healthcheck_url}
                onChange={event => setConfig({ ...config, healthcheck_url: event.target.value })}
                onBlur={() => persistConfig(config)}
              />
            </Form.Item>
          </div>
          <Checkbox.Group value={activeApply} onChange={values => updateApplyTo(values as string[])}>
            <Space wrap>{applyOptions.map(item => <Checkbox key={item.value} value={item.value}>{item.label}</Checkbox>)}</Space>
          </Checkbox.Group>
        </div>

        <Modal
          title="方案A：代理池统一出口网关"
          open={gatewayOpen}
          onCancel={() => setGatewayOpen(false)}
          footer={[
            <Button key="copy" icon={<CopyOutlined />} onClick={copyGatewayText} disabled={!gatewayInfo}>
              复制配置
            </Button>,
            <Button key="ok" type="primary" onClick={() => setGatewayOpen(false)}>知道了</Button>,
          ]}
        >
          {gatewayLoading ? (
            <div className={styles.gatewayHint}>正在读取网关配置...</div>
          ) : gatewayInfo ? (
            <div className={styles.gatewayBox}>
              <p>把主机、浏览器或工具指向下面固定入口；网关后面轮询当前代理池，失败时拒绝直连。</p>
              <div className={styles.gatewayRow}><span>SOCKS5</span><Typography.Text copyable code>{gatewayInfo.socks_url}</Typography.Text></div>
              <div className={styles.gatewayRow}><span>HTTP/CONNECT</span><Typography.Text copyable code>{gatewayInfo.http_url}</Typography.Text></div>
              <div className={styles.gatewayRow}><span>健康检查</span><Typography.Text copyable code>{gatewayInfo.health_url}</Typography.Text></div>
              <div className={styles.gatewayRow}><span>可用上游</span><Tag color={gatewayInfo.upstream_count > 0 ? 'green' : 'red'}>{gatewayInfo.upstream_count}</Tag></div>
              <Typography.Paragraph className={styles.gatewayCode}>
                {(gatewayInfo.commands || []).join('\n')}
              </Typography.Paragraph>
              <p className={styles.gatewayWarn}>fail-closed：代理池无可用上游或全部失败时，请求会失败，不会回退直连目标。</p>
            </div>
          ) : (
            <div className={styles.gatewayHint}>未读取到网关配置</div>
          )}
        </Modal>

        <div className={styles.panel}>
          <div className={styles.panelHeader}>
            <b>新增 / 拉取代理</b>
            <Space wrap size={6}>
              <Button icon={<SyncOutlined />} onClick={() => fetchProxies(['free'])} loading={fetching}>拉取免费代理</Button>
              <Button onClick={() => fetchProxies(['fofa'])} loading={fetching}>FOFA 拉取</Button>
              <Button onClick={() => fetchProxies(['quake'])} loading={fetching}>Quake 拉取</Button>
              <Button onClick={() => fetchProxies(['hunter'])} loading={fetching}>Hunter 拉取</Button>
              <Button icon={<ThunderboltOutlined />} onClick={testAll} loading={testing}>批量检测</Button>
            </Space>
          </div>
          <div className={styles.addRow}>
            <Input.TextArea
              value={manualText}
              onChange={event => setManualText(event.target.value)}
              placeholder="每行一个代理，例如：http://127.0.0.1:8080 或 socks5://127.0.0.1:1080"
              autoSize={{ minRows: 2, maxRows: 4 }}
            />
            <Select
              value={manualSource}
              onChange={setManualSource}
              options={[
                { label: '手动', value: 'manual' },
                { label: 'FOFA', value: 'fofa' },
                { label: 'Quake', value: 'quake' },
                { label: 'Hunter', value: 'hunter' },
                { label: '免费源', value: 'free' },
              ]}
            />
            <Button type="primary" icon={<PlusOutlined />} onClick={addManualProxies} loading={saving}>
              新增
            </Button>
          </div>
          {testProgress && (
            <div className={styles.batchProgress}>
              <Progress
                size="small"
                percent={testPercent}
                status={testProgress.status === 'failed' ? 'exception' : testProgress.status === 'completed' ? 'success' : 'active'}
                showInfo={false}
              />
              <span>
                {testProgress.status === 'running' ? '批量检测中' : testProgress.status === 'completed' ? '最近检测完成' : '检测失败'}
                ：{testProgress.processed}/{testProgress.enabled}
                ｜成功 {testProgress.alive} / 失败 {testProgress.dead} / 未测 {testProgress.unknown}
                {testProgress.timeout_ms ? `｜单个超时 ${testProgress.timeout_ms}ms` : ''}
              </span>
            </div>
          )}
        </div>

        <div className={styles.tablePanel}>
          <div className={styles.tableToolbar}>
            <Space wrap size={6}>
              <Input
                allowClear
                size="small"
                className={styles.proxySearch}
                placeholder="搜索代理 / 来源 / 备注"
                value={keyword}
                onChange={event => setKeyword(event.target.value)}
              />
              <Select
                size="small"
                className={styles.compactSelect}
                value={statusFilter}
                onChange={setStatusFilter}
                options={[
                  { label: '隐藏失败', value: 'usable' },
                  { label: '全部结果', value: 'all' },
                  { label: '成功', value: 'alive' },
                  { label: '失败', value: 'dead' },
                  { label: '未测', value: 'unknown' },
                ]}
              />
              <Select
                size="small"
                className={styles.compactSelect}
                value={sourceFilter}
                onChange={setSourceFilter}
                options={[
                  { label: '全部来源', value: 'all' },
                  ...sourceOptions.map(source => ({ label: source, value: source })),
                ]}
              />
              <Button size="small" onClick={resetFilters}>重置</Button>
            </Space>
            <Space wrap size={6}>
              <span className={styles.inlineLabel}>显示 {filteredProxies.length}/{summary.total}｜成功 {summary.alive} / 失败 {summary.dead}</span>
              <Button size="small" onClick={() => bulkSetEnabled(true, true)} disabled={!filteredProxies.length}>启用当前</Button>
              <Button size="small" onClick={() => bulkSetEnabled(false, true)} disabled={!filteredProxies.length}>停用当前</Button>
              <Button size="small" danger icon={<ClearOutlined />} onClick={removeDeadProxies} disabled={!summary.dead}>清理失效</Button>
            </Space>
          </div>
          <Table
            size="small"
            rowKey="id"
            loading={loading || saving}
            columns={columns}
            dataSource={filteredProxies}
            pagination={{
              pageSize: 50,
              showSizeChanger: true,
              pageSizeOptions: ['20', '50', '100', '200'],
              showTotal: total => `共 ${total} 条`,
            }}
            rowClassName={styles.proxyRow}
          />
        </div>
      </div>
    </AppPageShell>
  );
}
