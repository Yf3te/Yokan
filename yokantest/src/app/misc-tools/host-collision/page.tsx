'use client';

import React, { useCallback, useEffect } from 'react';
import { App, Input, Button, Typography, Tag, Progress, Tooltip, Select } from 'antd';
import {
  CheckCircleOutlined,
  CloseCircleOutlined,
} from '@ant-design/icons';
import { getApiBaseUrl } from '@/utils/apiConfig';
import { useToolState } from '@/hooks/usePersistentState';
import { useAsyncTask } from '@/hooks/useAsyncTask';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';

const { TextArea } = Input;
const { Text } = Typography;

interface CollisionResult {
  id: number;
  ip: string;
  host: string;
  status: number;
  length: number;
  title: string;
  success: boolean;
  error?: string;
}

// 持久化状态类型
interface HostCollisionState {
  ips: string;
  hosts: string;
  results: CollisionResult[];
  threadCount: number;
  timeout: number;
  protocol: 'http' | 'https' | 'both';
  successOnly: boolean;
}

const defaultState: HostCollisionState = {
  ips: '',
  hosts: '',
  results: [],
  threadCount: 10,
  timeout: 5,
  protocol: 'both',
  successOnly: false,
};

export default function HostCollisionPage() {
  const { message } = App.useApp();
  // 🔥 使用持久化状态
  const { state, updateField, setState } = useToolState<HostCollisionState>(
    'host-collision',
    defaultState,
    { driver: 'indexeddb', debounceMs: 800, compress: true }
  );
  
  // 非持久化状态（运行时状态）
  const { loading: running, taskId, submit: submitTask, cancel: cancelTask, progress: taskProgress, statusMessage, setCallbacks } = useAsyncTask('host-collision', { interval: 2000 });

  const mergePartialResults = useCallback((items: any[]) => {
    if (!Array.isArray(items) || items.length === 0) {
      return;
    }

    setState(prev => {
      const merged = new Map<number, CollisionResult>();
      for (const result of prev.results) {
        merged.set(result.id, result);
      }

      for (const item of items) {
        const rowId = typeof item?.index === 'number' ? item.index + 1 : merged.size + 1;
        merged.set(rowId, {
          id: rowId,
          ip: item?.ip || '',
          host: item?.host || '',
          status: Number(item?.status || 0),
          length: Number(item?.length || 0),
          title: item?.title || '',
          success: Boolean(item?.success),
          error: item?.error,
        });
      }

      return {
        ...prev,
        results: Array.from(merged.values()).sort((a, b) => a.id - b.id),
      };
    });
  }, [setState]);

  const applyFinalResult = useCallback((data: any) => {
    if (Array.isArray(data?.results) && data.results.length > 0) {
      setState(prev => ({
        ...prev,
        results: data.results.map((result: any, idx: number) => ({
          ...result,
          id: idx + 1,
        })),
      }));
    }
    message.success(`扫描完成！成功 ${data?.success_count || 0} 个，共 ${data?.total || 0} 个`);
  }, [message, setState]);

  useEffect(() => {
    setCallbacks(
      applyFinalResult,
      (err: string) => { message.error('扫描失败: ' + err); },
      mergePartialResults,
    );
  }, [applyFinalResult, mergePartialResults, setCallbacks]);

  // 解析输入
  const parseInput = (text: string): string[] => {
    return text
      .split(/[\n,;]/)
      .map(s => s.trim())
      .filter(Boolean)
      .filter((v, i, a) => a.indexOf(v) === i); // 去重
  };

  // 开始扫描 - 调用后端API
  const handleStart = () => {
    const ipList = parseInput(state.ips);
    const hostList = parseInput(state.hosts);

    if (ipList.length === 0) {
      message.warning('请输入IP地址');
      return;
    }
    if (hostList.length === 0) {
      message.warning('请输入Host域名');
      return;
    }

    const protocols = state.protocol === 'both' ? 2 : 1;
    const totalTasks = ipList.length * hostList.length * protocols;

    updateField('results', []);

    message.info(`开始扫描，共 ${totalTasks} 个组合`);

    const token = localStorage.getItem('token');
    submitTask(
      () => fetch(`${getApiBaseUrl()}/info-gathering/host-collision/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: JSON.stringify({
          ips: ipList, hosts: hostList,
          protocol: state.protocol, thread_count: state.threadCount, timeout: state.timeout,
        }),
      }).then(r => r.json()),
      applyFinalResult,
      (err: string) => { message.error('扫描失败: ' + err); },
    );
  };

  // 停止扫描
  const handleStop = async () => {
    const activeTaskId = taskId;
    if (activeTaskId) {
      try {
        const token = localStorage.getItem('token');
        await fetch(`${getApiBaseUrl()}/info-gathering/host-collision/tasks/${activeTaskId}/cancel`, {
          method: 'POST',
          headers: { 'Authorization': token ? `Bearer ${token}` : '' },
        });
      } catch {
        // fallback to generic async-task cancellation below
      }
    }
    await cancelTask();
    message.info('已停止扫描');
  };

  // 清空结果
  const handleClear = () => {
    updateField('results', []);
  };

  // 复制结果
  const handleCopy = async () => {
    const data = (state.successOnly ? state.results.filter(r => r.success) : state.results)
      .map(r => `${r.ip} | ${r.host} | ${r.status} | ${r.length} | ${r.title}`)
      .join('\n');
    
    if (!data) {
      message.warning('没有可复制的内容');
      return;
    }

    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(data);
      } else {
        const textarea = document.createElement('textarea');
        textarea.value = data;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
      }
      message.success('已复制到剪贴板');
    } catch {
      message.error('复制失败');
    }
  };

  // 导出CSV
  const handleExport = () => {
    const data = (state.successOnly ? state.results.filter(r => r.success) : state.results);
    if (data.length === 0) {
      message.warning('没有可导出的数据');
      return;
    }

    const csv = [
      'IP,Host,状态,长度,标题,成功',
      ...data.map(r => `"${r.ip}","${r.host}",${r.status},${r.length},"${r.title}",${r.success}`)
    ].join('\n');

    const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `host-collision-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    message.success('导出成功');
  };

  // 过滤显示的结果
  const displayResults = state.successOnly ? state.results.filter(r => r.success) : state.results;

  const columns = [
    {
      title: 'IP',
      dataIndex: 'ip',
      width: 180,
      render: (ip: string) => <Text style={{ fontSize: 11, color: 'var(--primary)' }} copyable={{ text: ip }}>{ip}</Text>,
    },
    {
      title: 'Host',
      dataIndex: 'host',
      width: 200,
      ellipsis: true,
      render: (host: string) => <Text style={{ fontSize: 11 }} copyable={{ text: host }}>{host}</Text>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 70,
      render: (status: number, record: CollisionResult) => {
        if (record.error) return <Tag color="red" style={{ fontSize: 10 }}>错误</Tag>;
        const color = status >= 200 && status < 300 ? 'green' : status >= 300 && status < 400 ? 'orange' : 'red';
        return <Tag color={color} style={{ fontSize: 10 }}>{status}</Tag>;
      },
    },
    {
      title: '长度',
      dataIndex: 'length',
      width: 80,
      render: (len: number) => <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{len}</span>,
    },
    {
      title: '标题',
      dataIndex: 'title',
      ellipsis: true,
      render: (title: string) => (
        <Tooltip title={title}>
          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{title || '-'}</span>
        </Tooltip>
      ),
    },
    {
      title: '结果',
      dataIndex: 'success',
      width: 60,
      render: (success: boolean, record: CollisionResult) => (
        record.error 
          ? <Tooltip title={record.error}><CloseCircleOutlined className="danger-icon" /></Tooltip>
          : success 
            ? <CheckCircleOutlined style={{ color: 'var(--success)' }} />
            : <CloseCircleOutlined style={{ color: 'var(--text-muted)' }} />
      ),
    },
  ];

  const ipCount = parseInput(state.ips).length;
  const hostCount = parseInput(state.hosts).length;
  const protocols = state.protocol === 'both' ? 2 : 1;
  const totalTasks = ipCount * hostCount * protocols;
  const successCount = state.results.filter((r: CollisionResult) => r.success).length;
  const failureCount = state.results.filter((r: CollisionResult) => !r.success).length;

  return (
    <MiscResultsWorkspace
      title="Host 碰撞"
      meta={
        <>
          <span>IP {ipCount}</span>
          <span>Host {hostCount}</span>
          <span>组合 {totalTasks}</span>
        </>
      }
      configTitle="碰撞配置"
      configWidth={440}
      config={
        <div className="misc-editorial-sidebar misc-tool-control-panel misc-config-panel">
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">协议</label>
            <div className="misc-compact-check-list">
              {(['http', 'https', 'both'] as const).map(p => (
                <label
                  key={p}
                  className={state.protocol === p ? 'misc-compact-check-item active' : 'misc-compact-check-item'}
                >
                  <input
                    type="radio"
                    checked={state.protocol === p}
                    onChange={() => updateField('protocol', p)}
                  />
                  <span>{p === 'both' ? '两者' : p.toUpperCase()}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="misc-editorial-stats">
            <div className="misc-editorial-stats-row">
              <span className="misc-editorial-stats-task">
                {running ? `扫描中 ${Math.round(taskProgress)}%` : displayResults.length ? '完成' : '待命'}
              </span>
            </div>
            <dl className="misc-editorial-stats-grid">
              <div><dt>组合</dt><dd>{totalTasks}</dd></div>
              <div className="sev-high"><dt>成功</dt><dd>{successCount}</dd></div>
              <div className="sev-mid"><dt>失败</dt><dd>{failureCount}</dd></div>
              <div><dt>展示</dt><dd>{displayResults.length}</dd></div>
            </dl>
          </div>

          <div className="misc-editorial-divider" />

          <div className="misc-editorial-field">
            <label className="misc-editorial-label">线程 {state.threadCount} · 超时 {state.timeout}s</label>
            <div style={{ display: 'flex', gap: 6 }}>
              <Input
                value={state.threadCount}
                onChange={e => {
                  const val = e.target.value;
                  if (val === '') { updateField('threadCount', '' as any); return; }
                  const num = parseInt(val);
                  if (!isNaN(num)) updateField('threadCount', num);
                }}
                onBlur={e => {
                  const val = parseInt(e.target.value);
                  if (isNaN(val) || val <= 0) updateField('threadCount', 10);
                  else updateField('threadCount', Math.min(50, Math.max(1, val)));
                }}
                size="small"
                placeholder="线程"
              />
              <Input
                value={state.timeout}
                onChange={e => {
                  const val = e.target.value;
                  if (val === '') { updateField('timeout', '' as any); return; }
                  const num = parseInt(val);
                  if (!isNaN(num)) updateField('timeout', num);
                }}
                onBlur={e => {
                  const val = parseInt(e.target.value);
                  if (isNaN(val) || val <= 0) updateField('timeout', 5);
                  else updateField('timeout', Math.min(30, Math.max(1, val)));
                }}
                size="small"
                placeholder="超时"
              />
            </div>
          </div>

          <label className="tool-sidebar-note" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 11 }}>
            <input
              type="checkbox"
              checked={state.successOnly}
              onChange={e => updateField('successOnly', e.target.checked)}
            />
            仅看成功
          </label>

          {running && (
            <Progress percent={Math.round(taskProgress)} size="small" status="active" showInfo={false} />
          )}
        </div>
      }
    >
          <div className="misc-primary-toolbar host-collision-primary-toolbar">
            <div className="misc-primary-target host-collision-target-grid">
              <label>
                <span className="misc-primary-label">IP 列表 · {ipCount}</span>
                <TextArea
                  value={state.ips}
                  onChange={e => updateField('ips', e.target.value)}
                  placeholder={'192.168.1.1\n10.0.0.1'}
                  className="misc-editorial-textarea"
                  style={{ fontSize: 11 }}
                  rows={2}
                />
              </label>
              <label>
                <span className="misc-primary-label">Host 列表 · {hostCount}</span>
                <TextArea
                  value={state.hosts}
                  onChange={e => updateField('hosts', e.target.value)}
                  placeholder={'admin.example.com\napi.example.com'}
                  className="misc-editorial-textarea"
                  style={{ fontSize: 11 }}
                  rows={2}
                />
              </label>
            </div>
            <div className="misc-primary-actions">
              <Button type="primary" size="small" onClick={handleStart} disabled={running} className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button">
                {running ? '扫描中' : '开始扫描'}
              </Button>
              <Button size="small" onClick={handleStop} disabled={!running} className="swagger-flat-btn misc-fileleak-button">停止</Button>
              <Button size="small" onClick={handleCopy} className="swagger-flat-btn misc-fileleak-button">复制</Button>
              <Button size="small" onClick={handleExport} className="swagger-flat-btn misc-fileleak-button">导出</Button>
              <Button size="small" onClick={handleClear} className="swagger-flat-btn misc-fileleak-button">清空</Button>
              <MiscConfigButton className="swagger-flat-btn" />
              {running && <Progress percent={Math.round(taskProgress)} size="small" status="active" showInfo={false} style={{ width: 120 }} />}
            </div>
          </div>
          <main className="misc-editorial-main">
            <div className="app-table-pane-body">
              <YokanVirtualTable
                size="small"
                rowKey="id"
                dataSource={displayResults}
                columns={columns}
                className="yokan-flex-table"
                tableLayout="fixed"
                pagination={{
                  defaultPageSize: 100,
                  size: 'small',
                  showSizeChanger: true,
                  pageSizeOptions: ['50', '100', '200'],
                  showTotal: (total) => <span style={{ fontSize: 11 }}>共 {total} 条</span>,
                }}
                locale={{ emptyText: <div className="tool-empty-state">暂无结果</div> }}
              />
            </div>
          </main>
    </MiscResultsWorkspace>
  );
}
