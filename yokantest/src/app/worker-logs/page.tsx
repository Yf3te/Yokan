'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Button, Input, Segmented } from 'antd';
import { ClearOutlined, SearchOutlined } from '@ant-design/icons';

import { authFetch } from '@/app/api/apiService';
import { AppPageShell } from '@/components/layout/AppPageShell';
import { getApiBaseUrl } from '@/utils/apiConfig';

interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
  source?: string;
  kind?: string;
  task_id?: string;
  stage?: string;
  target?: string;
}

type LogMode = 'runtime' | 'backend';

const LEVEL_LABEL: Record<string, string> = {
  ERROR: 'ERR',
  WARN: 'WRN',
  INFO: 'INF',
  DEBUG: 'DBG',
};

function getLevelClass(level: string) {
  const normalized = level.toLowerCase();
  if (normalized === 'error' || normalized === 'warn' || normalized === 'info' || normalized === 'debug') {
    return normalized;
  }

  return '';
}

export default function WorkerLogsPage() {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [filter, setFilter] = useState('');
  const [mode, setMode] = useState<LogMode>('runtime');
  const sinceRef = useRef(0);
  const intervalRef = useRef<NodeJS.Timeout | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);

  const fetchLogs = useCallback(async () => {
    try {
      const endpoint = mode === 'runtime' ? 'runtime' : 'stream';
      const res = await authFetch(`${getApiBaseUrl()}/logs/${endpoint}?since=${sinceRef.current}&limit=300`);
      if (!res.ok) return;

      const data = await res.json();
      if (data.success && Array.isArray(data.data) && data.data.length > 0) {
        setLogs((prev) => [...prev, ...data.data]);
      }
      if (typeof data.total === 'number') sinceRef.current = data.total;
    } catch {
      // 静默
    }
  }, [mode]);

  useEffect(() => {
    sinceRef.current = 0;
    setLogs([]);
    void fetchLogs();
    intervalRef.current = setInterval(fetchLogs, 1500);

    return () => {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
      }
    };
  }, [fetchLogs]);

  useEffect(() => {
    if (atBottomRef.current) {
      bottomRef.current?.scrollIntoView({ behavior: 'auto' });
    }
  }, [logs]);

  const handleScroll = () => {
    const el = containerRef.current;
    if (!el) return;
    atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  };

  const handleClear = () => {
    setLogs([]);
    sinceRef.current = 0;
  };

  const filtered = filter
    ? logs.filter(
        (log) =>
          log.message.toLowerCase().includes(filter.toLowerCase()) ||
          (log.source || '').toLowerCase().includes(filter.toLowerCase()) ||
          (log.task_id || '').toLowerCase().includes(filter.toLowerCase()) ||
          (log.stage || '').toLowerCase().includes(filter.toLowerCase()) ||
          (log.target || '').toLowerCase().includes(filter.toLowerCase())
      )
    : logs;

  return (
    <AppPageShell
      title="运行日志"
      meta={
        <>
          <span>1.5s</span>
          <span>{filtered.length} 条</span>
        </>
      }
    >
      <div className="app-toolbar-row app-toolbar-row-tight app-toolbar-row-borderless app-toolbar-row-inline" style={{ flexWrap: 'nowrap', alignItems: 'center' }}>
        <div className="app-toolbar-cluster" style={{ flex: '0 0 auto', flexWrap: 'nowrap' }}>
          <Segmented
            size="small"
            value={mode}
            onChange={(value) => setMode(value as LogMode)}
            options={[
              { label: '工具运行', value: 'runtime' },
              { label: '后端访问', value: 'backend' },
            ]}
          />
          <span>{mode === 'runtime' ? '工具运行日志' : '后端 stdout/Gin'}</span>
          <span>{filtered.length} 条</span>
        </div>
        <div className="app-toolbar-cluster app-toolbar-cluster-nowrap" style={{ flex: '0 0 auto', flexWrap: 'nowrap', marginLeft: 'auto' }}>
          <Input
            size="small"
            className="app-log-filter"
            placeholder="搜索消息 / 来源 / 任务ID"
            prefix={<SearchOutlined />}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            allowClear
            style={{ width: 260, flex: '0 0 260px' }}
          />
          <Button size="small" danger icon={<ClearOutlined />} onClick={handleClear} style={{ flex: '0 0 auto' }}>
            清空
          </Button>
        </div>
      </div>
      <div ref={containerRef} onScroll={handleScroll} className="app-log-stream" aria-label="执行日志流">
        {filtered.length === 0 ? (
          <div className="app-log-empty">
            {mode === 'runtime'
              ? '暂无工具运行日志。启动端口扫描、文件泄漏、项目攻击链等异步任务后会在这里显示 worker 阶段日志。'
              : '暂无后端访问日志'}
          </div>
        ) : (
          filtered.map((log, index) => {
            const level = log.level.toUpperCase();
            const levelLabel = LEVEL_LABEL[level] || level;
            const levelClass = getLevelClass(level);

            return (
              <div key={`${log.timestamp}-${index}`} className="app-log-row">
                <span className="app-log-time">{log.timestamp}</span>
                <span className={levelClass ? `app-log-level ${levelClass}` : 'app-log-level'}>{levelLabel}</span>
                {log.task_id ? <span className="app-log-source">[task:{log.task_id}]</span> : null}
                {log.source ? <span className="app-log-source">[{log.source}]</span> : null}
                {log.target ? <span className="app-log-source">[{log.target}]</span> : null}
                <span className="app-log-message">{log.message}</span>
              </div>
            );
          })
        )}
        <div ref={bottomRef} />
      </div>
    </AppPageShell>
  );
}
