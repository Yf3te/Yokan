'use client';

import { useState, useEffect, useMemo } from 'react';
import { BankOutlined } from '@ant-design/icons';
import { Tag, App, Progress } from 'antd';
import apiService from '@/app/api/apiService';
import { useToolState, usePersistentStateEx } from '@/hooks/usePersistentState';
import { useAsyncTask } from '@/hooks/useAsyncTask';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { copyTextToClipboard } from '@/utils/clipboard';

interface ICPRecord {
  query_target?: string;
  queryTarget?: string;
  domain: string;
  unitName: string;
  serviceLicence: string;
  serviceName?: string;
  natureName?: string;
  updateRecordTime?: string;
  status?: 'found' | 'not_found' | 'failed' | string;
  error?: string;
  __rowKey?: string;
}

interface ICPResult {
  targets: string[];
  total_domains: number;
  records: ICPRecord[];
  domains: string[];
  failed_targets?: string[];
  errors?: Record<string, string>;
  partial?: boolean;
  warning?: string;
}

interface ICPState {
  query: string;
  queryType: string;
  concurrency: number;
  timeout: number;
}

export default function ICPQueryPage() {
  const { message } = App.useApp();
  const { state, updateField } = useToolState<ICPState>(
    'icp-query',
    { query: '', queryType: 'auto', concurrency: 5, timeout: 90 },
    { driver: 'indexeddb', debounceMs: 800, compress: true }
  );

  const [result, setResult, clearResult] = usePersistentStateEx<ICPResult | null>(
    'misc-tool-result-icp-query', null,
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  const { loading, submit: submitTask, setCallbacks } = useAsyncTask('icp-query', { interval: 2000 });
  const [error, setError] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState('');
  const effectiveConcurrency = Math.min(5, Math.max(1, Number(state.concurrency) || 3));
  const effectiveTimeout = Math.min(180, Math.max(30, Number(state.timeout) || 90));

  useEffect(() => {
    setCallbacks(
      (data: any) => {
        setResult(data);
        setError(null);
        setWarning(data?.partial ? data?.warning || '查询达到总时限，已返回完成部分' : null);
      },
      (err: string) => { setWarning(null); setError(err); },
    );
  }, [setCallbacks, setResult]);

  const handleQuery = () => {
    const q = state.query.trim();
    if (!q) { setError('请输入查询内容'); return; }
    clearResult();
    setError(null); setWarning(null); setElapsed('');
    const t0 = Date.now();
    submitTask(
      () => apiService.icp.query({
        query: q, query_type: state.queryType,
        concurrency: effectiveConcurrency, timeout: effectiveTimeout,
      }),
      (data: any) => {
        setElapsed(((Date.now() - t0) / 1000).toFixed(1) + 's');
        setResult(data);
        setWarning(data?.partial ? data?.warning || '查询达到总时限，已返回完成部分' : null);
      },
      (err: string) => { setWarning(null); setError(err); },
    );
  };

  const resultTargets = Array.isArray(result?.targets) ? result.targets : [];
  const resultDomains = Array.isArray(result?.domains) ? result.domains : [];
  const records = Array.isArray(result?.records) ? result.records : [];
  const resultErrors = result?.errors && typeof result.errors === 'object' ? result.errors : {};
  const tableRows = useMemo(() => {
    const rows: ICPRecord[] = records.map((record, index) => {
      const queryTarget = String(record.query_target || record.queryTarget || record.domain || '').trim();
      return {
        ...record,
        query_target: queryTarget,
        status: record.status || 'found',
        __rowKey: `${queryTarget || record.domain || 'icp'}-${record.domain || 'empty'}-${index}`,
      };
    });
    const coveredTargets = new Set(rows.map((row) => row.query_target).filter(Boolean));
    resultTargets.forEach((target, index) => {
      const normalizedTarget = String(target || '').trim();
      if (!normalizedTarget || coveredTargets.has(normalizedTarget)) return;
      const errorMessage = resultErrors[normalizedTarget] || '';
      rows.push({
        query_target: normalizedTarget,
        domain: '',
        unitName: '',
        serviceLicence: '',
        status: errorMessage ? 'failed' : 'not_found',
        error: errorMessage,
        __rowKey: `${normalizedTarget}-fallback-${index}`,
      });
    });
    return rows;
  }, [records, resultErrors, resultTargets]);

  const handleExport = () => {
    if (!resultDomains.length) return;
    const blob = new Blob([resultDomains.join('\n')], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'icp-domains.txt'; a.click();
  };

  const handleCopy = async () => {
    if (!resultDomains.length) return;
    const ok = await copyTextToClipboard(resultDomains.join('\n'));
    ok ? message.success('已复制') : message.error('复制失败');
  };

  const columns = [
    {
      title: '查询目标',
      dataIndex: 'query_target',
      width: 150,
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-gray-700 dark:text-gray-300">{v || '-'}</span>,
    },
    {
      title: '域名',
      dataIndex: 'domain',
      width: 170,
      render: (v: string) => v ? (
        <a
          href={`http://${v}`}
          target="_blank"
          rel="noreferrer"
          className="font-mono text-blue-500 hover:text-blue-400 hover:underline"
        >
          {v}
        </a>
      ) : <span className="text-gray-400">-</span>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 82,
      render: (v: string, row: ICPRecord) => {
        if (v === 'failed') return <Tag color="red" title={row.error || undefined}>失败</Tag>;
        if (v === 'not_found') return <Tag>无结果</Tag>;
        return <Tag color="green">成功</Tag>;
      },
    },
    {
      title: '备案主体', dataIndex: 'unitName', width: 170, ellipsis: true,
      render: (v: string) => <span className="text-gray-700 dark:text-gray-300">{v || '-'}</span>,
    },
    {
      title: '备案号', dataIndex: 'serviceLicence', width: 145,
      render: (v: string) => v ? <Tag color="purple" className="font-mono">{v}</Tag> : <span className="text-gray-400">-</span>,
    },
    {
      title: '主体性质', dataIndex: 'natureName', width: 100,
      render: (v: string) => v ? <Tag color="cyan">{v}</Tag> : <span className="text-gray-400">-</span>,
    },
    {
      title: '更新时间', dataIndex: 'updateRecordTime', width: 120,
      render: (v: string) => <span className="text-xs text-gray-500">{v || '-'}</span>,
    },
  ];

  return (
    <MiscResultsWorkspace
      title="ICP备案查询"
      meta={
        <>
          <span>目标 {resultTargets.length}</span>
          <span>域名 {result?.total_domains || 0}</span>
          <span>展示 {tableRows.length}</span>
          <span>{loading ? '运行中' : elapsed ? `耗时 ${elapsed}` : '待命'}</span>
        </>
      }
      configTitle="查询配置"
      configWidth={420}
      config={
        <div className="misc-editorial-sidebar misc-tool-control-panel misc-config-panel">
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">类型</label>
            <div className="misc-compact-check-list">
              {[
                { v: 'auto', l: '自动' },
                { v: 'company', l: '公司' },
                { v: 'domain', l: '域名' },
                { v: 'icp_number', l: '备案号' },
              ].map(opt => (
                <label
                  key={opt.v}
                  className={state.queryType === opt.v ? 'misc-compact-check-item active' : 'misc-compact-check-item'}
                >
                  <input
                    type="radio"
                    checked={state.queryType === opt.v}
                    onChange={() => updateField('queryType', opt.v)}
                  />
                  <span>{opt.l}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="misc-editorial-stats">
            <div className="misc-editorial-stats-row">
              <span className="misc-editorial-stats-task">
                {loading ? '查询中' : error ? '失败' : result ? '完成' : '待命'}
                {elapsed ? ` · ${elapsed}` : ''}
              </span>
            </div>
            <dl className="misc-editorial-stats-grid">
              <div><dt>目标</dt><dd>{resultTargets.length}</dd></div>
              <div><dt>域名</dt><dd>{result?.total_domains || 0}</dd></div>
              <div><dt>展示</dt><dd>{tableRows.length}</dd></div>
              <div><dt>并发</dt><dd>{effectiveConcurrency}</dd></div>
            </dl>
          </div>

          <div className="misc-editorial-divider" />

          <div className="misc-editorial-field">
            <label className="misc-editorial-label">查询并发 {effectiveConcurrency}</label>
            <input type="range" min={1} max={5} step={1} value={effectiveConcurrency}
              onChange={e => updateField('concurrency', Number(e.target.value))}
              className="misc-range-input" />
            <span className="text-xs text-gray-500">域名、公司名、备案号都会按该并发数同时查询；超时按每个目标独立计算。</span>
          </div>
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">单目标超时 {effectiveTimeout}s</label>
            <input type="range" min={30} max={180} step={15} value={effectiveTimeout}
              onChange={e => updateField('timeout', Number(e.target.value))}
              className="misc-range-input" />
            <span className="text-xs text-gray-500">该值是单个目标的请求上限；大批量查询会按目标数扩展后端总预算，不再用固定总时限截断。</span>
          </div>

          {warning && (
            <div className="misc-status-panel" style={{ fontSize: 11 }}>
              {warning}
            </div>
          )}
          {error && (
            <div className="misc-status-panel is-error" style={{ fontSize: 11 }}>
              {error}
            </div>
          )}
          {loading && (
            <Progress percent={100} status="active" showInfo={false} strokeColor="#a855f7" size="small" />
          )}
        </div>
      }
    >
          <div className="misc-primary-toolbar icp-primary-toolbar">
            <div className="misc-primary-target">
              <span className="misc-primary-label">查询内容 · {resultTargets.length}</span>
              <textarea
                value={state.query}
                onChange={e => updateField('query', e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter' && e.ctrlKey) handleQuery(); }}
                placeholder={'公司名 / 域名 / 备案号，每行一个'}
                className="misc-editorial-textarea"
                style={{ fontSize: 11 }}
                rows={2}
              />
            </div>
            <div className="misc-primary-actions">
              <button type="button" onClick={handleQuery} disabled={loading} className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button">
                {loading ? '查询中' : '开始查询'}
              </button>
              <button type="button" onClick={handleCopy} disabled={!resultDomains.length} className="swagger-flat-btn misc-fileleak-button">复制域名</button>
              <button type="button" onClick={handleExport} disabled={!resultDomains.length} className="swagger-flat-btn misc-fileleak-button">导出</button>
              <button type="button" onClick={() => { clearResult(); setError(null); setWarning(null); setElapsed(''); }} className="swagger-flat-btn misc-fileleak-button">清空</button>
              <MiscConfigButton className="swagger-flat-btn" />
              {loading && <Progress percent={100} status="active" showInfo={false} strokeColor="#a855f7" size="small" style={{ width: 120 }} />}
            </div>
          </div>
          <main className="misc-editorial-main">
            <div className="app-table-pane-body">
              <YokanVirtualTable
                size="small" rowKey={(r) => r.__rowKey || `${r.query_target || r.domain || r.serviceLicence || r.unitName || 'icp'}-${r.updateRecordTime || r.serviceName || r.natureName || r.status || ''}`}
                loading={loading} dataSource={tableRows} columns={columns}
                tableLayout="fixed"
                pagination={{ defaultPageSize: 40, showSizeChanger: true, showTotal: t => `共 ${t} 条`, pageSizeOptions: [40, 80, 150] }}
                locale={{ emptyText: (
                  <div className="py-16 text-center">
                    <BankOutlined style={{ fontSize: 36 }} className="text-gray-300 dark:text-gray-600 mb-3 block mx-auto" />
                    <p className="text-sm text-gray-400">{loading ? '查询中…' : '输入公司名称、域名或备案号开始查询'}</p>
                  </div>
                )}}
              />
            </div>
          </main>
    </MiscResultsWorkspace>
  );
}
