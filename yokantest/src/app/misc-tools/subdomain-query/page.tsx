'use client';

import { useState, useEffect, useCallback, useDeferredValue, useMemo, useRef } from 'react';
import { ApartmentOutlined } from '@ant-design/icons';
import { Tag, App, Progress, Select } from 'antd';
import apiService from '@/app/api/apiService';
import { useToolState, usePersistentStateEx } from '@/hooks/usePersistentState';
import { useAsyncTask } from '@/hooks/useAsyncTask';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { copyTextToClipboard } from '@/utils/clipboard';
import { getSubdomainQuerySummary } from './subdomainQueryModel';
import { useBufferedResultPersistence } from '@/hooks/useBufferedResultPersistence';
import { persistentDelete, persistentGet, persistentSet } from '@/utils/persistentCache';
import { getAsyncTaskId } from '@/utils/globalAsyncTask';

interface SubdomainResult {
  domains: string[];
  results: Record<string, string[]>;
  total: number;
  duration: string;
}

interface SubdomainState {
  domains: string;
  threads: number;
  timeout: number;
  useBrute: boolean;
  useJSCrawl: boolean;
  useZoneTransfer: boolean;
  usePermutation: boolean;
  filterWildcard: boolean;
  useHeaderMining: boolean;
  useSearchDorking: boolean;
}

type SubdomainPartial = {
  domain?: string;
  subdomains?: string[];
};

const SUBDOMAIN_FINAL_RESULT_KEY = 'misc-tool-result-subdomain-query:final';

const mergeSubdomainPartials = (
  current: SubdomainResult | null,
  items: SubdomainPartial[],
): SubdomainResult => {
  const base = current || { domains: [], results: {}, total: 0, duration: '' };
  const merged: SubdomainResult = {
    domains: [...base.domains],
    results: { ...base.results },
    total: base.total,
    duration: base.duration,
  };

  for (const item of items) {
    const domain = item.domain;
    if (!domain) continue;
    const subs = item.subdomains || [];
    if (!merged.domains.includes(domain)) merged.domains.push(domain);
    const existing = new Set(merged.results[domain] ?? []);
    for (const subdomain of subs) existing.add(subdomain);
    merged.results[domain] = Array.from(existing);
  }

  merged.total = Object.values(merged.results).reduce((sum, arr) => sum + arr.length, 0);
  return merged;
};

const probeOptions = [
  { value: 'useBrute', label: 'DNS字典爆破' },
  { value: 'useZoneTransfer', label: 'DNS区域传送' },
  { value: 'useJSCrawl', label: 'JS/Header爬取' },
  { value: 'usePermutation', label: '排列变异' },
  { value: 'useHeaderMining', label: '响应头挖掘' },
  { value: 'useSearchDorking', label: '搜索引擎Dork' },
  { value: 'filterWildcard', label: '泛解析过滤' },
] as const;

type ProbeOptionKey = (typeof probeOptions)[number]['value'];

export default function SubdomainQueryPage() {
  const { message } = App.useApp();
  const { state, updateField } = useToolState<SubdomainState>(
    'subdomain-query', {
      domains: '',
      threads: 50,
      timeout: 300,
      useBrute: false,
      useJSCrawl: true,
      useZoneTransfer: true,
      usePermutation: true,
      filterWildcard: true,
      useHeaderMining: true,
      useSearchDorking: true,
    },
    { driver: 'indexeddb', debounceMs: 800, compress: true }
  );

  const [runtimeResult, setRuntimeResult] = useState<SubdomainResult | null>(null);
  const runtimeResultRef = useRef<SubdomainResult | null>(null);
  const restoredResultRef = useRef(false);
  const { loading, taskId, progress, statusMessage, submit: submitTask, cancel: cancelTask, setCallbacks } = useAsyncTask<SubdomainResult>('subdomain-query', { interval: 2000 });
  const partialPersistence = useBufferedResultPersistence<SubdomainPartial>({
    storageKey: 'misc-tool-results:subdomain-query',
    taskId,
    chunkFlushCount: 50,
    chunkFlushMs: 5000,
  });
  const [error, setError] = useState<string | null>(null);
  const [filterDomain, setFilterDomain] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState(50);
  const [currentPage, setCurrentPage] = useState(1);

  const result = runtimeResult;
  const deferredResult = useDeferredValue(result);

  useEffect(() => {
    runtimeResultRef.current = runtimeResult;
  }, [runtimeResult]);

  useEffect(() => {
    if (restoredResultRef.current) return;
    restoredResultRef.current = true;

    const restore = async () => {
      if (loading && taskId) {
        const chunks = await partialPersistence.loadChunks(taskId);
        if (chunks.length > 0) {
          const restored = mergeSubdomainPartials(null, chunks);
          runtimeResultRef.current = restored;
          setRuntimeResult(restored);
          return;
        }
      }

      const cached =
        (await persistentGet<SubdomainResult>(SUBDOMAIN_FINAL_RESULT_KEY))
        ?? (await persistentGet<SubdomainResult>('misc-tool-result-subdomain-query'));
      if (cached) {
        runtimeResultRef.current = cached;
        setRuntimeResult(cached);
      }
    };

    restore().catch(() => {});
  }, [loading, partialPersistence.loadChunks, taskId]);

  // 🔥 增量结果回调：每收到一批子域名就合并到 result 中实时渲染
  const handlePartial = useCallback((items: any[]) => {
    partialPersistence.appendChunk(items, taskId || getAsyncTaskId('subdomain-query'));
    setRuntimeResult((prev: SubdomainResult | null) => mergeSubdomainPartials(prev, items));
  }, [partialPersistence.appendChunk, taskId]);

  // 恢复轮询时重新绑定回调（含增量回调）
  useEffect(() => {
    setCallbacks(
      (data: any) => {
        setRuntimeResult(data);
        runtimeResultRef.current = data;
        void partialPersistence.saveFinal([], taskId || getAsyncTaskId('subdomain-query'));
        void persistentSet(SUBDOMAIN_FINAL_RESULT_KEY, data, { compress: true });
      },
      (err: string) => { setError(err); },
      handlePartial,
    );
  }, [partialPersistence.saveFinal, setCallbacks, taskId, handlePartial]);

  const handleQuery = () => {
    const d = state.domains.trim();
    if (!d) { setError('请输入域名'); return; }
    setError(null);
    setFilterDomain(null);
    setCurrentPage(1);
    void persistentDelete(SUBDOMAIN_FINAL_RESULT_KEY);
    void persistentDelete('misc-tool-result-subdomain-query');
    void partialPersistence.clearAll();
    setRuntimeResult(null);

    submitTask(
      () => (apiService as any).subdomainQuery.query({
        domains: d, threads: state.threads, timeout: state.timeout,
        use_brute: state.useBrute, use_js_crawl: state.useJSCrawl,
        use_zone_transfer: state.useZoneTransfer, use_permutation: state.usePermutation,
        filter_wildcard: state.filterWildcard,
        use_header_mining: state.useHeaderMining,
        use_search_dorking: state.useSearchDorking,
      }),
      (data: any) => {
        setRuntimeResult(data);
        runtimeResultRef.current = data;
        void partialPersistence.saveFinal([], taskId || getAsyncTaskId('subdomain-query'));
        void persistentSet(SUBDOMAIN_FINAL_RESULT_KEY, data, { compress: true });
      },
      (err: string) => { setError(err); },
    );
  };

  const allSubdomains = useMemo(
    () => deferredResult?.results ? Object.values(deferredResult.results).flat() : [],
    [deferredResult]
  );
  const { domainList, tableData, displayedCount } = useMemo(
    () => getSubdomainQuerySummary(deferredResult, filterDomain),
    [deferredResult, filterDomain]
  );

  const handleExport = () => {
    if (!allSubdomains.length) return;
    const blob = new Blob([allSubdomains.join('\n')], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'subdomains.txt'; a.click();
  };

  const handleCopy = async () => {
    if (!allSubdomains.length) return;
    const ok = await copyTextToClipboard(allSubdomains.join('\n'));
    ok ? message.success('已复制') : message.error('复制失败');
  };

  const columns = [
    {
      title: '子域名', dataIndex: 'subdomain',
      render: (v: string) => (
        <a href={`http://${v}`} target="_blank" rel="noreferrer"
          className="font-mono text-emerald-600 dark:text-emerald-400 hover:underline">{v}</a>
      ),
    },
    {
      title: '来源域名', dataIndex: 'parent', width: 180,
      render: (v: string) => <Tag color="green" className="font-mono">{v}</Tag>,
    },
  ];

  const inputRootCount = state.domains
    .split(/[\n,;\s]+/)
    .map((item) => item.trim())
    .filter(Boolean).length;
  const selectedProbes = probeOptions
    .filter((item) => state[item.value])
    .map((item) => item.value);

  const handleProbeChange = (values: ProbeOptionKey[]) => {
    const selectedSet = new Set(values);
    probeOptions.forEach((item) => {
      updateField(item.value, selectedSet.has(item.value));
    });
  };

  return (
    <MiscResultsWorkspace
      title="子域名查询"
      meta={
        <>
          <span>根域 {domainList.length || inputRootCount}</span>
          <span>结果 {displayedCount}</span>
          <span>{loading ? `进度 ${Math.round(progress)}%` : deferredResult?.duration ? `耗时 ${deferredResult.duration}` : '待命'}</span>
        </>
      }
      configTitle="枚举配置"
      configWidth={440}
      config={
        <div className="misc-editorial-sidebar misc-tool-control-panel misc-config-panel">
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">探测策略</label>
            <Select
              mode="multiple"
              size="small"
              value={selectedProbes}
              onChange={(values) => handleProbeChange(values as ProbeOptionKey[])}
              options={probeOptions.map((item) => ({ value: item.value, label: item.label }))}
              placeholder="选择策略"
              maxTagCount="responsive"
              style={{ width: '100%' }}
            />
          </div>

          <div className="misc-editorial-stats">
            <div className="misc-editorial-stats-row">
              <span className="misc-editorial-stats-task">
                {loading ? `枚举中 ${Math.round(progress)}%` : error ? '失败' : deferredResult ? '完成' : '待命'}
                {deferredResult?.duration ? ` · ${deferredResult.duration}` : ''}
              </span>
            </div>
            <dl className="misc-editorial-stats-grid">
              <div><dt>根域</dt><dd>{domainList.length || inputRootCount}</dd></div>
              <div><dt>子域</dt><dd>{displayedCount}</dd></div>
              <div><dt>线程</dt><dd>{state.threads}</dd></div>
              <div><dt>超时</dt><dd>{state.timeout}s</dd></div>
            </dl>
          </div>

          <div className="misc-editorial-divider" />

          <div className="misc-editorial-field">
            <label className="misc-editorial-label">线程 {state.threads}</label>
            <input type="range" min={10} max={200} step={10} value={state.threads}
              onChange={e => updateField('threads', Number(e.target.value))}
              className="misc-range-input" />
          </div>
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">超时 {state.timeout}s</label>
            <input type="range" min={30} max={600} step={30} value={state.timeout}
              onChange={e => updateField('timeout', Number(e.target.value))}
              className="misc-range-input" />
          </div>

          {domainList.length > 1 && (
            <div className="misc-editorial-field">
              <label className="misc-editorial-label">来源筛选</label>
              <div className="misc-compact-check-list">
                <label className={!filterDomain ? 'misc-compact-check-item active' : 'misc-compact-check-item'}>
                  <input type="radio" checked={!filterDomain} onChange={() => setFilterDomain(null)} />
                  <span>全部</span>
                </label>
                {domainList.map(d => (
                  <label key={d} className={filterDomain === d ? 'misc-compact-check-item active' : 'misc-compact-check-item'}>
                    <input type="radio" checked={filterDomain === d} onChange={() => setFilterDomain(d === filterDomain ? null : d)} />
                    <span>{d} ({deferredResult?.results?.[d]?.length ?? 0})</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          {loading && (
            <Progress percent={Math.round(progress)} status="active" showInfo={false} strokeColor="#10b981" size="small" />
          )}
          {error && (
            <div className="misc-status-panel is-error" style={{ fontSize: 11 }}>{error}</div>
          )}
        </div>
      }
    >
          <div className="misc-primary-toolbar subdomain-primary-toolbar">
            <div className="misc-primary-target">
              <span className="misc-primary-label">根域名 · {domainList.length || inputRootCount}</span>
              <textarea
                value={state.domains}
                onChange={e => updateField('domains', e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter' && e.ctrlKey) handleQuery(); }}
                placeholder={'每行一个：example.com / target.org'}
                className="misc-editorial-textarea"
                style={{ fontSize: 11 }}
                rows={2}
              />
            </div>
            <div className="misc-primary-actions">
              <button type="button" onClick={handleQuery} disabled={loading} className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button">
                {loading ? '枚举中' : '开始枚举'}
              </button>
              <button type="button" onClick={handleCopy} disabled={!allSubdomains.length} className="swagger-flat-btn misc-fileleak-button">复制</button>
              <button type="button" onClick={handleExport} disabled={!allSubdomains.length} className="swagger-flat-btn misc-fileleak-button">导出</button>
              <button
                type="button"
                onClick={() => {
                  void persistentDelete(SUBDOMAIN_FINAL_RESULT_KEY);
                  void persistentDelete('misc-tool-result-subdomain-query');
                  void partialPersistence.clearAll();
                  setRuntimeResult(null);
                  setError(null);
                  setFilterDomain(null);
                  setCurrentPage(1);
                }}
                className="swagger-flat-btn misc-fileleak-button"
              >
                清空
              </button>
              <MiscConfigButton className="swagger-flat-btn" />
              {loading && <Progress percent={Math.round(progress)} status="active" showInfo={false} strokeColor="#10b981" size="small" style={{ width: 140 }} />}
            </div>
          </div>
          <main className="misc-editorial-main">
            <div className="app-table-pane-body">
              <YokanVirtualTable
                size="small" rowKey="key"
                loading={loading} dataSource={tableData} columns={columns}
                tableLayout="fixed"
                pagination={{
                  current: currentPage,
                  pageSize,
                  showSizeChanger: true,
                  showTotal: t => `共 ${t} 条`,
                  pageSizeOptions: ['50', '100', '200', '500'],
                  onChange: (page, size) => { setCurrentPage(page); setPageSize(size); },
                }}
                locale={{ emptyText: (
                  <div className="py-16 text-center">
                    <ApartmentOutlined style={{ fontSize: 36 }} className="text-gray-300 dark:text-gray-600 mb-3 block mx-auto" />
                    <p className="text-sm text-gray-400">{loading ? '枚举中…' : '输入域名开始子域名枚举'}</p>
                  </div>
                )}}
              />
            </div>
          </main>
    </MiscResultsWorkspace>
  );
}
