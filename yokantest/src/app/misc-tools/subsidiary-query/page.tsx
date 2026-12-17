'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { Tag } from 'antd';

import apiService from '@/app/api/apiService';
import { useToolState, usePersistentStateEx } from '@/hooks/usePersistentState';
import { useAsyncTask } from '@/hooks/useAsyncTask';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';

interface SubsidiaryInfo {
  name: string;
  legal_person: string;
  register_capital: string;
  establish_date: string;
  status: string;
  holding_ratio: number;
  investment: string;
  unified_code: string;
  sources: string[];
  level: number;
  parent: string;
  path: string[];
  domains?: string[];
}

interface SourceStatistic {
  source: string;
  label: string;
  subsidiary_count: number;
  controlled_count: number;
  duration_ms: number;
}

interface SubsidiaryQueryResponse {
  success: boolean;
  message: string;
  company_name?: string;
  total_subsidiaries?: number;
  total_holdings?: number;
  subsidiaries: SubsidiaryInfo[];
  controlled_subsidiaries?: SubsidiaryInfo[];
  source_statistics?: SourceStatistic[];
  errors?: string[];
  query_time?: string;
  meta?: {
    started_at?: string;
    completed_at?: string;
    took_ms?: number;
  };
}

const SOURCE_CATALOG = [
  {
    key: 'tianyancha',
    label: '天眼查',
    desc: '官方股权结构',
    credentialLabel: '站点 Cookie（可含 TYCID）',
    credentialPlaceholder: '粘贴浏览器获取的整串 Cookie；可单独在下方填写 TYCID',
    helper: '示例：Authorization: <API Token>；或复制 https://www.tianyancha.com 的完整 Cookie',
  },
  {
    key: 'aiqicha',
    label: '爱企查',
    desc: '分支 + 投资路径',
    credentialLabel: 'BAIDUID_AQC Cookie',
    credentialPlaceholder: '使用浏览器登录后复制 BAIDUID_AQC=xxx; BIDUPSID=xxx',
    helper: '也可填写官方 Access Token，参考 https://aiqicha.baidu.com/ 开放接口文档',
  },
  {
    key: 'riskbird',
    label: '风鸟',
    desc: '企业级投资情报',
    credentialLabel: 'RiskBird Cookie',
    credentialPlaceholder: '粘贴浏览器中的 Cookie（含 app-uuid、first-authorization 等字段）',
    helper: '访问 https://www.riskbird.com 登录后，在开发者工具中复制完整 Cookie（key=value; ...），系统将携带 Cookie 抓取投资数据。',
  },
];

const getSubsidiaryRecordKey = (sub: SubsidiaryInfo) =>
  [sub.unified_code || '__no_code__', sub.name || '__no_name__', sub.parent || '__no_parent__'].join('::');


const formatSubsidiaryWarning = (message: string) => {
  if (message.includes('malformed HTTP response') || message.includes('HTTP/2 帧') || message.includes('协议协商异常')) {
    const source = message.match(/@(riskbird|tianyancha|aiqicha)/i)?.[1] || '数据源';
    return `${source}: 协议协商异常，服务端或代理返回了 HTTP/2 数据但客户端按 HTTP/1.x 解析。已在后端禁用 HTTP/2 兜底；如仍出现，请检查全局代理/TLS拦截或稍后重试。`;
  }
  return message;
};

const SubsidiaryQueryPage = () => {
  const { state: formState, updateField: updateForm } = useToolState<{
    companyName: string;
    minHoldingRatio: number;
    includeHoldings: boolean;
    maxDepth: number;
    selectedSources: string[];
  }>('subsidiary-query', {
    companyName: '',
    minHoldingRatio: 50,
    includeHoldings: true,
    maxDepth: 5,
    selectedSources: ['tianyancha', 'aiqicha', 'riskbird'],
  }, { driver: 'indexeddb', debounceMs: 800, compress: true });

  const {
    companyName = '',
    minHoldingRatio = 50,
    includeHoldings = true,
    maxDepth = 5,
    selectedSources = ['tianyancha', 'aiqicha', 'riskbird'],
  } = formState;

  const [result, setResult] = usePersistentStateEx<SubsidiaryQueryResponse | null>(
    'misc-tool-result-subsidiary-query', null,
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  const { loading, submit: submitTask, setCallbacks } = useAsyncTask('subsidiary-query', { interval: 2000 });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setCallbacks(
      (data: any) => { setResult(data); },
      (err: string) => { setError(err); },
    );
  }, [setCallbacks, setResult]);

  const [showConfig, setShowConfig] = useState(false);
  const [showSources, setShowSources] = useState(false);
  const sourcesRef = useRef<HTMLDivElement>(null);
  const [configStatus, setConfigStatus] = useState({
    tianyancha_configured: false,
    aiqicha_configured: false,
    riskbird_configured: false,
  });
  const [apiConfig, setApiConfig] = useState({
    tianyancha_cookie: '',
    tianyancha_tycid: '',
    aiqicha_cookie: '',
    riskbird_cookie: '',
    tianyancha_base_url: '',
    aiqicha_base_url: '',
    riskbird_base_url: '',
  });

  const sourceStats = result?.source_statistics ?? [];
  const errorsList = result?.errors ?? [];
  const controlledSubs = result?.controlled_subsidiaries ?? [];
  const subsidiaries = result?.subsidiaries ?? [];
  const companyEntries = companyName.split('\n').map((s) => s.trim()).filter((s) => s.length > 0);
  const queriedCompanyCount = companyEntries.length;
  const hasResults = subsidiaries.length > 0;
  const resultCount = result?.total_subsidiaries ?? subsidiaries.length;
  const controlledThreshold = Math.max(50, minHoldingRatio);
  const totalHoldings = result?.total_holdings ?? controlledSubs.length;
  const subsidiaryRecordKeys = new Set(subsidiaries.map(getSubsidiaryRecordKey));
  const uniqueControlledSubs = controlledSubs.filter((sub) => !subsidiaryRecordKeys.has(getSubsidiaryRecordKey(sub)));
  const mergedControlledCount = controlledSubs.length - uniqueControlledSubs.length;
  const hasControlledSummary = includeHoldings && totalHoldings > 0;
  const queryTookMs = result?.meta?.took_ms;

  const toggleSource = (key: string) => {
    const prev = selectedSources;
    if (prev.includes(key)) {
      if (prev.length === 1) return;
      updateForm('selectedSources', prev.filter((item) => item !== key));
    } else {
      updateForm('selectedSources', [...prev, key]);
    }
  };

  const fetchConfigStatus = useCallback(async () => {
    try {
      const response = await apiService.subsidiary.getConfig();
      // 兼容两种返回结构：{data:{status,configs}} 或 {success,status,configs}
      const status = (response?.data?.status ?? response?.status) || {};
      if (status) {
        setConfigStatus({
          tianyancha_configured: !!status.tianyancha_configured,
          aiqicha_configured: !!status.aiqicha_configured,
          riskbird_configured: !!status.riskbird_configured,
        });

        const configs = response?.data?.configs ?? response?.configs ?? {};
        setApiConfig({
          tianyancha_cookie: configs.tianyancha?.cookie || '',
          tianyancha_tycid: configs.tianyancha?.tycid || '',
          aiqicha_cookie: configs.aiqicha?.cookie || '',
          riskbird_cookie: configs.riskbird?.cookie || '',
          tianyancha_base_url: configs.tianyancha?.base_url || '',
          aiqicha_base_url: configs.aiqicha?.base_url || '',
          riskbird_base_url: configs.riskbird?.base_url || '',
        });
      }
    } catch (err) {
      console.error('获取配置状态失败:', err);
    }
  }, []);

  useEffect(() => {
    fetchConfigStatus();
  }, [fetchConfigStatus]);

  // 点击外部关闭数据源下拉菜单
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (sourcesRef.current && !sourcesRef.current.contains(event.target as Node)) {
        setShowSources(false);
      }
    };

    if (showSources) {
      document.addEventListener('mousedown', handleClickOutside);
    }

    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [showSources]);

  const handleQuery = () => {
    if (queriedCompanyCount === 0) {
      setError('请先输入需要查询的公司名称');
      return;
    }
    setError(null);
    const payload = {
      ...(queriedCompanyCount > 1 ? { company_names: companyEntries } : { company_name: companyEntries[0] }),
      min_holding_ratio: minHoldingRatio,
      include_holdings: includeHoldings,
      max_depth: maxDepth,
      include_domains: false,
      domain_sample_size: 0,
      sources: selectedSources,
    };
    submitTask(
      () => apiService.subsidiary.query(payload),
      (data: any) => { setResult(data); },
      (err: string) => { setError(err); },
    );
  };

  const handleSaveConfig = async () => {
    setError(null);
    try {
      const payload = {
        tianyancha: {
          cookie: apiConfig.tianyancha_cookie || '',
          tycid: apiConfig.tianyancha_tycid || '',
          base_url: apiConfig.tianyancha_base_url || '',
        },
        aiqicha: {
          cookie: apiConfig.aiqicha_cookie || '',
          base_url: apiConfig.aiqicha_base_url || '',
        },
        riskbird: {
          cookie: apiConfig.riskbird_cookie || '',
          base_url: apiConfig.riskbird_base_url || '',
        },
      };
      const response = await apiService.subsidiary.updateConfig(payload as any);
      if (response?.success) {
        setShowConfig(false);
        await fetchConfigStatus();
      } else {
        const message =
          response?.message ||
          '保存配置失败';
        setError(message);
      }
    } catch (err: any) {
      const message =
        err?.response?.data?.message ||
        err?.message ||
        '保存配置失败，请重试';
      setError(message);
    }
  };
  const handleExport = () => {
    if (!hasResults || !result) {
      setError('暂无可导出的数据');
      return;
    }
    const headers = [
      '公司名称',
      '法人',
      '注册资本',
      '成立日期',
      '经营状态',
      '控股比例(%)',
      '投资金额',
      '统一社会信用代码',
      '来源',
    ];

    const rows = subsidiaries.map((sub) => [
      sub.name,
      sub.legal_person,
      sub.register_capital,
      sub.establish_date,
      sub.status,
      sub.holding_ratio?.toFixed(2),
      sub.investment,
      sub.unified_code,
      sub.sources?.join(' / ') || '',
    ]);

    const csv = [headers, ...rows]
      .map((row) => row.map((cell) => `"${cell ?? ''}"`).join(','))
      .join('\n');

    const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `${result.company_name}_subsidiary_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const renderSourceBadge = (key: string) => {
    const configuredKey = `${key}_configured` as keyof typeof configStatus;
    const configured = configStatus[configuredKey];
    return (
      <span
        className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${
          configured
            ? 'bg-emerald-100 text-emerald-700'
            : 'bg-amber-100 text-amber-700'
        }`}
      >
        {configured ? '已接入' : '待配置'}
      </span>
    );
  };

  return (
    <MiscResultsWorkspace
      title="子公司查询"
      meta={
        <>
          <span>查询 {queriedCompanyCount}</span>
          <span>来源 {selectedSources.length}</span>
          <span>{loading ? '运行中' : `子公司 ${resultCount}`}</span>
        </>
      }
      badges={<Tag color={loading ? 'processing' : hasResults ? 'success' : 'default'}>{loading ? '运行中' : hasResults ? '就绪' : '待命'}</Tag>}
      configTitle="查询配置"
      configWidth={460}
      config={
        <div className="misc-config-panel subsidiary-query-config-panel">
          <div className="tool-sidebar-card subsidiary-query-options-card misc-tool-control-card">
            <div className="tool-sidebar-card-body compact">
              <div className="tool-sidebar-field">
                <label className="tool-sidebar-field-label">
                  <span>控股比例</span>
                </label>
                <input
                  type="range"
                  min={5}
                  max={90}
                  step={5}
                  value={minHoldingRatio}
                  onChange={(e) => updateForm('minHoldingRatio', Number(e.target.value))}
                  className="w-full accent-primary"
                />
              </div>

              <div className="tool-sidebar-field" ref={sourcesRef}>
                <label className="tool-sidebar-field-label">
                  <span>数据源</span>
                </label>
                <div className="relative">
                  <button
                    type="button"
                    onClick={() => setShowSources(!showSources)}
                    className="misc-action-button misc-fileleak-button"
                  >
                    <span>{selectedSources.length} 个已选</span>
                    <span>{showSources ? '收起数据源' : '展开数据源'}</span>
                  </button>
                  {showSources && (
                    <div className="absolute left-0 right-0 top-full z-50 mt-1 rounded-lg border border-gray-200 bg-white shadow-lg dark:border-gray-700 dark:bg-gray-800">
                      <div className="max-h-48 space-y-1.5 overflow-y-auto p-2">
                        {SOURCE_CATALOG.map((source) => {
                          const active = selectedSources.includes(source.key);
                          return (
                            <button
                              key={source.key}
                              type="button"
                              onClick={() => toggleSource(source.key)}
                              className={`misc-filter-chip ${active ? 'active' : ''}`}
                            >
                              <span className="font-medium">{source.label}</span>
                              {renderSourceBadge(source.key)}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div className="tool-sidebar-field">
                <label className="tool-sidebar-field-label">
                  <span>控股公司</span>
                </label>
                <label className="inline-flex items-center gap-1.5 text-xs font-medium text-gray-600 dark:text-gray-300">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 rounded border-gray-300 text-primary focus:ring-primary"
                    checked={includeHoldings}
                    onChange={(e) => updateForm('includeHoldings', e.target.checked)}
                  />
                  启用控股公司汇总
                </label>
              </div>

              <div className="tool-sidebar-field">
                <label className="tool-sidebar-field-label">
                  <span>递归深度</span>
                </label>
                <input
                  type="number"
                  min={1}
                  max={5}
                  value={maxDepth}
                  onChange={(e) => updateForm('maxDepth', Number(e.target.value))}
                  className="misc-plain-input"
                />
              </div>


            </div>
          </div>

          {error && (
            <div className="misc-status-panel is-error">
              {error}
            </div>
          )}
        </div>
      }
    >
        <div className="misc-primary-toolbar subsidiary-primary-toolbar">
          <div className="misc-primary-target">
            <span className="misc-primary-label">公司名称 · {queriedCompanyCount}</span>
            <textarea
              value={companyName}
              onChange={(e) => updateForm('companyName', e.target.value)}
              placeholder="每行一个公司名，支持批量提交"
              rows={2}
              className="misc-plain-textarea"
            />
          </div>
          <div className="misc-primary-actions">
            <button
              type="button"
              onClick={handleQuery}
              disabled={loading}
              className="misc-action-button misc-action-button-primary misc-fileleak-button"
            >
              {loading ? '查询中…' : '开始查询'}
            </button>
            <button type="button" onClick={handleExport} disabled={!hasResults} className="misc-action-button misc-fileleak-button">导出结果</button>
            <button type="button" onClick={fetchConfigStatus} className="misc-action-button misc-fileleak-button">刷新配置状态</button>
            <button type="button" onClick={() => { fetchConfigStatus(); setShowConfig(true); }} className="misc-action-button misc-fileleak-button">配置数据源</button>
            <MiscConfigButton />
            <span className="misc-primary-hint">来源 {selectedSources.length} · 子公司 {resultCount}</span>
          </div>
        </div>
        <div className="results-first-pane">
          <div className="app-page-scroll">
          <div className="space-y-3">
            {!result && !loading && !error && (
              <div className="rounded-lg border border-gray-200 bg-white/90 p-4 text-sm text-gray-500 dark:border-gray-700 dark:bg-gray-900/70 dark:text-gray-300">
                待输入
              </div>
            )}

            {result && (
              <div className="space-y-3">
          {sourceStats.length > 0 && (
            <details className="rounded-lg border border-gray-200 bg-white/90 p-3 dark:border-gray-700 dark:bg-gray-900/70">
              <summary className="cursor-pointer text-sm font-semibold text-gray-900 dark:text-white">
                数据源表现
              </summary>
              <div className="flex items-center justify-between gap-3">
                {queryTookMs ? (
                  <span className="text-[11px] text-gray-500">总耗时 {queryTookMs}ms</span>
                ) : null}
              </div>
              <div className="mt-2 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                {sourceStats.map((stat) => (
                  <div
                    key={stat.source}
                    className="rounded-lg border border-gray-100 bg-gray-50/60 p-2.5 dark:border-gray-800 dark:bg-gray-800/70"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-semibold text-gray-900 dark:text-white">
                        {stat.label}
                      </p>
                      <p className="text-[11px] text-gray-500">{stat.duration_ms}ms</p>
                    </div>
                    <div className="mt-2 grid grid-cols-2 gap-2">
                      <div className="rounded-md border border-gray-200/80 px-2 py-1 dark:border-gray-700">
                        <p className="text-sm font-semibold text-primary">{stat.subsidiary_count}</p>
                      </div>
                      <div className="rounded-md border border-gray-200/80 px-2 py-1 dark:border-gray-700">
                        <p className="text-sm font-semibold text-rose-500">{stat.controlled_count}</p>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </details>
          )}

          {includeHoldings && uniqueControlledSubs.length > 0 && (
            <details className="rounded-lg border border-gray-200 bg-white/90 p-3 dark:border-gray-700 dark:bg-gray-900/70">
              <summary className="cursor-pointer text-sm font-semibold text-gray-900 dark:text-white">
                控股公司
              </summary>
              <div className="flex items-center justify-between gap-3">
                <span className="text-[11px] text-gray-500">{uniqueControlledSubs.length} 条</span>
              </div>
              <div className="mt-2 overflow-visible">
                <table className="min-w-full divide-y divide-gray-200 text-xs leading-5 dark:divide-gray-800">
                  <thead>
                    <tr className="text-left text-[11px] uppercase tracking-wide text-gray-500 dark:text-gray-400">
                      <th className="px-2 py-1.5">公司</th>
                      <th className="px-2 py-1.5 whitespace-nowrap">法人</th>
                      <th className="px-2 py-1.5 whitespace-nowrap">控股比例</th>
                      <th className="px-2 py-1.5 whitespace-nowrap">来源</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                    {uniqueControlledSubs.map((sub) => (
                      <tr key={`${sub.name}-${sub.unified_code}`}>
                        <td className="min-w-[18rem] px-2 py-1.5 font-medium text-gray-900 dark:text-white">
                          {sub.name}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5 text-gray-600 dark:text-gray-300">
                          {sub.legal_person}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5 font-semibold text-rose-500">
                          {sub.holding_ratio?.toFixed(2)}%
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5 text-[11px] text-gray-500">
                          {sub.sources?.join(', ')}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}

          <div className="rounded-lg border border-gray-200 bg-white/90 p-3 dark:border-gray-700 dark:bg-gray-900/70">
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-gray-900 dark:text-white">子公司详情</h3>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                  <span>记录 {resultCount}</span>
                  {hasControlledSummary ? (
                    <span>控股 {totalHoldings}</span>
                  ) : null}
                  {hasControlledSummary && uniqueControlledSubs.length > 0 ? (
                    <span>去重 {mergedControlledCount}</span>
                  ) : null}
                </div>
              </div>
              {result?.company_name ? (
                <span className="max-w-[40%] truncate text-[11px] text-gray-500">
                  {result.company_name}
                </span>
              ) : null}
            </div>
            <div className="mt-2 overflow-visible">
              <table className="min-w-full divide-y divide-gray-200 text-xs leading-5 dark:divide-gray-800">
                <thead>
                  <tr className="text-left text-[11px] uppercase tracking-wide text-gray-500 dark:text-gray-400">
                    <th className="px-2 py-1.5">公司</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">法人</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">成立日期</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">状态</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">控股比例</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">投资金额</th>
                    <th className="px-2 py-1.5 whitespace-nowrap">来源</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                  {subsidiaries.map((sub) => (
                    <tr key={`${sub.unified_code}-${sub.name}`}>
                      <td className="min-w-[22rem] px-2 py-1.5 font-medium text-gray-900 dark:text-white">
                        {sub.name}
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5 text-gray-600 dark:text-gray-300">
                        {sub.legal_person || '-'}
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5 text-gray-600 dark:text-gray-300">
                        {sub.establish_date || '-'}
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5">
                        <span
                          className={`rounded-full px-1.5 py-0.5 text-[11px] ${
                            sub.status?.includes('存续') || sub.status?.includes('在业')
                              ? 'bg-emerald-100 text-emerald-700'
                              : 'bg-gray-100 text-gray-600'
                          }`}
                        >
                          {sub.status || '未知'}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5 font-semibold text-primary">
                        {sub.holding_ratio?.toFixed(2)}%
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5 text-gray-600 dark:text-gray-300">
                        {sub.investment || '-'}
                      </td>
                      <td className="whitespace-nowrap px-2 py-1.5 text-[11px] text-gray-500">
                        {sub.sources?.join(', ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 域名线索板块已移除 */}

          {errorsList.length > 0 && (
            <div className="rounded-2xl border border-amber-200 bg-amber-50/80 p-4 text-sm text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-100">
              <p className="font-semibold">部分数据源返回告警：</p>
              <ul className="mt-2 list-disc space-y-1 pl-4">
                {errorsList.map((errMsg, idx) => (
                  <li key={`${errMsg}-${idx}`}>{formatSubsidiaryWarning(errMsg)}</li>
                ))}
              </ul>
            </div>
          )}
              </div>
            )}
          </div>
          </div>
        </div>

        {showConfig && (
          <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 backdrop-blur-sm">
            <div className="w-full max-w-lg rounded-xl bg-white p-4 shadow-xl dark:bg-gray-900">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-gray-900 dark:text-white">数据源配置</h3>
                <button type="button" onClick={() => setShowConfig(false)} className="text-xs text-gray-400 hover:text-gray-700 dark:hover:text-gray-200">关闭</button>
              </div>
              <div className="space-y-3">
                {SOURCE_CATALOG.map((source) => (
                  <div key={source.key} className="rounded-lg border border-gray-100 px-3 py-2 dark:border-gray-800">
                    <div className="flex items-center gap-1.5 mb-1.5">
                      <span className="text-xs font-semibold text-gray-700 dark:text-gray-300">{source.label}</span>
                      <span className="text-xs text-gray-400 dark:text-gray-500">— {source.credentialLabel}</span>
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="password"
                        className="flex-1 min-w-0 rounded border border-gray-200 bg-white px-2 py-1 text-xs dark:border-gray-700 dark:bg-gray-800 dark:text-white"
                        value={(apiConfig as any)[`${source.key}_cookie`] ?? ''}
                        onChange={(e) => setApiConfig((prev) => ({ ...prev, [`${source.key}_cookie`]: e.target.value }))}
                        placeholder={source.credentialPlaceholder}
                      />
                      {source.key === 'tianyancha' && (
                        <input
                          type="text"
                          className="w-28 rounded border border-gray-200 bg-white px-2 py-1 text-xs dark:border-gray-700 dark:bg-gray-800 dark:text-white"
                          value={(apiConfig as any)['tianyancha_tycid'] ?? ''}
                          onChange={(e) => setApiConfig((prev) => ({ ...prev, tianyancha_tycid: e.target.value }))}
                          placeholder="TYCID（可选）"
                        />
                      )}
                    </div>
                    <p className="mt-1 text-[10px] text-gray-400 dark:text-gray-500 leading-tight">{source.helper}</p>
                  </div>
                ))}
              </div>
              <div className="mt-3 flex justify-end gap-2">
                <button type="button" onClick={() => setShowConfig(false)} className="rounded-lg border border-gray-200 px-3 py-1.5 text-xs font-medium text-gray-600 hover:bg-gray-50 dark:border-gray-700 dark:text-gray-300">取消</button>
                <button type="button" onClick={handleSaveConfig} className="rounded-lg bg-primary px-4 py-1.5 text-xs font-semibold text-white hover:bg-primary/90">保存配置</button>
              </div>
            </div>
          </div>
        )}
    </MiscResultsWorkspace>
  );
};

export default SubsidiaryQueryPage;
