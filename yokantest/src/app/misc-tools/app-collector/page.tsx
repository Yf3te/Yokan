'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Button, Input, Empty, Tag, Progress, App, Typography
} from 'antd';
import {
  PlayCircleOutlined, MobileOutlined, AppstoreOutlined,
  SyncOutlined, AndroidOutlined, AppleOutlined,
  WechatOutlined, SearchOutlined,
} from '@ant-design/icons';
import { usePersistentStateEx, useToolState } from '@/hooks/usePersistentState';
import { useGlobalPolling } from '@/hooks/useGlobalPolling';
import { getApiBaseUrl } from '@/utils/apiConfig';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { copyTextToClipboard } from '@/utils/clipboard';
import { useBufferedResultPersistence } from '@/hooks/useBufferedResultPersistence';

const { Text } = Typography;

type ProductType = 'app' | 'miniapp' | 'quickapp' | 'ios' | 'android';

interface ProductInfo {
  name: string;
  company: string;
  developer: string;
  type: ProductType;
  typeLabel?: string;
  source: string;
}

interface DataSource {
  key: string;
  name: string;
  description: string;
  need_config: boolean;
}

interface ProductTypeOption {
  key: ProductType;
  name: string;
  description: string;
}

interface AppCollectorState {
  keyword: string;
  selectedSources: string[];
  selectedProductTypes: ProductType[];
  results: ProductInfo[];
}

const defaultState: AppCollectorState = {
  keyword: '',
  selectedSources: ['xiaolanben'],
  selectedProductTypes: ['app', 'miniapp', 'quickapp'],
  results: [],
};

const fallbackSources: DataSource[] = [
  { key: 'xiaolanben', name: '工信部ICP备案', description: '', need_config: false },
];

const fallbackProductTypes: ProductTypeOption[] = [
  { key: 'app', name: 'APP', description: '' },
  { key: 'miniapp', name: '小程序', description: '' },
  { key: 'quickapp', name: '快应用', description: '' },
];

const productTypeLabels: Record<ProductType, string> = {
  ios: 'iOS APP',
  android: 'Android APP',
  app: 'APP',
  miniapp: '微信小程序',
  quickapp: '快应用',
};

const normalizeProductType = (value?: string, platform?: string): ProductType => {
  const normalized = (value || platform || '').trim().toLowerCase();
  if (normalized === 'ios' || normalized === 'ios app') return 'ios';
  if (normalized === 'android' || normalized === 'android app') return 'android';
  if (normalized === 'quickapp' || normalized === 'quick_app' || normalized === '快应用') return 'quickapp';
  if (
    normalized === 'miniapp' ||
    normalized === 'mini_app' ||
    normalized === 'wxapp' ||
    normalized === '微信小程序' ||
    normalized === '小程序'
  ) {
    return 'miniapp';
  }
  return 'app';
};

const normalizeItem = (item: any, company: string): ProductInfo => {
  const type = normalizeProductType(item?.type, item?.platform);
  return {
    name: item?.name || '未知',
    company: item?.company || company,
    developer: item?.developer || '-',
    type,
    typeLabel: item?.type_label || productTypeLabels[type],
    source: item?.source || '未知',
  };
};

const mapLegacyResults = (data: any, company: string): ProductInfo[] => {
  const merged: ProductInfo[] = [];

  if (Array.isArray(data?.results)) {
    data.results.forEach((item: any) => {
      merged.push(normalizeItem({
        ...item,
        type: item?.platform,
      }, company));
    });
  }

  if (Array.isArray(data?.wx_app_results)) {
    data.wx_app_results.forEach((item: any) => {
      merged.push(normalizeItem({
        ...item,
        type: 'miniapp',
      }, company));
    });
  }

  return merged;
};

const getProductKey = (item: ProductInfo) => [
  item.name,
  item.company,
  item.developer,
  item.type,
  item.source,
].join('\u0001');

const isSameProduct = (a: ProductInfo, b: ProductInfo) => (
  a.name === b.name
  && a.company === b.company
  && a.developer === b.developer
  && a.type === b.type
  && a.typeLabel === b.typeLabel
  && a.source === b.source
);

const mergeProductResults = (current: ProductInfo[], incoming: ProductInfo[]) => {
  if (!incoming.length) return current;

  const resultMap = new Map(current.map((item) => [getProductKey(item), item]));
  let changed = false;

  for (const next of incoming) {
    const key = getProductKey(next);
    const existing = resultMap.get(key);
    if (!existing || !isSameProduct(existing, next)) {
      resultMap.set(key, next);
      changed = true;
    }
  }

  return changed || resultMap.size !== current.length ? Array.from(resultMap.values()) : current;
};

export default function AppCollectorPage() {
  const { message } = App.useApp();

  const { state, updateField } = useToolState<AppCollectorState>(
    'app-collector',
    defaultState,
    { driver: 'indexeddb', debounceMs: 800, compress: true, stripKeys: ['results'] }
  );

  const { polling: scanning, taskId, start: startPoll, stop: stopPoll, setPollFn } = useGlobalPolling('app-collector', { interval: 1000 });
  const [progress, setProgress] = usePersistentStateEx<number>(
    'yokan:app-collector:progress',
    0,
    { driver: 'indexeddb', debounceMs: 300 }
  );
  const [elapsed, setElapsed] = usePersistentStateEx<string>(
    'yokan:app-collector:elapsed',
    '',
    { driver: 'indexeddb', debounceMs: 500 }
  );
  const [taskStatus, setTaskStatus, , taskStatusMeta] = usePersistentStateEx<string>(
    'yokan:app-collector:taskStatus',
    'idle',
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const [sources, setSources] = useState<DataSource[]>([]);
  const [productTypes, setProductTypes] = useState<ProductTypeOption[]>(fallbackProductTypes);
  const [results, setResults] = useState<ProductInfo[]>([]);

  const timerRef = useRef<NodeJS.Timeout | null>(null);
  const resultsRef = useRef<ProductInfo[]>([]);
  const restoredResultsRef = useRef(false);
  const activeTaskIdRef = useRef<string | number | null>(null);

  const resultPersistence = useBufferedResultPersistence<ProductInfo>({
    storageKey: 'misc-tool-results:app-collector',
    taskId,
    chunkFlushCount: 100,
    chunkFlushMs: 5000,
  });

  const selectedSources = state?.selectedSources || [];
  const selectedProductTypes = state?.selectedProductTypes || defaultState.selectedProductTypes;
  const keyword = state?.keyword || '';

  useEffect(() => {
    loadSources();
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, []);

  useEffect(() => {
    resultsRef.current = results;
  }, [results]);

  useEffect(() => {
    if (taskId && taskStatus === 'running') {
      activeTaskIdRef.current = taskId;
    } else if (taskStatus !== 'running') {
      activeTaskIdRef.current = null;
    }
  }, [taskId, taskStatus]);

  useEffect(() => {
    if (!taskStatusMeta.hydrated || restoredResultsRef.current) return;
    restoredResultsRef.current = true;

    const restoreMode = taskStatus === 'running' && taskId ? 'both' : 'final';
    resultPersistence.restore(restoreMode).then((saved) => {
      if (!saved.length) return;
      const restored = mergeProductResults([], saved);
      resultsRef.current = restored;
      setResults(restored);
    }).catch(() => {});
  }, [resultPersistence.restore, taskId, taskStatus, taskStatusMeta.hydrated]);

  const loadSources = async () => {
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`${getApiBaseUrl()}/app-collector/sources`, {
        headers: { 'Authorization': token ? `Bearer ${token}` : '' },
      });
      const data = await response.json();
      if (data.success) {
        setSources(Array.isArray(data.sources) && data.sources.length > 0 ? data.sources : fallbackSources);
        setProductTypes(Array.isArray(data.product_types) && data.product_types.length > 0 ? data.product_types : fallbackProductTypes);
      }
    } catch (error) {
      setSources(fallbackSources);
      setProductTypes(fallbackProductTypes);
    }
  };

  const fetchResults = useCallback(async (tid: string | number): Promise<{ done: boolean }> => {
    if (!activeTaskIdRef.current || String(activeTaskIdRef.current) !== String(tid)) {
      return { done: true };
    }

    try {
      const token = localStorage.getItem('token');
      const response = await fetch(
        `${getApiBaseUrl()}/app-collector/tasks/${tid}/results`,
        { headers: { 'Authorization': token ? `Bearer ${token}` : '' } }
      );

      if (!response.ok) return { done: false };

      const data = await response.json();
      if (!activeTaskIdRef.current || String(activeTaskIdRef.current) !== String(tid)) {
        return { done: true };
      }
      if (data.success) {
        setProgress(data.progress || 0);
        setTaskStatus(data.status || 'running');

        const allResults: ProductInfo[] = Array.isArray(data.items) && data.items.length > 0
          ? data.items.map((item: any) => normalizeItem(item, keyword))
          : mapLegacyResults(data, keyword);
        const existingKeys = new Set(resultsRef.current.map(getProductKey));
        const newItems = allResults.filter((item) => !existingKeys.has(getProductKey(item)));
        if (newItems.length > 0) resultPersistence.appendChunk(newItems, tid);
        const mergedResults = mergeProductResults(resultsRef.current, allResults);
        if (mergedResults !== resultsRef.current) {
          resultsRef.current = mergedResults;
          setResults(mergedResults);
        }

        if (data.status === 'completed' || data.status === 'stopped' || data.status === 'failed') {
          activeTaskIdRef.current = null;
          await resultPersistence.saveFinal(resultsRef.current, tid);
          if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
          if (data.status === 'completed') {
            message.success(`收集完成，共发现 ${allResults.length} 个产品`);
          } else if (data.status === 'failed') {
            message.error(data.error || '收集失败');
          }
          return { done: true };
        }
      }
    } catch (error) {
      // ignore
    }
    return { done: false };
  }, [keyword, message, resultPersistence.appendChunk, resultPersistence.saveFinal]);

  useEffect(() => { setPollFn(fetchResults); }, [fetchResults, setPollFn]);

  const handleCollect = async () => {
    if (!keyword.trim()) { message.warning('请输入搜索关键词'); return; }
    if (selectedSources.length === 0) { message.warning('请选择至少一个数据源'); return; }
    if (selectedProductTypes.length === 0) { message.warning('请选择至少一个产品类型'); return; }

    const previousTaskId = activeTaskIdRef.current || (scanning ? taskId : null);
    activeTaskIdRef.current = null;
    stopPoll();
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    if (previousTaskId) {
      try {
        const token = localStorage.getItem('token');
        void fetch(`${getApiBaseUrl()}/app-collector/tasks/${previousTaskId}/stop`, {
          method: 'POST',
          headers: { 'Authorization': token ? `Bearer ${token}` : '' },
        });
      } catch {
        // ignore best-effort cleanup
      }
    }

    setResults([]);
    resultsRef.current = [];
    void resultPersistence.clearAll();
    setProgress(0);
    setElapsed('');
    setTaskStatus('running');

    const startTime = Date.now();
    timerRef.current = setInterval(() => {
      setElapsed(`${Math.floor((Date.now() - startTime) / 1000)}s`);
    }, 1000);

    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`${getApiBaseUrl()}/app-collector/collect`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: JSON.stringify({
          keyword: keyword.trim(),
          sources: selectedSources,
          product_types: selectedProductTypes,
        }),
      });

      const data = await response.json();
      if (data.success && data.task_id) {
        activeTaskIdRef.current = data.task_id;
        startPoll(data.task_id, fetchResults);
        globalThis.setTimeout(() => fetchResults(data.task_id), 500);
      } else {
        message.error('启动失败: ' + (data.message || ''));
        setTaskStatus('failed');
        if (timerRef.current) clearInterval(timerRef.current);
      }
    } catch (error: any) {
      message.error('收集失败: ' + (error?.message || ''));
      setTaskStatus('failed');
      if (timerRef.current) clearInterval(timerRef.current);
    }
  };

  const handleStop = async () => {
    const currentTaskId = activeTaskIdRef.current || taskId;
    activeTaskIdRef.current = null;
    stopPoll();
    setTaskStatus('stopped');
    void resultPersistence.saveFinal(resultsRef.current, currentTaskId);
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    if (currentTaskId) {
      try {
        const token = localStorage.getItem('token');
        await fetch(`${getApiBaseUrl()}/app-collector/tasks/${currentTaskId}/stop`, {
          method: 'POST',
          headers: { 'Authorization': token ? `Bearer ${token}` : '' },
        });
      } catch (error) {
        // ignore
      }
    }
    message.warning('已停止收集');
  };

  const copyResults = async () => {
    if (!results.length) { message.warning('没有可复制的内容'); return; }
    const text = results.map(r => `${r.name}\t${r.company}\t${r.developer}\t${r.typeLabel || productTypeLabels[r.type]}\t${r.source}`).join('\n');
    const ok = await copyTextToClipboard(text);
    ok ? message.success('已复制') : message.error('复制失败');
  };

  const exportResults = () => {
    if (!results.length) { message.warning('没有可导出的数据'); return; }
    const csv = [
      '名称,公司,开发者,类型,数据源',
      ...results.map(r => [
        `"${r.name}"`,
        `"${r.company}"`,
        `"${r.developer}"`,
        `"${r.typeLabel || productTypeLabels[r.type]}"`,
        `"${r.source}"`,
      ].join(','))
    ].join('\n');

    const blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `app_wxapp_${keyword}_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    message.success('导出成功');
  };

  const handleClear = () => {
    setResults([]);
    resultsRef.current = [];
    void resultPersistence.clearAll();
    setProgress(0);
  };

  const getTypeTag = (type: ProductType, explicitLabel?: string) => {
    const label = explicitLabel || productTypeLabels[type];
    if (type === 'ios') return <Tag color="blue" icon={<AppleOutlined />}>{label}</Tag>;
    if (type === 'android') return <Tag color="green" icon={<AndroidOutlined />}>{label}</Tag>;
    if (type === 'quickapp') return <Tag color="gold" icon={<AppstoreOutlined />}>{label}</Tag>;
    if (type === 'miniapp') return <Tag color="cyan" icon={<WechatOutlined />}>{label}</Tag>;
    if (type === 'app') return <Tag color="geekblue" icon={<MobileOutlined />}>{label}</Tag>;
    return <Tag>{label}</Tag>;
  };

  const columns = [
    { title: '名称', dataIndex: 'name', key: 'name', width: 200, render: (name: string) => <Text strong style={{ fontSize: 11 }}>{name || '-'}</Text> },
    { title: '公司', dataIndex: 'company', key: 'company', width: 200, ellipsis: true, render: (v: string) => <span style={{ fontSize: 11 }}>{v || '-'}</span> },
    { title: '开发者', dataIndex: 'developer', key: 'developer', width: 180, ellipsis: true, render: (v: string) => <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{v || '-'}</span> },
    {
      title: '类型', dataIndex: 'type', key: 'type', width: 120,
      render: (type: ProductType, record: ProductInfo) => getTypeTag(type, record.typeLabel),
    },
    {
      title: '数据源', dataIndex: 'source', key: 'source', width: 140,
      render: (source: string) => <Tag color="purple" style={{ fontSize: 10 }}>{source || '-'}</Tag>,
    },
  ];

  const toggleSource = (key: string) => {
    const next = selectedSources.includes(key)
      ? selectedSources.filter(s => s !== key)
      : [...selectedSources, key];
    updateField('selectedSources', next);
  };

  const toggleProductType = (key: ProductType) => {
    const next = selectedProductTypes.includes(key)
      ? selectedProductTypes.filter(t => t !== key)
      : [...selectedProductTypes, key];
    updateField('selectedProductTypes', next);
  };

  return (
    <MiscResultsWorkspace
      title="小程序与 APP 收集"
      meta={
        <>
          <span>来源 {selectedSources.length}</span>
          <span>类型 {selectedProductTypes.length}</span>
          <span>{scanning ? `${Math.round(progress)}%` : `结果 ${results.length}`}</span>
        </>
      }
      configTitle="收集配置"
      configWidth={420}
      config={
        <div className="misc-editorial-sidebar misc-tool-control-panel misc-config-panel">
          <div className="misc-editorial-field">
            <label className="misc-editorial-label">数据源 · {selectedSources.length}</label>
            <div className="misc-compact-check-list">
              {sources.map(source => (
                <label
                  key={source.key}
                  className={selectedSources.includes(source.key) ? 'misc-compact-check-item active' : 'misc-compact-check-item'}
                >
                  <input
                    type="checkbox"
                    checked={selectedSources.includes(source.key)}
                    onChange={() => toggleSource(source.key)}
                  />
                  <span>{source.name}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="misc-editorial-field">
            <label className="misc-editorial-label">产品类型 · {selectedProductTypes.length}</label>
            <div className="misc-compact-check-list">
              {productTypes.map(pt => (
                <label
                  key={pt.key}
                  className={selectedProductTypes.includes(pt.key) ? 'misc-compact-check-item active' : 'misc-compact-check-item'}
                >
                  <input
                    type="checkbox"
                    checked={selectedProductTypes.includes(pt.key)}
                    onChange={() => toggleProductType(pt.key)}
                  />
                  <span>{pt.name}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="misc-editorial-stats">
            <div className="misc-editorial-stats-row">
              <span className="misc-editorial-stats-task">
                {scanning ? `收集中 ${Math.round(progress)}%` : taskStatus === 'failed' ? '失败' : taskStatus === 'stopped' ? '已停止' : results.length ? '完成' : '待命'}
              </span>
              {scanning && elapsed && <span style={{ fontSize: 10, color: 'var(--text-muted)' }}><SyncOutlined spin /> {elapsed}</span>}
            </div>
            <dl className="misc-editorial-stats-grid">
              <div><dt>来源</dt><dd>{selectedSources.length}</dd></div>
              <div><dt>类型</dt><dd>{selectedProductTypes.length}</dd></div>
              <div className="sev-high"><dt>结果</dt><dd>{results.length}</dd></div>
              <div><dt>展示</dt><dd>{results.length}</dd></div>
            </dl>
          </div>
        </div>
      }
    >
          <div className="misc-primary-toolbar app-collector-primary-toolbar">
            <div className="misc-primary-target">
              <span className="misc-primary-label">关键词</span>
              <Input
                value={keyword}
                onChange={e => updateField('keyword', e.target.value)}
                placeholder="公司名称"
                size="small"
                prefix={<SearchOutlined style={{ color: 'var(--text-muted)' }} />}
                onPressEnter={handleCollect}
                style={{ fontSize: 11 }}
              />
            </div>
            <div className="misc-primary-actions">
              <Button
                type="primary"
                size="small"
                onClick={handleCollect}
                disabled={scanning}
                className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button"
              >
                {scanning ? '收集中' : '开始收集'}
              </Button>
              <Button size="small" onClick={handleStop} disabled={!scanning} className="swagger-flat-btn misc-fileleak-button">停止</Button>
              <Button size="small" onClick={copyResults} className="swagger-flat-btn misc-fileleak-button">复制</Button>
              <Button size="small" onClick={exportResults} className="swagger-flat-btn misc-fileleak-button">导出</Button>
              <Button size="small" onClick={handleClear} className="swagger-flat-btn misc-fileleak-button">清空</Button>
              <MiscConfigButton className="swagger-flat-btn" />
              {scanning && <Progress percent={Math.round(progress)} size="small" status="active" showInfo={false} style={{ width: 120 }} />}
            </div>
          </div>
          <main className="misc-editorial-main">
            <div className="app-table-pane-body">
              {results.length > 0 ? (
                <YokanVirtualTable
                  dataSource={results}
                  columns={columns}
                  rowKey={(r: ProductInfo) => `${r.name}-${r.type}-${r.company || r.developer || r.source || ''}`}
                  className="yokan-flex-table"
                  pagination={{
                    defaultPageSize: 100,
                    size: 'small',
                    showSizeChanger: true,
                    pageSizeOptions: ['50', '100', '200'],
                    showTotal: (total) => <span style={{ fontSize: 11 }}>共 {total} 条</span>,
                  }}
                  size="small"
                  tableLayout="fixed"
                  locale={{ emptyText: <div className="tool-empty-state">暂无结果</div> }}
                />
              ) : (
                <div className="tool-empty-state" style={{ padding: 80 }}>
                  <Empty description={false} image={Empty.PRESENTED_IMAGE_SIMPLE} />
                </div>
              )}
            </div>
          </main>
    </MiscResultsWorkspace>
  );
}
