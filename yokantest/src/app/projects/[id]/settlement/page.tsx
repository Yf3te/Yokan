'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DownOutlined,
  DownloadOutlined,
  ExportOutlined,
  ImportOutlined,
  SyncOutlined,
} from '@ant-design/icons';
import {
  App,
  Button,
  Checkbox,
  Drawer,
  Dropdown,
  Spin,
  Tag,
  Typography,
} from 'antd';
import { useParams, useRouter } from 'next/navigation';

import apiService from '@/app/api/apiService';
import { AppPageShell } from '@/components/layout/AppPageShell';
import { TaskStatus, useTaskManager } from '@/contexts/TaskManagerContext';

import styles from './page.module.css';
import { useSettlementData } from './hooks/useSettlementData';
import { useSummaryStats } from './hooks/useSummaryStats';
import type { SettlementViewKey } from './types';
import {
  ACTIVE_SETTLEMENT_VIEWS,
  buildAssetImportItemsFromMetricRows,
  exportSettlementCSV,
  getDataTypeForView,
  getSettlementHydrationDataTypesForView,
  normalizeFileLeakEntries,
  vulnerabilityHasProof,
} from './utils';
import {
  buildSettlementMetricRows,
  exportSettlementMetricRowsCSV,
  MetricResultTableView,
  type SettlementMetricKey,
} from './views/MetricResultTableView';

const { Paragraph, Text } = Typography;

interface ViewMeta {
  label: string;
  count: number;
}

interface SettlementMetricCard {
  key: SettlementMetricKey;
  label: string;
  value: React.ReactNode;
  count: number;
  targetView: SettlementViewKey;
}

const PAGE_LOADABLE_SETTLEMENT_VIEWS: SettlementViewKey[] = [
  'fingerprint_result',
  'vulnerability_result',
  'file_leak_result',
  'brute_force_result',
  'url_derived',
];
const LOAD_ALL_CONFIRM_THRESHOLD = 5000;
const LOAD_ALL_WARN_THRESHOLD = 10000;
const SETTLEMENT_STOP_POLL_INTERVAL_MS = 3000;

type ExportJobStatus = 'idle' | 'running' | 'completed' | 'failed' | 'cancelled';

interface ExportJobState {
  status: ExportJobStatus;
  jobId: string;
  dataType: string;
  processed: number;
  total: number;
  error?: string;
}

const EMPTY_EXPORT_JOB_STATE: ExportJobState = {
  status: 'idle',
  jobId: '',
  dataType: '',
  processed: 0,
  total: 0,
};

function extractDownloadFilename(headers: any, fallback: string) {
  const disposition =
    headers?.['content-disposition'] ||
    headers?.['Content-Disposition'] ||
    '';
  const utf8Match = /filename\\*=UTF-8''([^;]+)/i.exec(disposition);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1]);
    } catch {
      return utf8Match[1];
    }
  }
  const match = /filename=\"?([^\";]+)\"?/i.exec(disposition);
  return match?.[1] || fallback;
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function sanitizeCSVFilename(value: string) {
  const cleaned = value.trim().replace(/[^a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '');
  return cleaned || 'results';
}

function isAbortLikeError(error: any) {
  return error?.name === 'AbortError' || error?.name === 'CanceledError' || error?.code === 'ERR_CANCELED';
}

const ASSET_METRIC_DATA_TYPES = [
  'initial_input',
  'domain',
  'subdomain_result',
  'dns_result',
  'ip',
  'port_scan_result',
  'url',
  'alive_url',
] as const;

const METRIC_HYDRATION_DATA_TYPES: Record<SettlementMetricKey, readonly string[]> = {
  assets: ASSET_METRIC_DATA_TYPES,
  domains: ['domain'],
  subdomains: ['subdomain_result'],
  dns: ['dns_result', 'ip'],
  ips: ['ip'],
  ports: ['port_scan_result'],
  web: ['alive_url'],
  fingerprints: ['fingerprint_result'],
  vulnerabilities: ['vulnerability_result'],
  leaks: ['file_leak_result'],
  brute_force: ['brute_force_result'],
  tools: ['url_derived', 'url_derived_result'],
  priority: ['vulnerability_result', 'file_leak_result', 'brute_force_result'],
};

const splitFingerprintNames = (value: string) =>
  value
    .split(/[,，、|\/]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);

export default function SettlementPage() {
  const params = useParams();
  const router = useRouter();
  const { modal, message } = App.useApp();
  const { addTask, updateTask } = useTaskManager();
  const rawProjectId = params?.id;
  const projectId = Array.isArray(rawProjectId) ? rawProjectId[0] : rawProjectId;

  const {
    loading,
    allDataPools,
    summaryData,
    projectStatus,
    currentStep,
    latestExecutionId,
    hydratingDataTypes,
    dataTypeLoadStates,
    projectName,
    ensureDataTypesLoaded,
    loadMoreDataType,
    loadAllDataType,
    getDataPoolItems,
    refreshSettlement,
  } = useSettlementData({
    projectId,
    addTask,
    updateTask,
    taskCompletedStatus: TaskStatus.COMPLETED,
    messageApi: message,
  });

  const [activeView, setActiveView] = useState<SettlementViewKey>('overview');
  const [activeMetricKey, setActiveMetricKey] = useState<SettlementMetricKey>('priority');
  const summaryStats = useSummaryStats(allDataPools, summaryData);

  const [selectedExportTypes, setSelectedExportTypes] =
    useState<SettlementViewKey[]>(ACTIVE_SETTLEMENT_VIEWS);
  const [exporting, setExporting] = useState(false);
  const [exportJob, setExportJob] = useState<ExportJobState>(EMPTY_EXPORT_JOB_STATE);
  const [loadingAllDataType, setLoadingAllDataType] = useState('');
  const [importingMetricKey, setImportingMetricKey] = useState<SettlementMetricKey | ''>('');
  const [selectedFingerprintFilters, setSelectedFingerprintFilters] = useState<string[]>([]);
  const [requestedStopStatus, setRequestedStopStatus] = useState<'stopping' | 'force_stopping' | ''>('');
  const loadAllAbortRef = useRef<AbortController | null>(null);
  const exportPollTimerRef = useRef<number | null>(null);

  const [selectedVulnerability, setSelectedVulnerability] = useState<any>(null);
  const [detailDrawerOpen, setDetailDrawerOpen] = useState(false);

  const fileLeakData = useMemo(
    () => normalizeFileLeakEntries(allDataPools.file_leak_result || []),
    [allDataPools.file_leak_result]
  );
  const toolOutputData = useMemo(() => {
    const derivedResults = allDataPools.url_derived_result || [];
    if (derivedResults.length > 0) {
      return derivedResults;
    }
    return allDataPools.url_derived || [];
  }, [allDataPools.url_derived, allDataPools.url_derived_result]);

  const getViewSummaryCount = useMemo(() => {
    return (view: SettlementViewKey) => {
      switch (view) {
        case 'asset_lineage':
          return summaryStats.assetCollectionCount;
        case 'url_derived':
          return Math.max(
            Number(summaryData?.counts?.url_derived_result || 0),
            Number(summaryData?.counts?.url_derived || 0)
          );
        case 'brute_force_result':
          return summaryStats.bruteForceCount;
        default:
          return Number(summaryData?.counts?.[getDataTypeForView(view)] || 0);
      }
    };
  }, [summaryData, summaryStats.assetCollectionCount, summaryStats.bruteForceCount]);

  const isViewHydrating = useCallback(
    (view: SettlementViewKey) =>
      getSettlementHydrationDataTypesForView(view).some((dataType) =>
        hydratingDataTypes.includes(dataType)
      ),
    [hydratingDataTypes]
  );

  const getPrimaryDataTypeForView = useCallback((view: SettlementViewKey) => {
    switch (view) {
      case 'file_leak_result':
        return 'file_leak_result';
      case 'url_derived':
        return (
          (allDataPools.url_derived_result || []).length > 0 ||
          Number(summaryData?.counts?.url_derived_result || 0) > 0
        )
          ? 'url_derived_result'
          : 'url_derived';
      case 'asset_lineage':
      case 'overview':
        return '';
      default:
        return getDataTypeForView(view);
    }
  }, [allDataPools.url_derived_result, summaryData]);

  const getViewLoadedCount = useCallback((view: SettlementViewKey) => {
    switch (view) {
      case 'asset_lineage':
        return buildSettlementMetricRows({ metricKey: 'assets', allDataPools }).length;
      case 'file_leak_result':
        return fileLeakData.length;
      case 'brute_force_result':
        return buildSettlementMetricRows({ metricKey: 'brute_force', allDataPools }).length;
      case 'url_derived':
        return toolOutputData.length;
      case 'overview':
        return 0;
      default:
        return (allDataPools[getDataTypeForView(view)] || []).length;
    }
  }, [allDataPools, fileLeakData.length, toolOutputData.length]);

  const getViewLoadState = useCallback((view: SettlementViewKey) => {
    const dataType = getPrimaryDataTypeForView(view);
    const state = dataType ? dataTypeLoadStates[dataType] : undefined;
    const loaded = Math.max(state?.loaded || 0, getViewLoadedCount(view));
    const total =
      view === 'brute_force_result'
        ? Math.max(getViewSummaryCount(view), loaded)
        : Math.max(state?.total || 0, getViewSummaryCount(view), loaded);
    return {
      dataType,
      loaded,
      total,
      hasMore: view === 'brute_force_result' ? false : Boolean(state?.hasMore || loaded < total),
      loading: Boolean(state?.loading || isViewHydrating(view)),
    };
  }, [
    dataTypeLoadStates,
    getPrimaryDataTypeForView,
    getViewLoadedCount,
    getViewSummaryCount,
    isViewHydrating,
  ]);

  const highPriorityCount =
    summaryStats.vulnerabilitySeverity.critical +
    summaryStats.vulnerabilitySeverity.high +
    summaryStats.fileLeakHighRiskCount +
    summaryStats.bruteForceCount;

  const viewMeta = useMemo<Record<SettlementViewKey, ViewMeta>>(
    () => ({
      overview: {
        label: '总览',
        count: highPriorityCount,
      },
      asset_lineage: {
        label: '采集链路',
        count: getViewSummaryCount('asset_lineage'),
      },
      fingerprint_result: {
        label: '指纹',
        count: getViewSummaryCount('fingerprint_result'),
      },
      vulnerability_result: {
        label: '漏洞',
        count: getViewSummaryCount('vulnerability_result'),
      },
      file_leak_result: {
        label: '泄露',
        count: getViewSummaryCount('file_leak_result'),
      },
      brute_force_result: {
        label: '爆破',
        count: getViewSummaryCount('brute_force_result'),
      },
      url_derived: {
        label: '工具输出',
        count: getViewSummaryCount('url_derived'),
      },
    }),
    [getViewSummaryCount, highPriorityCount]
  );

  const currentViewMeta = viewMeta[activeView];
  const activeViewLoadState = getViewLoadState(activeView);
  const canLoadMoreActiveView =
    PAGE_LOADABLE_SETTLEMENT_VIEWS.includes(activeView) &&
    activeViewLoadState.dataType !== '' &&
    activeViewLoadState.hasMore;
  const canExportAllActiveView =
    PAGE_LOADABLE_SETTLEMENT_VIEWS.includes(activeView) &&
    activeViewLoadState.dataType !== '' &&
    activeViewLoadState.total > 0;
  const isActiveViewLoadingAll = loadingAllDataType === activeViewLoadState.dataType;
  const isActiveViewExportingAll =
    exportJob.status === 'running' && exportJob.dataType === activeViewLoadState.dataType;
  const activeViewLoadedLabel =
    activeViewLoadState.dataType && activeViewLoadState.total > 0
      ? `已加载 ${activeViewLoadState.loaded}/${activeViewLoadState.total}`
      : '';
  const exportJobProgressLabel = isActiveViewExportingAll
    ? `导出中 ${exportJob.processed}/${exportJob.total || '?'}`
    : '';

  const handleLoadMoreActiveView = useCallback(async () => {
    if (!latestExecutionId || !activeViewLoadState.dataType) {
      return;
    }
    await loadMoreDataType(activeViewLoadState.dataType, {
      executionId: latestExecutionId,
    });
  }, [activeViewLoadState.dataType, latestExecutionId, loadMoreDataType]);

  const handleLoadAllActiveView = useCallback(async () => {
    if (!latestExecutionId || !activeViewLoadState.dataType) {
      return;
    }

    const remaining = Math.max(activeViewLoadState.total - activeViewLoadState.loaded, 0);
    const startLoad = async () => {
      const controller = new AbortController();
      loadAllAbortRef.current = controller;
      setLoadingAllDataType(activeViewLoadState.dataType);
      try {
        await loadAllDataType(activeViewLoadState.dataType, {
          executionId: latestExecutionId,
          signal: controller.signal,
        });
        message.success(`已加载全部 ${currentViewMeta.label}`);
      } catch (error: any) {
        if (isAbortLikeError(error)) {
          message.info('已取消加载全部');
          return;
        }
        console.error('加载全部失败:', error);
        message.error(error?.message || '加载全部失败');
      } finally {
        if (loadAllAbortRef.current === controller) {
          loadAllAbortRef.current = null;
          setLoadingAllDataType('');
        }
      }
    };

    if (remaining >= LOAD_ALL_CONFIRM_THRESHOLD) {
      modal.confirm({
        title: '确认加载全部数据',
        content:
          remaining >= LOAD_ALL_WARN_THRESHOLD
            ? `还剩 ${remaining} 条未加载。加载全部会持续追加到当前表格，数据量很大时可能短暂变慢；如果只是导出，建议使用“导出全部”。`
            : `还剩 ${remaining} 条未加载，确认继续加载到当前表格吗？`,
        okText: '继续加载',
        cancelText: '取消',
        onOk: startLoad,
      });
      return;
    }

    await startLoad();
  }, [
    activeViewLoadState.dataType,
    activeViewLoadState.loaded,
    activeViewLoadState.total,
    currentViewMeta.label,
    latestExecutionId,
    loadAllDataType,
    message,
    modal,
  ]);

  const handleCancelLoadAll = useCallback(() => {
    loadAllAbortRef.current?.abort();
  }, []);

  const clearExportPollTimer = useCallback(() => {
    if (exportPollTimerRef.current !== null) {
      window.clearInterval(exportPollTimerRef.current);
      exportPollTimerRef.current = null;
    }
  }, []);

  const syncExportJobState = useCallback((jobPayload: any, fallbackDataType = '') => {
    const nextStatus = String(jobPayload?.status || 'running') as ExportJobStatus;
    const nextJobId = String(jobPayload?.job_id || jobPayload?.id || '');
    const nextDataType = String(jobPayload?.data_type || fallbackDataType || '');
    const nextProcessed = Number(jobPayload?.processed || 0);
    const nextTotal = Number(jobPayload?.total || 0);
    setExportJob({
      status: nextStatus,
      jobId: nextJobId,
      dataType: nextDataType,
      processed: nextProcessed,
      total: nextTotal,
      error: jobPayload?.error ? String(jobPayload.error) : undefined,
    });
    return {
      status: nextStatus,
      jobId: nextJobId,
      dataType: nextDataType,
      processed: nextProcessed,
      total: nextTotal,
      downloadUrl: String(jobPayload?.download_url || ''),
      error: jobPayload?.error ? String(jobPayload.error) : '',
    };
  }, []);

  const downloadExportJob = useCallback(async (executionId: string, jobId: string, dataType: string) => {
    const response = await apiService.executions.downloadResultsExport(executionId, jobId);
    const fallback = `${sanitizeCSVFilename(dataType || 'results')}_${executionId}.csv`;
    const filename = extractDownloadFilename(response.headers, fallback);
    downloadBlob(response.data, filename);
  }, []);

  const handleExportAllActiveView = useCallback(async () => {
    if (!latestExecutionId || !activeViewLoadState.dataType) {
      message.warning('缺少执行 ID 或数据类型，无法导出全部');
      return;
    }
    if (exportJob.status === 'running') {
      message.warning('已有导出任务正在运行，请先等待或取消');
      return;
    }

    const dataType = activeViewLoadState.dataType;
    const viewLabel = currentViewMeta.label;
    try {
      const response = await apiService.executions.createResultsExport(latestExecutionId, dataType);
      if (response?.success === false) {
        throw new Error(response.message || '创建导出任务失败');
      }

      const payload = response?.data || response || {};
      const createdJob = syncExportJobState(payload, dataType);
      if (!createdJob.jobId) {
        throw new Error('导出任务未返回 job_id');
      }

      message.success(`已创建 ${viewLabel} 全量导出任务`);
      clearExportPollTimer();
      exportPollTimerRef.current = window.setInterval(async () => {
        try {
          const statusResponse = await apiService.executions.getResultsExport(
            latestExecutionId,
            createdJob.jobId
          );
          if (statusResponse?.success === false) {
            throw new Error(statusResponse.message || '查询导出任务失败');
          }

          const statusPayload = statusResponse?.data || statusResponse || {};
          const latestJob = syncExportJobState(statusPayload, dataType);
          if (latestJob.status === 'completed') {
            clearExportPollTimer();
            await downloadExportJob(latestExecutionId, createdJob.jobId, dataType);
            message.success(`已下载 ${viewLabel} 全量导出文件`);
          } else if (latestJob.status === 'failed') {
            clearExportPollTimer();
            message.error(latestJob.error || '导出任务失败');
          } else if (latestJob.status === 'cancelled') {
            clearExportPollTimer();
            message.info('导出任务已取消');
          }
        } catch (error: any) {
          clearExportPollTimer();
          setExportJob((current) => ({
            ...current,
            status: 'failed',
            error: error?.message || '导出任务失败',
          }));
          console.error('导出任务轮询失败:', error);
          message.error(error?.response?.data?.message || error?.message || '导出任务失败');
        }
      }, 1500);
    } catch (error: any) {
      console.error('创建导出任务失败:', error);
      setExportJob({ ...EMPTY_EXPORT_JOB_STATE, status: 'failed', error: error?.message });
      message.error(error?.response?.data?.message || error?.message || '创建导出任务失败');
    }
  }, [
    activeViewLoadState.dataType,
    clearExportPollTimer,
    currentViewMeta.label,
    downloadExportJob,
    exportJob.status,
    latestExecutionId,
    message,
    syncExportJobState,
  ]);

  const handleCancelExportJob = useCallback(async () => {
    if (!latestExecutionId || !exportJob.jobId) {
      return;
    }

    clearExportPollTimer();
    try {
      const response = await apiService.executions.cancelResultsExport(latestExecutionId, exportJob.jobId);
      const payload = response?.data || response || {};
      syncExportJobState(payload, exportJob.dataType);
      message.info('已取消导出任务');
    } catch (error: any) {
      console.error('取消导出任务失败:', error);
      message.error(error?.response?.data?.message || error?.message || '取消导出任务失败');
    }
  }, [clearExportPollTimer, exportJob.dataType, exportJob.jobId, latestExecutionId, message, syncExportJobState]);

  useEffect(() => {
    return () => {
      clearExportPollTimer();
      loadAllAbortRef.current?.abort();
    };
  }, [clearExportPollTimer]);

  const hasDataForView = (view: SettlementViewKey) => {
    switch (view) {
      case 'overview':
        return true;
      case 'asset_lineage':
        return getViewSummaryCount(view) > 0 || buildSettlementMetricRows({ metricKey: 'assets', allDataPools }).length > 0;
      case 'file_leak_result':
        return getViewSummaryCount(view) > 0 || fileLeakData.length > 0;
      case 'brute_force_result':
        return summaryStats.bruteForceCount > 0 || buildSettlementMetricRows({ metricKey: 'brute_force', allDataPools }).length > 0;
      case 'url_derived':
        return getViewSummaryCount(view) > 0 || toolOutputData.length > 0;
      default:
        return getViewSummaryCount(view) > 0 || (allDataPools[getDataTypeForView(view)] || []).length > 0;
    }
  };

  const canExportView = (view: SettlementViewKey) => {
    switch (view) {
      case 'overview':
        return false;
      case 'asset_lineage':
        return buildSettlementMetricRows({ metricKey: 'assets', allDataPools }).length > 0;
      case 'file_leak_result':
        return fileLeakData.length > 0;
      case 'brute_force_result':
        return buildSettlementMetricRows({ metricKey: 'brute_force', allDataPools }).length > 0;
      case 'url_derived':
        return toolOutputData.length > 0;
      default:
        return (allDataPools[getDataTypeForView(view)] || []).length > 0;
    }
  };

  const populatedViewCount = ACTIVE_SETTLEMENT_VIEWS.filter(hasDataForView).length;

  const effectiveProjectStatus = requestedStopStatus && (projectStatus === 'running' || projectStatus === 'stopping')
    ? requestedStopStatus
    : projectStatus;

  useEffect(() => {
    if (
      requestedStopStatus &&
      (projectStatus === requestedStopStatus ||
        !['running', 'stopping', 'force_stopping'].includes(projectStatus))
    ) {
      setRequestedStopStatus('');
    }
  }, [projectStatus, requestedStopStatus]);

  useEffect(() => {
    if (!latestExecutionId || (effectiveProjectStatus !== 'stopping' && effectiveProjectStatus !== 'force_stopping')) {
      return;
    }

    const timer = window.setInterval(() => {
      void refreshSettlement({ executionId: latestExecutionId, summaryOnly: true });
    }, SETTLEMENT_STOP_POLL_INTERVAL_MS);

    return () => window.clearInterval(timer);
  }, [effectiveProjectStatus, latestExecutionId, refreshSettlement]);

  const statusConfig = {
    running: { color: 'processing', label: '运行中' },
    stopping: { color: 'processing', label: '正在停止' },
    force_stopping: { color: 'processing', label: '正在强制停止' },
    completed: { color: 'success', label: '已完成' },
    stopped: { color: 'default', label: '已停止' },
    failed: { color: 'error', label: '失败' },
  }[effectiveProjectStatus] || { color: 'default', label: effectiveProjectStatus || '待结算' };

  const settlementMetricCards: SettlementMetricCard[] = [
    {
      key: 'assets',
      label: '资产',
      value: summaryStats.assetCollectionCount,
      count: summaryStats.assetCollectionCount,
      targetView: 'asset_lineage',
    },
    {
      key: 'domains',
      label: '根域名',
      value: summaryStats.assetCounts.domains,
      count: summaryStats.assetCounts.domains,
      targetView: 'asset_lineage',
    },
    {
      key: 'subdomains',
      label: '子域名',
      value: summaryStats.assetCounts.subdomains,
      count: summaryStats.assetCounts.subdomains,
      targetView: 'asset_lineage',
    },
    {
      key: 'dns',
      label: 'DNS记录',
      value: summaryStats.dnsMappingCount,
      count: summaryStats.dnsMappingCount,
      targetView: 'asset_lineage',
    },
    {
      key: 'ips',
      label: 'IP',
      value: summaryStats.assetCounts.ips,
      count: summaryStats.assetCounts.ips,
      targetView: 'asset_lineage',
    },
    {
      key: 'ports',
      label: '端口',
      value: summaryStats.assetCounts.ports,
      count: summaryStats.assetCounts.ports,
      targetView: 'asset_lineage',
    },
    {
      key: 'web',
      label: 'WEB',
      value: summaryStats.aliveUrlCount,
      count: summaryStats.aliveUrlCount,
      targetView: 'asset_lineage',
    },
    {
      key: 'fingerprints',
      label: '指纹',
      value: summaryStats.fingerprintCount,
      count: summaryStats.fingerprintCount,
      targetView: 'fingerprint_result',
    },
    {
      key: 'vulnerabilities',
      label: '漏洞',
      value: `${summaryStats.vulnerabilitySeverity.critical}/${summaryStats.vulnerabilitySeverity.high}/${summaryStats.vulnerabilitySeverity.medium}/${summaryStats.vulnerabilitySeverity.low}`,
      count: summaryStats.vulnerabilityCount,
      targetView: 'vulnerability_result',
    },
    {
      key: 'leaks',
      label: '泄露',
      value: summaryStats.fileLeakCount,
      count: summaryStats.fileLeakCount,
      targetView: 'file_leak_result',
    },
    {
      key: 'brute_force',
      label: '爆破',
      value: summaryStats.bruteForceCount,
      count: summaryStats.bruteForceCount,
      targetView: 'brute_force_result',
    },
    {
      key: 'tools',
      label: '工具',
      value: getViewSummaryCount('url_derived'),
      count: getViewSummaryCount('url_derived'),
      targetView: 'url_derived',
    },
    {
      key: 'priority',
      label: '重点关注',
      value: highPriorityCount,
      count: highPriorityCount,
      targetView: 'overview',
    },
  ];

  const activeMetricCard =
    settlementMetricCards.find((item) => item.key === activeMetricKey) ||
    settlementMetricCards[settlementMetricCards.length - 1];
  const rawActiveMetricRows = useMemo(
    () => buildSettlementMetricRows({ metricKey: activeMetricKey, allDataPools }),
    [activeMetricKey, allDataPools]
  );
  const fingerprintFilterOptions = useMemo(() => {
    const sourceRows =
      activeMetricKey === 'fingerprints'
        ? rawActiveMetricRows
        : buildSettlementMetricRows({ metricKey: 'fingerprints', allDataPools });
    const stats = new Map<string, number>();

    sourceRows.forEach((row) => {
      const names = splitFingerprintNames(row.target || row.evidence || row.value);
      if (names.length === 0) {
        names.push('未命名指纹');
      }
      names.forEach((name) => {
        stats.set(name, (stats.get(name) || 0) + 1);
      });
    });

    return Array.from(stats.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name, 'zh-CN'))
      .slice(0, 80);
  }, [activeMetricKey, allDataPools, rawActiveMetricRows]);
  const activeFingerprintFilterSet = useMemo(
    () => new Set(selectedFingerprintFilters),
    [selectedFingerprintFilters]
  );
  const activeMetricRows = useMemo(() => {
    if (activeMetricKey !== 'fingerprints' || selectedFingerprintFilters.length === 0) {
      return rawActiveMetricRows;
    }
    return rawActiveMetricRows.filter((row) => {
      const names = splitFingerprintNames(row.target || row.evidence || row.value);
      return names.some((name) => activeFingerprintFilterSet.has(name));
    });
  }, [activeFingerprintFilterSet, activeMetricKey, rawActiveMetricRows, selectedFingerprintFilters.length]);
  const activeMetricImportableAssets = useMemo(
    () => buildAssetImportItemsFromMetricRows(activeMetricKey, activeMetricRows),
    [activeMetricKey, activeMetricRows]
  );
  const activeMetricHydrationDataTypes = useMemo(
    () => METRIC_HYDRATION_DATA_TYPES[activeMetricKey] || [],
    [activeMetricKey]
  );
  const activeMetricHydrating = activeMetricHydrationDataTypes.some((dataType) =>
    hydratingDataTypes.includes(dataType)
  );
  const hasActiveFingerprintFilter =
    activeMetricKey === 'fingerprints' && selectedFingerprintFilters.length > 0;
  const activeMetricLoadedLabel =
    hasActiveFingerprintFilter
      ? `筛选 ${activeMetricRows.length}/${rawActiveMetricRows.length}`
      : activeMetricCard.count > rawActiveMetricRows.length
        ? `统计 ${activeMetricCard.count} · 已展示 ${rawActiveMetricRows.length}`
        : `已展示 ${rawActiveMetricRows.length}`;
  const canImportActiveMetric =
    activeMetricImportableAssets.length > 0 || activeMetricCard.count > 0;

  useEffect(() => {
    if (selectedFingerprintFilters.length === 0) {
      return;
    }
    const available = new Set(fingerprintFilterOptions.map((item) => item.name));
    setSelectedFingerprintFilters((current) => current.filter((item) => available.has(item)));
  }, [fingerprintFilterOptions, selectedFingerprintFilters.length]);

  const renderFingerprintFilterDropdown = () => {
    if (activeMetricKey !== 'fingerprints') {
      return null;
    }
    const total = rawActiveMetricRows.length;
    const filtered = activeMetricRows.length;
    const checkedAll =
      fingerprintFilterOptions.length > 0 &&
      selectedFingerprintFilters.length === fingerprintFilterOptions.length;

    return (
      <Dropdown
        trigger={['click']}
        overlayClassName={`${styles.fingerprintFilterOverlay} settlement-fingerprint-filter-dropdown`}
        popupRender={() => (
          <div className={styles.fingerprintFilterPanel}>
            <div className={styles.fingerprintFilterHeader}>
              <Text strong>指纹统计 / 过滤</Text>
              <span>
                {selectedFingerprintFilters.length > 0 ? `${filtered}/${total}` : `全部 ${total}`}
              </span>
            </div>
            <div className={styles.fingerprintFilterTools}>
              <Button
                size="small"
                type="link"
                disabled={fingerprintFilterOptions.length === 0 || checkedAll}
                onClick={() => setSelectedFingerprintFilters(fingerprintFilterOptions.map((item) => item.name))}
              >
                全选
              </Button>
              <Button
                size="small"
                type="link"
                disabled={selectedFingerprintFilters.length === 0}
                onClick={() => setSelectedFingerprintFilters([])}
              >
                清空过滤
              </Button>
            </div>
            <div className={styles.fingerprintFilterList}>
              {fingerprintFilterOptions.length > 0 ? (
                fingerprintFilterOptions.map((item) => (
                  <Checkbox
                    key={item.name}
                    checked={selectedFingerprintFilters.includes(item.name)}
                    onChange={(event) => {
                      setSelectedFingerprintFilters((current) =>
                        event.target.checked
                          ? [...current, item.name].filter((value, index, array) => array.indexOf(value) === index)
                          : current.filter((value) => value !== item.name)
                      );
                    }}
                  >
                    <span className={styles.fingerprintFilterItem}>
                      <span>{item.name}</span>
                      <Tag>{item.count}</Tag>
                    </span>
                  </Checkbox>
                ))
              ) : (
                <Text type="secondary">暂无指纹统计</Text>
              )}
            </div>
          </div>
        )}
      >
        <Button size="small" icon={<DownOutlined />}>
          指纹统计/过滤
          {selectedFingerprintFilters.length > 0 ? `(${selectedFingerprintFilters.length})` : ''}
        </Button>
      </Dropdown>
    );
  };

  useEffect(() => {
    if (!latestExecutionId || activeMetricHydrationDataTypes.length === 0) {
      return;
    }
    void ensureDataTypesLoaded(activeMetricHydrationDataTypes);
  }, [activeMetricHydrationDataTypes, ensureDataTypesLoaded, latestExecutionId]);

  const copyText = async (label: string, value?: string) => {
    if (!value) {
      message.warning(`${label} 不可用`);
      return;
    }

    try {
      await navigator.clipboard.writeText(value);
      message.success(`${label} 已复制`);
    } catch (error) {
      console.error(`复制 ${label} 失败:`, error);
      message.error(`${label} 复制失败`);
    }
  };

  const exportDataType = (view: SettlementViewKey) => {
    let data: any[] = [];

    switch (view) {
      case 'overview':
        data = [];
        break;
      case 'asset_lineage': {
        const assetRows = buildSettlementMetricRows({ metricKey: 'assets', allDataPools });
        if (assetRows.length === 0) {
          return false;
        }
        exportSettlementMetricRowsCSV('assets', '资产', assetRows);
        return true;
      }
      case 'file_leak_result':
        data = fileLeakData;
        break;
      case 'url_derived':
        data = toolOutputData;
        break;
      default:
        data = allDataPools[getDataTypeForView(view)] || [];
        break;
    }

    if (!Array.isArray(data) || data.length === 0) {
      return false;
    }

    exportSettlementCSV(view, data);
    return true;
  };

  const handleViewChange = (view: SettlementViewKey) => {
    setActiveView(view);
  };

  const handleMetricCardClick = (item: SettlementMetricCard) => {
    setActiveMetricKey(item.key);
    handleViewChange(item.targetView);
  };

  const handleExportCurrentMetric = () => {
    if (
      PAGE_LOADABLE_SETTLEMENT_VIEWS.includes(activeView) &&
      activeViewLoadState.loaded < activeViewLoadState.total
    ) {
      message.info('当前只导出已加载数据；如需完整导出，请使用“导出全部”。');
    }

    if (activeMetricRows.length === 0) {
      message.warning(`${activeMetricCard.label} 无数据`);
      return;
    }

    exportSettlementMetricRowsCSV(activeMetricKey, activeMetricCard.label, activeMetricRows);
    message.success(`已导出 ${activeMetricCard.label}`);
  };

  const handleImportCurrentMetricToAssets = async () => {
    if (!canImportActiveMetric) {
      message.warning(`${activeMetricCard.label} 暂无可导入资产`);
      return;
    }

    setImportingMetricKey(activeMetricKey);
    try {
      if (latestExecutionId && activeMetricHydrationDataTypes.length > 0) {
        await ensureDataTypesLoaded(activeMetricHydrationDataTypes, {
          executionId: latestExecutionId,
          showLoading: false,
        });
      }

      const latestPool = { ...allDataPools };
      activeMetricHydrationDataTypes.forEach((dataType) => {
        latestPool[dataType] = getDataPoolItems(dataType);
      });

      let rows = buildSettlementMetricRows({
        metricKey: activeMetricKey,
        allDataPools: latestPool,
      });
      if (activeMetricKey === 'fingerprints' && selectedFingerprintFilters.length > 0) {
        const filters = new Set(selectedFingerprintFilters);
        rows = rows.filter((row) =>
          splitFingerprintNames(row.target || row.evidence || row.value).some((name) =>
            filters.has(name)
          )
        );
      }

      const assets = buildAssetImportItemsFromMetricRows(activeMetricKey, rows);
      if (assets.length === 0) {
        message.warning(`${activeMetricCard.label} 没有可识别为 URL / 域名 / IP:Port 的资产`);
        return;
      }

      const numericProjectId = Number(projectId);
      const response = await apiService.assets.batchImport({
        source: `settlement:${activeMetricKey}`,
        group: projectName || `项目${projectId}`,
        project_id: Number.isFinite(numericProjectId) ? numericProjectId : undefined,
        assets,
      });
      message.success(
        `已导入${activeMetricCard.label}：新增 ${response.created ?? 0} 条，跳过 ${response.skipped ?? 0} 条`
      );
    } catch (error: any) {
      console.error('导入结算资产失败:', error);
      message.error(error?.response?.data?.message || error?.message || '导入资产失败');
    } finally {
      setImportingMetricKey('');
    }
  };

  const handleExportSelected = () => {
    if (selectedExportTypes.length === 0) {
      message.warning('请选择要导出的数据面');
      return;
    }

    setExporting(true);
    try {
      let exported = 0;
      selectedExportTypes.forEach((view) => {
        if (exportDataType(view)) {
          exported += 1;
        }
      });

      if (exported === 0) {
        message.warning('当前没有可导出的结果');
        return;
      }

      message.success(`已导出 ${exported} 个数据面`);
    } finally {
      setExporting(false);
    }
  };

  const handleStopLatestExecution = (force: boolean) => {
    if (!latestExecutionId) {
      return;
    }

    modal.confirm({
      title: force ? '确认强制停止执行' : '确认停止执行',
      content: force
        ? '强制停止会立即终止仍未退出的执行进程。'
        : '将先请求任务优雅停止；等待期间仍会持续刷新执行状态。',
      okText: force ? '强制停止' : '停止执行',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          const response = force
            ? await apiService.executions.forceStop(latestExecutionId)
            : await apiService.executions.stop(latestExecutionId);
          const envelope = response?.data || response;
          const result = envelope?.data || envelope;
          const expectedStatus = force ? 'force_stopping' : 'stopping';
          if (envelope?.success !== false && result?.status === expectedStatus) {
            setRequestedStopStatus(expectedStatus);
            message.success(force ? '已请求强制停止，正在等待任务退出' : '已请求停止，正在等待任务退出');
            void refreshSettlement({ executionId: latestExecutionId });
            return;
          }
          message.error(envelope?.message || result?.message || `${force ? '强制停止' : '停止'}执行失败`);
        } catch (error: any) {
          console.error(`${force ? '强制停止' : '停止'}执行失败:`, error);
          message.error(error?.response?.data?.message || error?.message || `${force ? '强制停止' : '停止'}执行失败`);
        }
      },
    });
  };

  const openProgressPage = () => {
    if (!projectId) {
      return;
    }
    const suffix = latestExecutionId ? `?executionId=${latestExecutionId}` : '';
    router.push(`/projects/${projectId}/progress${suffix}`);
  };

  const fingerprintFilterDropdown = renderFingerprintFilterDropdown();

  const renderMetricResultTable = () => (
    <MetricResultTableView
      metricLabel={activeMetricCard.label}
      rows={activeMetricRows}
      loading={activeMetricHydrating && activeMetricRows.length === 0}
      onOpenVulnerabilityDetail={(record) => {
        setSelectedVulnerability(record);
        setDetailDrawerOpen(true);
      }}
    />
  );

  return (
    <AppPageShell
      title="结算工作台"
      className={styles.consoleShell}
      meta={
        <>
          <span>项目 {projectName || projectId || '-'}</span>
          <span>执行 {latestExecutionId || '-'}</span>
          <span>模块覆盖 {populatedViewCount}/{ACTIVE_SETTLEMENT_VIEWS.length}</span>
          <span>高优先 {highPriorityCount}</span>
          {currentStep ? <span>步骤 {currentStep}</span> : null}
        </>
      }
      badges={<Tag color={statusConfig.color}>{statusConfig.label}</Tag>}
      bodyClassName={styles.settlementBody}
    >
      <div className={styles.pageShell}>
        <div className={styles.projectBar}>
          <div className={styles.projectLine}>
            <span className={styles.projectPrefix}>项目：</span>
            <strong className={styles.projectTitle}>
              [{projectId || '-'}] {projectName || '-'}
            </strong>
            <Tag color={statusConfig.color}>{statusConfig.label}</Tag>
            {currentStep ? <span className={styles.currentStep}>步骤：{currentStep}</span> : null}
          </div>
          <div className={styles.projectMeta}>
            <span>执行 {latestExecutionId || '-'}</span>
            <span>模块 {populatedViewCount}/{ACTIVE_SETTLEMENT_VIEWS.length}</span>
            <span>高优先 {highPriorityCount}</span>
          </div>
        </div>

        <div className={styles.metricStrip} aria-label="项目结算统计">
          {settlementMetricCards.map((item) => (
            <button
              className={`${styles.metricCard} ${activeMetricKey === item.key ? styles.metricCardActive : ''}`}
              key={item.key}
              type="button"
              onClick={() => handleMetricCardClick(item)}
              aria-current={activeMetricKey === item.key ? 'page' : undefined}
              title={`查看${item.label}明细`}
            >
              <strong>{item.value}</strong>
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        <div className={styles.workspace}>
        <section className={styles.mainPane}>
          <div className={styles.viewHeader}>
            <div className={styles.viewTitleBlock}>
              <div className={styles.viewLabelRow}>
                <span className={styles.viewLabel}>{activeMetricCard.label}明细</span>
                <span className={styles.viewCount}>{activeMetricRows.length}</span>
                <span className={styles.viewLoadCount}>{activeMetricLoadedLabel}</span>
                {activeViewLoadedLabel && activeView !== 'overview' ? (
                  <span className={styles.viewLoadCount}>{activeViewLoadedLabel}</span>
                ) : null}
              </div>
            </div>

            <div className={styles.viewHeaderRight}>
              <div className={styles.viewActions}>
                {fingerprintFilterDropdown}
                <Button
                  size="small"
                  icon={<SyncOutlined />}
                  loading={loading}
                  onClick={async () => {
                    await refreshSettlement({
                      executionId: latestExecutionId || undefined,
                      showLoading: true,
                      summaryOnly: true,
                    });
                    if (latestExecutionId) {
                      await ensureDataTypesLoaded(
                        activeMetricHydrationDataTypes.length > 0
                          ? activeMetricHydrationDataTypes
                          : getSettlementHydrationDataTypesForView(activeView),
                        {
                          executionId: latestExecutionId,
                          force: true,
                          showLoading: false,
                        }
                      );
                    }
                  }}
                >
                  刷新
                </Button>

                {canLoadMoreActiveView ? (
                  isActiveViewLoadingAll ? (
                    <Button size="small" danger onClick={handleCancelLoadAll}>
                      取消加载
                    </Button>
                  ) : (
                    <>
                      <Button
                        size="small"
                        loading={activeViewLoadState.loading}
                        disabled={isActiveViewExportingAll}
                        onClick={handleLoadMoreActiveView}
                      >
                        加载更多
                      </Button>
                      <Button
                        size="small"
                        loading={activeViewLoadState.loading}
                        disabled={isActiveViewExportingAll}
                        onClick={handleLoadAllActiveView}
                      >
                        加载全部
                      </Button>
                    </>
                  )
                ) : null}

                {canExportAllActiveView ? (
                  isActiveViewExportingAll ? (
                    <>
                      {exportJobProgressLabel ? (
                        <span className={styles.exportProgressPill}>{exportJobProgressLabel}</span>
                      ) : null}
                      <Button size="small" danger onClick={handleCancelExportJob}>
                        取消导出
                      </Button>
                    </>
                  ) : (
                    <Button
                      size="small"
                      icon={<DownloadOutlined />}
                      disabled={exportJob.status === 'running' || isActiveViewLoadingAll}
                      onClick={handleExportAllActiveView}
                    >
                      导出全部
                    </Button>
                  )
                ) : null}

                <Button size="small" onClick={openProgressPage}>
                  进度
                </Button>
                <Button
                  size="small"
                  icon={<ImportOutlined />}
                  loading={importingMetricKey === activeMetricKey}
                  disabled={!canImportActiveMetric || activeMetricHydrating}
                  onClick={handleImportCurrentMetricToAssets}
                  title={`导入${activeMetricCard.label}到资产管理`}
                >
                  导入{activeMetricCard.label}
                </Button>
                <Button
                  size="small"
                  icon={<ExportOutlined />}
                  onClick={handleExportCurrentMetric}
                  disabled={activeMetricRows.length === 0}
                >
                  导出当前
                </Button>
                <Dropdown
                  trigger={['click']}
                  overlayClassName="settlement-export-dropdown"
                  popupRender={() => (
                    <div className={styles.exportPanel}>
                      <Text strong>批量导出</Text>
                      <div className={styles.exportList}>
                        {ACTIVE_SETTLEMENT_VIEWS.map((view) => {
                          const loadState = getViewLoadState(view);
                          const exportPartialHint =
                            PAGE_LOADABLE_SETTLEMENT_VIEWS.includes(view) &&
                            loadState.loaded < loadState.total
                              ? ` · 已加载 ${loadState.loaded}/${loadState.total}`
                              : '';

                          return (
                            <Checkbox
                              key={view}
                              checked={selectedExportTypes.includes(view)}
                              disabled={!canExportView(view)}
                              onChange={(event) => {
                                setSelectedExportTypes((current) =>
                                  event.target.checked
                                    ? [...current, view].filter(
                                        (value, index, array) => array.indexOf(value) === index
                                      )
                                    : current.filter((item) => item !== view)
                                );
                              }}
                            >
                              {viewMeta[view].label} ({viewMeta[view].count}
                              {exportPartialHint})
                            </Checkbox>
                          );
                        })}
                      </div>
                      <Button
                        type="primary"
                        size="small"
                        block
                        loading={exporting}
                        disabled={selectedExportTypes.length === 0}
                        onClick={handleExportSelected}
                        className="tool-page-primary-btn"
                      >
                        导出选中项
                      </Button>
                    </div>
                  )}
                >
                  <Button size="small">批量导出</Button>
                </Dropdown>
                {effectiveProjectStatus === 'running' && latestExecutionId ? (
                  <Button danger size="small" onClick={() => handleStopLatestExecution(false)}>
                    停止执行
                  </Button>
                ) : null}
                {(effectiveProjectStatus === 'stopping' || effectiveProjectStatus === 'force_stopping') && latestExecutionId ? (
                  <Button
                    danger
                    size="small"
                    disabled={effectiveProjectStatus === 'force_stopping'}
                    onClick={() => handleStopLatestExecution(true)}
                  >
                    {effectiveProjectStatus === 'force_stopping' ? '正在强制停止' : '强制停止'}
                  </Button>
                ) : null}
              </div>
            </div>
          </div>

          <div className={styles.viewBody}>
            {loading && populatedViewCount === 0 ? (
              <div className={styles.loadingState}>
                <Spin size="large" />
                <Text type="secondary">加载结算数据中</Text>
              </div>
            ) : (
              renderMetricResultTable()
            )}
          </div>
        </section>
      </div>

      <Drawer
        title={
          <div className={styles.drawerTitle}>
            <span>漏洞详情</span>
            <strong>{selectedVulnerability?.vulnerability_name || selectedVulnerability?.name || '-'}</strong>
          </div>
        }
        open={detailDrawerOpen}
        onClose={() => setDetailDrawerOpen(false)}
        width={760}
        placement="right"
        className="settlement-modal"
        extra={
          <div className={styles.drawerActions}>
            <Button
              size="small"
              onClick={() =>
                void copyText(
                  '目标',
                  selectedVulnerability?.target ||
                    selectedVulnerability?.host ||
                    selectedVulnerability?.url
                )
              }
            >
              复制目标
            </Button>
            <Button
              size="small"
              onClick={() =>
                void copyText(
                  '请求包',
                  selectedVulnerability?.request || selectedVulnerability?.metadata?.http_request
                )
              }
            >
              复制请求
            </Button>
            <Button
              size="small"
              onClick={() =>
                void copyText(
                  '响应包',
                  selectedVulnerability?.response || selectedVulnerability?.metadata?.http_response
                )
              }
            >
              复制响应
            </Button>
          </div>
        }
      >
        {selectedVulnerability ? (
          <div className={styles.drawerBody}>
            <div className={styles.drawerBadges}>
              <Tag
                color={
                  ({
                    critical: 'red',
                    high: 'orange',
                    medium: 'gold',
                    low: 'green',
                  } as Record<string, string>)[String(selectedVulnerability.severity || '').toLowerCase()] ||
                  'default'
                }
              >
                {String(selectedVulnerability.severity || 'unknown').toUpperCase()}
              </Tag>
              <Tag color={vulnerabilityHasProof(selectedVulnerability) ? 'green' : 'default'}>
                {vulnerabilityHasProof(selectedVulnerability) ? '已验证' : '待复核'}
              </Tag>
              {selectedVulnerability.cvss_score ? (
                <Tag>CVSS {selectedVulnerability.cvss_score}</Tag>
              ) : null}
            </div>

            <Paragraph className={styles.drawerField}>
              <strong>目标</strong>
              <Text copyable code>
                {selectedVulnerability.target ||
                  selectedVulnerability.host ||
                  selectedVulnerability.url ||
                  '-'}
              </Text>
            </Paragraph>

            {selectedVulnerability.description ? (
              <Paragraph className={styles.drawerField}>
                <strong>描述</strong>
                <Text>{selectedVulnerability.description}</Text>
              </Paragraph>
            ) : null}

            {selectedVulnerability.request || selectedVulnerability.metadata?.http_request ? (
              <div className={styles.drawerSection}>
                <Text strong>HTTP 请求</Text>
                <pre className={styles.httpBlock}>
                  {selectedVulnerability.request || selectedVulnerability.metadata?.http_request}
                </pre>
              </div>
            ) : null}

            {selectedVulnerability.response || selectedVulnerability.metadata?.http_response ? (
              <div className={styles.drawerSection}>
                <Text strong>HTTP 响应</Text>
                <pre className={styles.httpBlock}>
                  {selectedVulnerability.response || selectedVulnerability.metadata?.http_response}
                </pre>
              </div>
            ) : null}

            {!vulnerabilityHasProof(selectedVulnerability) ? (
              <div className={styles.warningBlock}>
                <strong>缺少验证证据</strong>
                <span>当前记录未携带完整请求或响应，建议回到任务输出或原始扫描链路复核。</span>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
      </div>
    </AppPageShell>
  );
}
