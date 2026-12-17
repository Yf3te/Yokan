import { startTransition, useCallback, useEffect, useRef, useState } from 'react';

import apiService, { authFetch } from '@/app/api/apiService';
import type { TaskStatus as TaskStatusType } from '@/contexts/TaskManagerContext';
import { getApiBaseUrl } from '@/utils/apiConfig';

import type { SettlementBackendSummary, SettlementDataPool } from '../types';
import {
  getBruteForceDedupKey,
  getFileLeakDedupKey,
  isValidFileLeakEntry,
  isValidBruteForceResult,
  normalizeBruteForceResults,
  normalizeFileLeakEntries,
  normalizeFileLeakEntry,
} from '../utils';
import {
  buildSettlementBootstrapState,
  createSettlementHydrationScope,
  isSettlementHydrationScopeActive,
} from './useSettlementDataBootstrap';

const SETTLEMENT_POLL_INTERVAL_MS = 10000;
const SETTLEMENT_RESULTS_PAGE_LIMIT = 500;
const SETTLEMENT_DISPLAY_TYPE_LIMIT = 0;
const SETTLEMENT_STREAM_TYPE_LIMIT = SETTLEMENT_DISPLAY_TYPE_LIMIT;
const SETTLEMENT_COUNT_CONCURRENCY = 3;
const SETTLEMENT_STRUCTURED_DATA_TYPES = [
  'initial_input',
  'domain',
  'subdomain_result',
  'dns_result',
  'ip',
  'port_scan_result',
  'url',
  'alive_url',
  'fingerprint_result',
  'vulnerability_result',
  'file_leak_result',
  'brute_force_result',
  'url_derived',
  'url_derived_result',
] as const;

const limitSettlementDisplayItems = (items: any[], limit = SETTLEMENT_DISPLAY_TYPE_LIMIT) => {
  if (limit <= 0 || items.length <= limit) {
    return items;
  }
  return items.slice(0, limit);
};

interface UseSettlementDataOptions {
  projectId?: string;
  addTask: (task: { name: string; type: string; metadata?: Record<string, any> }) => string;
  updateTask: (
    id: string,
    patch: {
      status?: TaskStatusType;
      progress?: number;
      metadata?: Record<string, any>;
      error?: string;
    }
  ) => void;
  taskCompletedStatus: TaskStatusType;
  messageApi: {
    warning: (content: string) => void;
    error: (content: string) => void;
    success: (content: string) => void;
  };
}

export interface SettlementDataTypeLoadState {
  loaded: number;
  total: number;
  hasMore: boolean;
  loading: boolean;
}

interface LoadExecutionResultsOptions {
  startCursor?: number;
  maxItems?: number;
  signal?: AbortSignal;
}

export function useSettlementData({
  projectId,
  addTask,
  updateTask,
  taskCompletedStatus,
  messageApi,
}: UseSettlementDataOptions) {
  const [loading, setLoading] = useState(true);
  const [allDataPools, setAllDataPools] = useState<SettlementDataPool>({});
  const [summaryData, setSummaryData] = useState<SettlementBackendSummary | null>(null);
  const [projectStatus, setProjectStatus] = useState('');
  const [currentStep, setCurrentStep] = useState('');
  const [latestExecutionId, setLatestExecutionId] = useState('');
  const [importingAsset, setImportingAsset] = useState<string | null>(null);
  const [projectName, setProjectName] = useState('');
  const [hydratingDataTypes, setHydratingDataTypes] = useState<string[]>([]);
  const [dataTypeLoadStates, setDataTypeLoadStates] = useState<
    Record<string, SettlementDataTypeLoadState>
  >({});

  const dataPoolRef = useRef<SettlementDataPool>({});
  const loadedDataTypesRef = useRef<Set<string>>(new Set());
  const hydratingDataTypesRef = useRef<Set<string>>(new Set());
  const resultCursorRef = useRef<Record<string, number>>({});
  const resultHasMoreRef = useRef<Record<string, boolean>>({});
  const resultTotalRef = useRef<Record<string, number>>({});
  const streamAbortRef = useRef<AbortController | null>(null);
  const streamConnectedRef = useRef(false);
  const streamSinceRef = useRef(0);
  const taskManagerIdRef = useRef<string | null>(null);
  const activeHydrationScopeRef = useRef('');
  const hydrationScopeVersionRef = useRef(0);
  const latestExecutionIdRef = useRef('');

  useEffect(() => {
    if (!projectId) return;

    apiService.projects
      .get(projectId)
      .then((res: any) => {
        const bootstrapState = buildSettlementBootstrapState(projectId, res);
        setProjectName(bootstrapState.projectName);
      })
      .catch(() => {
        setProjectName(`项目${projectId}`);
      });
  }, [projectId]);

  const normalizeSummaryPayload = useCallback((rawSummary: any): SettlementBackendSummary | null => {
    if (!rawSummary || typeof rawSummary !== 'object') {
      return null;
    }

    const toIntRecord = (value: any) =>
      Object.fromEntries(
        Object.entries(value && typeof value === 'object' ? value : {}).map(([key, raw]) => [
          key,
          Number(raw || 0),
        ])
      ) as Record<string, number>;

    const counts = toIntRecord(rawSummary.counts);
    const severity = toIntRecord(rawSummary.vulnerability_severity);

    return {
      counts,
      vulnerabilitySeverity: {
        critical: Number(severity.critical || 0),
        high: Number(severity.high || 0),
        medium: Number(severity.medium || 0),
        low: Number(severity.low || 0),
      },
      verifiedVulnerabilities: Number(rawSummary.verified_vulnerabilities || 0),
      fileLeakHighRiskCount: Number(rawSummary.file_leak_high_risk || 0),
    };
  }, []);

  const mergeSummaryCounts = useCallback((counts: Record<string, number>) => {
    if (Object.keys(counts).length === 0) {
      return;
    }
    setSummaryData((prev) => {
      const nextCounts = { ...(prev?.counts || {}) };
      let changed = false;

      Object.entries(counts).forEach(([dataType, rawCount]) => {
        const count = Number(rawCount || 0);
        if (count > Number(nextCounts[dataType] || 0)) {
          nextCounts[dataType] = count;
          changed = true;
        }
      });

      if (!changed) {
        return prev;
      }

      return {
        counts: nextCounts,
        vulnerabilitySeverity: prev?.vulnerabilitySeverity || {
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
        },
        verifiedVulnerabilities: Number(prev?.verifiedVulnerabilities || 0),
        fileLeakHighRiskCount: Number(prev?.fileLeakHighRiskCount || 0),
      };
    });
  }, []);

  const updateDataTypeLoadState = useCallback(
    (dataType: string, patch: Partial<SettlementDataTypeLoadState>) => {
      setDataTypeLoadStates((prev) => ({
        ...prev,
        [dataType]: {
          loaded: patch.loaded ?? prev[dataType]?.loaded ?? 0,
          total: patch.total ?? prev[dataType]?.total ?? 0,
          hasMore: patch.hasMore ?? prev[dataType]?.hasMore ?? false,
          loading: patch.loading ?? prev[dataType]?.loading ?? false,
        },
      }));
    },
    []
  );

  const clearResultLoadTracking = useCallback(() => {
    resultCursorRef.current = {};
    resultHasMoreRef.current = {};
    resultTotalRef.current = {};
    setDataTypeLoadStates({});
  }, []);

  const handleImportToAssets = useCallback(
    async (assetKey: string, data: any[]) => {
      if (!data.length) {
        messageApi.warning('暂无数据可导入');
        return;
      }

      setImportingAsset(assetKey);
      try {
        const assetTypeMap: Record<string, string> = {
          domain: 'domain',
          subdomain_result: 'domain',
          ip: 'port',
          port_scan_result: 'port',
          url: 'url',
          alive_url: 'url',
          initial_input: 'domain',
        };
        const assetType = assetTypeMap[assetKey] || 'domain';
        const assets = data
          .map((item: any) => {
            let value = '';
            if (assetKey === 'ip') value = item.ip || item.value || '';
            else if (assetKey === 'domain') value = item.domain || item.value || item.subdomain || '';
            else if (assetKey === 'subdomain_result') value = item.subdomain || item.value || item.domain || '';
            else if (assetKey === 'port_scan_result') value = item.ip && item.port ? `${item.ip}:${item.port}` : item.ip || item.value || '';
            else if (assetKey === 'url') value = item.url || item.value || '';
            else value = item.value || item.domain || item.ip || item.url || item.subdomain || '';
            return { type: assetType, value: value.trim() };
          })
          .filter((asset: any) => asset.value);

        const response = await apiService.assets.batchImport({
          source: 'settlement',
          group: projectName || `项目${projectId}`,
          assets,
        });

        messageApi.success(`导入完成：新增 ${response.created ?? 0} 条，跳过 ${response.skipped ?? 0} 条`);
      } catch (error: any) {
        messageApi.error(`导入失败：${error?.message || '未知错误'}`);
      } finally {
        setImportingAsset(null);
      }
    },
    [messageApi, projectId, projectName]
  );

  const getDataTypeMergeKey = useCallback((dataType: string, item: any) => {
    if (dataType === 'file_leak_result') return getFileLeakDedupKey(item);
    if (dataType === 'brute_force_result') {
      return getBruteForceDedupKey(item);
    }
    if (dataType === 'fingerprint_result') {
      const target = item.url || item.target || (item.ip && item.port ? `${item.ip}:${item.port}` : item.value);
      const fingerprint = item.fingerprints || item.fingerprint || item.service || '';
      return `${target}-${JSON.stringify(fingerprint)}`;
    }
    if (dataType === 'vulnerability_result') {
      return `${item.url || item.target}-${item.name || item.vulnerability_name}`;
    }
    return item.url || item.value || item.subdomain || `${item.ip || ''}:${item.port || ''}` || JSON.stringify(item);
  }, []);

  const resetDataPool = useCallback(() => {
    dataPoolRef.current = {};
    loadedDataTypesRef.current = new Set();
    hydratingDataTypesRef.current = new Set();
    clearResultLoadTracking();
    setHydratingDataTypes([]);
    startTransition(() => {
      setAllDataPools({});
    });
  }, [clearResultLoadTracking]);

  const invalidateHydrationScope = useCallback(() => {
    hydrationScopeVersionRef.current += 1;
    activeHydrationScopeRef.current = '';
    latestExecutionIdRef.current = '';
    loadedDataTypesRef.current = new Set();
    hydratingDataTypesRef.current = new Set();
    clearResultLoadTracking();
    setHydratingDataTypes([]);
  }, [clearResultLoadTracking]);

  const beginHydrationScope = useCallback(
    (executionId: string) => {
      hydrationScopeVersionRef.current += 1;
      latestExecutionIdRef.current = executionId;
      const scope = createSettlementHydrationScope(
        projectId,
        executionId,
        hydrationScopeVersionRef.current
      );
      activeHydrationScopeRef.current = scope;
      return scope;
    },
    [projectId]
  );

  const applyIncomingDataPool = useCallback(
    (
      incomingPool: Record<string, any[]>,
      options?: { reset?: boolean; limit?: number; append?: boolean }
    ) => {
      const sourcePool = options?.reset ? {} : dataPoolRef.current;
      const mergedPool: SettlementDataPool = options?.reset ? {} : { ...dataPoolRef.current };

      Object.entries(incomingPool).forEach(([dataType, incomingItems]) => {
        const oldArr = Array.isArray(sourcePool[dataType]) ? sourcePool[dataType] : [];
        const newArr = Array.isArray(incomingItems) ? incomingItems : [];
        const seen = new Set<string>();
        const mergedData: any[] = [];
        const mergeSource = options?.append ? [...oldArr, ...newArr] : [...newArr, ...oldArr];

        mergeSource.forEach((item) => {
          const key = getDataTypeMergeKey(dataType, item);
          if (seen.has(key)) return;
          seen.add(key);
          mergedData.push(item);
        });

        const normalizedData =
          dataType === 'file_leak_result'
            ? normalizeFileLeakEntries(mergedData)
            : dataType === 'brute_force_result'
              ? normalizeBruteForceResults(mergedData)
              : mergedData;
        mergedPool[dataType] = limitSettlementDisplayItems(normalizedData, options?.limit ?? 0);
      });

      dataPoolRef.current = mergedPool;
      startTransition(() => {
        setAllDataPools(mergedPool);
      });
    },
    [getDataTypeMergeKey]
  );

  const normalizeStructuredResultPayload = useCallback((dataType: string, item: any) => {
    const basePayload =
      item?.payload && typeof item.payload === 'object'
        ? { ...item.payload }
        : item?.payload != null
          ? { value: item.payload }
          : {};

    if (item?.id != null && basePayload.id == null) basePayload.id = item.id;
    if (item?.created_at && basePayload.created_at == null) basePayload.created_at = item.created_at;
    if (item?.parent_id && basePayload.parent_id == null) basePayload.parent_id = item.parent_id;
    if (item?.source_id && basePayload.source_id == null) basePayload.source_id = item.source_id;
    if (item?.tool_name && basePayload.tool_name == null) basePayload.tool_name = item.tool_name;
    if (item?.result_key && basePayload.result_key == null) basePayload.result_key = item.result_key;
    if (item?.result_value && basePayload.value == null) basePayload.value = item.result_value;
    if (basePayload.type == null) basePayload.type = dataType;

    return basePayload;
  }, []);

  const loadExecutionResultsByType = useCallback(
    async (
      executionId: string,
      dataType: string,
      onPage?: (items: any[], pageInfo: { nextCursor: number; hasMore: boolean; total: number }) => void,
      options?: LoadExecutionResultsOptions
    ) => {
      let cursor = Number(options?.startCursor || 0);
      const maxItems = options?.maxItems ?? SETTLEMENT_DISPLAY_TYPE_LIMIT;
      const collected: any[] = [];

      while (true) {
        if (options?.signal?.aborted) {
          throw new DOMException('加载已取消', 'AbortError');
        }

        const pageLimit =
          maxItems > 0
            ? Math.max(1, Math.min(SETTLEMENT_RESULTS_PAGE_LIMIT, maxItems - collected.length))
            : SETTLEMENT_RESULTS_PAGE_LIMIT;
        const response = await apiService.executions.getResults(
          executionId,
          dataType,
          cursor,
          pageLimit,
          { signal: options?.signal }
        );

        if (response?.success === false) {
          throw new Error(response.message || `加载 ${dataType} 结果失败`);
        }

        const result = response?.data || response || {};
        const items = Array.isArray(result.items) ? result.items : [];
        const total = Number(result.total || resultTotalRef.current[dataType] || 0);
        const nextCursor = Number(result.next_cursor || 0);
        const hasMore = Boolean(result.has_more && nextCursor && nextCursor !== cursor);
        const normalizedItems = items.map((item: any) =>
          normalizeStructuredResultPayload(dataType, item)
        );
        const loadedBeforePage = (dataPoolRef.current[dataType] || []).length;

        if (normalizedItems.length > 0) {
          collected.push(...normalizedItems);
          onPage?.(normalizedItems, { nextCursor, hasMore, total });
        }

        const loadedAfterPage = Math.max(
          (dataPoolRef.current[dataType] || []).length,
          loadedBeforePage + normalizedItems.length
        );

        resultCursorRef.current[dataType] = nextCursor || cursor;
        resultHasMoreRef.current[dataType] = hasMore;
        resultTotalRef.current[dataType] = total;
        updateDataTypeLoadState(dataType, {
          loaded: Math.min(total || Number.MAX_SAFE_INTEGER, loadedAfterPage),
          total,
          hasMore,
        });

        if (maxItems > 0 && collected.length >= maxItems) {
          break;
        }

        if (!hasMore) {
          break;
        }
        cursor = nextCursor;
      }

      return collected;
    },
    [normalizeStructuredResultPayload, updateDataTypeLoadState]
  );

  const loadExecutionResultCounts = useCallback(
    async (executionId: string, dataTypes: readonly string[]) => {
      if (!executionId || dataTypes.length === 0) {
        return;
      }

      const counts: Record<string, number> = {};
      const uniqueDataTypes = Array.from(new Set(dataTypes));
      for (let index = 0; index < uniqueDataTypes.length; index += SETTLEMENT_COUNT_CONCURRENCY) {
        const batch = uniqueDataTypes.slice(index, index + SETTLEMENT_COUNT_CONCURRENCY);
        await Promise.all(batch.map(async (dataType) => {
          try {
            const response = await apiService.executions.getResults(
              executionId,
              dataType,
              0,
              1,
              { countOnly: true }
            );
            const result = response?.data || response || {};
            const total = Number(result.total || 0);
            const loaded = (dataPoolRef.current[dataType] || []).length;
            counts[dataType] = total;
            resultTotalRef.current[dataType] = total;
            resultHasMoreRef.current[dataType] = loaded < total;
            updateDataTypeLoadState(dataType, {
              loaded,
              total,
              hasMore: loaded < total,
            });
          } catch (error) {
            console.warn(`⚠️ [项目结算] 统计 ${dataType} 数量失败:`, error);
          }
        }));
      }

      mergeSummaryCounts(counts);
    },
    [mergeSummaryCounts]
  );

  const hydrateHistoricalExecution = useCallback(
    async (
      executionId: string,
      options?: {
        dataTypes?: readonly string[];
        hydrationScope?: string;
        reset?: boolean;
      }
    ) => {
      const shouldReset = options?.reset !== false;
      const hydrationScope = options?.hydrationScope;
      const dataTypes = options?.dataTypes ?? SETTLEMENT_STRUCTURED_DATA_TYPES;
      let hasAppliedHydrationData = false;
      const isCurrentHydration =
        typeof hydrationScope !== 'string'
          ? () => true
          : () =>
              isSettlementHydrationScopeActive(
                activeHydrationScopeRef.current,
                hydrationScope
              );

      if (shouldReset) {
        resetDataPool();
      }

      for (const dataType of dataTypes) {
        if (!isCurrentHydration()) {
          return;
        }
        const collectedItems = await loadExecutionResultsByType(executionId, dataType, (items) => {
          if (!isCurrentHydration() || items.length === 0) {
            return;
          }

          applyIncomingDataPool(
            { [dataType]: items },
            {
              reset: shouldReset && !hasAppliedHydrationData,
              limit: SETTLEMENT_DISPLAY_TYPE_LIMIT,
            }
          );
          hasAppliedHydrationData = true;
        });
        if (collectedItems.length >= SETTLEMENT_DISPLAY_TYPE_LIMIT) {
          void loadExecutionResultCounts(executionId, [dataType]);
        }
        loadedDataTypesRef.current.add(dataType);
      }
    },
    [applyIncomingDataPool, loadExecutionResultCounts, loadExecutionResultsByType, resetDataPool]
  );

  const ensureDataTypesLoaded = useCallback(
    async (
      dataTypes: readonly string[],
      options?: { executionId?: string; force?: boolean; showLoading?: boolean }
    ) => {
      const executionId = options?.executionId || latestExecutionIdRef.current;
      if (!executionId || dataTypes.length === 0) {
        return;
      }

      const pendingTypes = dataTypes.filter((dataType) => {
        if (options?.force) {
          return true;
        }
        return (
          !loadedDataTypesRef.current.has(dataType) &&
          !hydratingDataTypesRef.current.has(dataType)
        );
      });

      if (pendingTypes.length === 0) {
        return;
      }

      pendingTypes.forEach((dataType) => hydratingDataTypesRef.current.add(dataType));
      setHydratingDataTypes(Array.from(hydratingDataTypesRef.current));

      if (options?.showLoading && Object.keys(dataPoolRef.current).length === 0) {
        setLoading(true);
      }

      const hydrationScope =
        activeHydrationScopeRef.current || beginHydrationScope(executionId);

      try {
        await hydrateHistoricalExecution(executionId, {
          dataTypes: pendingTypes,
          hydrationScope,
          reset: false,
        });
        void loadExecutionResultCounts(executionId, pendingTypes);
      } finally {
        pendingTypes.forEach((dataType) => hydratingDataTypesRef.current.delete(dataType));
        setHydratingDataTypes(Array.from(hydratingDataTypesRef.current));
        if (options?.showLoading && Object.keys(dataPoolRef.current).length === 0) {
          setLoading(false);
        }
      }
    },
    [beginHydrationScope, hydrateHistoricalExecution, loadExecutionResultCounts]
  );

  const refreshSettlement = useCallback(
    async (options?: { executionId?: string; showLoading?: boolean; summaryOnly?: boolean }) => {
      if (!projectId) {
        setLoading(false);
        return;
      }

      try {
        if (options?.showLoading) {
          setLoading(true);
        }

        const result = await apiService.projects.getSettlement(projectId, options);
        if (!result?.data) {
          setLatestExecutionId('');
          invalidateHydrationScope();
          setSummaryData(null);
          if (Object.keys(dataPoolRef.current).length === 0) {
            startTransition(() => {
              setAllDataPools({});
            });
          }
          return;
        }

        const newStatus = result.data.status || '';
        setProjectStatus(newStatus);
        setCurrentStep(result.data.current_step || '');
        const normalizedSummary = normalizeSummaryPayload(result.data.summary);
        setSummaryData(normalizedSummary);

        if (newStatus === 'running') {
          if (!taskManagerIdRef.current) {
            taskManagerIdRef.current = addTask({
              name: `项目结算 #${projectId}`,
              type: 'settlement',
              metadata: { route: `/projects/${projectId}/settlement` },
            });
          }
        } else if (newStatus === 'completed' && taskManagerIdRef.current) {
          updateTask(taskManagerIdRef.current, {
            status: taskCompletedStatus,
            progress: 100,
            metadata: { route: `/projects/${projectId}/settlement`, summary: '结算完成' },
          });
          taskManagerIdRef.current = null;
        }

        if (result.success && result.data.data_pool && Object.keys(result.data.data_pool || {}).length > 0) {
          const incomingPool = result.data.data_pool || {};
          applyIncomingDataPool(incomingPool, {
            limit: SETTLEMENT_DISPLAY_TYPE_LIMIT,
          });
          Object.entries(incomingPool).forEach(([dataType, items]) => {
            loadedDataTypesRef.current.add(dataType);
            const displayedItems = dataPoolRef.current[dataType] || [];
            const loaded = Array.isArray(displayedItems)
              ? displayedItems.length
              : Array.isArray(items)
                ? items.length
                : 0;
            const summaryTotal = Number(normalizedSummary?.counts?.[dataType] || 0);
            const total = dataType === 'brute_force_result' ? loaded : Math.max(summaryTotal, loaded);
            resultTotalRef.current[dataType] = total;
            resultHasMoreRef.current[dataType] = loaded < total;
            updateDataTypeLoadState(dataType, {
              loaded,
              total,
              hasMore: loaded < total,
            });
          });
          if (result.data.latest_execution_id) {
            const nextExecutionId = String(result.data.latest_execution_id);
            setLatestExecutionId(nextExecutionId);
            if (
              latestExecutionIdRef.current &&
              latestExecutionIdRef.current !== nextExecutionId
            ) {
              beginHydrationScope(nextExecutionId);
            } else {
              latestExecutionIdRef.current = nextExecutionId;
            }
          }
          return result;
        }

        if (result.data.latest_execution_id) {
          const nextExecutionId = String(result.data.latest_execution_id);
          setLatestExecutionId(nextExecutionId);
          if (
            latestExecutionIdRef.current &&
            latestExecutionIdRef.current !== nextExecutionId
          ) {
            beginHydrationScope(nextExecutionId);
          } else {
            latestExecutionIdRef.current = nextExecutionId;
          }
        }

        if (options?.showLoading && result?.success === false) {
          messageApi.warning(result.message || '结算数据暂不可用（接口返回失败）');
        }
        return result;
      } catch (error) {
        console.error('❌ [项目结算] 加载数据失败:', error);
        if (options?.showLoading) {
          messageApi.error('加载数据失败，请检查网络连接');
        }
        if (Object.keys(dataPoolRef.current).length === 0) {
          startTransition(() => {
            setAllDataPools({});
          });
        }
        return null;
      } finally {
        if (options?.showLoading) {
          setLoading(false);
        }
      }
    },
    [
      addTask,
      applyIncomingDataPool,
      beginHydrationScope,
      messageApi,
      normalizeSummaryPayload,
      projectId,
      taskCompletedStatus,
      updateTask,
    ]
  );

  const appendIncrementalResult = useCallback(
    (dataType: string, payload: any) => {
      if (!dataType || !payload || typeof payload !== 'object') return;

      const normalizedPayload =
        dataType === 'file_leak_result' ? normalizeFileLeakEntry(payload) : payload;
      if (dataType === 'file_leak_result' && !isValidFileLeakEntry(normalizedPayload)) {
        return;
      }
      if (dataType === 'brute_force_result' && !isValidBruteForceResult(normalizedPayload)) {
        return;
      }
      const existing = Array.isArray(dataPoolRef.current[dataType]) ? dataPoolRef.current[dataType] : [];
      const nextKey = getDataTypeMergeKey(dataType, normalizedPayload);

      if (existing.some((item: any) => getDataTypeMergeKey(dataType, item) === nextKey)) {
        return;
      }

      const limitedItems = limitSettlementDisplayItems(
        [normalizedPayload, ...existing],
        SETTLEMENT_STREAM_TYPE_LIMIT
      );
      const nextPool = {
        ...dataPoolRef.current,
        [dataType]: limitedItems,
      };
      loadedDataTypesRef.current.add(dataType);
      dataPoolRef.current = nextPool;
      updateDataTypeLoadState(dataType, {
        loaded: limitedItems.length,
        total: Math.max(resultTotalRef.current[dataType] || 0, limitedItems.length),
        hasMore:
          resultHasMoreRef.current[dataType] ??
          (resultTotalRef.current[dataType] > limitedItems.length),
      });
      startTransition(() => {
        setAllDataPools(nextPool);
      });
    },
    [getDataTypeMergeKey, updateDataTypeLoadState]
  );

  const getDataPoolItems = useCallback((dataType: string) => {
    return Array.isArray(dataPoolRef.current[dataType]) ? dataPoolRef.current[dataType] : [];
  }, []);

  const loadMoreDataType = useCallback(
    async (
      dataType: string,
      options?: { executionId?: string; pageSize?: number; signal?: AbortSignal }
    ) => {
      const executionId = options?.executionId || latestExecutionIdRef.current;
      if (!executionId || !dataType) {
        return;
      }

      const cursor = resultCursorRef.current[dataType] || 0;
      updateDataTypeLoadState(dataType, { loading: true });
      try {
        await loadExecutionResultsByType(
          executionId,
          dataType,
          (items) => {
            if (items.length === 0) {
              return;
            }
            applyIncomingDataPool({ [dataType]: items }, { limit: 0, append: true });
          },
          {
            startCursor: cursor,
            maxItems: options?.pageSize || SETTLEMENT_RESULTS_PAGE_LIMIT,
            signal: options?.signal,
          }
        );
      } finally {
        updateDataTypeLoadState(dataType, {
          loading: false,
          loaded: (dataPoolRef.current[dataType] || []).length,
          total: Math.max(
            resultTotalRef.current[dataType] || 0,
            dataPoolRef.current[dataType]?.length || 0
          ),
          hasMore:
            Boolean(resultHasMoreRef.current[dataType]) &&
            (resultTotalRef.current[dataType] <= 0 ||
              (dataPoolRef.current[dataType] || []).length < resultTotalRef.current[dataType]),
        });
      }
    },
    [applyIncomingDataPool, loadExecutionResultsByType, updateDataTypeLoadState]
  );

  const loadAllDataType = useCallback(
    async (dataType: string, options?: { executionId?: string; signal?: AbortSignal }) => {
      const executionId = options?.executionId || latestExecutionIdRef.current;
      if (!executionId || !dataType) {
        return;
      }

      updateDataTypeLoadState(dataType, { loading: true });
      try {
        await loadExecutionResultsByType(
          executionId,
          dataType,
          (items) => {
            if (items.length === 0) {
              return;
            }
            applyIncomingDataPool({ [dataType]: items }, { limit: 0, append: true });
          },
          {
            startCursor: resultCursorRef.current[dataType] || 0,
            maxItems: 0,
            signal: options?.signal,
          }
        );
      } finally {
        updateDataTypeLoadState(dataType, {
          loading: false,
          loaded: (dataPoolRef.current[dataType] || []).length,
          total: Math.max(
            resultTotalRef.current[dataType] || 0,
            dataPoolRef.current[dataType]?.length || 0
          ),
          hasMore:
            Boolean(resultHasMoreRef.current[dataType]) &&
            (resultTotalRef.current[dataType] <= 0 ||
              (dataPoolRef.current[dataType] || []).length < resultTotalRef.current[dataType]),
        });
      }
    },
    [applyIncomingDataPool, loadExecutionResultsByType, updateDataTypeLoadState]
  );

  const applyExecutionStreamUpdate = useCallback(
    (update: any) => {
      const dataType = update?.data_type;
      const payload = update?.payload;
      if (typeof update?.timestamp === 'number') {
        streamSinceRef.current = Math.max(streamSinceRef.current, update.timestamp);
      }

      if (dataType === 'execution_status' && payload && typeof payload === 'object') {
        if (payload.status) setProjectStatus(payload.status);
        if (payload.current_step) setCurrentStep(payload.current_step);
        return;
      }

      if (dataType === 'node_partial_result' && payload && typeof payload === 'object') {
        const partialDataType = payload.data_type;
        if (typeof partialDataType === 'string' && payload.item) {
          appendIncrementalResult(partialDataType, payload.item);
        }
        return;
      }

      if (typeof dataType === 'string' && payload) {
        appendIncrementalResult(dataType, payload);
      }
    },
    [appendIncrementalResult]
  );

  useEffect(() => {
    if (!latestExecutionId || projectStatus !== 'running') {
      streamAbortRef.current?.abort();
      streamAbortRef.current = null;
      streamConnectedRef.current = false;
      return;
    }

    const controller = new AbortController();
    streamAbortRef.current?.abort();
    streamAbortRef.current = controller;

    const connectStream = async () => {
      try {
        const response = await authFetch(
          `${getApiBaseUrl()}/executions/${latestExecutionId}/stream?since=${streamSinceRef.current}`,
          {
            method: 'GET',
            headers: {
              Accept: 'text/event-stream',
              'Cache-Control': 'no-cache',
            },
            signal: controller.signal,
          }
        );

        if (!response.ok || !response.body) {
          throw new Error(`SSE HTTP ${response.status}`);
        }

        streamConnectedRef.current = true;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() || '';

          for (const line of lines) {
            if (!line.startsWith('data: ')) continue;
            const payload = line.slice(6).trim();
            if (!payload) continue;
            try {
              applyExecutionStreamUpdate(JSON.parse(payload));
            } catch (error) {
              console.warn('⚠️ [Settlement SSE] 解析消息失败:', error);
            }
          }
        }
      } catch (error: any) {
        if (error?.name !== 'AbortError') {
          console.warn('⚠️ [Settlement SSE] 连接失败，保留轮询兜底:', error);
        }
      } finally {
        streamConnectedRef.current = false;
      }
    };

    void connectStream();

    return () => {
      controller.abort();
      if (streamAbortRef.current === controller) {
        streamAbortRef.current = null;
      }
      streamConnectedRef.current = false;
    };
  }, [applyExecutionStreamUpdate, latestExecutionId, projectStatus]);

  useEffect(() => {
    if (!projectId) {
      setLoading(false);
      return;
    }

    let cancelled = false;

    const bootstrap = async () => {
      try {
        setLoading(true);

        const projectResponse = await apiService.projects.get(projectId);
        if (cancelled) return;

        const bootstrapState = buildSettlementBootstrapState(projectId, projectResponse);
        const nextStatus = bootstrapState.projectStatus;
        const nextExecutionId = bootstrapState.latestExecutionId;

        setProjectStatus(nextStatus);
        setCurrentStep('');
        setProjectName(bootstrapState.projectName);

        if (!nextExecutionId) {
          setLatestExecutionId('');
          invalidateHydrationScope();
          resetDataPool();
          return;
        }

        setLatestExecutionId(nextExecutionId);
        streamSinceRef.current = 0;
        beginHydrationScope(nextExecutionId);

        await refreshSettlement({
          executionId: nextExecutionId,
          summaryOnly: true,
        });
        await loadExecutionResultCounts(nextExecutionId, SETTLEMENT_STRUCTURED_DATA_TYPES);
        if (cancelled || !bootstrapState.shouldHydrateStructuredResults) {
          return;
        }
      } catch (error) {
        console.warn('⚠️ [项目结算] 首屏分页 hydration 失败，回退聚合接口:', error);
        await refreshSettlement({ summaryOnly: true });
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    void bootstrap();

    return () => {
      cancelled = true;
      invalidateHydrationScope();
    };
  }, [
    beginHydrationScope,
    invalidateHydrationScope,
    loadExecutionResultCounts,
    projectId,
    refreshSettlement,
    resetDataPool,
  ]);

  useEffect(() => {
    if (!latestExecutionId || projectStatus !== 'running') {
      return;
    }

    const timer = window.setInterval(() => {
      if (!streamConnectedRef.current) {
        void refreshSettlement({ executionId: latestExecutionId, summaryOnly: true });
      }
    }, SETTLEMENT_POLL_INTERVAL_MS);

    return () => {
      window.clearInterval(timer);
    };
  }, [latestExecutionId, projectStatus, refreshSettlement]);

  return {
    loading,
    allDataPools,
    summaryData,
    projectStatus,
    currentStep,
    latestExecutionId,
    importingAsset,
    hydratingDataTypes,
    dataTypeLoadStates,
    projectName,
    ensureDataTypesLoaded,
    loadMoreDataType,
    loadAllDataType,
    getDataPoolItems,
    handleImportToAssets,
    refreshSettlement,
  };
}
