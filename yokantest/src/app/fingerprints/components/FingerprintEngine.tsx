'use client';

import React, { useCallback, useMemo, useRef, useState } from 'react';
import { useSessionState } from '@/hooks/useSessionState';
import {
  App,
  Card,
  Input,
  Button,
  Table,
  Space,
  Tag,
  Progress,
  Tooltip,
  Switch,
  Divider
} from 'antd';
import {
  SearchOutlined,
  LinkOutlined,
  ReloadOutlined,
  BugOutlined,
  UnorderedListOutlined,
  GlobalOutlined,
  DownloadOutlined,
  EyeOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { TaskStatus, useTaskManager } from '@/contexts/TaskManagerContext';
import { SiteScreenshotThumb } from '@/components/SiteScreenshotThumb';
import { resolveSiteScreenshotUrl } from '@/utils/siteScreenshot';
import { frontendConsole } from '@/utils/frontendDebug';

const { Search, TextArea } = Input;
const console = frontendConsole;

interface FingerprintResult {
  id: number | string;  // 🔥 支持字符串ID（主动探测结果）
  url: string;
  original_url?: string;
  status_code: number;
  content_length: number;
  title: string;
  fingerprints: string[];
  fingerprints_raw?: any[];
  redirect_url?: string;
  response_time: number;
  server: string;
  screenshot?: string | { url?: string; path?: string; error?: string };
  screenshot_url?: string;
  screenshot_path?: string;
  screenshot_error?: string;
  is_active_probe?: boolean;  // 🔥 是否为主动探测结果
  probe_path?: string;        // 🔥 主动探测路径
}

interface FingerprintEngineProps {
  onResultsUpdate?: (results: FingerprintResult[]) => void;
  cachedResults?: FingerprintResult[];
}

const FINGERPRINT_TASK_POLL_INTERVAL_MS = 1500;
const FINGERPRINT_TASK_POLL_TIMEOUT_MS = 35 * 60 * 1000;
const FINGERPRINT_TASK_STATE_KEY = 'fp_engine_active_tasks';
const FINGERPRINT_JOB_STATE_KEY = 'fp_engine_active_job';
const FINGERPRINT_CAPTURE_SCREENSHOT_KEY = 'fp_engine_capture_screenshots';
const FINGERPRINT_TASK_MANAGER_TYPE = 'fingerprint_batch_scan';
const FINGERPRINT_BATCH_SIZE = 20;
const FINGERPRINT_CONCURRENT_BATCHES = 2;

interface FingerprintBatchState {
  batchIndex: number;
  batchNumber: number;
  urls: string[];
  serverTaskId?: string;
  taskManagerId?: string;
  status: 'pending' | 'submitted' | 'running' | 'completed' | 'failed' | 'cancelled';
  progress: number;
  resultCount: number;
  error?: string;
}

interface FingerprintJobState {
  jobId: string;
  urls?: string[];
  totalUrls: number;
  totalBatches: number;
  completedBatches: number;
  failedBatches: number;
  progress: number;
  status: 'idle' | 'running' | 'paused' | 'completed' | 'failed' | 'cancelled';
  startedAt: number;
  updatedAt: number;
  batches: Record<number, FingerprintBatchState>;
  resultCount: number;
  captureScreenshots?: boolean;
}

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const clampProgress = (value: unknown) => Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
const compactText = (value: unknown, maxLength = 120): string => {
  const text = String(value || '').trim();
  if (!text) return '';
  return text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
};

const resolveScreenshotUrl = resolveSiteScreenshotUrl;
const renderScreenshotCell = (record: any) => <SiteScreenshotThumb record={record} />;


const getFingerprintTaskId = (response: any): string | undefined => {
  const taskId =
    response?.task_id ??
    response?.data?.task_id ??
    response?.data?.data?.task_id;
  return taskId == null ? undefined : String(taskId);
};

const normalizeTaskStatus = (status?: string): TaskStatus => {
  switch (status) {
    case 'completed':
      return TaskStatus.COMPLETED;
    case 'failed':
      return TaskStatus.FAILED;
    case 'cancelled':
      return TaskStatus.CANCELLED;
    case 'running':
      return TaskStatus.RUNNING;
    default:
      return TaskStatus.PENDING;
  }
};

const isTerminalFingerprintStatus = (status?: string) =>
  status === 'completed' || status === 'failed' || status === 'cancelled';

const isRunningFingerprintJob = (job?: FingerprintJobState | null) =>
  !!job && job.status === 'running';

const isActiveFingerprintJob = (job?: FingerprintJobState | null): job is FingerprintJobState =>
  !!job && job.status === 'running';

const isControllableFingerprintJob = (job?: FingerprintJobState | null): job is FingerprintJobState =>
  !!job && (job.status === 'running' || job.status === 'paused');

const isFingerprintBatchTerminal = (batch?: FingerprintBatchState) =>
  batch?.status === 'completed' || batch?.status === 'failed' || batch?.status === 'cancelled';

const shouldDriveFingerprintBatch = (batch: FingerprintBatchState) =>
  batch.status === 'pending' || (batch.status === 'submitted' || batch.status === 'running') && !!batch.serverTaskId;

const extractFingerprintApiResults = (payload: any): any[] | null => {
  const candidates = [
    payload?.data?.results,
    payload?.data?.data?.results,
    payload?.results,
    payload?.result?.results,
    payload?.result?.data?.results,
    Array.isArray(payload?.data) ? payload.data : null,
    Array.isArray(payload) ? payload : null,
  ];

  for (const candidate of candidates) {
    if (Array.isArray(candidate)) {
      return candidate;
    }
  }

  return null;
};

const fingerprintResultHasRows = (payload: any): boolean => {
  const results = extractFingerprintApiResults(payload);
  return Array.isArray(results) && results.length > 0;
};

const getFingerprintStatusResults = (statusPayload: any): any[] | null => {
  const resultPayload = statusPayload?.result ?? statusPayload?.data?.result;
  return extractFingerprintApiResults(resultPayload);
};

const normalizeFingerprintUrlKey = (raw: string): string => {
  const value = String(raw || '').trim();
  if (!value) {
    return '';
  }

  const parseValue = value.startsWith('http://') || value.startsWith('https://')
    ? value
    : `http://${value}`;

  try {
    const parsed = new URL(parseValue);
    const pathname = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/$/, '');
    const port = parsed.port ? `:${parsed.port}` : '';
    return `${parsed.hostname.toLowerCase()}${port}${pathname}${parsed.search}`;
  } catch {
    return value
      .replace(/^https?:\/\//i, '')
      .replace(/\/$/, '')
      .toLowerCase();
  }
};

const getFingerprintResultKey = (result: FingerprintResult): string => {
  const baseUrl = result.is_active_probe
    ? `${result.original_url || result.url}::${result.probe_path || result.url}`
    : result.url;
  return `${normalizeFingerprintUrlKey(baseUrl)}::${result.is_active_probe ? 'active' : 'passive'}::${result.probe_path || ''}`;
};

const mergeFingerprintResults = (
  existing: FingerprintResult[],
  incoming: FingerprintResult[],
): FingerprintResult[] => {
  if (incoming.length === 0) {
    return existing;
  }

  const resultMap = new Map<string, FingerprintResult>();
  for (const item of existing) {
    resultMap.set(getFingerprintResultKey(item), item);
  }

  let changed = false;
  for (const item of incoming) {
    const key = getFingerprintResultKey(item);
    const prev = resultMap.get(key);
    if (!prev) {
      resultMap.set(key, item);
      changed = true;
      continue;
    }

    const fingerprintNames = Array.from(new Set([...(prev.fingerprints || []), ...(item.fingerprints || [])].filter(Boolean)));
    const merged: FingerprintResult = compactFingerprintResult({
      ...prev,
      ...item,
      id: prev.id || item.id,
      title: item.title && item.title !== '未知' ? item.title : prev.title,
      server: item.server && item.server !== '未知' && item.server !== '-' ? item.server : prev.server,
      content_length: item.content_length || prev.content_length,
      response_time: item.response_time || prev.response_time,
      status_code: item.status_code || prev.status_code,
      screenshot: item.screenshot || prev.screenshot,
      screenshot_url: item.screenshot_url || prev.screenshot_url,
      screenshot_path: item.screenshot_path || prev.screenshot_path,
      screenshot_error: item.screenshot_error || prev.screenshot_error,
      fingerprints: fingerprintNames,
    });

    if (
      merged.title !== prev.title ||
      merged.server !== prev.server ||
      merged.content_length !== prev.content_length ||
      merged.response_time !== prev.response_time ||
      merged.status_code !== prev.status_code ||
      merged.screenshot !== prev.screenshot ||
      merged.screenshot_url !== prev.screenshot_url ||
      merged.screenshot_path !== prev.screenshot_path ||
      merged.screenshot_error !== prev.screenshot_error ||
      !sameFingerprintNames(merged.fingerprints, prev.fingerprints)
    ) {
      resultMap.set(key, merged);
      changed = true;
    }
  }

  return changed ? Array.from(resultMap.values()) : existing;
};

const fetchFingerprintResultsFallback = async (batchUrls: string[], batchNumber: number): Promise<any[]> => {
  const expectedKeys = new Set(batchUrls.map(normalizeFingerprintUrlKey).filter(Boolean));
  if (expectedKeys.size === 0) {
    return [];
  }

  try {
    const response = await apiService.fingerprintRecognition.getResults({
      page: 1,
      page_size: 1000,
    });
    const allResults = extractFingerprintApiResults(response) || [];
    const fallbackResults = allResults.filter((item: any) =>
      expectedKeys.has(normalizeFingerprintUrlKey(item?.url || item?.URL || '')),
    );

    console.log(
      `🛟 [批次 ${batchNumber}] 任务结果为空，兜底查询结果: ${fallbackResults.length}/${allResults.length}`,
    );
    return fallbackResults;
  } catch (error) {
    console.warn(`⚠️ [批次 ${batchNumber}] 兜底查询指纹结果失败:`, error);
    return [];
  }
};

const normalizeFingerprintData = (value: any): any[] => {
  if (!value || value === 'null') {
    return [];
  }

  if (Array.isArray(value)) {
    return value;
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed || trimmed === 'null') {
      return [];
    }

    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      return trimmed.split(',').map(item => item.trim()).filter(Boolean);
    }
  }

  if (typeof value === 'object') {
    return [value];
  }

  return [];
};

const getFingerprintName = (fp: any): string => {
  if (typeof fp === 'string') {
    return compactText(fp, 96);
  }
  return compactText(fp?.name || fp?.Name || fp?.product || fp?.cms || fp?.title || '', 96);
};

const sameFingerprintNames = (left: string[] = [], right: string[] = []) => {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
};

const compactFingerprintResult = (result: FingerprintResult): FingerprintResult => ({
  id: result.id,
  url: compactText(result.url, 500),
  original_url: result.original_url ? compactText(result.original_url, 500) : undefined,
  status_code: Number(result.status_code) || 0,
  content_length: Number(result.content_length) || 0,
  title: compactText(result.title || '未知', 160) || '未知',
  fingerprints: Array.from(new Set((result.fingerprints || []).map(item => compactText(item, 96)).filter(Boolean))),
  redirect_url: result.redirect_url ? compactText(result.redirect_url, 500) : undefined,
  response_time: Number(result.response_time) || 0,
  server: compactText(result.server || '未知', 120) || '未知',
  screenshot: result.screenshot,
  screenshot_url: result.screenshot_url,
  screenshot_path: result.screenshot_path,
  screenshot_error: result.screenshot_error ? compactText(result.screenshot_error, 160) : undefined,
  is_active_probe: result.is_active_probe === true,
  probe_path: result.probe_path ? compactText(result.probe_path, 160) : undefined,
});

const compactFingerprintResults = (items: FingerprintResult[] = []) =>
  items.map(compactFingerprintResult);

const shouldCompactFingerprintResults = (items: FingerprintResult[] = []) =>
  items.some(item =>
    Array.isArray(item.fingerprints_raw) ||
    (item.fingerprints || []).some(fp => String(fp || '').length > 96) ||
    String(item.title || '').length > 160 ||
    String(item.server || '').length > 120 ||
    String(item.screenshot_error || '').length > 160
  );

const transformFingerprintApiResults = (apiResults: any[], batchIndex: number): FingerprintResult[] => {
  const batchProcessedResults: FingerprintResult[] = [];

  apiResults.forEach((result: any) => {
    const resultUrl = result.url || result.URL || '';
    let fingerprintData: any[] = [];

    try {
      fingerprintData = normalizeFingerprintData(result.fingerprints);
    } catch (error) {
      console.error('❌ 解析指纹数据失败:', error);
      fingerprintData = [];
    }

    // 🔥 分离被动指纹和主动指纹
    const passiveFingerprints: any[] = [];
    const activeFingerprints: any[] = [];

    fingerprintData.forEach((fp: any) => {
      if (fp?.evidence?.probe_path) {
        activeFingerprints.push(fp);
      } else {
        passiveFingerprints.push(fp);
      }
    });

    // 🔥 添加主结果（被动指纹）
    const passiveFpNames = passiveFingerprints.map(getFingerprintName).filter(Boolean);

    batchProcessedResults.push(compactFingerprintResult({
      id: result.id || `${Date.now()}-${batchIndex}-${batchProcessedResults.length}`,
      url: resultUrl,
      status_code: result.status_code || 0,
      content_length: result.size || result.content_length || 0,
      title: result.title || '未知',
      fingerprints: passiveFpNames,
      response_time: result.response_time || 0,
      server: result.server || '未知',
      screenshot: result.screenshot,
      screenshot_url: result.screenshot_url || result.screenshot,
      screenshot_path: result.screenshot_path,
      screenshot_error: result.screenshot_error,
      is_active_probe: false
    }));

    // 🔥 为每个主动探测的指纹创建独立的行
    const pathGroups: { [path: string]: any[] } = {};
    activeFingerprints.forEach((fp: any) => {
      const path = fp.evidence.probe_path;
      if (!pathGroups[path]) {
        pathGroups[path] = [];
      }
      pathGroups[path].push(fp);
    });

    // 为每个路径创建一行
    Object.entries(pathGroups).forEach(([probePath, fps], index) => {
      let probeUrl = resultUrl;
      try {
        const urlObj = new URL(resultUrl);
        urlObj.pathname = probePath;
        probeUrl = urlObj.toString();
      } catch {
        probeUrl = resultUrl.replace(/\/$/, '') + probePath;
      }

      const activeFpNames = fps.map(getFingerprintName).filter(Boolean);

      // 🔥 从evidence中提取实际的探测数据
      const evidence = fps[0]?.evidence || {};
      const probeStatus = evidence.probe_status ? parseInt(evidence.probe_status) : 200;
      const probeSize = evidence.probe_size ? parseInt(evidence.probe_size) : 0;
      const probeTitle = evidence.probe_title || '未知';
      const probeResponseTime = evidence.probe_response_time ? parseInt(evidence.probe_response_time) : 0;

      batchProcessedResults.push(compactFingerprintResult({
        id: `${result.id || Date.now()}-${batchIndex}-active-${index}`,
        url: probeUrl,
        original_url: resultUrl,
        status_code: probeStatus,
        content_length: probeSize,
        title: probeTitle,  // 🔥 使用实际标题，不再显示"主动探测"
        fingerprints: activeFpNames,
        response_time: probeResponseTime,
        server: '-',
        screenshot: result.screenshot,
        screenshot_url: result.screenshot_url || result.screenshot,
        screenshot_path: result.screenshot_path,
        screenshot_error: result.screenshot_error,
        is_active_probe: true,
        probe_path: probePath
      }));
    });
  });

  return batchProcessedResults;
};

const waitForFingerprintTaskResult = async (
  taskId: string,
  batchNumber: number,
  onStatus?: (statusPayload: any) => void,
): Promise<any> => {
  const startedAt = Date.now();
  let lastStatus = '';

  while (true) {
    const statusResponse = await apiService.asyncTask.getStatus(taskId);
    const status = statusResponse?.status || statusResponse?.data?.status;
    const taskProgress = statusResponse?.progress ?? statusResponse?.data?.progress ?? 0;
    const statusMessage = statusResponse?.message || statusResponse?.data?.message || '';

    onStatus?.(statusResponse);

    if (status !== lastStatus || status === 'running') {
      console.log(
        `⏳ [批次 ${batchNumber}] 异步任务状态: ${status || 'unknown'} ${taskProgress}% ${statusMessage}`,
      );
      lastStatus = status;
    }

    if (status === 'completed') {
      return apiService.asyncTask.getResult(taskId);
    }

    if (status === 'failed' || status === 'cancelled') {
      throw new Error(statusMessage || `异步任务${status === 'cancelled' ? '已取消' : '失败'}`);
    }

    if (Date.now() - startedAt > FINGERPRINT_TASK_POLL_TIMEOUT_MS) {
      throw new Error(`异步任务轮询超时（task_id=${taskId}）`);
    }

    await sleep(FINGERPRINT_TASK_POLL_INTERVAL_MS);
  }
};

export default function FingerprintEngine({ onResultsUpdate, cachedResults }: FingerprintEngineProps) {
  const { message } = App.useApp();
  const [urlInput, setUrlInput] = useSessionState('fp_engine_url_input', '');
  const [results, setResults] = useSessionState<FingerprintResult[]>(
    'fp_engine_results',
    compactFingerprintResults(cachedResults || []),
  );
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [captureScreenshots, setCaptureScreenshots] = useSessionState(
    FINGERPRINT_CAPTURE_SCREENSHOT_KEY,
    true,
  );
  const { addTask, updateTask } = useTaskManager();
  const [activeFingerprintTasks, setActiveFingerprintTasks] = useSessionState<Record<string, string>>(FINGERPRINT_TASK_STATE_KEY, {});
  const [activeJob, setActiveJob] = useSessionState<FingerprintJobState | null>(FINGERPRINT_JOB_STATE_KEY, null);
  const activeJobRef = useRef<FingerprintJobState | null>(activeJob);
  const resultsRef = useRef<FingerprintResult[]>(results);
  const runningControllersRef = useRef<Set<string>>(new Set());

  React.useEffect(() => {
    activeJobRef.current = activeJob;
  }, [activeJob]);

  React.useEffect(() => {
    message.destroy();
    message.destroy('batch-scan');
  }, [message]);

  const persistResults = useCallback((nextResults: FingerprintResult[]) => {
    const compactResults = compactFingerprintResults(nextResults);
    resultsRef.current = compactResults;
    setResults(compactResults);
    onResultsUpdate?.(compactResults);
  }, [onResultsUpdate, setResults]);

  React.useEffect(() => {
    if (shouldCompactFingerprintResults(results)) {
      persistResults(results);
      return;
    }
    resultsRef.current = results;
  }, [persistResults, results]);

  const mergeAndPersistResults = useCallback((incoming: FingerprintResult[]) => {
    if (incoming.length === 0) {
      return resultsRef.current;
    }

    const merged = mergeFingerprintResults(resultsRef.current, incoming);
    if (merged !== resultsRef.current) {
      persistResults(merged);
    }
    return merged;
  }, [persistResults]);

  const updateActiveJob = useCallback((updater: (prev: FingerprintJobState | null) => FingerprintJobState | null) => {
    setActiveJob(prev => {
      const next = updater(prev);
      activeJobRef.current = next;
      return next;
    });
  }, [setActiveJob]);

  const loading = isRunningFingerprintJob(activeJob);
  const scanLocked = isControllableFingerprintJob(activeJob);
  const scanPaused = activeJob?.status === 'paused';
  const progress = activeJob?.progress || 0;
  const activeJobBatchStats = useMemo(() => {
    const batches = Object.values(activeJob?.batches || {});
    const total = activeJob?.totalBatches || 0;
    const started = batches.filter(batch => batch.status !== 'pending').length;
    const running = batches.filter(batch => batch.status === 'submitted' || batch.status === 'running').length;
    const completed = activeJob?.completedBatches || 0;
    const failed = activeJob?.failedBatches || 0;
    const finished = completed + failed;

    return {
      total,
      started,
      running,
      completed,
      failed,
      finished,
      visibleBatchIndex: total > 0 ? Math.max(1, started || running || finished || 1) : 0,
    };
  }, [activeJob]);

  // 🔥 当缓存结果变化时更新本地状态
  React.useEffect(() => {
    if (cachedResults && cachedResults.length > 0 && resultsRef.current.length === 0) {
      persistResults(cachedResults);
      console.log('🔄 从缓存恢复指纹识别结果:', cachedResults);
    }
  }, [cachedResults, persistResults]);


  const rememberFingerprintTask = React.useCallback((serverTaskId: string, taskManagerId: string) => {
    setActiveFingerprintTasks(prev => ({ ...prev, [serverTaskId]: taskManagerId }));
  }, [setActiveFingerprintTasks]);

  const forgetFingerprintTask = React.useCallback((serverTaskId: string) => {
    setActiveFingerprintTasks(prev => {
      const next = { ...prev };
      delete next[serverTaskId];
      return next;
    });
  }, [setActiveFingerprintTasks]);

  React.useEffect(() => {
    const entries = Object.entries(activeFingerprintTasks);
    if (entries.length === 0) return;

    let cancelled = false;

    const refreshTasks = async () => {
      for (const [serverTaskId, taskManagerId] of entries) {
        try {
          const statusResponse = await apiService.asyncTask.getStatus(serverTaskId);
          if (cancelled) return;

          const status = statusResponse?.status || statusResponse?.data?.status;
          const taskProgress = statusResponse?.progress ?? statusResponse?.data?.progress ?? 0;
          const statusMessage = statusResponse?.message || statusResponse?.data?.message || '';
          let taskResults = getFingerprintStatusResults(statusResponse);
          if ((!taskResults || taskResults.length === 0) && isTerminalFingerprintStatus(status)) {
            try {
              const resultPayload = await apiService.asyncTask.getResult(serverTaskId);
              if (cancelled) return;
              taskResults = extractFingerprintApiResults(resultPayload);
            } catch (resultError) {
              console.warn('⚠️ 恢复指纹任务结果失败:', serverTaskId, resultError);
            }
          }

          updateTask(taskManagerId, {
            status: normalizeTaskStatus(status),
            progress: Math.round(Number(taskProgress) || 0),
            ...(taskResults ? { result: { results: taskResults } } : {}),
            ...(status === 'failed' ? { error: statusMessage || '指纹任务失败' } : {}),
          });

          if (taskResults && taskResults.length > 0) {
            const transformed = transformFingerprintApiResults(taskResults, 0);
            mergeAndPersistResults(transformed);
          }

          if (isTerminalFingerprintStatus(status)) {
            forgetFingerprintTask(serverTaskId);
          }
        } catch (error) {
          console.warn('⚠️ 恢复指纹任务状态失败:', serverTaskId, error);
        }
      }
    };

    refreshTasks();
    const timer = window.setInterval(refreshTasks, FINGERPRINT_TASK_POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeFingerprintTasks, forgetFingerprintTask, mergeAndPersistResults, updateTask]);

  const recomputeJobProgress = useCallback((job: FingerprintJobState): FingerprintJobState => {
    const batches = Object.values(job.batches);
    const completedBatches = batches.filter(batch => batch.status === 'completed').length;
    const failedBatches = batches.filter(batch => batch.status === 'failed' || batch.status === 'cancelled').length;
    const progressSum = batches.reduce((sum, batch) => sum + clampProgress(batch.progress), 0);
    const averageProgress = batches.length > 0 ? Math.round(progressSum / batches.length) : 0;
    const terminalBatches = completedBatches + failedBatches;
    let status = job.status;

    if ((job.status === 'running' || job.status === 'paused') && terminalBatches >= job.totalBatches) {
      status = failedBatches === job.totalBatches ? 'failed' : 'completed';
    }

    return {
      ...job,
      completedBatches,
      failedBatches,
      progress: status === 'completed' ? 100 : Math.max(clampProgress(job.progress), averageProgress),
      status,
      resultCount: resultsRef.current.length,
      updatedAt: Date.now(),
    };
  }, []);

  const markBatchState = useCallback((
    batchIndex: number,
    patch: Partial<FingerprintBatchState>,
  ) => {
    updateActiveJob(prev => {
      if (!prev || !prev.batches[batchIndex]) {
        return prev;
      }

      const previousBatch = prev.batches[batchIndex];
      const patchProgress = patch.progress == null ? undefined : clampProgress(patch.progress);
      const nextBatch = {
        ...previousBatch,
        ...patch,
        ...(patchProgress == null
          ? {}
          : { progress: Math.max(clampProgress(previousBatch.progress), patchProgress) }),
      };

      if (
        nextBatch.status === previousBatch.status &&
        nextBatch.progress === previousBatch.progress &&
        nextBatch.resultCount === previousBatch.resultCount &&
        nextBatch.serverTaskId === previousBatch.serverTaskId &&
        nextBatch.taskManagerId === previousBatch.taskManagerId &&
        nextBatch.error === previousBatch.error
      ) {
        return prev;
      }

      return recomputeJobProgress({
        ...prev,
        batches: {
          ...prev.batches,
          [batchIndex]: nextBatch,
        },
      });
    });
  }, [recomputeJobProgress, updateActiveJob]);

  const processBatchTask = useCallback(async (
    jobId: string,
    batchIndex: number,
    batchUrls: string[],
    totalBatches: number,
    shouldCaptureScreenshots: boolean,
  ) => {
    const controllerKey = `${jobId}:${batchIndex}`;
    if (runningControllersRef.current.has(controllerKey)) {
      return;
    }
    runningControllersRef.current.add(controllerKey);

    let taskId: string | undefined;
    let taskManagerId: string | undefined;
    let immediateResponse: any;

    try {
      const existingBatch = activeJobRef.current?.batches?.[batchIndex];
      if (isFingerprintBatchTerminal(existingBatch)) {
        return;
      }

      taskId = existingBatch?.serverTaskId;
      taskManagerId = existingBatch?.taskManagerId;

      if (!taskId) {
        markBatchState(batchIndex, { status: 'submitted', progress: 2 });
        immediateResponse = await apiService.fingerprintRecognition.scanBatch(
          batchUrls,
          undefined,
          undefined,
          { captureScreenshot: shouldCaptureScreenshots },
        );
        taskId = getFingerprintTaskId(immediateResponse);
      }

      if (taskId) {
        const currentBatch = activeJobRef.current?.batches?.[batchIndex];
        taskManagerId = currentBatch?.taskManagerId || activeFingerprintTasks[taskId] || addTask({
          name: `指纹识别批次 ${batchIndex + 1}/${totalBatches}`,
          type: FINGERPRINT_TASK_MANAGER_TYPE,
          metadata: {
            silent: true,
            suppressNotification: true,
            serverTaskId: taskId,
            backendTaskId: taskId,
            batchIndex: batchIndex + 1,
            totalBatches,
            urls: batchUrls,
            captureScreenshots: shouldCaptureScreenshots,
          },
        });
        rememberFingerprintTask(taskId, taskManagerId);
        markBatchState(batchIndex, {
          serverTaskId: taskId,
          taskManagerId,
          status: 'running',
          progress: 5,
        });
        updateTask(taskManagerId, { status: TaskStatus.RUNNING, progress: 0 });
      }

      const resultPayload = taskId
        ? await waitForFingerprintTaskResult(taskId, batchIndex + 1, statusPayload => {
            const status = statusPayload?.status || statusPayload?.data?.status;
            const taskProgress = statusPayload?.progress ?? statusPayload?.data?.progress ?? 0;
            const statusMessage = statusPayload?.message || statusPayload?.data?.message || '';
            const normalizedProgress = clampProgress(taskProgress);
            markBatchState(batchIndex, {
              status: isTerminalFingerprintStatus(status) ? status : 'running',
              progress: normalizedProgress,
              ...(status === 'failed' ? { error: statusMessage || '指纹任务失败' } : {}),
            });
            if (taskManagerId) {
              updateTask(taskManagerId, {
                status: normalizeTaskStatus(status),
                progress: normalizedProgress,
                ...(status === 'failed' ? { error: statusMessage || '指纹任务失败' } : {}),
              });
            }
          })
        : immediateResponse;

      let apiResults = extractFingerprintApiResults(resultPayload);
      if (taskId && !fingerprintResultHasRows(resultPayload)) {
        apiResults = await fetchFingerprintResultsFallback(batchUrls, batchIndex + 1);
      }

      const transformed = apiResults
        ? transformFingerprintApiResults(apiResults, batchIndex)
        : [];
      const merged = mergeAndPersistResults(transformed);

      markBatchState(batchIndex, {
        status: 'completed',
        progress: 100,
        resultCount: transformed.length,
        error: undefined,
      });

      if (taskManagerId) {
        updateTask(taskManagerId, {
          status: TaskStatus.COMPLETED,
          progress: 100,
          result: { results: transformed },
          metadata: {
            silent: true,
            suppressNotification: true,
            route: '/fingerprints',
            summary: `累计 ${merged.length} 条指纹结果`,
            serverTaskId: taskId,
            backendTaskId: taskId,
            batchIndex: batchIndex + 1,
            totalBatches,
            urls: batchUrls,
            captureScreenshots: shouldCaptureScreenshots,
          },
        });
      }
      if (taskId) {
        forgetFingerprintTask(taskId);
      }
    } catch (batchError: any) {
      const errorMessage = batchError?.message || String(batchError);
      console.error(`❌ [批次 ${batchIndex + 1}] 扫描失败:`, batchError);
      markBatchState(batchIndex, {
        status: 'failed',
        progress: 100,
        error: errorMessage,
      });
      if (taskManagerId) {
        updateTask(taskManagerId, {
          status: TaskStatus.FAILED,
          progress: 100,
          error: errorMessage,
        });
      }
      if (taskId) {
        forgetFingerprintTask(taskId);
      }
    } finally {
      runningControllersRef.current.delete(controllerKey);
    }
  }, [
    activeFingerprintTasks,
    addTask,
    forgetFingerprintTask,
    markBatchState,
    mergeAndPersistResults,
    rememberFingerprintTask,
    updateTask,
  ]);

  React.useEffect(() => {
    const job = activeJob;
    if (!isActiveFingerprintJob(job)) {
      return;
    }

    const pendingBatches = Object.values(job.batches)
      .filter(shouldDriveFingerprintBatch)
      .filter(batch => !runningControllersRef.current.has(`${job.jobId}:${batch.batchIndex}`))
      .sort((a, b) => a.batchIndex - b.batchIndex)
      .slice(0, Math.max(0, FINGERPRINT_CONCURRENT_BATCHES - runningControllersRef.current.size));

    for (const batch of pendingBatches) {
      void processBatchTask(
        job.jobId,
        batch.batchIndex,
        batch.urls,
        job.totalBatches,
        job.captureScreenshots === true,
      );
    }
  }, [activeJob, processBatchTask]);

  React.useEffect(() => {
    if (!activeJob) return;
    if (activeJob.status === 'completed') {
      message.destroy('batch-scan');
    } else if (activeJob.status === 'failed') {
      message.destroy('batch-scan');
    }
  }, [activeJob?.status, message]);

  const handleSearch = async () => {
    if (!urlInput.trim()) {
      message.error('请输入要查询的URL');
      return;
    }

    const urlsToScan = urlInput
      .split('\n')
      .map(url => url.trim())
      .filter(url => url.length > 0);

    if (urlsToScan.length === 0) {
      message.error('请输入有效的URL');
      return;
    }

    for (const url of urlsToScan) {
      try {
        new URL(url.startsWith('http') ? url : `http://${url}`);
      } catch (error) {
        message.error(`URL格式错误: ${url}`);
        return;
      }
    }

    const totalUrls = urlsToScan.length;
    const totalBatches = Math.ceil(totalUrls / FINGERPRINT_BATCH_SIZE);
    const batches: Record<number, FingerprintBatchState> = {};

    for (let batchIndex = 0; batchIndex < totalBatches; batchIndex++) {
      const startIdx = batchIndex * FINGERPRINT_BATCH_SIZE;
      const endIdx = Math.min(startIdx + FINGERPRINT_BATCH_SIZE, totalUrls);
      batches[batchIndex] = {
        batchIndex,
        batchNumber: batchIndex + 1,
        urls: urlsToScan.slice(startIdx, endIdx),
        status: 'pending',
        progress: 0,
        resultCount: 0,
      };
    }

    const nextJob: FingerprintJobState = {
      jobId: `fingerprint-${Date.now()}`,
      totalUrls,
      totalBatches,
      completedBatches: 0,
      failedBatches: 0,
      progress: 0,
      status: 'running',
      startedAt: Date.now(),
      updatedAt: Date.now(),
      batches,
      resultCount: 0,
      captureScreenshots,
    };

    persistResults([]);
    setCurrentPage(1);
    setActiveFingerprintTasks({});
    runningControllersRef.current.clear();
    updateActiveJob(() => nextJob);

    console.log(`🚀 [批量扫描] 总URL数: ${totalUrls}, 分批数: ${totalBatches}, 每批: ${FINGERPRINT_BATCH_SIZE}`);
  };

  const handlePauseResumeScan = () => {
    updateActiveJob(prev => {
      if (!prev || (prev.status !== 'running' && prev.status !== 'paused')) {
        return prev;
      }

      if (prev.status === 'running') {
        return {
          ...prev,
          status: 'paused',
          updatedAt: Date.now(),
        };
      }

      return recomputeJobProgress({
        ...prev,
        status: 'running',
        updatedAt: Date.now(),
      });
    });
  };

  const handleClearResults = () => {
    if (results.length === 0 && !activeJob) {
      message.warning('请先输入站点识别');
      return;
    }
    persistResults([]);
    setUrlInput('');
    setActiveFingerprintTasks({});
    updateActiveJob(() => null);
    runningControllersRef.current.clear();
    message.destroy('batch-scan');

    message.info('结果已清空');
  };

  // 导出结果功能
  const handleExportResults = () => {
    if (results.length === 0) {
      message.warning('请先输入站点识别');
      return;
    }

    try {
      // 创建导出数据
      const exportData = results.map(result => ({
        URL: result.url,
        状态码: result.status_code,
        标题: result.title,
        内容长度: result.content_length,
        响应时间: result.response_time + 'ms',
        服务器: result.server || '-',
        重定向URL: result.redirect_url || '-',
        截图: resolveScreenshotUrl(result) || '-',
        指纹: result.fingerprints.join(', ')
      }));

      // 转换为CSV格式
      const headers = Object.keys(exportData[0]);
      const csvContent = [
        headers.join(','),
        ...exportData.map(row =>
          headers.map(header => `"${String(row[header as keyof typeof row]).replace(/"/g, '""')}"`).join(',')
        )
      ].join('\n');

      // 创建下载链接
      const blob = new Blob(['\uFEFF' + csvContent], { type: 'text/csv;charset=utf-8;' });
      const link = document.createElement('a');
      const url = URL.createObjectURL(blob);
      link.setAttribute('href', url);
      link.setAttribute('download', `指纹识别结果_${new Date().toLocaleString().replace(/[/:]/g, '-')}.csv`);
      link.style.visibility = 'hidden';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);

      message.success(`已导出 ${results.length} 条结果`);
    } catch (error) {
      console.error('导出失败:', error);
      message.error('导出失败，请重试');
    }
  };

  const handleOpenUrl = (url: string) => {
    window.open(url, '_blank');
  };

  const getStatusColor = (statusCode: number) => {
    if (statusCode >= 200 && statusCode < 300) return 'success';
    if (statusCode >= 300 && statusCode < 400) return 'warning';
    if (statusCode >= 400 && statusCode < 500) return 'error';
    if (statusCode >= 500) return 'error';
    return 'default';
  };

  // 获取指纹颜色 - 根据技术类型进行分类
  const getFingerprintColor = (fingerprint: string) => {
    const fp = fingerprint.toLowerCase();

    // Web服务器 - 绿色系
    if (fp.includes('apache') || fp.includes('nginx') || fp.includes('iis') ||
        fp.includes('tomcat') || fp.includes('jetty') || fp.includes('tengine') ||
        fp.includes('openresty') || fp.includes('lighttpd') || fp.includes('caddy') ||
        fp.includes('bfe')) {
      return 'green';
    }

    // CMS系统 - 蓝色系
    if (fp.includes('wordpress') || fp.includes('drupal') || fp.includes('joomla') ||
        fp.includes('dedecms') || fp.includes('phpcms') || fp.includes('discuz') ||
        fp.includes('织梦') || fp.includes('帝国cms') || fp.includes('zblog') ||
        fp.includes('jeecms') || fp.includes('sdcms')) {
      return 'blue';
    }

    // 编程语言/运行时 - 紫色系
    if (fp.includes('php') || fp.includes('java') || fp.includes('python') ||
        fp.includes('nodejs') || fp.includes('asp.net') || fp.includes('jsp') ||
        fp.includes('perl') || fp.includes('ruby') || fp.includes('go')) {
      return 'purple';
    }

    // 前端框架/库 - 橙色系
    if (fp.includes('jquery') || fp.includes('bootstrap') || fp.includes('vue') ||
        fp.includes('react') || fp.includes('angular') || fp.includes('layui') ||
        fp.includes('easyui') || fp.includes('extjs') || fp.includes('backbone')) {
      return 'orange';
    }

    // 数据库 - 红色系
    if (fp.includes('mysql') || fp.includes('postgresql') || fp.includes('mongodb') ||
        fp.includes('redis') || fp.includes('oracle') || fp.includes('sqlserver') ||
        fp.includes('sqlite') || fp.includes('mariadb')) {
      return 'red';
    }

    // 云服务/CDN - 青色系
    if (fp.includes('cloudflare') || fp.includes('aws') || fp.includes('azure') ||
        fp.includes('aliyun') || fp.includes('tencent') || fp.includes('baidu') ||
        fp.includes('cdn') || fp.includes('fastly') || fp.includes('akamai')) {
      return 'cyan';
    }

    // 企业应用/中间件 - 石墨蓝色系
    if (fp.includes('nacos') || fp.includes('consul') || fp.includes('eureka') ||
        fp.includes('zookeeper') || fp.includes('apollo') || fp.includes('dubbo') ||
        fp.includes('spring') || fp.includes('struts') || fp.includes('hibernate')) {
      return 'geekblue';
    }

    // 容器/DevOps - 洋红色系
    if (fp.includes('docker') || fp.includes('kubernetes') || fp.includes('k8s') ||
        fp.includes('openshift') || fp.includes('rancher') || fp.includes('istio') ||
        fp.includes('prometheus') || fp.includes('grafana') || fp.includes('jenkins') ||
        fp.includes('jupyter') || fp.includes('kubesphere')) {
      return 'magenta';
    }

    // 网络设备/路由器 - 金色系
    if (fp.includes('router') || fp.includes('switch') || fp.includes('gateway') ||
        fp.includes('h3c') || fp.includes('cisco') || fp.includes('huawei') ||
        fp.includes('路由') || fp.includes('网关') || fp.includes('交换')) {
      return 'gold';
    }

    // 安全设备/防护 - 火山色系
    if (fp.includes('waf') || fp.includes('firewall') || fp.includes('防火墙') ||
        fp.includes('安全') || fp.includes('防护') || fp.includes('深信服') ||
        fp.includes('奇安信') || fp.includes('绿盟') || fp.includes('ngaf')) {
      return 'volcano';
    }

    // 存储/NAS - 石灰色系
    if (fp.includes('nas') || fp.includes('storage') || fp.includes('ftp') ||
        fp.includes('samba') || fp.includes('iscsi') || fp.includes('存储') ||
        fp.includes('terramaster') || fp.includes('synology')) {
      return 'lime';
    }

    // 默认颜色
    return 'default';
  };

  const columns = [
    {
      title: 'URL',
      dataIndex: 'url',
      key: 'url',
      width: 260,
      render: (url: string, record: any) => (
        <div style={{ display: 'flex', alignItems: 'center', minWidth: 0 }}>
          <span className="fingerprint-url-text" style={{
            flex: 1,
            minWidth: 0,
            marginRight: '6px',
            fontFamily: 'monospace',
            fontSize: '12px',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
          }}>
            {url}
          </span>
          <Space size="small">
            <Button
              type="text"
              size="small"
              icon={<LinkOutlined />}
              onClick={() => handleOpenUrl(url)}
              title="打开链接"
            />
            <Button
              type="text"
              size="small"
              icon={<BugOutlined />}
              onClick={() => {
                let fingerprintsArray = record.fingerprints;
                if (!Array.isArray(fingerprintsArray)) {
                  if (typeof fingerprintsArray === 'string') {
                    try {
                      const parsed = JSON.parse(fingerprintsArray);
                      fingerprintsArray = Array.isArray(parsed) ? parsed : [parsed];
                    } catch {
                      fingerprintsArray = fingerprintsArray.split(',').map((s: string) => s.trim()).filter(Boolean);
                    }
                  } else if (fingerprintsArray && typeof fingerprintsArray === 'object') {
                    fingerprintsArray = [fingerprintsArray];
                  } else {
                    fingerprintsArray = [];
                  }
                }

                // 主动探测结果用original_url作为POC扫描目标
                const targetUrl = record.is_active_probe
                  ? (record.original_url || record.url)
                  : record.url;
                const pocScanData = {
                  fingerprints: fingerprintsArray,
                  url: targetUrl,
                  timestamp: Date.now()
                };

                const event = new CustomEvent('switchToPOCTab', {
                  detail: pocScanData
                });
                window.dispatchEvent(event);
              }}
              title="POC扫描"
              style={{ color: '#ff4d4f' }}
            />
          </Space>
        </div>
      ),
    },
    {
      title: '状态码',
      dataIndex: 'status_code',
      key: 'status_code',
      width: 68,
      sorter: (a: any, b: any) => (a.status_code || 0) - (b.status_code || 0),
      render: (statusCode: number) => (
        <Tag color={getStatusColor(statusCode)}>
          {statusCode}
        </Tag>
      ),
    },
    {
      title: '长度',
      dataIndex: 'content_length',
      key: 'content_length',
      width: 68,
      sorter: (a: any, b: any) => (a.content_length || 0) - (b.content_length || 0),
      render: (length: number) => `${(length / 1024).toFixed(1)}KB`,
    },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      width: 150,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.title || '').localeCompare(b.title || ''),
      render: (title: string) => (
        <span title={title} className="fingerprint-title-text">
          {title || '未知'}
        </span>
      ),
    },
    {
      title: '指纹',
      dataIndex: 'fingerprints',
      key: 'fingerprints',
      width: 200,
      sorter: (a: any, b: any) => (a.fingerprints?.length || 0) - (b.fingerprints?.length || 0),
      render: (fingerprints: string[]) => {
        if (!fingerprints || fingerprints.length === 0) {
          return <span style={{ color: '#666' }}>-</span>;
        }

        const maxDisplay = 2;
        const hasMore = fingerprints.length > maxDisplay;
        const displayFingerprints = fingerprints.slice(0, maxDisplay);

        return (
          <div
            className="fingerprint-inline-tags"
            style={{
              display: 'flex',
              flexWrap: 'nowrap',
              alignItems: 'center',
              gap: '4px',
              maxWidth: 196,
            }}
          >
            {displayFingerprints.map((fp, index) => (
              <Tag
                key={index}
                color={getFingerprintColor(fp)}
                style={{
                  margin: 0,
                  fontSize: '11px',
                  padding: '0 5px',
                  lineHeight: '16px',
                  maxWidth: '78px',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap'
                }}
                title={fp}
              >
                {fp}
              </Tag>
            ))}
            {hasMore && (
              <Tooltip
                title={
                  <div style={{ maxWidth: '400px' }}>
                    <div style={{ marginBottom: '8px', fontWeight: 'bold' }}>
                      所有指纹 ({fingerprints.length} 个):
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                      {fingerprints.map((fp, index) => (
                        <Tag
                          key={index}
                          color={getFingerprintColor(fp)}
                          style={{
                            margin: 0,
                            fontSize: '11px',
                            padding: '0 5px',
                            lineHeight: '16px',
                            maxWidth: '120px',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap'
                          }}
                        >
                          {fp}
                        </Tag>
                      ))}
                    </div>
                  </div>
                }
                placement="topLeft"
                overlayStyle={{ maxWidth: '500px' }}
              >
                <Button
                  type="link"
                  size="small"
                  className="fingerprint-more-btn"
                  style={{
                    padding: '0',
                    height: 'auto',
                    fontSize: '11px',
                    lineHeight: '16px'
                  }}
                >
                  +{fingerprints.length - maxDisplay} 更多
                </Button>
              </Tooltip>
            )}
          </div>
        );
      },
    },

    {
      title: '截图',
      key: 'screenshot',
      width: 48,
      align: 'center' as const,
      render: (_: any, record: any) => renderScreenshotCell(record),
    },
    {
      title: '响应时间',
      dataIndex: 'response_time',
      key: 'response_time',
      width: 78,
      sorter: (a: any, b: any) => (a.response_time || 0) - (b.response_time || 0),
      render: (time: number) => time > 0 ? `${time}ms` : '-',
    },
    {
      title: '服务器',
      dataIndex: 'server',
      key: 'server',
      width: 120,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.server || '').localeCompare(b.server || ''),
      render: (server: string) => (
        <span title={server} className="fingerprint-server-text">
          {server || '未知'}
        </span>
      ),
    },
  ];

  // 统计数据
  const totalFingerprints = results.reduce((sum, r) => sum + r.fingerprints.length, 0);
  const uniqueFingerprints = new Set(results.flatMap(r => r.fingerprints)).size;
  const vulnerableAssets = results.filter(r =>
    r.fingerprints.some(fp =>
      fp.toLowerCase().includes('wordpress') ||
      fp.toLowerCase().includes('admin')
    )
  ).length;

  return (
    <div style={{ height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      {/* 搜索区域 */}
      <Card size="small" style={{ marginBottom: '8px', flexShrink: 0 }}>
        <div style={{ display: 'flex', alignItems: 'stretch', gap: '10px' }}>
          {/* 左侧：输入框区域 */}
          <div style={{ flex: 1 }}>
              <TextArea
                placeholder="输入URL（每行一个），例如：https://example.com"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                disabled={scanLocked}
                style={{
                minHeight: '70px',
                maxHeight: '70px',
                resize: 'none',
                fontSize: '13px'
              }}
            />
          </div>

          {/* 右侧：按钮组区域 */}
          <div style={{
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: '6px',
            minWidth: '104px'
          }}>
            <Tooltip title="开启后后端按低并发抓取 32px 缩略图；大批量可关闭以加快扫描">
              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 6,
                  height: '22px',
                  fontSize: 12,
                  color: 'var(--text-secondary)',
                  cursor: scanLocked ? 'not-allowed' : 'pointer',
                  userSelect: 'none',
                }}
              >
                <span>截图</span>
                <Switch
                  size="small"
                  checked={captureScreenshots}
                  disabled={scanLocked}
                  onChange={setCaptureScreenshots}
                  aria-label="抓取站点截图"
                />
              </label>
            </Tooltip>

            <Button
              type="primary"
              icon={<SearchOutlined />}
              loading={loading}
              disabled={scanLocked}
              onClick={handleSearch}
              style={{ height: '30px', fontSize: '13px' }}
              size="small"
            >
              识别
            </Button>

            <Button
              icon={<DownloadOutlined />}
              onClick={handleExportResults}
              style={{ height: '26px', fontSize: '12px' }}
              size="small"
            >
              导出
            </Button>

            <Button
              icon={<ReloadOutlined />}
              onClick={handleClearResults}
              style={{ height: '26px', fontSize: '12px' }}
              size="small"
            >
              清理
            </Button>
          </div>
        </div>

        {scanLocked && (
          <div style={{ marginTop: '6px' }}>
            <Progress
              percent={progress}
              status={scanPaused ? 'normal' : 'active'}
              format={(percent) => {
                const stats = activeJobBatchStats;
                const batchText = stats.total > 1
                  ? `批次 ${stats.visibleBatchIndex}/${stats.total} · 已完成 ${stats.completed}${stats.failed ? ` · 失败 ${stats.failed}` : ''}`
                  : '单批扫描';
                return `${scanPaused ? '已暂停' : '识别中'} ${percent}% · ${batchText}`;
              }}
              size="small"
              strokeWidth={6}
            />
            <div
              style={{
                marginTop: 4,
                fontSize: 12,
                color: '#888',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
              }}
            >
              <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                已发现 {results.length} 条结果
                {activeJobBatchStats.total > 1 && (
                  <>；已启动 {activeJobBatchStats.started}/{activeJobBatchStats.total} 批，并发上限 {FINGERPRINT_CONCURRENT_BATCHES} 批</>
                )}
                ；切换路由后自动恢复
              </span>
              <Button
                size="small"
                onClick={handlePauseResumeScan}
                style={{ height: 22, paddingInline: 8, fontSize: 12, flexShrink: 0 }}
              >
                {scanPaused ? '继续' : '暂停'}
              </Button>
            </div>
          </div>
        )}
      </Card>

      {/* 统计信息 */}
      {results.length > 0 && (
        <div style={{
          marginBottom: '8px',
          padding: '6px 12px',
          background: 'rgba(0, 255, 65, 0.05)',
          border: '1px solid rgba(0, 255, 65, 0.2)',
          borderRadius: '4px',
          flexShrink: 0,
          fontSize: '12px',
          display: 'flex',
          gap: '20px',
          alignItems: 'center'
        }}>
          <span>总站点数：<strong style={{ color: '#00ff41' }}>{results.length}</strong></span>
          <span>指纹总数：<strong style={{ color: '#00ff41' }}>{totalFingerprints}</strong></span>
          <span>唯一指纹：<strong style={{ color: '#00ff41' }}>{uniqueFingerprints}</strong></span>
          {vulnerableAssets > 0 && (
            <span>
              <BugOutlined style={{ color: '#ff4d4f', marginRight: '4px' }} />
              <strong style={{ color: '#ff4d4f' }}>风险资产：{vulnerableAssets}</strong>
            </span>
          )}
        </div>
      )}

      {/* 表格区域 - 使用flex: 1占据剩余空间 */}
      {results.length > 0 && (
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <Table
            columns={columns}
            dataSource={results}
            rowKey="id"
            size="small"
            className="yokan-flex-table fingerprint-result-table site-screenshot-fixed-table"
            tableLayout="fixed"
            pagination={{
              current: currentPage,
              pageSize: pageSize,
              total: results.length,
              showSizeChanger: true,
              pageSizeOptions: ['20', '50', '100'],
              showQuickJumper: true,
              showTotal: (total) => `共 ${total} 个结果`,
              size: 'small',
              onChange: (page, size) => {
                setCurrentPage(page);
                setPageSize(size);
              },
              onShowSizeChange: (_current, size) => {
                setCurrentPage(1);
                setPageSize(size);
              }
            }}
          />
        </div>
      )}

      {/* 空状态提示 */}
      {!loading && results.length === 0 && (
        <Card size="small" style={{ textAlign: 'center', padding: '40px', flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <div style={{ color: '#666' }}>
            <SearchOutlined style={{ fontSize: '48px', marginBottom: '16px' }} />
            <div>请输入URL进行指纹识别</div>
            <div style={{ fontSize: '12px', marginTop: '8px' }}>
              支持单个URL或域名，系统将自动识别网站指纹信息
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
